//! Write CLI subcommands: `set`, `unset`, `repair`, `migrate`.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::str::FromStr;

use toml_edit::{DocumentMut, Item, Table, value};

use super::{CliError, ExitCode, RunContext};
use crate::DevBacktrace;
use crate::builtin::ConfigSection;
use crate::error::{ConfigError, DecodeErrorKind, Location};
use crate::fs::{Dir, Expect, ModeSpec, RealFs, WriteOpts, atomic_replace};
use crate::key::{KeyPath, Layer};
use crate::migration::{
    MigrationError, MigrationOp, bind_map_error, get_mut_at, insert_checked, parse_rel, plan_chain,
    remove_and_prune, rename_in_table,
};
use crate::section::Registry;
use crate::store::backup::{prune_backups, write_backup};
use crate::store::{
    ConflictPolicy, Edit, EditOp, OpenOptions, RepairOutcome, Store, WritableLayer, WriteMode,
};

pub(super) fn cmd_set(
    key: &str,
    val: &str,
    layer: WritableLayer,
    dry_run: bool,
    registry: &Registry,
    ctx: &RunContext<'_>,
    out: &mut dyn Write,
) -> Result<ExitCode, CliError> {
    let kp = KeyPath::parse(key)?;
    let opts = OpenOptions::user(ctx.app, ctx.dirs.clone());
    let (mut store, _warnings) = Store::open(&opts, registry)?;
    let mode = if dry_run {
        WriteMode::DryRun
    } else {
        WriteMode::Write
    };
    let outcome = store.apply(
        layer,
        &[Edit {
            key: &kp,
            op: EditOp::Set(val),
        }],
        mode,
        ConflictPolicy::Report,
    )?;
    if !outcome.diff.is_empty() {
        write!(out, "{}", outcome.diff)?;
    }
    if let Some(higher) = outcome.shadowed_by {
        writeln!(out, "note: shadowed by {higher} layer")?;
    }
    Ok(ExitCode::OK)
}

pub(super) fn cmd_unset(
    key: &str,
    layer: WritableLayer,
    registry: &Registry,
    ctx: &RunContext<'_>,
    out: &mut dyn Write,
) -> Result<ExitCode, CliError> {
    let kp = KeyPath::parse(key)?;
    let opts = OpenOptions::user(ctx.app, ctx.dirs.clone());
    let (mut store, _warnings) = Store::open(&opts, registry)?;
    let outcome = store.apply(
        layer,
        &[Edit {
            key: &kp,
            op: EditOp::Unset,
        }],
        WriteMode::Write,
        ConflictPolicy::Report,
    )?;
    if !outcome.diff.is_empty() {
        write!(out, "{}", outcome.diff)?;
    }
    Ok(ExitCode::OK)
}

pub(super) fn cmd_repair(
    layer: WritableLayer,
    yes: bool,
    registry: &Registry,
    ctx: &mut RunContext<'_>,
    out: &mut dyn Write,
) -> Result<ExitCode, CliError> {
    let opts = OpenOptions::user(ctx.app, ctx.dirs.clone());
    let (store, _warnings) = Store::open(&opts, registry)?;

    let mut prompt_err: Option<std::io::Error> = None;
    let outcome = store.repair(layer, |plan| {
        if let Err(e) = writeln!(out, "Repair plan for {}:", plan.path.display()) {
            prompt_err = Some(e);
            return false;
        }
        for reason in &plan.reasons {
            if let Err(e) = writeln!(out, "  - {reason}") {
                prompt_err = Some(e);
                return false;
            }
        }
        if yes {
            return true;
        }
        if let Err(e) = write!(
            out,
            "Apply repair (backup: {})? [y/N] ",
            plan.backup.display()
        )
        .and_then(|()| out.flush())
        {
            prompt_err = Some(e);
            return false;
        }
        let mut answer = String::new();
        if let Err(e) = ctx.input.read_line(&mut answer) {
            prompt_err = Some(e);
            return false;
        }
        matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    })?;

    if let Some(err) = prompt_err {
        return Err(CliError::Io(err));
    }

    match outcome {
        RepairOutcome::NothingToRepair => writeln!(out, "nothing to repair")?,
        RepairOutcome::Declined => writeln!(out, "repair declined")?,
        RepairOutcome::Repaired { path, backup } => {
            writeln!(
                out,
                "repaired {} (backup: {})",
                path.display(),
                backup.display()
            )?;
        }
    }
    Ok(ExitCode::OK)
}

pub(super) fn cmd_migrate(
    write: bool,
    registry: &Registry,
    ctx: &RunContext<'_>,
    out: &mut dyn Write,
) -> Result<ExitCode, CliError> {
    let opts = OpenOptions::user(ctx.app, ctx.dirs.clone());
    let (store, _warnings) = Store::open(&opts, registry)?;

    let cfg_sec = store.get::<ConfigSection>()?;
    let keep_backups = *cfg_sec.write_backups();
    let backup_keep = usize::from(*cfg_sec.backup_keep());
    let file_mode = if cfg_sec.new_file_mode() == "0644" {
        0o644
    } else {
        0o600
    };

    let mut any_migrated = false;

    for file in store.layer_files() {
        if !file.writable || !matches!(file.layer, Layer::User | Layer::Host | Layer::Runtime) {
            continue;
        }
        if let Some(&(namespace, found, supported)) = file.newer_versions.first() {
            return Err(CliError::Config(ConfigError::NewerVersion {
                namespace: namespace.to_owned(),
                found,
                supported,
            }));
        }
        if let Some(kind) = file.syntax {
            return Err(CliError::Config(ConfigError::Parse {
                location: Location {
                    layer: file.layer,
                    source: file.path.display().to_string(),
                    line: None,
                    col: None,
                },
                kind,
                backtrace: DevBacktrace::capture(),
            }));
        }

        let text = std::str::from_utf8(&file.bytes).map_err(|_| ConfigError::Parse {
            location: Location {
                layer: file.layer,
                source: file.path.display().to_string(),
                line: None,
                col: None,
            },
            kind: DecodeErrorKind::InvalidUtf8,
            backtrace: DevBacktrace::capture(),
        })?;
        let mut doc = DocumentMut::from_str(text).map_err(|_| ConfigError::Parse {
            location: Location {
                layer: file.layer,
                source: file.path.display().to_string(),
                line: None,
                col: None,
            },
            kind: DecodeErrorKind::Syntax,
            backtrace: DevBacktrace::capture(),
        })?;

        let planned = migrate_document(&mut doc, registry, file.layer, &file.path)?;
        if planned.is_empty() {
            continue;
        }
        any_migrated = true;

        if !write {
            for (ns, from, to) in &planned {
                writeln!(out, "{}: {ns} v{from} -> v{to}", file.path.display())?;
            }
            continue;
        }

        let new_text = doc.to_string();
        let (Some(parent), Some(file_name)) = (file.path.parent(), file.path.file_name()) else {
            continue;
        };
        let dir = Dir::open_user(&RealFs, parent)?;
        let file_c = c_name(file_name.as_bytes(), &file.path)?;
        let expect = match file.fingerprint {
            Some(ref fp) => Expect::Fingerprint(fp.clone()),
            None => Expect::Any,
        };

        let backup_path = if keep_backups {
            Some(write_backup(
                &RealFs,
                &dir,
                &file.path,
                file_name,
                &file.bytes,
            )?)
        } else {
            None
        };

        let write_opts = WriteOpts {
            mode: ModeSpec::Exact(file_mode),
            ..WriteOpts::default()
        };
        atomic_replace(
            &RealFs,
            &dir,
            &file_c,
            new_text.as_bytes(),
            &write_opts,
            &expect,
        )?;

        if backup_path.is_some() {
            prune_backups(&RealFs, &dir, &file.path, file_name, backup_keep)?;
        }

        if let Some(bak) = backup_path {
            writeln!(
                out,
                "migrated {} (backup: {})",
                file.path.display(),
                bak.display()
            )?;
        } else {
            writeln!(out, "migrated {}", file.path.display())?;
        }
    }

    if !any_migrated {
        writeln!(out, "nothing to migrate")?;
    }
    Ok(ExitCode::OK)
}

/// Apply all registered section migrations (including cross-namespace `Move`) to `doc` in place.
fn migrate_document(
    doc: &mut DocumentMut,
    registry: &Registry,
    layer: Layer,
    path: &Path,
) -> Result<Vec<(&'static str, u32, u32)>, ConfigError> {
    let registered_ns: BTreeMap<&'static str, u32> = registry
        .sections()
        .iter()
        .map(|s| (s.namespace, s.version))
        .collect();

    let mut planned: Vec<(&'static str, u32, u32)> = Vec::new();
    let mut updated_tables: Vec<(&'static str, Table)> = Vec::new();
    let mut staged_moves: Vec<(&'static str, &'static str, KeyPath, Item)> = Vec::new();

    for section in registry.sections() {
        let Some(table) = namespace_table(doc.as_table(), section.namespace) else {
            continue;
        };
        let found = match table.get("version") {
            None => 1_u32,
            Some(item) => {
                if let Some(v) = item
                    .as_integer()
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|&v| v >= 1)
                {
                    v
                } else {
                    let kind = if item.is_integer() {
                        DecodeErrorKind::InvalidValue
                    } else {
                        DecodeErrorKind::TypeMismatch
                    };
                    return Err(ConfigError::Deserialize {
                        key: KeyPath::field(section.namespace, "version"),
                        location: Location {
                            layer,
                            source: path.display().to_string(),
                            line: None,
                            col: None,
                        },
                        kind,
                        expected: Some("u32 >= 1"),
                        backtrace: DevBacktrace::capture(),
                    });
                }
            }
        };
        if found > section.version {
            return Err(ConfigError::NewerVersion {
                namespace: section.namespace.to_owned(),
                found,
                supported: section.version,
            });
        }
        if found == section.version {
            continue;
        }

        let chain = plan_chain(found, section.version, (section.migrations)())
            .map_err(|e| mig_err(section.namespace, layer, path, e))?;
        let mut working = table.clone();
        for step in chain {
            for op in step.ops {
                match *op {
                    MigrationOp::Rename { from: src, to: dst } => {
                        let src_kp = parse_rel(src, step)
                            .map_err(|e| mig_err(section.namespace, layer, path, e))?;
                        let dst_kp = parse_rel(dst, step)
                            .map_err(|e| mig_err(section.namespace, layer, path, e))?;
                        rename_in_table(&mut working, &src_kp, &dst_kp)
                            .map_err(|e| mig_err(section.namespace, layer, path, e))?;
                    }
                    MigrationOp::Move {
                        from: src,
                        to_namespace,
                        to: dst,
                    } => {
                        let src_kp = parse_rel(src, step)
                            .map_err(|e| mig_err(section.namespace, layer, path, e))?;
                        let dst_kp = parse_rel(dst, step)
                            .map_err(|e| mig_err(section.namespace, layer, path, e))?;
                        if to_namespace == section.namespace {
                            rename_in_table(&mut working, &src_kp, &dst_kp)
                                .map_err(|e| mig_err(section.namespace, layer, path, e))?;
                        } else {
                            if !registered_ns.contains_key(to_namespace) {
                                return Err(mig_err(
                                    section.namespace,
                                    layer,
                                    path,
                                    MigrationError::Conflict {
                                        key: join_ns(to_namespace, &dst_kp),
                                    },
                                ));
                            }
                            if let Some(item) = remove_and_prune(&mut working, src_kp.segments()) {
                                staged_moves.push((section.namespace, to_namespace, dst_kp, item));
                            }
                        }
                    }
                    MigrationOp::Remove { key } => {
                        let kp = parse_rel(key, step)
                            .map_err(|e| mig_err(section.namespace, layer, path, e))?;
                        let _ = remove_and_prune(&mut working, kp.segments());
                    }
                    MigrationOp::MapValue { key, map } => {
                        let kp = parse_rel(key, step)
                            .map_err(|e| mig_err(section.namespace, layer, path, e))?;
                        if let Some(item) = get_mut_at(&mut working, kp.segments())
                            && let Err(err) = map(item)
                        {
                            return Err(mig_err(
                                section.namespace,
                                layer,
                                path,
                                bind_map_error(kp, err),
                            ));
                        }
                    }
                }
            }
        }
        working.insert("version", value(i64::from(section.version)));
        updated_tables.push((section.namespace, working));
        planned.push((section.namespace, found, section.version));
    }

    if planned.is_empty() {
        return Ok(planned);
    }

    let mut working_doc = doc.clone();
    for (ns, tbl) in updated_tables {
        if let Some(slot) = namespace_table_mut(working_doc.as_table_mut(), ns) {
            *slot = tbl;
        }
    }
    for (src_ns, dst_ns, dst_kp, item) in staged_moves {
        let dst_ver = registered_ns.get(dst_ns).copied().unwrap_or(1);
        let Some((dst_table, created)) =
            ensure_namespace_table_mut(working_doc.as_table_mut(), dst_ns)
        else {
            return Err(mig_err(
                src_ns,
                layer,
                path,
                MigrationError::Conflict {
                    key: join_ns(dst_ns, &dst_kp),
                },
            ));
        };
        if created || !dst_table.contains_key("version") {
            dst_table.insert("version", value(i64::from(dst_ver)));
        }
        insert_checked(dst_table, &dst_kp, item).map_err(|e| mig_err(src_ns, layer, path, e))?;
    }

    *doc = working_doc;
    Ok(planned)
}

fn mig_err(
    namespace: &'static str,
    layer: Layer,
    path: &Path,
    error: MigrationError,
) -> ConfigError {
    ConfigError::Migration {
        namespace,
        location: Location {
            layer,
            source: path.display().to_string(),
            line: None,
            col: None,
        },
        error,
        backtrace: DevBacktrace::capture(),
    }
}

fn join_ns(namespace: &str, rel: &KeyPath) -> KeyPath {
    KeyPath::parse(&format!("{namespace}.{rel}")).unwrap_or_else(|_| rel.clone())
}

/// Traverse a dotted namespace (`a.b`) to its TOML table, if present.
fn namespace_table<'a>(root: &'a Table, namespace: &str) -> Option<&'a Table> {
    let mut current = root;
    for seg in namespace.split('.') {
        match current.get(seg) {
            Some(Item::Table(tbl)) => current = tbl,
            _ => return None,
        }
    }
    Some(current)
}

/// Traverse a dotted namespace (`a.b`) to its mutable TOML table, if present.
fn namespace_table_mut<'a>(root: &'a mut Table, namespace: &str) -> Option<&'a mut Table> {
    let mut current = root;
    for seg in namespace.split('.') {
        match current.get_mut(seg) {
            Some(Item::Table(tbl)) => current = tbl,
            _ => return None,
        }
    }
    Some(current)
}

/// Traverse or create a dotted namespace (`a.b`) table, returning `(table, created)`.
fn ensure_namespace_table_mut<'a>(
    root: &'a mut Table,
    namespace: &str,
) -> Option<(&'a mut Table, bool)> {
    let segs: Vec<&str> = namespace.split('.').collect();
    let last_idx = segs.len().checked_sub(1)?;
    let mut current = root;
    let mut created = false;
    for (idx, seg) in segs.into_iter().enumerate() {
        if !current.contains_key(seg) {
            let mut tbl = Table::new();
            if idx < last_idx {
                tbl.set_implicit(true);
            }
            current.insert(seg, Item::Table(tbl));
            if idx == last_idx {
                created = true;
            }
        }
        match current.get_mut(seg) {
            Some(Item::Table(tbl)) => current = tbl,
            _ => return None,
        }
    }
    Some((current, created))
}

fn c_name(bytes: &[u8], path: &Path) -> Result<CString, ConfigError> {
    CString::new(bytes).map_err(|_| ConfigError::InvalidKeyPath {
        raw: path.display().to_string(),
    })
}
