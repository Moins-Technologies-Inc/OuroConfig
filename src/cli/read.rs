//! Read-only CLI subcommands: `get`, `explain`, `list`, `validate`, `schema`, `reload`, `paths`.

use std::io::Write;
use std::path::Path;

use super::{CliError, ExitCode, RunContext};
use crate::builtin::{ConfigSection, LayersConfig};
use crate::error::ConfigWarning;
use crate::fs::RealFs;
use crate::key::{KeyPath, Layer};
use crate::section::Registry;
use crate::store::dirs::safe_hostname;
use crate::store::{OpenOptions, Store, Trust};
use crate::trust::{ETC_OURO, SHARE_OURO, SystemRoot, uname_hostname};

pub(super) fn cmd_get(
    key: &str,
    layer: Option<Layer>,
    json: bool,
    registry: &Registry,
    ctx: &RunContext<'_>,
    out: &mut dyn Write,
) -> Result<ExitCode, CliError> {
    let kp = KeyPath::parse(key)?;
    let opts = OpenOptions::user(ctx.app, ctx.dirs.clone());
    let (store, _warnings) = Store::open(&opts, registry)?;
    let explanation = store.explain(&kp)?;

    let contrib = match layer {
        None => explanation.winner.as_ref(),
        Some(target) => explanation
            .winner
            .iter()
            .chain(explanation.shadowed.iter())
            .find(|c| c.layer == target),
    };

    if json {
        return emit_get_json(&explanation.key, layer, &explanation.value, contrib, out);
    }

    let text = match layer {
        None => explanation.value.as_deref().unwrap_or("<unset>"),
        Some(_) => contrib.map_or("<unset>", |c| c.value.as_str()),
    };
    writeln!(out, "{text}")?;
    Ok(ExitCode::OK)
}

#[cfg(feature = "schema")]
fn emit_get_json(
    key: &KeyPath,
    layer_filter: Option<Layer>,
    effective_value: &Option<String>,
    contrib: Option<&crate::key::Contribution>,
    out: &mut dyn Write,
) -> Result<ExitCode, CliError> {
    let val = match layer_filter {
        None => effective_value.as_deref(),
        Some(_) => contrib.map(|c| c.value.as_str()),
    };
    let layer_str = layer_filter
        .map(|l| l.to_string())
        .or_else(|| contrib.map(|c| c.layer.to_string()));
    let obj = serde_json::json!({
        "key": key.to_string(),
        "value": val,
        "layer": layer_str,
        "source": contrib.map(|c| c.source.to_string()),
        "line": contrib.and_then(|c| c.line),
        "col": contrib.and_then(|c| c.col),
    });
    serde_json::to_writer_pretty(&mut *out, &obj)
        .map_err(|e| CliError::Usage(format!("json encode failed: {}", e.classify() as u8)))?;
    writeln!(out)?;
    Ok(ExitCode::OK)
}

#[cfg(not(feature = "schema"))]
fn emit_get_json(
    _key: &KeyPath,
    _layer_filter: Option<Layer>,
    _effective_value: &Option<String>,
    _contrib: Option<&crate::key::Contribution>,
    _out: &mut dyn Write,
) -> Result<ExitCode, CliError> {
    Err(CliError::FeatureDisabled { feature: "schema" })
}

pub(super) fn cmd_explain(
    key: &str,
    show_sensitive: bool,
    registry: &Registry,
    ctx: &RunContext<'_>,
    out: &mut dyn Write,
) -> Result<ExitCode, CliError> {
    let kp = KeyPath::parse(key)?;
    let opts = OpenOptions::user(ctx.app, ctx.dirs.clone());
    let (store, _warnings) = Store::open(&opts, registry)?;
    let explanation = store.explain_with(&kp, show_sensitive)?;
    write!(out, "{explanation}")?;
    Ok(ExitCode::OK)
}

pub(super) fn cmd_list(
    prefix: Option<&str>,
    changed: bool,
    registry: &Registry,
    ctx: &RunContext<'_>,
    out: &mut dyn Write,
) -> Result<ExitCode, CliError> {
    let prefix_kp = match prefix {
        Some(p) => Some(KeyPath::parse(p)?),
        None => None,
    };
    let opts = OpenOptions::user(ctx.app, ctx.dirs.clone());
    let (store, _warnings) = Store::open(&opts, registry)?;
    for entry in store.list(prefix_kp.as_ref(), changed) {
        writeln!(out, "{entry}")?;
    }
    Ok(ExitCode::OK)
}

pub(super) fn cmd_validate(
    strict: bool,
    trust: Trust,
    registry: &Registry,
    ctx: &mut RunContext<'_>,
    out: &mut dyn Write,
) -> Result<ExitCode, CliError> {
    let (store, warnings) = match trust {
        Trust::User => {
            let opts = OpenOptions::user(ctx.app, ctx.dirs.clone());
            Store::open(&opts, registry)?
        }
        Trust::System => {
            let root = match ctx.system_root.take() {
                Some(r) => r,
                None => SystemRoot::production(&RealFs)?,
            };
            let opts = OpenOptions::system(ctx.app, root);
            Store::open(&opts, registry)?
        }
    };

    let effective_strict = strict || store.get::<ConfigSection>().is_ok_and(|c| *c.strict());
    let mut failed = false;

    for warning in &warnings {
        let is_failure = match warning {
            ConfigWarning::Broken { .. }
            | ConfigWarning::MigrationFailed { .. }
            | ConfigWarning::UnreadableLayer { .. }
            | ConfigWarning::OversizedLayer { .. } => true,
            ConfigWarning::UnknownKey { .. } => effective_strict,
            ConfigWarning::MissingLayerTarget { .. }
            | ConfigWarning::UnsafeHostname { .. }
            | ConfigWarning::IgnoredOverride { .. }
            | ConfigWarning::NewerVersion { .. } => false,
        };
        if is_failure {
            failed = true;
            writeln!(out, "{}", format_warning(warning))?;
        }
    }

    if failed {
        Ok(ExitCode::VALIDATION)
    } else {
        writeln!(out, "ok")?;
        Ok(ExitCode::OK)
    }
}

fn format_warning(warning: &ConfigWarning) -> String {
    match warning {
        ConfigWarning::Broken {
            layer,
            path,
            line,
            col,
            key,
            kind,
            expected,
        } => {
            let pos = match (line, col) {
                (Some(l), Some(c)) => format!(":{l}:{c}"),
                _ => String::new(),
            };
            let detail = match expected {
                Some(exp) => format!("{kind} (expected {exp})"),
                None => kind.to_string(),
            };
            match key {
                Some(k) => format!("{k}: {detail} in {}{pos} ({layer})", path.display()),
                None => format!("{}{pos} ({layer}): {detail}", path.display()),
            }
        }
        ConfigWarning::UnknownKey {
            layer,
            source,
            key,
            suggestion,
        } => match suggestion {
            Some(s) => format!("unknown key {key} in {source} ({layer}) (did you mean {s}?)"),
            None => format!("unknown key {key} in {source} ({layer})"),
        },
        ConfigWarning::MigrationFailed {
            layer,
            path,
            namespace,
            error,
        } => format!(
            "migration failed for {namespace} in {} ({layer}): {error}",
            path.display()
        ),
        ConfigWarning::UnreadableLayer {
            layer,
            path,
            reason,
        } => format!("unreadable {} ({layer}): {reason}", path.display()),
        ConfigWarning::OversizedLayer {
            layer,
            path,
            size,
            cap,
        } => format!(
            "{} ({layer}) exceeds size limit ({size} > {cap} bytes)",
            path.display()
        ),
        _ => format!("{warning:?}"),
    }
}

#[cfg(feature = "schema")]
pub(super) fn cmd_schema(
    namespaces: &[&str],
    file_out: Option<&Path>,
    registry: &Registry,
    out: &mut dyn Write,
) -> Result<ExitCode, CliError> {
    let filter = if namespaces.is_empty() {
        None
    } else {
        Some(namespaces)
    };
    let doc = crate::schema_json(registry, filter);
    let mut bytes = serde_json::to_vec_pretty(&doc)
        .map_err(|e| CliError::Usage(format!("json encode failed: {}", e.classify() as u8)))?;
    bytes.push(b'\n');

    if let Some(path) = file_out {
        write_schema_file(path, &bytes)?;
    } else {
        out.write_all(&bytes)?;
    }
    Ok(ExitCode::OK)
}

#[cfg(feature = "schema")]
fn write_schema_file(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    use crate::fs::{Dir, Expect, ModeSpec, WriteOpts, atomic_replace};

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| CliError::Usage("schema output path has no file name".into()))?;
    let name_c = CString::new(name.as_bytes())
        .map_err(|_| CliError::Usage("schema output path contains NUL byte".into()))?;
    let dir = Dir::create_user(&RealFs, parent, ModeSpec::Exact(0o700))
        .map_err(crate::ConfigError::Fs)?;
    let opts = WriteOpts {
        mode: ModeSpec::Exact(0o644),
        ..WriteOpts::default()
    };
    atomic_replace(&RealFs, &dir, &name_c, bytes, &opts, &Expect::Any)
        .map_err(crate::ConfigError::Fs)?;
    Ok(())
}

#[cfg(not(feature = "schema"))]
pub(super) fn cmd_schema(
    _namespaces: &[&str],
    _file_out: Option<&Path>,
    _registry: &Registry,
    _out: &mut dyn Write,
) -> Result<ExitCode, CliError> {
    Err(CliError::FeatureDisabled { feature: "schema" })
}

pub(super) fn cmd_reload(
    registry: &Registry,
    ctx: &RunContext<'_>,
    out: &mut dyn Write,
) -> Result<ExitCode, CliError> {
    let opts = OpenOptions::user(ctx.app, ctx.dirs.clone());
    #[cfg(feature = "watch")]
    {
        let (mut store, _warnings) = Store::open(&opts, registry)?;
        if let Some(changes) = store.reload()? {
            writeln!(out, "reloaded ({} keys changed)", changes.keys.len())?;
        } else {
            writeln!(out, "reloaded (no changes)")?;
        }
    }
    #[cfg(not(feature = "watch"))]
    {
        let (_store, _warnings) = Store::open(&opts, registry)?;
        writeln!(out, "reloaded")?;
    }
    Ok(ExitCode::OK)
}

pub(super) fn cmd_paths(
    trust: Trust,
    registry: &Registry,
    ctx: &RunContext<'_>,
    out: &mut dyn Write,
) -> Result<ExitCode, CliError> {
    match trust {
        Trust::User => {
            let opts = OpenOptions::user(ctx.app, ctx.dirs.clone());
            let (store, _) = Store::open(&opts, registry)?;
            let layers = store.get::<LayersConfig>()?;
            let preset = layers.preset();
            let profile = layers.profile();
            let dirs = &ctx.dirs;

            if !preset.is_empty() {
                if let Some(cfg) = &dirs.config_dir {
                    write_path_line(
                        out,
                        "preset (user)",
                        &cfg.join("presets").join(format!("{preset}.toml")),
                    )?;
                }
                write_path_line(
                    out,
                    "preset (system)",
                    &dirs
                        .share_dir
                        .join("presets")
                        .join(format!("{preset}.toml")),
                )?;
            }
            if !profile.is_empty() {
                if let Some(cfg) = &dirs.config_dir {
                    write_path_line(
                        out,
                        "profile (user)",
                        &cfg.join("profiles").join(format!("{profile}.toml")),
                    )?;
                }
                write_path_line(
                    out,
                    "profile (system)",
                    &dirs
                        .share_dir
                        .join("profiles")
                        .join(format!("{profile}.toml")),
                )?;
            }
            if let Some(host) = dirs.hostname.as_deref().filter(|h| safe_hostname(h)) {
                if let Some(cfg) = &dirs.config_dir {
                    write_path_line(
                        out,
                        "host (user)",
                        &cfg.join("hosts").join(format!("{host}.toml")),
                    )?;
                }
                write_path_line(
                    out,
                    "host (system)",
                    &dirs.etc_dir.join("hosts").join(format!("{host}.toml")),
                )?;
            }
            if let Some(cfg) = &dirs.config_dir {
                write_path_line(out, "user", &cfg.join("config.toml"))?;
            }
            if let Some(run) = &dirs.runtime_dir {
                write_path_line(out, "runtime", &run.join("runtime.toml"))?;
            }
        }
        Trust::System => {
            let share = Path::new(SHARE_OURO);
            let etc = Path::new(ETC_OURO);
            write_path_line(out, "preset", &share.join("presets/moinstech.toml"))?;
            if let Some(host) = uname_hostname().filter(|h| safe_hostname(h)) {
                write_path_line(out, "host", &etc.join("hosts").join(format!("{host}.toml")))?;
            }
            write_path_line(out, "system", &etc.join("system.toml"))?;
            write_path_line(
                out,
                "system (app)",
                &etc.join(format!("{}.toml", ctx.app.as_str())),
            )?;
        }
    }
    Ok(ExitCode::OK)
}

fn write_path_line(out: &mut dyn Write, label: &str, path: &Path) -> Result<(), CliError> {
    let status = if path.exists() { "exists" } else { "missing" };
    writeln!(out, "{label}: {} ({status})", path.display())?;
    Ok(())
}
