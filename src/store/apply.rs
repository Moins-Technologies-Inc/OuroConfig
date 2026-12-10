//! Format-preserving atomic writes (`Store::apply`), CAS concurrency (`ConflictPolicy`),
//! and automatic backups (CORE-003 Slice 3).

use std::ffi::CString;
use std::fmt;
use std::io::Read;
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use toml_edit::DocumentMut;

use super::apply_edit::{
    apply_edits_to_doc, parse_edit_value, redacted_diff, targeted_keys_changed,
};
use super::apply_validate::{
    check_newer_version_in_bytes, compute_shadowed_by, restore_crlf, simulate_and_validate,
};
use super::backup::{prune_backups, write_backup};
use super::dirs::safe_hostname;
use super::merge::item_at;
use super::{OpenOptions, Store, Trust, WritableLayer};
use crate::DevBacktrace;
use crate::builtin::ConfigSection;
use crate::error::{ConfigError, DecodeErrorKind, Location};
use crate::fs::{
    Dir, Expect, Fingerprint, FsError, FsOp, FsOps, FsUnsafeRule, ModeSpec, RealFs, WriteOpts,
    atomic_replace, fingerprint, open_nonblocking,
};
use crate::key::{KeyPath, Layer};
use crate::secret::{REDACTED, redact_key_path, redact_key_uris};
use crate::toml::classify_parse_error;
use crate::types::items_semantically_equal;

/// Maximum retries for disjoint-key concurrent writes before giving up.
const MAX_DISJOINT_RETRIES: usize = 16;

/// How [`Store::apply`] handles a concurrent modification to the same key.
///
/// ```
/// assert_ne!(ouro_config::ConflictPolicy::Report, ouro_config::ConflictPolicy::Reapply);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictPolicy {
    /// Fail with [`ConfigError::Conflict`] without writing.
    Report,
    /// Re-read and re-apply up to `config.write_retries` times (logging
    /// `config.write.overwrote`), then fall back to [`ConflictPolicy::Report`].
    Reapply,
}

/// Whether [`Store::apply`] commits to disk or only validates and computes a diff.
///
/// ```
/// assert_ne!(ouro_config::WriteMode::DryRun, ouro_config::WriteMode::Write);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteMode {
    /// Validate and compute the redacted diff without touching disk or mutating [`Store`].
    DryRun,
    /// Commit atomically via [`crate::fs`] and refresh the in-memory [`Store`].
    Write,
}

/// One operation inside [`Edit`].
///
/// Hand-written [`fmt::Debug`] always redacts the `Set` value so sensitive inputs cannot leak
/// via `{:?}`.
///
/// ```
/// let op = ouro_config::EditOp::Unset;
/// assert_eq!(op, ouro_config::EditOp::Unset);
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EditOp<'a> {
    /// Set the key to a TOML literal or schema-guided bare string (never shell/env expanded).
    Set(&'a str),
    /// Remove the key from the target layer.
    Unset,
}

impl fmt::Debug for EditOp<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Set(_) => f.debug_tuple("Set").field(&REDACTED).finish(),
            Self::Unset => f.write_str("Unset"),
        }
    }
}

/// A single key edit passed to [`Store::apply`].
///
/// Hand-written [`fmt::Debug`] redacts URI-bearing keys and `Set` values.
///
/// ```
/// use ouro_config::{Edit, EditOp, KeyPath};
/// let key = KeyPath::parse("config.strict")?;
/// let edit = Edit { key: &key, op: EditOp::Set("true") };
/// assert_eq!(edit.key.to_string(), "config.strict");
/// # Ok::<(), ouro_config::ConfigError>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Edit<'a> {
    /// Full key path (`render.max_fps`, `modules.net.enabled`, ...).
    pub key: &'a KeyPath,
    /// Set or unset operation.
    pub op: EditOp<'a>,
}

impl fmt::Debug for Edit<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Edit")
            .field("key", &redact_key_uris(self.key))
            .field("op", &self.op)
            .finish()
    }
}

/// Result of [`Store::apply`].
///
/// Hand-written [`fmt::Debug`] summarises `diff` by byte count (matching [`crate::RepairPlan`])
/// so config text never leaks via `{:?}`.
#[derive(Clone, PartialEq, Eq)]
pub struct WriteOutcome {
    /// Target file written (or planned in [`WriteMode::DryRun`]).
    pub file: PathBuf,
    /// Redacted line diff between prior and new content (empty when unchanged).
    pub diff: String,
    /// Whether the effective merged value of at least one edited key changed.
    pub effective_changed: bool,
    /// Highest layer shadowing an edited key, if any.
    pub shadowed_by: Option<Layer>,
    /// Whether the edit was re-applied after a CAS fingerprint mismatch.
    pub reapplied: bool,
}

impl fmt::Debug for WriteOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let diff_summary = format!("<redacted {} bytes>", self.diff.len());
        f.debug_struct("WriteOutcome")
            .field("file", &self.file)
            .field("diff", &diff_summary)
            .field("effective_changed", &self.effective_changed)
            .field("shadowed_by", &self.shadowed_by)
            .field("reapplied", &self.reapplied)
            .finish()
    }
}

/// Apply `edits` atomically to `layer` on `store` using `fs`.
#[allow(clippy::too_many_lines)]
pub(crate) fn apply<F: FsOps>(
    store: &mut Store,
    fs: &F,
    layer: WritableLayer,
    edits: &[Edit<'_>],
    mode: WriteMode,
    conflict: ConflictPolicy,
) -> Result<WriteOutcome, ConfigError> {
    if store.trust == Trust::System {
        return Err(ConfigError::ReadOnlyTrust { trust: store.trust });
    }
    let target_layer = writable_to_layer(layer);
    let dirs = store
        .dirs
        .as_ref()
        .ok_or(ConfigError::NoWritableDir { layer })?;
    let target_path =
        resolve_target_path(dirs, layer).ok_or(ConfigError::NoWritableDir { layer })?;
    let (Some(parent), Some(file_name)) = (target_path.parent(), target_path.file_name()) else {
        return Err(ConfigError::NoWritableDir { layer });
    };

    // Check recorded newer-than-binary namespaces before touching disk.
    let recorded = store
        .files
        .iter()
        .find(|f| f.layer == target_layer && f.path == target_path && f.writable);
    if let Some(file) = recorded
        && let Some(&(namespace, found, supported)) = file.newer_versions.first()
    {
        return Err(ConfigError::NewerVersion {
            namespace: namespace.to_owned(),
            found,
            supported,
        });
    }

    // Refuse symlinked target early (before DryRun or backup).
    check_not_symlink(&target_path)?;

    // Parse all edit values against schema metadata.
    let parsed_edits = parse_all_edits(store, target_layer, &target_path, edits)?;

    let cfg = store.get::<ConfigSection>()?;
    let write_backups = *cfg.write_backups();
    let backup_keep = usize::from(*cfg.backup_keep());
    let max_retries = usize::from(*cfg.write_retries());
    let new_file_mode = parse_file_mode(cfg.new_file_mode());
    let max_file_bytes = u64::from(*cfg.max_file_bytes());
    let strict = *cfg.strict();

    let (mut current_bytes, mut expect) = match recorded {
        Some(file) => (
            Some(file.bytes.clone()),
            file.fingerprint
                .clone()
                .map_or(Expect::Any, Expect::Fingerprint),
        ),
        None => (None, Expect::Absent),
    };

    let mut disjoint_retries = 0usize;
    let mut same_key_retries = 0usize;
    let mut reapplied = false;
    let mut overwrote_same_key = false;

    loop {
        let base_slice = current_bytes.as_deref().unwrap_or(&[]);
        let base_text = std::str::from_utf8(base_slice).map_err(|_| ConfigError::Parse {
            location: file_location(target_layer, &target_path, None, None),
            kind: DecodeErrorKind::InvalidUtf8,
            backtrace: DevBacktrace::capture(),
        })?;
        let mut doc = DocumentMut::from_str(base_text).map_err(|e| ConfigError::Parse {
            location: file_location(target_layer, &target_path, None, None),
            kind: classify_parse_error(&e),
            backtrace: DevBacktrace::capture(),
        })?;
        let use_crlf = base_text.contains("\r\n");
        apply_edits_to_doc(&mut doc, &parsed_edits);
        let rendered = doc.to_string();
        let new_text = if use_crlf {
            restore_crlf(&rendered)
        } else {
            rendered
        };
        let new_bytes = new_text.as_bytes();

        // Validate against typed `Section::validate` (both isolated on defaults and full merge).
        let sim =
            simulate_and_validate(store, target_layer, &target_path, new_bytes, edits, strict)?;

        let diff = redacted_diff(
            base_slice,
            new_bytes,
            &store.sensitive_ns,
            &store.sensitive_keys,
            &store.known_keys,
        );
        let effective_changed = edits.iter().any(|e| {
            !items_semantically_equal(
                item_at(&store.merged, e.key),
                item_at(&sim.merged.table, e.key),
            )
        });
        let shadowed_by = compute_shadowed_by(target_layer, &target_path, edits, &sim.merged);

        if mode == WriteMode::DryRun {
            return Ok(WriteOutcome {
                file: target_path,
                diff,
                effective_changed,
                shadowed_by,
                reapplied: false,
            });
        }

        // No-op write: bytes identical (or file absent and still empty).
        if current_bytes.as_deref() == Some(new_bytes)
            || (current_bytes.is_none() && new_bytes.is_empty())
        {
            if reapplied {
                let fp = match expect {
                    Expect::Fingerprint(fp) => Some(fp),
                    Expect::Absent | Expect::Any => None,
                };
                refresh_store(store, fs, &target_path, fp)?;
            }
            return Ok(WriteOutcome {
                file: target_path,
                diff: String::new(),
                effective_changed: false,
                shadowed_by,
                reapplied,
            });
        }

        let dir = open_or_create_user_dir(fs, parent)?;
        let name_c =
            CString::new(file_name.as_bytes()).map_err(|_| ConfigError::InvalidKeyPath {
                raw: target_path.display().to_string(),
            })?;

        // Pre-check symlink and CAS fingerprint before creating any backup file.
        if let Some(conflict_triggered) = precheck_target(fs, &dir, &name_c, &target_path, &expect)?
            && conflict_triggered
        {
            let next = resolve_cas_conflict(
                store,
                &target_path,
                max_file_bytes,
                current_bytes.as_deref(),
                edits,
                conflict,
                max_retries,
                &mut disjoint_retries,
                &mut same_key_retries,
                &mut reapplied,
                &mut overwrote_same_key,
            )?;
            current_bytes = next.0;
            expect = next.1;
            continue;
        }

        if write_backups && let Some(prior) = current_bytes.as_deref() {
            write_backup(fs, &dir, &target_path, file_name, prior)?;
        }

        let write_opts = if expect == Expect::Absent {
            WriteOpts {
                mode: ModeSpec::Exact(new_file_mode),
                ..WriteOpts::default()
            }
        } else {
            WriteOpts::default()
        };

        match atomic_replace(fs, &dir, &name_c, new_bytes, &write_opts, &expect) {
            Ok(committed) => {
                if write_backups && current_bytes.is_some() {
                    prune_backups(fs, &dir, &target_path, file_name, backup_keep)?;
                }
                if overwrote_same_key {
                    tracing::info!(
                        path = %target_path.display(),
                        layer = %target_layer,
                        retries = same_key_retries,
                        "config.write.overwrote"
                    );
                } else {
                    tracing::info!(
                        path = %target_path.display(),
                        layer = %target_layer,
                        reapplied,
                        "config.write.committed"
                    );
                }
                refresh_store(store, fs, &target_path, Some(committed.fingerprint))?;
                return Ok(WriteOutcome {
                    file: target_path,
                    diff,
                    effective_changed,
                    shadowed_by,
                    reapplied,
                });
            }
            Err(FsError::Conflict { .. } | FsError::Exists { .. }) => {
                let next = resolve_cas_conflict(
                    store,
                    &target_path,
                    max_file_bytes,
                    current_bytes.as_deref(),
                    edits,
                    conflict,
                    max_retries,
                    &mut disjoint_retries,
                    &mut same_key_retries,
                    &mut reapplied,
                    &mut overwrote_same_key,
                )?;
                current_bytes = next.0;
                expect = next.1;
            }
            Err(err) => return Err(ConfigError::Fs(err)),
        }
    }
}

fn writable_to_layer(layer: WritableLayer) -> Layer {
    match layer {
        WritableLayer::User => Layer::User,
        WritableLayer::Host => Layer::Host,
        WritableLayer::Runtime => Layer::Runtime,
    }
}

fn resolve_target_path(dirs: &super::ConfigDirs, layer: WritableLayer) -> Option<PathBuf> {
    match layer {
        WritableLayer::User => dirs.config_dir.as_ref().map(|c| c.join("config.toml")),
        WritableLayer::Host => {
            let cfg = dirs.config_dir.as_ref()?;
            let host = dirs.hostname.as_deref().filter(|h| safe_hostname(h))?;
            Some(cfg.join("hosts").join(format!("{host}.toml")))
        }
        WritableLayer::Runtime => dirs.runtime_dir.as_ref().map(|r| r.join("runtime.toml")),
    }
}

fn check_not_symlink(path: &Path) -> Result<(), ConfigError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(ConfigError::Fs(FsError::Unsafe {
            path: path.to_path_buf(),
            op: FsOp::Stat,
            rule: FsUnsafeRule::SymlinkOrMagicLink,
        })),
        Ok(_) | Err(_) => Ok(()),
    }
}

fn parse_file_mode(mode_str: &str) -> u32 {
    if mode_str == "0644" { 0o644 } else { 0o600 }
}

pub(super) fn file_location(
    layer: Layer,
    path: &Path,
    line: Option<u32>,
    col: Option<u32>,
) -> Location {
    Location {
        layer,
        source: path.display().to_string(),
        line,
        col,
    }
}

fn parse_all_edits(
    store: &Store,
    target_layer: Layer,
    target_path: &Path,
    edits: &[Edit<'_>],
) -> Result<Vec<(KeyPath, Option<toml_edit::Value>)>, ConfigError> {
    let loc = file_location(target_layer, target_path, None, None);
    let mut parsed = Vec::with_capacity(edits.len());
    for edit in edits {
        let safe_key = redact_key_path(
            edit.key,
            &store.sensitive_ns,
            &store.sensitive_keys,
            &store.known_keys,
        );
        let op = match edit.op {
            EditOp::Set(raw) => {
                let meta = store.metas.get(edit.key);
                Some(parse_edit_value(raw, meta, &loc, &safe_key)?)
            }
            EditOp::Unset => None,
        };
        parsed.push((edit.key.clone(), op));
    }
    Ok(parsed)
}

fn open_or_create_user_dir<F: FsOps>(fs: &F, parent: &Path) -> Result<Dir, ConfigError> {
    if parent.exists() {
        Ok(Dir::open_user(fs, parent)?)
    } else {
        Ok(Dir::create_user(fs, parent, ModeSpec::Exact(0o700))?)
    }
}

/// Returns `Ok(Some(true))` if a CAS mismatch is already visible on disk before writing a backup.
fn precheck_target<F: FsOps>(
    fs: &F,
    dir: &Dir,
    name_c: &CString,
    target_path: &Path,
    expect: &Expect,
) -> Result<Option<bool>, ConfigError> {
    let stat = fs
        .fstatat_nofollow(dir.as_fd(), name_c)
        .map_err(|source| ConfigError::Io {
            path: target_path.to_path_buf(),
            op: "fstatat",
            source,
            backtrace: DevBacktrace::capture(),
        })?;
    if let Some(st) = &stat
        && (st.st_mode & 0o170_000) == 0o120_000
    {
        return Err(ConfigError::Fs(FsError::Unsafe {
            path: target_path.to_path_buf(),
            op: FsOp::Stat,
            rule: FsUnsafeRule::SymlinkOrMagicLink,
        }));
    }
    match (expect, stat) {
        (Expect::Absent, Some(_)) | (Expect::Fingerprint(_), None) => Ok(Some(true)),
        (Expect::Fingerprint(expected_fp), Some(st)) => {
            let mtime_ns = i128::from(st.st_mtime) * 1_000_000_000 + i128::from(st.st_mtime_nsec);
            let same_meta = st.st_dev == expected_fp.dev
                && st.st_ino == expected_fp.ino
                && u64::try_from(st.st_size).unwrap_or(0) == expected_fp.size
                && mtime_ns == expected_fp.mtime_ns;
            Ok(Some(!same_meta))
        }
        (Expect::Absent, None) | (Expect::Any, _) => Ok(Some(false)),
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_cas_conflict(
    store: &Store,
    target_path: &Path,
    max_file_bytes: u64,
    base_bytes: Option<&[u8]>,
    edits: &[Edit<'_>],
    conflict: ConflictPolicy,
    max_retries: usize,
    disjoint_retries: &mut usize,
    same_key_retries: &mut usize,
    reapplied: &mut bool,
    overwrote_same_key: &mut bool,
) -> Result<(Option<Vec<u8>>, Expect), ConfigError> {
    let (disk_bytes, disk_fp) = read_disk_with_fingerprint(target_path, max_file_bytes)?;
    // Refuse if the concurrent writer introduced a newer-than-binary namespace.
    if let Some(bytes) = disk_bytes.as_deref() {
        check_newer_version_in_bytes(store, bytes)?;
    }
    let same_key = targeted_keys_changed(base_bytes, disk_bytes.as_deref(), edits);
    if !same_key {
        if *disjoint_retries >= MAX_DISJOINT_RETRIES {
            return Err(ConfigError::Conflict {
                path: target_path.to_path_buf(),
            });
        }
        *disjoint_retries += 1;
        *reapplied = true;
    } else {
        match conflict {
            ConflictPolicy::Report => {
                return Err(ConfigError::Conflict {
                    path: target_path.to_path_buf(),
                });
            }
            ConflictPolicy::Reapply => {
                if *same_key_retries >= max_retries {
                    return Err(ConfigError::Conflict {
                        path: target_path.to_path_buf(),
                    });
                }
                *same_key_retries += 1;
                *reapplied = true;
                *overwrote_same_key = true;
            }
        }
    }
    let next_expect = disk_fp.map_or(Expect::Absent, Expect::Fingerprint);
    Ok((disk_bytes, next_expect))
}

fn read_disk_with_fingerprint(
    path: &Path,
    cap: u64,
) -> Result<(Option<Vec<u8>>, Option<Fingerprint>), ConfigError> {
    check_not_symlink(path)?;
    let file = match open_nonblocking(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((None, None)),
        Err(source) => {
            return Err(ConfigError::Io {
                path: path.to_path_buf(),
                op: "open",
                source,
                backtrace: DevBacktrace::capture(),
            });
        }
    };
    let stat = RealFs
        .fstat(file.as_fd())
        .map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            op: "fstat",
            source,
            backtrace: DevBacktrace::capture(),
        })?;
    let mut bytes = Vec::new();
    file.take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            op: "read",
            source,
            backtrace: DevBacktrace::capture(),
        })?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > cap {
        return Err(ConfigError::Io {
            path: path.to_path_buf(),
            op: "read",
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("file exceeds max_file_bytes cap ({cap} bytes)"),
            ),
            backtrace: DevBacktrace::capture(),
        });
    }
    let fp = fingerprint(&stat, &bytes);
    Ok((Some(bytes), Some(fp)))
}

fn refresh_store<F: FsOps>(
    store: &mut Store,
    fs: &F,
    target_path: &Path,
    committed_fp: Option<Fingerprint>,
) -> Result<(), ConfigError> {
    let Some(dirs) = store.dirs.clone() else {
        return Ok(());
    };
    let opts = OpenOptions::user(store.app, dirs);
    let (mut fresh, _) = Store::open_with(fs, &opts, &store.registry)?;
    if let Some(fp) = committed_fp
        && let Some(lf) = fresh
            .files
            .iter_mut()
            .find(|f| f.path == target_path && f.writable)
    {
        lf.fingerprint = Some(fp);
    }
    *store = fresh;
    Ok(())
}
