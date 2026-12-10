//! `edit` subcommand: invoke `$VISUAL`/`$EDITOR` on a private `0600` temp copy and validate
//! before atomic replacement (CORE-003 Slice 6).

use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, OpenOptions as FsOpenOptions};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::{CliError, ExitCode, RunContext};
use crate::DevBacktrace;
use crate::builtin::ConfigSection;
use crate::error::ConfigError;
use crate::fs::{
    Dir, Expect, FsError, ModeSpec, RealFs, WriteOpts, atomic_replace, fingerprint,
    read_regular_nofollow_at,
};
use crate::key::Layer;
use crate::section::Registry;
use crate::store::apply_validate::{check_newer_version_in_bytes, validate_edited_file};
use crate::store::backup::{prune_backups, write_backup};
use crate::store::dirs::safe_hostname;
use crate::store::{OpenOptions, Store, WritableLayer};

static EDIT_SEQ: AtomicU64 = AtomicU64::new(0);

/// RAII cleanup guard for the private `0600` edit temp file.
struct TempGuard {
    path: PathBuf,
    name_c: CString,
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub(super) fn cmd_edit(
    layer: WritableLayer,
    registry: &Registry,
    ctx: &RunContext<'_>,
    out: &mut dyn Write,
) -> Result<ExitCode, CliError> {
    let editor_raw = ctx.editor.as_deref().ok_or(CliError::MissingEditor)?;
    let (program, args) = split_editor_command(editor_raw)?;

    let opts = OpenOptions::user(ctx.app, ctx.dirs.clone());
    let (store, _warnings) = Store::open(&opts, registry)?;

    let cfg_sec = store.get::<ConfigSection>()?;
    let strict = *cfg_sec.strict();
    let max_file_bytes = u64::from(*cfg_sec.max_file_bytes());
    let keep_backups = *cfg_sec.write_backups();
    let backup_keep = usize::from(*cfg_sec.backup_keep());
    let file_mode = if cfg_sec.new_file_mode() == "0644" {
        0o644
    } else {
        0o600
    };

    let target_path = resolve_target_path(ctx, layer)?;
    let target_layer = match layer {
        WritableLayer::User => Layer::User,
        WritableLayer::Host => Layer::Host,
        WritableLayer::Runtime => Layer::Runtime,
    };

    let (Some(parent), Some(file_name)) = (target_path.parent(), target_path.file_name()) else {
        return Err(CliError::Config(ConfigError::NoWritableDir { layer }));
    };

    let dir = Dir::create_user(&RealFs, parent, ModeSpec::Exact(0o700))?;
    let file_c = CString::new(file_name.as_bytes()).map_err(|_| ConfigError::InvalidKeyPath {
        raw: target_path.display().to_string(),
    })?;

    // Check existing file state via dir-relative fstatat_nofollow + O_NOFOLLOW|O_NONBLOCK read.
    let (prior_bytes, expect) =
        match read_regular_nofollow_at(dir.as_fd(), &file_c, &target_path, max_file_bytes)
            .map_err(ConfigError::Fs)?
        {
            None => (Vec::new(), Expect::Absent),
            Some((stat, bytes)) => {
                check_newer_version_in_bytes(&store, &bytes)?;
                let fp = fingerprint(&stat, &bytes);
                (bytes, Expect::Fingerprint(fp))
            }
        };

    // Create private 0600 temp file inside `parent` using a watcher-ignored `.ouro-*.tmp` name.
    let temp_guard = create_private_temp(parent, file_name, &prior_bytes)?;

    let status = ProcessCommand::new(&program)
        .args(&args)
        .arg(&temp_guard.path)
        .status()
        .map_err(|_| CliError::EditorFailed { status: None })?;
    if !status.success() {
        return Err(CliError::EditorFailed {
            status: status.code(),
        });
    }

    let edited_bytes = match read_regular_nofollow_at(
        dir.as_fd(),
        &temp_guard.name_c,
        &temp_guard.path,
        max_file_bytes,
    )
    .map_err(ConfigError::Fs)?
    {
        Some((_stat, bytes)) => bytes,
        None => {
            return Err(CliError::Config(ConfigError::Io {
                path: temp_guard.path.clone(),
                op: "read",
                source: std::io::Error::from(std::io::ErrorKind::NotFound),
                backtrace: DevBacktrace::capture(),
            }));
        }
    };

    if edited_bytes == prior_bytes && matches!(expect, Expect::Fingerprint(_)) {
        writeln!(out, "unchanged")?;
        return Ok(ExitCode::OK);
    }

    // Validate edited bytes BEFORE committing (syntax, newer-version, typed decode & validate).
    check_newer_version_in_bytes(&store, &edited_bytes)?;
    validate_edited_file(&store, target_layer, &target_path, &edited_bytes, strict)?;

    let backed_up = if keep_backups && !prior_bytes.is_empty() {
        let _ = write_backup(&RealFs, &dir, &target_path, file_name, &prior_bytes)?;
        true
    } else {
        false
    };

    let write_opts = WriteOpts {
        mode: ModeSpec::Exact(file_mode),
        ..WriteOpts::default()
    };
    atomic_replace(&RealFs, &dir, &file_c, &edited_bytes, &write_opts, &expect).map_err(|err| {
        match err {
            FsError::Conflict { .. } | FsError::Exists { .. } => ConfigError::Conflict {
                path: target_path.clone(),
            },
            other => ConfigError::Fs(other),
        }
    })?;

    if backed_up {
        prune_backups(&RealFs, &dir, &target_path, file_name, backup_keep)?;
    }

    writeln!(out, "saved {}", target_path.display())?;
    Ok(ExitCode::OK)
}

fn resolve_target_path(ctx: &RunContext<'_>, layer: WritableLayer) -> Result<PathBuf, ConfigError> {
    match layer {
        WritableLayer::User => ctx
            .dirs
            .config_dir
            .as_ref()
            .map(|d| d.join("config.toml"))
            .ok_or(ConfigError::NoWritableDir { layer }),
        WritableLayer::Host => {
            let cfg = ctx
                .dirs
                .config_dir
                .as_ref()
                .ok_or(ConfigError::NoWritableDir { layer })?;
            let host = ctx
                .dirs
                .hostname
                .as_deref()
                .filter(|h| safe_hostname(h))
                .ok_or(ConfigError::NoWritableDir { layer })?;
            Ok(cfg.join("hosts").join(format!("{host}.toml")))
        }
        WritableLayer::Runtime => ctx
            .dirs
            .runtime_dir
            .as_ref()
            .map(|d| d.join("runtime.toml"))
            .ok_or(ConfigError::NoWritableDir { layer }),
    }
}

fn create_private_temp(
    parent: &Path,
    file_name: &OsStr,
    contents: &[u8],
) -> Result<TempGuard, ConfigError> {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base_name = file_name.to_string_lossy();

    for attempt in 0..64_u64 {
        let seq = EDIT_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = format!(".{base_name}.ouro-edit-{pid}-{nanos:x}-{seq:x}-{attempt}.tmp");
        let name_c = CString::new(name.as_bytes())
            .map_err(|_| ConfigError::InvalidKeyPath { raw: name.clone() })?;
        let path = parent.join(&name);
        match FsOpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(mut file) => {
                // Guard immediately so any chmod/write/fsync error removes the temp file.
                let guard = TempGuard { path, name_c };
                // Enforce exact 0600 regardless of process umask.
                file.set_permissions(fs::Permissions::from_mode(0o600))
                    .map_err(|source| ConfigError::Io {
                        path: guard.path.clone(),
                        op: "chmod",
                        source,
                        backtrace: DevBacktrace::capture(),
                    })?;
                file.write_all(contents).map_err(|source| ConfigError::Io {
                    path: guard.path.clone(),
                    op: "write",
                    source,
                    backtrace: DevBacktrace::capture(),
                })?;
                file.sync_all().map_err(|source| ConfigError::Io {
                    path: guard.path.clone(),
                    op: "fsync",
                    source,
                    backtrace: DevBacktrace::capture(),
                })?;
                return Ok(guard);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(ConfigError::Io {
                    path,
                    op: "create",
                    source,
                    backtrace: DevBacktrace::capture(),
                });
            }
        }
    }

    Err(ConfigError::Conflict {
        path: parent.to_path_buf(),
    })
}

fn split_editor_command(raw: &OsStr) -> Result<(OsString, Vec<OsString>), CliError> {
    if Path::new(raw).is_file() {
        return Ok((raw.to_os_string(), Vec::new()));
    }
    let Some(s) = raw.to_str() else {
        return Ok((raw.to_os_string(), Vec::new()));
    };
    let mut parts = s.split_whitespace();
    let Some(prog) = parts.next() else {
        return Err(CliError::MissingEditor);
    };
    let args = parts.map(OsString::from).collect();
    Ok((OsString::from(prog), args))
}
