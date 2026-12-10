//! Automatic `<file>.bak-<unix>` backups and oldest-first pruning for [`crate::Store::apply`]
//! (owner rule D5, CORE-003 `config.write_backups` / `config.backup_keep`).

use std::ffi::{CString, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::DevBacktrace;
use crate::error::ConfigError;
use crate::fs::{Dir, Expect, FsError, FsOps, ModeSpec, WriteOpts, atomic_replace, remove};

/// Maximum number of monotonic timestamp bumps when multiple writes land in the same second.
const MAX_BACKUP_NAME_ATTEMPTS: u64 = 1024;

/// Write `<file>.bak-<unix>` (`0600`, `Expect::Absent`) byte-identical to `prior_bytes`.
///
/// If a backup with the current Unix second already exists (e.g. rapid consecutive writes),
/// uses `max(now, max_existing + 1)` so backup names stay strictly monotonic and never collide.
pub(crate) fn write_backup<F: FsOps>(
    fs: &F,
    dir: &Dir,
    target_path: &Path,
    file_name: &OsStr,
    prior_bytes: &[u8],
) -> Result<PathBuf, ConfigError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let existing = list_backups(fs, dir, target_path, file_name)?;
    let max_existing = existing.iter().map(|(ts, _)| *ts).max().unwrap_or(0);
    let mut ts = now.max(max_existing.saturating_add(1));

    let backup_opts = WriteOpts {
        mode: ModeSpec::Exact(0o600),
        ..WriteOpts::default()
    };
    let parent = target_path.parent().unwrap_or_else(|| Path::new("."));

    for _ in 0..MAX_BACKUP_NAME_ATTEMPTS {
        let mut bak_os = file_name.to_os_string();
        bak_os.push(format!(".bak-{ts}"));
        let bak_path = parent.join(&bak_os);
        let bak_c = CString::new(bak_os.as_bytes()).map_err(|_| ConfigError::InvalidKeyPath {
            raw: bak_path.display().to_string(),
        })?;
        match atomic_replace(fs, dir, &bak_c, prior_bytes, &backup_opts, &Expect::Absent) {
            Ok(_) => {
                tracing::debug!(path = %bak_path.display(), "config.write.backup_created");
                return Ok(bak_path);
            }
            Err(FsError::Exists { .. }) => {
                ts = ts.saturating_add(1);
            }
            Err(err) => return Err(ConfigError::Fs(err)),
        }
    }
    Err(ConfigError::Conflict {
        path: target_path.to_path_buf(),
    })
}

/// Prune `<file>.bak-<unix>` backups in `dir`, keeping the newest `keep` entries and removing
/// the oldest ones.
pub(crate) fn prune_backups<F: FsOps>(
    fs: &F,
    dir: &Dir,
    target_path: &Path,
    file_name: &OsStr,
    keep: usize,
) -> Result<(), ConfigError> {
    let mut backups = list_backups(fs, dir, target_path, file_name)?;
    if backups.len() <= keep {
        return Ok(());
    }
    backups.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let to_remove = backups.len().saturating_sub(keep);
    for (_, name_c) in backups.into_iter().take(to_remove) {
        match remove(fs, dir, &name_c, &Expect::Any) {
            Ok(()) | Err(FsError::NotFound { .. }) => {}
            Err(err) => return Err(ConfigError::Fs(err)),
        }
    }
    Ok(())
}

/// List all `<file_name>.bak-<u64>` entries in `dir` as `(timestamp, CString)`.
fn list_backups<F: FsOps>(
    fs: &F,
    dir: &Dir,
    target_path: &Path,
    file_name: &OsStr,
) -> Result<Vec<(u64, CString)>, ConfigError> {
    let mut names = Vec::new();
    fs.read_dir_names(dir.as_fd(), &mut names)
        .map_err(|source| ConfigError::Io {
            path: target_path.to_path_buf(),
            op: "readdir",
            source,
            backtrace: DevBacktrace::capture(),
        })?;
    let mut prefix = file_name.as_bytes().to_vec();
    prefix.extend_from_slice(b".bak-");

    let mut out = Vec::new();
    for entry in names {
        let bytes = entry.as_bytes();
        if let Some(rest) = bytes.strip_prefix(prefix.as_slice())
            && !rest.is_empty()
            && rest.iter().all(u8::is_ascii_digit)
            && let Ok(ts_str) = std::str::from_utf8(rest)
            && let Ok(ts) = ts_str.parse::<u64>()
        {
            out.push((ts, entry));
        }
    }
    Ok(out)
}
