//! Temp and stage file names, and the stray sweep of [`super::StageTag::Random`] temps.

use std::ffi::{CStr, CString};
use std::os::fd::{AsFd, OwnedFd};
use std::time::{SystemTime, UNIX_EPOCH};

use rustix::fs::{FlockOperation, Mode, OFlags};

use super::dir::{BENEATH, Dir, join};
use super::error::{FsError, FsOp, map_io};
use super::lock::DirLock;
use super::ops::FsOps;
use super::writer::{TxId, is_regular};

/// Random temps older than this are strays.
const STALE_AFTER_SECS: u64 = 3600;
/// Infix between the target name and the tag.
const TAG_INFIX: &[u8] = b".ouro-";
/// Suffix of transaction stage files.
pub(crate) const STAGE_SUFFIX: &[u8] = b".stage";

/// Unlink `name`, logging (never dropping) a failure.
pub(crate) fn unlink_logged<F: FsOps>(fs: &F, dir: &Dir, name: &CStr) {
    if let Err(error) = fs.unlinkat(dir.as_fd(), name) {
        tracing::warn!(path = %join(dir, name).display(), %error, "fs.temp_unlink_failed");
    }
}

/// `.<name>.ouro-<16 hex>.tmp` from 8 random bytes (`getrandom`).
pub(crate) fn random_temp_name(dir: &Dir, name: &CStr) -> Result<CString, FsError> {
    let mut raw = [0_u8; 8];
    rustix::rand::getrandom(&mut raw, rustix::rand::GetRandomFlags::empty())
        .map_err(|e| map_io(join(dir, name), FsOp::OpenTemp, e.into()))?;
    let mut suffix = String::with_capacity(16);
    for byte in raw {
        suffix.push_str(&format!("{byte:02x}"));
    }
    Ok(temp_name_with(name, suffix.as_bytes(), TEMP_SUFFIX))
}

/// `.<name>.ouro-<tx>.stage`.
pub(crate) fn tx_stage_name(name: &CStr, tx: &TxId) -> CString {
    temp_name_with(name, tx.as_str().as_bytes(), STAGE_SUFFIX)
}

/// `.<name>.ouro-<tag><suffix>`. Never contains NUL: every part comes from a `CStr` or ASCII.
fn temp_name_with(name: &CStr, tag: &[u8], suffix: &[u8]) -> CString {
    let mut bytes = Vec::with_capacity(name.to_bytes().len() + tag.len() + 16);
    bytes.push(b'.');
    bytes.extend_from_slice(name.to_bytes());
    bytes.extend_from_slice(TAG_INFIX);
    bytes.extend_from_slice(tag);
    bytes.extend_from_slice(suffix);
    CString::new(bytes).unwrap_or_default()
}

/// The live marker of a [`super::StageTag::Random`] temp (review B2-m2):
/// `.<name>.ouro-<tag>.live` beside the temp, empty, `0600`, owned by the writer, created
/// before the temp and removed after it, with a shared `flock` held for the whole life of the
/// [`super::Staged`].
///
/// Liveness is never read from a lock on the temp itself: after `fchmod` a temp often has the
/// target's mode (`0644`), so any local reader could lock a crash leftover and keep it
/// forever. Nobody but the writer (and root) can open the marker, and the directory written
/// into is not writable by others (User trust: review B2-m1; trusted directories: B-M3), so
/// nobody else can create, replace or hold one.
#[derive(Debug)]
pub(crate) struct LiveMarker {
    name: CString,
    _fd: OwnedFd,
}

impl LiveMarker {
    /// Create the marker of `temp_name` in `dir` (`O_CREAT | O_EXCL | O_NOFOLLOW`) and take
    /// its shared lock; a failure leaves no marker.
    pub(crate) fn create<F: FsOps>(fs: &F, dir: &Dir, temp_name: &CStr) -> Result<Self, FsError> {
        let name = marker_name(temp_name);
        let path = join(dir, &name);
        let fd = fs
            .openat2(
                dir.as_fd(),
                &name,
                PROBE_FLAGS | OFlags::CREATE | OFlags::EXCL,
                Mode::from_bits_truncate(MARKER_MODE),
                BENEATH,
            )
            .map_err(|e| map_io(path.clone(), FsOp::OpenTemp, e))?;
        if let Err(error) = fs.flock(fd.as_fd(), FlockOperation::NonBlockingLockShared) {
            drop(fd);
            unlink_logged(fs, dir, &name);
            return Err(map_io(path, FsOp::Lock, error));
        }
        Ok(Self { name, _fd: fd })
    }

    /// The marker's name in its directory.
    pub(crate) fn name(&self) -> &CStr {
        &self.name
    }

    /// Unlink the marker (logged on failure); its lock goes with the descriptor.
    pub(crate) fn remove<F: FsOps>(&self, fs: &F, dir: &Dir) {
        unlink_logged(fs, dir, &self.name);
    }
}

/// Mode of a live marker.
const MARKER_MODE: u32 = 0o600;
/// Suffix of random temps.
const TEMP_SUFFIX: &[u8] = b".tmp";
/// Suffix of their live markers.
const MARKER_SUFFIX: &[u8] = b".live";
/// Read-only probe open: never through a symlink, never blocking, never a controlling tty.
const PROBE_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY)
    .union(OFlags::CLOEXEC);

/// `.<name>.ouro-<tag>.live` for the temp `.<name>.ouro-<tag>.tmp`.
fn marker_name(temp_name: &CStr) -> CString {
    let bytes = temp_name.to_bytes();
    let stem = bytes.strip_suffix(TEMP_SUFFIX).unwrap_or(bytes);
    let mut name = stem.to_vec();
    name.extend_from_slice(MARKER_SUFFIX);
    CString::new(name).unwrap_or_default()
}

/// `.<name>.ouro-<tag>.tmp` for the marker `.<name>.ouro-<tag>.live`.
fn temp_of_marker(marker: &CStr) -> CString {
    let bytes = marker.to_bytes();
    let stem = bytes.strip_suffix(MARKER_SUFFIX).unwrap_or(bytes);
    let mut name = stem.to_vec();
    name.extend_from_slice(TEMP_SUFFIX);
    CString::new(name).unwrap_or_default()
}

/// Remove `.<x>.ouro-<16 hex>.tmp` strays owned by us, older than one hour and marked live by
/// no [`super::Staged`], with their markers, and old markers whose temp is gone. Best effort,
/// under the directory's lock (one attempt; a busy lock skips the sweep): every failure is
/// logged. `.stage` files are never touched (review B-m1, B2-m2).
pub(crate) fn remove_stale_temps<F: FsOps>(fs: &F, dir: &Dir) {
    let _lock = match DirLock::try_once(fs, dir) {
        Ok(lock) => lock,
        Err(error) => {
            tracing::warn!(path = %dir.path().display(), %error, "fs.stray_sweep_skipped");
            return;
        }
    };
    let mut entries = Vec::new();
    if let Err(error) = fs.read_dir_names(dir.as_fd(), &mut entries) {
        tracing::warn!(path = %dir.path().display(), %error, "fs.stray_scan_failed");
        return;
    }
    let cutoff = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
        .saturating_sub(STALE_AFTER_SECS);
    let euid = fs.geteuid();
    let stale = |name: &CStr| match fs.fstatat_nofollow(dir.as_fd(), name) {
        Ok(Some(stat)) => {
            is_regular(&stat)
                && stat.st_uid == euid
                && u64::try_from(stat.st_mtime).unwrap_or(u64::MAX) < cutoff
        }
        Ok(None) => false,
        Err(error) => {
            tracing::warn!(path = %join(dir, name).display(), %error, "fs.stray_stat_failed");
            false
        }
    };
    for entry in entries
        .iter()
        .filter(|e| is_tagged(e.to_bytes(), TEMP_SUFFIX))
    {
        if !stale(entry) {
            continue;
        }
        let marker = marker_name(entry);
        let Some(held) = marker_is_free(fs, dir, &marker, euid) else {
            tracing::debug!(path = %join(dir, entry).display(), "fs.stray_live");
            continue;
        };
        tracing::info!(path = %join(dir, entry).display(), "fs.stray_removed");
        unlink_logged(fs, dir, entry);
        if held.is_some() {
            unlink_logged(fs, dir, &marker);
        }
    }
    for entry in entries
        .iter()
        .filter(|e| is_tagged(e.to_bytes(), MARKER_SUFFIX))
    {
        let temp = temp_of_marker(entry);
        let temp_gone = matches!(fs.fstatat_nofollow(dir.as_fd(), &temp), Ok(None));
        if !temp_gone || !stale(entry) {
            continue;
        }
        if let Some(Some(_held)) = marker_is_free(fs, dir, entry, euid) {
            tracing::info!(path = %join(dir, entry).display(), "fs.stray_marker_removed");
            unlink_logged(fs, dir, entry);
        }
    }
}

/// Whether no live [`super::Staged`] holds the marker `name`: `Some(None)` when it does not
/// exist, `Some(Some(fd))` when it is an empty private regular file of ours with one link and
/// this probe got its exclusive lock (held until `fd` is dropped, after the unlinks), `None`
/// (live) otherwise. Anything that cannot be checked counts as live, so a doubt never
/// removes a file.
fn marker_is_free<F: FsOps>(fs: &F, dir: &Dir, name: &CStr, euid: u32) -> Option<Option<OwnedFd>> {
    let fd = match fs.openat2(dir.as_fd(), name, PROBE_FLAGS, Mode::empty(), BENEATH) {
        Ok(fd) => fd,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Some(None),
        Err(_) => return None,
    };
    let ours = fs.fstat(fd.as_fd()).is_ok_and(|stat| {
        is_regular(&stat)
            && stat.st_uid == euid
            && stat.st_nlink == 1
            && stat.st_size == 0
            && stat.st_mode & 0o077 == 0
    });
    let free = ours
        && fs
            .flock(fd.as_fd(), FlockOperation::NonBlockingLockExclusive)
            .is_ok();
    free.then_some(Some(fd))
}

/// `.<x>.ouro-<16 lowercase hex><suffix>` with a non-empty `<x>`.
fn is_tagged(name: &[u8], suffix: &[u8]) -> bool {
    let Some(rest) = name.strip_prefix(b".") else {
        return false;
    };
    let Some(rest) = rest.strip_suffix(suffix) else {
        return false;
    };
    let Some(split) = rest.len().checked_sub(16 + TAG_INFIX.len()) else {
        return false;
    };
    let (target, tagged) = rest.split_at(split);
    let Some(hex) = tagged.strip_prefix(TAG_INFIX) else {
        return false;
    };
    !target.is_empty()
        && hex
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}
