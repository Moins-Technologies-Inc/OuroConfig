//! Temp and stage file names, and the stray sweep of [`super::StageTag::Random`] temps.

use std::ffi::{CStr, CString};
use std::os::fd::AsFd;
use std::time::{SystemTime, UNIX_EPOCH};

use rustix::fs::{FlockOperation, Mode, OFlags};

use super::dir::{BENEATH, Dir, join};
use super::error::{FsError, FsOp, map_io};
use super::lock::DirLock;
use super::ops::{FsOps, Stat};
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
    Ok(temp_name_with(name, suffix.as_bytes(), b".tmp"))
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

/// Remove `.<x>.ouro-<16 hex>.tmp` strays owned by us, older than one hour and held by no
/// live [`super::Staged`]. Best effort, under the directory's lock (one attempt; a busy lock
/// skips the sweep): every failure is logged. `.stage` files are never touched (review B-m1).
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
    let euid = rustix::process::geteuid().as_raw();
    for entry in entries.iter().filter(|e| is_random_temp(e.to_bytes())) {
        match fs.fstatat_nofollow(dir.as_fd(), entry) {
            Ok(Some(stat))
                if is_regular(&stat)
                    && stat.st_uid == euid
                    && u64::try_from(stat.st_mtime).unwrap_or(u64::MAX) < cutoff =>
            {
                if temp_is_live(fs, dir, entry, &stat) {
                    tracing::debug!(path = %join(dir, entry).display(), "fs.stray_live");
                    continue;
                }
                tracing::info!(path = %join(dir, entry).display(), "fs.stray_removed");
                unlink_logged(fs, dir, entry);
            }
            Ok(_) => {}
            Err(error) => {
                tracing::warn!(path = %join(dir, entry).display(), %error, "fs.stray_stat_failed");
            }
        }
    }
}

/// Whether a [`super::Staged`] still holds the temp `name` (its shared `flock`). Anything
/// that cannot be checked counts as live, so a doubt never removes a file.
fn temp_is_live<F: FsOps>(fs: &F, dir: &Dir, name: &CStr, seen: &Stat) -> bool {
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let Ok(fd) = fs.openat2(dir.as_fd(), name, flags, Mode::empty(), BENEATH) else {
        return true;
    };
    match fs.fstat(fd.as_fd()) {
        Ok(now) if (now.st_dev, now.st_ino) == (seen.st_dev, seen.st_ino) => {}
        _ => return true,
    }
    // Closing `fd` releases this probe's lock. Only the `Staged` that created a temp ever
    // locks it, so once the probe got the lock no live holder can appear before the unlink.
    fs.flock(fd.as_fd(), FlockOperation::NonBlockingLockExclusive)
        .is_err()
}

/// `.<x>.ouro-<16 lowercase hex>.tmp` with a non-empty `<x>`.
fn is_random_temp(name: &[u8]) -> bool {
    let Some(rest) = name.strip_prefix(b".") else {
        return false;
    };
    let Some(rest) = rest.strip_suffix(b".tmp") else {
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
