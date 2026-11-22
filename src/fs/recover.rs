//! Recovery and guarded removal: [`staged_files`], [`discard_staged`], [`remove`],
//! [`read_back`] and [`fsync_dir`], plus the shared expectation check and directory lock.

use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use rustix::fs::{FileType, FlockOperation, Mode, OFlags};

use super::dir::{BENEATH, DIR_FLAGS, Dir, check_name, join};
use super::error::{FsError, FsOp, FsUnsafeRule, map_io};
use super::ops::{FsOps, Stat};
use super::writer::{
    Expect, Fingerprint, OwnerSpec, STAGE_SUFFIX, TxId, fingerprint, sha256, tx_stage_name,
};

/// Largest file [`read_back`] and fingerprint checks read (64 MiB).
pub(crate) const MAX_CHECK_BYTES: u64 = 64 * 1024 * 1024;

/// Exclusive `flock` on a fresh descriptor of a directory for the lifetime of the guard;
/// unlocked (logged on failure) on drop.
///
/// The descriptor is opened anew (`openat2(dir, ".")`), so the lock belongs to an open file
/// description of its own: two guards for one [`Dir`] (two threads committing through it)
/// exclude each other, and one guard's unlock never releases another's lock. Each attempt is
/// `LOCK_EX | LOCK_NB`, retried per [`Dir::lock_policy`]; a failed attempt changes nothing, so
/// the retry is idempotent (E15). A holder that never lets go yields [`FsError::Lock`] instead
/// of a wait without end (any user who can open the directory can `flock` it).
pub(crate) struct DirLock<'a, F: FsOps> {
    fs: &'a F,
    dir: &'a Dir,
    fd: OwnedFd,
}

impl<'a, F: FsOps> DirLock<'a, F> {
    /// Take the exclusive lock on `dir`, or fail with [`FsError::Lock`] once the policy's
    /// attempts are used up.
    pub(crate) fn acquire(fs: &'a F, dir: &'a Dir) -> Result<Self, FsError> {
        let lock_error = |source| FsError::Lock {
            path: dir.path().to_path_buf(),
            op: FsOp::Lock,
            source,
        };
        let fd = fs
            .openat2(dir.as_fd(), c".", DIR_FLAGS, Mode::empty(), BENEATH)
            .map_err(|e| map_io(dir.path().to_path_buf(), FsOp::Lock, e))?;
        let policy = dir.lock_policy();
        let attempts = policy.attempts().max(1);
        let mut attempt = 1;
        loop {
            match fs.flock(fd.as_fd(), FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return Ok(Self { fs, dir, fd }),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock && attempt < attempts => {
                    tracing::debug!(path = %dir.path().display(), attempt, "fs.lock_busy");
                    std::thread::sleep(policy.backoff());
                    attempt += 1;
                }
                Err(error) => {
                    tracing::warn!(path = %dir.path().display(), attempt, %error, "fs.lock_failed");
                    return Err(lock_error(error));
                }
            }
        }
    }
}

impl<F: FsOps> Drop for DirLock<'_, F> {
    fn drop(&mut self) {
        if let Err(error) = self.fs.flock(self.fd.as_fd(), FlockOperation::Unlock) {
            tracing::warn!(path = %self.dir.path().display(), %error, "fs.unlock_failed");
        }
    }
}

/// Open `name` in `dir` read-only without following symlinks (non-blocking, so a FIFO cannot
/// stall the caller).
fn open_read<F: FsOps>(fs: &F, dir: &Dir, name: &CStr, op: FsOp) -> Result<OwnedFd, FsError> {
    fs.openat2(
        dir.as_fd(),
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        BENEATH,
    )
    .map_err(|e| map_io(join(dir, name), op, e))
}

/// Fingerprint of `name` as it is on disk now.
fn current_fingerprint<F: FsOps>(fs: &F, dir: &Dir, name: &CStr) -> Result<Fingerprint, FsError> {
    let path = join(dir, name);
    let fd = open_read(fs, dir, name, FsOp::Read)?;
    let stat = fs
        .fstat(fd.as_fd())
        .map_err(|e| map_io(path.clone(), FsOp::Stat, e))?;
    let mut bytes = Vec::new();
    fs.read_to_end(fd.as_fd(), &mut bytes, MAX_CHECK_BYTES)
        .map_err(|e| map_io(path, FsOp::Read, e))?;
    Ok(fingerprint(&stat, &bytes))
}

/// Check `expect` against `name` in `dir` (no symlink follow); symlinks and non-regular files
/// are refused whatever `expect` says. Returns the target's `stat`, if it exists.
pub(crate) fn check_expect<F: FsOps>(
    fs: &F,
    dir: &Dir,
    name: &CStr,
    expect: &Expect,
    op: FsOp,
) -> Result<Option<Stat>, FsError> {
    let path = join(dir, name);
    let stat = fs
        .fstatat_nofollow(dir.as_fd(), name)
        .map_err(|e| map_io(path.clone(), FsOp::Stat, e))?;
    if let Some(found) = &stat {
        refuse_non_regular(found, &path, op)?;
    }
    match (expect, &stat) {
        (Expect::Any, _) | (Expect::Absent, None) => Ok(stat),
        (Expect::Absent, Some(_)) => Err(FsError::Exists { path, op }),
        (Expect::Fingerprint(expected), None) => Err(FsError::Conflict {
            path,
            op,
            expected: Box::new(expected.clone()),
            actual: None,
        }),
        (Expect::Fingerprint(expected), Some(_)) => {
            let actual = current_fingerprint(fs, dir, name)?;
            if actual == *expected {
                Ok(stat)
            } else {
                tracing::debug!(path = %path.display(), "fs.cas_mismatch");
                Err(FsError::Conflict {
                    path,
                    op,
                    expected: Box::new(expected.clone()),
                    actual: Some(Box::new(actual)),
                })
            }
        }
    }
}

/// Refuse a symlink or a non-regular file.
fn refuse_non_regular(stat: &Stat, path: &Path, op: FsOp) -> Result<(), FsError> {
    let rule = match FileType::from_raw_mode(stat.st_mode) {
        FileType::RegularFile => return Ok(()),
        FileType::Symlink => FsUnsafeRule::SymlinkOrMagicLink,
        _ => FsUnsafeRule::NotRegularFile,
    };
    Err(FsError::Unsafe {
        path: path.to_path_buf(),
        op,
        rule,
    })
}

/// The `.stage` files of transaction `tx` in `dir`, as `(target name, stage name)` pairs,
/// sorted by stage name.
///
/// ```no_run
/// use ouro_config::fs::{Dir, RealFs, TxId, staged_files};
/// let dir = Dir::open_user(&RealFs, std::path::Path::new("/tmp"))?;
/// for (target, stage) in staged_files(&RealFs, &dir, &TxId::new("tx1")?)? {
///     println!("{target:?} <- {stage:?}");
/// }
/// # Ok::<(), ouro_config::fs::FsError>(())
/// ```
pub fn staged_files<F: FsOps>(
    fs: &F,
    dir: &Dir,
    tx: &TxId,
) -> Result<Vec<(CString, CString)>, FsError> {
    let mut entries = Vec::new();
    fs.read_dir_names(dir.as_fd(), &mut entries)
        .map_err(|e| map_io(dir.path().to_path_buf(), FsOp::ReadDir, e))?;
    let mut suffix = b".ouro-".to_vec();
    suffix.extend_from_slice(tx.as_str().as_bytes());
    suffix.extend_from_slice(STAGE_SUFFIX);
    let mut found: Vec<(CString, CString)> = entries
        .into_iter()
        .filter_map(|entry| {
            let target = entry
                .to_bytes()
                .strip_prefix(b".")?
                .strip_suffix(suffix.as_slice())?;
            if target.is_empty() {
                return None;
            }
            Some((CString::new(target).ok()?, entry))
        })
        .collect();
    found.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(found)
}

/// Recovery cleanup (CORE-009 B1/R5-8): unlink exactly `.<name>.ouro-<tx>.stage` in `dir`
/// after `fstatat(AT_SYMLINK_NOFOLLOW)` shows a regular file with `nlink == 1` owned as
/// `expected_owner` says ([`OwnerSpec::Preserve`]: the effective uid), then `fsync` the
/// directory. Runs under the directory lock (see [`super::LockPolicy`]).
///
/// ```no_run
/// use ouro_config::fs::{Dir, OwnerSpec, RealFs, TxId, discard_staged};
/// let dir = Dir::open_user(&RealFs, std::path::Path::new("/tmp"))?;
/// discard_staged(&RealFs, &dir, &TxId::new("tx1")?, c"a.toml", OwnerSpec::Preserve)?;
/// # Ok::<(), ouro_config::fs::FsError>(())
/// ```
pub fn discard_staged<F: FsOps>(
    fs: &F,
    dir: &Dir,
    tx: &TxId,
    name: &CStr,
    expected_owner: OwnerSpec,
) -> Result<(), FsError> {
    check_name(dir, name, FsOp::Unlink)?;
    let stage = tx_stage_name(name, tx);
    let path = join(dir, &stage);
    let refuse = |rule| FsError::Unsafe {
        path: path.clone(),
        op: FsOp::Unlink,
        rule,
    };
    let _lock = DirLock::acquire(fs, dir)?;
    let stat = fs
        .fstatat_nofollow(dir.as_fd(), &stage)
        .map_err(|e| map_io(path.clone(), FsOp::Stat, e))?
        .ok_or_else(|| FsError::NotFound {
            path: path.clone(),
            op: FsOp::Unlink,
        })?;
    refuse_non_regular(&stat, &path, FsOp::Unlink)?;
    if stat.st_nlink != 1 {
        return Err(refuse(FsUnsafeRule::HardLinked));
    }
    let owner_ok = match expected_owner {
        OwnerSpec::Exact { uid, gid } => stat.st_uid == uid && stat.st_gid == gid,
        OwnerSpec::Preserve => stat.st_uid == rustix::process::geteuid().as_raw(),
    };
    if !owner_ok {
        return Err(refuse(FsUnsafeRule::OwnerMismatch));
    }
    fs.unlinkat(dir.as_fd(), &stage)
        .map_err(|e| map_io(path.clone(), FsOp::Unlink, e))?;
    tracing::info!(path = %path.display(), "fs.stage_discarded");
    fsync_dir(fs, dir)
}

/// Guarded removal (CORE-009 `Op::Remove`): under the directory lock (see
/// [`super::LockPolicy`]), check `name` with
/// `fstatat(AT_SYMLINK_NOFOLLOW)` against `expect` (symlinks refused), unlink, `fsync` the
/// directory. With [`Expect::Absent`] an absent target is success and a present one `Exists`;
/// with [`Expect::Any`] an absent target is `NotFound`.
///
/// ```no_run
/// use ouro_config::fs::{Dir, Expect, RealFs, remove};
/// let dir = Dir::open_user(&RealFs, std::path::Path::new("/tmp"))?;
/// remove(&RealFs, &dir, c"old.toml", &Expect::Any)?;
/// # Ok::<(), ouro_config::fs::FsError>(())
/// ```
pub fn remove<F: FsOps>(fs: &F, dir: &Dir, name: &CStr, expect: &Expect) -> Result<(), FsError> {
    check_name(dir, name, FsOp::Unlink)?;
    let path = join(dir, name);
    let _lock = DirLock::acquire(fs, dir)?;
    if check_expect(fs, dir, name, expect, FsOp::Unlink)?.is_none() {
        return if *expect == Expect::Absent {
            Ok(())
        } else {
            Err(FsError::NotFound {
                path,
                op: FsOp::Unlink,
            })
        };
    }
    fs.unlinkat(dir.as_fd(), name)
        .map_err(|e| map_io(path.clone(), FsOp::Unlink, e))?;
    tracing::info!(path = %path.display(), "fs.removed");
    fsync_dir(fs, dir)
}

/// Re-open `name` through `dir` with a fresh descriptor and compare its SHA-256 with `digest`.
///
/// ```no_run
/// use ouro_config::fs::{Dir, RealFs, read_back};
/// let dir = Dir::open_user(&RealFs, std::path::Path::new("/tmp"))?;
/// read_back(&RealFs, &dir, c"a.toml", &[0; 32])?;
/// # Ok::<(), ouro_config::fs::FsError>(())
/// ```
pub fn read_back<F: FsOps>(
    fs: &F,
    dir: &Dir,
    name: &CStr,
    digest: &[u8; 32],
) -> Result<(), FsError> {
    let path = join(dir, name);
    let fd = open_read(fs, dir, name, FsOp::ReadBack)?;
    let mut bytes = Vec::new();
    fs.read_to_end(fd.as_fd(), &mut bytes, MAX_CHECK_BYTES)
        .map_err(|e| map_io(path.clone(), FsOp::ReadBack, e))?;
    let actual = sha256(&bytes);
    if actual == *digest {
        Ok(())
    } else {
        tracing::error!(path = %path.display(), "fs.read_back_mismatch");
        Err(FsError::ReadBackMismatch {
            path,
            expected_digest: *digest,
            actual_digest: actual,
        })
    }
}

/// `fsync` the directory itself; errors surface as [`FsError`] with [`FsOp::FsyncDir`].
///
/// ```
/// use ouro_config::fs::{Dir, RealFs, fsync_dir};
/// let dir = Dir::open_user(&RealFs, &std::env::temp_dir())?;
/// fsync_dir(&RealFs, &dir)?;
/// # Ok::<(), ouro_config::fs::FsError>(())
/// ```
pub fn fsync_dir<F: FsOps>(fs: &F, dir: &Dir) -> Result<(), FsError> {
    fs.fsync(dir.as_fd())
        .map_err(|e| map_io(dir.path().to_path_buf(), FsOp::FsyncDir, e))
}
