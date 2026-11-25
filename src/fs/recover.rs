//! Recovery and guarded removal: [`staged_files`], [`discard_staged`], [`remove`],
//! [`read_back`] and [`fsync_dir`], plus the shared expectation check and directory lock.

use std::ffi::{CStr, CString};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::fs::{FileType, Mode, OFlags};

use super::dir::{BENEATH, Dir, check_name, join};
use super::error::{FsError, FsOp, FsUnsafeRule, map_io};
use super::lock::DirLock;
use super::ops::{FsOps, Stat};
use super::temps::{STAGE_SUFFIX, tx_stage_name};
use super::writer::{Expect, Fingerprint, OwnerSpec, TxId, fingerprint, sha256};

/// Largest file [`read_back`] and fingerprint checks read (64 MiB).
pub(crate) const MAX_CHECK_BYTES: u64 = 64 * 1024 * 1024;

/// Open `name` in `dir` read-only without following symlinks (non-blocking, so a FIFO cannot
/// stall the caller; `O_NOCTTY`, so a terminal never becomes the controlling one, review
/// B-m7).
fn open_read<F: FsOps>(fs: &F, dir: &Dir, name: &CStr, op: FsOp) -> Result<OwnedFd, FsError> {
    fs.openat2(
        dir.as_fd(),
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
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
/// # fn config_dir() -> std::path::PathBuf { std::path::PathBuf::from("/") }
/// let dir = Dir::open_user(&RealFs, &config_dir())?; // a private directory of the caller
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
/// directory. Runs under the directory's lock (see [`super::LockPolicy`]); refused through a
/// [`super::DirTrust::Unchecked`] handle. A failure after the unlink (the directory `fsync`) is
/// [`FsError::CommittedUnverified`] with `durable: false` ([`FsError::is_committed`]); every
/// other error means nothing was unlinked (CORE-003 R75-5).
///
/// ```
/// use ouro_config::fs::{
///     Dir, OwnerSpec, RealFs, StageTag, TxId, WriteOpts, discard_staged, stage,
/// };
/// let tmp = tempfile::tempdir()?;
/// let dir = Dir::open_user(&RealFs, tmp.path())?;
/// let tx = TxId::new("tx1")?;
/// let staged = stage(
///     &RealFs,
///     &dir,
///     c"a.toml",
///     b"a = 1\n",
///     &WriteOpts::default(),
///     StageTag::Tx(tx.clone()),
/// )?;
/// drop(staged);
/// discard_staged(&RealFs, &dir, &tx, c"a.toml", OwnerSpec::Preserve)?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn discard_staged<F: FsOps>(
    fs: &F,
    dir: &Dir,
    tx: &TxId,
    name: &CStr,
    expected_owner: OwnerSpec,
) -> Result<(), FsError> {
    check_name(dir, name, FsOp::Unlink)?;
    dir.check_writable(fs, FsOp::Unlink)?;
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
        OwnerSpec::Preserve => stat.st_uid == fs.geteuid(),
    };
    if !owner_ok {
        return Err(refuse(FsUnsafeRule::OwnerMismatch));
    }
    fs.unlinkat(dir.as_fd(), &stage)
        .map_err(|e| map_io(path.clone(), FsOp::Unlink, e))?;
    tracing::info!(path = %path.display(), "fs.stage_discarded");
    fsync_dir_after_unlink(fs, dir, path)
}

/// Guarded removal (CORE-009 `Op::Remove`): under the directory's lock (see
/// [`super::LockPolicy`]; refused through a [`super::DirTrust::Unchecked`] handle), check
/// `name` with `fstatat(AT_SYMLINK_NOFOLLOW)` against `expect` (symlinks refused), unlink,
/// `fsync` the directory. With [`Expect::Absent`] an absent target is success and a present one
/// `Exists`; with [`Expect::Any`] an absent target is `NotFound`. A failure after the unlink
/// (the directory `fsync`) is [`FsError::CommittedUnverified`] with `durable: false`
/// ([`FsError::is_committed`]); every other error means nothing was unlinked (CORE-003 R75-5).
///
/// ```
/// use ouro_config::fs::{Dir, Expect, RealFs, remove};
/// let tmp = tempfile::tempdir()?;
/// std::fs::write(tmp.path().join("old.toml"), b"a = 1\n")?;
/// let dir = Dir::open_user(&RealFs, tmp.path())?;
/// remove(&RealFs, &dir, c"old.toml", &Expect::Any)?;
/// assert!(!tmp.path().join("old.toml").exists());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn remove<F: FsOps>(fs: &F, dir: &Dir, name: &CStr, expect: &Expect) -> Result<(), FsError> {
    check_name(dir, name, FsOp::Unlink)?;
    dir.check_writable(fs, FsOp::Unlink)?;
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
    fsync_dir_after_unlink(fs, dir, path)
}

/// `fsync` `dir` after a successful `unlinkat`, wrapping any failure as
/// [`FsError::CommittedUnverified`] with `durable: false` (CORE-003 R75-5).
fn fsync_dir_after_unlink<F: FsOps>(fs: &F, dir: &Dir, path: PathBuf) -> Result<(), FsError> {
    fsync_dir(fs, dir).map_err(|source| {
        tracing::error!(path = %path.display(), %source, "fs.unlink.dir_fsync_failed");
        FsError::CommittedUnverified {
            path,
            durable: false,
            source: Box::new(source),
        }
    })
}

/// Re-open `name` through `dir` with a fresh descriptor and compare its SHA-256 with `digest`.
///
/// ```no_run
/// use ouro_config::fs::{Dir, RealFs, read_back};
/// # fn config_dir() -> std::path::PathBuf { std::path::PathBuf::from("/") }
/// let dir = Dir::open_user(&RealFs, &config_dir())?; // a private directory of the caller
/// read_back(&RealFs, &dir, c"a.toml", &[0; 32])?;
/// # Ok::<(), ouro_config::fs::FsError>(())
/// ```
pub fn read_back<F: FsOps>(
    fs: &F,
    dir: &Dir,
    name: &CStr,
    digest: &[u8; 32],
) -> Result<(), FsError> {
    read_back_stat(fs, dir, name, digest).map(drop)
}

/// [`read_back`], returning the `fstat` of the descriptor that was read (the committed
/// fingerprint comes from it, review B-M2).
pub(crate) fn read_back_stat<F: FsOps>(
    fs: &F,
    dir: &Dir,
    name: &CStr,
    digest: &[u8; 32],
) -> Result<Stat, FsError> {
    let path = join(dir, name);
    let fd = open_read(fs, dir, name, FsOp::ReadBack)?;
    let stat = fs
        .fstat(fd.as_fd())
        .map_err(|e| map_io(path.clone(), FsOp::ReadBack, e))?;
    let mut bytes = Vec::new();
    fs.read_to_end(fd.as_fd(), &mut bytes, MAX_CHECK_BYTES)
        .map_err(|e| map_io(path.clone(), FsOp::ReadBack, e))?;
    let actual = sha256(&bytes);
    if actual == *digest {
        Ok(stat)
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
/// let config = tempfile::tempdir()?; // a private directory of the caller
/// let dir = Dir::open_user(&RealFs, config.path())?;
/// fsync_dir(&RealFs, &dir)?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn fsync_dir<F: FsOps>(fs: &F, dir: &Dir) -> Result<(), FsError> {
    fs.fsync(dir.as_fd())
        .map_err(|e| map_io(dir.path().to_path_buf(), FsOp::FsyncDir, e))
}
