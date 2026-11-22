//! Commit locks (review B-M1, B-m6): the bounded [`LockPolicy`], the [`LockDir`] of trusted
//! (privileged) writes, and the guard that every commit, removal and recovery holds.
//!
//! The lock is never the target directory itself: opening a directory read-only is enough to
//! `flock` it, so any local user could stall or split a privileged transaction. Instead:
//!
//! - User trust ([`super::Dir::open_user`], [`super::Dir::create_user`]): the directory's own
//!   lock file `.ouro.lock`, created `0600` by the user in a directory the user owns.
//! - Trusted writes ([`super::Dir::open_trusted`]): `<dev>-<ino>.lock` (the target directory's
//!   device and inode in hex) in a [`LockDir`] that only the trusted owner can write, created
//!   `0600`. Nobody else can open it, so nobody else can lock it.
//! - [`super::Dir::open_beneath`] handles are unchecked; writes through them are refused.
//!
//! Residual: the trusted owner (root in production) and, in User trust, the user's own
//! processes can still hold the lock; each holder only delays a commit up to the
//! [`LockPolicy`] bound, then the commit fails with [`FsError::Lock`] and nothing is written.
//! `flock` is advisory: writers that do not use this module are not excluded.

use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustix::fs::{FileType, FlockOperation, Mode, OFlags};

use super::dir::{BENEATH, Dir, DirKind, Root, WalkCreate, join, walk_trusted};
use super::error::{FsError, FsOp, FsUnsafeRule, map_io};
use super::ops::{FsOps, Stat};

/// Most attempts a [`LockPolicy`] may make.
pub(crate) const MAX_ATTEMPTS: u32 = 10_000;
/// Shortest pause between two attempts (no busy loop).
pub(crate) const MIN_BACKOFF: Duration = Duration::from_millis(1);
/// Longest pause between two attempts.
pub(crate) const MAX_BACKOFF: Duration = Duration::from_secs(1);
/// Longest total wait (attempts x backoff).
pub(crate) const MAX_TOTAL: Duration = Duration::from_secs(60);

/// Lock file of a User-trust directory (in that directory).
pub(crate) const USER_LOCK_NAME: &CStr = c".ouro.lock";

/// Root-relative lock directory of privileged writers in production ([`LockDir::system`]).
pub const SYSTEM_LOCK_DIR: &str = "run/ouro/fs-locks";

/// Mode of a created lock file.
const LOCK_FILE_MODE: u32 = 0o600;

/// Lock file open: created if missing, never through a symlink, never blocking on a FIFO,
/// never acquiring a controlling terminal.
const LOCK_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::CREATE)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY)
    .union(OFlags::CLOEXEC);

/// How long [`super::Staged::commit`], [`super::remove`] and [`super::discard_staged`] try to
/// take their lock before failing with [`FsError::Lock`].
///
/// Each attempt is a non-blocking `flock(LOCK_EX | LOCK_NB)`, which changes nothing when it
/// fails, so retrying it is idempotent (E15). The policy is bounded (review B-m6): 1 to
/// 10 000 attempts, 1 ms to 1 s apart, at most 60 s in total. Callers fill it from their own
/// TOML settings and get [`FsError::InvalidLockPolicy`] outside those bounds.
///
/// ```
/// use ouro_config::fs::LockPolicy;
/// let policy = LockPolicy::default();
/// assert_eq!((policy.attempts(), policy.backoff().as_millis()), (50, 20));
/// assert!(LockPolicy::new(u32::MAX, std::time::Duration::ZERO).is_err());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockPolicy {
    attempts: u32,
    backoff: Duration,
}

impl LockPolicy {
    /// A policy of `attempts` tries, `backoff` apart, or [`FsError::InvalidLockPolicy`] when
    /// it is outside the bounds above.
    pub fn new(attempts: u32, backoff: Duration) -> Result<Self, FsError> {
        let total = backoff.saturating_mul(attempts);
        let valid = (1..=MAX_ATTEMPTS).contains(&attempts)
            && (MIN_BACKOFF..=MAX_BACKOFF).contains(&backoff)
            && total <= MAX_TOTAL;
        if valid {
            Ok(Self { attempts, backoff })
        } else {
            Err(FsError::InvalidLockPolicy { attempts, backoff })
        }
    }

    /// Number of attempts (at least one).
    #[must_use]
    pub fn attempts(&self) -> u32 {
        self.attempts
    }

    /// Pause between two attempts.
    #[must_use]
    pub fn backoff(&self) -> Duration {
        self.backoff
    }
}

impl Default for LockPolicy {
    /// 50 attempts, 20 ms apart: about one second in total.
    fn default() -> Self {
        Self {
            attempts: 50,
            backoff: Duration::from_millis(20),
        }
    }
}

/// The directory holding the lock files of trusted (privileged) writes, owned by the trusted
/// owner and writable by nobody else (review B-M1).
///
/// [`LockDir::open`] walks `rel` one component at a time like [`super::Dir::open_trusted`]
/// and creates missing components (`0755`, the last `0700`), so a lock file inside can only
/// be created and opened by the trusted owner (or root). Cloning shares the descriptor.
///
/// ```no_run
/// use ouro_config::fs::{LockDir, RealFs, Root};
/// let root = Root::system(&RealFs)?;
/// let locks = LockDir::system(&RealFs, &root)?;
/// assert_eq!(locks.owner(), 0);
/// # Ok::<(), ouro_config::fs::FsError>(())
/// ```
#[derive(Debug, Clone)]
pub struct LockDir {
    inner: Arc<LockDirInner>,
}

#[derive(Debug)]
struct LockDirInner {
    fd: OwnedFd,
    path: PathBuf,
    owner: u32,
}

impl LockDir {
    /// Open (creating it if needed) the lock directory `rel` beneath `root` for the trusted
    /// `owner`. Fails with [`FsError::Unsafe`] ([`FsUnsafeRule::UntrustedOwner`],
    /// [`FsUnsafeRule::OpenToOthers`]) naming the first component that others could write.
    pub fn open<F: FsOps>(fs: &F, root: &Root, rel: &Path, owner: u32) -> Result<Self, FsError> {
        let create = WalkCreate {
            parents: 0o755,
            leaf: 0o700,
        };
        let fd = walk_trusted(fs, root, rel, owner, Some(create))?;
        tracing::debug!(path = %rel.display(), owner, "fs.lock_dir_opened");
        Ok(Self {
            inner: Arc::new(LockDirInner {
                fd,
                path: rel.to_path_buf(),
                owner,
            }),
        })
    }

    /// The production lock directory [`SYSTEM_LOCK_DIR`] beneath `root`, for trusted uid 0.
    pub fn system<F: FsOps>(fs: &F, root: &Root) -> Result<Self, FsError> {
        Self::open(fs, root, Path::new(SYSTEM_LOCK_DIR), 0)
    }

    /// The trusted owner (0 in production).
    #[must_use]
    pub fn owner(&self) -> u32 {
        self.inner.owner
    }

    /// Root-relative path, for diagnostics.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    /// Borrow the descriptor.
    pub(crate) fn as_fd(&self) -> BorrowedFd<'_> {
        self.inner.fd.as_fd()
    }
}

/// Exclusive `flock` on the lock file of a [`Dir`] for the lifetime of the guard; unlocked
/// (logged on failure) on drop.
///
/// The lock file is opened anew for every guard, so the lock belongs to an open file
/// description of its own: two guards for one [`Dir`] (two threads committing through it)
/// exclude each other, and one guard's unlock never releases another's lock.
pub(crate) struct DirLock<'a, F: FsOps> {
    fs: &'a F,
    dir: &'a Dir,
    fd: OwnedFd,
}

impl<'a, F: FsOps> DirLock<'a, F> {
    /// Take the lock, retried per [`Dir::lock_policy`], or fail with [`FsError::Lock`].
    pub(crate) fn acquire(fs: &'a F, dir: &'a Dir) -> Result<Self, FsError> {
        Self::acquire_with(fs, dir, dir.lock_policy().attempts())
    }

    /// Take the lock with one attempt only (the best-effort stray sweep).
    pub(crate) fn try_once(fs: &'a F, dir: &'a Dir) -> Result<Self, FsError> {
        Self::acquire_with(fs, dir, 1)
    }

    fn acquire_with(fs: &'a F, dir: &'a Dir, attempts: u32) -> Result<Self, FsError> {
        let fd = open_lock_file(fs, dir)?;
        let backoff = dir.lock_policy().backoff();
        let attempts = attempts.max(1);
        let mut attempt = 1;
        loop {
            match fs.flock(fd.as_fd(), FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return Ok(Self { fs, dir, fd }),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock && attempt < attempts => {
                    tracing::debug!(path = %dir.path().display(), attempt, "fs.lock_busy");
                    std::thread::sleep(backoff);
                    attempt += 1;
                }
                Err(error) => {
                    tracing::warn!(path = %dir.path().display(), attempt, %error, "fs.lock_failed");
                    return Err(FsError::Lock {
                        path: dir.path().to_path_buf(),
                        op: FsOp::Lock,
                        source: error,
                    });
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

/// Open (creating it if needed) and check the lock file of `dir`.
fn open_lock_file<F: FsOps>(fs: &F, dir: &Dir) -> Result<OwnedFd, FsError> {
    let refuse = |path: &Path, rule| FsError::Unsafe {
        path: path.to_path_buf(),
        op: FsOp::Lock,
        rule,
    };
    let dir_stat = || {
        fs.fstat(dir.as_fd())
            .map_err(|e| map_io(dir.path().to_path_buf(), FsOp::Lock, e))
    };
    match dir.kind() {
        DirKind::Unchecked => Err(refuse(dir.path(), FsUnsafeRule::UncheckedDir)),
        DirKind::User => {
            let euid = rustix::process::geteuid().as_raw();
            let stat = dir_stat()?;
            if stat.st_uid != euid {
                return Err(refuse(
                    dir.path(),
                    FsUnsafeRule::UntrustedOwner { uid: stat.st_uid },
                ));
            }
            let path = join(dir, USER_LOCK_NAME);
            let fd = open_checked(fs, dir.as_fd(), USER_LOCK_NAME, &path, |uid| uid == euid)?;
            Ok(fd)
        }
        DirKind::Trusted(locks) => {
            let stat = dir_stat()?;
            let name = format!("{:016x}-{:016x}.lock", stat.st_dev, stat.st_ino);
            let path = locks.path().join(&name);
            let c_name =
                CString::new(name).map_err(|_| refuse(&path, FsUnsafeRule::InvalidName))?;
            let owner = locks.owner();
            open_checked(fs, locks.as_fd(), &c_name, &path, |uid| {
                uid == 0 || uid == owner
            })
        }
    }
}

/// Open the lock file `name` in `parent` and check it: a regular file, owned as `owner_ok`
/// says, one link, no group or other permission bits.
fn open_checked<F: FsOps>(
    fs: &F,
    parent: BorrowedFd<'_>,
    name: &CStr,
    path: &Path,
    owner_ok: impl Fn(u32) -> bool,
) -> Result<OwnedFd, FsError> {
    let fd = fs
        .openat2(
            parent,
            name,
            LOCK_FLAGS,
            Mode::from_bits_truncate(LOCK_FILE_MODE),
            BENEATH,
        )
        .map_err(|e| map_io(path.to_path_buf(), FsOp::Lock, e))?;
    let stat = fs
        .fstat(fd.as_fd())
        .map_err(|e| map_io(path.to_path_buf(), FsOp::Lock, e))?;
    check_lock_file(&stat, path, owner_ok)?;
    Ok(fd)
}

/// The lock-file rules of [`open_checked`].
fn check_lock_file(
    stat: &Stat,
    path: &Path,
    owner_ok: impl Fn(u32) -> bool,
) -> Result<(), FsError> {
    let refuse = |rule| {
        tracing::error!(path = %path.display(), %rule, "fs.lock_file_refused");
        FsError::Unsafe {
            path: path.to_path_buf(),
            op: FsOp::Lock,
            rule,
        }
    };
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(refuse(FsUnsafeRule::NotRegularFile));
    }
    if !owner_ok(stat.st_uid) {
        return Err(refuse(FsUnsafeRule::UntrustedOwner { uid: stat.st_uid }));
    }
    if stat.st_nlink != 1 {
        return Err(refuse(FsUnsafeRule::HardLinked));
    }
    let mode = stat.st_mode & 0o7777;
    if mode & 0o077 != 0 {
        return Err(refuse(FsUnsafeRule::OpenToOthers { mode }));
    }
    Ok(())
}
