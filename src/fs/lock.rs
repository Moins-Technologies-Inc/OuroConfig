//! Commit locks (review B-M1, B-m6): the bounded [`LockPolicy`], the [`LockDir`] of trusted
//! (privileged) writes, and the guard that every commit, removal and recovery holds.
//!
//! The lock is never the target directory itself: opening a directory read-only is enough to
//! `flock` it, so any local user could stall or split a privileged transaction. Instead:
//!
//! - User trust ([`super::Dir::open_user`], [`super::Dir::create_user`]; never for root,
//!   review B2-m1): the directory's own lock file `.ouro.lock`, created `0600` by the user in
//!   a directory the user owns and nobody else can write, checked before the lock file is
//!   opened and again once its lock is held (review R3-3). It stays there for good; a
//!   `.ouro.lock` of the user that others can open or that has a second link is replaced by
//!   a fresh one when nobody holds it and it is empty or hard-linked (review R2-1, R3-1); a
//!   non-empty one with a single link is refused, never deleted. A writer that finds the bad file
//!   busy (another writer repairing it) retries within its [`LockPolicy`], then fails closed
//!   (review R3-6).
//! - Trusted writes ([`super::Dir::open_trusted`]): `<dev>-<ino>.lock` (the target directory's
//!   device and inode in hex) in a [`LockDir`] that only the trusted owner can write, created
//!   `0600`. Nobody else can open it, so nobody else can lock it.
//! - [`super::Dir::open_beneath`] handles are unchecked; writes through them are refused.
//!
//! Residual: the trusted owner (root in production) and, in User trust, the user's own
//! processes can still hold the lock; each holder only delays a commit up to the
//! [`LockPolicy`] bound, then the commit fails with [`FsError::Lock`] and nothing is written.
//! `flock` is advisory: writers that do not use this module are not excluded.
//!
//! One directory, one handle kind, one lock directory (review B2-m3): two writers of one
//! directory exclude each other only when they lock the same file. In a shipped build a
//! directory is written either through [`super::Dir::open_user`] (a directory of the
//! effective uid, never root) or through [`super::Dir::open_trusted`] with
//! [`LockDir::system`] (root-owned directories), never both; see [`LockDir`].

use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustix::fs::{FileType, FlockOperation, Mode, OFlags};

use super::dir::{BENEATH, Dir, DirKind, Root, WalkCreate, check_user_dir, join, walk_trusted};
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
/// fails, so retrying it is idempotent (E15). The same attempts also bound the re-opens of a
/// User lock file that a repair replaced and the waits for a busy repair (review R3-6). The
/// policy is bounded (review B-m6): 1 to 10 000 attempts, 1 ms to 1 s apart, at most 60 s in
/// total. Callers fill it from their own TOML settings and get [`FsError::InvalidLockPolicy`]
/// outside those bounds.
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
    ///
    /// # Errors
    ///
    /// Returns [`FsError::InvalidLockPolicy`] if `attempts`, `backoff`, or their product is
    /// outside the allowed bounds.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    /// use ouro_config::fs::LockPolicy;
    /// let policy = LockPolicy::new(5, Duration::from_millis(10))?;
    /// assert_eq!(policy.attempts(), 5);
    /// # Ok::<(), ouro_config::fs::FsError>(())
    /// ```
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
    ///
    /// # Examples
    ///
    /// ```
    /// use ouro_config::fs::LockPolicy;
    /// assert_eq!(LockPolicy::default().attempts(), 50);
    /// ```
    #[must_use]
    pub fn attempts(&self) -> u32 {
        self.attempts
    }

    /// Pause between two attempts.
    ///
    /// # Examples
    ///
    /// ```
    /// use ouro_config::fs::LockPolicy;
    /// assert_eq!(LockPolicy::default().backoff().as_millis(), 20);
    /// ```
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
/// [`LockDir::system`] walks [`SYSTEM_LOCK_DIR`] one component at a time like
/// [`super::Dir::open_trusted`] and creates missing components (`0755`, the last `0700`), so
/// a lock file inside can only be created and opened by the trusted owner (or root). An
/// existing last component must be private too: any group or other bit is
/// [`FsUnsafeRule::OpenToOthers`] (review n1). Cloning shares the descriptor.
///
/// One directory, one lock (review B2-m3): writers exclude each other only when they lock the
/// same file, so every privileged writer of the family opens its trusted directories with
/// [`LockDir::system`] and never a second lock directory. A shipped build has no other
/// constructor (`LockDir::open`, which takes any path and owner, exists only with the
/// test-only `fixture-root` feature), and its trusted owner is always root, whose
/// directories a [`super::Dir::open_user`] handle can never write (it is refused for root and
/// writes only directories of the effective uid). What the code cannot see: a privileged
/// unit must not get a private view of `/run` (systemd `TemporaryFileSystem=/run`, a private
/// mount namespace with its own `/run`), or its `/run/ouro/fs-locks` is a different
/// directory and its commits stop excluding the others'.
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
    /// [`FsUnsafeRule::OpenToOthers`]) naming the first component that others could write, or
    /// the last one when others could list or enter it.
    ///
    /// Only with feature `fixture-root` (tests): shipped builds use [`LockDir::system`]
    /// (review B2-m3).
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Unsafe`] if any component fails ownership or mode checks, or
    /// [`FsError::Io`] on OS errors.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::{os::unix::fs::MetadataExt, path::Path};
    /// use ouro_config::fs::{LockDir, RealFs, Root};
    /// let tmp = tempfile::tempdir()?;
    /// let uid = std::fs::metadata(tmp.path())?.uid();
    /// let root = Root::fixture(&RealFs, tmp.path())?;
    /// let locks = LockDir::open(&RealFs, &root, Path::new("run/ouro/fs-locks"), uid)?;
    /// assert_eq!(locks.owner(), uid);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[cfg(feature = "fixture-root")]
    pub fn open<F: FsOps>(fs: &F, root: &Root, rel: &Path, owner: u32) -> Result<Self, FsError> {
        Self::open_at(fs, root, rel, owner)
    }

    /// The production lock directory [`SYSTEM_LOCK_DIR`] beneath `root`, for trusted uid 0.
    ///
    /// Opens (creating them if needed) `run/ouro` (`0755`) and `run/ouro/fs-locks` (`0700`)
    /// with the rules of `LockDir::open`.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Unsafe`] if any component fails root ownership or mode checks, or
    /// [`FsError::Permission`] / [`FsError::Io`] on OS errors.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use ouro_config::fs::{LockDir, RealFs, Root};
    /// let root = Root::system(&RealFs)?;
    /// let locks = LockDir::system(&RealFs, &root)?;
    /// assert_eq!(locks.owner(), 0);
    /// # Ok::<(), ouro_config::fs::FsError>(())
    /// ```
    pub fn system<F: FsOps>(fs: &F, root: &Root) -> Result<Self, FsError> {
        Self::open_at(fs, root, Path::new(SYSTEM_LOCK_DIR), 0)
    }

    fn open_at<F: FsOps>(fs: &F, root: &Root, rel: &Path, owner: u32) -> Result<Self, FsError> {
        let create = WalkCreate {
            parents: 0o755,
            leaf: 0o700,
        };
        let fd = walk_trusted(fs, root, rel, owner, Some(create))?;
        let mode = fs
            .fstat(fd.as_fd())
            .map_err(|e| map_io(rel.to_path_buf(), FsOp::OpenDir, e))?
            .st_mode
            & 0o7777;
        if mode & 0o077 != 0 {
            tracing::error!(path = %rel.display(), mode, "fs.lock_dir_not_private");
            return Err(FsError::Unsafe {
                path: rel.to_path_buf(),
                op: FsOp::OpenDir,
                rule: FsUnsafeRule::OpenToOthers { mode },
            });
        }
        tracing::debug!(path = %rel.display(), owner, "fs.lock_dir_opened");
        Ok(Self {
            inner: Arc::new(LockDirInner {
                fd,
                path: rel.to_path_buf(),
                owner,
            }),
        })
    }

    /// The trusted owner (0 in production).
    ///
    /// # Examples
    ///
    /// ```
    /// use std::{os::unix::fs::MetadataExt, path::Path};
    /// use ouro_config::fs::{LockDir, RealFs, Root};
    /// let tmp = tempfile::tempdir()?;
    /// let uid = std::fs::metadata(tmp.path())?.uid();
    /// let root = Root::fixture(&RealFs, tmp.path())?;
    /// let locks = LockDir::open(&RealFs, &root, Path::new("run/ouro/fs-locks"), uid)?;
    /// assert_eq!(locks.owner(), uid);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn owner(&self) -> u32 {
        self.inner.owner
    }

    /// Root-relative path, for diagnostics.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::{os::unix::fs::MetadataExt, path::Path};
    /// use ouro_config::fs::{LockDir, RealFs, Root};
    /// let tmp = tempfile::tempdir()?;
    /// let uid = std::fs::metadata(tmp.path())?.uid();
    /// let root = Root::fixture(&RealFs, tmp.path())?;
    /// let locks = LockDir::open(&RealFs, &root, Path::new("run/ouro/fs-locks"), uid)?;
    /// assert_eq!(locks.path(), Path::new("run/ouro/fs-locks"));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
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
    /// Take the lock, retried per [`Dir::lock_policy`], or fail with [`FsError::Lock`] (or the
    /// [`FsError::Unsafe`] of a refused lock file or User directory).
    pub(crate) fn acquire(fs: &'a F, dir: &'a Dir) -> Result<Self, FsError> {
        Self::acquire_with(fs, dir, dir.lock_policy().attempts())
    }

    /// Take the lock with one attempt only (the best-effort stray sweep).
    pub(crate) fn try_once(fs: &'a F, dir: &'a Dir) -> Result<Self, FsError> {
        Self::acquire_with(fs, dir, 1)
    }

    fn acquire_with(fs: &'a F, dir: &'a Dir, attempts: u32) -> Result<Self, FsError> {
        let mut tries = Attempts::new(attempts, dir.lock_policy().backoff());
        let (mut fd, mut stat) = open_lock_file(fs, dir, &mut tries)?;
        loop {
            match fs.flock(fd.as_fd(), FlockOperation::NonBlockingLockExclusive) {
                Ok(()) if still_named(fs, dir, &stat)? => {
                    if matches!(dir.kind(), DirKind::User) {
                        // Once more while the lock is held (review R3-3, B3-n1).
                        check_user_dir(fs, dir, FsOp::Lock)?;
                    }
                    return Ok(Self { fs, dir, fd });
                }
                Ok(()) if tries.next(false) => {
                    // A repair replaced the lock file after it was opened: lock the new one.
                    tracing::debug!(
                        path = %dir.path().display(),
                        attempt = tries.used,
                        "fs.lock_file_replaced"
                    );
                    (fd, stat) = open_lock_file(fs, dir, &mut tries)?;
                }
                Ok(()) => {
                    return Err(FsError::Lock {
                        path: join(dir, USER_LOCK_NAME),
                        op: FsOp::Lock,
                        source: io::Error::from(io::ErrorKind::WouldBlock),
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock && tries.next(true) => {
                    tracing::debug!(
                        path = %dir.path().display(),
                        attempt = tries.used,
                        "fs.lock_busy"
                    );
                }
                Err(error) => {
                    tracing::warn!(
                        path = %dir.path().display(),
                        attempt = tries.used,
                        %error,
                        "fs.lock_failed"
                    );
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

/// The attempts of one lock acquisition, shared by its `flock` retries, the re-opens after a
/// replaced lock file and the repair retries (review R3-6, B3-n2), so the whole acquisition
/// stays inside one [`LockPolicy`]. Each retried step is a non-blocking `flock`, a re-open or
/// an `fstatat`, which change nothing when they fail: idempotent local steps (E15).
struct Attempts {
    used: u32,
    max: u32,
    backoff: Duration,
}

impl Attempts {
    fn new(max: u32, backoff: Duration) -> Self {
        Self {
            used: 1,
            max: max.max(1),
            backoff,
        }
    }

    /// Take one more attempt, after the policy's backoff when `pause`; `false` when none is
    /// left.
    fn next(&mut self, pause: bool) -> bool {
        if self.used >= self.max {
            return false;
        }
        self.used += 1;
        if pause {
            std::thread::sleep(self.backoff);
        }
        true
    }
}

impl<F: FsOps> Drop for DirLock<'_, F> {
    fn drop(&mut self) {
        if let Err(error) = self.fs.flock(self.fd.as_fd(), FlockOperation::Unlock) {
            tracing::warn!(path = %self.dir.path().display(), %error, "fs.unlock_failed");
        }
    }
}

/// Whether the lock file of a User-trust `dir` is still the inode `held` (a repair may have
/// replaced it, see [`repair_user_lock`]). Trusted lock files are never replaced.
fn still_named<F: FsOps>(fs: &F, dir: &Dir, held: &Stat) -> Result<bool, FsError> {
    if !matches!(dir.kind(), DirKind::User) {
        return Ok(true);
    }
    let path = join(dir, USER_LOCK_NAME);
    let named = fs
        .fstatat_nofollow(dir.as_fd(), USER_LOCK_NAME)
        .map_err(|e| map_io(path, FsOp::Lock, e))?;
    Ok(named.is_some_and(|s| (s.st_dev, s.st_ino) == (held.st_dev, held.st_ino)))
}

/// Open (creating it if needed) and check the lock file of `dir`; returns it with its `fstat`.
/// A repair that finds the bad file busy or replaced uses an attempt of `tries`.
fn open_lock_file<F: FsOps>(
    fs: &F,
    dir: &Dir,
    tries: &mut Attempts,
) -> Result<(OwnedFd, Stat), FsError> {
    let refuse = |path: &Path, rule| FsError::Unsafe {
        path: path.to_path_buf(),
        op: FsOp::Lock,
        rule,
    };
    match dir.kind() {
        DirKind::Unchecked => Err(refuse(dir.path(), FsUnsafeRule::UncheckedDir)),
        DirKind::User => {
            check_user_dir(fs, dir, FsOp::Lock)?;
            let euid = fs.geteuid();
            let path = join(dir, USER_LOCK_NAME);
            let mut repaired = false;
            loop {
                let (fd, stat) = open_lock(fs, dir.as_fd(), USER_LOCK_NAME, &path)?;
                let refused = match check_lock_file(&stat, &path, |uid| uid == euid) {
                    Ok(()) => return Ok((fd, stat)),
                    Err(error) => error,
                };
                if repaired || !repairable(&stat, euid, &path) {
                    return Err(refused);
                }
                match repair_user_lock(fs, dir, &fd, &stat, &path, euid)? {
                    Repair::Done => repaired = true,
                    Repair::Moved if tries.next(false) => {}
                    Repair::Busy if tries.next(true) => {}
                    Repair::Moved | Repair::Busy => {
                        tracing::warn!(
                            path = %path.display(),
                            remedy = "remove the lock file once nothing holds it",
                            "fs.lock_file_repair_busy"
                        );
                        return Err(refused);
                    }
                    Repair::Kept => return Err(refused),
                }
            }
        }
        DirKind::Trusted(locks) => {
            let stat = fs
                .fstat(dir.as_fd())
                .map_err(|e| map_io(dir.path().to_path_buf(), FsOp::Lock, e))?;
            let name = format!("{:016x}-{:016x}.lock", stat.st_dev, stat.st_ino);
            let path = locks.path().join(&name);
            let c_name =
                CString::new(name).map_err(|_| refuse(&path, FsUnsafeRule::InvalidName))?;
            let owner = locks.owner();
            let (fd, stat) = open_lock(fs, locks.as_fd(), &c_name, &path)?;
            check_lock_file(&stat, &path, |uid| uid == 0 || uid == owner)?;
            Ok((fd, stat))
        }
    }
}

/// A User lock file that fails [`check_lock_file`] only for its mode or link count, and
/// whose removal loses no data against Ouro writers (review R2-1, R3-1, R4-2; see
/// [`repair_user_lock`] for the same-uid non-Ouro race residual): a regular file of the effective
/// uid that is empty (every lock file this crate creates is) or has another link that keeps its
/// bytes. A non-empty file with one link is not ours to delete: it stays refused, logged with the
/// remedy.
fn repairable(stat: &Stat, euid: u32, path: &Path) -> bool {
    let ours =
        FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile && stat.st_uid == euid;
    let lossless = stat.st_size == 0 || stat.st_nlink > 1;
    if ours && !lossless {
        tracing::warn!(
            path = %path.display(),
            size = stat.st_size,
            remedy = "move the file away; the next write creates a fresh lock file",
            "fs.lock_file_not_empty"
        );
    }
    ours && lossless
}

/// Outcome of one [`repair_user_lock`].
enum Repair {
    /// The bad file was unlinked: the next open creates a fresh private one.
    Done,
    /// The name no longer points at the bad file (another writer repaired it): open again.
    Moved,
    /// Someone holds the bad file (another writer repairing it, or any holder): retry later.
    Busy,
    /// Under the lock the file is no longer [`repairable`]: keep it and refuse.
    Kept,
}

/// Replace a [`repairable`] `.ouro.lock` (open to others, or hard-linked) by unlinking it, so
/// the next open creates a fresh private one (review R2-1).
///
/// Safe against other Ouro writers: none ever locks a refused file, and the unlink happens
/// only while this call holds `LOCK_EX` on the refused inode, after checking that the name
/// still points at it and that the inode is still empty or hard-linked (review R3-1), so two
/// repairs cannot both unlink, no bytes are lost against Ouro writers, and a writer that opened
/// the old inode notices the replacement under its lock ([`still_named`]) and retries. Residual
/// (review R4-2): Linux has no unlink-by-inode, so a same-uid non-Ouro process acting in the
/// one-syscall gap between the under-lock `fstat` re-check and `unlinkat` (appending bytes,
/// removing the other link, or renaming onto `.ouro.lock`) can still lose those bytes. A busy or
/// replaced file is reported to the caller, which retries within its [`LockPolicy`] (review R3-6).
fn repair_user_lock<F: FsOps>(
    fs: &F,
    dir: &Dir,
    fd: &OwnedFd,
    stat: &Stat,
    path: &Path,
    euid: u32,
) -> Result<Repair, FsError> {
    match fs.flock(fd.as_fd(), FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            let moved = !still_named(fs, dir, stat)?;
            tracing::debug!(path = %path.display(), moved, "fs.lock_file_repair_waits");
            return Ok(if moved { Repair::Moved } else { Repair::Busy });
        }
        Err(error) => return Err(map_io(path.to_path_buf(), FsOp::Lock, error)),
    }
    if !still_named(fs, dir, stat)? {
        return Ok(Repair::Moved);
    }
    let now = fs
        .fstat(fd.as_fd())
        .map_err(|e| map_io(path.to_path_buf(), FsOp::Lock, e))?;
    if !repairable(&now, euid, path) {
        return Ok(Repair::Kept);
    }
    fs.unlinkat(dir.as_fd(), USER_LOCK_NAME)
        .map_err(|e| map_io(path.to_path_buf(), FsOp::Lock, e))?;
    tracing::warn!(path = %path.display(), "fs.lock_file_repaired");
    // Closing `fd` (by the caller) releases the refused inode.
    Ok(Repair::Done)
}

/// Open the lock file `name` in `parent` (created `0600` if missing) and `fstat` it. A
/// directory there is [`FsUnsafeRule::NotRegularFile`] (review n2).
fn open_lock<F: FsOps>(
    fs: &F,
    parent: BorrowedFd<'_>,
    name: &CStr,
    path: &Path,
) -> Result<(OwnedFd, Stat), FsError> {
    let fd = fs
        .openat2(
            parent,
            name,
            LOCK_FLAGS,
            Mode::from_bits_truncate(LOCK_FILE_MODE),
            BENEATH,
        )
        .map_err(|e| {
            if e.raw_os_error() == Some(rustix::io::Errno::ISDIR.raw_os_error()) {
                tracing::error!(path = %path.display(), "fs.lock_file_refused");
                FsError::Unsafe {
                    path: path.to_path_buf(),
                    op: FsOp::Lock,
                    rule: FsUnsafeRule::NotRegularFile,
                }
            } else {
                map_io(path.to_path_buf(), FsOp::Lock, e)
            }
        })?;
    let stat = fs
        .fstat(fd.as_fd())
        .map_err(|e| map_io(path.to_path_buf(), FsOp::Lock, e))?;
    Ok((fd, stat))
}

/// The lock-file rules: a regular file, owned as `owner_ok` says, one link, no group or other
/// permission bits.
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
