//! Lock policy and lock directories (RED scaffolding: shapes only, no behaviour yet).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustix::fs::Mode;

use super::dir::{BENEATH, DIR_FLAGS, Root};
use super::error::{FsError, FsOp, map_io};
use super::ops::FsOps;

/// Most attempts a [`LockPolicy`] may make.
pub(crate) const MAX_ATTEMPTS: u32 = 10_000;
/// Shortest pause between two attempts.
pub(crate) const MIN_BACKOFF: Duration = Duration::from_millis(1);
/// Longest pause between two attempts.
pub(crate) const MAX_BACKOFF: Duration = Duration::from_secs(1);
/// Longest total wait (attempts x backoff).
pub(crate) const MAX_TOTAL: Duration = Duration::from_secs(60);

/// How long a commit tries to take its lock.
///
/// ```
/// use ouro_config::fs::LockPolicy;
/// let policy = LockPolicy::default();
/// assert_eq!((policy.attempts(), policy.backoff().as_millis()), (50, 20));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockPolicy {
    attempts: u32,
    backoff: Duration,
}

impl LockPolicy {
    /// A policy of `attempts` tries, `backoff` apart.
    pub fn new(attempts: u32, backoff: Duration) -> Result<Self, FsError> {
        Ok(Self { attempts, backoff })
    }

    /// Number of attempts.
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

/// The directory holding the lock files of trusted (privileged) writes.
///
/// ```no_run
/// use ouro_config::fs::{LockDir, RealFs, Root};
/// let root = Root::system(&RealFs)?;
/// let locks = LockDir::open(&RealFs, &root, std::path::Path::new("run/ouro/fs-locks"), 0)?;
/// assert_eq!(locks.owner(), 0);
/// # Ok::<(), ouro_config::fs::FsError>(())
/// ```
#[derive(Debug, Clone)]
pub struct LockDir {
    inner: Arc<LockDirInner>,
}

#[derive(Debug)]
struct LockDirInner {
    fd: std::os::fd::OwnedFd,
    path: PathBuf,
    owner: u32,
}

impl LockDir {
    /// Open the lock directory `rel` beneath `root` for the trusted `owner`.
    pub fn open<F: FsOps>(fs: &F, root: &Root, rel: &Path, owner: u32) -> Result<Self, FsError> {
        let c_rel = std::ffi::CString::new(rel.as_os_str().as_encoded_bytes()).map_err(|_| {
            FsError::Unsafe {
                path: rel.to_path_buf(),
                op: FsOp::OpenDir,
                rule: super::error::FsUnsafeRule::NulByte,
            }
        })?;
        let fd = fs
            .openat2(root.as_fd(), &c_rel, DIR_FLAGS, Mode::empty(), BENEATH)
            .map_err(|e| map_io(rel.to_path_buf(), FsOp::OpenDir, e))?;
        Ok(Self {
            inner: Arc::new(LockDirInner {
                fd,
                path: rel.to_path_buf(),
                owner,
            }),
        })
    }

    /// The trusted owner.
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
    pub(crate) fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        use std::os::fd::AsFd;
        self.inner.fd.as_fd()
    }
}
