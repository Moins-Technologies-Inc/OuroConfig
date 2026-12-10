//! Typed errors for [`crate::fs`].
//!
//! Implemented without `thiserror` so `--no-default-features --features fs`
//! depends strictly on `rustix`, `sha2`, and `tracing` (CORE-003 acceptance 11).

use std::fmt;
use std::io;
use std::path::PathBuf;
use std::time::Duration;

use super::writer::Fingerprint;

/// Filesystem operation that produced an [`FsError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsOp {
    /// Opening the layout [`super::Root`].
    OpenRoot,
    /// Opening a directory beneath a root or user path.
    OpenDir,
    /// Creating missing trailing user directories.
    CreateDir,
    /// Creating a temporary staged file.
    OpenTemp,
    /// Writing bytes to a staged file.
    Write,
    /// Setting permissions via `fchmod`.
    Chmod,
    /// Setting ownership via `fchown`.
    Chown,
    /// Syncing a file descriptor via `fsync`.
    Fsync,
    /// Syncing a parent directory via `fsync`.
    FsyncDir,
    /// Inspecting metadata via `fstat` or `fstatat`.
    Stat,
    /// Locking or unlocking a directory via `flock`.
    Lock,
    /// Atomically renaming staged file over target.
    Rename,
    /// Unlinking a file.
    Unlink,
    /// Reading file bytes.
    Read,
    /// Listing directory entries.
    ReadDir,
    /// Verifying written bytes via fresh-fd read-back.
    ReadBack,
}

impl fmt::Display for FsOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::OpenRoot => "open_root",
            Self::OpenDir => "open_dir",
            Self::CreateDir => "create_dir",
            Self::OpenTemp => "open_temp",
            Self::Write => "write",
            Self::Chmod => "fchmod",
            Self::Chown => "fchown",
            Self::Fsync => "fsync",
            Self::FsyncDir => "fsync_dir",
            Self::Stat => "stat",
            Self::Lock => "flock",
            Self::Rename => "renameat",
            Self::Unlink => "unlinkat",
            Self::Read => "read",
            Self::ReadDir => "read_dir",
            Self::ReadBack => "read_back",
        };
        f.write_str(name)
    }
}

/// Specific safety invariant violated in an [`FsError::Unsafe`] error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsUnsafeRule {
    /// Relative path was required but an absolute path was passed.
    AbsolutePath,
    /// Path contained a `..` parent traversal component.
    ParentTraversal,
    /// Path or filename contained an interior NUL byte.
    NulByte,
    /// Symlink or procfs magic link encountered where forbidden.
    SymlinkOrMagicLink,
    /// Path resolution attempted to escape the configured [`super::Root`].
    EscapedRoot,
    /// Target exists but is not a regular file.
    NotRegularFile,
    /// Staged file has hard link count greater than 1 (`nlink != 1`).
    HardLinked,
    /// File owner UID/GID did not match the required [`super::OwnerSpec`].
    OwnerMismatch,
    /// Single filename argument was empty, contained `/`, or was `.`/`..`.
    InvalidName,
    /// Required absolute path was empty or relative.
    ExpectedAbsolutePath,
    /// An existing path component is not a directory.
    NotDirectory,
    /// A directory, lock directory or lock file is owned by a uid other than root or the
    /// trusted owner (review B-M1, B-M3).
    UntrustedOwner {
        /// Owner found.
        uid: u32,
    },
    /// Others can write the directory (group or world write without the sticky bit, or any
    /// group or world write on the directory written into), or open the lock file (review
    /// B-M1, B-M3).
    OpenToOthers {
        /// Mode bits found.
        mode: u32,
    },
    /// A write through a [`super::Dir::open_beneath`] handle, whose chain was never checked;
    /// privileged writes use [`super::Dir::open_trusted`] (review B-M3).
    UncheckedDir,
    /// The temp file was replaced between `stage` and `commit` (review B-M3).
    TempReplaced,
    /// A User-trust handle ([`super::Dir::open_user`], [`super::Dir::create_user`]) for the
    /// effective uid 0: root writes go through [`super::Dir::open_trusted`] (review B2-m1).
    RootUserDir,
}

impl fmt::Display for FsUnsafeRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::AbsolutePath => "absolute path refused where relative path required",
            Self::ParentTraversal => "parent traversal ('..') refused",
            Self::NulByte => "interior NUL byte refused",
            Self::SymlinkOrMagicLink => "symlink or magic link refused",
            Self::EscapedRoot => "path escaped root",
            Self::NotRegularFile => "target is not a regular file",
            Self::HardLinked => "staged file has hard links (nlink != 1)",
            Self::OwnerMismatch => "file owner does not match expected owner",
            Self::InvalidName => "invalid single file name",
            Self::ExpectedAbsolutePath => "absolute path required",
            Self::NotDirectory => "path component is not a directory",
            Self::UntrustedOwner { uid } => {
                return write!(f, "owned by untrusted uid {uid}");
            }
            Self::OpenToOthers { mode } => {
                return write!(f, "open to other users (mode {mode:o})");
            }
            Self::UncheckedDir => "write through an unchecked directory handle refused",
            Self::TempReplaced => "the staged temp file was replaced before the commit",
            Self::RootUserDir => "a user directory handle for root refused; use open_trusted",
        };
        f.write_str(msg)
    }
}

/// Typed error returned by [`crate::fs`] operations.
///
/// Every variant carries the root-relative (or target) path and the operation
/// that failed (CORE-003 acceptance 12).
#[derive(Debug)]
pub enum FsError {
    /// Safety invariant violated (symlink, traversal, owner mismatch, hard link, etc.).
    Unsafe {
        /// Root-relative or target path.
        path: PathBuf,
        /// Operation that failed.
        op: FsOp,
        /// Violated safety rule.
        rule: FsUnsafeRule,
    },
    /// Target already exists when [`super::Expect::Absent`] was required, or (op
    /// [`FsOp::OpenTemp`]) the temp or stage file to create already exists.
    Exists {
        /// Target path.
        path: PathBuf,
        /// Operation that failed.
        op: FsOp,
    },
    /// Target file or directory was not found (op [`FsOp::Rename`] with the temp's path: the
    /// staged temp is gone).
    NotFound {
        /// Target path.
        path: PathBuf,
        /// Operation that failed.
        op: FsOp,
    },
    /// Compare-and-swap expectation failed during commit or remove.
    Conflict {
        /// Target path.
        path: PathBuf,
        /// Operation that failed.
        op: FsOp,
        /// Expected fingerprint.
        expected: Box<Fingerprint>,
        /// Observed fingerprint on disk, or `None` if absent.
        actual: Option<Box<Fingerprint>>,
    },
    /// Fresh-fd read-back SHA-256 digest differed from the bytes written.
    ReadBackMismatch {
        /// Target or temp path.
        path: PathBuf,
        /// Expected SHA-256 digest.
        expected_digest: [u8; 32],
        /// Observed SHA-256 digest.
        actual_digest: [u8; 32],
    },
    /// The staged file's mode after `fchown` and `fchmod` is not the requested one (the kernel
    /// cleared a setuid or setgid bit, for example); nothing was committed.
    ModeMismatch {
        /// Temp path.
        path: PathBuf,
        /// Requested mode bits.
        expected: u32,
        /// Mode bits found by `fstat`.
        actual: u32,
    },
    /// Permission denied (`EPERM`/`EACCES`), e.g. `fchown` without `CAP_CHOWN`.
    Permission {
        /// Target path.
        path: PathBuf,
        /// Operation that failed.
        op: FsOp,
        /// Underlying OS error.
        source: io::Error,
    },
    /// Directory lock acquisition (`flock`) failed.
    Lock {
        /// Directory path.
        path: PathBuf,
        /// Operation that failed.
        op: FsOp,
        /// Underlying OS error.
        source: io::Error,
    },
    /// The rename replaced the target, or [`super::remove`] / [`super::discard_staged`] unlinked
    /// it, but a step afterwards failed (review B-M2, CORE-003 R75-5): the change is on disk. A
    /// journal records this as applied, never as "nothing changed"; [`FsError::is_committed`]
    /// tells the two apart.
    CommittedUnverified {
        /// Target (or stage file) path.
        path: PathBuf,
        /// Whether the directory `fsync` after the rename or unlink succeeded (or was not asked
        /// for).
        durable: bool,
        /// The failure after the rename or unlink (read-back error or mismatch, `fstat`,
        /// directory `fsync`).
        source: Box<FsError>,
    },
    /// A [`super::LockPolicy`] outside its bounds (review B-m6).
    InvalidLockPolicy {
        /// Attempts asked for.
        attempts: u32,
        /// Pause asked for.
        backoff: Duration,
    },
    /// Transaction identifier did not match `[a-z0-9]{1,32}`.
    InvalidTxId {
        /// Rejected transaction identifier.
        value: String,
    },
    /// Underlying OS I/O error.
    Io {
        /// Target path.
        path: PathBuf,
        /// Operation that failed.
        op: FsOp,
        /// Underlying OS error.
        source: io::Error,
    },
}

impl FsError {
    /// Return the path associated with this error, if applicable.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::path::{Path, PathBuf};
    /// use ouro_config::fs::{FsError, FsOp};
    /// let err = FsError::NotFound { path: PathBuf::from("/tmp/a.toml"), op: FsOp::Stat };
    /// assert_eq!(err.path(), Some(Path::new("/tmp/a.toml")));
    /// ```
    #[must_use]
    pub fn path(&self) -> Option<&std::path::Path> {
        match self {
            Self::Unsafe { path, .. }
            | Self::Exists { path, .. }
            | Self::NotFound { path, .. }
            | Self::Conflict { path, .. }
            | Self::ReadBackMismatch { path, .. }
            | Self::ModeMismatch { path, .. }
            | Self::Permission { path, .. }
            | Self::Lock { path, .. }
            | Self::Io { path, .. }
            | Self::CommittedUnverified { path, .. } => Some(path.as_path()),
            Self::InvalidTxId { .. } | Self::InvalidLockPolicy { .. } => None,
        }
    }

    /// Whether the target was replaced or unlinked although the call failed
    /// ([`FsError::CommittedUnverified`]); every other error means nothing changed.
    ///
    /// ```
    /// use ouro_config::fs::{FsError, FsOp};
    /// let tmp = tempfile::tempdir()?;
    /// let target = tmp.path().join("a.toml");
    /// let pre = FsError::NotFound {
    ///     path: target.clone(),
    ///     op: FsOp::Unlink,
    /// };
    /// assert!(!pre.is_committed());
    /// let post = FsError::CommittedUnverified {
    ///     path: target,
    ///     durable: false,
    ///     source: Box::new(FsError::Io {
    ///         path: tmp.path().to_path_buf(),
    ///         op: FsOp::FsyncDir,
    ///         source: std::io::Error::from_raw_os_error(5),
    ///     }),
    /// };
    /// assert!(post.is_committed());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn is_committed(&self) -> bool {
        matches!(self, Self::CommittedUnverified { .. })
    }

    /// Return the filesystem operation associated with this error, if applicable.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use ouro_config::fs::{FsError, FsOp};
    /// let err = FsError::NotFound { path: PathBuf::from("/tmp/a.toml"), op: FsOp::Unlink };
    /// assert_eq!(err.op(), Some(FsOp::Unlink));
    /// ```
    #[must_use]
    pub const fn op(&self) -> Option<FsOp> {
        match self {
            Self::Unsafe { op, .. }
            | Self::Exists { op, .. }
            | Self::NotFound { op, .. }
            | Self::Conflict { op, .. }
            | Self::Permission { op, .. }
            | Self::Lock { op, .. }
            | Self::Io { op, .. } => Some(*op),
            Self::ReadBackMismatch { .. } => Some(FsOp::ReadBack),
            Self::ModeMismatch { .. } => Some(FsOp::Chmod),
            Self::CommittedUnverified { source, .. } => source.op(),
            Self::InvalidTxId { .. } | Self::InvalidLockPolicy { .. } => None,
        }
    }
}

impl fmt::Display for FsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsafe { path, op, rule } => {
                write!(f, "unsafe fs operation {op} on {}: {rule}", path.display())
            }
            Self::Exists {
                path,
                op: FsOp::OpenTemp,
            } => write!(
                f,
                "open_temp: temp or stage file {} already exists",
                path.display()
            ),
            Self::Exists { path, op } => {
                write!(f, "{op}: target {} already exists", path.display())
            }
            Self::NotFound { path, op } => {
                write!(f, "{op}: target {} not found", path.display())
            }
            Self::Conflict { path, op, .. } => {
                write!(f, "{op}: CAS fingerprint conflict on {}", path.display())
            }
            Self::ReadBackMismatch { path, .. } => {
                write!(f, "read-back digest mismatch on {}", path.display())
            }
            Self::ModeMismatch {
                path,
                expected,
                actual,
            } => write!(
                f,
                "fchmod: {} has mode {actual:o}, expected {expected:o}",
                path.display()
            ),
            Self::Permission { path, op, source } => {
                write!(f, "{op}: permission denied on {}: {source}", path.display())
            }
            Self::Lock { path, op, source } => {
                write!(f, "{op}: lock failed on {}: {source}", path.display())
            }
            Self::CommittedUnverified {
                path,
                durable,
                source,
            } => {
                if *durable {
                    write!(
                        f,
                        "committed {} on disk, but post-commit verification failed: {source}",
                        path.display()
                    )
                } else {
                    write!(
                        f,
                        "committed {} on disk, but durability is not confirmed: {source}",
                        path.display()
                    )
                }
            }
            Self::InvalidLockPolicy { attempts, backoff } => write!(
                f,
                "lock policy {attempts} x {backoff:?} is outside 1..={MAX_ATTEMPTS} attempts, \
                 {MIN_BACKOFF:?}..={MAX_BACKOFF:?} apart, {MAX_TOTAL:?} in total",
                MAX_ATTEMPTS = super::lock::MAX_ATTEMPTS,
                MIN_BACKOFF = super::lock::MIN_BACKOFF,
                MAX_BACKOFF = super::lock::MAX_BACKOFF,
                MAX_TOTAL = super::lock::MAX_TOTAL,
            ),
            Self::InvalidTxId { value } => {
                write!(
                    f,
                    "invalid transaction id '{value}': expected [a-z0-9]{{1,32}}"
                )
            }
            Self::Io { path, op, source } => {
                write!(f, "{op}: I/O error on {}: {source}", path.display())
            }
        }
    }
}

impl std::error::Error for FsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Permission { source, .. }
            | Self::Lock { source, .. }
            | Self::Io { source, .. } => Some(source),
            Self::CommittedUnverified { source, .. } => Some(source.as_ref()),
            _ => None,
        }
    }
}

/// Map an OS error from operation `op` on `path` to the matching [`FsError`] variant.
///
/// `ELOOP` means a refused symlink or magic link (`RESOLVE_NO_SYMLINKS`, `O_NOFOLLOW`),
/// `EXDEV` an escape from the root (`RESOLVE_BENEATH`).
pub(crate) fn map_io(path: PathBuf, op: FsOp, source: io::Error) -> FsError {
    let raw = source.raw_os_error();
    if raw == Some(rustix::io::Errno::LOOP.raw_os_error()) {
        return FsError::Unsafe {
            path,
            op,
            rule: FsUnsafeRule::SymlinkOrMagicLink,
        };
    }
    if raw == Some(rustix::io::Errno::XDEV.raw_os_error()) {
        return FsError::Unsafe {
            path,
            op,
            rule: FsUnsafeRule::EscapedRoot,
        };
    }
    if raw == Some(rustix::io::Errno::NOTDIR.raw_os_error()) {
        return FsError::Unsafe {
            path,
            op,
            rule: FsUnsafeRule::NotDirectory,
        };
    }
    match source.kind() {
        io::ErrorKind::NotFound => FsError::NotFound { path, op },
        io::ErrorKind::AlreadyExists => FsError::Exists { path, op },
        io::ErrorKind::PermissionDenied => FsError::Permission { path, op, source },
        _ if op == FsOp::Lock => FsError::Lock { path, op, source },
        _ => FsError::Io { path, op, source },
    }
}
