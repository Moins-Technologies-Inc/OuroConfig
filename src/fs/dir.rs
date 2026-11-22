//! Layout roots ([`Root`]) and directory handles ([`Dir`]) resolved without symlink traversal.

use std::ffi::{CStr, CString};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{FileType, Mode, OFlags, ResolveFlags};

use super::error::{FsError, FsOp, FsUnsafeRule, map_io};
use super::lock::{LockDir, LockPolicy};
use super::ops::FsOps;
use super::writer::ModeSpec;

/// Flags for every directory open: read-only directory descriptor, close-on-exec. Symlinks are
/// refused by the resolve flags (`RESOLVE_NO_SYMLINKS` covers the last component too); adding
/// `O_NOFOLLOW` would turn that refusal into a misleading `ENOTDIR`.
pub(crate) const DIR_FLAGS: OFlags = OFlags::DIRECTORY
    .union(OFlags::RDONLY)
    .union(OFlags::CLOEXEC);

/// Resolution for everything beneath a root or a directory handle (R2).
pub(crate) const BENEATH: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);

/// Default mode of directories created by [`Dir::create_user`] with [`ModeSpec::Preserve`].
const DEFAULT_DIR_MODE: u32 = 0o700;

/// Layout root every safe resolution starts from: `/` in production, a fixture directory in tests.
///
/// ```
/// use ouro_config::fs::{RealFs, Root};
/// let root = Root::system(&RealFs)?;
/// assert_eq!(root.display_root(), std::path::Path::new("/"));
/// # Ok::<(), ouro_config::fs::FsError>(())
/// ```
#[derive(Debug)]
pub struct Root {
    fd: OwnedFd,
    display_path: PathBuf,
}

impl Root {
    /// Open the system root `/` (`RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`).
    pub fn system<F: FsOps>(fs: &F) -> Result<Self, FsError> {
        let fd = fs
            .openat2(
                rustix::fs::CWD,
                c"/",
                DIR_FLAGS,
                Mode::empty(),
                ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
            )
            .map_err(|e| map_io(PathBuf::from("/"), FsOp::OpenRoot, e))?;
        Ok(Self {
            fd,
            display_path: PathBuf::from("/"),
        })
    }

    /// Open the absolute directory `path` as a fixture root for hermetic tests.
    ///
    /// Only with feature `fixture-root` (enabled through dev-dependencies; never in a shipped
    /// package). Symlinked ancestors of the fixture itself are followed; everything resolved
    /// beneath it is not.
    #[cfg(feature = "fixture-root")]
    pub fn fixture<F: FsOps>(fs: &F, path: &Path) -> Result<Self, FsError> {
        let c_path = absolute_cstring(path, FsOp::OpenRoot)?;
        let fd = fs
            .openat2(
                rustix::fs::CWD,
                &c_path,
                DIR_FLAGS,
                Mode::empty(),
                ResolveFlags::NO_MAGICLINKS,
            )
            .map_err(|e| map_io(path.to_path_buf(), FsOp::OpenRoot, e))?;
        Ok(Self {
            fd,
            display_path: path.to_path_buf(),
        })
    }

    /// Borrow the root directory descriptor.
    #[must_use]
    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// Path of this root for diagnostics (`/` or the fixture path).
    #[must_use]
    pub fn display_root(&self) -> &Path {
        &self.display_path
    }
}

/// What [`Dir`] checked about the directory chain it opened (review B-M3), and so which lock
/// its writes take (review B-M1).
///
/// ```
/// use ouro_config::fs::{Dir, DirTrust, RealFs};
/// let dir = Dir::open_user(&RealFs, &std::env::temp_dir())?;
/// assert_eq!(dir.trust(), DirTrust::User);
/// # Ok::<(), ouro_config::fs::FsError>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirTrust {
    /// [`Dir::open_beneath`]: nothing checked; writes through it are refused.
    Unchecked,
    /// [`Dir::open_user`] / [`Dir::create_user`]: a User-trust directory.
    User,
    /// [`Dir::open_trusted`]: every component checked for this trusted owner.
    Trusted {
        /// The trusted owner (0 in production).
        owner: u32,
    },
}

/// The kind of a [`Dir`], with the lock directory of a trusted one.
#[derive(Debug, Clone)]
pub(crate) enum DirKind {
    Unchecked,
    User,
    Trusted(LockDir),
}

/// An open directory: the anchor of every staged write, removal and read-back.
///
/// Its path is kept for logs and errors only (root-relative for [`Dir::open_beneath`]).
#[derive(Debug)]
pub struct Dir {
    fd: OwnedFd,
    path: PathBuf,
    lock: LockPolicy,
    kind: DirKind,
}

impl Dir {
    /// Open `rel` beneath `root` with `openat2(O_DIRECTORY | O_CLOEXEC,
    /// RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`.
    ///
    /// `rel` is relative to the root (`/etc/ouro` becomes `etc/ouro`); an empty `rel` opens the
    /// root itself. `..`, `.`, an absolute path and NUL bytes are refused before the call, and
    /// any symlinked component fails with [`FsError::Unsafe`]. Callers pass canonical paths:
    /// `/bin`, `/sbin`, `/lib`, `/lib64` and `/usr/sbin` are symlinks on Arch and are refused.
    ///
    /// ```
    /// use ouro_config::fs::{Dir, RealFs, Root};
    /// let root = Root::system(&RealFs)?;
    /// let err = Dir::open_beneath(&RealFs, &root, std::path::Path::new("../etc")).unwrap_err();
    /// assert!(matches!(err, ouro_config::fs::FsError::Unsafe { .. }));
    /// # Ok::<(), ouro_config::fs::FsError>(())
    /// ```
    pub fn open_beneath<F: FsOps>(fs: &F, root: &Root, rel: &Path) -> Result<Self, FsError> {
        let c_rel = relative_cstring(rel)?;
        let fd = fs
            .openat2(root.as_fd(), &c_rel, DIR_FLAGS, Mode::empty(), BENEATH)
            .map_err(|e| map_io(rel.to_path_buf(), FsOp::OpenDir, e))?;
        Ok(Self {
            fd,
            path: rel.to_path_buf(),
            lock: LockPolicy::default(),
            kind: DirKind::Unchecked,
        })
    }

    /// Open `rel` beneath `root` for a privileged write by the owner of `locks`.
    pub fn open_trusted<F: FsOps>(
        fs: &F,
        root: &Root,
        rel: &Path,
        locks: &LockDir,
    ) -> Result<Self, FsError> {
        let mut dir = Self::open_beneath(fs, root, rel)?;
        dir.kind = DirKind::Trusted(locks.clone());
        Ok(dir)
    }

    /// Open the absolute user directory `abs` (User trust store writes under XDG directories).
    ///
    /// `RESOLVE_NO_MAGICLINKS` only: a symlinked parent such as `~/.config` is followed; write
    /// targets inside are still checked with `fstatat(AT_SYMLINK_NOFOLLOW)` at commit.
    ///
    /// ```
    /// use ouro_config::fs::{Dir, RealFs};
    /// let dir = Dir::open_user(&RealFs, &std::env::temp_dir())?;
    /// assert!(dir.path().is_absolute());
    /// # Ok::<(), ouro_config::fs::FsError>(())
    /// ```
    pub fn open_user<F: FsOps>(fs: &F, abs: &Path) -> Result<Self, FsError> {
        let c_abs = absolute_cstring(abs, FsOp::OpenDir)?;
        let fd = fs
            .openat2(
                rustix::fs::CWD,
                &c_abs,
                OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::NO_MAGICLINKS,
            )
            .map_err(|e| map_io(abs.to_path_buf(), FsOp::OpenDir, e))?;
        Ok(Self {
            fd,
            path: abs.to_path_buf(),
            lock: LockPolicy::default(),
            kind: DirKind::User,
        })
    }

    /// Create the missing trailing components of the absolute user path `abs` at `mode`.
    ///
    /// Existing leading components are opened like [`Dir::open_user`] (a symlinked `~/.config`
    /// is followed). Each created component is made with `mkdirat`, set to the exact mode with
    /// `fchmod` (umask-proof), and its parent is `fsync`ed. An existing final component that is
    /// a symlink is refused, and components created here are re-opened without following
    /// symlinks, so a racing symlink is refused too. [`ModeSpec::Preserve`] means `0700`.
    ///
    /// ```
    /// use ouro_config::fs::{Dir, ModeSpec, RealFs};
    /// let base = std::env::temp_dir().join(format!("ouro-doc-{}", std::process::id()));
    /// let dir = Dir::create_user(&RealFs, &base.join("a/b"), ModeSpec::Exact(0o700))?;
    /// assert!(dir.path().ends_with("a/b"));
    /// # std::fs::remove_dir_all(&base).ok();
    /// # Ok::<(), ouro_config::fs::FsError>(())
    /// ```
    pub fn create_user<F: FsOps>(fs: &F, abs: &Path, mode: ModeSpec) -> Result<Self, FsError> {
        absolute_cstring(abs, FsOp::CreateDir)?;
        let bits = match mode {
            ModeSpec::Exact(bits) => bits & 0o7777,
            ModeSpec::Preserve | ModeSpec::PreserveIncludingSetId => DEFAULT_DIR_MODE,
        };
        let mode = Mode::from_bits_truncate(bits);
        let err = |e| map_io(abs.to_path_buf(), FsOp::CreateDir, e);
        let refuse = |rule| FsError::Unsafe {
            path: abs.to_path_buf(),
            op: FsOp::CreateDir,
            rule,
        };
        let mut current = fs
            .openat2(
                rustix::fs::CWD,
                c"/",
                OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::NO_MAGICLINKS,
            )
            .map_err(err)?;
        let components: Vec<&std::ffi::OsStr> = abs
            .components()
            .filter_map(|c| match c {
                Component::Normal(name) => Some(name),
                _ => None,
            })
            .collect();
        let last = components.len().saturating_sub(1);
        let mut created = false;
        for (index, component) in components.iter().enumerate() {
            let name =
                CString::new(component.as_bytes()).map_err(|_| refuse(FsUnsafeRule::NulByte))?;
            let strict = created || index == last;
            let next = match fs.fstatat_nofollow(current.as_fd(), &name).map_err(err)? {
                Some(stat) => {
                    let kind = FileType::from_raw_mode(stat.st_mode);
                    if kind == FileType::Symlink && strict {
                        return Err(refuse(FsUnsafeRule::SymlinkOrMagicLink));
                    }
                    if kind != FileType::Directory && kind != FileType::Symlink {
                        return Err(refuse(FsUnsafeRule::NotDirectory));
                    }
                    // Leading components may be symlinks (a user's `~/.config`); from the final
                    // or first created component on, nothing is followed.
                    let (flags, resolve) = if strict {
                        (DIR_FLAGS, BENEATH)
                    } else {
                        (
                            OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
                            ResolveFlags::NO_MAGICLINKS,
                        )
                    };
                    fs.openat2(current.as_fd(), &name, flags, Mode::empty(), resolve)
                        .map_err(err)?
                }
                None => {
                    fs.mkdirat(current.as_fd(), &name, mode).map_err(err)?;
                    let fd = fs
                        .openat2(current.as_fd(), &name, DIR_FLAGS, Mode::empty(), BENEATH)
                        .map_err(err)?;
                    fs.fchmod(fd.as_fd(), mode).map_err(err)?;
                    fs.fsync(current.as_fd()).map_err(err)?;
                    tracing::debug!(path = %abs.display(), component = ?component, "fs.create_dir");
                    created = true;
                    fd
                }
            };
            current = next;
        }
        Ok(Self {
            fd: current,
            path: abs.to_path_buf(),
            lock: LockPolicy::default(),
            kind: DirKind::User,
        })
    }

    /// Borrow the directory descriptor.
    #[must_use]
    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// Path of this directory for diagnostics and errors.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Use `policy` for the directory lock of every commit and removal through this handle.
    ///
    /// ```
    /// use ouro_config::fs::{Dir, LockPolicy, RealFs};
    /// let policy = LockPolicy::new(3, std::time::Duration::from_millis(5))?;
    /// let dir = Dir::open_user(&RealFs, &std::env::temp_dir())?.with_lock_policy(policy);
    /// assert_eq!(dir.lock_policy(), policy);
    /// # Ok::<(), ouro_config::fs::FsError>(())
    /// ```
    #[must_use]
    pub fn with_lock_policy(mut self, policy: LockPolicy) -> Self {
        self.lock = policy;
        self
    }

    /// The lock policy of this handle ([`LockPolicy::default`] unless set).
    #[must_use]
    pub fn lock_policy(&self) -> LockPolicy {
        self.lock
    }

    /// What was checked about this directory's chain.
    #[must_use]
    pub fn trust(&self) -> DirTrust {
        match &self.kind {
            DirKind::Unchecked => DirTrust::Unchecked,
            DirKind::User => DirTrust::User,
            DirKind::Trusted(locks) => DirTrust::Trusted {
                owner: locks.owner(),
            },
        }
    }

    /// Duplicate the descriptor (shares the open file description; the directory lock is taken
    /// on a fresh descriptor instead, so duplicates never share it).
    pub(crate) fn try_clone(&self) -> Result<Self, FsError> {
        let fd = self
            .fd
            .try_clone()
            .map_err(|e| map_io(self.path.clone(), FsOp::OpenDir, e))?;
        Ok(Self {
            fd,
            path: self.path.clone(),
            lock: self.lock,
            kind: self.kind.clone(),
        })
    }
}

/// Convert a root-relative path into a `CString`, refusing absolute paths, `..`, `.` and NUL.
fn relative_cstring(rel: &Path) -> Result<CString, FsError> {
    let unsafe_path = |rule| FsError::Unsafe {
        path: rel.to_path_buf(),
        op: FsOp::OpenDir,
        rule,
    };
    for component in rel.components() {
        match component {
            Component::Normal(_) => {}
            Component::ParentDir => return Err(unsafe_path(FsUnsafeRule::ParentTraversal)),
            Component::RootDir | Component::Prefix(_) => {
                return Err(unsafe_path(FsUnsafeRule::AbsolutePath));
            }
            Component::CurDir => return Err(unsafe_path(FsUnsafeRule::InvalidName)),
        }
    }
    let bytes = rel.as_os_str().as_bytes();
    let bytes = if bytes.is_empty() { b"." } else { bytes };
    CString::new(bytes).map_err(|_| unsafe_path(FsUnsafeRule::NulByte))
}

/// Convert an absolute path into a `CString`, refusing relative paths, `..` and NUL.
pub(crate) fn absolute_cstring(abs: &Path, op: FsOp) -> Result<CString, FsError> {
    let unsafe_path = |rule| FsError::Unsafe {
        path: abs.to_path_buf(),
        op,
        rule,
    };
    if !abs.is_absolute() {
        return Err(unsafe_path(FsUnsafeRule::ExpectedAbsolutePath));
    }
    if abs.components().any(|c| c == Component::ParentDir) {
        return Err(unsafe_path(FsUnsafeRule::ParentTraversal));
    }
    CString::new(abs.as_os_str().as_bytes()).map_err(|_| unsafe_path(FsUnsafeRule::NulByte))
}

/// Validate a single file name: non-empty, no `/`, not `.` or `..` (NUL cannot occur in a `CStr`).
pub(crate) fn check_name(dir: &Dir, name: &CStr, op: FsOp) -> Result<(), FsError> {
    let bytes = name.to_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(FsError::Unsafe {
            path: join(dir, name),
            op,
            rule: FsUnsafeRule::InvalidName,
        });
    }
    Ok(())
}

/// `dir/name` for diagnostics.
pub(crate) fn join(dir: &Dir, name: &CStr) -> PathBuf {
    dir.path()
        .join(std::ffi::OsStr::from_bytes(name.to_bytes()))
}
