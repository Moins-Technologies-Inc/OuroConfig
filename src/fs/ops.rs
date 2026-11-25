//! The I/O seam [`FsOps`] and its production implementation [`RealFs`].

use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};

pub use rustix::fs::{FlockOperation, Gid, Mode, OFlags, RenameFlags, ResolveFlags, Stat, Uid};
use rustix::io::Errno;

/// Size of the stack buffer used by [`RealFs::read_to_end`].
const READ_CHUNK: usize = 8192;

/// Injectable low-level Linux filesystem operations (the seam of `ouro_config::fs`).
///
/// [`RealFs`] implements it with safe `rustix` syscalls; fault-injection doubles (CORE-011
/// `FaultFs`) implement it to fail or crash at any call. Every function of this module takes
/// the seam as its first argument, so a test sees each syscall the writer makes.
///
/// ```
/// use ouro_config::fs::{FsOps, RealFs};
/// fn uses_seam<F: FsOps>(_fs: &F) {}
/// uses_seam(&RealFs);
/// ```
pub trait FsOps {
    /// Open `path` relative to `dir` with `openat2(flags, mode, resolve)`.
    fn openat2(
        &self,
        dir: BorrowedFd<'_>,
        path: &CStr,
        flags: OFlags,
        mode: Mode,
        resolve: ResolveFlags,
    ) -> io::Result<OwnedFd>;

    /// Write all of `buf` to `fd`.
    fn write_all(&self, fd: BorrowedFd<'_>, buf: &[u8]) -> io::Result<()>;

    /// `fsync` the file or directory behind `fd`.
    fn fsync(&self, fd: BorrowedFd<'_>) -> io::Result<()>;

    /// Change the mode bits of `fd`.
    fn fchmod(&self, fd: BorrowedFd<'_>, mode: Mode) -> io::Result<()>;

    /// Change the owner and group of `fd`.
    fn fchown(&self, fd: BorrowedFd<'_>, uid: Option<Uid>, gid: Option<Gid>) -> io::Result<()>;

    /// `fstatat(dir, name, AT_SYMLINK_NOFOLLOW)`; `Ok(None)` when `name` does not exist.
    fn fstatat_nofollow(&self, dir: BorrowedFd<'_>, name: &CStr) -> io::Result<Option<Stat>>;

    /// Rename `from` to `to`, both inside `dir`, with `flags` (`RENAME_NOREPLACE`, ...).
    fn renameat(
        &self,
        dir: BorrowedFd<'_>,
        from: &CStr,
        to: &CStr,
        flags: RenameFlags,
    ) -> io::Result<()>;

    /// Unlink the non-directory entry `name` inside `dir`.
    fn unlinkat(&self, dir: BorrowedFd<'_>, name: &CStr) -> io::Result<()>;

    /// Read `fd` to its end into `buf`; fails with `FileTooLarge` past `cap` bytes.
    fn read_to_end(&self, fd: BorrowedFd<'_>, buf: &mut Vec<u8>, cap: u64) -> io::Result<()>;

    /// Apply or release an advisory `flock` on `fd` (directories included).
    fn flock(&self, fd: BorrowedFd<'_>, op: FlockOperation) -> io::Result<()>;

    /// Create the directory `name` inside `dir` with `mode` (before the umask).
    fn mkdirat(&self, dir: BorrowedFd<'_>, name: &CStr, mode: Mode) -> io::Result<()>;

    /// List the entry names of `dir`, without `.` and `..`.
    fn read_dir_names(&self, dir: BorrowedFd<'_>, out: &mut Vec<CString>) -> io::Result<()>;

    /// `fstat` an open descriptor (used by the trust checks on every opened component).
    fn fstat(&self, fd: BorrowedFd<'_>) -> io::Result<Stat> {
        rustix::fs::fstat(fd).map_err(io::Error::from)
    }

    /// The effective uid the ownership rules check against: User-trust directories and
    /// their lock files, the stray sweep, [`super::OwnerSpec::Preserve`] of
    /// [`super::discard_staged`].
    fn geteuid(&self) -> u32 {
        rustix::process::geteuid().as_raw()
    }

    /// The effective gid: on a default (`nogrpid`) mount (assuming the filesystem gid equals the
    /// effective gid), the group a file created outside a setgid directory gets, which
    /// [`super::OwnerSpec::Preserve`] gives back to a temp whose target vanished (review n3,
    /// R4-4).
    fn getegid(&self) -> u32 {
        rustix::process::getegid().as_raw()
    }
}

/// Production [`FsOps`] backed by safe `rustix` syscalls (no `unsafe`, E14).
///
/// ```
/// let _fs = ouro_config::fs::RealFs;
/// ```
#[derive(Debug, Default, Clone, Copy)]
pub struct RealFs;

/// Retry `f` while it fails with `EINTR`; every wrapped call is safe to repeat after `EINTR`.
fn retry_intr<T>(mut f: impl FnMut() -> rustix::io::Result<T>) -> io::Result<T> {
    loop {
        match f() {
            Err(Errno::INTR) => {}
            other => return other.map_err(io::Error::from),
        }
    }
}

impl FsOps for RealFs {
    fn openat2(
        &self,
        dir: BorrowedFd<'_>,
        path: &CStr,
        flags: OFlags,
        mode: Mode,
        resolve: ResolveFlags,
    ) -> io::Result<OwnedFd> {
        retry_intr(|| rustix::fs::openat2(dir, path, flags, mode, resolve))
    }

    fn write_all(&self, fd: BorrowedFd<'_>, buf: &[u8]) -> io::Result<()> {
        let mut rest = buf;
        while !rest.is_empty() {
            let written = retry_intr(|| rustix::io::write(fd, rest))?;
            if written == 0 {
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
            rest = rest.get(written..).unwrap_or_default();
        }
        Ok(())
    }

    fn fsync(&self, fd: BorrowedFd<'_>) -> io::Result<()> {
        retry_intr(|| rustix::fs::fsync(fd))
    }

    fn fchmod(&self, fd: BorrowedFd<'_>, mode: Mode) -> io::Result<()> {
        retry_intr(|| rustix::fs::fchmod(fd, mode))
    }

    fn fchown(&self, fd: BorrowedFd<'_>, uid: Option<Uid>, gid: Option<Gid>) -> io::Result<()> {
        retry_intr(|| rustix::fs::fchown(fd, uid, gid))
    }

    fn fstatat_nofollow(&self, dir: BorrowedFd<'_>, name: &CStr) -> io::Result<Option<Stat>> {
        match retry_intr(|| rustix::fs::statat(dir, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)) {
            Ok(stat) => Ok(Some(stat)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn renameat(
        &self,
        dir: BorrowedFd<'_>,
        from: &CStr,
        to: &CStr,
        flags: RenameFlags,
    ) -> io::Result<()> {
        retry_intr(|| rustix::fs::renameat_with(dir, from, dir, to, flags))
    }

    fn unlinkat(&self, dir: BorrowedFd<'_>, name: &CStr) -> io::Result<()> {
        retry_intr(|| rustix::fs::unlinkat(dir, name, rustix::fs::AtFlags::empty()))
    }

    fn read_to_end(&self, fd: BorrowedFd<'_>, buf: &mut Vec<u8>, cap: u64) -> io::Result<()> {
        let mut chunk = [0_u8; READ_CHUNK];
        loop {
            let read = retry_intr(|| rustix::io::read(fd, &mut chunk))?;
            if read == 0 {
                return Ok(());
            }
            let total = u64::try_from(buf.len().saturating_add(read)).unwrap_or(u64::MAX);
            if total > cap {
                return Err(io::Error::from(io::ErrorKind::FileTooLarge));
            }
            buf.extend_from_slice(chunk.get(..read).unwrap_or_default());
        }
    }

    fn flock(&self, fd: BorrowedFd<'_>, op: FlockOperation) -> io::Result<()> {
        retry_intr(|| rustix::fs::flock(fd, op))
    }

    fn mkdirat(&self, dir: BorrowedFd<'_>, name: &CStr, mode: Mode) -> io::Result<()> {
        retry_intr(|| rustix::fs::mkdirat(dir, name, mode))
    }

    fn read_dir_names(&self, dir: BorrowedFd<'_>, out: &mut Vec<CString>) -> io::Result<()> {
        let mut entries = rustix::fs::Dir::read_from(dir).map_err(io::Error::from)?;
        while let Some(entry) = entries.read() {
            let entry = entry.map_err(io::Error::from)?;
            let name = entry.file_name();
            if name != c"." && name != c".." {
                out.push(name.to_owned());
            }
        }
        Ok(())
    }
}

/// Open `path` read-only and non-blocking (symlinks followed), so a FIFO or a device cannot
/// stall a User-trust read, with `O_NOCTTY` (review B-m7); `O_CLOEXEC` comes from `std`.
#[cfg(feature = "store")]
pub(crate) fn open_nonblocking(path: &std::path::Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NONBLOCK | OFlags::NOCTTY).bits().cast_signed())
        .open(path)
}
