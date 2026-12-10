//! Linux `rustix` inotify, `poll`, and `fstatfs` backend for [`super::Watcher`].
//!
//! Uses `rustix::fs::inotify`, `rustix::event::poll`, and `rustix::fs::fstatfs` directly with
//! zero `unsafe` code and a 4 KiB stack buffer for draining events (CORE-003 section 4).

use std::ffi::OsString;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;
use std::path::Path;
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
use rustix::fs::{Mode, OFlags, fstatfs, open};
use rustix::io::Errno;

/// 4 KiB stack buffer size for draining inotify events (CORE-003 section 4).
const DRAIN_BUF_BYTES: usize = 4096;

/// Linux `statfs.f_type` magic values for network filesystems where inotify events are missing
/// or unreliable (CORE-003 section 5).
const NFS_SUPER_MAGIC: i64 = 0x6969;
const SMB_SUPER_MAGIC: i64 = 0x517B;
const SMB2_SUPER_MAGIC: i64 = 0xFE53_4D42;
const CIFS_SUPER_MAGIC: i64 = 0xFF53_4D42;
const V9FS_MAGIC: i64 = 0x0102_1997;
const CEPH_SUPER_MAGIC: i64 = 0x00C3_6400;
const AFS_SUPER_MAGIC: i64 = 0x5346_414F;
const CODA_SUPER_MAGIC: i64 = 0x7375_7245;
const NCP_SUPER_MAGIC: i64 = 0x564C;

/// One decoded inotify event.
#[derive(Debug, Clone)]
pub(crate) struct RawEvent {
    pub(crate) wd: i32,
    pub(crate) flags: ReadFlags,
    pub(crate) name: Option<OsString>,
}

/// Thin OS seam for inotify, `poll`, and `fstatfs` so degradation paths (`ENOSPC`/`EMFILE`/network
/// fs) can be exercised hermetically without modifying kernel sysctls.
pub(crate) trait InotifyOps: Send + Sync {
    fn init(&self) -> Result<OwnedFd, Errno>;
    fn add_watch(&self, fd: BorrowedFd<'_>, path: &Path, flags: WatchFlags) -> Result<i32, Errno>;
    fn remove_watch(&self, fd: BorrowedFd<'_>, wd: i32) -> Result<(), Errno>;
    fn drain(&self, fd: BorrowedFd<'_>, out: &mut Vec<RawEvent>) -> Result<(), Errno>;
    fn poll_readable(&self, fd: BorrowedFd<'_>, timeout: Option<Duration>) -> Result<bool, Errno>;
    fn is_network_fs(&self, path: &Path) -> bool;
}

/// Real Linux inotify implementation backed by `rustix`.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct RealInotify;

impl InotifyOps for RealInotify {
    fn init(&self) -> Result<OwnedFd, Errno> {
        inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC)
    }

    fn add_watch(&self, fd: BorrowedFd<'_>, path: &Path, flags: WatchFlags) -> Result<i32, Errno> {
        inotify::add_watch(fd, path, flags)
    }

    fn remove_watch(&self, fd: BorrowedFd<'_>, wd: i32) -> Result<(), Errno> {
        inotify::remove_watch(fd, wd)
    }

    fn drain(&self, fd: BorrowedFd<'_>, out: &mut Vec<RawEvent>) -> Result<(), Errno> {
        let mut buf = [MaybeUninit::<u8>::uninit(); DRAIN_BUF_BYTES];
        let mut reader = inotify::Reader::new(fd, &mut buf);
        loop {
            match reader.next() {
                Ok(ev) => {
                    let name = ev
                        .file_name()
                        .map(|c| OsString::from_vec(c.to_bytes().to_vec()));
                    out.push(RawEvent {
                        wd: ev.wd(),
                        flags: ev.events(),
                        name,
                    });
                }
                Err(Errno::AGAIN) => return Ok(()),
                Err(Errno::INTR) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn poll_readable(&self, fd: BorrowedFd<'_>, timeout: Option<Duration>) -> Result<bool, Errno> {
        let ts = timeout.map(duration_to_timespec);
        let mut fds = [PollFd::new(&fd, PollFlags::IN)];
        loop {
            match poll(&mut fds, ts.as_ref()) {
                Ok(0) => return Ok(false),
                Ok(_) => return Ok(true),
                Err(Errno::INTR) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn is_network_fs(&self, path: &Path) -> bool {
        let Ok(dir_fd) = open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) else {
            return false;
        };
        let Ok(stat) = fstatfs(dir_fd.as_fd()) else {
            return false;
        };
        is_network_fs_magic(stat.f_type)
    }
}

/// Whether `f_type` from `fstatfs` is a known network filesystem magic number.
pub(crate) const fn is_network_fs_magic(f_type: i64) -> bool {
    matches!(
        f_type,
        NFS_SUPER_MAGIC
            | SMB_SUPER_MAGIC
            | SMB2_SUPER_MAGIC
            | CIFS_SUPER_MAGIC
            | V9FS_MAGIC
            | CEPH_SUPER_MAGIC
            | AFS_SUPER_MAGIC
            | CODA_SUPER_MAGIC
            | NCP_SUPER_MAGIC
    )
}

/// Convert `Duration` to a `rustix::event::Timespec`, saturating on overflow.
fn duration_to_timespec(d: Duration) -> Timespec {
    let tv_sec = i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
    let tv_nsec = i64::from(d.subsec_nanos());
    Timespec { tv_sec, tv_nsec }
}

/// Test-only inotify fault injection mode (feature `fixture-root` + `watch` only).
///
/// Used with [`crate::OpenOptions::with_watch_fault`] to exercise `ENOSPC`, `EMFILE`, and
/// network-filesystem degradation hermetically without modifying kernel sysctls.
#[cfg(feature = "fixture-root")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchFault {
    /// Fail `inotify_init1` with `EMFILE`.
    InitEmfile,
    /// Fail `inotify_init1` with `ENOSPC`.
    InitEnospc,
    /// Fail `inotify_add_watch` with `ENOSPC`.
    AddWatchEnospc,
    /// Report a network filesystem (`NFS_SUPER_MAGIC`) from `fstatfs`.
    NetworkFs,
}

/// Fault-injecting wrapper around [`RealInotify`] for hermetic degradation tests.
#[cfg(feature = "fixture-root")]
pub(crate) struct FaultInotify {
    fault: WatchFault,
}

#[cfg(feature = "fixture-root")]
impl FaultInotify {
    pub(crate) fn new(fault: WatchFault) -> Self {
        Self { fault }
    }
}

#[cfg(feature = "fixture-root")]
impl InotifyOps for FaultInotify {
    fn init(&self) -> Result<OwnedFd, Errno> {
        match self.fault {
            WatchFault::InitEmfile => Err(Errno::MFILE),
            WatchFault::InitEnospc => Err(Errno::NOSPC),
            WatchFault::AddWatchEnospc | WatchFault::NetworkFs => RealInotify.init(),
        }
    }

    fn add_watch(&self, fd: BorrowedFd<'_>, path: &Path, flags: WatchFlags) -> Result<i32, Errno> {
        match self.fault {
            WatchFault::AddWatchEnospc => Err(Errno::NOSPC),
            _ => RealInotify.add_watch(fd, path, flags),
        }
    }

    fn remove_watch(&self, fd: BorrowedFd<'_>, wd: i32) -> Result<(), Errno> {
        RealInotify.remove_watch(fd, wd)
    }

    fn drain(&self, fd: BorrowedFd<'_>, out: &mut Vec<RawEvent>) -> Result<(), Errno> {
        RealInotify.drain(fd, out)
    }

    fn poll_readable(&self, fd: BorrowedFd<'_>, timeout: Option<Duration>) -> Result<bool, Errno> {
        RealInotify.poll_readable(fd, timeout)
    }

    fn is_network_fs(&self, path: &Path) -> bool {
        match self.fault {
            WatchFault::NetworkFs => is_network_fs_magic(NFS_SUPER_MAGIC),
            _ => RealInotify.is_network_fs(path),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_fs_magic_detection() {
        assert!(is_network_fs_magic(NFS_SUPER_MAGIC));
        assert!(is_network_fs_magic(CIFS_SUPER_MAGIC));
        assert!(is_network_fs_magic(SMB2_SUPER_MAGIC));
        assert!(is_network_fs_magic(V9FS_MAGIC));
        // ext4 / tmpfs are local
        assert!(!is_network_fs_magic(0xEF53));
        assert!(!is_network_fs_magic(0x0102_1994));
    }
}
