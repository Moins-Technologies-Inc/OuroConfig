//! Shared test helpers: temp fixtures and a recording, fault-injecting `FsOps` wrapper.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers; each test binary uses a different subset"
)]

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use ouro_config::fs::{
    FlockOperation, FsOps, Gid, Mode, OFlags, RealFs, RenameFlags, ResolveFlags, Stat, Uid,
};

/// A fresh temp dir under `$TMPDIR`.
pub fn tmp() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

/// Uid owning files this process creates.
pub fn my_uid(dir: &Path) -> u32 {
    std::fs::metadata(dir).unwrap().uid()
}

/// Gid owning files this process creates.
pub fn my_gid(dir: &Path) -> u32 {
    std::fs::metadata(dir).unwrap().gid()
}

/// Write `content` to `path`, creating parents.
pub fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

/// Set the permission bits of `path`.
pub fn chmod(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Permission bits of `path` (no symlink follow).
pub fn mode_of(path: &Path) -> u32 {
    std::fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

/// Create the lock directory `run/ouro/fs-locks` of a fixture root as `LockDir::open` would
/// (`0755`, `0755`, `0700`), so tests of other rules do not depend on its creation.
pub fn precreate_lock_dir(root: &Path) {
    std::fs::create_dir_all(root.join("run/ouro/fs-locks")).unwrap();
    for (dir, mode) in [
        ("run", 0o755),
        ("run/ouro", 0o755),
        ("run/ouro/fs-locks", 0o700),
    ] {
        chmod(&root.join(dir), mode);
    }
}

/// Name of the permanent per-directory lock file of User-trust writes (review B-M1).
pub const USER_LOCK_FILE: &str = ".ouro.lock";

/// Sorted entry names of `dir`, without the directory's lock file [`USER_LOCK_FILE`] (a
/// permanent, documented fixture of every directory a User-trust writer committed into; the
/// lock tests check it on its own).
pub fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|name| name != USER_LOCK_FILE)
        .collect();
    v.sort();
    v
}

/// A hook of [`RecFs::after_flock_ex`].
pub type FlockHook = Box<dyn FnMut(&io::Result<()>)>;

/// A hook of [`RecFs::after_unlinkat`].
pub type UnlinkHook = Box<dyn FnMut(&CStr, &io::Result<()>)>;

/// `FsOps` wrapper over `RealFs` that records every call and can inject failures.
#[derive(Default)]
pub struct RecFs {
    /// Names of the calls made, in order.
    pub calls: RefCell<Vec<&'static str>>,
    /// Fail the call with this 0-based index (any operation) with `EIO`.
    pub fail_at: Cell<Option<usize>>,
    /// Fail every call of this operation with this errno.
    pub fail_op: RefCell<Option<(&'static str, i32)>>,
    /// Fail `fsync` of directories only, with `EIO`.
    pub fail_dir_fsync: Cell<bool>,
    /// Report this owner uid from `fstat` for the inode of anything opened by this final
    /// name, through every descriptor of it (duplicates included; review R2-2: keyed by
    /// descriptor number, a `dup` kept by `stage` saw the real owner).
    pub fake_owner: RefCell<Option<(CString, u32)>>,
    faked_inodes: RefCell<HashMap<(u64, u64), u32>>,
    /// Report this effective uid from `geteuid`.
    pub fake_euid: Cell<Option<u32>>,
    /// Report this effective gid from `getegid` (review R3-4).
    pub fake_egid: Cell<Option<u32>>,
    /// Run after every `flock(LOCK_EX | LOCK_NB)`, with its result, before it is returned: a
    /// deterministic stand-in for another process acting between that `flock` and the
    /// writer's next call (review R3-2, R3-3, R3-6). Set it with [`RecFs::after_lock_ex`].
    pub after_flock_ex: RefCell<Option<FlockHook>>,
    /// Run after every `unlinkat`, with the entry name and its result, before it is returned: a
    /// deterministic stand-in for another process acting right after an unlink (review R4-1). Set
    /// it with [`RecFs::after_unlink`].
    pub after_unlinkat: RefCell<Option<UnlinkHook>>,
    /// Report this `(uid, gid)` from `fstatat_nofollow` for this name.
    pub fake_ids: RefCell<Option<(CString, u32, u32)>>,
    /// Every `fchown` request, as `(uid, gid)`.
    pub fchowns: RefCell<Vec<(Option<u32>, Option<u32>)>>,
    /// Record `fchown` but do not call it (succeeds).
    pub fchown_noop: Cell<bool>,
    /// Record `fchmod` but do not call it (succeeds).
    pub fchmod_noop: Cell<bool>,
    /// Every `openat2`, as `(path, flags)`.
    pub opens: RefCell<Vec<(CString, OFlags)>>,
    /// Every `flock` operation, in order.
    pub flocks: RefCell<Vec<FlockOperation>>,
}

impl RecFs {
    /// Every `openat2` of a non-directory (a file read, a temp, a lock file) whose flags lack
    /// `O_NOCTTY` (review B-m7).
    pub fn opens_without_noctty(&self) -> Vec<(CString, OFlags)> {
        self.opens
            .borrow()
            .iter()
            .filter(|(_, flags)| {
                !flags.contains(OFlags::DIRECTORY) && !flags.contains(OFlags::NOCTTY)
            })
            .cloned()
            .collect()
    }

    /// Report `uid` as the owner of the inode at `path` from every later `fstat` of any
    /// descriptor of it (duplicates included), from now on.
    pub fn fake_owner_of(&self, path: &Path, uid: u32) {
        let meta = std::fs::symlink_metadata(path).unwrap();
        self.faked_inodes
            .borrow_mut()
            .insert((meta.dev(), meta.ino()), uid);
    }

    /// Run `hook` after every later `flock(LOCK_EX | LOCK_NB)` through this fake, with its
    /// result (the real `flock` has already happened).
    pub fn after_lock_ex(&self, hook: impl FnMut(&io::Result<()>) + 'static) {
        *self.after_flock_ex.borrow_mut() = Some(Box::new(hook));
    }

    /// Run `hook` after every later `unlinkat` through this fake, with the name and its result
    /// (the real `unlinkat` has already happened).
    pub fn after_unlink(&self, hook: impl FnMut(&CStr, &io::Result<()>) + 'static) {
        *self.after_unlinkat.borrow_mut() = Some(Box::new(hook));
    }

    /// Run `act` once, after the next `flock(LOCK_EX | LOCK_NB)` through this fake.
    pub fn once_after_lock_ex(&self, act: impl FnOnce() + 'static) {
        let mut act = Some(act);
        self.after_lock_ex(move |_| {
            if let Some(act) = act.take() {
                act();
            }
        });
    }

    /// Number of `flock(LOCK_EX | LOCK_NB)` calls so far.
    pub fn lock_ex_count(&self) -> usize {
        self.flocks
            .borrow()
            .iter()
            .filter(|op| **op == FlockOperation::NonBlockingLockExclusive)
            .count()
    }

    /// Number of calls of operation `op` so far.
    pub fn count(&self, op: &str) -> usize {
        self.calls.borrow().iter().filter(|c| **c == op).count()
    }

    fn enter(&self, op: &'static str) -> io::Result<()> {
        let index = {
            let mut calls = self.calls.borrow_mut();
            calls.push(op);
            calls.len() - 1
        };
        if self.fail_at.get() == Some(index) {
            return Err(io::Error::from_raw_os_error(5));
        }
        if let Some((fail, errno)) = *self.fail_op.borrow()
            && fail == op
        {
            return Err(io::Error::from_raw_os_error(errno));
        }
        Ok(())
    }
}

impl FsOps for RecFs {
    fn openat2(
        &self,
        dir: BorrowedFd<'_>,
        path: &CStr,
        flags: OFlags,
        mode: Mode,
        resolve: ResolveFlags,
    ) -> io::Result<OwnedFd> {
        self.enter("openat2")?;
        self.opens.borrow_mut().push((path.to_owned(), flags));
        let fd = RealFs.openat2(dir, path, flags, mode, resolve)?;
        if let Some((name, uid)) = &*self.fake_owner.borrow() {
            let last = path
                .to_bytes()
                .rsplit(|b| *b == b'/')
                .next()
                .unwrap_or_default();
            if last == name.to_bytes() {
                let stat = RealFs.fstat(fd.as_fd())?;
                self.faked_inodes
                    .borrow_mut()
                    .insert((stat.st_dev, stat.st_ino), *uid);
            }
        }
        Ok(fd)
    }
    fn write_all(&self, fd: BorrowedFd<'_>, buf: &[u8]) -> io::Result<()> {
        self.enter("write_all")?;
        RealFs.write_all(fd, buf)
    }
    fn fsync(&self, fd: BorrowedFd<'_>) -> io::Result<()> {
        self.enter("fsync")?;
        if self.fail_dir_fsync.get() && RealFs.fstat(fd)?.st_mode & 0o170000 == 0o040000 {
            return Err(io::Error::from_raw_os_error(5));
        }
        RealFs.fsync(fd)
    }
    fn fchmod(&self, fd: BorrowedFd<'_>, mode: Mode) -> io::Result<()> {
        self.enter("fchmod")?;
        if self.fchmod_noop.get() {
            return Ok(());
        }
        RealFs.fchmod(fd, mode)
    }
    fn fchown(&self, fd: BorrowedFd<'_>, uid: Option<Uid>, gid: Option<Gid>) -> io::Result<()> {
        self.enter("fchown")?;
        self.fchowns
            .borrow_mut()
            .push((uid.map(Uid::as_raw), gid.map(Gid::as_raw)));
        if self.fchown_noop.get() {
            return Ok(());
        }
        RealFs.fchown(fd, uid, gid)
    }
    fn fstatat_nofollow(&self, dir: BorrowedFd<'_>, name: &CStr) -> io::Result<Option<Stat>> {
        self.enter("fstatat_nofollow")?;
        let mut stat = RealFs.fstatat_nofollow(dir, name)?;
        if let (Some(found), Some((faked, uid, gid))) = (stat.as_mut(), &*self.fake_ids.borrow())
            && faked.as_c_str() == name
        {
            found.st_uid = *uid;
            found.st_gid = *gid;
        }
        Ok(stat)
    }
    fn renameat(
        &self,
        dir: BorrowedFd<'_>,
        from: &CStr,
        to: &CStr,
        flags: RenameFlags,
    ) -> io::Result<()> {
        self.enter("renameat")?;
        RealFs.renameat(dir, from, to, flags)
    }
    fn unlinkat(&self, dir: BorrowedFd<'_>, name: &CStr) -> io::Result<()> {
        self.enter("unlinkat")?;
        let result = RealFs.unlinkat(dir, name);
        let hook = self.after_unlinkat.borrow_mut().take();
        if let Some(mut hook) = hook {
            hook(name, &result);
            let mut slot = self.after_unlinkat.borrow_mut();
            if slot.is_none() {
                *slot = Some(hook);
            }
        }
        result
    }
    fn read_to_end(&self, fd: BorrowedFd<'_>, buf: &mut Vec<u8>, cap: u64) -> io::Result<()> {
        self.enter("read_to_end")?;
        RealFs.read_to_end(fd, buf, cap)
    }
    fn flock(&self, fd: BorrowedFd<'_>, op: FlockOperation) -> io::Result<()> {
        self.enter("flock")?;
        self.flocks.borrow_mut().push(op);
        let result = RealFs.flock(fd, op);
        if op == FlockOperation::NonBlockingLockExclusive {
            // Taken out while it runs, so the hook may use this fake itself.
            let hook = self.after_flock_ex.borrow_mut().take();
            if let Some(mut hook) = hook {
                hook(&result);
                let mut slot = self.after_flock_ex.borrow_mut();
                if slot.is_none() {
                    *slot = Some(hook);
                }
            }
        }
        result
    }
    fn mkdirat(&self, dir: BorrowedFd<'_>, name: &CStr, mode: Mode) -> io::Result<()> {
        self.enter("mkdirat")?;
        RealFs.mkdirat(dir, name, mode)
    }
    fn read_dir_names(&self, dir: BorrowedFd<'_>, out: &mut Vec<CString>) -> io::Result<()> {
        self.enter("read_dir_names")?;
        RealFs.read_dir_names(dir, out)
    }
    fn fstat(&self, fd: BorrowedFd<'_>) -> io::Result<Stat> {
        self.enter("fstat")?;
        let mut stat = RealFs.fstat(fd)?;
        if let Some(uid) = self.faked_inodes.borrow().get(&(stat.st_dev, stat.st_ino)) {
            stat.st_uid = *uid;
        }
        Ok(stat)
    }
    fn geteuid(&self) -> u32 {
        self.fake_euid.get().unwrap_or_else(|| RealFs.geteuid())
    }
    fn getegid(&self) -> u32 {
        self.fake_egid.get().unwrap_or_else(|| RealFs.getegid())
    }
}
