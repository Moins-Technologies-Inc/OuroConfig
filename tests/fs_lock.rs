//! The directory lock (review M2, m6): a non-blocking `flock` with a bounded, configurable
//! retry that ends in `FsError::Lock`, taken on a fresh open file description so two commits
//! through one `Dir` are serialised too. Since review B-M1 the lock is the directory's lock
//! file (`.ouro.lock` in User trust), not the directory itself.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Barrier;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use common::{USER_LOCK_FILE, names, tmp};
use ouro_config::fs::{
    Dir, Expect, FlockOperation, FsError, FsOps, Gid, LockPolicy, Mode, OFlags, OwnerSpec, RealFs,
    RenameFlags, ResolveFlags, StageTag, Stat, TxId, Uid, WriteOpts, atomic_replace,
    discard_staged, remove, stage,
};

/// Longest a bounded lock attempt may take in these tests before it counts as blocked.
const BLOCKED: Duration = Duration::from_secs(10);

fn short() -> LockPolicy {
    LockPolicy::new(3, Duration::from_millis(10)).unwrap()
}

/// Another Ouro writer of the User-trust directory `path`: a second open file description of
/// its lock file (review B-M1), holding `LOCK_EX`.
fn hold_lock(path: &Path) -> std::fs::File {
    let holder = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path.join(USER_LOCK_FILE))
        .unwrap();
    RealFs
        .flock(holder.as_fd(), FlockOperation::LockExclusive)
        .unwrap();
    holder
}

/// Run `f` on a thread and wait at most [`BLOCKED`] for it.
fn bounded<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> (T, Duration) {
    let (tx, rx) = mpsc::channel();
    let started = Instant::now();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    match rx.recv_timeout(BLOCKED) {
        Ok(value) => (value, started.elapsed()),
        Err(_) => panic!("still blocked on the directory lock after {BLOCKED:?}"),
    }
}

fn assert_lock_error(result: Result<impl std::fmt::Debug, FsError>) {
    match result {
        Err(FsError::Lock { source, .. }) => {
            assert_eq!(source.kind(), io::ErrorKind::WouldBlock, "{source:?}");
        }
        other => panic!("expected FsError::Lock, got {other:?}"),
    }
}

#[test]
fn a_held_lock_fails_the_commit_with_lock_error_within_the_bound() {
    let t = tmp();
    let _holder = hold_lock(t.path());
    let dir = Dir::open_user(&RealFs, t.path())
        .unwrap()
        .with_lock_policy(short());
    let (result, took) = bounded(move || {
        atomic_replace(
            &RealFs,
            &dir,
            c"a.toml",
            b"a = 1\n",
            &WriteOpts::default(),
            &Expect::Any,
        )
    });
    assert_lock_error(result);
    assert!(took < Duration::from_secs(2), "{took:?}");
    assert!(names(t.path()).is_empty(), "{:?}", names(t.path()));
}

#[test]
fn the_default_lock_policy_is_bounded() {
    let t = tmp();
    let _holder = hold_lock(t.path());
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let (result, _) = bounded(move || {
        atomic_replace(
            &RealFs,
            &dir,
            c"a.toml",
            b"a = 1\n",
            &WriteOpts::default(),
            &Expect::Any,
        )
    });
    assert_lock_error(result);
}

#[test]
fn remove_fails_with_lock_error_within_the_bound() {
    let t = tmp();
    std::fs::write(t.path().join("a.toml"), "x").unwrap();
    let _holder = hold_lock(t.path());
    let dir = Dir::open_user(&RealFs, t.path())
        .unwrap()
        .with_lock_policy(short());
    let (result, _) = bounded(move || remove(&RealFs, &dir, c"a.toml", &Expect::Any));
    assert_lock_error(result);
    assert_eq!(names(t.path()), ["a.toml"]);
}

#[test]
fn discard_staged_fails_with_lock_error_within_the_bound() {
    let t = tmp();
    let dir = Dir::open_user(&RealFs, t.path())
        .unwrap()
        .with_lock_policy(short());
    let tx = TxId::new("tx1").unwrap();
    let staged = stage(
        &RealFs,
        &dir,
        c"a.toml",
        b"x",
        &WriteOpts::default(),
        StageTag::Tx(tx.clone()),
    )
    .unwrap();
    drop(staged);
    let _holder = hold_lock(t.path());
    let (result, _) =
        bounded(move || discard_staged(&RealFs, &dir, &tx, c"a.toml", OwnerSpec::Preserve));
    assert_lock_error(result);
    assert_eq!(names(t.path()), [".a.toml.ouro-tx1.stage"]);
}

#[test]
fn the_commit_succeeds_when_the_holder_releases_within_the_bound() {
    let t = tmp();
    let holder = hold_lock(t.path());
    let dir = Dir::open_user(&RealFs, t.path())
        .unwrap()
        .with_lock_policy(LockPolicy::new(200, Duration::from_millis(10)).unwrap());
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        drop(holder);
    });
    let (result, _) = bounded(move || {
        atomic_replace(
            &RealFs,
            &dir,
            c"a.toml",
            b"a = 1\n",
            &WriteOpts::default(),
            &Expect::Any,
        )
    });
    release.join().unwrap();
    result.unwrap();
    assert_eq!(std::fs::read(t.path().join("a.toml")).unwrap(), b"a = 1\n");
}

/// `RealFs`, except that `renameat` (called under the lock) waits on a barrier, then sleeps.
struct SlowRename<'a> {
    entered: &'a Barrier,
}

impl FsOps for SlowRename<'_> {
    fn openat2(
        &self,
        dir: BorrowedFd<'_>,
        path: &CStr,
        flags: OFlags,
        mode: Mode,
        resolve: ResolveFlags,
    ) -> io::Result<OwnedFd> {
        RealFs.openat2(dir, path, flags, mode, resolve)
    }
    fn write_all(&self, fd: BorrowedFd<'_>, buf: &[u8]) -> io::Result<()> {
        RealFs.write_all(fd, buf)
    }
    fn fsync(&self, fd: BorrowedFd<'_>) -> io::Result<()> {
        RealFs.fsync(fd)
    }
    fn fchmod(&self, fd: BorrowedFd<'_>, mode: Mode) -> io::Result<()> {
        RealFs.fchmod(fd, mode)
    }
    fn fchown(&self, fd: BorrowedFd<'_>, uid: Option<Uid>, gid: Option<Gid>) -> io::Result<()> {
        RealFs.fchown(fd, uid, gid)
    }
    fn fstatat_nofollow(&self, dir: BorrowedFd<'_>, name: &CStr) -> io::Result<Option<Stat>> {
        RealFs.fstatat_nofollow(dir, name)
    }
    fn renameat(
        &self,
        dir: BorrowedFd<'_>,
        from: &CStr,
        to: &CStr,
        flags: RenameFlags,
    ) -> io::Result<()> {
        self.entered.wait();
        std::thread::sleep(Duration::from_millis(500));
        RealFs.renameat(dir, from, to, flags)
    }
    fn unlinkat(&self, dir: BorrowedFd<'_>, name: &CStr) -> io::Result<()> {
        RealFs.unlinkat(dir, name)
    }
    fn read_to_end(&self, fd: BorrowedFd<'_>, buf: &mut Vec<u8>, cap: u64) -> io::Result<()> {
        RealFs.read_to_end(fd, buf, cap)
    }
    fn flock(&self, fd: BorrowedFd<'_>, op: FlockOperation) -> io::Result<()> {
        RealFs.flock(fd, op)
    }
    fn mkdirat(&self, dir: BorrowedFd<'_>, name: &CStr, mode: Mode) -> io::Result<()> {
        RealFs.mkdirat(dir, name, mode)
    }
    fn read_dir_names(&self, dir: BorrowedFd<'_>, out: &mut Vec<CString>) -> io::Result<()> {
        RealFs.read_dir_names(dir, out)
    }
}

#[test]
fn two_commits_through_one_dir_are_serialised() {
    let t = tmp();
    let dir = Dir::open_user(&RealFs, t.path())
        .unwrap()
        .with_lock_policy(short());
    let entered = Barrier::new(2);
    let slow = SlowRename { entered: &entered };
    std::thread::scope(|scope| {
        let first = scope.spawn(|| {
            atomic_replace(
                &slow,
                &dir,
                c"a.toml",
                b"first\n",
                &WriteOpts::default(),
                &Expect::Any,
            )
        });
        // The first commit now holds the lock and sleeps inside `renameat`.
        entered.wait();
        let second = atomic_replace(
            &RealFs,
            &dir,
            c"b.toml",
            b"second\n",
            &WriteOpts::default(),
            &Expect::Any,
        );
        assert_lock_error(second);
        first.join().unwrap().unwrap();
    });
    assert_eq!(std::fs::read(t.path().join("a.toml")).unwrap(), b"first\n");
    assert!(!t.path().join("b.toml").exists());
}
