//! The User lock file `.ouro.lock` under deterministic races (review round 4: R3-1, R3-2,
//! R3-3, R3-6, security nits B3-n1, B3-n2).
//!
//! `RecFs::after_lock_ex` runs a step of "another process" right after a writer's
//! `flock(LOCK_EX | LOCK_NB)`, so each window of the lock protocol is hit on purpose:
//!
//! - after the lock is taken, the name must still point at the locked inode, or the writer
//!   locks the file that replaced it (M09);
//! - a repair unlinks the name only while it still points at the inode it holds, and only
//!   while that inode is still empty or hard-linked (M06, R3-1);
//! - the User directory is checked again once the lock is held (R3-3, B3-n1);
//! - a writer that finds the bad lock file busy (another writer repairing it) retries within
//!   its `LockPolicy` and then fails closed with the error naming the file (R3-6, B3-n2).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use std::cell::{Cell, RefCell};
use std::fs::File;
use std::io::Write as _;
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use common::{RecFs, USER_LOCK_FILE, chmod, mode_of, names, tmp};
use ouro_config::fs::{
    Dir, Expect, FlockOperation, FsError, FsOp, FsOps, FsUnsafeRule, LockPolicy, RealFs, StageTag,
    Staged, WriteOpts, stage,
};

/// A shared slot for a lock holder that a hook creates or drops.
type Holder = Rc<RefCell<Option<File>>>;

fn policy(attempts: u32) -> LockPolicy {
    LockPolicy::new(attempts, Duration::from_millis(1)).unwrap()
}

fn ino(path: &Path) -> u64 {
    std::fs::symlink_metadata(path).unwrap().ino()
}

/// Replace whatever `.ouro.lock` is in `dir` by a file created `0600`, `chmod`ed to `mode`,
/// holding `bytes`.
fn put_lock(dir: &Path, mode: u32, bytes: &[u8]) -> PathBuf {
    let lock = dir.join(USER_LOCK_FILE);
    let _ = std::fs::remove_file(&lock);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&lock)
        .unwrap();
    file.write_all(bytes).unwrap();
    chmod(&lock, mode);
    lock
}

/// Hold `LOCK_EX` on `path` through a descriptor of its own, as another writer would.
fn hold(path: &Path) -> File {
    let file = File::open(path).unwrap();
    RealFs
        .flock(file.as_fd(), FlockOperation::LockExclusive)
        .unwrap();
    file
}

/// What another writer does when it repairs `.ouro.lock` and then commits: unlink the name,
/// create a fresh private file and hold it.
fn replace_and_hold(lock: &Path) -> File {
    hold(&put_lock(lock.parent().unwrap(), 0o600, b""))
}

/// A User directory with a short lock policy and `a.toml` staged in it (through `RealFs`,
/// so the stage's own sweep does not run the hook).
fn staged(t: &tempfile::TempDir, attempts: u32) -> Staged {
    let dir = Dir::open_user(&RealFs, t.path())
        .unwrap()
        .with_lock_policy(policy(attempts));
    stage(
        &RealFs,
        &dir,
        c"a.toml",
        b"a = 1\n",
        &WriteOpts::default(),
        StageTag::Random,
    )
    .unwrap()
}

fn unsafe_parts(result: Result<impl std::fmt::Debug, FsError>) -> (PathBuf, FsOp, FsUnsafeRule) {
    match result {
        Err(FsError::Unsafe { path, op, rule }) => (path, op, rule),
        other => panic!("expected FsError::Unsafe, got {other:?}"),
    }
}

fn assert_lock_error(result: Result<impl std::fmt::Debug, FsError>) {
    match result {
        Err(FsError::Lock { op: FsOp::Lock, .. }) => {}
        other => panic!("expected FsError::Lock, got {other:?}"),
    }
}

/// M09: a lock taken on a file that was replaced after it was opened protects nothing; the
/// writer locks the new file instead, here held by another writer.
#[test]
fn a_lock_file_replaced_before_its_flock_returns_is_locked_anew() {
    let t = tmp();
    let staged = staged(&t, 3);
    let lock = t.path().join(USER_LOCK_FILE);
    let holder = Holder::default();
    let fs = RecFs::default();
    let (slot, at) = (holder.clone(), lock.clone());
    fs.once_after_lock_ex(move || *slot.borrow_mut() = Some(replace_and_hold(&at)));
    assert_lock_error(staged.commit(&fs, &Expect::Any));
    assert!(
        !t.path().join("a.toml").exists(),
        "committed without the lock"
    );
    let held = holder.borrow().as_ref().unwrap().metadata().unwrap().ino();
    assert_eq!(ino(&lock), held, "the other writer's lock file is kept");
    assert!(names(t.path()).is_empty(), "{:?}", names(t.path()));
}

/// M06: a repair that wins the lock on the bad inode after another writer already replaced
/// the name must not unlink the new file that the other writer holds.
#[test]
fn a_repair_never_unlinks_a_lock_file_another_writer_already_replaced() {
    let t = tmp();
    let staged = staged(&t, 3);
    let lock = put_lock(t.path(), 0o644, b"");
    let holder = Holder::default();
    let fs = RecFs::default();
    let (slot, at) = (holder.clone(), lock.clone());
    fs.once_after_lock_ex(move || *slot.borrow_mut() = Some(replace_and_hold(&at)));
    assert_lock_error(staged.commit(&fs, &Expect::Any));
    let held = holder.borrow().as_ref().unwrap().metadata().unwrap().ino();
    assert_eq!(
        ino(&lock),
        held,
        "the replaced, held lock file was unlinked"
    );
    assert_eq!(mode_of(&lock), 0o600);
    assert!(!t.path().join("a.toml").exists());
}

/// R3-1: the size and link count are checked again under the repair's lock; a lock file
/// that gained content since it was opened is kept and named.
#[test]
fn a_lock_file_that_gains_bytes_before_its_repair_is_kept() {
    let t = tmp();
    let staged = staged(&t, 3);
    let lock = put_lock(t.path(), 0o644, b"");
    let fs = RecFs::default();
    let at = lock.clone();
    fs.once_after_lock_ex(move || {
        let mut file = std::fs::OpenOptions::new().append(true).open(&at).unwrap();
        file.write_all(b"written meanwhile\n").unwrap();
    });
    let (path, op, rule) = unsafe_parts(staged.commit(&fs, &Expect::Any));
    assert_eq!(
        (path, op, rule),
        (
            lock.clone(),
            FsOp::Lock,
            FsUnsafeRule::OpenToOthers { mode: 0o644 }
        )
    );
    assert_eq!(std::fs::read(&lock).unwrap(), b"written meanwhile\n");
    assert!(!t.path().join("a.toml").exists());
}

/// R3-3, B3-n1: the User directory is checked once more while the lock is held.
#[test]
fn a_user_directory_opened_to_others_while_its_lock_is_taken_is_refused() {
    let t = tmp();
    let staged = staged(&t, 3);
    let fs = RecFs::default();
    let at = t.path().to_path_buf();
    fs.once_after_lock_ex(move || chmod(&at, 0o777));
    let (path, op, rule) = unsafe_parts(staged.commit(&fs, &Expect::Any));
    chmod(t.path(), 0o700);
    assert_eq!(
        (path.as_path(), op, rule),
        (
            t.path(),
            FsOp::Lock,
            FsUnsafeRule::OpenToOthers { mode: 0o777 }
        )
    );
    assert!(!t.path().join("a.toml").exists());
    assert!(names(t.path()).is_empty(), "{:?}", names(t.path()));
}

/// R3-6, B3-n2: the bad lock file is busy because another writer is repairing it; once that
/// writer has replaced it, this writer uses the new file instead of failing.
#[test]
fn a_writer_that_loses_the_repair_race_uses_the_repaired_lock_file() {
    let t = tmp();
    let staged = staged(&t, 3);
    let lock = put_lock(t.path(), 0o644, b"");
    let repairer = Holder::new(RefCell::new(Some(hold(&lock))));
    let fs = RecFs::default();
    let (slot, at) = (repairer.clone(), lock.clone());
    fs.once_after_lock_ex(move || {
        put_lock(at.parent().unwrap(), 0o600, b"");
        slot.borrow_mut().take();
    });
    staged.commit(&fs, &Expect::Any).unwrap();
    assert_eq!(std::fs::read(t.path().join("a.toml")).unwrap(), b"a = 1\n");
    assert_eq!(mode_of(&lock), 0o600);
}

/// R3-6, B3-n2: a busy bad lock file whose name does not move is retried after the policy's
/// backoff; once it is free it is repaired and the write goes through.
#[test]
fn a_writer_waits_for_a_busy_bad_lock_file_within_its_policy() {
    let t = tmp();
    let staged = staged(&t, 5);
    let lock = put_lock(t.path(), 0o644, b"");
    let before = ino(&lock);
    let other = Holder::new(RefCell::new(Some(hold(&lock))));
    let fs = RecFs::default();
    let (slot, mut seen) = (other.clone(), 0);
    fs.after_lock_ex(move |_| {
        seen += 1;
        if seen == 2 {
            slot.borrow_mut().take();
        }
    });
    staged.commit(&fs, &Expect::Any).unwrap();
    assert_eq!(std::fs::read(t.path().join("a.toml")).unwrap(), b"a = 1\n");
    assert_eq!(mode_of(&lock), 0o600);
    assert_ne!(ino(&lock), before, "repaired, not reused");
}

/// R3-6, B3-n2: the retries are bounded by the policy, and a bad lock file that stays held
/// still fails closed with the error naming it.
#[test]
fn a_bad_lock_file_held_past_the_policy_is_refused_after_bounded_retries() {
    let t = tmp();
    let staged = staged(&t, 3);
    let lock = put_lock(t.path(), 0o644, b"");
    let before = ino(&lock);
    let _other = hold(&lock);
    let fs = RecFs::default();
    let (path, op, rule) = unsafe_parts(staged.commit(&fs, &Expect::Any));
    assert_eq!(
        (path, op, rule),
        (
            lock.clone(),
            FsOp::Lock,
            FsUnsafeRule::OpenToOthers { mode: 0o644 }
        )
    );
    assert_eq!(
        fs.lock_ex_count(),
        3,
        "one repair attempt per policy attempt"
    );
    assert_eq!((ino(&lock), mode_of(&lock)), (before, 0o644));
    assert!(!t.path().join("a.toml").exists());
}

/// R3-6 (mutants M06c, M09e): a busy bad lock file whose name did not move is retried after
/// the policy's backoff, never in a busy loop.
#[test]
fn a_busy_bad_lock_file_is_retried_after_the_backoff() {
    let t = tmp();
    let dir = Dir::open_user(&RealFs, t.path())
        .unwrap()
        .with_lock_policy(LockPolicy::new(3, Duration::from_millis(25)).unwrap());
    let staged = stage(
        &RealFs,
        &dir,
        c"a.toml",
        b"a = 1\n",
        &WriteOpts::default(),
        StageTag::Random,
    )
    .unwrap();
    let lock = put_lock(t.path(), 0o644, b"");
    let _other = hold(&lock);
    let started = std::time::Instant::now();
    let (path, _, _) = unsafe_parts(staged.commit(&RealFs, &Expect::Any));
    assert_eq!(path, lock);
    assert!(
        started.elapsed() >= Duration::from_millis(50),
        "two backoffs of 25 ms expected, took {:?}",
        started.elapsed()
    );
}

/// R4-1 (mutant X08): when another process replaces `.ouro.lock` with a fresh bad file before
/// every `still_named` check, `Repair::Moved` retries stay within `LockPolicy::attempts()` and
/// then fail closed with `FsError::Unsafe`.
#[test]
fn a_repair_whose_lock_file_moves_every_time_stops_at_the_policy_bound() {
    let t = tmp();
    let attempts = 3;
    let staged = staged(&t, attempts);
    let lock = put_lock(t.path(), 0o644, b"");
    let fs = RecFs::default();
    let dir = t.path().to_path_buf();
    let seen = Rc::new(Cell::new(0usize));
    let seen_hook = seen.clone();
    fs.after_lock_ex(move |_| {
        let count = seen_hook.get() + 1;
        seen_hook.set(count);
        assert!(
            count <= attempts as usize + 2,
            "Repair::Moved retried past the policy bound ({count} > {attempts})"
        );
        put_lock(&dir, 0o644, b"");
    });
    let (path, op, rule) = unsafe_parts(staged.commit(&fs, &Expect::Any));
    assert_eq!(
        (path, op, rule),
        (lock, FsOp::Lock, FsUnsafeRule::OpenToOthers { mode: 0o644 })
    );
    assert_eq!(
        fs.lock_ex_count(),
        attempts as usize,
        "one flock per policy attempt"
    );
    assert_eq!(seen.get(), attempts as usize);
    assert!(!t.path().join("a.toml").exists());
}

/// R4-1 (mutant M25): if a bad `.ouro.lock` is re-planted right after repair unlinks it, the
/// writer repairs at most once (`repaired = true`) and refuses instead of looping forever.
#[test]
fn a_bad_lock_file_replanted_after_repair_is_refused_after_one_unlink() {
    let t = tmp();
    let staged = staged(&t, 5);
    let lock = put_lock(t.path(), 0o644, b"");
    let fs = RecFs::default();
    let dir = t.path().to_path_buf();
    let lock_unlinks = Rc::new(Cell::new(0usize));
    let unlinks_hook = lock_unlinks.clone();
    fs.after_unlink(move |name, result| {
        if name.to_bytes() == USER_LOCK_FILE.as_bytes() && result.is_ok() {
            let count = unlinks_hook.get() + 1;
            unlinks_hook.set(count);
            assert!(
                count <= 3,
                "Repair::Done unlinked past the single-repair bound ({count})"
            );
            put_lock(&dir, 0o644, b"");
        }
    });
    let (path, op, rule) = unsafe_parts(staged.commit(&fs, &Expect::Any));
    assert_eq!(
        (path, op, rule),
        (lock, FsOp::Lock, FsUnsafeRule::OpenToOthers { mode: 0o644 })
    );
    assert_eq!(lock_unlinks.get(), 1, "at most one repair unlink");
    assert!(!t.path().join("a.toml").exists());
}

/// R4-1: when another process replaces a valid `.ouro.lock` with a fresh private file before every
/// `still_named` check, `DirLock::acquire` retries stay within `LockPolicy::attempts()` and then
/// fail closed with `FsError::Lock` (`WouldBlock`) instead of looping forever.
#[test]
fn a_lock_file_replaced_every_time_stops_at_the_policy_bound() {
    let t = tmp();
    let attempts = 3;
    let staged = staged(&t, attempts);
    let lock = put_lock(t.path(), 0o600, b"");
    let fs = RecFs::default();
    let dir = t.path().to_path_buf();
    let seen = Rc::new(Cell::new(0usize));
    let seen_hook = seen.clone();
    fs.after_lock_ex(move |_| {
        let count = seen_hook.get() + 1;
        seen_hook.set(count);
        assert!(
            count <= attempts as usize + 2,
            "DirLock::acquire retried past the policy bound ({count} > {attempts})"
        );
        put_lock(&dir, 0o600, b"");
    });
    match staged.commit(&fs, &Expect::Any) {
        Err(FsError::Lock { path, op, source }) => {
            assert_eq!((path, op), (lock, FsOp::Lock));
            assert_eq!(source.kind(), std::io::ErrorKind::WouldBlock);
        }
        other => panic!("expected FsError::Lock(WouldBlock), got {other:?}"),
    }
    assert_eq!(
        fs.lock_ex_count(),
        attempts as usize,
        "one flock per policy attempt"
    );
    assert_eq!(seen.get(), attempts as usize);
    assert!(!t.path().join("a.toml").exists());
}
