//! Lock scope (security review B-M1) and lock-policy bounds (B-m6).
//!
//! A commit, `remove` or `discard_staged` locks a dedicated lock file that untrusted users
//! cannot open, never the target directory itself: in User trust the directory's own
//! `.ouro.lock` (user-owned, `0600`, in a user-owned directory), for a trusted (privileged)
//! directory `<dev>-<ino>.lock` in a lock directory owned by the trusted owner. Anyone who
//! can merely open the target directory (`flock` needs no write access) can no longer stall or
//! split a privileged transaction.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::Duration;

use common::{RecFs, USER_LOCK_FILE, chmod, mode_of, my_uid, names, precreate_lock_dir, tmp};
use ouro_config::fs::{
    Dir, Expect, FlockOperation, FsError, FsOp, FsOps, FsUnsafeRule, LockDir, LockPolicy, RealFs,
    Root, StageTag, TxId, WriteOpts, atomic_replace, remove, stage,
};

fn short() -> LockPolicy {
    LockPolicy::new(3, Duration::from_millis(10)).unwrap()
}

/// Another open file description of the directory `path` itself, holding `LOCK_EX`: what any
/// local user who can open the directory could do before B-M1.
fn flock_the_directory(path: &Path) -> Dir {
    let holder = Dir::open_user(&RealFs, path).unwrap();
    RealFs
        .flock(holder.as_fd(), FlockOperation::LockExclusive)
        .unwrap();
    holder
}

/// A fixture root (`0755`) with `etc/pam.d` and `etc/security` (`0755`) and the lock
/// directory `run/ouro/fs-locks`, owned by the test's uid as the trusted owner.
fn trusted_fixture() -> (tempfile::TempDir, Root, LockDir) {
    let t = tmp();
    for d in ["etc/pam.d", "etc/security"] {
        std::fs::create_dir_all(t.path().join(d)).unwrap();
    }
    for d in ["", "etc", "etc/pam.d", "etc/security"] {
        chmod(&t.path().join(d), 0o755);
    }
    precreate_lock_dir(t.path());
    let root = Root::fixture(&RealFs, t.path()).unwrap();
    let locks = LockDir::open(
        &RealFs,
        &root,
        Path::new("run/ouro/fs-locks"),
        my_uid(t.path()),
    )
    .unwrap();
    (t, root, locks)
}

fn unsafe_rule(result: Result<impl std::fmt::Debug, FsError>) -> (FsOp, FsUnsafeRule) {
    match result {
        Err(FsError::Unsafe { op, rule, .. }) => (op, rule),
        other => panic!("expected FsError::Unsafe, got {other:?}"),
    }
}

#[test]
fn a_flock_on_the_user_directory_itself_no_longer_blocks_a_commit() {
    let t = tmp();
    let _holder = flock_the_directory(t.path());
    let dir = Dir::open_user(&RealFs, t.path())
        .unwrap()
        .with_lock_policy(short());
    atomic_replace(
        &RealFs,
        &dir,
        c"a.toml",
        b"a = 1\n",
        &WriteOpts::default(),
        &Expect::Absent,
    )
    .unwrap();
    assert_eq!(std::fs::read(t.path().join("a.toml")).unwrap(), b"a = 1\n");
}

#[test]
fn the_user_lock_file_is_owned_by_the_user_and_private() {
    let t = tmp();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    atomic_replace(
        &RealFs,
        &dir,
        c"a.toml",
        b"x",
        &WriteOpts::default(),
        &Expect::Absent,
    )
    .unwrap();
    let lock = t.path().join(USER_LOCK_FILE);
    let meta = std::fs::symlink_metadata(&lock).unwrap();
    assert!(meta.is_file());
    assert_eq!(meta.uid(), my_uid(t.path()));
    assert_eq!(mode_of(&lock) & 0o077, 0, "{:o}", mode_of(&lock));
}

/// Review R2-2: the round-2 RED version of this test (`atomic_replace`) is restored beside
/// `remove`. Round 2 had replaced it with `remove` only, because the fake owner was keyed by
/// descriptor number and `stage` keeps a duplicate of the directory descriptor, so the
/// commit saw the real owner; the fake now follows the inode.
#[test]
fn a_user_directory_owned_by_another_uid_is_not_locked() {
    let t = tmp();
    let fs = RecFs::default();
    let last = t.path().file_name().unwrap().to_str().unwrap();
    *fs.fake_owner.borrow_mut() = Some((std::ffi::CString::new(last).unwrap(), 4242));
    let dir = Dir::open_user(&fs, t.path()).unwrap();
    let result = atomic_replace(
        &fs,
        &dir,
        c"a.toml",
        b"x",
        &WriteOpts::default(),
        &Expect::Absent,
    );
    assert_eq!(
        unsafe_rule(result).1,
        FsUnsafeRule::UntrustedOwner { uid: 4242 }
    );
    assert!(!t.path().join("a.toml").exists());
    assert!(names(t.path()).is_empty(), "{:?}", names(t.path()));
    std::fs::write(t.path().join("b.toml"), "x").unwrap();
    let result = remove(&fs, &dir, c"b.toml", &Expect::Any);
    assert_eq!(
        unsafe_rule(result).1,
        FsUnsafeRule::UntrustedOwner { uid: 4242 }
    );
    assert!(t.path().join("b.toml").exists());
    assert!(!t.path().join(USER_LOCK_FILE).exists());
}

/// Review R2-2: the commit path itself checks the owner under the lock. The directory is
/// reported as another uid's only after `stage`, through every descriptor of its inode.
#[test]
fn a_user_directory_that_changes_owner_after_stage_is_refused_at_commit() {
    let t = tmp();
    let fs = RecFs::default();
    let dir = Dir::open_user(&fs, t.path()).unwrap();
    let staged = stage(
        &fs,
        &dir,
        c"a.toml",
        b"x",
        &WriteOpts::default(),
        StageTag::Random,
    )
    .unwrap();
    fs.fake_owner_of(t.path(), 4242);
    let result = staged.commit(&fs, &Expect::Absent);
    assert_eq!(
        unsafe_rule(result),
        (FsOp::Lock, FsUnsafeRule::UntrustedOwner { uid: 4242 })
    );
    assert!(!t.path().join("a.toml").exists());
    let left: Vec<String> = names(t.path())
        .into_iter()
        .filter(|n| n.ends_with(".tmp"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

#[test]
fn the_lock_file_name_is_not_a_write_target() {
    let t = tmp();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let result = stage(
        &RealFs,
        &dir,
        c".ouro.lock",
        b"x",
        &WriteOpts::default(),
        StageTag::Random,
    );
    assert_eq!(
        unsafe_rule(result),
        (FsOp::OpenTemp, FsUnsafeRule::InvalidName)
    );
}

#[test]
fn a_trusted_dir_locks_a_keyed_file_in_the_lock_dir_not_the_directory() {
    let (t, root, locks) = trusted_fixture();
    let dir = Dir::open_trusted(&RealFs, &root, Path::new("etc/pam.d"), &locks)
        .unwrap()
        .with_lock_policy(short());
    let _holder = flock_the_directory(&t.path().join("etc/pam.d"));
    atomic_replace(
        &RealFs,
        &dir,
        c"x.conf",
        b"auth required pam_deny.so\n",
        &WriteOpts::default(),
        &Expect::Absent,
    )
    .unwrap();
    let meta = std::fs::metadata(t.path().join("etc/pam.d")).unwrap();
    let key = format!("{:016x}-{:016x}.lock", meta.dev(), meta.ino());
    assert_eq!(
        names(&t.path().join("run/ouro/fs-locks")),
        std::slice::from_ref(&key)
    );
    let lock = t.path().join("run/ouro/fs-locks").join(&key);
    assert_eq!(mode_of(&lock) & 0o077, 0, "{:o}", mode_of(&lock));
    // Nothing is left in the target directory: no lock file, no temp.
    let entries: Vec<_> = std::fs::read_dir(t.path().join("etc/pam.d"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(entries, ["x.conf"]);
}

#[test]
fn holding_the_trusted_lock_file_fails_the_commit_within_the_bound() {
    let (t, root, locks) = trusted_fixture();
    let dir = Dir::open_trusted(&RealFs, &root, Path::new("etc/pam.d"), &locks)
        .unwrap()
        .with_lock_policy(short());
    let meta = std::fs::metadata(t.path().join("etc/pam.d")).unwrap();
    let key = format!("{:016x}-{:016x}.lock", meta.dev(), meta.ino());
    let holder = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(t.path().join("run/ouro/fs-locks").join(key))
        .unwrap();
    RealFs
        .flock(holder.as_fd(), FlockOperation::LockExclusive)
        .unwrap();
    let result = atomic_replace(
        &RealFs,
        &dir,
        c"x.conf",
        b"x",
        &WriteOpts::default(),
        &Expect::Absent,
    );
    match result {
        Err(FsError::Lock { source, .. }) => {
            assert_eq!(source.kind(), std::io::ErrorKind::WouldBlock);
        }
        other => panic!("expected FsError::Lock, got {other:?}"),
    }
    assert!(!t.path().join("etc/pam.d/x.conf").exists());
}

#[test]
fn the_lock_dir_is_created_private_beneath_the_root() {
    let t = tmp();
    chmod(t.path(), 0o755);
    let root = Root::fixture(&RealFs, t.path()).unwrap();
    let locks = LockDir::open(
        &RealFs,
        &root,
        Path::new("run/ouro/fs-locks"),
        my_uid(t.path()),
    )
    .unwrap();
    assert_eq!(locks.path(), Path::new("run/ouro/fs-locks"));
    assert_eq!(locks.owner(), my_uid(t.path()));
    for (dir, mode) in [
        ("run", 0o755),
        ("run/ouro", 0o755),
        ("run/ouro/fs-locks", 0o700),
    ] {
        assert_eq!(mode_of(&t.path().join(dir)), mode, "{dir}");
    }
    // Opening it again finds the same directory.
    LockDir::open(
        &RealFs,
        &root,
        Path::new("run/ouro/fs-locks"),
        my_uid(t.path()),
    )
    .unwrap();
}

#[test]
fn a_lock_dir_that_others_can_write_is_refused() {
    for mode in [0o777, 0o1777, 0o770] {
        let t = tmp();
        std::fs::create_dir_all(t.path().join("run/ouro/fs-locks")).unwrap();
        for d in ["", "run", "run/ouro"] {
            chmod(&t.path().join(d), 0o755);
        }
        chmod(&t.path().join("run/ouro/fs-locks"), mode);
        let root = Root::fixture(&RealFs, t.path()).unwrap();
        let result = LockDir::open(
            &RealFs,
            &root,
            Path::new("run/ouro/fs-locks"),
            my_uid(t.path()),
        );
        assert_eq!(
            unsafe_rule(result),
            (FsOp::OpenDir, FsUnsafeRule::OpenToOthers { mode }),
            "mode {mode:o}"
        );
    }
}

/// Security review n1: an existing lock directory must be private (`0700`), like a created
/// one; others could otherwise list which directories the helper wrote.
#[test]
fn an_existing_lock_dir_that_others_can_list_is_refused() {
    for mode in [0o755, 0o750, 0o711, 0o701] {
        let t = tmp();
        std::fs::create_dir_all(t.path().join("run/ouro/fs-locks")).unwrap();
        for d in ["", "run", "run/ouro"] {
            chmod(&t.path().join(d), 0o755);
        }
        chmod(&t.path().join("run/ouro/fs-locks"), mode);
        let root = Root::fixture(&RealFs, t.path()).unwrap();
        let result = LockDir::open(
            &RealFs,
            &root,
            Path::new("run/ouro/fs-locks"),
            my_uid(t.path()),
        );
        assert_eq!(
            unsafe_rule(result),
            (FsOp::OpenDir, FsUnsafeRule::OpenToOthers { mode }),
            "mode {mode:o}"
        );
    }
}

#[test]
fn a_directory_flock_cannot_split_a_two_directory_transaction() {
    let (t, root, locks) = trusted_fixture();
    std::fs::write(t.path().join("etc/pam.d/system-auth"), "old-a\n").unwrap();
    std::fs::write(t.path().join("etc/security/faillock.conf"), "old-b\n").unwrap();
    let open = |rel: &str| {
        Dir::open_trusted(&RealFs, &root, Path::new(rel), &locks)
            .unwrap()
            .with_lock_policy(short())
    };
    let (da, db) = (open("etc/pam.d"), open("etc/security"));
    let tx = TxId::new("tx1").unwrap();
    let opts = WriteOpts::default();
    let sa = stage(
        &RealFs,
        &da,
        c"system-auth",
        b"new-a\n",
        &opts,
        StageTag::Tx(tx.clone()),
    )
    .unwrap();
    let sb = stage(
        &RealFs,
        &db,
        c"faillock.conf",
        b"new-b\n",
        &opts,
        StageTag::Tx(tx),
    )
    .unwrap();
    // The "attacker" locks the second directory itself, as any user who can open it could.
    let _holder = flock_the_directory(&t.path().join("etc/security"));
    sa.commit(&RealFs, &Expect::Any).unwrap();
    sb.commit(&RealFs, &Expect::Any).unwrap();
    let read = |rel: &str| std::fs::read_to_string(t.path().join(rel)).unwrap();
    assert_eq!(read("etc/pam.d/system-auth"), "new-a\n");
    assert_eq!(read("etc/security/faillock.conf"), "new-b\n");
}

#[test]
fn lock_policies_without_an_upper_bound_are_refused() {
    let refused = [
        (u32::MAX, Duration::ZERO),
        (0, Duration::from_millis(10)),
        (10, Duration::ZERO),
        (10, Duration::from_secs(2)),
        (10_000, Duration::from_millis(10)),
    ];
    for (attempts, backoff) in refused {
        match LockPolicy::new(attempts, backoff) {
            Err(FsError::InvalidLockPolicy { .. }) => {}
            other => panic!("{attempts} x {backoff:?}: expected InvalidLockPolicy, got {other:?}"),
        }
    }
    let default = LockPolicy::default();
    assert_eq!(
        LockPolicy::new(50, Duration::from_millis(20)).unwrap(),
        default
    );
    assert_eq!(
        (default.attempts(), default.backoff()),
        (50, Duration::from_millis(20))
    );
    let max = LockPolicy::new(600, Duration::from_millis(100)).unwrap();
    assert_eq!(max.attempts(), 600);
}
