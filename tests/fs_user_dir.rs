//! User-trust directories (review round 3: R2-1, B2-m1, n2).
//!
//! - B2-m1: a User-trust handle is refused for the effective uid 0 (root writes go through
//!   `Dir::open_trusted`), and nothing is written into a user directory that others can write.
//! - R2-1: a lock file `.ouro.lock` of the effective uid that is open to others or hard-linked
//!   is replaced by a private one under a safe repair; one that someone holds, or that is not
//!   a regular file of the effective uid, is refused with an error naming the file.
//! - n2: a `.ouro.lock` that is a directory is "not a regular file", not an `EISDIR` lock error.
//! - R3-1 (round 4): only an empty or hard-linked `.ouro.lock` is repaired; a non-empty file
//!   with one link keeps its bytes and is refused with an error naming it.
//! - R3-2 (round 4): another uid's `.ouro.lock` is never repaired.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use std::io::Write as _;
use std::os::fd::AsFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, symlink};
use std::path::{Path, PathBuf};

use common::{RecFs, USER_LOCK_FILE, chmod, mode_of, names, tmp};
use ouro_config::fs::{
    Dir, Expect, FlockOperation, FsError, FsOp, FsOps, FsUnsafeRule, ModeSpec, RealFs, WriteOpts,
    atomic_replace, remove, stage,
};

fn unsafe_parts(result: Result<impl std::fmt::Debug, FsError>) -> (PathBuf, FsOp, FsUnsafeRule) {
    match result {
        Err(FsError::Unsafe { path, op, rule }) => (path, op, rule),
        other => panic!("expected FsError::Unsafe, got {other:?}"),
    }
}

fn write_a(dir: &Dir) -> Result<ouro_config::fs::Committed, FsError> {
    atomic_replace(
        &RealFs,
        dir,
        c"a.toml",
        b"a = 1\n",
        &WriteOpts::default(),
        &Expect::Any,
    )
}

/// A private lock file `.ouro.lock` in `dir`, then `mode`.
fn lock_file_with_mode(dir: &Path, mode: u32) -> PathBuf {
    lock_file_with(dir, mode, b"")
}

/// A private lock file `.ouro.lock` in `dir` holding `bytes`, then `mode`.
fn lock_file_with(dir: &Path, mode: u32, bytes: &[u8]) -> PathBuf {
    let lock = dir.join(USER_LOCK_FILE);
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

#[test]
fn user_directory_handles_are_refused_for_root() {
    let t = tmp();
    let fs = RecFs::default();
    fs.fake_euid.set(Some(0));
    let (path, op, rule) = unsafe_parts(Dir::open_user(&fs, t.path()));
    assert_eq!(
        (path.as_path(), op, rule),
        (t.path(), FsOp::OpenDir, FsUnsafeRule::RootUserDir)
    );
    let target = t.path().join("a/b");
    let (_, op, rule) = unsafe_parts(Dir::create_user(&fs, &target, ModeSpec::Exact(0o700)));
    assert_eq!((op, rule), (FsOp::CreateDir, FsUnsafeRule::RootUserDir));
    assert!(
        !t.path().join("a").exists(),
        "nothing may be created for root"
    );
}

#[test]
fn nothing_is_written_into_a_user_directory_that_others_can_write() {
    for mode in [0o777, 0o775, 0o757, 0o770, 0o1777, 0o1770] {
        let t = tmp();
        std::fs::write(t.path().join("old.toml"), "x").unwrap();
        chmod(t.path(), mode);
        let dir = Dir::open_user(&RealFs, t.path()).unwrap();
        let staged = stage(
            &RealFs,
            &dir,
            c"a.toml",
            b"x",
            &WriteOpts::default(),
            ouro_config::fs::StageTag::Random,
        );
        let (path, op, rule) = unsafe_parts(staged);
        assert_eq!(
            (path.as_path(), op, rule),
            (
                t.path(),
                FsOp::OpenTemp,
                FsUnsafeRule::OpenToOthers { mode }
            ),
            "mode {mode:o}"
        );
        let (_, op, rule) = unsafe_parts(remove(&RealFs, &dir, c"old.toml", &Expect::Any));
        assert_eq!(
            (op, rule),
            (FsOp::Unlink, FsUnsafeRule::OpenToOthers { mode }),
            "mode {mode:o}"
        );
        assert!(t.path().join("old.toml").exists());
        assert!(!t.path().join(USER_LOCK_FILE).exists(), "mode {mode:o}");
        assert_eq!(names(t.path()), ["old.toml"], "mode {mode:o}");
        chmod(t.path(), 0o700);
    }
}

#[test]
fn a_private_directory_that_others_can_enter_is_still_written() {
    let t = tmp();
    chmod(t.path(), 0o755);
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    write_a(&dir).unwrap();
    assert_eq!(names(t.path()), ["a.toml"]);
}

#[test]
fn a_lock_file_that_became_readable_by_others_is_repaired() {
    let t = tmp();
    let lock = lock_file_with_mode(t.path(), 0o644);
    let before = std::fs::metadata(&lock).unwrap().ino();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    write_a(&dir).unwrap();
    assert_eq!(std::fs::read(t.path().join("a.toml")).unwrap(), b"a = 1\n");
    let meta = std::fs::symlink_metadata(&lock).unwrap();
    assert!(meta.is_file());
    assert_eq!(mode_of(&lock) & 0o077, 0, "{:o}", mode_of(&lock));
    assert_eq!(meta.nlink(), 1);
    assert_ne!(
        meta.ino(),
        before,
        "the readable inode is replaced, not reused"
    );
    // Later writes use the repaired lock file as it is.
    write_a(&dir).unwrap();
    assert_eq!(std::fs::metadata(&lock).unwrap().ino(), meta.ino());
}

#[test]
fn a_hard_linked_lock_file_is_repaired_and_the_other_link_is_kept() {
    let t = tmp();
    let lock = lock_file_with_mode(t.path(), 0o600);
    std::fs::create_dir(t.path().join("backup")).unwrap();
    let other = t.path().join("backup").join(USER_LOCK_FILE);
    std::fs::hard_link(&lock, &other).unwrap();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    write_a(&dir).unwrap();
    let meta = std::fs::symlink_metadata(&lock).unwrap();
    assert_eq!(meta.nlink(), 1);
    assert_eq!(mode_of(&lock) & 0o077, 0);
    let kept = std::fs::symlink_metadata(&other).unwrap();
    assert_eq!(kept.nlink(), 1, "the backup keeps its own link");
    assert_ne!(kept.ino(), meta.ino());
}

#[test]
fn a_bad_lock_file_that_someone_holds_is_refused_and_named() {
    let t = tmp();
    let lock = lock_file_with_mode(t.path(), 0o644);
    let holder = std::fs::File::open(&lock).unwrap();
    RealFs
        .flock(holder.as_fd(), FlockOperation::LockExclusive)
        .unwrap();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let (path, op, rule) = unsafe_parts(write_a(&dir));
    assert_eq!(
        (path, op, rule),
        (
            lock.clone(),
            FsOp::Lock,
            FsUnsafeRule::OpenToOthers { mode: 0o644 }
        )
    );
    assert!(!t.path().join("a.toml").exists());
    assert_eq!(mode_of(&lock), 0o644, "a held lock file is left alone");
}

#[test]
fn a_symlinked_lock_file_is_refused_and_never_followed() {
    let t = tmp();
    let elsewhere = t.path().join("elsewhere");
    symlink(&elsewhere, t.path().join(USER_LOCK_FILE)).unwrap();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let (path, op, rule) = unsafe_parts(write_a(&dir));
    assert_eq!(
        (path, op, rule),
        (
            t.path().join(USER_LOCK_FILE),
            FsOp::Lock,
            FsUnsafeRule::SymlinkOrMagicLink
        )
    );
    assert!(!elsewhere.exists());
    assert!(!t.path().join("a.toml").exists());
}

/// Security review n2.
#[test]
fn a_lock_file_that_is_a_directory_is_not_a_regular_file() {
    let t = tmp();
    std::fs::create_dir(t.path().join(USER_LOCK_FILE)).unwrap();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let (path, op, rule) = unsafe_parts(write_a(&dir));
    assert_eq!(
        (path, op, rule),
        (
            t.path().join(USER_LOCK_FILE),
            FsOp::Lock,
            FsUnsafeRule::NotRegularFile
        )
    );
    assert!(t.path().join(USER_LOCK_FILE).is_dir());
}

/// Review R3-1: lock files this crate creates are always empty, so a non-empty `.ouro.lock`
/// with one link is not ours to delete. It is refused, named, and keeps its bytes.
#[test]
fn a_non_empty_lock_file_is_refused_and_its_bytes_are_kept() {
    let t = tmp();
    let data = b"user data under the reserved name\n";
    assert_eq!(data.len(), 34);
    let lock = lock_file_with(t.path(), 0o644, data);
    let before = std::fs::metadata(&lock).unwrap().ino();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let (path, op, rule) = unsafe_parts(write_a(&dir));
    assert_eq!(
        (path, op, rule),
        (
            lock.clone(),
            FsOp::Lock,
            FsUnsafeRule::OpenToOthers { mode: 0o644 }
        )
    );
    assert_eq!(std::fs::read(&lock).unwrap(), data);
    assert_eq!(std::fs::metadata(&lock).unwrap().ino(), before);
    assert!(!t.path().join("a.toml").exists());
}

/// Review R3-1: a non-empty `.ouro.lock` with a second link is still repaired, because the
/// other link keeps the bytes.
#[test]
fn a_non_empty_hard_linked_lock_file_is_repaired_and_the_other_link_keeps_the_bytes() {
    let t = tmp();
    let lock = lock_file_with(t.path(), 0o600, b"precious");
    std::fs::create_dir(t.path().join("keep")).unwrap();
    let other = t.path().join("keep/precious.txt");
    std::fs::hard_link(&lock, &other).unwrap();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    write_a(&dir).unwrap();
    assert_eq!(std::fs::read(&other).unwrap(), b"precious");
    assert_eq!(std::fs::metadata(&other).unwrap().nlink(), 1);
    let meta = std::fs::symlink_metadata(&lock).unwrap();
    assert_eq!((meta.nlink(), meta.len(), mode_of(&lock)), (1, 0, 0o600));
}

/// Review R3-2 (mutant M08): a readable, empty `.ouro.lock` of another uid is refused and
/// never unlinked, though it would be repairable if it were the user's.
#[test]
fn another_uids_lock_file_is_never_repaired() {
    let t = tmp();
    let lock = lock_file_with_mode(t.path(), 0o644);
    let before = std::fs::metadata(&lock).unwrap().ino();
    let fs = RecFs::default();
    fs.fake_owner_of(&lock, 4242);
    let dir = Dir::open_user(&fs, t.path()).unwrap();
    let result = atomic_replace(
        &fs,
        &dir,
        c"a.toml",
        b"a = 1\n",
        &WriteOpts::default(),
        &Expect::Any,
    );
    let (path, op, rule) = unsafe_parts(result);
    assert_eq!(
        (path, op, rule),
        (
            lock.clone(),
            FsOp::Lock,
            FsUnsafeRule::UntrustedOwner { uid: 4242 }
        )
    );
    assert_eq!(std::fs::metadata(&lock).unwrap().ino(), before, "unlinked");
    assert_eq!(mode_of(&lock), 0o644);
    assert!(!t.path().join("a.toml").exists());
}

/// Review R3-3 (mutant M03): the directory is checked before the lock file is opened too,
/// so a directory that turned bad before its first lock never gets a `.ouro.lock`. A `Tx`
/// stage takes no lock, so here the commit's lock is the first one.
#[test]
fn a_directory_that_turns_bad_before_its_first_lock_gets_no_lock_file() {
    let t = tmp();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let staged = stage(
        &RealFs,
        &dir,
        c"a.toml",
        b"a = 1\n",
        &WriteOpts::default(),
        ouro_config::fs::StageTag::Tx(ouro_config::fs::TxId::new("tx4").unwrap()),
    )
    .unwrap();
    assert!(!t.path().join(USER_LOCK_FILE).exists());
    chmod(t.path(), 0o770);
    let (path, op, rule) = unsafe_parts(staged.commit(&RealFs, &Expect::Any));
    chmod(t.path(), 0o700);
    assert_eq!(
        (path.as_path(), op, rule),
        (
            t.path(),
            FsOp::Lock,
            FsUnsafeRule::OpenToOthers { mode: 0o770 }
        )
    );
    assert!(!t.path().join(USER_LOCK_FILE).exists(), "lock file created");
    assert!(!t.path().join("a.toml").exists());
}

/// Review R4-3 (mutant X11): a FIFO named `.ouro.lock` is not a regular file, so it is refused
/// with `NotRegularFile` without blocking (`O_NONBLOCK`) and is never unlinked by repair.
#[test]
fn a_fifo_lock_file_is_refused_without_blocking_and_kept() {
    let t = tmp();
    let lock = t.path().join(USER_LOCK_FILE);
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &lock,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o644),
        0,
    )
    .unwrap();
    let before = std::fs::symlink_metadata(&lock).unwrap().ino();
    let dir_path = t.path().to_path_buf();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let dir = Dir::open_user(&RealFs, &dir_path).unwrap();
        let _ = tx.send(write_a(&dir));
    });
    let result = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .unwrap_or_else(|_| panic!("write blocked on a FIFO .ouro.lock"));
    let (path, op, rule) = unsafe_parts(result);
    assert_eq!(
        (path, op, rule),
        (lock.clone(), FsOp::Lock, FsUnsafeRule::NotRegularFile)
    );
    let meta = std::fs::symlink_metadata(&lock).unwrap();
    assert!(meta.file_type().is_fifo(), "FIFO must be kept");
    assert_eq!(meta.ino(), before, "FIFO was unlinked or replaced");
    assert!(!t.path().join("a.toml").exists());
}
