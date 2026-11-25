//! Commit outcomes and stage durability (security review B-M2, B-m4, B-m5, B-m7).
//!
//! A failure after the rename or unlink is `FsError::CommittedUnverified` (the change is on disk),
//! never an error that looks like a failure before it; the committed fingerprint is
//! taken from the descriptor that was read back. A `Tx` stage is durable when `stage`
//! returns. Errors name the temp when the temp is the problem. Every file open sets
//! `O_NOCTTY`.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use std::cell::Cell;
use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use common::{RecFs, chmod, my_gid, my_uid, names, precreate_lock_dir, tmp};
use ouro_config::fs::{
    Dir, Expect, FlockOperation, FsError, FsOp, FsOps, Gid, LockDir, Mode, OFlags, OwnerSpec,
    RealFs, RenameFlags, ResolveFlags, Root, StageTag, Stat, TxId, Uid, WriteOpts, atomic_replace,
    discard_staged, fingerprint, remove, stage,
};

/// `RealFs`, except that the chosen call fails with `EIO` once the rename has happened (or,
/// for `fail_stat_before`, under the commit's lock before it).
#[derive(Default)]
struct AfterRename {
    renamed: Cell<bool>,
    locked: Cell<bool>,
    fail_read_after: bool,
    fail_fstat_after: bool,
    fail_stat_before: bool,
}

fn eio() -> io::Error {
    io::Error::from_raw_os_error(5)
}

impl FsOps for AfterRename {
    fn openat2(
        &self,
        d: BorrowedFd<'_>,
        p: &CStr,
        f: OFlags,
        m: Mode,
        r: ResolveFlags,
    ) -> io::Result<OwnedFd> {
        RealFs.openat2(d, p, f, m, r)
    }
    fn write_all(&self, fd: BorrowedFd<'_>, b: &[u8]) -> io::Result<()> {
        RealFs.write_all(fd, b)
    }
    fn fsync(&self, fd: BorrowedFd<'_>) -> io::Result<()> {
        RealFs.fsync(fd)
    }
    fn fchmod(&self, fd: BorrowedFd<'_>, m: Mode) -> io::Result<()> {
        RealFs.fchmod(fd, m)
    }
    fn fchown(&self, fd: BorrowedFd<'_>, u: Option<Uid>, g: Option<Gid>) -> io::Result<()> {
        RealFs.fchown(fd, u, g)
    }
    fn fstatat_nofollow(&self, d: BorrowedFd<'_>, n: &CStr) -> io::Result<Option<Stat>> {
        if self.fail_stat_before && self.locked.get() && !self.renamed.get() {
            return Err(eio());
        }
        RealFs.fstatat_nofollow(d, n)
    }
    fn renameat(&self, d: BorrowedFd<'_>, a: &CStr, b: &CStr, f: RenameFlags) -> io::Result<()> {
        RealFs.renameat(d, a, b, f)?;
        self.renamed.set(true);
        Ok(())
    }
    fn unlinkat(&self, d: BorrowedFd<'_>, n: &CStr) -> io::Result<()> {
        RealFs.unlinkat(d, n)
    }
    fn read_to_end(&self, fd: BorrowedFd<'_>, b: &mut Vec<u8>, c: u64) -> io::Result<()> {
        if self.fail_read_after && self.renamed.get() {
            return Err(eio());
        }
        RealFs.read_to_end(fd, b, c)
    }
    fn flock(&self, fd: BorrowedFd<'_>, op: FlockOperation) -> io::Result<()> {
        RealFs.flock(fd, op)?;
        if op == FlockOperation::NonBlockingLockExclusive {
            self.locked.set(true);
        }
        Ok(())
    }
    fn mkdirat(&self, d: BorrowedFd<'_>, n: &CStr, m: Mode) -> io::Result<()> {
        RealFs.mkdirat(d, n, m)
    }
    fn read_dir_names(&self, d: BorrowedFd<'_>, o: &mut Vec<CString>) -> io::Result<()> {
        RealFs.read_dir_names(d, o)
    }
    fn fstat(&self, fd: BorrowedFd<'_>) -> io::Result<Stat> {
        if self.fail_fstat_after && self.renamed.get() {
            return Err(eio());
        }
        RealFs.fstat(fd)
    }
}

/// Stage `new` over `old` with `opts` (plain `RealFs`), then commit through `fs`.
fn commit_through(
    fs: &AfterRename,
    opts: &WriteOpts,
) -> (
    tempfile::TempDir,
    Result<ouro_config::fs::Committed, FsError>,
) {
    let t = tmp();
    std::fs::write(t.path().join("t.conf"), "old\n").unwrap();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let staged = stage(&RealFs, &dir, c"t.conf", b"new\n", opts, StageTag::Random).unwrap();
    let result = staged.commit(fs, &Expect::Any);
    (t, result)
}

fn content(t: &tempfile::TempDir) -> String {
    std::fs::read_to_string(t.path().join("t.conf")).unwrap()
}

#[test]
fn a_read_back_failure_after_the_rename_is_committed_unverified() {
    let fs = AfterRename {
        fail_read_after: true,
        ..AfterRename::default()
    };
    let (t, result) = commit_through(&fs, &WriteOpts::default());
    let err = result.unwrap_err();
    assert!(err.is_committed(), "{err:?}");
    match &err {
        FsError::CommittedUnverified { path, source, .. } => {
            assert_eq!(path, &t.path().join("t.conf"));
            assert_eq!(source.op(), Some(FsOp::ReadBack), "{source:?}");
        }
        other => panic!("expected CommittedUnverified, got {other:?}"),
    }
    assert_eq!(err.op(), Some(FsOp::ReadBack));
    assert_eq!(content(&t), "new\n");
}

#[test]
fn a_stat_failure_after_the_rename_is_committed_unverified() {
    let fs = AfterRename {
        fail_fstat_after: true,
        ..AfterRename::default()
    };
    let opts = WriteOpts {
        read_back: false,
        ..WriteOpts::default()
    };
    let (t, result) = commit_through(&fs, &opts);
    let err = result.unwrap_err();
    assert!(
        matches!(err, FsError::CommittedUnverified { .. }),
        "{err:?}"
    );
    assert!(err.is_committed());
    assert_eq!(content(&t), "new\n");
}

#[test]
fn a_failure_before_the_rename_is_not_committed() {
    let fs = AfterRename {
        fail_stat_before: true,
        ..AfterRename::default()
    };
    let (t, result) = commit_through(&fs, &WriteOpts::default());
    let err = result.unwrap_err();
    assert!(!err.is_committed(), "{err:?}");
    assert!(
        !matches!(err, FsError::CommittedUnverified { .. }),
        "{err:?}"
    );
    assert_eq!(content(&t), "old\n");
    assert_eq!(names(t.path()), ["t.conf"]);
}

#[test]
fn the_fingerprint_comes_from_the_descriptor_read_back_not_a_second_lookup() {
    let t = tmp();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let fs = RecFs::default();
    let done = atomic_replace(
        &fs,
        &dir,
        c"t.conf",
        b"new\n",
        &WriteOpts::default(),
        &Expect::Absent,
    )
    .unwrap();
    let calls = fs.calls.borrow();
    let renamed = calls.iter().position(|c| *c == "renameat").unwrap();
    let after: Vec<_> = calls.get(renamed..).unwrap().to_vec();
    assert!(!after.contains(&"fstatat_nofollow"), "{after:?}");
    let meta = std::fs::metadata(t.path().join("t.conf")).unwrap();
    assert_eq!(
        (done.fingerprint.dev, done.fingerprint.ino),
        (meta.dev(), meta.ino())
    );
    let stat = RealFs
        .fstatat_nofollow(dir.as_fd(), c"t.conf")
        .unwrap()
        .unwrap();
    assert_eq!(done.fingerprint, fingerprint(&stat, b"new\n"));
}

#[test]
fn a_tx_stage_is_durable_when_stage_returns() {
    let t = tmp();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let fs = RecFs::default();
    fs.fail_dir_fsync.set(true);
    let tx = TxId::new("tx1").unwrap();
    let err = stage(
        &fs,
        &dir,
        c"a.toml",
        b"x",
        &WriteOpts::default(),
        StageTag::Tx(tx),
    )
    .unwrap_err();
    assert_eq!(err.op(), Some(FsOp::FsyncDir), "{err:?}");
    assert!(names(t.path()).is_empty(), "{:?}", names(t.path()));
    // A random temp needs no directory sync before its commit.
    let fs = RecFs::default();
    fs.fail_dir_fsync.set(true);
    let staged = stage(
        &fs,
        &dir,
        c"a.toml",
        b"x",
        &WriteOpts::default(),
        StageTag::Random,
    )
    .unwrap();
    staged.abort(&RealFs).unwrap();
}

#[test]
fn a_pre_created_stage_name_is_reported_as_a_stage_file() {
    let t = tmp();
    std::fs::write(t.path().join(".a.conf.ouro-tx9.stage"), "x").unwrap();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let err = stage(
        &RealFs,
        &dir,
        c"a.conf",
        b"a\n",
        &WriteOpts::default(),
        StageTag::Tx(TxId::new("tx9").unwrap()),
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            FsError::Exists {
                op: FsOp::OpenTemp,
                ..
            }
        ),
        "{err:?}"
    );
    let text = err.to_string();
    assert!(text.contains("temp or stage file"), "{text}");
    assert!(!text.contains("target"), "{text}");
}

#[test]
fn a_vanished_temp_is_named_in_the_commit_error() {
    let t = tmp();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let staged = stage(
        &RealFs,
        &dir,
        c"a.conf",
        b"a\n",
        &WriteOpts::default(),
        StageTag::Random,
    )
    .unwrap();
    let temp = t.path().join(staged.temp_name().to_str().unwrap());
    std::fs::remove_file(&temp).unwrap();
    match staged.commit(&RealFs, &Expect::Any) {
        Err(FsError::NotFound { path, op }) => {
            assert_eq!((path, op), (temp, FsOp::Rename));
        }
        other => panic!("expected NotFound naming the temp, got {other:?}"),
    }
}

#[test]
fn every_file_open_of_the_writer_sets_o_noctty() {
    let t = tmp();
    std::fs::write(t.path().join("a.toml"), "old").unwrap();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let stat = RealFs
        .fstatat_nofollow(dir.as_fd(), c"a.toml")
        .unwrap()
        .unwrap();
    let fs = RecFs::default();
    let done = atomic_replace(
        &fs,
        &dir,
        c"a.toml",
        b"new",
        &WriteOpts::default(),
        &Expect::Fingerprint(fingerprint(&stat, b"old")),
    )
    .unwrap();
    remove(&fs, &dir, c"a.toml", &Expect::Fingerprint(done.fingerprint)).unwrap();
    assert!(fs.opens.borrow().len() >= 4, "{:?}", fs.opens.borrow());
    assert_eq!(fs.opens_without_noctty(), []);
}

/// Issue #3 (CORE-003 R75-5): a `fsync_dir` failure after `remove`'s `unlinkat` succeeds is
/// `FsError::CommittedUnverified { durable: false, .. }` naming the target, with `FsOp::FsyncDir`.
#[test]
fn remove_dir_fsync_failure_after_unlink_is_committed_unverified() {
    let t = tmp();
    let target = t.path().join("t.conf");
    std::fs::write(&target, "old\n").unwrap();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let fs = RecFs::default();
    fs.fail_dir_fsync.set(true);
    let err = remove(&fs, &dir, c"t.conf", &Expect::Any).unwrap_err();
    assert!(err.is_committed(), "{err:?}");
    match &err {
        FsError::CommittedUnverified {
            path,
            durable,
            source,
        } => {
            assert_eq!(path, &target);
            assert!(!durable, "dir fsync failed: durable must be false");
            assert_eq!(source.op(), Some(FsOp::FsyncDir), "{source:?}");
            assert_eq!(source.path(), Some(t.path()));
        }
        other => panic!("expected CommittedUnverified, got {other:?}"),
    }
    assert_eq!(err.op(), Some(FsOp::FsyncDir));
    assert_eq!(err.path(), Some(target.as_path()));
    assert!(!target.exists(), "target was unlinked before fsync_dir");
}

/// Issue #3 (CORE-003 R75-5): a `fsync_dir` failure after `discard_staged`'s `unlinkat` succeeds
/// is `FsError::CommittedUnverified { durable: false, .. }` naming the stage file.
#[test]
fn discard_staged_dir_fsync_failure_after_unlink_is_committed_unverified() {
    let t = tmp();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let tx = TxId::new("tx3").unwrap();
    let staged = stage(
        &RealFs,
        &dir,
        c"t.conf",
        b"staged\n",
        &WriteOpts::default(),
        StageTag::Tx(tx.clone()),
    )
    .unwrap();
    let stage_path = t.path().join(staged.temp_name().to_str().unwrap());
    let fs = RecFs::default();
    fs.fail_dir_fsync.set(true);
    let err = discard_staged(&fs, &dir, &tx, c"t.conf", OwnerSpec::Preserve).unwrap_err();
    assert!(err.is_committed(), "{err:?}");
    match &err {
        FsError::CommittedUnverified {
            path,
            durable,
            source,
        } => {
            assert_eq!(path, &stage_path);
            assert!(!durable, "dir fsync failed: durable must be false");
            assert_eq!(source.op(), Some(FsOp::FsyncDir), "{source:?}");
            assert_eq!(source.path(), Some(t.path()));
        }
        other => panic!("expected CommittedUnverified, got {other:?}"),
    }
    assert_eq!(err.op(), Some(FsOp::FsyncDir));
    assert_eq!(err.path(), Some(stage_path.as_path()));
    assert!(
        !stage_path.exists(),
        "stage file was unlinked before fsync_dir"
    );
}

/// Issue #3 (CORE-003 R75-5): sweeping a fault across every `FsOps` call of `remove` shows that
/// every failure before `unlinkat` succeeds means nothing changed (`!is_committed()`), and every
/// failure after `unlinkat` succeeds is `CommittedUnverified { durable: false, .. }`.
#[test]
fn remove_fault_sweep_separates_pre_and_post_unlink_failures() {
    let make = || {
        let t = tmp();
        let target = t.path().join("t.conf");
        std::fs::write(&target, b"old\n").unwrap();
        let dir = Dir::open_user(&RealFs, t.path()).unwrap();
        let stat = RealFs
            .fstatat_nofollow(dir.as_fd(), c"t.conf")
            .unwrap()
            .unwrap();
        let expect = Expect::Fingerprint(fingerprint(&stat, b"old\n"));
        (t, target, dir, expect)
    };
    let total = {
        let (_t, _target, dir, expect) = make();
        let fs = RecFs::default();
        remove(&fs, &dir, c"t.conf", &expect).unwrap();
        fs.calls.borrow().len()
    };
    assert!(total >= 5, "suspiciously few calls: {total}");
    let (mut before_unlink, mut after_unlink) = (0usize, 0usize);
    for n in 0..total {
        let (t, target, dir, expect) = make();
        let fs = RecFs::default();
        fs.fail_at.set(Some(n));
        let result = remove(&fs, &dir, c"t.conf", &expect);
        let unlinked = fs.calls.borrow().iter().take(n).any(|c| *c == "unlinkat");
        let exists = target.exists();
        match result {
            Ok(()) => {
                assert!(unlinked, "call {n}: Ok without unlink");
                assert!(!exists, "call {n}: Ok with target still present");
            }
            Err(err) if unlinked => {
                after_unlink += 1;
                assert!(err.is_committed(), "call {n}: {err:?}");
                assert!(
                    matches!(
                        &err,
                        FsError::CommittedUnverified {
                            path,
                            durable: false,
                            source,
                        } if path == &target
                            && matches!(
                                source.as_ref(),
                                FsError::Io {
                                    path: dir_path,
                                    op: FsOp::FsyncDir,
                                    source: io,
                                } if dir_path == t.path() && io.raw_os_error() == Some(5)
                            )
                    ),
                    "call {n}: {err:?}"
                );
                assert!(!exists, "call {n}: post-unlink failure with target present");
            }
            Err(err) => {
                before_unlink += 1;
                assert!(!err.is_committed(), "call {n}: {err:?}");
                assert!(
                    !matches!(err, FsError::CommittedUnverified { .. }),
                    "call {n}: {err:?}"
                );
                assert!(exists, "call {n}: pre-unlink failure lost the target");
                assert_eq!(std::fs::read(&target).unwrap(), b"old\n");
            }
        }
    }
    assert!(before_unlink >= 4, "before_unlink={before_unlink}");
    assert!(after_unlink >= 1, "after_unlink={after_unlink}");
}

/// Issue #3 (CORE-003 R75-5): sweeping a fault across every `FsOps` call of `discard_staged`
/// shows that every failure before `unlinkat` succeeds leaves the stage file intact
/// (`!is_committed()`), and every failure after `unlinkat` succeeds is
/// `CommittedUnverified { durable: false, .. }`.
#[test]
fn discard_staged_fault_sweep_separates_pre_and_post_unlink_failures() {
    let tx = TxId::new("tx3").unwrap();
    let make = || {
        let t = tmp();
        let dir = Dir::open_user(&RealFs, t.path()).unwrap();
        let staged = stage(
            &RealFs,
            &dir,
            c"t.conf",
            b"staged\n",
            &WriteOpts::default(),
            StageTag::Tx(tx.clone()),
        )
        .unwrap();
        let stage_path = t.path().join(staged.temp_name().to_str().unwrap());
        (t, stage_path, dir)
    };
    let total = {
        let (_t, _stage_path, dir) = make();
        let fs = RecFs::default();
        discard_staged(&fs, &dir, &tx, c"t.conf", OwnerSpec::Preserve).unwrap();
        fs.calls.borrow().len()
    };
    assert!(total >= 4, "suspiciously few calls: {total}");
    let (mut before_unlink, mut after_unlink) = (0usize, 0usize);
    for n in 0..total {
        let (t, stage_path, dir) = make();
        let fs = RecFs::default();
        fs.fail_at.set(Some(n));
        let result = discard_staged(&fs, &dir, &tx, c"t.conf", OwnerSpec::Preserve);
        let unlinked = fs.calls.borrow().iter().take(n).any(|c| *c == "unlinkat");
        let exists = stage_path.exists();
        match result {
            Ok(()) => {
                assert!(unlinked, "call {n}: Ok without unlink");
                assert!(!exists, "call {n}: Ok with stage file still present");
            }
            Err(err) if unlinked => {
                after_unlink += 1;
                assert!(err.is_committed(), "call {n}: {err:?}");
                assert!(
                    matches!(
                        &err,
                        FsError::CommittedUnverified {
                            path,
                            durable: false,
                            source,
                        } if path == &stage_path
                            && matches!(
                                source.as_ref(),
                                FsError::Io {
                                    path: dir_path,
                                    op: FsOp::FsyncDir,
                                    source: io,
                                } if dir_path == t.path() && io.raw_os_error() == Some(5)
                            )
                    ),
                    "call {n}: {err:?}"
                );
                assert!(
                    !exists,
                    "call {n}: post-unlink failure with stage file present"
                );
            }
            Err(err) => {
                before_unlink += 1;
                assert!(!err.is_committed(), "call {n}: {err:?}");
                assert!(
                    !matches!(err, FsError::CommittedUnverified { .. }),
                    "call {n}: {err:?}"
                );
                assert!(exists, "call {n}: pre-unlink failure lost the stage file");
                assert_eq!(std::fs::read(&stage_path).unwrap(), b"staged\n");
            }
        }
    }
    assert!(before_unlink >= 3, "before_unlink={before_unlink}");
    assert!(after_unlink >= 1, "after_unlink={after_unlink}");
}

/// Review Track B Finding 1 (mutants R15, R16): post-unlink `fsync_dir` failure must become
/// `FsError::CommittedUnverified { durable: false, .. }` for every errno and error variant
/// (`ENOSPC` / `EINTR` -> `FsError::Io`, `EACCES` -> `FsError::Permission`), in both `remove`
/// and `discard_staged`.
#[test]
fn post_unlink_dir_fsync_wraps_every_errno_and_error_variant() {
    let assert_source = |source: &FsError, dir_path: &Path, errno: i32, expect_perm: bool| {
        if expect_perm {
            assert!(
                matches!(
                    source,
                    FsError::Permission {
                        path,
                        op: FsOp::FsyncDir,
                        source: io,
                    } if path == dir_path && io.raw_os_error() == Some(errno)
                ),
                "errno {errno}: {source:?}"
            );
        } else {
            assert!(
                matches!(
                    source,
                    FsError::Io {
                        path,
                        op: FsOp::FsyncDir,
                        source: io,
                    } if path == dir_path && io.raw_os_error() == Some(errno)
                ),
                "errno {errno}: {source:?}"
            );
        }
    };
    for (errno, expect_permission) in [(28, false), (4, false), (13, true)] {
        let t = tmp();
        let target = t.path().join("t.conf");
        std::fs::write(&target, "old\n").unwrap();
        let dir = Dir::open_user(&RealFs, t.path()).unwrap();
        let fs = RecFs::default();
        *fs.fail_op.borrow_mut() = Some(("fsync", errno));
        let err = remove(&fs, &dir, c"t.conf", &Expect::Any).unwrap_err();
        assert!(err.is_committed(), "remove errno {errno}: {err:?}");
        match &err {
            FsError::CommittedUnverified {
                path,
                durable: false,
                source,
            } => {
                assert_eq!(path, &target);
                assert_source(source, t.path(), errno, expect_permission);
            }
            other => panic!("remove errno {errno}: expected CommittedUnverified, got {other:?}"),
        }
        assert!(!target.exists(), "remove errno {errno}: target present");

        let t = tmp();
        let dir = Dir::open_user(&RealFs, t.path()).unwrap();
        let tx = TxId::new("tx3").unwrap();
        let staged = stage(
            &RealFs,
            &dir,
            c"t.conf",
            b"staged\n",
            &WriteOpts::default(),
            StageTag::Tx(tx.clone()),
        )
        .unwrap();
        let stage_path = t.path().join(staged.temp_name().to_str().unwrap());
        let fs = RecFs::default();
        *fs.fail_op.borrow_mut() = Some(("fsync", errno));
        let err = discard_staged(&fs, &dir, &tx, c"t.conf", OwnerSpec::Preserve).unwrap_err();
        assert!(err.is_committed(), "discard_staged errno {errno}: {err:?}");
        match &err {
            FsError::CommittedUnverified {
                path,
                durable: false,
                source,
            } => {
                assert_eq!(path, &stage_path);
                assert_source(source, t.path(), errno, expect_permission);
            }
            other => {
                panic!("discard_staged errno {errno}: expected CommittedUnverified, got {other:?}")
            }
        }
        assert!(
            !stage_path.exists(),
            "discard_staged errno {errno}: stage file present"
        );
    }
}

/// Review Track A F1 / Track B Finding 5 / Delta NF1 (mutant D21): `CommittedUnverified::Display`
/// states that the change happened on disk, whether durability is confirmed, and renders `source`.
#[test]
fn committed_unverified_display_states_change_and_durability_status() {
    let t = tmp();
    let target = t.path().join("t.conf");
    std::fs::write(&target, "old\n").unwrap();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let fs = RecFs::default();
    fs.fail_dir_fsync.set(true);
    let unlinked_err = remove(&fs, &dir, c"t.conf", &Expect::Any).unwrap_err();
    assert!(
        matches!(
            unlinked_err,
            FsError::CommittedUnverified { durable: false, .. }
        ),
        "{unlinked_err:?}"
    );
    let unlinked_msg = unlinked_err.to_string();
    assert!(
        unlinked_msg.contains("committed") && unlinked_msg.contains("on disk"),
        "{unlinked_msg}"
    );
    assert!(
        unlinked_msg.contains("durability is not confirmed")
            && !unlinked_msg.contains("verification failed"),
        "{unlinked_msg}"
    );
    assert!(
        unlinked_msg.contains(&target.display().to_string()),
        "{unlinked_msg}"
    );
    assert!(
        unlinked_msg.contains("fsync_dir")
            && unlinked_msg.contains(&t.path().display().to_string()),
        "{unlinked_msg}"
    );

    let after = AfterRename {
        fail_read_after: true,
        ..AfterRename::default()
    };
    let (t2, result) = commit_through(&after, &WriteOpts::default());
    let durable_err = result.unwrap_err();
    assert!(
        matches!(
            durable_err,
            FsError::CommittedUnverified { durable: true, .. }
        ),
        "{durable_err:?}"
    );
    let durable_msg = durable_err.to_string();
    assert!(
        durable_msg.contains("committed") && durable_msg.contains("on disk"),
        "{durable_msg}"
    );
    assert!(
        durable_msg.contains("verification failed")
            && !durable_msg.contains("durability is not confirmed"),
        "{durable_msg}"
    );
    assert!(
        durable_msg.contains(&t2.path().join("t.conf").display().to_string())
            && durable_msg.contains("read_back"),
        "{durable_msg}"
    );
}

/// Review Track A F3: exercise post-unlink `CommittedUnverified` (and pre-unlink non-committed)
/// through `Dir::open_trusted` + `LockDir::open` under `Root::fixture`, verifying root-relative
/// `path` and `source.path()` as privileged CORE-009 callers receive them.
#[test]
fn trusted_remove_and_discard_staged_report_post_unlink_fsync_failure() {
    let t = tmp();
    std::fs::create_dir_all(t.path().join("etc/sub")).unwrap();
    for d in ["", "etc", "etc/sub"] {
        chmod(&t.path().join(d), 0o755);
    }
    precreate_lock_dir(t.path());
    let uid = my_uid(t.path());
    let gid = my_gid(t.path());
    let root = Root::fixture(&RealFs, t.path()).unwrap();
    let locks = LockDir::open(&RealFs, &root, Path::new("run/ouro/fs-locks"), uid).unwrap();
    let dir = Dir::open_trusted(&RealFs, &root, Path::new("etc/sub"), &locks).unwrap();

    // 1. Pre-unlink failure through open_trusted: not committed, target kept.
    let target_disk = t.path().join("etc/sub/t.conf");
    std::fs::write(&target_disk, "old\n").unwrap();
    let fs_pre = RecFs::default();
    *fs_pre.fail_op.borrow_mut() = Some(("unlinkat", 5));
    let err = remove(&fs_pre, &dir, c"t.conf", &Expect::Any).unwrap_err();
    assert!(!err.is_committed(), "{err:?}");
    assert!(target_disk.exists());

    // 2. Post-unlink dir fsync failure in remove through open_trusted (root-relative paths).
    let fs = RecFs::default();
    fs.fail_dir_fsync.set(true);
    let err = remove(&fs, &dir, c"t.conf", &Expect::Any).unwrap_err();
    assert!(err.is_committed(), "{err:?}");
    match &err {
        FsError::CommittedUnverified {
            path,
            durable,
            source,
        } => {
            assert_eq!(path, &PathBuf::from("etc/sub/t.conf"));
            assert!(!durable);
            assert_eq!(source.op(), Some(FsOp::FsyncDir), "{source:?}");
            assert_eq!(source.path(), Some(Path::new("etc/sub")));
        }
        other => panic!("expected CommittedUnverified, got {other:?}"),
    }
    assert!(!target_disk.exists());

    // 3. Post-unlink dir fsync failure in discard_staged through open_trusted.
    let tx = TxId::new("tx3").unwrap();
    let staged = stage(
        &RealFs,
        &dir,
        c"t.conf",
        b"staged\n",
        &WriteOpts::default(),
        StageTag::Tx(tx.clone()),
    )
    .unwrap();
    let stage_name = staged.temp_name().to_str().unwrap().to_owned();
    let stage_disk = t.path().join("etc/sub").join(&stage_name);
    drop(staged);
    let fs = RecFs::default();
    fs.fail_dir_fsync.set(true);
    let err = discard_staged(&fs, &dir, &tx, c"t.conf", OwnerSpec::Exact { uid, gid }).unwrap_err();
    assert!(err.is_committed(), "{err:?}");
    match &err {
        FsError::CommittedUnverified {
            path,
            durable,
            source,
        } => {
            assert_eq!(path, &PathBuf::from("etc/sub").join(&stage_name));
            assert!(!durable);
            assert_eq!(source.op(), Some(FsOp::FsyncDir), "{source:?}");
            assert_eq!(source.path(), Some(Path::new("etc/sub")));
        }
        other => panic!("expected CommittedUnverified, got {other:?}"),
    }
    assert!(!stage_disk.exists());
}
