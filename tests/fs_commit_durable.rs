//! Post-unlink directory fsync durability and fault-sweep tests for `remove` and
//! `discard_staged` (split from `tests/fs_commit.rs` per issue #14).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use std::path::{Path, PathBuf};

use common::{RecFs, chmod, my_gid, my_uid, precreate_lock_dir, tmp};
use ouro_config::fs::{
    Dir, Expect, FsError, FsOp, FsOps, LockDir, OwnerSpec, RealFs, Root, StageTag, TxId, WriteOpts,
    discard_staged, fingerprint, remove, stage,
};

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
        let ok = match (expect_perm, source) {
            (true, FsError::Permission { path, op, source })
            | (false, FsError::Io { path, op, source }) => {
                path == dir_path && *op == FsOp::FsyncDir && source.raw_os_error() == Some(errno)
            }
            _ => false,
        };
        assert!(ok, "errno {errno}: {source:?}");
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
    assert!(
        matches!(&err, FsError::Io { path, op: FsOp::Unlink, source } if path == Path::new("etc/sub/t.conf") && source.raw_os_error() == Some(5)),
        "{err:?}"
    );
    assert_eq!(std::fs::read(&target_disk).unwrap(), b"old\n");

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
