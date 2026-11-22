//! Fault injection through the `FsOps` seam (CORE-003 acceptance 3, 12; CORE-011 seam): a
//! failure at any call of `stage`/`commit` leaves the old or the new file, never a mix, and
//! every `FsError` names the path and the operation.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use common::{RecFs, my_gid, my_uid, names, tmp};
use ouro_config::fs::{
    Dir, Expect, FlockOperation, FsError, FsOp, FsOps, OwnerSpec, RealFs, StageTag, WriteOpts,
    atomic_replace, fingerprint, fsync_dir, stage, staged_files,
};

const OLD: &[u8] = b"[a]\nkey = \"old\"\n";
const NEW: &[u8] = b"[a]\nkey = \"new\"\n";

fn old_file() -> (tempfile::TempDir, Dir, Expect) {
    let t = tmp();
    std::fs::write(t.path().join("c.toml"), OLD).unwrap();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let stat = RealFs
        .fstatat_nofollow(dir.as_fd(), c"c.toml")
        .unwrap()
        .unwrap();
    let expect = Expect::Fingerprint(fingerprint(&stat, OLD));
    (t, dir, expect)
}

#[test]
fn a_failure_at_every_call_leaves_the_old_or_the_new_file() {
    let total = {
        let (_t, dir, expect) = old_file();
        let fs = RecFs::default();
        atomic_replace(&fs, &dir, c"c.toml", NEW, &WriteOpts::default(), &expect).unwrap();
        fs.calls.borrow().len()
    };
    assert!(total >= 8, "suspiciously few calls: {total}");
    let mut failures = 0;
    for n in 0..total {
        let (t, dir, expect) = old_file();
        let fs = RecFs::default();
        fs.fail_at.set(Some(n));
        let result = atomic_replace(&fs, &dir, c"c.toml", NEW, &WriteOpts::default(), &expect);
        let content = std::fs::read(t.path().join("c.toml")).unwrap();
        let renamed = fs.calls.borrow().iter().take(n).any(|c| *c == "renameat");
        match result {
            Ok(_) => assert_eq!(content, NEW, "call {n} ok"),
            Err(err) => {
                failures += 1;
                assert!(
                    err.path().is_some() && err.op().is_some(),
                    "call {n}: {err:?}"
                );
                if renamed {
                    assert_eq!(content, NEW, "call {n}: failed after rename");
                } else {
                    assert_eq!(content, OLD, "call {n}: failed before rename");
                }
            }
        }
        assert!(content == OLD || content == NEW, "call {n}: mixed content");
        let strays: Vec<_> = names(t.path())
            .into_iter()
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        let cleanup_failed = fs.calls.borrow().get(n) == Some(&"unlinkat");
        assert!(
            strays.is_empty() || cleanup_failed,
            "call {n}: stray temp {strays:?}"
        );
    }
    assert!(failures > 0);
}

#[test]
fn a_write_failure_unlinks_the_temp_and_keeps_the_old_file() {
    let (t, dir, expect) = old_file();
    let fs = RecFs::default();
    *fs.fail_op.borrow_mut() = Some(("write_all", 28));
    let err =
        atomic_replace(&fs, &dir, c"c.toml", NEW, &WriteOpts::default(), &expect).unwrap_err();
    assert!(
        matches!(
            err,
            FsError::Io {
                op: FsOp::Write,
                ..
            }
        ),
        "{err:?}"
    );
    assert_eq!(std::fs::read(t.path().join("c.toml")).unwrap(), OLD);
    assert_eq!(names(t.path()), ["c.toml"]);
}

#[test]
fn fchown_without_capability_is_a_permission_error() {
    let (t, dir, expect) = old_file();
    let fs = RecFs::default();
    *fs.fail_op.borrow_mut() = Some(("fchown", 1));
    let opts = WriteOpts {
        owner: OwnerSpec::Exact {
            uid: my_uid(t.path()),
            gid: my_gid(t.path()),
        },
        ..WriteOpts::default()
    };
    let err = atomic_replace(&fs, &dir, c"c.toml", NEW, &opts, &expect).unwrap_err();
    assert!(
        matches!(
            err,
            FsError::Permission {
                op: FsOp::Chown,
                ..
            }
        ),
        "{err:?}"
    );
    assert_eq!(names(t.path()), ["c.toml"]);
}

#[test]
fn a_lock_failure_is_a_lock_error_and_writes_nothing() {
    let (t, dir, expect) = old_file();
    let fs = RecFs::default();
    *fs.fail_op.borrow_mut() = Some(("flock", 11));
    let err =
        atomic_replace(&fs, &dir, c"c.toml", NEW, &WriteOpts::default(), &expect).unwrap_err();
    assert!(
        matches!(err, FsError::Lock { op: FsOp::Lock, .. }),
        "{err:?}"
    );
    assert_eq!(std::fs::read(t.path().join("c.toml")).unwrap(), OLD);
    assert_eq!(names(t.path()), ["c.toml"]);
}

#[test]
fn a_directory_fsync_failure_after_rename_reports_not_durable() {
    let (t, dir, expect) = old_file();
    let fs = RecFs::default();
    fs.fail_dir_fsync.set(true);
    let done = atomic_replace(&fs, &dir, c"c.toml", NEW, &WriteOpts::default(), &expect).unwrap();
    assert!(!done.durable);
    assert_eq!(std::fs::read(t.path().join("c.toml")).unwrap(), NEW);
}

#[test]
fn fsync_dir_errors_surface_with_path_and_operation() {
    let (t, dir, _) = old_file();
    let fs = RecFs::default();
    fs.fail_dir_fsync.set(true);
    let err = fsync_dir(&fs, &dir).unwrap_err();
    assert_eq!(err.op(), Some(FsOp::FsyncDir));
    assert_eq!(err.path(), Some(t.path()));
}

#[test]
fn commit_takes_the_directory_lock_and_releases_it() {
    let (_t, dir, expect) = old_file();
    let fs = RecFs::default();
    atomic_replace(&fs, &dir, c"c.toml", NEW, &WriteOpts::default(), &expect).unwrap();
    // Every exclusive lock (the stray sweep's and the commit's, review B-M1/B-m1) is released
    // explicitly; the temp's shared liveness lock goes with its descriptor.
    let flocks = fs.flocks.borrow();
    let exclusive = flocks
        .iter()
        .filter(|op| **op == FlockOperation::NonBlockingLockExclusive)
        .count();
    let unlocks = flocks
        .iter()
        .filter(|op| **op == FlockOperation::Unlock)
        .count();
    assert!(exclusive >= 1, "no exclusive lock: {flocks:?}");
    assert_eq!(exclusive, unlocks, "lock + unlock: {flocks:?}");
    drop(flocks);
    // A second writer can lock the directory again.
    atomic_replace(
        &RealFs,
        &dir,
        c"c.toml",
        OLD,
        &WriteOpts::default(),
        &Expect::Any,
    )
    .unwrap();
}

#[test]
fn a_tx_stage_is_kept_when_its_commit_fails() {
    let (t, dir, _) = old_file();
    let tx = ouro_config::fs::TxId::new("tx7").unwrap();
    let staged = stage(
        &RealFs,
        &dir,
        c"c.toml",
        NEW,
        &WriteOpts::default(),
        StageTag::Tx(tx.clone()),
    )
    .unwrap();
    let err = staged.commit(&RealFs, &Expect::Absent).unwrap_err();
    assert!(matches!(err, FsError::Exists { .. }), "{err:?}");
    assert_eq!(staged_files(&RealFs, &dir, &tx).unwrap().len(), 1);
    assert_eq!(std::fs::read(t.path().join("c.toml")).unwrap(), OLD);
}
