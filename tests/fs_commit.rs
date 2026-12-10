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
use std::path::PathBuf;

use common::{RecFs, names, tmp};
use ouro_config::fs::{
    Dir, Expect, FlockOperation, FsError, FsOp, FsOps, Gid, Mode, OFlags, RealFs, RenameFlags,
    ResolveFlags, StageTag, Stat, TxId, Uid, WriteOpts, atomic_replace, fingerprint, remove, stage,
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

/// Issue #14: assert the `CommittedUnverified { durable: true, .. }` `Display` wording in
/// isolation from `source` (distinct path and unrelated source wording) so mutations to the
/// durable-true branch cannot be shadowed by `source`.
#[test]
fn committed_unverified_durable_true_display_wording_is_isolated() {
    let source = FsError::NotFound {
        path: PathBuf::from("other/source.conf"),
        op: FsOp::ReadBack,
    };
    let source_msg = source.to_string();
    let err = FsError::CommittedUnverified {
        path: PathBuf::from("target/config.toml"),
        durable: true,
        source: Box::new(source),
    };
    let rendered = err.to_string();
    assert_eq!(
        rendered,
        format!(
            "committed target/config.toml on disk, but post-commit verification failed: {source_msg}"
        )
    );
    assert!(
        !rendered.contains("durability is not confirmed"),
        "{rendered}"
    );
}
