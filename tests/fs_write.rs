//! `fs` contract, writes (CORE-003 acceptance 3, 12): stage/commit, CAS, tags, recovery,
//! guarded removal, read-back.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use std::ffi::CStr;
use std::os::unix::fs::symlink;
use std::time::{Duration, SystemTime};

use common::{chmod, mode_of, my_gid, my_uid, names, tmp};
use ouro_config::fs::{
    Dir, Expect, FsError, FsOp, FsOps, FsUnsafeRule, ModeSpec, OwnerSpec, RealFs, StageTag, TxId,
    WriteOpts, atomic_replace, discard_staged, fingerprint, fsync_dir, read_back, remove, stage,
    staged_files,
};

fn setup() -> (tempfile::TempDir, Dir) {
    let t = tmp();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    (t, dir)
}

fn fp_of(dir: &Dir, name: &CStr, bytes: &[u8]) -> ouro_config::fs::Fingerprint {
    let stat = RealFs.fstatat_nofollow(dir.as_fd(), name).unwrap().unwrap();
    fingerprint(&stat, bytes)
}

fn tx(id: &str) -> TxId {
    TxId::new(id).unwrap()
}

fn unsafe_rule(err: FsError) -> FsUnsafeRule {
    match err {
        FsError::Unsafe { rule, .. } => rule,
        other => panic!("expected FsError::Unsafe, got {other:?}"),
    }
}

#[test]
fn atomic_replace_creates_a_new_file_0600_and_leaves_no_temp() {
    let (t, dir) = setup();
    let done = atomic_replace(
        &RealFs,
        &dir,
        c"a.toml",
        b"a = 1\n",
        &WriteOpts::default(),
        &Expect::Absent,
    )
    .unwrap();
    assert!(done.durable);
    assert_eq!(std::fs::read(t.path().join("a.toml")).unwrap(), b"a = 1\n");
    assert_eq!(mode_of(&t.path().join("a.toml")), 0o600);
    assert_eq!(names(t.path()), ["a.toml"]);
    assert_eq!(done.fingerprint, fp_of(&dir, c"a.toml", b"a = 1\n"));
}

#[test]
fn atomic_replace_with_matching_fingerprint_replaces_and_preserves_mode() {
    let (t, dir) = setup();
    std::fs::write(t.path().join("a.toml"), "old").unwrap();
    chmod(&t.path().join("a.toml"), 0o640);
    let fp = fp_of(&dir, c"a.toml", b"old");
    atomic_replace(
        &RealFs,
        &dir,
        c"a.toml",
        b"new",
        &WriteOpts::default(),
        &Expect::Fingerprint(fp),
    )
    .unwrap();
    assert_eq!(std::fs::read(t.path().join("a.toml")).unwrap(), b"new");
    assert_eq!(mode_of(&t.path().join("a.toml")), 0o640);
}

#[test]
fn exact_mode_is_applied_regardless_of_umask() {
    let (t, dir) = setup();
    let opts = WriteOpts {
        mode: ModeSpec::Exact(0o644),
        ..WriteOpts::default()
    };
    atomic_replace(&RealFs, &dir, c"a.toml", b"x", &opts, &Expect::Any).unwrap();
    assert_eq!(mode_of(&t.path().join("a.toml")), 0o644);
}

#[test]
fn commit_expect_absent_fails_with_exists_when_the_target_appeared() {
    let (t, dir) = setup();
    let staged = stage(
        &RealFs,
        &dir,
        c"a.toml",
        b"new",
        &WriteOpts::default(),
        StageTag::Random,
    )
    .unwrap();
    std::fs::write(t.path().join("a.toml"), "racer").unwrap();
    let err = staged.commit(&RealFs, &Expect::Absent).unwrap_err();
    assert!(matches!(err, FsError::Exists { .. }), "{err:?}");
    assert_eq!(std::fs::read(t.path().join("a.toml")).unwrap(), b"racer");
    assert_eq!(names(t.path()), ["a.toml"]);
}

#[test]
fn commit_with_stale_fingerprint_is_a_conflict_and_writes_nothing() {
    let (t, dir) = setup();
    std::fs::write(t.path().join("a.toml"), "v1").unwrap();
    let fp = fp_of(&dir, c"a.toml", b"v1");
    std::fs::write(t.path().join("a.toml"), "v2 by someone else").unwrap();
    let err = atomic_replace(
        &RealFs,
        &dir,
        c"a.toml",
        b"mine",
        &WriteOpts::default(),
        &Expect::Fingerprint(fp),
    )
    .unwrap_err();
    match err {
        FsError::Conflict { op, actual, .. } => {
            assert_eq!(op, FsOp::Rename);
            assert!(actual.is_some());
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        std::fs::read(t.path().join("a.toml")).unwrap(),
        b"v2 by someone else"
    );
    assert_eq!(names(t.path()), ["a.toml"]);
}

#[test]
fn commit_refuses_a_symlinked_target() {
    let (t, dir) = setup();
    std::fs::write(t.path().join("real.toml"), "real").unwrap();
    symlink("real.toml", t.path().join("a.toml")).unwrap();
    let err = atomic_replace(
        &RealFs,
        &dir,
        c"a.toml",
        b"x",
        &WriteOpts::default(),
        &Expect::Any,
    )
    .unwrap_err();
    assert_eq!(unsafe_rule(err), FsUnsafeRule::SymlinkOrMagicLink);
    assert_eq!(std::fs::read(t.path().join("real.toml")).unwrap(), b"real");
    assert!(
        std::fs::symlink_metadata(t.path().join("a.toml"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(names(t.path()), ["a.toml", "real.toml"]);
}

#[test]
fn stage_refuses_invalid_names() {
    let (_t, dir) = setup();
    for name in [c"a/b", c"..", c".", c""] {
        let err = stage(
            &RealFs,
            &dir,
            name,
            b"x",
            &WriteOpts::default(),
            StageTag::Random,
        )
        .unwrap_err();
        assert_eq!(unsafe_rule(err), FsUnsafeRule::InvalidName, "{name:?}");
    }
}

#[test]
fn tx_stage_has_a_deterministic_name_and_survives_drop() {
    let (t, dir) = setup();
    let staged = stage(
        &RealFs,
        &dir,
        c"a.toml",
        b"x",
        &WriteOpts::default(),
        StageTag::Tx(tx("tx1")),
    )
    .unwrap();
    assert_eq!(staged.temp_name(), c".a.toml.ouro-tx1.stage");
    drop(staged);
    assert_eq!(names(t.path()), [".a.toml.ouro-tx1.stage"]);
}

#[test]
fn tx_stage_survives_a_simulated_crash_and_is_listed() {
    let (_t, dir) = setup();
    let staged = stage(
        &RealFs,
        &dir,
        c"a.toml",
        b"x",
        &WriteOpts::default(),
        StageTag::Tx(tx("tx1")),
    )
    .unwrap();
    std::mem::forget(staged);
    let found = staged_files(&RealFs, &dir, &tx("tx1")).unwrap();
    assert_eq!(
        found,
        vec![(c"a.toml".to_owned(), c".a.toml.ouro-tx1.stage".to_owned())]
    );
}

#[test]
fn staged_files_lists_only_the_given_transaction() {
    let (_t, dir) = setup();
    let opts = WriteOpts::default();
    let a = stage(
        &RealFs,
        &dir,
        c"a.toml",
        b"x",
        &opts,
        StageTag::Tx(tx("tx1")),
    )
    .unwrap();
    let b = stage(
        &RealFs,
        &dir,
        c"b.toml",
        b"x",
        &opts,
        StageTag::Tx(tx("tx2")),
    )
    .unwrap();
    let c = stage(&RealFs, &dir, c"c.toml", b"x", &opts, StageTag::Random).unwrap();
    let found = staged_files(&RealFs, &dir, &tx("tx1")).unwrap();
    assert_eq!(
        found,
        vec![(c"a.toml".to_owned(), c".a.toml.ouro-tx1.stage".to_owned())]
    );
    drop((a, b, c));
}

#[test]
fn random_temp_is_named_tmp_and_removed_on_drop() {
    let (t, dir) = setup();
    let staged = stage(
        &RealFs,
        &dir,
        c"a.toml",
        b"x",
        &WriteOpts::default(),
        StageTag::Random,
    )
    .unwrap();
    let temp = staged.temp_name().to_str().unwrap().to_owned();
    assert!(
        temp.starts_with(".a.toml.ouro-") && temp.ends_with(".tmp"),
        "{temp}"
    );
    // Review B2-m2: the private live marker sits beside the temp while it is staged.
    let marker = format!("{}.live", temp.strip_suffix(".tmp").unwrap());
    assert_eq!(names(t.path()), [marker, temp]);
    drop(staged);
    assert!(names(t.path()).is_empty());
}

#[test]
fn abort_removes_a_tx_stage() {
    let (t, dir) = setup();
    let staged = stage(
        &RealFs,
        &dir,
        c"a.toml",
        b"x",
        &WriteOpts::default(),
        StageTag::Tx(tx("tx1")),
    )
    .unwrap();
    staged.abort(&RealFs).unwrap();
    assert!(names(t.path()).is_empty());
}

#[test]
fn committing_a_tx_stage_renames_it_onto_the_target() {
    let (t, dir) = setup();
    let staged = stage(
        &RealFs,
        &dir,
        c"a.toml",
        b"tx",
        &WriteOpts::default(),
        StageTag::Tx(tx("tx1")),
    )
    .unwrap();
    staged.commit(&RealFs, &Expect::Absent).unwrap();
    assert_eq!(names(t.path()), ["a.toml"]);
    assert_eq!(std::fs::read(t.path().join("a.toml")).unwrap(), b"tx");
}

#[test]
fn stray_cleanup_removes_old_tmp_files_but_never_stage_files() {
    let (t, dir) = setup();
    let old = SystemTime::now() - Duration::from_secs(7200);
    for name in [
        ".x.toml.ouro-00ff00ff00ff00ff.tmp",
        ".x.toml.ouro-tx9.stage",
    ] {
        let f = std::fs::File::create(t.path().join(name)).unwrap();
        f.set_modified(old).unwrap();
    }
    std::fs::File::create(t.path().join(".y.toml.ouro-0123456789abcdef.tmp")).unwrap();
    atomic_replace(
        &RealFs,
        &dir,
        c"z.toml",
        b"z",
        &WriteOpts::default(),
        &Expect::Any,
    )
    .unwrap();
    assert_eq!(
        names(t.path()),
        [
            ".x.toml.ouro-tx9.stage",
            ".y.toml.ouro-0123456789abcdef.tmp",
            "z.toml"
        ]
    );
}

#[test]
fn discard_staged_unlinks_the_tagged_stage_file() {
    let (t, dir) = setup();
    let staged = stage(
        &RealFs,
        &dir,
        c"a.toml",
        b"x",
        &WriteOpts::default(),
        StageTag::Tx(tx("tx1")),
    )
    .unwrap();
    drop(staged);
    discard_staged(&RealFs, &dir, &tx("tx1"), c"a.toml", OwnerSpec::Preserve).unwrap();
    assert!(names(t.path()).is_empty());
}

#[test]
fn discard_staged_with_matching_exact_owner_succeeds() {
    let (t, dir) = setup();
    drop(
        stage(
            &RealFs,
            &dir,
            c"a.toml",
            b"x",
            &WriteOpts::default(),
            StageTag::Tx(tx("tx1")),
        )
        .unwrap(),
    );
    let owner = OwnerSpec::Exact {
        uid: my_uid(t.path()),
        gid: my_gid(t.path()),
    };
    discard_staged(&RealFs, &dir, &tx("tx1"), c"a.toml", owner).unwrap();
    assert!(names(t.path()).is_empty());
}

#[test]
fn discard_staged_refuses_an_owner_mismatch() {
    let (t, dir) = setup();
    drop(
        stage(
            &RealFs,
            &dir,
            c"a.toml",
            b"x",
            &WriteOpts::default(),
            StageTag::Tx(tx("tx1")),
        )
        .unwrap(),
    );
    let owner = OwnerSpec::Exact {
        uid: my_uid(t.path()) + 1,
        gid: my_gid(t.path()),
    };
    let err = discard_staged(&RealFs, &dir, &tx("tx1"), c"a.toml", owner).unwrap_err();
    assert_eq!(unsafe_rule(err), FsUnsafeRule::OwnerMismatch);
    assert_eq!(names(t.path()), [".a.toml.ouro-tx1.stage"]);
}

#[test]
fn discard_staged_refuses_a_symlink() {
    let (t, dir) = setup();
    std::fs::write(t.path().join("victim"), "keep").unwrap();
    symlink("victim", t.path().join(".a.toml.ouro-tx1.stage")).unwrap();
    let err =
        discard_staged(&RealFs, &dir, &tx("tx1"), c"a.toml", OwnerSpec::Preserve).unwrap_err();
    assert_eq!(unsafe_rule(err), FsUnsafeRule::SymlinkOrMagicLink);
    assert_eq!(names(t.path()), [".a.toml.ouro-tx1.stage", "victim"]);
}

#[test]
fn discard_staged_refuses_a_hard_linked_stage_file() {
    let (t, dir) = setup();
    drop(
        stage(
            &RealFs,
            &dir,
            c"a.toml",
            b"x",
            &WriteOpts::default(),
            StageTag::Tx(tx("tx1")),
        )
        .unwrap(),
    );
    std::fs::hard_link(
        t.path().join(".a.toml.ouro-tx1.stage"),
        t.path().join("other"),
    )
    .unwrap();
    let err =
        discard_staged(&RealFs, &dir, &tx("tx1"), c"a.toml", OwnerSpec::Preserve).unwrap_err();
    assert_eq!(unsafe_rule(err), FsUnsafeRule::HardLinked);
    assert_eq!(names(t.path()), [".a.toml.ouro-tx1.stage", "other"]);
}

#[test]
fn discard_staged_of_a_missing_stage_is_not_found() {
    let (_t, dir) = setup();
    let err =
        discard_staged(&RealFs, &dir, &tx("tx1"), c"a.toml", OwnerSpec::Preserve).unwrap_err();
    assert!(matches!(err, FsError::NotFound { .. }), "{err:?}");
}

#[test]
fn remove_with_matching_fingerprint_unlinks() {
    let (t, dir) = setup();
    std::fs::write(t.path().join("a.toml"), "v1").unwrap();
    let fp = fp_of(&dir, c"a.toml", b"v1");
    remove(&RealFs, &dir, c"a.toml", &Expect::Fingerprint(fp)).unwrap();
    assert!(names(t.path()).is_empty());
}

#[test]
fn remove_with_stale_fingerprint_is_a_conflict() {
    let (t, dir) = setup();
    std::fs::write(t.path().join("a.toml"), "v1").unwrap();
    let fp = fp_of(&dir, c"a.toml", b"v1");
    std::fs::write(t.path().join("a.toml"), "v2!").unwrap();
    let err = remove(&RealFs, &dir, c"a.toml", &Expect::Fingerprint(fp)).unwrap_err();
    assert!(
        matches!(
            err,
            FsError::Conflict {
                op: FsOp::Unlink,
                ..
            }
        ),
        "{err:?}"
    );
    assert_eq!(names(t.path()), ["a.toml"]);
}

#[test]
fn remove_refuses_a_symlink() {
    let (t, dir) = setup();
    std::fs::write(t.path().join("real"), "x").unwrap();
    symlink("real", t.path().join("a.toml")).unwrap();
    let err = remove(&RealFs, &dir, c"a.toml", &Expect::Any).unwrap_err();
    assert_eq!(unsafe_rule(err), FsUnsafeRule::SymlinkOrMagicLink);
    assert_eq!(names(t.path()), ["a.toml", "real"]);
}

#[test]
fn remove_with_expect_absent_accepts_absence_and_refuses_presence() {
    let (t, dir) = setup();
    remove(&RealFs, &dir, c"a.toml", &Expect::Absent).unwrap();
    std::fs::write(t.path().join("a.toml"), "x").unwrap();
    let err = remove(&RealFs, &dir, c"a.toml", &Expect::Absent).unwrap_err();
    assert!(matches!(err, FsError::Exists { .. }), "{err:?}");
}

#[test]
fn read_back_detects_a_changed_byte() {
    let (t, dir) = setup();
    atomic_replace(
        &RealFs,
        &dir,
        c"a.toml",
        b"abc",
        &WriteOpts::default(),
        &Expect::Any,
    )
    .unwrap();
    let digest = fp_of(&dir, c"a.toml", b"abc").digest;
    read_back(&RealFs, &dir, c"a.toml", &digest).unwrap();
    std::fs::write(t.path().join("a.toml"), "abd").unwrap();
    let err = read_back(&RealFs, &dir, c"a.toml", &digest).unwrap_err();
    assert!(matches!(err, FsError::ReadBackMismatch { .. }), "{err:?}");
    assert_eq!(err.op(), Some(FsOp::ReadBack));
}

#[test]
fn fsync_dir_succeeds_on_a_real_directory() {
    let (_t, dir) = setup();
    fsync_dir(&RealFs, &dir).unwrap();
}

#[test]
fn tx_ids_are_validated() {
    for bad in ["", "A", "a-b", "a.b", "../x", &"a".repeat(33)] {
        assert!(
            matches!(TxId::new(bad), Err(FsError::InvalidTxId { .. })),
            "{bad:?}"
        );
    }
    assert_eq!(TxId::new("abc123").unwrap().as_str(), "abc123");
}

#[test]
fn fingerprint_differs_when_content_differs() {
    let (t, dir) = setup();
    std::fs::write(t.path().join("a"), "x").unwrap();
    assert_ne!(fp_of(&dir, c"a", b"x"), fp_of(&dir, c"a", b"y"));
}

/// Security review B-m1: a temp whose `Staged` is still alive is never swept, however old its
/// modification time; its commit succeeds.
#[test]
fn the_stray_sweep_never_removes_a_live_temp() {
    let (t, dir) = setup();
    let first = stage(
        &RealFs,
        &dir,
        c"a.conf",
        b"a\n",
        &WriteOpts::default(),
        StageTag::Random,
    )
    .unwrap();
    let temp = t.path().join(first.temp_name().to_str().unwrap());
    std::fs::File::options()
        .write(true)
        .open(&temp)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(7200))
        .unwrap();
    let second = stage(
        &RealFs,
        &dir,
        c"b.conf",
        b"b\n",
        &WriteOpts::default(),
        StageTag::Random,
    )
    .unwrap();
    assert!(temp.exists(), "live temp swept");
    first.commit(&RealFs, &Expect::Any).unwrap();
    second.commit(&RealFs, &Expect::Any).unwrap();
    assert_eq!(names(t.path()), ["a.conf", "b.conf"]);
}
