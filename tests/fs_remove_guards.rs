//! Pre-unlink guard tests for `remove` and `discard_staged` (PR #6 Track B review findings
//! B2, B3, B4: mutants R08, R09, R11, R12, R14, R18, R19).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use std::path::Path;

use common::{RecFs, chmod, my_gid, my_uid, tmp};
use ouro_config::fs::{
    Dir, Expect, Fingerprint, FsError, FsOp, FsUnsafeRule, OwnerSpec, RealFs, Root, StageTag, TxId,
    WriteOpts, atomic_replace, discard_staged, remove, stage,
};

/// Review Track B Finding 2 (mutants R08, R09): `check_name` in `remove` and `discard_staged`
/// refuses empty names, `.`, `..`, names containing a path separator (`/`), parent traversals,
/// and `.ouro.lock`, with `!is_committed()` and nothing unlinked on disk.
#[test]
fn remove_and_discard_staged_refuse_invalid_names_and_lock_file() {
    let t = tmp();
    let sub = t.path().join("sub");
    std::fs::create_dir(&sub).unwrap();
    let victim = t.path().join("victim.conf");
    std::fs::write(&victim, "keep").unwrap();
    let escaped_stage = t.path().join("x.ouro-tx1.stage");
    std::fs::write(&escaped_stage, "keep").unwrap();
    let dir = Dir::open_user(&RealFs, &sub).unwrap();
    // Create `.ouro.lock` so removing it would hit a real file if `check_name` were missing.
    atomic_replace(
        &RealFs,
        &dir,
        c"seed.conf",
        b"1",
        &WriteOpts::default(),
        &Expect::Absent,
    )
    .unwrap();
    let tx = TxId::new("tx1").unwrap();
    for bad in [
        c"",
        c".",
        c"..",
        c"a/b",
        c"../victim.conf",
        c"/../x",
        c".ouro.lock",
    ] {
        let err = remove(&RealFs, &dir, bad, &Expect::Any).unwrap_err();
        assert!(!err.is_committed(), "remove {bad:?}: {err:?}");
        assert!(
            matches!(
                err,
                FsError::Unsafe {
                    op: FsOp::Unlink,
                    rule: FsUnsafeRule::InvalidName,
                    ..
                }
            ),
            "remove {bad:?}: {err:?}"
        );
        let err = discard_staged(&RealFs, &dir, &tx, bad, OwnerSpec::Preserve).unwrap_err();
        assert!(!err.is_committed(), "discard_staged {bad:?}: {err:?}");
        assert!(
            matches!(
                err,
                FsError::Unsafe {
                    op: FsOp::Unlink,
                    rule: FsUnsafeRule::InvalidName,
                    ..
                }
            ),
            "discard_staged {bad:?}: {err:?}"
        );
    }
    assert!(victim.exists(), "parent traversal unlinked victim");
    assert!(
        escaped_stage.exists(),
        "parent traversal unlinked escaped stage"
    );
    assert!(sub.join(".ouro.lock").exists(), "lock file was unlinked");
}

/// Review Track B Finding 3 (mutants R18, R19): `remove` on a missing entry returns `NotFound`
/// under `Expect::Any` and `Conflict { actual: None, .. }` under `Expect::Fingerprint`, never
/// `CommittedUnverified`.
#[test]
fn remove_of_missing_entry_with_expect_any_or_fingerprint_is_not_committed() {
    let t = tmp();
    let missing = t.path().join("missing.conf");
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();

    let err = remove(&RealFs, &dir, c"missing.conf", &Expect::Any).unwrap_err();
    assert!(!err.is_committed(), "{err:?}");
    assert!(
        matches!(
            &err,
            FsError::NotFound {
                path,
                op: FsOp::Unlink,
            } if path == &missing
        ),
        "{err:?}"
    );

    let fp = Fingerprint {
        dev: 1,
        ino: 2,
        size: 0,
        mtime_ns: 0,
        digest: [0; 32],
    };
    let err = remove(&RealFs, &dir, c"missing.conf", &Expect::Fingerprint(fp)).unwrap_err();
    assert!(!err.is_committed(), "{err:?}");
    assert!(
        matches!(
            &err,
            FsError::Conflict {
                path,
                op: FsOp::Unlink,
                actual: None,
                ..
            } if path == &missing
        ),
        "{err:?}"
    );
}

/// Review Track B Finding 4 (mutant R12): a directory target is refused with `NotRegularFile`
/// (`!is_committed()`) and kept on disk in both `remove` and `discard_staged`.
#[test]
fn remove_and_discard_staged_refuse_a_directory_entry() {
    let t = tmp();
    let sub = t.path().join("subdir");
    let stage_dir = t.path().join(".a.toml.ouro-tx1.stage");
    std::fs::create_dir(&sub).unwrap();
    std::fs::create_dir(&stage_dir).unwrap();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();

    let err = remove(&RealFs, &dir, c"subdir", &Expect::Any).unwrap_err();
    assert!(!err.is_committed(), "{err:?}");
    assert!(
        matches!(
            err,
            FsError::Unsafe {
                op: FsOp::Unlink,
                rule: FsUnsafeRule::NotRegularFile,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(sub.is_dir());

    let tx = TxId::new("tx1").unwrap();
    let err = discard_staged(&RealFs, &dir, &tx, c"a.toml", OwnerSpec::Preserve).unwrap_err();
    assert!(!err.is_committed(), "{err:?}");
    assert!(
        matches!(
            err,
            FsError::Unsafe {
                op: FsOp::Unlink,
                rule: FsUnsafeRule::NotRegularFile,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(stage_dir.is_dir());
}

/// Review Track B Finding 4 (mutant R11): `discard_staged` runs `dir.check_writable` with
/// `FsOp::Unlink` before touching the lock file, refusing both group/world-writable User
/// directories (`OpenToOthers`) and `Dir::open_beneath` handles (`UncheckedDir`).
#[test]
fn discard_staged_checks_dir_writability_with_unlink_op() {
    let t = tmp();
    let sub = t.path().join("sub");
    std::fs::create_dir(&sub).unwrap();
    let dir = Dir::open_user(&RealFs, &sub).unwrap();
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
    let stage_path = sub.join(staged.temp_name().to_str().unwrap());
    drop(staged);

    chmod(&sub, 0o770);
    let err = discard_staged(&RealFs, &dir, &tx, c"a.toml", OwnerSpec::Preserve).unwrap_err();
    chmod(&sub, 0o700);
    assert!(!err.is_committed(), "{err:?}");
    assert!(
        matches!(
            err,
            FsError::Unsafe {
                op: FsOp::Unlink,
                rule: FsUnsafeRule::OpenToOthers { mode: 0o770 },
                ..
            }
        ),
        "{err:?}"
    );
    assert!(stage_path.exists());
    assert!(!sub.join(".ouro.lock").exists());

    let root = Root::fixture(&RealFs, t.path()).unwrap();
    let unchecked = Dir::open_beneath(&RealFs, &root, Path::new("sub")).unwrap();
    let err = discard_staged(&RealFs, &unchecked, &tx, c"a.toml", OwnerSpec::Preserve).unwrap_err();
    assert!(!err.is_committed(), "{err:?}");
    assert!(
        matches!(
            err,
            FsError::Unsafe {
                op: FsOp::Unlink,
                rule: FsUnsafeRule::UncheckedDir,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(stage_path.exists());
}

/// Review Track B Finding 4 (mutant R14): `discard_staged` with `OwnerSpec::Preserve` refuses
/// a stage file owned by a foreign uid (`OwnerMismatch`, `!is_committed()`), tested without
/// root through `RecFs::fake_ids`.
#[test]
fn discard_staged_preserve_refuses_foreign_owner() {
    let t = tmp();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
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
    let stage_name = staged.temp_name().to_owned();
    let stage_path = t.path().join(stage_name.to_str().unwrap());
    drop(staged);

    let fs = RecFs::default();
    *fs.fake_ids.borrow_mut() = Some((stage_name, my_uid(t.path()) + 1, my_gid(t.path())));
    let err = discard_staged(&fs, &dir, &tx, c"a.toml", OwnerSpec::Preserve).unwrap_err();
    assert!(!err.is_committed(), "{err:?}");
    assert!(
        matches!(
            err,
            FsError::Unsafe {
                op: FsOp::Unlink,
                rule: FsUnsafeRule::OwnerMismatch,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(stage_path.exists());
}
