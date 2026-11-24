//! Pre-unlink guard tests for `remove` and `discard_staged` (PR #6 Track B review findings
//! B2, B3, B4: mutants R08, R09, R11, R12, R14, R18, R19).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use common::tmp;
use ouro_config::fs::{
    Dir, Expect, Fingerprint, FsError, FsOp, FsUnsafeRule, OwnerSpec, RealFs, TxId, WriteOpts,
    atomic_replace, discard_staged, remove,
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
