//! Trusted directory chains for privileged writes (security review B-M3).
//!
//! `Dir::open_trusted` walks one component at a time from the root and refuses a component
//! that is group- or world-writable without the sticky bit, or owned by a uid other than root
//! or the trusted owner; the directory written into must not be writable by others at all.
//! Writes through an unchecked `Dir::open_beneath` handle are refused, and a temp replaced
//! between `stage` and `commit` is refused before the rename.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use std::ffi::CString;
use std::path::{Path, PathBuf};

use common::{RecFs, chmod, mode_of, my_gid, my_uid, names, precreate_lock_dir, tmp};
use ouro_config::fs::{
    Dir, DirTrust, Expect, FsError, FsOp, FsUnsafeRule, LockDir, ModeSpec, OwnerSpec, RealFs, Root,
    StageTag, TxId, WriteOpts, discard_staged, remove, stage,
};

/// A fixture root (`0755`) with `etc/sub` (`0755`) and a lock directory, all owned by the
/// test's uid as the trusted owner.
fn fixture() -> (tempfile::TempDir, Root, LockDir) {
    let t = tmp();
    std::fs::create_dir_all(t.path().join("etc/sub")).unwrap();
    for d in ["", "etc", "etc/sub"] {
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

fn refusal(result: Result<Dir, FsError>) -> (PathBuf, FsOp, FsUnsafeRule) {
    match result {
        Err(FsError::Unsafe { path, op, rule }) => (path, op, rule),
        other => panic!("expected FsError::Unsafe, got {other:?}"),
    }
}

#[test]
fn a_group_or_world_writable_ancestor_is_refused() {
    for mode in [0o777, 0o775, 0o757] {
        let (t, root, locks) = fixture();
        chmod(&t.path().join("etc"), mode);
        let result = Dir::open_trusted(&RealFs, &root, Path::new("etc/sub"), &locks);
        assert_eq!(
            refusal(result),
            (
                PathBuf::from("etc"),
                FsOp::OpenDir,
                FsUnsafeRule::OpenToOthers { mode }
            ),
            "mode {mode:o}"
        );
    }
}

#[test]
fn a_sticky_ancestor_is_allowed_but_never_as_the_directory_written_into() {
    let (t, root, locks) = fixture();
    chmod(&t.path().join("etc"), 0o1777);
    assert!(Dir::open_trusted(&RealFs, &root, Path::new("etc/sub"), &locks).is_ok());
    let result = Dir::open_trusted(&RealFs, &root, Path::new("etc"), &locks);
    assert_eq!(
        refusal(result),
        (
            PathBuf::from("etc"),
            FsOp::OpenDir,
            FsUnsafeRule::OpenToOthers { mode: 0o1777 }
        )
    );
}

#[test]
fn a_writable_root_is_refused() {
    let (t, root, locks) = fixture();
    chmod(t.path(), 0o777);
    let (path, _, rule) = refusal(Dir::open_trusted(
        &RealFs,
        &root,
        Path::new("etc/sub"),
        &locks,
    ));
    chmod(t.path(), 0o755);
    assert_eq!(path, t.path());
    assert_eq!(rule, FsUnsafeRule::OpenToOthers { mode: 0o777 });
}

#[test]
fn an_ancestor_owned_by_an_untrusted_uid_is_refused() {
    let (_t, root, locks) = fixture();
    let fs = RecFs::default();
    *fs.fake_owner.borrow_mut() = Some((CString::new("etc").unwrap(), 4242));
    let result = Dir::open_trusted(&fs, &root, Path::new("etc/sub"), &locks);
    assert_eq!(
        refusal(result),
        (
            PathBuf::from("etc"),
            FsOp::OpenDir,
            FsUnsafeRule::UntrustedOwner { uid: 4242 }
        )
    );
}

#[test]
fn the_check_result_is_exposed_to_the_caller() {
    let (t, root, locks) = fixture();
    let trusted = Dir::open_trusted(&RealFs, &root, Path::new("etc/sub"), &locks).unwrap();
    assert_eq!(
        trusted.trust(),
        DirTrust::Trusted {
            owner: my_uid(t.path())
        }
    );
    assert_eq!(trusted.path(), Path::new("etc/sub"));
    let unchecked = Dir::open_beneath(&RealFs, &root, Path::new("etc/sub")).unwrap();
    assert_eq!(unchecked.trust(), DirTrust::Unchecked);
    let user = Dir::open_user(&RealFs, t.path()).unwrap();
    assert_eq!(user.trust(), DirTrust::User);
}

#[test]
fn writes_through_an_unchecked_handle_are_refused() {
    let (t, root, _locks) = fixture();
    std::fs::write(t.path().join("etc/sub/a.conf"), "old").unwrap();
    let dir = Dir::open_beneath(&RealFs, &root, Path::new("etc/sub")).unwrap();
    let rule = |r: Result<(), FsError>| match r {
        Err(FsError::Unsafe { rule, .. }) => rule,
        other => panic!("expected Unsafe, got {other:?}"),
    };
    let staged = stage(
        &RealFs,
        &dir,
        c"a.conf",
        b"new",
        &WriteOpts::default(),
        StageTag::Random,
    )
    .map(drop);
    assert_eq!(rule(staged), FsUnsafeRule::UncheckedDir);
    assert_eq!(
        rule(remove(&RealFs, &dir, c"a.conf", &Expect::Any)),
        FsUnsafeRule::UncheckedDir
    );
    let tx = TxId::new("tx1").unwrap();
    assert_eq!(
        rule(discard_staged(
            &RealFs,
            &dir,
            &tx,
            c"a.conf",
            OwnerSpec::Preserve
        )),
        FsUnsafeRule::UncheckedDir
    );
    assert_eq!(names(&t.path().join("etc/sub")), ["a.conf"]);
    assert_eq!(
        std::fs::read(t.path().join("etc/sub/a.conf")).unwrap(),
        b"old"
    );
}

#[test]
fn a_privileged_write_through_a_trusted_dir_works_end_to_end() {
    let (t, root, locks) = fixture();
    let dir = Dir::open_trusted(&RealFs, &root, Path::new("etc/sub"), &locks).unwrap();
    let opts = WriteOpts {
        mode: ModeSpec::Exact(0o644),
        owner: OwnerSpec::Exact {
            uid: my_uid(t.path()),
            gid: my_gid(t.path()),
        },
        ..WriteOpts::default()
    };
    let staged = stage(&RealFs, &dir, c"a.conf", b"new\n", &opts, StageTag::Random).unwrap();
    let done = staged.commit(&RealFs, &Expect::Absent).unwrap();
    assert!(done.durable);
    assert_eq!(
        std::fs::read(t.path().join("etc/sub/a.conf")).unwrap(),
        b"new\n"
    );
    assert_eq!(mode_of(&t.path().join("etc/sub/a.conf")), 0o644);
    remove(
        &RealFs,
        &dir,
        c"a.conf",
        &Expect::Fingerprint(done.fingerprint),
    )
    .unwrap();
    assert!(names(&t.path().join("etc/sub")).is_empty());
}

#[test]
fn a_temp_replaced_before_the_commit_is_refused_before_the_rename() {
    let t = tmp();
    std::fs::write(t.path().join("t.conf"), "old\n").unwrap();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let staged = stage(
        &RealFs,
        &dir,
        c"t.conf",
        b"new\n",
        &WriteOpts::default(),
        StageTag::Random,
    )
    .unwrap();
    let temp = t.path().join(staged.temp_name().to_str().unwrap());
    let evil = t.path().join("evil");
    std::fs::write(&evil, "attacker\n").unwrap();
    std::fs::rename(&evil, &temp).unwrap();
    match staged.commit(&RealFs, &Expect::Any) {
        Err(FsError::Unsafe { path, op, rule }) => {
            assert_eq!(
                (op, rule),
                (FsOp::Rename, FsUnsafeRule::TempReplaced),
                "{path:?}"
            );
            assert_eq!(path, temp);
        }
        other => panic!("expected Unsafe TempReplaced, got {other:?}"),
    }
    assert_eq!(
        std::fs::read_to_string(t.path().join("t.conf")).unwrap(),
        "old\n"
    );
}
