//! Owner and mode of staged files (review M1, m3): `fchown` runs before `fchmod`, so the
//! setuid and setgid bits of `ModeSpec::Exact` survive; `OwnerSpec::Preserve` keeps the
//! existing target's owner and group; the final mode is verified before the commit.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use std::ffi::CString;
use std::os::unix::fs::MetadataExt;

use common::{RecFs, mode_of, my_gid, my_uid, names, tmp};
use ouro_config::fs::{
    Dir, Expect, FsError, FsOp, ModeSpec, OwnerSpec, RealFs, WriteOpts, atomic_replace,
};

fn exact_own(t: &tempfile::TempDir, bits: u32) -> WriteOpts {
    WriteOpts {
        mode: ModeSpec::Exact(bits),
        owner: OwnerSpec::Exact {
            uid: my_uid(t.path()),
            gid: my_gid(t.path()),
        },
        ..WriteOpts::default()
    }
}

#[test]
fn exact_setuid_mode_survives_an_exact_owner() {
    let t = tmp();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let opts = exact_own(&t, 0o4755);
    atomic_replace(&RealFs, &dir, c"a", b"x", &opts, &Expect::Absent).unwrap();
    assert_eq!(mode_of(&t.path().join("a")), 0o4755);
}

#[test]
fn exact_setgid_mode_survives_an_exact_owner() {
    let t = tmp();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let opts = exact_own(&t, 0o2755);
    atomic_replace(&RealFs, &dir, c"a", b"x", &opts, &Expect::Absent).unwrap();
    assert_eq!(mode_of(&t.path().join("a")), 0o2755);
}

#[test]
fn fchown_runs_before_fchmod() {
    let t = tmp();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let fs = RecFs::default();
    let opts = exact_own(&t, 0o644);
    atomic_replace(&fs, &dir, c"a", b"x", &opts, &Expect::Absent).unwrap();
    let calls = fs.calls.borrow();
    let chown = calls.iter().position(|c| *c == "fchown").unwrap();
    let chmod = calls.iter().position(|c| *c == "fchmod").unwrap();
    assert!(chown < chmod, "{calls:?}");
}

#[test]
fn a_mode_the_kernel_did_not_apply_is_refused_before_the_commit() {
    let t = tmp();
    std::fs::write(t.path().join("a"), "old").unwrap();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let fs = RecFs::default();
    fs.fchmod_noop.set(true);
    let opts = WriteOpts {
        mode: ModeSpec::Exact(0o644),
        ..WriteOpts::default()
    };
    let err = atomic_replace(&fs, &dir, c"a", b"new", &opts, &Expect::Any).unwrap_err();
    assert!(
        matches!(
            err,
            FsError::ModeMismatch {
                expected: 0o644,
                actual: 0o600,
                ..
            }
        ),
        "{err:?}"
    );
    assert_eq!(err.op(), Some(FsOp::Chmod));
    assert_eq!(std::fs::read(t.path().join("a")).unwrap(), b"old");
    assert_eq!(names(t.path()), ["a"]);
}

#[test]
fn preserve_gives_the_new_file_the_target_group() {
    let t = tmp();
    std::fs::write(t.path().join("a"), "old").unwrap();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let fs = RecFs::default();
    let other_gid = my_gid(t.path()).wrapping_add(4242);
    *fs.fake_ids.borrow_mut() = Some((CString::new("a").unwrap(), my_uid(t.path()), other_gid));
    fs.fchown_noop.set(true);
    atomic_replace(&fs, &dir, c"a", b"new", &WriteOpts::default(), &Expect::Any).unwrap();
    assert_eq!(
        *fs.fchowns.borrow(),
        [(Some(my_uid(t.path())), Some(other_gid))]
    );
}

#[test]
fn preserve_does_not_chown_when_the_owner_already_matches() {
    let t = tmp();
    std::fs::write(t.path().join("a"), "old").unwrap();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let fs = RecFs::default();
    atomic_replace(&fs, &dir, c"a", b"new", &WriteOpts::default(), &Expect::Any).unwrap();
    assert_eq!(fs.count("fchown"), 0, "{:?}", fs.calls.borrow());
}

#[test]
fn preserve_on_a_new_file_keeps_the_writer_as_owner() {
    let t = tmp();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let fs = RecFs::default();
    atomic_replace(
        &fs,
        &dir,
        c"a",
        b"new",
        &WriteOpts::default(),
        &Expect::Absent,
    )
    .unwrap();
    assert_eq!(fs.count("fchown"), 0, "{:?}", fs.calls.borrow());
    let meta = std::fs::metadata(t.path().join("a")).unwrap();
    assert_eq!(meta.uid(), my_uid(t.path()));
}

/// Real kernel check of group preservation; needs a supplementary group to move the file to.
#[test]
fn preserve_keeps_a_supplementary_group_on_rewrite() {
    let t = tmp();
    let path = t.path().join("a");
    std::fs::write(&path, "old").unwrap();
    let primary = my_gid(t.path());
    let groups = rustix::process::getgroups().unwrap();
    let Some(other) = groups.iter().map(|g| g.as_raw()).find(|g| *g != primary) else {
        eprintln!("NOT RUN: no supplementary group to test with");
        return;
    };
    rustix::fs::chown(&path, None, Some(rustix::fs::Gid::from_raw(other))).unwrap();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    atomic_replace(
        &RealFs,
        &dir,
        c"a",
        b"new",
        &WriteOpts::default(),
        &Expect::Any,
    )
    .unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().gid(), other);
    assert_eq!(std::fs::read(&path).unwrap(), b"new");
}
