//! Owner and mode of staged files (review M1, m3): `fchown` runs before `fchmod`, so the
//! setuid and setgid bits of `ModeSpec::Exact` survive; `OwnerSpec::Preserve` keeps the
//! existing target's owner and group; the final mode is verified before the commit.
//! Security review B-m2, B-m3: `ModeSpec::Preserve` drops setuid and setgid unless
//! `ModeSpec::PreserveIncludingSetId` asks for them, and is re-read under the commit's lock.
//! Review round 4: a vanished target's temp gets the group of a setgid directory (R3-2,
//! mutant M18), and the effective gid comes through the `FsOps` seam (R3-4).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use std::ffi::CString;
use std::os::unix::fs::MetadataExt;

use common::{RecFs, chmod, mode_of, my_gid, my_uid, names, tmp};
use ouro_config::fs::{
    Dir, Expect, FsError, FsOp, ModeSpec, OwnerSpec, RealFs, StageTag, WriteOpts, atomic_replace,
    stage,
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
    // Review N4: a host without a supplementary group fails here instead of passing silently.
    let other = groups
        .iter()
        .map(|g| g.as_raw())
        .find(|g| *g != primary)
        .expect("this real-kernel test needs an account with a supplementary group");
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

/// Review B-m2: rewriting a setuid or setgid file with `Preserve` drops those bits.
#[test]
fn preserve_drops_setuid_and_setgid() {
    for (before, after) in [(0o4755, 0o755), (0o2750, 0o750), (0o6700, 0o700)] {
        let t = tmp();
        let path = t.path().join("tool");
        std::fs::write(&path, "old").unwrap();
        chmod(&path, before);
        assert_eq!(mode_of(&path), before, "the fixture needs the bits set");
        let dir = Dir::open_user(&RealFs, t.path()).unwrap();
        atomic_replace(
            &RealFs,
            &dir,
            c"tool",
            b"new",
            &WriteOpts::default(),
            &Expect::Any,
        )
        .unwrap();
        assert_eq!(mode_of(&path), after, "{before:o}");
    }
}

/// Review B-m2: the explicit opt-in keeps the set-id bits of the existing target.
#[test]
fn preserve_including_set_id_keeps_them_when_asked() {
    let t = tmp();
    let path = t.path().join("tool");
    std::fs::write(&path, "old").unwrap();
    chmod(&path, 0o4755);
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let opts = WriteOpts {
        mode: ModeSpec::PreserveIncludingSetId,
        ..WriteOpts::default()
    };
    atomic_replace(&RealFs, &dir, c"tool", b"new", &opts, &Expect::Any).unwrap();
    assert_eq!(mode_of(&path), 0o4755);
}

/// Review B-m3: a mode change of the target between `stage` and `commit` is seen under the
/// lock, and the committed file takes the target's mode at commit time.
#[test]
fn preserve_reads_the_target_again_under_the_lock() {
    let t = tmp();
    let path = t.path().join("a.conf");
    std::fs::write(&path, "old").unwrap();
    chmod(&path, 0o644);
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let staged = stage(
        &RealFs,
        &dir,
        c"a.conf",
        b"new",
        &WriteOpts::default(),
        StageTag::Random,
    )
    .unwrap();
    chmod(&path, 0o640);
    staged.commit(&RealFs, &Expect::Any).unwrap();
    assert_eq!(mode_of(&path), 0o640);
    assert_eq!(std::fs::read(&path).unwrap(), b"new");
}

/// Security review n3: when the target vanishes between `stage` and `commit` under
/// `OwnerSpec::Preserve`, the new file belongs to the writer, as every new file does, and not
/// to the owner the vanished target had. Real kernel; needs a supplementary group.
#[test]
fn preserve_gives_a_target_that_vanished_before_the_commit_to_the_writer() {
    let t = tmp();
    let path = t.path().join("a");
    std::fs::write(&path, "old").unwrap();
    chmod(&path, 0o640);
    let primary = my_gid(t.path());
    let other = rustix::process::getgroups()
        .unwrap()
        .iter()
        .map(|g| g.as_raw())
        .find(|g| *g != primary)
        .expect("this real-kernel test needs an account with a supplementary group");
    rustix::fs::chown(&path, None, Some(rustix::fs::Gid::from_raw(other))).unwrap();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let staged = stage(
        &RealFs,
        &dir,
        c"a",
        b"new",
        &WriteOpts::default(),
        StageTag::Random,
    )
    .unwrap();
    let temp = t.path().join(staged.temp_name().to_str().unwrap());
    assert_eq!(
        std::fs::metadata(&temp).unwrap().gid(),
        other,
        "staged with the old group"
    );
    std::fs::remove_file(&path).unwrap();
    staged.commit(&RealFs, &Expect::Absent).unwrap();
    let meta = std::fs::metadata(&path).unwrap();
    assert_eq!(meta.uid(), my_uid(t.path()));
    assert_eq!(
        meta.gid(),
        primary,
        "the group a new file gets in this directory"
    );
    assert_eq!(mode_of(&path), 0o600);
    assert_eq!(std::fs::read(&path).unwrap(), b"new");
}

/// Review R3-2 (mutant M18), the setgid variant of n3: in a setgid directory a new file gets
/// the directory's group, so the temp of a vanished target does too. Real kernel; needs a
/// supplementary group.
#[test]
fn preserve_gives_a_vanished_target_the_group_of_a_setgid_directory() {
    let t = tmp();
    let primary = my_gid(t.path());
    let other = rustix::process::getgroups()
        .unwrap()
        .iter()
        .map(|g| g.as_raw())
        .find(|g| *g != primary)
        .expect("this real-kernel test needs an account with a supplementary group");
    rustix::fs::chown(t.path(), None, Some(rustix::fs::Gid::from_raw(other))).unwrap();
    chmod(t.path(), 0o2700);
    let path = t.path().join("a");
    std::fs::write(&path, "old").unwrap();
    rustix::fs::chown(&path, None, Some(rustix::fs::Gid::from_raw(primary))).unwrap();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let staged = stage(
        &RealFs,
        &dir,
        c"a",
        b"new",
        &WriteOpts::default(),
        StageTag::Random,
    )
    .unwrap();
    let temp = t.path().join(staged.temp_name().to_str().unwrap());
    assert_eq!(
        std::fs::metadata(&temp).unwrap().gid(),
        primary,
        "staged with the old group"
    );
    std::fs::remove_file(&path).unwrap();
    staged.commit(&RealFs, &Expect::Absent).unwrap();
    let meta = std::fs::metadata(&path).unwrap();
    assert_eq!((meta.uid(), meta.gid()), (my_uid(t.path()), other));
    assert_eq!(mode_of(&path), 0o600);
}

/// Review R3-4: outside a setgid directory the group of a new file is the effective gid,
/// taken from the `FsOps` seam like the effective uid.
#[test]
fn preserve_takes_the_effective_gid_of_a_vanished_target_from_the_seam() {
    let t = tmp();
    let path = t.path().join("a");
    std::fs::write(&path, "old").unwrap();
    let fs = RecFs::default();
    let egid = my_gid(t.path()).wrapping_add(4243);
    fs.fake_egid.set(Some(egid));
    fs.fchown_noop.set(true);
    let dir = Dir::open_user(&fs, t.path()).unwrap();
    let staged = stage(
        &fs,
        &dir,
        c"a",
        b"new",
        &WriteOpts::default(),
        StageTag::Random,
    )
    .unwrap();
    assert!(fs.fchowns.borrow().is_empty(), "{:?}", fs.fchowns.borrow());
    std::fs::remove_file(&path).unwrap();
    staged.commit(&fs, &Expect::Absent).unwrap();
    assert_eq!(
        *fs.fchowns.borrow(),
        [(Some(my_uid(t.path())), Some(egid))],
        "the temp goes to the effective uid and gid"
    );
    assert_eq!(std::fs::read(&path).unwrap(), b"new");
}
