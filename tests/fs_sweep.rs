//! The stray sweep of `StageTag::Random` temps (security review B-m1, B2-m2).
//!
//! A live `Staged` marks its temp with a shared `flock` on a private marker file beside it
//! (`.<name>.ouro-<tag>.live`, `0600`, empty), never on the temp itself: after `fchmod` a
//! temp often has the target's mode (`0644`), so any local reader could otherwise hold a lock
//! on a crash leftover and keep it forever. Leftovers older than one hour that no live
//! `Staged` marks are removed by the next stage in the directory, markers included.
//!
//! Review R3-2 (round 4): a marker counts as free only when it is a private, empty,
//! single-link file of ours (mutants M10-M12), and `abort` removes it (M23).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, SystemTime};

use common::{chmod, mode_of, names, tmp};
use ouro_config::fs::{
    Dir, Expect, FlockOperation, FsOps, ModeSpec, RealFs, StageTag, WriteOpts, atomic_replace,
    stage,
};

const STRAY: &str = ".x.toml.ouro-00ff00ff00ff00ff.tmp";
const STRAY_MARKER: &str = ".x.toml.ouro-00ff00ff00ff00ff.live";

/// An empty file `name` in `dir` with `mode`, last modified two hours ago.
fn old_file(dir: &Path, name: &str, mode: u32) {
    let f = std::fs::File::create(dir.join(name)).unwrap();
    f.set_modified(SystemTime::now() - Duration::from_secs(7200))
        .unwrap();
    chmod(&dir.join(name), mode);
}

/// Hold `flock(op)` on `path` through a read-only descriptor, as any reader could.
fn hold(path: &Path, op: FlockOperation) -> std::fs::File {
    let file = std::fs::File::open(path).unwrap();
    RealFs.flock(file.as_fd(), op).unwrap();
    file
}

fn write_z(dir: &Dir) {
    atomic_replace(
        &RealFs,
        dir,
        c"z.toml",
        b"z",
        &WriteOpts::default(),
        &Expect::Any,
    )
    .unwrap();
}

#[test]
fn a_readable_stray_that_a_reader_holds_is_still_swept() {
    for op in [FlockOperation::LockShared, FlockOperation::LockExclusive] {
        let t = tmp();
        old_file(t.path(), STRAY, 0o644);
        let _reader = hold(&t.path().join(STRAY), op);
        let dir = Dir::open_user(&RealFs, t.path()).unwrap();
        write_z(&dir);
        assert_eq!(names(t.path()), ["z.toml"], "{op:?}");
    }
}

#[test]
fn crash_leftovers_of_a_stage_are_swept_with_their_marker() {
    let t = tmp();
    old_file(t.path(), STRAY, 0o644);
    old_file(t.path(), STRAY_MARKER, 0o600);
    old_file(t.path(), ".y.toml.ouro-0123456789abcdef.live", 0o600);
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    write_z(&dir);
    assert_eq!(names(t.path()), ["z.toml"]);
}

#[test]
fn a_marker_someone_holds_keeps_its_old_temp() {
    let t = tmp();
    old_file(t.path(), STRAY, 0o644);
    old_file(t.path(), STRAY_MARKER, 0o600);
    let _live = hold(&t.path().join(STRAY_MARKER), FlockOperation::LockShared);
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    write_z(&dir);
    assert_eq!(names(t.path()), [STRAY_MARKER, STRAY, "z.toml"]);
}

#[test]
fn a_stage_marks_its_temp_with_a_private_marker_until_it_ends() {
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
    let temp = staged.temp_name().to_str().unwrap().to_owned();
    let marker = format!("{}.live", temp.strip_suffix(".tmp").unwrap());
    assert_eq!(names(t.path()), [marker.clone(), temp.clone()]);
    let path = t.path().join(&marker);
    assert_eq!(mode_of(&path), 0o600);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
    staged.commit(&RealFs, &Expect::Any).unwrap();
    assert_eq!(names(t.path()), ["a.conf"]);
}

/// Regression guard (B-m1): a live temp that a reader holds, with the target's `0644` mode,
/// is kept however old, and its commit succeeds.
#[test]
fn a_live_readable_temp_that_a_reader_holds_is_kept() {
    let t = tmp();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let opts = WriteOpts {
        mode: ModeSpec::Exact(0o644),
        ..WriteOpts::default()
    };
    let first = stage(&RealFs, &dir, c"a.conf", b"a\n", &opts, StageTag::Random).unwrap();
    let temp = t.path().join(first.temp_name().to_str().unwrap());
    std::fs::File::options()
        .write(true)
        .open(&temp)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(7200))
        .unwrap();
    let _reader = hold(&temp, FlockOperation::LockShared);
    write_z(&dir);
    assert!(temp.exists(), "live temp swept");
    first.commit(&RealFs, &Expect::Any).unwrap();
    assert_eq!(names(t.path()), ["a.conf", "z.toml"]);
}

/// An old stray beside an old, unheld marker that `shape` turns into something this crate
/// never creates: the sweep keeps both (a doubt never removes a file).
fn an_odd_marker_keeps_its_old_temp(shape: impl FnOnce(&Path)) -> tempfile::TempDir {
    let t = tmp();
    old_file(t.path(), STRAY, 0o644);
    old_file(t.path(), STRAY_MARKER, 0o600);
    shape(&t.path().join(STRAY_MARKER));
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    write_z(&dir);
    let left: Vec<String> = names(t.path())
        .into_iter()
        .filter(|n| n.starts_with(".x.toml"))
        .collect();
    assert_eq!(left, [STRAY_MARKER, STRAY]);
    t
}

/// Mutant M10: a marker that others can open is not ours.
#[test]
fn a_marker_open_to_others_keeps_its_old_temp() {
    an_odd_marker_keeps_its_old_temp(|marker| chmod(marker, 0o644));
}

/// Mutant M11: live markers are always empty; one with content is not ours.
#[test]
fn a_non_empty_marker_keeps_its_old_temp() {
    let t = an_odd_marker_keeps_its_old_temp(|marker| std::fs::write(marker, b"data").unwrap());
    assert_eq!(std::fs::read(t.path().join(STRAY_MARKER)).unwrap(), b"data");
}

/// Mutant M12: a hard-linked marker is not ours, and its other link is never touched.
#[test]
fn a_hard_linked_marker_keeps_its_old_temp() {
    let t = an_odd_marker_keeps_its_old_temp(|marker| {
        let keep = marker.parent().unwrap().join("keep");
        std::fs::create_dir(&keep).unwrap();
        std::fs::hard_link(marker, keep.join("private")).unwrap();
    });
    let meta = std::fs::metadata(t.path().join("keep/private")).unwrap();
    assert_eq!(meta.nlink(), 2);
}

/// Mutant M23: `abort` of a random temp removes the temp and its live marker.
#[test]
fn abort_removes_the_temp_and_its_marker() {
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
    assert_eq!(names(t.path()).len(), 2, "{:?}", names(t.path()));
    staged.abort(&RealFs).unwrap();
    assert!(names(t.path()).is_empty(), "{:?}", names(t.path()));
}
