//! `fs` contract, directories (CORE-003 acceptance 12): `Root`, `Dir::open_beneath`,
//! `Dir::open_user`, `Dir::create_user`.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::path::Path;

use common::{RecFs, chmod, mode_of, tmp};
use ouro_config::fs::{Dir, FsError, FsOp, FsUnsafeRule, ModeSpec, RealFs, Root};

fn unsafe_rule(err: FsError) -> FsUnsafeRule {
    match err {
        FsError::Unsafe { rule, .. } => rule,
        other => panic!("expected FsError::Unsafe, got {other:?}"),
    }
}

#[test]
fn root_system_opens_slash() {
    let root = Root::system(&RealFs).unwrap();
    assert_eq!(root.display_root(), Path::new("/"));
}

#[test]
fn open_beneath_opens_nested_directory_and_keeps_relative_path() {
    let t = tmp();
    std::fs::create_dir_all(t.path().join("etc/ouro")).unwrap();
    let root = Root::fixture(&RealFs, t.path()).unwrap();
    let dir = Dir::open_beneath(&RealFs, &root, Path::new("etc/ouro")).unwrap();
    assert_eq!(dir.path(), Path::new("etc/ouro"));
}

#[test]
fn open_beneath_empty_path_is_the_root() {
    let t = tmp();
    let root = Root::fixture(&RealFs, t.path()).unwrap();
    assert!(Dir::open_beneath(&RealFs, &root, Path::new("")).is_ok());
}

#[test]
fn open_beneath_refuses_parent_traversal() {
    let t = tmp();
    std::fs::create_dir_all(t.path().join("a")).unwrap();
    let root = Root::fixture(&RealFs, t.path()).unwrap();
    let err = Dir::open_beneath(&RealFs, &root, Path::new("a/../a")).unwrap_err();
    assert_eq!(err.op(), Some(FsOp::OpenDir));
    assert_eq!(err.path(), Some(Path::new("a/../a")));
    assert_eq!(unsafe_rule(err), FsUnsafeRule::ParentTraversal);
}

#[test]
fn open_beneath_refuses_absolute_path() {
    let t = tmp();
    let root = Root::fixture(&RealFs, t.path()).unwrap();
    let err = Dir::open_beneath(&RealFs, &root, Path::new("/etc")).unwrap_err();
    assert_eq!(unsafe_rule(err), FsUnsafeRule::AbsolutePath);
}

#[test]
fn open_beneath_refuses_nul_byte() {
    let t = tmp();
    let root = Root::fixture(&RealFs, t.path()).unwrap();
    let rel = Path::new(OsStr::from_bytes(b"a\0b"));
    let err = Dir::open_beneath(&RealFs, &root, rel).unwrap_err();
    assert_eq!(unsafe_rule(err), FsUnsafeRule::NulByte);
}

#[test]
fn open_beneath_refuses_symlinked_final_component() {
    let t = tmp();
    std::fs::create_dir_all(t.path().join("real")).unwrap();
    symlink("real", t.path().join("link")).unwrap();
    let root = Root::fixture(&RealFs, t.path()).unwrap();
    let err = Dir::open_beneath(&RealFs, &root, Path::new("link")).unwrap_err();
    assert_eq!(unsafe_rule(err), FsUnsafeRule::SymlinkOrMagicLink);
}

#[test]
fn open_beneath_refuses_symlinked_middle_component() {
    let t = tmp();
    std::fs::create_dir_all(t.path().join("real/sub")).unwrap();
    symlink("real", t.path().join("link")).unwrap();
    let root = Root::fixture(&RealFs, t.path()).unwrap();
    let err = Dir::open_beneath(&RealFs, &root, Path::new("link/sub")).unwrap_err();
    assert_eq!(unsafe_rule(err), FsUnsafeRule::SymlinkOrMagicLink);
}

#[test]
fn open_beneath_refuses_symlink_escaping_the_root() {
    let t = tmp();
    symlink("/", t.path().join("escape")).unwrap();
    let root = Root::fixture(&RealFs, t.path()).unwrap();
    let err = Dir::open_beneath(&RealFs, &root, Path::new("escape/etc")).unwrap_err();
    assert!(matches!(err, FsError::Unsafe { .. }), "{err:?}");
}

#[test]
fn open_beneath_refuses_magic_link() {
    // `/proc/self/cwd` is a procfs magic link; nothing outside the test process is read.
    let root = Root::fixture(&RealFs, Path::new("/proc/self")).unwrap();
    let err = Dir::open_beneath(&RealFs, &root, Path::new("cwd")).unwrap_err();
    assert_eq!(unsafe_rule(err), FsUnsafeRule::SymlinkOrMagicLink);
}

#[test]
fn open_beneath_missing_directory_is_not_found() {
    let t = tmp();
    let root = Root::fixture(&RealFs, t.path()).unwrap();
    let err = Dir::open_beneath(&RealFs, &root, Path::new("nope")).unwrap_err();
    assert!(
        matches!(
            err,
            FsError::NotFound {
                op: FsOp::OpenDir,
                ..
            }
        ),
        "{err:?}"
    );
}

#[test]
fn open_user_follows_a_symlinked_parent() {
    let t = tmp();
    std::fs::create_dir_all(t.path().join("real/.config")).unwrap();
    symlink("real", t.path().join("home")).unwrap();
    let dir = Dir::open_user(&RealFs, &t.path().join("home/.config")).unwrap();
    assert_eq!(dir.path(), t.path().join("home/.config"));
}

#[test]
fn open_user_refuses_relative_path() {
    let err = Dir::open_user(&RealFs, Path::new("relative/dir")).unwrap_err();
    assert_eq!(unsafe_rule(err), FsUnsafeRule::ExpectedAbsolutePath);
}

#[test]
fn create_user_creates_missing_components_with_exact_mode() {
    let t = tmp();
    let target = t.path().join("state/ouro/transactions");
    let dir = Dir::create_user(&RealFs, &target, ModeSpec::Exact(0o750)).unwrap();
    assert_eq!(dir.path(), target);
    for created in ["state", "state/ouro", "state/ouro/transactions"] {
        assert_eq!(mode_of(&t.path().join(created)), 0o750, "{created}");
    }
}

#[test]
fn create_user_preserve_means_0700() {
    let t = tmp();
    Dir::create_user(&RealFs, &t.path().join("x"), ModeSpec::Preserve).unwrap();
    assert_eq!(mode_of(&t.path().join("x")), 0o700);
}

#[test]
fn create_user_opens_an_existing_directory_without_changing_it() {
    let t = tmp();
    std::fs::create_dir_all(t.path().join("exists")).unwrap();
    chmod(&t.path().join("exists"), 0o755);
    Dir::create_user(&RealFs, &t.path().join("exists"), ModeSpec::Exact(0o700)).unwrap();
    assert_eq!(mode_of(&t.path().join("exists")), 0o755);
}

#[test]
fn create_user_refuses_a_symlinked_final_component() {
    let t = tmp();
    std::fs::create_dir_all(t.path().join("target")).unwrap();
    symlink("target", t.path().join("link")).unwrap();
    let err = Dir::create_user(&RealFs, &t.path().join("link"), ModeSpec::Preserve).unwrap_err();
    assert_eq!(err.op(), Some(FsOp::CreateDir));
    assert_eq!(unsafe_rule(err), FsUnsafeRule::SymlinkOrMagicLink);
}

#[test]
fn create_user_refuses_a_file_in_the_way() {
    let t = tmp();
    std::fs::write(t.path().join("file"), "x").unwrap();
    let err =
        Dir::create_user(&RealFs, &t.path().join("file/sub"), ModeSpec::Preserve).unwrap_err();
    assert_eq!(unsafe_rule(err), FsUnsafeRule::NotDirectory);
}

#[test]
fn create_user_fsyncs_the_parent_of_each_created_directory() {
    let t = tmp();
    let fs = RecFs::default();
    Dir::create_user(&fs, &t.path().join("a/b/c"), ModeSpec::Preserve).unwrap();
    assert_eq!(fs.count("mkdirat"), 3);
    assert!(fs.count("fsync") >= 3, "calls: {:?}", fs.calls.borrow());
}

#[test]
fn create_user_refuses_relative_path() {
    let err = Dir::create_user(&RealFs, Path::new("rel"), ModeSpec::Preserve).unwrap_err();
    assert_eq!(unsafe_rule(err), FsUnsafeRule::ExpectedAbsolutePath);
}
