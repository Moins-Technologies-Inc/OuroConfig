//! Pre-unlink guard tests for `remove` and `discard_staged` (PR #6 Track B review findings
//! B2, B3, B4: mutants R08, R09, R11, R12, R14, R18, R19).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use common::{RecFs, chmod, my_gid, my_uid, precreate_lock_dir, tmp};
use ouro_config::fs::{
    Dir, Expect, Fingerprint, FsError, FsOp, FsUnsafeRule, LockDir, OwnerSpec, RealFs, Root,
    StageTag, TxId, WriteOpts, atomic_replace, discard_staged, remove, stage,
};

/// Review Track B Finding 2 (mutants R08, R09): `check_name` in `remove` and `discard_staged`
/// refuses empty names, `.`, `..`, names containing a path separator (`/`), parent traversals,
/// and `.ouro.lock`, with `!is_committed()` and nothing unlinked on disk.
#[test]
fn remove_and_discard_staged_refuse_invalid_names_and_lock_file() {
    let t = tmp();
    let sub = t.path().join("sub");
    std::fs::create_dir(&sub).unwrap();
    chmod(&sub, 0o700);
    std::fs::create_dir(sub.join("a")).unwrap();
    let nested = sub.join("a/b");
    std::fs::write(&nested, "keep").unwrap();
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
        let expected_path = sub.join(bad.to_str().unwrap());
        let err = remove(&RealFs, &dir, bad, &Expect::Any).unwrap_err();
        assert!(!err.is_committed(), "remove {bad:?}: {err:?}");
        assert!(
            matches!(
                &err,
                FsError::Unsafe {
                    path,
                    op: FsOp::Unlink,
                    rule: FsUnsafeRule::InvalidName,
                } if path == &expected_path
            ),
            "remove {bad:?}: {err:?}"
        );
        let err = discard_staged(&RealFs, &dir, &tx, bad, OwnerSpec::Preserve).unwrap_err();
        assert!(!err.is_committed(), "discard_staged {bad:?}: {err:?}");
        assert!(
            matches!(
                &err,
                FsError::Unsafe {
                    path,
                    op: FsOp::Unlink,
                    rule: FsUnsafeRule::InvalidName,
                } if path == &expected_path
            ),
            "discard_staged {bad:?}: {err:?}"
        );
    }
    assert!(nested.exists(), "separator name unlinked nested file");
    assert!(sub.join("seed.conf").exists(), "seed file was unlinked");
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
    let err = remove(
        &RealFs,
        &dir,
        c"missing.conf",
        &Expect::Fingerprint(fp.clone()),
    )
    .unwrap_err();
    assert!(!err.is_committed(), "{err:?}");
    assert!(
        matches!(
            &err,
            FsError::Conflict {
                path,
                op: FsOp::Unlink,
                expected,
                actual: None,
            } if path == &missing && expected.as_ref() == &fp
        ),
        "{err:?}"
    );
}

/// Review Track B Finding 4 / Delta NF2 (mutants R12, D11): a directory target is refused with
/// `NotRegularFile` naming the exact target/stage `path` (`!is_committed()`) and kept on disk in
/// both `remove` and `discard_staged`.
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
            &err,
            FsError::Unsafe {
                path,
                op: FsOp::Unlink,
                rule: FsUnsafeRule::NotRegularFile,
            } if path == &sub
        ),
        "{err:?}"
    );
    assert!(sub.is_dir());

    let tx = TxId::new("tx1").unwrap();
    let err = discard_staged(&RealFs, &dir, &tx, c"a.toml", OwnerSpec::Preserve).unwrap_err();
    assert!(!err.is_committed(), "{err:?}");
    assert!(
        matches!(
            &err,
            FsError::Unsafe {
                path,
                op: FsOp::Unlink,
                rule: FsUnsafeRule::NotRegularFile,
            } if path == &stage_dir
        ),
        "{err:?}"
    );
    assert!(stage_dir.is_dir());
}

/// Review Track B Finding 4 / Delta NF2 (mutants R11, D12, D13, D15): `discard_staged` runs
/// `dir.check_writable` with `FsOp::Unlink` before touching the lock file, refusing group- or
/// world-writable User directories (`OpenToOthers`) and `Dir::open_beneath` (`UncheckedDir`),
/// naming the directory path.
#[test]
fn discard_staged_checks_dir_writability_with_unlink_op() {
    let t = tmp();
    let sub = t.path().join("sub");
    std::fs::create_dir(&sub).unwrap();
    chmod(&sub, 0o700);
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

    for bad_mode in [0o770, 0o702] {
        chmod(&sub, bad_mode);
        let err = discard_staged(&RealFs, &dir, &tx, c"a.toml", OwnerSpec::Preserve).unwrap_err();
        chmod(&sub, 0o700);
        assert!(!err.is_committed(), "mode {bad_mode:o}: {err:?}");
        assert!(
            matches!(
                &err,
                FsError::Unsafe {
                    path,
                    op: FsOp::Unlink,
                    rule: FsUnsafeRule::OpenToOthers { mode },
                } if path == &sub && *mode == bad_mode
            ),
            "mode {bad_mode:o}: {err:?}"
        );
        assert!(stage_path.exists());
        assert!(!sub.join(".ouro.lock").exists());
    }

    let root = Root::fixture(&RealFs, t.path()).unwrap();
    let unchecked = Dir::open_beneath(&RealFs, &root, Path::new("sub")).unwrap();
    let err = discard_staged(&RealFs, &unchecked, &tx, c"a.toml", OwnerSpec::Preserve).unwrap_err();
    assert!(!err.is_committed(), "{err:?}");
    assert!(
        matches!(
            &err,
            FsError::Unsafe {
                path,
                op: FsOp::Unlink,
                rule: FsUnsafeRule::UncheckedDir,
            } if path == Path::new("sub")
        ),
        "{err:?}"
    );
    assert!(stage_path.exists());
    assert!(!sub.join(".ouro.lock").exists());
}

/// Review Track B Finding 4 / Delta NF2 (mutants R14, D19): `discard_staged` with
/// `OwnerSpec::Preserve` refuses a stage file owned by a foreign uid (`OwnerMismatch` naming the
/// stage file, `!is_committed()`), tested without root through `RecFs::fake_ids`.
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
            &err,
            FsError::Unsafe {
                path,
                op: FsOp::Unlink,
                rule: FsUnsafeRule::OwnerMismatch,
            } if path == &stage_path
        ),
        "{err:?}"
    );
    assert!(stage_path.exists());
}

/// Review Delta NF3 (mutant D11) / Issue #14: a non-regular FIFO entry is refused with
/// `NotRegularFile` naming the exact target/stage `path` (`!is_committed()`) and kept on disk in
/// both `remove` and `discard_staged`. Runs on a spawned thread bounded by `recv_timeout` so a
/// future regression that opens the FIFO without `O_NONBLOCK` fails fast instead of hanging.
#[test]
fn remove_and_discard_staged_refuse_a_fifo_with_exact_path() {
    let (done_tx, done_rx) = mpsc::channel();
    let handle = std::thread::spawn(move || {
        let t = tmp();
        let target_fifo = t.path().join("pipe.conf");
        let stage_fifo = t.path().join(".a.toml.ouro-tx1.stage");
        for p in [&target_fifo, &stage_fifo] {
            rustix::fs::mknodat(
                rustix::fs::CWD,
                p,
                rustix::fs::FileType::Fifo,
                rustix::fs::Mode::from_raw_mode(0o600),
                0,
            )
            .unwrap();
        }
        let dir = Dir::open_user(&RealFs, t.path()).unwrap();

        let err = remove(&RealFs, &dir, c"pipe.conf", &Expect::Any).unwrap_err();
        assert!(!err.is_committed(), "{err:?}");
        assert!(
            matches!(
                &err,
                FsError::Unsafe {
                    path,
                    op: FsOp::Unlink,
                    rule: FsUnsafeRule::NotRegularFile,
                } if path == &target_fifo
            ),
            "{err:?}"
        );
        assert!(
            std::fs::symlink_metadata(&target_fifo)
                .unwrap()
                .file_type()
                .is_fifo()
        );

        let tx = TxId::new("tx1").unwrap();
        let err = discard_staged(&RealFs, &dir, &tx, c"a.toml", OwnerSpec::Preserve).unwrap_err();
        assert!(!err.is_committed(), "{err:?}");
        assert!(
            matches!(
                &err,
                FsError::Unsafe {
                    path,
                    op: FsOp::Unlink,
                    rule: FsUnsafeRule::NotRegularFile,
                } if path == &stage_fifo
            ),
            "{err:?}"
        );
        assert!(
            std::fs::symlink_metadata(&stage_fifo)
                .unwrap()
                .file_type()
                .is_fifo()
        );

        let _ = done_tx.send(());
    });

    match done_rx.recv_timeout(Duration::from_secs(5)) {
        Ok(()) => handle.join().unwrap(),
        Err(RecvTimeoutError::Disconnected) => {
            if let Err(payload) = handle.join() {
                std::panic::resume_unwind(payload);
            }
            panic!("FIFO guard worker exited without sending completion signal");
        }
        Err(RecvTimeoutError::Timeout) => {
            panic!("FIFO guard test timed out after 5s; implementation may have blocked on FIFO");
        }
    }
}

/// Issue #14: a non-regular Unix-domain socket entry is refused with `NotRegularFile` naming the
/// exact target/stage `path` (`!is_committed()`) and kept on disk in both `remove` and
/// `discard_staged`.
#[test]
fn remove_and_discard_staged_refuse_a_unix_socket_with_exact_path() {
    let t = tmp();
    let target_sock = t.path().join("sock.conf");
    let stage_sock = t.path().join(".a.toml.ouro-tx1.stage");
    let _target_listener = UnixListener::bind(&target_sock).unwrap();
    let _stage_listener = UnixListener::bind(&stage_sock).unwrap();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();

    let err = remove(&RealFs, &dir, c"sock.conf", &Expect::Any).unwrap_err();
    assert!(!err.is_committed(), "{err:?}");
    assert!(
        matches!(
            &err,
            FsError::Unsafe {
                path,
                op: FsOp::Unlink,
                rule: FsUnsafeRule::NotRegularFile,
            } if path == &target_sock
        ),
        "{err:?}"
    );
    assert!(
        std::fs::symlink_metadata(&target_sock)
            .unwrap()
            .file_type()
            .is_socket()
    );

    let tx = TxId::new("tx1").unwrap();
    let err = discard_staged(&RealFs, &dir, &tx, c"a.toml", OwnerSpec::Preserve).unwrap_err();
    assert!(!err.is_committed(), "{err:?}");
    assert!(
        matches!(
            &err,
            FsError::Unsafe {
                path,
                op: FsOp::Unlink,
                rule: FsUnsafeRule::NotRegularFile,
            } if path == &stage_sock
        ),
        "{err:?}"
    );
    assert!(
        std::fs::symlink_metadata(&stage_sock)
            .unwrap()
            .file_type()
            .is_socket()
    );
}

/// Review Delta NF3 (mutant D16): `check_user_dir` refuses `euid == 0` (`RootUserDir`) even on an
/// already-opened `DirTrust::User` handle, in both `remove` and `discard_staged`, without creating
/// `.ouro.lock` or touching files on disk.
#[test]
fn check_user_dir_refuses_root_on_open_user_handle() {
    let t = tmp();
    let target = t.path().join("a.toml");
    std::fs::write(&target, "keep\n").unwrap();
    let dir = Dir::open_user(&RealFs, t.path()).unwrap();
    let tx = TxId::new("tx1").unwrap();
    let staged = stage(
        &RealFs,
        &dir,
        c"b.toml",
        b"staged\n",
        &WriteOpts::default(),
        StageTag::Tx(tx.clone()),
    )
    .unwrap();
    let stage_path = t.path().join(staged.temp_name().to_str().unwrap());
    drop(staged);

    let fs = RecFs::default();
    fs.fake_euid.set(Some(0));

    let err = remove(&fs, &dir, c"a.toml", &Expect::Any).unwrap_err();
    assert!(!err.is_committed(), "{err:?}");
    assert!(
        matches!(
            &err,
            FsError::Unsafe {
                path,
                op: FsOp::Unlink,
                rule: FsUnsafeRule::RootUserDir,
            } if path == t.path()
        ),
        "{err:?}"
    );
    assert!(target.exists());
    assert!(!t.path().join(".ouro.lock").exists());

    let err = discard_staged(&fs, &dir, &tx, c"b.toml", OwnerSpec::Preserve).unwrap_err();
    assert!(!err.is_committed(), "{err:?}");
    assert!(
        matches!(
            &err,
            FsError::Unsafe {
                path,
                op: FsOp::Unlink,
                rule: FsUnsafeRule::RootUserDir,
            } if path == t.path()
        ),
        "{err:?}"
    );
    assert!(stage_path.exists());
    assert!(!t.path().join(".ouro.lock").exists());
}

/// Review Delta NF3 (mutant D18): `discard_staged` with `OwnerSpec::Exact` refuses a `gid`
/// mismatch even when `uid` matches (`OwnerMismatch` naming the stage file, `!is_committed()`).
#[test]
fn discard_staged_exact_owner_refuses_gid_mismatch() {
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
    let stage_path = t.path().join(staged.temp_name().to_str().unwrap());
    drop(staged);

    let owner = OwnerSpec::Exact {
        uid: my_uid(t.path()),
        gid: my_gid(t.path()) + 1,
    };
    let err = discard_staged(&RealFs, &dir, &tx, c"a.toml", owner).unwrap_err();
    assert!(!err.is_committed(), "{err:?}");
    assert!(
        matches!(
            &err,
            FsError::Unsafe {
                path,
                op: FsOp::Unlink,
                rule: FsUnsafeRule::OwnerMismatch,
            } if path == &stage_path
        ),
        "{err:?}"
    );
    assert!(stage_path.exists());
}

/// Review Delta NF4: pre-unlink `unlinkat` failure through `Dir::open_trusted` returns exact
/// `FsError::Io { path, op: FsOp::Unlink, source }` with root-relative path, `!is_committed()`,
/// and unchanged file bytes for both `remove` and `discard_staged`.
#[test]
fn trusted_pre_unlink_failure_preserves_bytes_and_reports_unlink_io() {
    let t = tmp();
    std::fs::create_dir_all(t.path().join("etc/sub")).unwrap();
    for d in ["", "etc", "etc/sub"] {
        chmod(&t.path().join(d), 0o755);
    }
    precreate_lock_dir(t.path());
    let uid = my_uid(t.path());
    let gid = my_gid(t.path());
    let root = Root::fixture(&RealFs, t.path()).unwrap();
    let locks = LockDir::open(&RealFs, &root, Path::new("run/ouro/fs-locks"), uid).unwrap();
    let dir = Dir::open_trusted(&RealFs, &root, Path::new("etc/sub"), &locks).unwrap();

    let target_disk = t.path().join("etc/sub/t.conf");
    std::fs::write(&target_disk, b"old\n").unwrap();
    let fs = RecFs::default();
    *fs.fail_op.borrow_mut() = Some(("unlinkat", 5));
    let err = remove(&fs, &dir, c"t.conf", &Expect::Any).unwrap_err();
    assert!(!err.is_committed(), "{err:?}");
    assert!(
        matches!(
            &err,
            FsError::Io {
                path,
                op: FsOp::Unlink,
                source,
            } if path == Path::new("etc/sub/t.conf") && source.raw_os_error() == Some(5)
        ),
        "{err:?}"
    );
    assert_eq!(std::fs::read(&target_disk).unwrap(), b"old\n");

    let tx = TxId::new("tx3").unwrap();
    let staged = stage(
        &RealFs,
        &dir,
        c"t.conf",
        b"staged\n",
        &WriteOpts::default(),
        StageTag::Tx(tx.clone()),
    )
    .unwrap();
    let stage_name = staged.temp_name().to_str().unwrap().to_owned();
    let stage_disk = t.path().join("etc/sub").join(&stage_name);
    drop(staged);
    let fs = RecFs::default();
    *fs.fail_op.borrow_mut() = Some(("unlinkat", 5));
    let err = discard_staged(&fs, &dir, &tx, c"t.conf", OwnerSpec::Exact { uid, gid }).unwrap_err();
    assert!(!err.is_committed(), "{err:?}");
    assert!(
        matches!(
            &err,
            FsError::Io {
                path,
                op: FsOp::Unlink,
                source,
            } if path == &PathBuf::from("etc/sub").join(&stage_name)
                && source.raw_os_error() == Some(5)
        ),
        "{err:?}"
    );
    assert_eq!(std::fs::read(&stage_disk).unwrap(), b"staged\n");
}
