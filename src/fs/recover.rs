//! Recovery and guarded removal: [`staged_files`], [`discard_staged`], [`remove`],
//! [`read_back`] and [`fsync_dir`].

use std::ffi::{CStr, CString};

use super::dir::{Dir, join};
use super::error::{FsError, FsOp, map_io};
use super::ops::FsOps;
use super::writer::{Expect, OwnerSpec, TxId};

/// Largest file [`read_back`] and fingerprint checks read (64 MiB).
pub(crate) const MAX_CHECK_BYTES: u64 = 64 * 1024 * 1024;

/// The `.stage` files of transaction `tx` in `dir`, as `(target name, stage name)` pairs.
///
/// ```no_run
/// use ouro_config::fs::{Dir, RealFs, TxId, staged_files};
/// let dir = Dir::open_user(&RealFs, std::path::Path::new("/tmp"))?;
/// for (target, stage) in staged_files(&RealFs, &dir, &TxId::new("tx1")?)? {
///     println!("{target:?} <- {stage:?}");
/// }
/// # Ok::<(), ouro_config::fs::FsError>(())
/// ```
pub fn staged_files<F: FsOps>(
    fs: &F,
    dir: &Dir,
    tx: &TxId,
) -> Result<Vec<(CString, CString)>, FsError> {
    let _ = (fs, tx);
    Err(FsError::Io {
        path: dir.path().to_path_buf(),
        op: FsOp::ReadDir,
        source: std::io::Error::other("not implemented yet (RED)"),
    })
}

/// Recovery cleanup (CORE-009 B1/R5-8): unlink exactly `.<name>.ouro-<tx>.stage` in `dir`
/// after `fstatat(AT_SYMLINK_NOFOLLOW)` shows a regular file with `nlink == 1` owned as
/// `expected_owner` says, then `fsync` the directory.
///
/// ```no_run
/// use ouro_config::fs::{Dir, OwnerSpec, RealFs, TxId, discard_staged};
/// let dir = Dir::open_user(&RealFs, std::path::Path::new("/tmp"))?;
/// discard_staged(&RealFs, &dir, &TxId::new("tx1")?, c"a.toml", OwnerSpec::Preserve)?;
/// # Ok::<(), ouro_config::fs::FsError>(())
/// ```
pub fn discard_staged<F: FsOps>(
    fs: &F,
    dir: &Dir,
    tx: &TxId,
    name: &CStr,
    expected_owner: OwnerSpec,
) -> Result<(), FsError> {
    let _ = (fs, tx, expected_owner);
    Err(FsError::Io {
        path: join(dir, name),
        op: FsOp::Unlink,
        source: std::io::Error::other("not implemented yet (RED)"),
    })
}

/// Guarded removal (CORE-009 `Op::Remove`): under `flock(dir, LOCK_EX)`, check `name` with
/// `fstatat(AT_SYMLINK_NOFOLLOW)` against `expect` (symlinks refused), unlink, `fsync` the
/// directory. With [`Expect::Absent`] an absent target is success and a present one `Exists`.
///
/// ```no_run
/// use ouro_config::fs::{Dir, Expect, RealFs, remove};
/// let dir = Dir::open_user(&RealFs, std::path::Path::new("/tmp"))?;
/// remove(&RealFs, &dir, c"old.toml", &Expect::Any)?;
/// # Ok::<(), ouro_config::fs::FsError>(())
/// ```
pub fn remove<F: FsOps>(fs: &F, dir: &Dir, name: &CStr, expect: &Expect) -> Result<(), FsError> {
    let _ = (fs, expect);
    Err(FsError::Io {
        path: join(dir, name),
        op: FsOp::Unlink,
        source: std::io::Error::other("not implemented yet (RED)"),
    })
}

/// Re-open `name` through `dir` with a fresh descriptor and compare its SHA-256 with `digest`.
///
/// ```no_run
/// use ouro_config::fs::{Dir, RealFs, read_back};
/// let dir = Dir::open_user(&RealFs, std::path::Path::new("/tmp"))?;
/// read_back(&RealFs, &dir, c"a.toml", &[0; 32])?;
/// # Ok::<(), ouro_config::fs::FsError>(())
/// ```
pub fn read_back<F: FsOps>(
    fs: &F,
    dir: &Dir,
    name: &CStr,
    digest: &[u8; 32],
) -> Result<(), FsError> {
    let _ = (fs, digest, MAX_CHECK_BYTES);
    Err(FsError::Io {
        path: join(dir, name),
        op: FsOp::ReadBack,
        source: std::io::Error::other("not implemented yet (RED)"),
    })
}

/// `fsync` the directory itself; errors surface as [`FsError`] with [`FsOp::FsyncDir`].
///
/// ```
/// use ouro_config::fs::{Dir, RealFs, fsync_dir};
/// let dir = Dir::open_user(&RealFs, &std::env::temp_dir())?;
/// fsync_dir(&RealFs, &dir)?;
/// # Ok::<(), ouro_config::fs::FsError>(())
/// ```
pub fn fsync_dir<F: FsOps>(fs: &F, dir: &Dir) -> Result<(), FsError> {
    let _ = fs;
    Err(map_io(
        dir.path().to_path_buf(),
        FsOp::FsyncDir,
        std::io::Error::other("not implemented yet (RED)"),
    ))
}
