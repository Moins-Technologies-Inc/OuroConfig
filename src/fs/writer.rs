//! Two-phase atomic writer: [`stage`] a temp file beside the target, then [`Staged::commit`].

use std::ffi::{CStr, CString};
use std::path::PathBuf;

use sha2::{Digest, Sha256};

use super::dir::Dir;
use super::error::{FsError, FsOp};
use super::ops::{FsOps, Stat};

/// Mode policy for staged files and created directories.
///
/// ```
/// let m = ouro_config::fs::ModeSpec::Exact(0o644);
/// assert_ne!(m, ouro_config::fs::ModeSpec::Preserve);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeSpec {
    /// Keep the existing target's mode; a new file gets `0600` (U5), a new directory `0700`.
    Preserve,
    /// Exactly these mode bits (masked to `0o7777`), applied with `fchmod` (umask-proof).
    Exact(u32),
}

/// Owner policy for staged files and for [`super::discard_staged`].
///
/// ```
/// let o = ouro_config::fs::OwnerSpec::Exact { uid: 0, gid: 0 };
/// assert_ne!(o, ouro_config::fs::OwnerSpec::Preserve);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerSpec {
    /// No `fchown`: the file belongs to the writing process (for [`super::discard_staged`]: the
    /// stage file must belong to the effective uid).
    Preserve,
    /// Exactly this owner (`fchown`; needs `CAP_CHOWN`, CORE-009 helper).
    Exact {
        /// Owner user id.
        uid: u32,
        /// Owner group id.
        gid: u32,
    },
}

/// What [`Staged::commit`] syncs.
///
/// ```
/// assert_eq!(ouro_config::fs::WriteOpts::default().durability, ouro_config::fs::Durability::FileAndDir);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Durability {
    /// `fsync` the file and then the directory after the rename (default).
    FileAndDir,
    /// `fsync` the file only.
    File,
}

/// The one options type of [`stage`] and [`atomic_replace`] (CORE-009's `StageOpts`).
///
/// ```
/// let opts = ouro_config::fs::WriteOpts::default();
/// assert!(opts.read_back);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteOpts {
    /// Mode policy.
    pub mode: ModeSpec,
    /// Owner policy.
    pub owner: OwnerSpec,
    /// Sync policy.
    pub durability: Durability,
    /// Re-read through a fresh descriptor and compare the SHA-256 after staging and committing.
    pub read_back: bool,
}

impl Default for WriteOpts {
    fn default() -> Self {
        Self {
            mode: ModeSpec::Preserve,
            owner: OwnerSpec::Preserve,
            durability: Durability::FileAndDir,
            read_back: true,
        }
    }
}

/// Identity and content of a file, for compare-and-swap commits and guarded removals.
///
/// ```
/// use ouro_config::fs::Fingerprint;
/// let a = Fingerprint { dev: 1, ino: 2, size: 0, mtime_ns: 0, digest: [0; 32] };
/// assert_eq!(a.clone(), a);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    /// Device (`st_dev`).
    pub dev: u64,
    /// Inode (`st_ino`).
    pub ino: u64,
    /// Size in bytes.
    pub size: u64,
    /// Modification time, nanoseconds since the Unix epoch.
    pub mtime_ns: i128,
    /// SHA-256 of the content.
    pub digest: [u8; 32],
}

/// Precondition on the target, checked under the directory `flock` before rename or unlink.
///
/// ```
/// let e = ouro_config::fs::Expect::Absent;
/// assert_ne!(e, ouro_config::fs::Expect::Any);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expect {
    /// The target must not exist (`RENAME_NOREPLACE`); CORE-009's `noreplace`.
    Absent,
    /// The target must exist with exactly this fingerprint.
    Fingerprint(Fingerprint),
    /// No content check (store writes without CAS only); symlinks are still refused.
    Any,
}

/// Validated transaction id (`[a-z0-9]{1,32}`) naming deterministic `.stage` files.
///
/// ```
/// use ouro_config::fs::TxId;
/// assert!(TxId::new("tx42").is_ok());
/// assert!(TxId::new("../x").is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TxId(String);

impl TxId {
    /// Validate `raw` against `[a-z0-9]{1,32}`.
    pub fn new(raw: &str) -> Result<Self, FsError> {
        let valid = !raw.is_empty()
            && raw.len() <= 32
            && raw
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        if valid {
            Ok(Self(raw.to_owned()))
        } else {
            Err(FsError::InvalidTxId {
                value: raw.to_owned(),
            })
        }
    }

    /// The id.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Temp-file naming and lifetime.
///
/// ```
/// use ouro_config::fs::{StageTag, TxId};
/// let tag = StageTag::Tx(TxId::new("a1")?);
/// assert_ne!(tag, StageTag::Random);
/// # Ok::<(), ouro_config::fs::FsError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StageTag {
    /// `.<name>.ouro-<rand>.tmp`, unlinked on [`Staged::abort`], on a failed commit and on
    /// `Drop`; strays older than one hour are removed by the next stage in that directory.
    Random,
    /// `.<name>.ouro-<tx>.stage`, never removed automatically: the caller's journal owns it.
    Tx(TxId),
}

/// Outcome of a successful [`Staged::commit`].
///
/// ```
/// fn durable(c: &ouro_config::fs::Committed) -> bool { c.durable }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Committed {
    /// Fingerprint of the target after the rename.
    pub fingerprint: Fingerprint,
    /// `false` when [`Durability::FileAndDir`] was asked and the directory `fsync` failed.
    pub durable: bool,
}

/// A staged temp file waiting for [`Staged::commit`] or [`Staged::abort`].
#[derive(Debug)]
pub struct Staged {
    dir: Dir,
    name: CString,
    temp_name: CString,
    digest: [u8; 32],
    opts: WriteOpts,
    random: bool,
    done: bool,
}

impl Staged {
    /// Phase 2, under `flock(dir, LOCK_EX)` (serialises Ouro writers per directory): re-check
    /// `expect` on the target with `fstatat(AT_SYMLINK_NOFOLLOW)` (a symlinked target is
    /// refused), `renameat` (`RENAME_NOREPLACE` for [`Expect::Absent`]), `fsync` the directory
    /// per [`Durability`], and read back when [`WriteOpts::read_back`].
    ///
    /// On failure a [`StageTag::Random`] temp is unlinked; a [`StageTag::Tx`] stage is kept.
    pub fn commit<F: FsOps>(mut self, fs: &F, expect: &Expect) -> Result<Committed, FsError> {
        let _ = (fs, expect, &self.name, self.digest, self.opts, self.random);
        self.done = true;
        Err(FsError::Io {
            path: super::dir::join(&self.dir, &self.name),
            op: FsOp::Rename,
            source: std::io::Error::other("not implemented yet (RED)"),
        })
    }

    /// Unlink the temp file (both tags).
    pub fn abort<F: FsOps>(mut self, fs: &F) -> Result<(), FsError> {
        let _ = fs;
        self.done = true;
        Err(FsError::Io {
            path: super::dir::join(&self.dir, &self.temp_name),
            op: FsOp::Unlink,
            source: std::io::Error::other("not implemented yet (RED)"),
        })
    }

    /// Name of the temp file inside the directory (for the CORE-009 journal).
    #[must_use]
    pub fn temp_name(&self) -> &CStr {
        &self.temp_name
    }
}

/// Fingerprint of a file from its `stat` and its content (SHA-256, `sha2`).
///
/// ```
/// use ouro_config::fs::{FsOps, RealFs, fingerprint};
/// let file = std::fs::File::open("/proc/self/exe")?;
/// let stat = RealFs.fstat(std::os::fd::AsFd::as_fd(&file))?;
/// let fp = fingerprint(&stat, b"abc");
/// assert_eq!(fp.digest[0], 0xba);
/// # Ok::<(), std::io::Error>(())
/// ```
#[must_use]
pub fn fingerprint(stat: &Stat, bytes: &[u8]) -> Fingerprint {
    fingerprint_with_digest(stat, sha256(bytes))
}

/// Fingerprint from a `stat` and an already computed digest.
pub(crate) fn fingerprint_with_digest(stat: &Stat, digest: [u8; 32]) -> Fingerprint {
    Fingerprint {
        dev: stat.st_dev,
        ino: stat.st_ino,
        size: u64::try_from(stat.st_size).unwrap_or(0),
        mtime_ns: i128::from(stat.st_mtime) * 1_000_000_000 + i128::from(stat.st_mtime_nsec),
        digest,
    }
}

/// SHA-256 of `bytes`.
pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Phase 1: create the temp beside `name` in `dir` (`O_CREAT | O_EXCL | O_NOFOLLOW |
/// O_CLOEXEC`, `0600`), write `bytes`, apply mode and owner per `opts`, `fsync`, and read back
/// through a fresh descriptor when `opts.read_back`.
///
/// ```no_run
/// use ouro_config::fs::{Dir, Expect, RealFs, StageTag, WriteOpts, stage};
/// let dir = Dir::open_user(&RealFs, std::path::Path::new("/tmp"))?;
/// let staged = stage(&RealFs, &dir, c"example.toml", b"a = 1\n", &WriteOpts::default(), StageTag::Random)?;
/// staged.commit(&RealFs, &Expect::Any)?;
/// # Ok::<(), ouro_config::fs::FsError>(())
/// ```
pub fn stage<F: FsOps>(
    fs: &F,
    dir: &Dir,
    name: &CStr,
    bytes: &[u8],
    opts: &WriteOpts,
    tag: StageTag,
) -> Result<Staged, FsError> {
    super::dir::check_name(dir, name, FsOp::OpenTemp)?;
    let _ = (fs, bytes, opts, tag, PathBuf::new());
    Err(FsError::Io {
        path: super::dir::join(dir, name),
        op: FsOp::OpenTemp,
        source: std::io::Error::other("not implemented yet (RED)"),
    })
}

/// [`stage`] with [`StageTag::Random`] followed by [`Staged::commit`].
///
/// ```no_run
/// use ouro_config::fs::{Dir, Expect, RealFs, WriteOpts, atomic_replace};
/// let dir = Dir::open_user(&RealFs, std::path::Path::new("/tmp"))?;
/// atomic_replace(&RealFs, &dir, c"example.toml", b"a = 1\n", &WriteOpts::default(), &Expect::Any)?;
/// # Ok::<(), ouro_config::fs::FsError>(())
/// ```
pub fn atomic_replace<F: FsOps>(
    fs: &F,
    dir: &Dir,
    name: &CStr,
    bytes: &[u8],
    opts: &WriteOpts,
    expect: &Expect,
) -> Result<Committed, FsError> {
    stage(fs, dir, name, bytes, opts, StageTag::Random)?.commit(fs, expect)
}
