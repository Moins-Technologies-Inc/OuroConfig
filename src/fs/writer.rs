//! Two-phase atomic writer: [`stage`] a temp file beside the target, then [`Staged::commit`].

use std::ffi::{CStr, CString};
use std::os::fd::{AsFd, OwnedFd};
use std::time::{SystemTime, UNIX_EPOCH};

use rustix::fs::{FileType, Gid, Mode, OFlags, RenameFlags, Uid};
use sha2::{Digest, Sha256};

use super::dir::{BENEATH, Dir, check_name, join};
use super::error::{FsError, FsOp, map_io};
use super::ops::{FsOps, Stat};
use super::recover::{DirLock, check_expect, read_back};

/// Mode of a new file with [`ModeSpec::Preserve`] (U5).
const NEW_FILE_MODE: u32 = 0o600;
/// Random temps older than this are strays.
const STALE_AFTER_SECS: u64 = 3600;
/// Infix between the target name and the tag.
const TAG_INFIX: &[u8] = b".ouro-";
/// Suffix of transaction stage files.
pub(crate) const STAGE_SUFFIX: &[u8] = b".stage";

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
    /// Like [`ModeSpec::Preserve`], and keep the target's setuid and setgid bits too.
    PreserveIncludingSetId,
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
    /// Keep the existing target's owner and group, like [`ModeSpec::Preserve`] keeps its mode:
    /// the temp is `fchown`ed to them when they differ from its own (so rewriting one's own file
    /// needs no capability, and a root rewrite of a `root:<group>` file keeps the group). A new
    /// file belongs to the writing process. When the writer may not give the file the target's
    /// owner the stage fails with [`super::FsError::Permission`] and nothing is written.
    ///
    /// For [`super::discard_staged`]: the stage file must belong to the effective uid.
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
///
/// Dropping it unlinks a [`StageTag::Random`] temp (through `rustix` directly, outside the
/// seam, because `Drop` has no `FsOps` handle); a [`StageTag::Tx`] stage stays for the journal.
#[derive(Debug)]
pub struct Staged {
    dir: Dir,
    name: CString,
    temp_name: CString,
    digest: [u8; 32],
    opts: WriteOpts,
    random: bool,
    renamed: bool,
    done: bool,
}

impl Staged {
    /// Phase 2, under the directory lock (a non-blocking `flock(LOCK_EX)` on a fresh descriptor
    /// of the directory, retried per the directory's [`super::LockPolicy`], then
    /// [`FsError::Lock`]; it serialises Ouro writers per directory, threads sharing one
    /// [`Dir`] included): re-check
    /// `expect` on the target with `fstatat(AT_SYMLINK_NOFOLLOW)` (a symlinked target is
    /// refused), `renameat` (`RENAME_NOREPLACE` for [`Expect::Absent`]), `fsync` the directory
    /// per [`Durability`], and read back when [`WriteOpts::read_back`].
    ///
    /// On failure before the rename a [`StageTag::Random`] temp is unlinked; a
    /// [`StageTag::Tx`] stage is kept. A non-Ouro writer can still race between the re-check
    /// and `renameat` (no kernel compare-and-rename); that window is documented, not gated.
    pub fn commit<F: FsOps>(mut self, fs: &F, expect: &Expect) -> Result<Committed, FsError> {
        let result = self.commit_locked(fs, expect);
        if result.is_err() && !self.renamed && self.random {
            unlink_logged(fs, &self.dir, &self.temp_name);
        }
        self.done = true;
        result
    }

    fn commit_locked<F: FsOps>(&mut self, fs: &F, expect: &Expect) -> Result<Committed, FsError> {
        let target = join(&self.dir, &self.name);
        let _lock = DirLock::acquire(fs, &self.dir)?;
        check_expect(fs, &self.dir, &self.name, expect, FsOp::Rename)?;
        let flags = if *expect == Expect::Absent {
            RenameFlags::NOREPLACE
        } else {
            RenameFlags::empty()
        };
        fs.renameat(self.dir.as_fd(), &self.temp_name, &self.name, flags)
            .map_err(|e| map_io(target.clone(), FsOp::Rename, e))?;
        self.renamed = true;
        let durable = match self.opts.durability {
            Durability::File => true,
            Durability::FileAndDir => match fs.fsync(self.dir.as_fd()) {
                Ok(()) => true,
                Err(error) => {
                    tracing::warn!(path = %target.display(), %error, "fs.commit.dir_fsync_failed");
                    false
                }
            },
        };
        if self.opts.read_back {
            read_back(fs, &self.dir, &self.name, &self.digest)?;
        }
        let stat = fs
            .fstatat_nofollow(self.dir.as_fd(), &self.name)
            .map_err(|e| map_io(target.clone(), FsOp::Stat, e))?
            .ok_or_else(|| FsError::NotFound {
                path: target.clone(),
                op: FsOp::Stat,
            })?;
        tracing::debug!(path = %target.display(), durable, "fs.commit");
        Ok(Committed {
            fingerprint: fingerprint_with_digest(&stat, self.digest),
            durable,
        })
    }

    /// Unlink the temp file (both tags).
    pub fn abort<F: FsOps>(mut self, fs: &F) -> Result<(), FsError> {
        self.done = true;
        fs.unlinkat(self.dir.as_fd(), &self.temp_name)
            .map_err(|e| map_io(join(&self.dir, &self.temp_name), FsOp::Unlink, e))
    }

    /// Name of the temp file inside the directory (for the CORE-009 journal).
    #[must_use]
    pub fn temp_name(&self) -> &CStr {
        &self.temp_name
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        if self.done || !self.random {
            return;
        }
        let result = rustix::fs::unlinkat(
            self.dir.as_fd(),
            &self.temp_name,
            rustix::fs::AtFlags::empty(),
        );
        if let Err(error) = result {
            tracing::warn!(
                path = %join(&self.dir, &self.temp_name).display(),
                %error,
                "fs.stage.drop_unlink_failed"
            );
        }
    }
}

/// Unlink `name`, logging (never dropping) a failure.
fn unlink_logged<F: FsOps>(fs: &F, dir: &Dir, name: &CStr) {
    if let Err(error) = fs.unlinkat(dir.as_fd(), name) {
        tracing::warn!(path = %join(dir, name).display(), %error, "fs.temp_unlink_failed");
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
/// O_CLOEXEC`, `0600`), write `bytes`, apply owner then mode per `opts` (and check the mode
/// with `fstat`), `fsync`, and read back through a fresh descriptor when `opts.read_back`.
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
    check_name(dir, name, FsOp::OpenTemp)?;
    let random = tag == StageTag::Random;
    let temp_name = match &tag {
        StageTag::Random => {
            remove_stale_temps(fs, dir);
            random_temp_name(dir, name)?
        }
        StageTag::Tx(tx) => tx_stage_name(name, tx),
    };
    let staged_dir = dir.try_clone()?;
    let temp_path = join(dir, &temp_name);
    let fd = fs
        .openat2(
            dir.as_fd(),
            &temp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
            BENEATH,
        )
        .map_err(|e| map_io(temp_path.clone(), FsOp::OpenTemp, e))?;
    let digest = sha256(bytes);
    let filled = fill_temp(fs, dir, name, &temp_name, &fd, bytes, opts, &digest);
    drop(fd);
    if let Err(error) = filled {
        unlink_logged(fs, dir, &temp_name);
        return Err(error);
    }
    tracing::debug!(path = %temp_path.display(), bytes = bytes.len(), "fs.stage");
    Ok(Staged {
        dir: staged_dir,
        name: name.to_owned(),
        temp_name,
        digest,
        opts: *opts,
        random,
        renamed: false,
        done: false,
    })
}

/// Write, chown, chmod, verify the mode, fsync and optionally read back the freshly created
/// temp.
///
/// `fchown` runs before `fchmod`: Linux clears the setuid and setgid bits on every chown, root
/// included (chown(2)), so the opposite order would silently drop them. The mode is then read
/// back with `fstat`; a kernel that did not apply the requested bits fails with
/// [`FsError::ModeMismatch`] before anything is committed.
#[expect(clippy::too_many_arguments, reason = "internal helper of `stage`")]
fn fill_temp<F: FsOps>(
    fs: &F,
    dir: &Dir,
    name: &CStr,
    temp_name: &CStr,
    fd: &OwnedFd,
    bytes: &[u8],
    opts: &WriteOpts,
    digest: &[u8; 32],
) -> Result<(), FsError> {
    let temp_path = join(dir, temp_name);
    let err = |op| move |e| map_io(join(dir, temp_name), op, e);
    fs.write_all(fd.as_fd(), bytes).map_err(err(FsOp::Write))?;
    let target = if !matches!(opts.mode, ModeSpec::Exact(_)) || opts.owner == OwnerSpec::Preserve {
        fs.fstatat_nofollow(dir.as_fd(), name)
            .map_err(|e| map_io(join(dir, name), FsOp::Stat, e))?
            .filter(|stat| FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile)
    } else {
        None
    };
    let owner = match (opts.owner, &target) {
        (OwnerSpec::Exact { uid, gid }, _) => Some((uid, gid)),
        (OwnerSpec::Preserve, Some(existing)) => {
            let temp = fs.fstat(fd.as_fd()).map_err(err(FsOp::Stat))?;
            let wanted = (existing.st_uid, existing.st_gid);
            (wanted != (temp.st_uid, temp.st_gid)).then_some(wanted)
        }
        (OwnerSpec::Preserve, None) => None,
    };
    if let Some((uid, gid)) = owner {
        fs.fchown(
            fd.as_fd(),
            Some(Uid::from_raw(uid)),
            Some(Gid::from_raw(gid)),
        )
        .map_err(err(FsOp::Chown))?;
    }
    let bits = match (opts.mode, &target) {
        (ModeSpec::Exact(bits), _) => bits & 0o7777,
        (ModeSpec::Preserve | ModeSpec::PreserveIncludingSetId, Some(existing)) => {
            existing.st_mode & 0o7777
        }
        (ModeSpec::Preserve | ModeSpec::PreserveIncludingSetId, None) => NEW_FILE_MODE,
    };
    fs.fchmod(fd.as_fd(), Mode::from_bits_truncate(bits))
        .map_err(err(FsOp::Chmod))?;
    let actual = fs.fstat(fd.as_fd()).map_err(err(FsOp::Stat))?.st_mode & 0o7777;
    if actual != bits {
        tracing::error!(path = %temp_path.display(), expected = bits, actual, "fs.stage.mode_mismatch");
        return Err(FsError::ModeMismatch {
            path: temp_path,
            expected: bits,
            actual,
        });
    }
    fs.fsync(fd.as_fd()).map_err(err(FsOp::Fsync))?;
    if opts.read_back {
        read_back(fs, dir, temp_name, digest)?;
    }
    tracing::trace!(path = %temp_path.display(), mode = bits, owner = ?owner, "fs.stage.filled");
    Ok(())
}

/// `.<name>.ouro-<16 hex>.tmp` from 8 random bytes (`getrandom`).
fn random_temp_name(dir: &Dir, name: &CStr) -> Result<CString, FsError> {
    let mut raw = [0_u8; 8];
    rustix::rand::getrandom(&mut raw, rustix::rand::GetRandomFlags::empty())
        .map_err(|e| map_io(join(dir, name), FsOp::OpenTemp, e.into()))?;
    let mut suffix = String::with_capacity(16);
    for byte in raw {
        suffix.push_str(&format!("{byte:02x}"));
    }
    Ok(temp_name_with(name, suffix.as_bytes(), b".tmp"))
}

/// `.<name>.ouro-<tx>.stage`.
pub(crate) fn tx_stage_name(name: &CStr, tx: &TxId) -> CString {
    temp_name_with(name, tx.as_str().as_bytes(), STAGE_SUFFIX)
}

/// `.<name>.ouro-<tag><suffix>`. Never contains NUL: every part comes from a `CStr` or ASCII.
fn temp_name_with(name: &CStr, tag: &[u8], suffix: &[u8]) -> CString {
    let mut bytes = Vec::with_capacity(name.to_bytes().len() + tag.len() + 16);
    bytes.push(b'.');
    bytes.extend_from_slice(name.to_bytes());
    bytes.extend_from_slice(TAG_INFIX);
    bytes.extend_from_slice(tag);
    bytes.extend_from_slice(suffix);
    CString::new(bytes).unwrap_or_default()
}

/// Remove `.<x>.ouro-<16 hex>.tmp` strays owned by us and older than one hour. Best effort:
/// every failure is logged. `.stage` files are never touched.
fn remove_stale_temps<F: FsOps>(fs: &F, dir: &Dir) {
    let mut entries = Vec::new();
    if let Err(error) = fs.read_dir_names(dir.as_fd(), &mut entries) {
        tracing::warn!(path = %dir.path().display(), %error, "fs.stray_scan_failed");
        return;
    }
    let cutoff = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
        .saturating_sub(STALE_AFTER_SECS);
    let euid = rustix::process::geteuid().as_raw();
    for entry in entries.iter().filter(|e| is_random_temp(e.to_bytes())) {
        match fs.fstatat_nofollow(dir.as_fd(), entry) {
            Ok(Some(stat))
                if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
                    && stat.st_uid == euid
                    && u64::try_from(stat.st_mtime).unwrap_or(u64::MAX) < cutoff =>
            {
                tracing::info!(path = %join(dir, entry).display(), "fs.stray_removed");
                unlink_logged(fs, dir, entry);
            }
            Ok(_) => {}
            Err(error) => {
                tracing::warn!(path = %join(dir, entry).display(), %error, "fs.stray_stat_failed");
            }
        }
    }
}

/// `.<x>.ouro-<16 lowercase hex>.tmp` with a non-empty `<x>`.
fn is_random_temp(name: &[u8]) -> bool {
    let Some(rest) = name.strip_prefix(b".") else {
        return false;
    };
    let Some(rest) = rest.strip_suffix(b".tmp") else {
        return false;
    };
    let Some(split) = rest.len().checked_sub(16 + TAG_INFIX.len()) else {
        return false;
    };
    let (target, tagged) = rest.split_at(split);
    let Some(hex) = tagged.strip_prefix(TAG_INFIX) else {
        return false;
    };
    !target.is_empty()
        && hex
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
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
