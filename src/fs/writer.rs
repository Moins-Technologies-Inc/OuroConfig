//! Two-phase atomic writer: [`stage`] a temp file beside the target, then [`Staged::commit`].

use std::ffi::{CStr, CString};
use std::os::fd::{AsFd, OwnedFd};
use std::time::{SystemTime, UNIX_EPOCH};

use rustix::fs::{FileType, FlockOperation, Gid, Mode, OFlags, RenameFlags, Uid};
use sha2::{Digest, Sha256};

use super::dir::{BENEATH, Dir, check_name, join};
use super::error::{FsError, FsOp, FsUnsafeRule, map_io};
use super::lock::DirLock;
use super::ops::{FsOps, Stat};
use super::recover::{check_expect, fsync_dir, read_back, read_back_stat};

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
    /// Keep the existing target's permission bits without its setuid and setgid bits
    /// (review B-m2); a new file gets `0600` (U5), a new directory `0700`. The target is read
    /// at [`stage`] and again under the commit's lock (review B-m3).
    Preserve,
    /// Like [`ModeSpec::Preserve`], and keep the target's setuid and setgid bits too: the
    /// explicit request a privileged rewrite of a set-id file must make.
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
    /// `Drop`. While its [`Staged`] lives the temp carries a shared `flock`; strays older than
    /// one hour that nobody holds are removed by the next stage in that directory, under the
    /// directory's lock (review B-m1). A live temp is never removed, however old.
    Random,
    /// `.<name>.ouro-<tx>.stage`, never removed automatically: the caller's journal owns it.
    /// The directory is `fsync`ed before [`stage`] returns, so a journalled stage survives a
    /// crash (review B-m4).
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
/// It keeps the temp's descriptor open: the commit checks that the name still points at that
/// inode, re-applies a [`ModeSpec::Preserve`] / [`OwnerSpec::Preserve`] owner or mode that
/// changed meanwhile, and takes the committed fingerprint from a descriptor, never from a
/// second lookup by name. Dropping it unlinks a [`StageTag::Random`] temp (through `rustix`
/// directly, outside the seam, because `Drop` has no `FsOps` handle); a [`StageTag::Tx`]
/// stage stays for the journal.
#[derive(Debug)]
pub struct Staged {
    dir: Dir,
    name: CString,
    temp_name: CString,
    temp_fd: OwnedFd,
    digest: [u8; 32],
    opts: WriteOpts,
    /// `(uid, gid, mode)` of the regular target as [`stage`] saw it, for `Preserve`.
    sampled: Option<(u32, u32, u32)>,
    random: bool,
    renamed: bool,
    done: bool,
}

impl Staged {
    /// Phase 2, under the directory's lock (a non-blocking `flock(LOCK_EX)` on the directory's
    /// lock file, never on the directory itself (review B-M1), retried per the directory's
    /// [`super::LockPolicy`], then [`FsError::Lock`]; it serialises Ouro writers per
    /// directory, threads sharing one [`Dir`] included):
    ///
    /// 1. re-check `expect` on the target with `fstatat(AT_SYMLINK_NOFOLLOW)` (a symlinked
    ///    target is refused);
    /// 2. check that the temp name still points at the staged inode
    ///    ([`FsUnsafeRule::TempReplaced`], [`FsError::NotFound`] naming the temp);
    /// 3. with a `Preserve` owner or mode, re-read the target and re-apply them to the temp if
    ///    they changed since [`stage`] (review B-m3);
    /// 4. `renameat` (`RENAME_NOREPLACE` for [`Expect::Absent`]), `fsync` the directory per
    ///    [`Durability`], read back when [`WriteOpts::read_back`].
    ///
    /// On failure before the rename a [`StageTag::Random`] temp is unlinked; a
    /// [`StageTag::Tx`] stage is kept. A failure after the rename is
    /// [`FsError::CommittedUnverified`] (review B-M2): the target holds the new bytes. A
    /// non-Ouro writer can still race between the re-check and `renameat` (no kernel
    /// compare-and-rename); that window is documented, not gated.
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
        let temp_path = join(&self.dir, &self.temp_name);
        let _lock = DirLock::acquire(fs, &self.dir)?;
        let current = check_expect(fs, &self.dir, &self.name, expect, FsOp::Rename)?;
        self.check_temp(fs, &temp_path)?;
        if uses_preserve(&self.opts) {
            let now = current.filter(is_regular);
            if now.as_ref().map(ids) != self.sampled {
                tracing::info!(path = %target.display(), "fs.commit.preserve_resampled");
                apply_owner_mode(fs, &temp_path, &self.temp_fd, &self.opts, now.as_ref())?;
                fs.fsync(self.temp_fd.as_fd())
                    .map_err(|e| map_io(temp_path.clone(), FsOp::Fsync, e))?;
            }
        }
        let flags = if *expect == Expect::Absent {
            RenameFlags::NOREPLACE
        } else {
            RenameFlags::empty()
        };
        fs.renameat(self.dir.as_fd(), &self.temp_name, &self.name, flags)
            .map_err(|e| {
                // ENOENT: the temp (the source) is gone; anything else concerns the target.
                let path = if e.kind() == std::io::ErrorKind::NotFound {
                    temp_path.clone()
                } else {
                    target.clone()
                };
                map_io(path, FsOp::Rename, e)
            })?;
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
        let verified = if self.opts.read_back {
            read_back_stat(fs, &self.dir, &self.name, &self.digest)
        } else {
            fs.fstat(self.temp_fd.as_fd())
                .map_err(|e| map_io(target.clone(), FsOp::Stat, e))
        };
        match verified {
            Ok(stat) => {
                tracing::debug!(path = %target.display(), durable, "fs.commit");
                Ok(Committed {
                    fingerprint: fingerprint_with_digest(&stat, self.digest),
                    durable,
                })
            }
            Err(source) => {
                tracing::error!(path = %target.display(), %source, "fs.commit.unverified");
                Err(FsError::CommittedUnverified {
                    path: target,
                    durable,
                    source: Box::new(source),
                })
            }
        }
    }

    /// The temp name must still point at the staged inode.
    fn check_temp<F: FsOps>(&self, fs: &F, temp_path: &std::path::Path) -> Result<(), FsError> {
        let named = fs
            .fstatat_nofollow(self.dir.as_fd(), &self.temp_name)
            .map_err(|e| map_io(temp_path.to_path_buf(), FsOp::Stat, e))?
            .ok_or_else(|| FsError::NotFound {
                path: temp_path.to_path_buf(),
                op: FsOp::Rename,
            })?;
        let held = fs
            .fstat(self.temp_fd.as_fd())
            .map_err(|e| map_io(temp_path.to_path_buf(), FsOp::Stat, e))?;
        if (named.st_dev, named.st_ino) == (held.st_dev, held.st_ino) {
            Ok(())
        } else {
            tracing::error!(path = %temp_path.display(), "fs.commit.temp_replaced");
            Err(FsError::Unsafe {
                path: temp_path.to_path_buf(),
                op: FsOp::Rename,
                rule: FsUnsafeRule::TempReplaced,
            })
        }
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
/// O_NOCTTY | O_CLOEXEC`, `0600`), write `bytes`, apply owner then mode per `opts` (and check
/// the mode with `fstat`), `fsync`, and read back through a fresh descriptor when
/// `opts.read_back`. A [`StageTag::Tx`] stage is made durable with a directory `fsync`.
///
/// Refused through a [`super::DirTrust::Unchecked`] handle ([`FsUnsafeRule::UncheckedDir`]).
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
    dir.check_writable(FsOp::OpenTemp)?;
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
            OFlags::WRONLY
                | OFlags::CREATE
                | OFlags::EXCL
                | OFlags::NOFOLLOW
                | OFlags::NOCTTY
                | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
            BENEATH,
        )
        .map_err(|e| map_io(temp_path.clone(), FsOp::OpenTemp, e))?;
    let digest = sha256(bytes);
    let filled = mark_live(fs, &fd, &temp_path, random)
        .and_then(|()| fill_temp(fs, dir, name, &temp_name, &fd, bytes, opts, &digest))
        .and_then(|sampled| {
            if !random {
                fsync_dir(fs, dir)?;
            }
            Ok(sampled)
        });
    let sampled = match filled {
        Ok(sampled) => sampled,
        Err(error) => {
            drop(fd);
            unlink_logged(fs, dir, &temp_name);
            return Err(error);
        }
    };
    tracing::debug!(path = %temp_path.display(), bytes = bytes.len(), "fs.stage");
    Ok(Staged {
        dir: staged_dir,
        name: name.to_owned(),
        temp_name,
        temp_fd: fd,
        digest,
        opts: *opts,
        sampled,
        random,
        renamed: false,
        done: false,
    })
}

/// A [`StageTag::Random`] temp carries a shared `flock` while its [`Staged`] lives, so the
/// stray sweep of another writer can tell it from a stray (review B-m1).
fn mark_live<F: FsOps>(
    fs: &F,
    fd: &OwnedFd,
    temp_path: &std::path::Path,
    random: bool,
) -> Result<(), FsError> {
    if !random {
        return Ok(());
    }
    fs.flock(fd.as_fd(), FlockOperation::NonBlockingLockShared)
        .map_err(|e| map_io(temp_path.to_path_buf(), FsOp::Lock, e))
}

/// Whether `opts` keeps anything of the existing target.
fn uses_preserve(opts: &WriteOpts) -> bool {
    !matches!(opts.mode, ModeSpec::Exact(_)) || opts.owner == OwnerSpec::Preserve
}

fn is_regular(stat: &Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
}

/// `(uid, gid, mode)` of a target, as `Preserve` uses it.
fn ids(stat: &Stat) -> (u32, u32, u32) {
    (stat.st_uid, stat.st_gid, stat.st_mode & 0o7777)
}

/// Write, chown, chmod, verify the mode, fsync and optionally read back the freshly created
/// temp. Returns the regular target's `(uid, gid, mode)` as sampled for `Preserve`.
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
) -> Result<Option<(u32, u32, u32)>, FsError> {
    let temp_path = join(dir, temp_name);
    fs.write_all(fd.as_fd(), bytes)
        .map_err(|e| map_io(temp_path.clone(), FsOp::Write, e))?;
    let target = if uses_preserve(opts) {
        fs.fstatat_nofollow(dir.as_fd(), name)
            .map_err(|e| map_io(join(dir, name), FsOp::Stat, e))?
            .filter(is_regular)
    } else {
        None
    };
    apply_owner_mode(fs, &temp_path, fd, opts, target.as_ref())?;
    fs.fsync(fd.as_fd())
        .map_err(|e| map_io(temp_path.clone(), FsOp::Fsync, e))?;
    if opts.read_back {
        read_back(fs, dir, temp_name, digest)?;
    }
    Ok(target.as_ref().map(ids))
}

/// Apply the owner, then the mode, of `opts` to the temp `fd` (`target`: the existing regular
/// target, for `Preserve`), then check the mode with `fstat`.
///
/// `fchown` runs before `fchmod`: Linux clears the setuid and setgid bits on every chown, root
/// included (chown(2)), so the opposite order would silently drop them. The mode is then read
/// back with `fstat`; a kernel that did not apply the requested bits fails with
/// [`FsError::ModeMismatch`] before anything is committed.
fn apply_owner_mode<F: FsOps>(
    fs: &F,
    temp_path: &std::path::Path,
    fd: &OwnedFd,
    opts: &WriteOpts,
    target: Option<&Stat>,
) -> Result<(), FsError> {
    let err = |op| move |e| map_io(temp_path.to_path_buf(), op, e);
    let owner = match (opts.owner, target) {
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
    let bits = match (opts.mode, target) {
        (ModeSpec::Exact(bits), _) => bits & 0o7777,
        (ModeSpec::Preserve, Some(existing)) => existing.st_mode & 0o1777,
        (ModeSpec::PreserveIncludingSetId, Some(existing)) => existing.st_mode & 0o7777,
        (ModeSpec::Preserve | ModeSpec::PreserveIncludingSetId, None) => NEW_FILE_MODE,
    };
    fs.fchmod(fd.as_fd(), Mode::from_bits_truncate(bits))
        .map_err(err(FsOp::Chmod))?;
    let actual = fs.fstat(fd.as_fd()).map_err(err(FsOp::Stat))?.st_mode & 0o7777;
    if actual != bits {
        tracing::error!(path = %temp_path.display(), expected = bits, actual, "fs.stage.mode_mismatch");
        return Err(FsError::ModeMismatch {
            path: temp_path.to_path_buf(),
            expected: bits,
            actual,
        });
    }
    tracing::trace!(path = %temp_path.display(), mode = bits, owner = ?owner, "fs.stage.owner_mode");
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

/// Remove `.<x>.ouro-<16 hex>.tmp` strays owned by us, older than one hour and held by no
/// live [`Staged`]. Best effort, under the directory's lock (one attempt; a busy lock skips
/// the sweep): every failure is logged. `.stage` files are never touched (review B-m1).
fn remove_stale_temps<F: FsOps>(fs: &F, dir: &Dir) {
    let _lock = match DirLock::try_once(fs, dir) {
        Ok(lock) => lock,
        Err(error) => {
            tracing::warn!(path = %dir.path().display(), %error, "fs.stray_sweep_skipped");
            return;
        }
    };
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
                if is_regular(&stat)
                    && stat.st_uid == euid
                    && u64::try_from(stat.st_mtime).unwrap_or(u64::MAX) < cutoff =>
            {
                if temp_is_live(fs, dir, entry, &stat) {
                    tracing::debug!(path = %join(dir, entry).display(), "fs.stray_live");
                    continue;
                }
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

/// Whether a [`Staged`] still holds the temp `name` (its shared `flock`). Anything that cannot
/// be checked counts as live, so a doubt never removes a file.
fn temp_is_live<F: FsOps>(fs: &F, dir: &Dir, name: &CStr, seen: &Stat) -> bool {
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let Ok(fd) = fs.openat2(dir.as_fd(), name, flags, Mode::empty(), BENEATH) else {
        return true;
    };
    match fs.fstat(fd.as_fd()) {
        Ok(now) if (now.st_dev, now.st_ino) == (seen.st_dev, seen.st_ino) => {}
        _ => return true,
    }
    // Closing `fd` releases this probe's lock. Only the `Staged` that created a temp ever
    // locks it, so once the probe got the lock no live holder can appear before the unlink.
    fs.flock(fd.as_fd(), FlockOperation::NonBlockingLockExclusive)
        .is_err()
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
