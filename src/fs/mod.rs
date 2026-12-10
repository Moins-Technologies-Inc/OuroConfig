//! The one atomic writer of OuroHub and its safe directory traversal (CORE-003c, ruling R2).
//!
//! Every syscall goes through the [`FsOps`] seam; [`RealFs`] implements it with safe `rustix`
//! wrappers (no `unsafe`, E14). Privileged writers (CORE-009) open every directory they write
//! with [`Dir::open_trusted`] from a [`Root`] and a [`LockDir`] (each component checked,
//! review B-M3); [`Dir::open_beneath`] is for reads and refuses writes. User-trust store writes
//! use [`Dir::open_user`]. A write is two-phase: [`stage`] then [`Staged::commit`] with an
//! [`Expect`] precondition checked under the directory's lock, a lock file nobody else can
//! open (review B-M1). A failure after the rename or unlink is [`FsError::CommittedUnverified`].
//!
//! ```
//! use ouro_config::fs::{Dir, Expect, ModeSpec, RealFs, WriteOpts, atomic_replace};
//! let tmp = tempfile::tempdir()?; // a private directory of the caller
//! let base = tmp.path().join("ouro");
//! let dir = Dir::create_user(&RealFs, &base, ModeSpec::Exact(0o700))?;
//! let done = atomic_replace(&RealFs, &dir, c"a.toml", b"a = 1\n", &WriteOpts::default(), &Expect::Absent)?;
//! assert!(done.durable);
//! assert_eq!(std::fs::read(base.join("a.toml")).ok().as_deref(), Some(&b"a = 1\n"[..]));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod dir;
mod error;
mod lock;
mod ops;
mod recover;
mod temps;
mod writer;

pub use dir::{Dir, DirTrust, Root};
pub use error::{FsError, FsOp, FsUnsafeRule};
pub use lock::{LockDir, LockPolicy, SYSTEM_LOCK_DIR};
pub use ops::{
    FlockOperation, FsOps, Gid, Mode, OFlags, RealFs, RenameFlags, ResolveFlags, Stat, Uid,
};
pub use recover::{discard_staged, fsync_dir, read_back, remove, staged_files};
pub use writer::{
    Committed, Durability, Expect, Fingerprint, ModeSpec, OwnerSpec, StageTag, Staged, TxId,
    WriteOpts, atomic_replace, fingerprint, stage,
};

#[cfg(feature = "store")]
pub(crate) use dir::{BENEATH, DIR_FLAGS};
#[cfg(feature = "store")]
pub(crate) use ops::{open_nonblocking, read_regular_nofollow_at};
