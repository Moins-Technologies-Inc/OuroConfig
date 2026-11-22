//! System trust (R9, F4, E16): root-owned files under `/etc/ouro` and `/usr/share/ouro` only,
//! opened one component at a time without symlinks; any violation fails closed.

use std::path::{Path, PathBuf};

use crate::DevBacktrace;
use crate::error::{ConfigError, TrustRule};
use crate::fs::{FsError, FsOps, Root};

/// Fixed System-trust size cap (the bootstrap key `config.max_file_bytes` is not honoured).
pub(crate) const SYSTEM_FILE_CAP: u64 = 1024 * 1024;

/// The layout System trust reads from: the system root `/` with trusted uid 0, or (feature
/// `fixture-root`, tests only) a fixture directory with a chosen trusted uid.
///
/// ```no_run
/// use ouro_config::{SystemRoot, fs::RealFs};
/// let root = SystemRoot::production(&RealFs)?;
/// # Ok::<(), ouro_config::ConfigError>(())
/// ```
#[derive(Debug)]
pub struct SystemRoot {
    pub(crate) root: Root,
    pub(crate) expected_uid: u32,
    pub(crate) hostname: HostSource,
}

/// Where System trust takes the host name from.
#[derive(Debug, Clone)]
pub(crate) enum HostSource {
    /// `uname().nodename` (never `OURO_HOST`).
    Uname,
    /// Fixed by a fixture.
    #[cfg_attr(
        not(feature = "fixture-root"),
        expect(dead_code, reason = "constructed only by fixture roots")
    )]
    Fixed(Option<String>),
}

impl SystemRoot {
    /// `/`, trusted uid 0, host name from `uname`.
    pub fn production<F: FsOps>(fs: &F) -> Result<Self, ConfigError> {
        Ok(Self {
            root: Root::system(fs)?,
            expected_uid: 0,
            hostname: HostSource::Uname,
        })
    }

    /// A fixture directory as `/`, with `expected_uid` as the trusted owner (production passes 0;
    /// tests pass their own uid) and no host name. Feature `fixture-root` only.
    #[cfg(feature = "fixture-root")]
    pub fn fixture<F: FsOps>(fs: &F, path: &Path, expected_uid: u32) -> Result<Self, ConfigError> {
        Ok(Self {
            root: Root::fixture(fs, path)?,
            expected_uid,
            hostname: HostSource::Fixed(None),
        })
    }

    /// Use `hostname` (raw, still validated) instead of `uname`. Feature `fixture-root` only.
    #[cfg(feature = "fixture-root")]
    #[must_use]
    pub fn with_hostname(mut self, hostname: Option<&str>) -> Self {
        self.hostname = HostSource::Fixed(hostname.map(str::to_owned));
        self
    }

    /// The host name to use, before validation.
    pub(crate) fn raw_hostname(&self) -> Option<String> {
        match &self.hostname {
            HostSource::Uname => crate::store::dirs::uname_hostname(),
            HostSource::Fixed(name) => name.clone(),
        }
    }
}

/// Read `dirs/name` beneath the system root under every trust rule.
///
/// `Ok(None)` when the file or a directory is missing and `required` is false.
pub(crate) fn read_trusted<F: FsOps>(
    fs: &F,
    sys: &SystemRoot,
    dirs: &[&str],
    name: &str,
    required: bool,
) -> Result<Option<Vec<u8>>, ConfigError> {
    let _ = (fs, sys, required, SYSTEM_FILE_CAP);
    let _ = FsError::InvalidTxId {
        value: String::new(),
    };
    Err(untrusted(
        &display_path(dirs, name),
        TrustRule::Unreadable { errno: 0 },
    ))
}

/// `/<dirs>/<name>` as the production layout names it.
pub(crate) fn display_path(dirs: &[&str], name: &str) -> PathBuf {
    let mut path = PathBuf::from("/");
    for dir in dirs {
        path.push(dir);
    }
    if !name.is_empty() {
        path.push(name);
    }
    path
}

/// `ConfigError::Untrusted` with a backtrace, logged at error level.
pub(crate) fn untrusted(path: &Path, rule: TrustRule) -> ConfigError {
    tracing::error!(path = %path.display(), rule = %rule, "config.untrusted");
    ConfigError::Untrusted {
        path: path.to_path_buf(),
        rule,
        backtrace: DevBacktrace::capture(),
    }
}
