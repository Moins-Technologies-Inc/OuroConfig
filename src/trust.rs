//! System trust (R9, F4, E16): root-owned files under `/etc/ouro` and `/usr/share/ouro` only,
//! opened one component at a time without symlinks; any violation fails closed.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::fs::{FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::DevBacktrace;
use crate::error::{ConfigError, ConfigWarning, Location, TrustRule};
use crate::fs::{BENEATH, DIR_FLAGS, FsOps, Root, Stat};
use crate::key::{Layer, Source};
use crate::section::AppName;
use crate::store::dirs::safe_hostname;
use crate::store::layers::{Bootstrap, LayerInput, parse_leaves};

/// Fixed System-trust size cap (the bootstrap key `config.max_file_bytes` is not honoured).
pub(crate) const SYSTEM_FILE_CAP: u64 = 1024 * 1024;

/// System configuration directory (System trust; the host-layer fallback of User trust).
pub(crate) const ETC_OURO: &str = "/etc/ouro";

/// Packaged presets and profiles.
pub(crate) const SHARE_OURO: &str = "/usr/share/ouro";

/// The host layer's file name stem for the raw host name `raw`: lowercased, in both trusts
/// (CORE-003 section 1, review M4); validated by the caller.
pub(crate) fn host_layer_name(raw: &str) -> String {
    raw.to_ascii_lowercase()
}

/// The lowercase `uname` node name, if it is UTF-8 (the host layer's name in both trusts).
pub(crate) fn uname_hostname() -> Option<String> {
    rustix::system::uname()
        .nodename()
        .to_str()
        .ok()
        .map(host_layer_name)
}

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
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Fs`] if opening `/` fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use ouro_config::{SystemRoot, fs::RealFs};
    /// let root = SystemRoot::production(&RealFs)?;
    /// drop(root);
    /// # Ok::<(), ouro_config::ConfigError>(())
    /// ```
    pub fn production<F: FsOps>(fs: &F) -> Result<Self, ConfigError> {
        Ok(Self {
            root: Root::system(fs)?,
            expected_uid: 0,
            hostname: HostSource::Uname,
        })
    }

    /// A fixture directory as `/`, with `expected_uid` as the trusted owner (production passes 0;
    /// tests pass their own uid) and no host name. Feature `fixture-root` only.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Fs`] if `path` is not absolute or cannot be opened.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::os::unix::fs::MetadataExt;
    /// use ouro_config::{SystemRoot, fs::RealFs};
    /// let tmp = tempfile::tempdir()?;
    /// let uid = std::fs::metadata(tmp.path())?.uid();
    /// let root = SystemRoot::fixture(&RealFs, tmp.path(), uid)?;
    /// drop(root);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[cfg(feature = "fixture-root")]
    pub fn fixture<F: FsOps>(fs: &F, path: &Path, expected_uid: u32) -> Result<Self, ConfigError> {
        Ok(Self {
            root: Root::fixture(fs, path)?,
            expected_uid,
            hostname: HostSource::Fixed(None),
        })
    }

    /// Use `hostname` (lowercased, then validated) instead of `uname`. Feature `fixture-root`
    /// only.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::os::unix::fs::MetadataExt;
    /// use ouro_config::{SystemRoot, fs::RealFs};
    /// let tmp = tempfile::tempdir()?;
    /// let uid = std::fs::metadata(tmp.path())?.uid();
    /// let root = SystemRoot::fixture(&RealFs, tmp.path(), uid)?.with_hostname(Some("node-1"));
    /// drop(root);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[cfg(feature = "fixture-root")]
    #[must_use]
    pub fn with_hostname(mut self, hostname: Option<&str>) -> Self {
        self.hostname = HostSource::Fixed(hostname.map(str::to_owned));
        self
    }

    /// Take the host name from `uname` like production does. Feature `fixture-root` only.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::os::unix::fs::MetadataExt;
    /// use ouro_config::{SystemRoot, fs::RealFs};
    /// let tmp = tempfile::tempdir()?;
    /// let uid = std::fs::metadata(tmp.path())?.uid();
    /// let root = SystemRoot::fixture(&RealFs, tmp.path(), uid)?.with_uname_hostname();
    /// drop(root);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[cfg(feature = "fixture-root")]
    #[must_use]
    pub fn with_uname_hostname(mut self) -> Self {
        self.hostname = HostSource::Uname;
        self
    }

    /// The host name to use, lowercased like User trust does (CORE-003 section 1), before
    /// validation.
    pub(crate) fn raw_hostname(&self) -> Option<String> {
        match &self.hostname {
            HostSource::Uname => uname_hostname(),
            HostSource::Fixed(name) => name.as_deref().map(host_layer_name),
        }
    }
}

/// Everything System trust read, in precedence order (defaults excluded).
pub(crate) struct SystemLayers {
    pub(crate) inputs: Vec<LayerInput>,
    pub(crate) bootstrap: Bootstrap,
}

/// Read every System-trust layer: `/etc/ouro/system.toml` and `/etc/ouro/<app>.toml`
/// (required), the host file (optional), then the preset and profile under `/usr/share/ouro`
/// (required when a System file names them, review B-M4).
pub(crate) fn collect<F: FsOps>(
    fs: &F,
    sys: &SystemRoot,
    app: AppName,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<SystemLayers, ConfigError> {
    let etc = ["etc", "ouro"];
    let system = load(fs, sys, Layer::System, &etc, "system.toml", true)?;
    let app_file = load(
        fs,
        sys,
        Layer::System,
        &etc,
        &format!("{}.toml", app.as_str()),
        true,
    )?;
    let host = match sys.raw_hostname() {
        Some(name) if safe_hostname(&name) => load(
            fs,
            sys,
            Layer::Host,
            &["etc", "ouro", "hosts"],
            &format!("{name}.toml"),
            false,
        )?,
        Some(name) => {
            let shown = crate::secret::redact_segment(&name);
            tracing::warn!(raw = %shown, "config.unsafe_hostname");
            warnings.push(ConfigWarning::UnsafeHostname { raw: shown });
            None
        }
        None => None,
    };
    let early: Vec<LayerInput> = [host, system, app_file].into_iter().flatten().collect();
    let bootstrap = Bootstrap::from_inputs(&early.iter().rev().collect::<Vec<_>>());
    let mut inputs = Vec::new();
    inputs.extend(named_layer(
        fs,
        sys,
        Layer::Preset,
        "presets",
        &bootstrap.preset,
        bootstrap.preset_named,
    )?);
    if let Some(profile) = &bootstrap.profile {
        inputs.extend(named_layer(
            fs,
            sys,
            Layer::Profile,
            "profiles",
            profile,
            true,
        )?);
    }
    inputs.extend(early);
    Ok(SystemLayers { inputs, bootstrap })
}

/// Read the preset or profile `name` from `/usr/share/ouro/<sub>/`. When a System file names
/// it (`named`) and it does not exist, fail closed (E16, review B-M4); the unnamed default
/// preset stays optional.
fn named_layer<F: FsOps>(
    fs: &F,
    sys: &SystemRoot,
    layer: Layer,
    sub: &str,
    name: &str,
    named: bool,
) -> Result<Option<LayerInput>, ConfigError> {
    let dirs = ["usr", "share", "ouro", sub];
    let file = format!("{name}.toml");
    let found = load(fs, sys, layer, &dirs, &file, false)?;
    if found.is_none() && named {
        let path = display_path(&dirs, &file);
        tracing::error!(layer = %layer, layer_name = name, path = %path.display(), "config.named_layer_missing");
        return Err(ConfigError::MissingLayerTarget {
            layer,
            name: name.to_owned(),
            path,
            backtrace: DevBacktrace::capture(),
        });
    }
    Ok(found)
}

/// Read and parse one System-trust file; a syntax error fails closed.
fn load<F: FsOps>(
    fs: &F,
    sys: &SystemRoot,
    layer: Layer,
    dirs: &[&str],
    name: &str,
    required: bool,
) -> Result<Option<LayerInput>, ConfigError> {
    let Some(bytes) = read_trusted(fs, sys, dirs, name, required)? else {
        return Ok(None);
    };
    let path = display_path(dirs, name);
    let (leaves, doc) = parse_leaves(&bytes).map_err(|error| ConfigError::Parse {
        location: Location {
            layer,
            source: path.display().to_string(),
            line: error.line,
            col: error.col,
        },
        kind: error.kind,
        backtrace: DevBacktrace::capture(),
    })?;
    tracing::debug!(layer = %layer, path = %path.display(), "config.read_layer");
    Ok(Some(LayerInput {
        layer,
        source: Source::File(path),
        leaves,
        file: None,
        doc: Some(doc),
    }))
}

/// Read `dirs/name` beneath the system root under every trust rule: each directory from the
/// root down and the file are opened without symlinks (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS
/// | RESOLVE_NO_MAGICLINKS`, one component at a time) and `fstat`ed: owner = trusted uid, no
/// group or world write, file regular and at most 1 MiB.
///
/// `Ok(None)` when the file or a directory is missing and `required` is false.
pub(crate) fn read_trusted<F: FsOps>(
    fs: &F,
    sys: &SystemRoot,
    dirs: &[&str],
    name: &str,
    required: bool,
) -> Result<Option<Vec<u8>>, ConfigError> {
    let file_path = display_path(dirs, name);
    let missing = || {
        if required {
            Err(untrusted(&file_path, TrustRule::Missing))
        } else {
            tracing::debug!(path = %file_path.display(), "config.layer_absent");
            Ok(None)
        }
    };
    let root_stat = fs
        .fstat(sys.root.as_fd())
        .map_err(|e| untrusted(Path::new("/"), unreadable(&e)))?;
    check_owner_and_mode(&root_stat, Path::new("/"), sys.expected_uid)?;
    let mut held: Option<OwnedFd> = None;
    for (index, component) in dirs.iter().enumerate() {
        let shown = display_path(dirs.get(..=index).unwrap_or_default(), "");
        let parent = held.as_ref().map_or(sys.root.as_fd(), AsFd::as_fd);
        let c_name =
            CString::new(*component).map_err(|_| untrusted(&shown, TrustRule::UnsafePath))?;
        let fd = match fs.openat2(parent, &c_name, DIR_FLAGS, Mode::empty(), BENEATH) {
            Ok(fd) => fd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return missing(),
            Err(e) => return Err(untrusted(&shown, rule_for(&e))),
        };
        let stat = fs
            .fstat(fd.as_fd())
            .map_err(|e| untrusted(&shown, unreadable(&e)))?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
            return Err(untrusted(&shown, TrustRule::NotDirectory));
        }
        check_owner_and_mode(&stat, &shown, sys.expected_uid)?;
        held = Some(fd);
    }
    let dir = held.as_ref().map_or(sys.root.as_fd(), AsFd::as_fd);
    let c_name = CString::new(name).map_err(|_| untrusted(&file_path, TrustRule::UnsafePath))?;
    match fs.fstatat_nofollow(dir, &c_name) {
        Ok(None) => return missing(),
        Ok(Some(stat)) => check_regular(&stat, &file_path)?,
        Err(e) => return Err(untrusted(&file_path, unreadable(&e))),
    }
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let fd = match fs.openat2(dir, &c_name, flags, Mode::empty(), BENEATH) {
        Ok(fd) => fd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return missing(),
        Err(e) => return Err(untrusted(&file_path, rule_for(&e))),
    };
    let stat = fs
        .fstat(fd.as_fd())
        .map_err(|e| untrusted(&file_path, unreadable(&e)))?;
    check_regular(&stat, &file_path)?;
    check_owner_and_mode(&stat, &file_path, sys.expected_uid)?;
    let size = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
    if size > SYSTEM_FILE_CAP {
        return Err(untrusted(
            &file_path,
            TrustRule::ExceedsSizeCap {
                size,
                cap: SYSTEM_FILE_CAP,
            },
        ));
    }
    let mut bytes = Vec::new();
    fs.read_to_end(fd.as_fd(), &mut bytes, SYSTEM_FILE_CAP)
        .map_err(|e| {
            let rule = if e.kind() == io::ErrorKind::FileTooLarge {
                TrustRule::ExceedsSizeCap {
                    size: SYSTEM_FILE_CAP.saturating_add(1),
                    cap: SYSTEM_FILE_CAP,
                }
            } else {
                unreadable(&e)
            };
            untrusted(&file_path, rule)
        })?;
    Ok(Some(bytes))
}

/// Regular file, not a symlink.
fn check_regular(stat: &Stat, path: &Path) -> Result<(), ConfigError> {
    match FileType::from_raw_mode(stat.st_mode) {
        FileType::RegularFile => Ok(()),
        FileType::Symlink => Err(untrusted(path, TrustRule::SymlinkOrMagicLink)),
        _ => Err(untrusted(path, TrustRule::NotRegularFile)),
    }
}

/// Owner is the trusted uid; no group or world write.
fn check_owner_and_mode(stat: &Stat, path: &Path, expected_uid: u32) -> Result<(), ConfigError> {
    let mode = stat.st_mode & 0o7777;
    if stat.st_uid != expected_uid {
        return Err(untrusted(
            path,
            TrustRule::NonRootOwner {
                expected_uid,
                actual_uid: stat.st_uid,
            },
        ));
    }
    if mode & 0o020 != 0 {
        return Err(untrusted(path, TrustRule::GroupWritable { mode }));
    }
    if mode & 0o002 != 0 {
        return Err(untrusted(path, TrustRule::WorldWritable { mode }));
    }
    Ok(())
}

/// Trust rule for an `openat2` failure.
fn rule_for(error: &io::Error) -> TrustRule {
    match error.raw_os_error() {
        Some(code) if code == Errno::LOOP.raw_os_error() => TrustRule::SymlinkOrMagicLink,
        Some(code) if code == Errno::NOTDIR.raw_os_error() => TrustRule::NotDirectory,
        Some(code) if code == Errno::XDEV.raw_os_error() => TrustRule::UnsafePath,
        _ => unreadable(error),
    }
}

/// `TrustRule::Unreadable` with the errno of `error`.
fn unreadable(error: &io::Error) -> TrustRule {
    TrustRule::Unreadable {
        errno: error.raw_os_error().unwrap_or(0),
    }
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

#[cfg(test)]
mod tests {
    use super::{HostSource, SystemRoot, host_layer_name};
    use crate::fs::{RealFs, Root};

    /// Review N3: the lowercasing is checked on fixed inputs, whatever the host is called.
    #[test]
    fn host_layer_names_are_lowercase_on_every_host() {
        assert_eq!(host_layer_name("BOX1"), "box1");
        assert_eq!(host_layer_name("Work-Station"), "work-station");
        assert_eq!(host_layer_name("box1"), "box1");
    }

    /// CORE-003 section 1: the host layer is selected by the lowercase `uname` node name, in
    /// System trust as in User trust (review M4); both host sources go through
    /// `host_layer_name` (the host-independent check is above, review N3).
    #[test]
    fn the_uname_host_name_is_lowercased() {
        let sys = SystemRoot {
            root: Root::system(&RealFs).unwrap(),
            expected_uid: 0,
            hostname: HostSource::Uname,
        };
        let nodename = rustix::system::uname();
        let expected = nodename.nodename().to_str().ok().map(host_layer_name);
        assert_eq!(sys.raw_hostname(), expected);
        let fixed = SystemRoot {
            hostname: HostSource::Fixed(Some("BOX1".to_owned())),
            ..sys
        };
        assert_eq!(fixed.raw_hostname().as_deref(), Some("box1"));
    }
}
