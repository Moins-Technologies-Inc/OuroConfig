//! Environment-derived directories of User trust ([`ConfigDirs`]).

use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;

use crate::key::KeyPath;

/// Prefix of env overrides: `OURO_CONFIG__<NS>__<KEY>` (segments separated by `__`).
pub(crate) const ENV_PREFIX: &str = "OURO_CONFIG__";

/// Where User trust looks for layer files, plus the captured env overrides.
///
/// The store never reads the process environment itself: [`ConfigDirs::from_env`] captures it
/// once, and tests build a hermetic value with [`ConfigDirs::under`]. System trust never uses
/// this type (R9: no `$HOME`, XDG or `OURO_*`).
///
/// Hand-written [`fmt::Debug`] summarises `env` and `overrides` by count so neither values nor
/// unvalidated env/key names leak via `{:?}` (PROVISIONAL Option A of `OQ-8`).
///
/// ```
/// let dirs = ouro_config::ConfigDirs::under(std::path::Path::new("/tmp/fixture"));
/// assert_eq!(dirs.config_dir.as_deref(), Some(std::path::Path::new("/tmp/fixture/config/ouro")));
/// assert!(dirs.env.is_empty());
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ConfigDirs {
    /// `$XDG_CONFIG_HOME/ouro` (user presets, profiles, hosts and `config.toml`); `None` without
    /// a home directory.
    pub config_dir: Option<PathBuf>,
    /// `/usr/share/ouro` (packaged presets and profiles).
    pub share_dir: PathBuf,
    /// `/etc/ouro` (system host files, read in User trust as a host-layer fallback).
    pub etc_dir: PathBuf,
    /// `$XDG_RUNTIME_DIR/ouro` (`runtime.toml`); `None` without a runtime directory.
    pub runtime_dir: Option<PathBuf>,
    /// Host name for the host layer (`OURO_HOST`, else the lowercase `uname` node name).
    pub hostname: Option<String>,
    /// Captured `OURO_CONFIG__*` variables as `(name, value)`, sorted by name.
    pub env: Vec<(String, String)>,
    /// Programmatic runtime overrides (highest precedence), value as TOML text.
    pub overrides: Vec<(KeyPath, String)>,
}

impl fmt::Debug for ConfigDirs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let env_summary = format!("<{} env entries>", self.env.len());
        let ovr_summary = format!("<{} overrides>", self.overrides.len());
        f.debug_struct("ConfigDirs")
            .field("config_dir", &self.config_dir)
            .field("share_dir", &self.share_dir)
            .field("etc_dir", &self.etc_dir)
            .field("runtime_dir", &self.runtime_dir)
            .field("hostname", &self.hostname)
            .field("env", &env_summary)
            .field("overrides", &ovr_summary)
            .finish()
    }
}

impl ConfigDirs {
    /// Capture the process environment: `XDG_CONFIG_HOME` (absolute, else `$HOME/.config`),
    /// `OURO_CONFIG_DIR` (tests: replaces `$XDG_CONFIG_HOME/ouro`), `XDG_RUNTIME_DIR`
    /// (absolute only), `OURO_HOST` and `OURO_CONFIG__*`. Relative `XDG_*` values are ignored
    /// per the XDG spec.
    ///
    /// # Examples
    ///
    /// ```
    /// let dirs = ouro_config::ConfigDirs::from_env();
    /// assert_eq!(dirs.etc_dir, std::path::Path::new("/etc/ouro"));
    /// ```
    #[must_use]
    pub fn from_env() -> Self {
        let get = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty());
        let absolute = |v: OsString| Some(PathBuf::from(v)).filter(|p| p.is_absolute());
        let config_home = get("XDG_CONFIG_HOME")
            .and_then(absolute)
            .or_else(|| get("HOME").and_then(absolute).map(|h| h.join(".config")));
        let config_dir = get("OURO_CONFIG_DIR")
            .and_then(absolute)
            .or_else(|| config_home.map(|c| c.join("ouro")));
        let runtime_dir = get("XDG_RUNTIME_DIR")
            .and_then(absolute)
            .map(|r| r.join("ouro"));
        let hostname = get("OURO_HOST")
            .and_then(|h| h.into_string().ok())
            .or_else(crate::trust::uname_hostname)
            .map(|h| h.to_ascii_lowercase());
        let mut env: Vec<(String, String)> = std::env::vars_os()
            .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
            .filter(|(k, _)| k.starts_with(ENV_PREFIX))
            .collect();
        env.sort();
        Self {
            config_dir,
            share_dir: PathBuf::from(crate::trust::SHARE_OURO),
            etc_dir: PathBuf::from(crate::trust::ETC_OURO),
            runtime_dir,
            hostname,
            env,
            overrides: Vec::new(),
        }
    }

    /// Hermetic layout under `base`: `config/ouro`, `share/ouro`, `etc/ouro`, `run/ouro`; no host
    /// name, no env overrides.
    ///
    /// # Examples
    ///
    /// ```
    /// let dirs = ouro_config::ConfigDirs::under(std::path::Path::new("/tmp/demo"));
    /// assert_eq!(dirs.share_dir, std::path::Path::new("/tmp/demo/share/ouro"));
    /// ```
    #[must_use]
    pub fn under(base: &std::path::Path) -> Self {
        Self {
            config_dir: Some(base.join("config/ouro")),
            share_dir: base.join("share/ouro"),
            etc_dir: base.join("etc/ouro"),
            runtime_dir: Some(base.join("run/ouro")),
            hostname: None,
            env: Vec::new(),
            overrides: Vec::new(),
        }
    }
}

/// `[a-z0-9][a-z0-9.-]{0,63}` without `..` (the host name becomes a file name).
pub(crate) fn safe_hostname(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 64
        && !name.contains("..")
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}
