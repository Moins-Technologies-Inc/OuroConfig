//! The layered store: [`Store::open`] in [`Trust::User`] or fail-closed [`Trust::System`],
//! typed [`Store::get`], [`Store::explain`] provenance and confirmed [`Store::repair`].

pub(crate) mod dirs;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use crate::error::{ConfigError, ConfigWarning};
use crate::fs::{FsOps, RealFs};
use crate::key::{Contribution, Explanation, KeyPath, Layer, Rejected};
use crate::section::{AppName, Erased, Registry, Section};
use crate::trust::SystemRoot;

pub use dirs::ConfigDirs;

/// Open mode (R9).
///
/// ```
/// assert_ne!(ouro_config::Trust::User, ouro_config::Trust::System);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// Desktop apps: every User layer, env overrides, broken files warn and are skipped.
    User,
    /// Root and PAM consumers: compiled defaults plus root-owned `/usr/share/ouro` and
    /// `/etc/ouro` files only; no env, no `$HOME`; any violation fails `Store::open` (E16).
    System,
}

/// How to open a store: application name plus the User layout or the System root.
///
/// ```
/// use ouro_config::{ConfigDirs, OpenOptions, Trust};
/// let opts = OpenOptions::user(ouro_config::app_name!("demo"), ConfigDirs::under(std::path::Path::new("/nonexistent")));
/// assert_eq!(opts.trust(), Trust::User);
/// ```
#[derive(Debug)]
pub struct OpenOptions {
    app: AppName,
    mode: Mode,
}

/// The layout behind [`OpenOptions`].
#[derive(Debug)]
enum Mode {
    User(ConfigDirs),
    System(SystemRoot),
}

impl OpenOptions {
    /// User trust over `dirs`.
    #[must_use]
    pub fn user(app: AppName, dirs: ConfigDirs) -> Self {
        Self {
            app,
            mode: Mode::User(dirs),
        }
    }

    /// System trust over `root`: reads `/etc/ouro/system.toml`, then `/etc/ouro/<app>.toml`.
    #[must_use]
    pub fn system(app: AppName, root: SystemRoot) -> Self {
        Self {
            app,
            mode: Mode::System(root),
        }
    }

    /// Application name.
    #[must_use]
    pub fn app(&self) -> AppName {
        self.app
    }

    /// Trust mode.
    #[must_use]
    pub fn trust(&self) -> Trust {
        match self.mode {
            Mode::User(_) => Trust::User,
            Mode::System(_) => Trust::System,
        }
    }
}

/// Layers [`Store::repair`] may rewrite (User trust only).
///
/// ```
/// assert_ne!(ouro_config::WritableLayer::User, ouro_config::WritableLayer::Runtime);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WritableLayer {
    /// `config.toml`.
    User,
    /// The user's `hosts/<hostname>.toml`.
    Host,
    /// `runtime.toml`.
    Runtime,
}

/// What [`Store::repair`] would do, shown to the user before confirmation (owner rule D5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairPlan {
    /// File to regenerate.
    pub path: PathBuf,
    /// Backup that receives the current bytes first (`<file>.bak-<unix>`, `0600`).
    pub backup: PathBuf,
    /// Regenerated content: valid keys byte-for-byte, invalid ones commented out.
    pub contents: String,
    /// One line per problem.
    pub reasons: Vec<String>,
}

/// Result of [`Store::repair`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepairOutcome {
    /// The layer file is not broken (or does not exist).
    NothingToRepair,
    /// The confirmation said no; nothing was written.
    Declined,
    /// Backup written, then the regenerated file.
    Repaired {
        /// Regenerated file.
        path: PathBuf,
        /// Backup of the broken file.
        backup: PathBuf,
    },
}

/// A merged, typed configuration.
///
/// ```
/// use ouro_config::{ConfigDirs, ConfigSection, OpenOptions, Registry, Store};
/// let dirs = ConfigDirs::under(std::path::Path::new("/nonexistent/ouro-doc"));
/// let registry = Registry::builder().build()?;
/// let (store, _warnings) = Store::open(&OpenOptions::user(ouro_config::app_name!("doc"), dirs), &registry)?;
/// assert!(!*store.get::<ConfigSection>()?.strict());
/// # Ok::<(), ouro_config::ConfigError>(())
/// ```
pub struct Store {
    app: AppName,
    trust: Trust,
    merged: toml_edit::Table,
    provenance: BTreeMap<KeyPath, Vec<Contribution>>,
    rejected: BTreeMap<KeyPath, Vec<Rejected>>,
    sections: BTreeMap<&'static str, Erased>,
    metas: BTreeMap<KeyPath, crate::key::KeyMeta>,
}

impl Store {
    /// Open with the real filesystem; see [`Store::open_with`].
    pub fn open(
        opts: &OpenOptions,
        registry: &Registry,
    ) -> Result<(Self, Vec<ConfigWarning>), ConfigError> {
        Self::open_with(&RealFs, opts, registry)
    }

    /// Read every layer, merge `defaults < preset < profile < host < system|user < runtime`,
    /// deserialise and validate each registered namespace.
    ///
    /// User trust: a broken file or value yields a [`ConfigWarning::Broken`] and is skipped, so
    /// lower layers keep their values. System trust: every trust violation, missing required
    /// file, syntax error, type error, invalid value or (with `config.strict`) unknown key
    /// fails with an error; there is no fallback to defaults (E16).
    pub fn open_with<F: FsOps>(
        fs: &F,
        opts: &OpenOptions,
        registry: &Registry,
    ) -> Result<(Self, Vec<ConfigWarning>), ConfigError> {
        let _ = (fs, registry, Layer::Defaults, opts.app);
        let _ = match &opts.mode {
            Mode::User(dirs) => dirs.config_dir.is_some(),
            Mode::System(root) => root.expected_uid == 0,
        };
        Err(ConfigError::UnknownNamespace {
            namespace: "not implemented yet (RED)".to_owned(),
        })
    }

    /// The typed value of section `S`.
    pub fn get<S: Section>(&self) -> Result<Arc<S>, ConfigError> {
        self.sections
            .get(S::NAMESPACE)
            .and_then(|erased| Arc::clone(erased).downcast::<S>().ok())
            .ok_or_else(|| ConfigError::UnknownNamespace {
                namespace: S::NAMESPACE.to_owned(),
            })
    }

    /// Effective value of `key`, the winning layer with file and `line:col`, every shadowed
    /// value, refused values and the key's declaration.
    pub fn explain(&self, key: &KeyPath) -> Result<Explanation, ConfigError> {
        let _ = (&self.merged, &self.provenance, &self.rejected, &self.metas);
        Err(ConfigError::UnknownKey { key: key.clone() })
    }

    /// Application name.
    #[must_use]
    pub fn app(&self) -> AppName {
        self.app
    }

    /// Trust mode.
    #[must_use]
    pub fn trust(&self) -> Trust {
        self.trust
    }

    /// Repair a broken User-trust layer file with the real filesystem; see [`Store::repair_with`].
    pub fn repair(
        &self,
        layer: WritableLayer,
        confirm: impl FnOnce(&RepairPlan) -> bool,
    ) -> Result<RepairOutcome, ConfigError> {
        self.repair_with(&RealFs, layer, confirm)
    }

    /// Regenerate a broken layer file only after `confirm` says yes, always backing it up first
    /// (owner rule D5, E16): the current bytes go to `<file>.bak-<unix>` (`0600`,
    /// `Expect::Absent`), then the regenerated file replaces the original under a fingerprint
    /// CAS. System trust is never repaired ([`ConfigError::ReadOnlyTrust`]).
    pub fn repair_with<F: FsOps>(
        &self,
        fs: &F,
        layer: WritableLayer,
        confirm: impl FnOnce(&RepairPlan) -> bool,
    ) -> Result<RepairOutcome, ConfigError> {
        let _ = (fs, layer, confirm);
        Err(ConfigError::ReadOnlyTrust { trust: self.trust })
    }
}
