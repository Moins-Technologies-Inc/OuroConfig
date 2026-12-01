//! The layered store: [`Store::open`] in [`Trust::User`] or fail-closed [`Trust::System`],
//! typed [`Store::get`], [`Store::explain`] provenance and confirmed [`Store::repair`].

pub(crate) mod dirs;
pub(crate) mod layers;
mod merge;
mod repair;
mod resolve;
mod user;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use crate::error::{ConfigError, ConfigWarning};
use crate::fs::{FsOps, RealFs};
use crate::key::{Explanation, KeyMeta, KeyPath, Rejected};
use crate::section::{AppName, Erased, Registry, Section};
use crate::trust::SystemRoot;
use layers::{LayerFile, defaults_input, display_item};
use merge::{Prov, item_at};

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
    ///
    /// # Examples
    ///
    /// ```
    /// use ouro_config::{ConfigDirs, OpenOptions, Trust};
    /// let opts = OpenOptions::user(ouro_config::app_name!("demo"), ConfigDirs::under(std::path::Path::new("/tmp/x")));
    /// assert_eq!(opts.trust(), Trust::User);
    /// ```
    #[must_use]
    pub fn user(app: AppName, dirs: ConfigDirs) -> Self {
        Self {
            app,
            mode: Mode::User(dirs),
        }
    }

    /// System trust over `root`: reads `/etc/ouro/system.toml`, then `/etc/ouro/<app>.toml`.
    ///
    /// # Examples
    ///
    /// ```
    /// use ouro_config::{OpenOptions, SystemRoot, Trust, fs::RealFs};
    /// let opts = OpenOptions::system(ouro_config::app_name!("demo"), SystemRoot::production(&RealFs)?);
    /// assert_eq!(opts.trust(), Trust::System);
    /// # Ok::<(), ouro_config::ConfigError>(())
    /// ```
    #[must_use]
    pub fn system(app: AppName, root: SystemRoot) -> Self {
        Self {
            app,
            mode: Mode::System(root),
        }
    }

    /// Application name.
    ///
    /// # Examples
    ///
    /// ```
    /// use ouro_config::{ConfigDirs, OpenOptions};
    /// let opts = OpenOptions::user(ouro_config::app_name!("demo"), ConfigDirs::under(std::path::Path::new("/tmp/x")));
    /// assert_eq!(opts.app().as_str(), "demo");
    /// ```
    #[must_use]
    pub fn app(&self) -> AppName {
        self.app
    }

    /// Trust mode.
    ///
    /// # Examples
    ///
    /// ```
    /// use ouro_config::{ConfigDirs, OpenOptions, Trust};
    /// let opts = OpenOptions::user(ouro_config::app_name!("demo"), ConfigDirs::under(std::path::Path::new("/tmp/x")));
    /// assert_eq!(opts.trust(), Trust::User);
    /// ```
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
    provenance: BTreeMap<KeyPath, Vec<Prov>>,
    rejected: BTreeMap<KeyPath, Vec<Rejected>>,
    sections: BTreeMap<&'static str, Erased>,
    metas: BTreeMap<KeyPath, KeyMeta>,
    files: Vec<LayerFile>,
}

impl Store {
    /// Open with the real filesystem; see [`Store::open_with`].
    ///
    /// # Errors
    ///
    /// Returns a [`ConfigError`] when opening or validating layers fails (see [`Store::open_with`]).
    ///
    /// # Examples
    ///
    /// ```
    /// use ouro_config::{ConfigDirs, OpenOptions, Registry, Store};
    /// let tmp = tempfile::tempdir()?;
    /// let opts = OpenOptions::user(ouro_config::app_name!("doc"), ConfigDirs::under(tmp.path()));
    /// let (store, _warnings) = Store::open(&opts, &Registry::builder().build()?)?;
    /// assert_eq!(store.app().as_str(), "doc");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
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
    ///
    /// # Errors
    ///
    /// Returns a [`ConfigError`] on invalid defaults, or in [`Trust::System`] on any trust
    /// violation, missing required file, parse/type/validation failure, or strict unknown key.
    ///
    /// # Examples
    ///
    /// ```
    /// use ouro_config::{ConfigDirs, OpenOptions, Registry, Store, fs::RealFs};
    /// let tmp = tempfile::tempdir()?;
    /// let opts = OpenOptions::user(ouro_config::app_name!("doc"), ConfigDirs::under(tmp.path()));
    /// let (store, _) = Store::open_with(&RealFs, &opts, &Registry::builder().build()?)?;
    /// assert_eq!(store.app().as_str(), "doc");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn open_with<F: FsOps>(
        fs: &F,
        opts: &OpenOptions,
        registry: &Registry,
    ) -> Result<(Self, Vec<ConfigWarning>), ConfigError> {
        let mut warnings = Vec::new();
        let mut inputs = vec![defaults_input(registry)?];
        let (mut files, strict) = match &opts.mode {
            Mode::User(dirs) => {
                let found = user::collect(dirs, &mut warnings);
                inputs.extend(found.inputs);
                (found.files, found.bootstrap.strict)
            }
            Mode::System(root) => {
                let found = crate::trust::collect(fs, root, opts.app, &mut warnings)?;
                inputs.extend(found.inputs);
                (Vec::new(), found.bootstrap.strict)
            }
        };
        let trust = opts.trust();
        let resolved =
            resolve::resolve(registry, &inputs, trust, strict, &mut warnings, &mut files)?;
        let metas = registry
            .sections()
            .iter()
            .flat_map(|s| {
                (s.keys)()
                    .iter()
                    .map(move |m| (KeyPath::field(s.namespace, m.name), *m))
            })
            .collect();
        tracing::info!(
            app = opts.app.as_str(),
            trust = ?trust,
            layers = inputs.len().saturating_sub(1),
            warnings = warnings.len(),
            "config.loaded"
        );
        let store = Self {
            app: opts.app,
            trust,
            merged: resolved.merged.table,
            provenance: resolved.merged.provenance,
            rejected: resolved.rejected,
            sections: resolved.sections,
            metas,
            files,
        };
        Ok((store, warnings))
    }

    /// The typed value of section `S`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::UnknownNamespace`] if `S` was not registered in the [`Registry`].
    ///
    /// # Examples
    ///
    /// ```
    /// use ouro_config::{ConfigDirs, ConfigSection, OpenOptions, Registry, Store};
    /// let tmp = tempfile::tempdir()?;
    /// let opts = OpenOptions::user(ouro_config::app_name!("doc"), ConfigDirs::under(tmp.path()));
    /// let (store, _) = Store::open(&opts, &Registry::builder().build()?)?;
    /// assert!(!*store.get::<ConfigSection>()?.strict());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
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
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::UnknownKey`] if `key` is neither registered nor present in any layer.
    ///
    /// # Examples
    ///
    /// ```
    /// use ouro_config::{ConfigDirs, KeyPath, OpenOptions, Registry, Store};
    /// let tmp = tempfile::tempdir()?;
    /// let opts = OpenOptions::user(ouro_config::app_name!("doc"), ConfigDirs::under(tmp.path()));
    /// let (store, _) = Store::open(&opts, &Registry::builder().build()?)?;
    /// let exp = store.explain(&KeyPath::parse("config.strict")?)?;
    /// assert_eq!(exp.value.as_deref(), Some("false"));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn explain(&self, key: &KeyPath) -> Result<Explanation, ConfigError> {
        let meta = self.metas.get(key).copied();
        let value = item_at(&self.merged, key).map(display_item);
        let rejected = self.rejected.get(key).cloned().unwrap_or_default();
        let mut history: Vec<_> = self
            .provenance
            .get(key)
            .map(|p| p.iter().map(|p| p.contribution.clone()).collect())
            .unwrap_or_default();
        if meta.is_none() && value.is_none() && history.is_empty() && rejected.is_empty() {
            return Err(ConfigError::UnknownKey { key: key.clone() });
        }
        let winner = history.pop();
        history.reverse();
        Ok(Explanation {
            key: key.clone(),
            value,
            winner,
            shadowed: history,
            rejected,
            meta,
        })
    }

    /// Application name.
    ///
    /// # Examples
    ///
    /// ```
    /// use ouro_config::{ConfigDirs, OpenOptions, Registry, Store};
    /// let tmp = tempfile::tempdir()?;
    /// let opts = OpenOptions::user(ouro_config::app_name!("doc"), ConfigDirs::under(tmp.path()));
    /// let (store, _) = Store::open(&opts, &Registry::builder().build()?)?;
    /// assert_eq!(store.app().as_str(), "doc");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn app(&self) -> AppName {
        self.app
    }

    /// Trust mode.
    ///
    /// # Examples
    ///
    /// ```
    /// use ouro_config::{ConfigDirs, OpenOptions, Registry, Store, Trust};
    /// let tmp = tempfile::tempdir()?;
    /// let opts = OpenOptions::user(ouro_config::app_name!("doc"), ConfigDirs::under(tmp.path()));
    /// let (store, _) = Store::open(&opts, &Registry::builder().build()?)?;
    /// assert_eq!(store.trust(), Trust::User);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn trust(&self) -> Trust {
        self.trust
    }

    /// Repair a broken User-trust layer file with the real filesystem; see [`Store::repair_with`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ReadOnlyTrust`] in [`Trust::System`], or [`ConfigError::Fs`] on
    /// filesystem failure.
    ///
    /// # Examples
    ///
    /// ```
    /// use ouro_config::{ConfigDirs, OpenOptions, Registry, RepairOutcome, Store, WritableLayer};
    /// let tmp = tempfile::tempdir()?;
    /// let opts = OpenOptions::user(ouro_config::app_name!("doc"), ConfigDirs::under(tmp.path()));
    /// let (store, _) = Store::open(&opts, &Registry::builder().build()?)?;
    /// assert_eq!(store.repair(WritableLayer::User, |_| true)?, RepairOutcome::NothingToRepair);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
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
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ReadOnlyTrust`] in [`Trust::System`], or [`ConfigError::Fs`] if
    /// backing up or rewriting the layer fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use ouro_config::{ConfigDirs, OpenOptions, Registry, RepairOutcome, Store, WritableLayer, fs::RealFs};
    /// let tmp = tempfile::tempdir()?;
    /// let opts = OpenOptions::user(ouro_config::app_name!("doc"), ConfigDirs::under(tmp.path()));
    /// let (store, _) = Store::open(&opts, &Registry::builder().build()?)?;
    /// let out = store.repair_with(&RealFs, WritableLayer::User, |_| false)?;
    /// assert_eq!(out, RepairOutcome::NothingToRepair);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn repair_with<F: FsOps>(
        &self,
        fs: &F,
        layer: WritableLayer,
        confirm: impl FnOnce(&RepairPlan) -> bool,
    ) -> Result<RepairOutcome, ConfigError> {
        repair::repair(fs, self.trust, &self.files, layer, confirm)
    }
}
