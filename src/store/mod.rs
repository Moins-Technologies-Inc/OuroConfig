//! The layered store: [`Store::open`] in [`Trust::User`] or fail-closed [`Trust::System`],
//! typed [`Store::get`], [`Store::explain`] provenance and confirmed [`Store::repair`].

pub(crate) mod dirs;
pub(crate) mod layers;
pub(crate) mod merge;
mod repair;
mod resolve;
mod user;
mod version;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use crate::error::{ConfigError, ConfigWarning};
use crate::fs::{FsOps, RealFs};
use crate::key::{Entry, Explanation, KeyMeta, KeyPath, Layer, Rejected};
use crate::secret::{
    key_is_sensitive_or_child, key_touches_secret, redact_contribution_value, redact_item_display,
};
use crate::section::{AppName, Erased, Registry, Section};
use crate::trust::SystemRoot;
use layers::{LayerFile, defaults_input};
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
    defaults_table: toml_edit::Table,
    provenance: BTreeMap<KeyPath, Vec<Prov>>,
    rejected: BTreeMap<KeyPath, Vec<Rejected>>,
    sections: BTreeMap<&'static str, Erased>,
    metas: BTreeMap<KeyPath, KeyMeta>,
    files: Vec<LayerFile>,
    read_only_namespaces: BTreeSet<&'static str>,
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
        let mut warnings = Vec::new();
        let defaults = defaults_input(registry)?;
        let defaults_table = merge::merge(std::slice::from_ref(&defaults), &BTreeSet::new()).table;
        let mut inputs = vec![defaults];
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
        let resolved = resolve::resolve(
            registry,
            &mut inputs,
            trust,
            strict,
            &mut warnings,
            &mut files,
        )?;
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
            defaults_table,
            provenance: resolved.merged.provenance,
            rejected: resolved.rejected,
            sections: resolved.sections,
            metas,
            files,
            read_only_namespaces: resolved.read_only_namespaces,
        };
        Ok((store, warnings))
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
    /// value, refused values and the key's declaration. `sensitive` values and [`crate::SecretRef`]
    /// locators are redacted by default (including on ancestor tables).
    pub fn explain(&self, key: &KeyPath) -> Result<Explanation, ConfigError> {
        self.explain_with(key, false)
    }

    /// Like [`Store::explain`], with explicit opt-in control over whether `sensitive` values are
    /// revealed (`show_sensitive = true`, used by `ouro config explain --show-sensitive`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::UnknownKey`] if `key` is neither registered nor present in any layer.
    ///
    /// ```
    /// use ouro_config::{ConfigDirs, KeyPath, OpenOptions, Registry, Store};
    /// let dirs = ConfigDirs::under(std::path::Path::new("/nonexistent/ouro-doc"));
    /// let registry = Registry::builder().build()?;
    /// let (store, _) = Store::open(&OpenOptions::user(ouro_config::app_name!("doc"), dirs), &registry)?;
    /// let why = store.explain_with(&KeyPath::parse("config.strict")?, true)?;
    /// assert_eq!(why.value.as_deref(), Some("false"));
    /// # Ok::<(), ouro_config::ConfigError>(())
    /// ```
    pub fn explain_with(
        &self,
        key: &KeyPath,
        show_sensitive: bool,
    ) -> Result<Explanation, ConfigError> {
        let meta = self.metas.get(key).copied();
        let raw_item = item_at(&self.merged, key);
        let mut rejected = self.rejected.get(key).cloned().unwrap_or_default();
        let mut history: Vec<_> = self
            .provenance
            .get(key)
            .map(|p| p.iter().map(|p| p.contribution.clone()).collect())
            .unwrap_or_default();
        if meta.is_none() && raw_item.is_none() && history.is_empty() && rejected.is_empty() {
            return Err(ConfigError::UnknownKey { key: key.clone() });
        }
        let value =
            raw_item.map(|item| redact_item_display(item, key, &self.metas, show_sensitive));
        let sensitive = key_is_sensitive_or_child(&self.metas, key);
        let redacted = !show_sensitive && key_touches_secret(&self.metas, key);
        let mut winner = history.pop();
        history.reverse();
        if let Some(w) = &mut winner {
            w.value = redact_contribution_value(&w.value, sensitive, show_sensitive);
        }
        for shadowed in &mut history {
            shadowed.value = redact_contribution_value(&shadowed.value, sensitive, show_sensitive);
        }
        for item in &mut rejected {
            item.contribution.value =
                redact_contribution_value(&item.contribution.value, sensitive, show_sensitive);
        }
        Ok(Explanation {
            key: key.clone(),
            value,
            winner,
            shadowed: history,
            rejected,
            meta,
            redacted,
        })
    }

    /// List effective registered keys, optionally filtered by `prefix` (segment boundary) and
    /// `changed_only` (only keys whose effective value differs from the compiled default).
    /// Values of `sensitive` keys are redacted.
    ///
    /// ```
    /// use ouro_config::{ConfigDirs, KeyPath, OpenOptions, Registry, Store};
    /// let dirs = ConfigDirs::under(std::path::Path::new("/nonexistent/ouro-doc"));
    /// let registry = Registry::builder().build()?;
    /// let (store, _) = Store::open(&OpenOptions::user(ouro_config::app_name!("doc"), dirs), &registry)?;
    /// let prefix = KeyPath::parse("layers")?;
    /// assert_eq!(store.list(Some(&prefix), false).count(), 2);
    /// assert_eq!(store.list(Some(&prefix), true).count(), 0);
    /// # Ok::<(), ouro_config::ConfigError>(())
    /// ```
    pub fn list<'a, 'p>(
        &'a self,
        prefix: Option<&'p KeyPath>,
        changed_only: bool,
    ) -> impl Iterator<Item = Entry<'a>> + use<'a, 'p> {
        self.metas
            .iter()
            .filter(move |(key, _)| prefix.is_none_or(|p| key.starts_with(p)))
            .filter_map(move |(key, meta)| {
                let merged_item = item_at(&self.merged, key);
                let default_item = item_at(&self.defaults_table, key);
                let changed = match (merged_item, default_item) {
                    (Some(m), Some(d)) => !crate::types::item_eq(m, d),
                    (None, None) => false,
                    _ => true,
                };
                if changed_only && !changed {
                    return None;
                }
                let layer = self
                    .provenance
                    .get(key)
                    .and_then(|provs| provs.last())
                    .map(|p| p.contribution.layer)
                    .or_else(|| {
                        self.provenance
                            .range(key..)
                            .take_while(|(k, _)| k.starts_with(key))
                            .filter_map(|(_, provs)| provs.last().map(|p| p.contribution.layer))
                            .max()
                    })
                    .unwrap_or(Layer::Defaults);
                let value =
                    merged_item.map(|item| redact_item_display(item, key, &self.metas, false));
                Some(Entry {
                    key: key.clone(),
                    value,
                    layer,
                    changed,
                    meta: Some(meta),
                })
            })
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

    /// Whether `namespace` is read-only because a layer declared a schema version newer than
    /// this binary (`version > S::VERSION`).
    ///
    /// ```
    /// use ouro_config::{ConfigDirs, OpenOptions, Registry, Store};
    /// let dirs = ConfigDirs::under(std::path::Path::new("/nonexistent/ouro-doc"));
    /// let registry = Registry::builder().build()?;
    /// let (store, _) = Store::open(&OpenOptions::user(ouro_config::app_name!("doc"), dirs), &registry)?;
    /// assert!(!store.is_namespace_read_only("config"));
    /// # Ok::<(), ouro_config::ConfigError>(())
    /// ```
    #[must_use]
    pub fn is_namespace_read_only(&self, namespace: &str) -> bool {
        self.read_only_namespaces.contains(namespace)
    }

    /// Namespaces marked read-only because a layer declared a newer schema version.
    ///
    /// ```
    /// use ouro_config::{ConfigDirs, OpenOptions, Registry, Store};
    /// let dirs = ConfigDirs::under(std::path::Path::new("/nonexistent/ouro-doc"));
    /// let registry = Registry::builder().build()?;
    /// let (store, _) = Store::open(&OpenOptions::user(ouro_config::app_name!("doc"), dirs), &registry)?;
    /// assert_eq!(store.read_only_namespaces().count(), 0);
    /// # Ok::<(), ouro_config::ConfigError>(())
    /// ```
    pub fn read_only_namespaces(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.read_only_namespaces.iter().copied()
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
        repair::repair(fs, self.trust, &self.files, layer, confirm)
    }
}
