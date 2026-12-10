//! The layered store: [`Store::open`] in [`Trust::User`] or fail-closed [`Trust::System`],
//! typed [`Store::get`], [`Store::explain`] provenance, [`Store::list`] and confirmed
//! [`Store::repair`].

mod apply;
mod apply_edit;
pub(crate) mod apply_validate;
pub(crate) mod backup;
pub(crate) mod dirs;
pub(crate) mod layers;
mod merge;
mod migrate;
#[cfg(feature = "watch")]
mod reload;
mod repair;
mod resolve;
mod user;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::Bound;
use std::path::PathBuf;
use std::sync::Arc;
#[cfg(feature = "watch")]
use std::time::Duration;

use crate::error::{ConfigError, ConfigWarning};
use crate::fs::{FsOps, RealFs};
use crate::key::{Contribution, Entry, Explanation, KeyMeta, KeyPath, Layer, Rejected};
use crate::secret::{
    REDACTED, is_key_sensitive, redact_diagnostic, redact_item_for_display, redact_key_path,
    redact_source,
};
#[cfg(feature = "schema")]
use crate::section::SectionInfo;
use crate::section::{AppName, Erased, Registry, Section};
use crate::trust::SystemRoot;
#[cfg(feature = "watch")]
use layers::LayerInput;
use layers::{LayerFile, defaults_input, display_item};
use merge::{Prov, item_at};

pub use apply::{ConflictPolicy, Edit, EditOp, WriteMode, WriteOutcome};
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
/// Hand-written [`fmt::Debug`] delegates to [`ConfigDirs`]'s redacting `Debug` (PROVISIONAL
/// Option A of `OQ-8`).
///
/// ```
/// use ouro_config::{ConfigDirs, OpenOptions, Trust};
/// let opts = OpenOptions::user(ouro_config::app_name!("demo"), ConfigDirs::under(std::path::Path::new("/nonexistent")));
/// assert_eq!(opts.trust(), Trust::User);
/// ```
pub struct OpenOptions {
    app: AppName,
    mode: Mode,
    #[cfg(all(feature = "watch", feature = "fixture-root"))]
    watch_fault: Option<crate::watch::WatchFault>,
}

/// The layout behind [`OpenOptions`].
#[derive(Debug)]
enum Mode {
    User(ConfigDirs),
    System(SystemRoot),
}

impl fmt::Debug for OpenOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenOptions")
            .field("app", &self.app)
            .field("mode", &self.mode)
            .finish()
    }
}

impl OpenOptions {
    /// User trust over `dirs`.
    ///
    /// # Examples
    /// ```
    /// use ouro_config::{ConfigDirs, OpenOptions, Trust, app_name};
    /// assert_eq!(OpenOptions::user(app_name!("demo"), ConfigDirs::under("/tmp/x".as_ref())).trust(), Trust::User);
    /// ```
    #[must_use]
    pub fn user(app: AppName, dirs: ConfigDirs) -> Self {
        Self {
            app,
            mode: Mode::User(dirs),
            #[cfg(all(feature = "watch", feature = "fixture-root"))]
            watch_fault: None,
        }
    }

    /// System trust over `root`: reads `/etc/ouro/system.toml`, then `/etc/ouro/<app>.toml`.
    ///
    /// # Examples
    /// ```
    /// use ouro_config::{OpenOptions, SystemRoot, Trust, app_name, fs::RealFs};
    /// assert_eq!(OpenOptions::system(app_name!("demo"), SystemRoot::production(&RealFs)?).trust(), Trust::System);
    /// # Ok::<(), ouro_config::ConfigError>(())
    /// ```
    #[must_use]
    pub fn system(app: AppName, root: SystemRoot) -> Self {
        Self {
            app,
            mode: Mode::System(root),
            #[cfg(all(feature = "watch", feature = "fixture-root"))]
            watch_fault: None,
        }
    }

    /// Inject an inotify fault for hermetic degradation tests (`ENOSPC`/`EMFILE`/network fs).
    /// Feature `fixture-root` + `watch` only.
    #[cfg(all(feature = "watch", feature = "fixture-root"))]
    #[must_use]
    pub fn with_watch_fault(mut self, fault: crate::watch::WatchFault) -> Self {
        self.watch_fault = Some(fault);
        self
    }

    /// Application name.
    ///
    /// # Examples
    /// ```
    /// use ouro_config::{ConfigDirs, OpenOptions, app_name};
    /// assert_eq!(OpenOptions::user(app_name!("demo"), ConfigDirs::under("/tmp/x".as_ref())).app().as_str(), "demo");
    /// ```
    #[must_use]
    pub fn app(&self) -> AppName {
        self.app
    }

    /// Trust mode.
    ///
    /// # Examples
    /// ```
    /// use ouro_config::{ConfigDirs, OpenOptions, Trust, app_name};
    /// assert_eq!(OpenOptions::user(app_name!("demo"), ConfigDirs::under("/tmp/x".as_ref())).trust(), Trust::User);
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
///
/// Hand-written [`fmt::Debug`] summarises `contents` as `<redacted N bytes>` so config file
/// contents never leak via `{:?}` (PROVISIONAL Option A of `OQ-8`).
#[derive(Clone, PartialEq, Eq)]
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

impl fmt::Debug for RepairPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let summary = format!("<redacted {} bytes>", self.contents.len());
        let safe_reasons: Vec<String> = self.reasons.iter().map(|r| redact_diagnostic(r)).collect();
        f.debug_struct("RepairPlan")
            .field("path", &self.path)
            .field("backup", &self.backup)
            .field("contents", &summary)
            .field("reasons", &safe_reasons)
            .finish()
    }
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
    defaults: toml_edit::Table,
    merged: toml_edit::Table,
    provenance: BTreeMap<KeyPath, Vec<Prov>>,
    rejected: BTreeMap<KeyPath, Vec<Rejected>>,
    sections: BTreeMap<&'static str, Erased>,
    #[cfg(feature = "schema")]
    section_infos: BTreeMap<&'static str, SectionInfo>,
    metas: BTreeMap<KeyPath, KeyMeta>,
    sensitive_ns: BTreeSet<&'static str>,
    sensitive_keys: BTreeSet<KeyPath>,
    known_keys: BTreeSet<KeyPath>,
    display_keys: BTreeMap<KeyPath, KeyPath>,
    files: Vec<LayerFile>,
    dirs: Option<ConfigDirs>,
    registry: Registry,
    #[cfg(feature = "watch")]
    user_dirs: Option<ConfigDirs>,
    #[cfg(feature = "watch")]
    last_valid_inputs: BTreeMap<(Layer, PathBuf), LayerInput>,
    #[cfg(feature = "watch")]
    ns_hashes: BTreeMap<&'static str, u64>,
    #[cfg(feature = "watch")]
    watcher: Option<crate::watch::Watcher>,
    #[cfg(feature = "watch")]
    seen_missing_targets: BTreeSet<(Layer, String)>,
}

impl Store {
    /// Open with the real filesystem; see [`Store::open_with`].
    ///
    /// # Errors
    /// Returns [`ConfigError`] when opening or validating layers fails (see [`Store::open_with`]).
    ///
    /// # Examples
    /// ```
    /// use ouro_config::{ConfigDirs, OpenOptions, Registry, Store, app_name};
    /// let d = tempfile::tempdir()?;
    /// let (s, _) = Store::open(&OpenOptions::user(app_name!("doc"), ConfigDirs::under(d.path())), &Registry::builder().build()?)?;
    /// assert_eq!(s.app().as_str(), "doc");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn open(
        opts: &OpenOptions,
        registry: &Registry,
    ) -> Result<(Self, Vec<ConfigWarning>), ConfigError> {
        Self::open_with(&RealFs, opts, registry)
    }

    /// Read every layer, run in-memory migrations, merge `defaults < preset < profile < host <
    /// system|user < runtime`, deserialise and validate each registered namespace.
    ///
    /// User trust: a broken file or value yields a [`ConfigWarning::Broken`] and is skipped, so
    /// lower layers keep their values. System trust: every trust violation, missing required
    /// file, syntax error, type error, invalid value, migration failure or (with `config.strict`)
    /// unknown key fails with an error; there is no fallback to defaults (E16).
    ///
    /// # Errors
    /// Returns [`ConfigError`] on invalid defaults or, in [`Trust::System`], on trust/parse/validation/migration errors.
    ///
    /// # Examples
    /// ```
    /// use ouro_config::{ConfigDirs, OpenOptions, Registry, Store, app_name, fs::RealFs};
    /// let d = tempfile::tempdir()?;
    /// let (s, _) = Store::open_with(&RealFs, &OpenOptions::user(app_name!("doc"), ConfigDirs::under(d.path())), &Registry::builder().build()?)?;
    /// assert_eq!(s.app().as_str(), "doc");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn open_with<F: FsOps>(
        fs: &F,
        opts: &OpenOptions,
        registry: &Registry,
    ) -> Result<(Self, Vec<ConfigWarning>), ConfigError> {
        let mut warnings = Vec::new();
        let mut metas = BTreeMap::new();
        #[cfg(feature = "schema")]
        let mut section_infos = BTreeMap::new();
        let mut sensitive_ns = BTreeSet::new();
        let mut sensitive_keys = BTreeSet::new();
        let mut known_keys = BTreeSet::new();
        for s in registry.sections() {
            #[cfg(feature = "schema")]
            section_infos.insert(s.namespace, *s);
            for m in (s.keys)() {
                let kp = KeyPath::field(s.namespace, m.name);
                if m.sensitive {
                    sensitive_ns.insert(s.namespace);
                    sensitive_keys.insert(kp.clone());
                }
                known_keys.insert(kp.clone());
                metas.insert(kp, *m);
            }
        }

        let defaults_layer = defaults_input(registry)?;
        let defaults = merge::merge(std::slice::from_ref(&defaults_layer), &BTreeSet::new()).table;
        let mut inputs = vec![defaults_layer];
        #[cfg(feature = "watch")]
        let mut bootstrap_watch = false;
        let dirs_clone = match &opts.mode {
            Mode::User(dirs) => Some(dirs.clone()),
            Mode::System(_) => None,
        };
        let (mut files, strict) = match &opts.mode {
            Mode::User(dirs) => {
                let found = user::collect(
                    dirs,
                    registry,
                    &sensitive_ns,
                    &sensitive_keys,
                    &known_keys,
                    &mut warnings,
                );
                #[cfg(feature = "watch")]
                {
                    bootstrap_watch = found.bootstrap.watch;
                }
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
        let mig = migrate::apply_layer_migrations(
            registry,
            &mut inputs,
            trust,
            &sensitive_ns,
            &sensitive_keys,
            &known_keys,
            &mut warnings,
            &mut files,
        )?;
        let resolved = resolve::resolve(
            registry,
            &inputs,
            trust,
            strict,
            &mig.newer_namespaces,
            mig.rejected,
            &sensitive_ns,
            &sensitive_keys,
            &known_keys,
            &metas,
            &mut warnings,
            &mut files,
            #[cfg(feature = "watch")]
            None,
        )?;

        let mut display_keys = BTreeMap::new();
        for k in resolved.merged.provenance.keys() {
            let safe = redact_key_path(k, &sensitive_ns, &sensitive_keys, &known_keys);
            display_keys.insert(k.clone(), safe);
        }
        for k in metas.keys() {
            display_keys.entry(k.clone()).or_insert_with(|| k.clone());
        }

        tracing::info!(
            app = opts.app.as_str(),
            trust = ?trust,
            layers = inputs.len().saturating_sub(1),
            warnings = warnings.len(),
            "config.loaded"
        );
        #[cfg(feature = "watch")]
        let last_valid_inputs = reload::snapshot_valid_inputs(&inputs, &files);
        #[cfg(feature = "watch")]
        let seen_missing_targets: BTreeSet<(Layer, String)> = warnings
            .iter()
            .filter_map(|w| match w {
                ConfigWarning::MissingLayerTarget { layer, name } => Some((*layer, name.clone())),
                _ => None,
            })
            .collect();
        #[cfg(feature = "watch")]
        let user_dirs = match &opts.mode {
            Mode::User(dirs) => Some(dirs.clone()),
            Mode::System(_) => None,
        };
        #[cfg(feature = "watch")]
        let watcher = if trust == Trust::User && bootstrap_watch {
            user_dirs.as_ref().map(|dirs| {
                let debounce_ms = resolved
                    .sections
                    .get(crate::ConfigSection::NAMESPACE)
                    .and_then(|e| e.downcast_ref::<crate::ConfigSection>())
                    .map_or(150_u32, |c| *c.reload_debounce_ms());
                let ops: Box<dyn crate::watch::InotifyOps> = {
                    #[cfg(feature = "fixture-root")]
                    {
                        match opts.watch_fault {
                            Some(fault) => Box::new(crate::watch::FaultInotify::new(fault)),
                            None => Box::new(crate::watch::RealInotify),
                        }
                    }
                    #[cfg(not(feature = "fixture-root"))]
                    {
                        Box::new(crate::watch::RealInotify)
                    }
                };
                crate::watch::Watcher::new(dirs, Duration::from_millis(u64::from(debounce_ms)), ops)
            })
        } else {
            None
        };

        let store = Self {
            app: opts.app,
            trust,
            defaults,
            merged: resolved.merged.table,
            provenance: resolved.merged.provenance,
            rejected: resolved.rejected,
            sections: resolved.sections,
            #[cfg(feature = "schema")]
            section_infos,
            metas,
            sensitive_ns,
            sensitive_keys,
            known_keys,
            display_keys,
            files,
            dirs: dirs_clone,
            registry: registry.clone_internal(),
            #[cfg(feature = "watch")]
            user_dirs,
            #[cfg(feature = "watch")]
            last_valid_inputs,
            #[cfg(feature = "watch")]
            ns_hashes: resolved.ns_hashes,
            #[cfg(feature = "watch")]
            watcher,
            #[cfg(feature = "watch")]
            seen_missing_targets,
        };
        Ok((store, warnings))
    }

    /// The typed value of section `S`.
    ///
    /// # Errors
    /// Returns [`ConfigError::UnknownNamespace`] if `S` was not registered in the [`Registry`].
    ///
    /// # Examples
    /// ```
    /// use ouro_config::{ConfigDirs, ConfigSection, OpenOptions, Registry, Store, app_name};
    /// let d = tempfile::tempdir()?;
    /// let (s, _) = Store::open(&OpenOptions::user(app_name!("doc"), ConfigDirs::under(d.path())), &Registry::builder().build()?)?;
    /// assert!(!*s.get::<ConfigSection>()?.strict());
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

    /// Whether `key`'s value is allowed to be shown unredacted (registered key or under a
    /// registered non-sensitive field, and neither `key` nor any ancestor is `sensitive`).
    fn is_value_visible(&self, key: &KeyPath) -> bool {
        if is_key_sensitive(key, &self.sensitive_keys) {
            return false;
        }
        self.known_keys
            .iter()
            .any(|k| key == k || key.starts_with(k))
    }

    /// Format `item` at `key` according to E228 redaction rules.
    fn format_value(&self, key: &KeyPath, item: &toml_edit::Item, show_sensitive: bool) -> String {
        if self.is_value_visible(key) {
            redact_item_for_display(item)
        } else if show_sensitive {
            display_item(item)
        } else {
            REDACTED.to_owned()
        }
    }

    /// Format a `Contribution` for `key` according to E228 redaction rules.
    fn format_contribution(
        &self,
        key: &KeyPath,
        prov: &Prov,
        show_sensitive: bool,
    ) -> Contribution {
        let contrib = &prov.contribution;
        let safe_source = redact_source(&contrib.source, &self.sensitive_ns, &self.sensitive_keys);
        let value = self.format_value(key, &prov.item, show_sensitive);
        Contribution {
            layer: contrib.layer,
            source: safe_source,
            line: contrib.line,
            col: contrib.col,
            value,
        }
    }

    /// Internal `explain` supporting `--show-sensitive` (OQ-2 Option A: kept `pub(crate)`).
    pub(crate) fn explain_with(
        &self,
        key: &KeyPath,
        show_sensitive: bool,
    ) -> Result<Explanation, ConfigError> {
        let meta = self.metas.get(key).copied();
        let value =
            item_at(&self.merged, key).map(|item| self.format_value(key, item, show_sensitive));
        let rejected = self.rejected.get(key).cloned().unwrap_or_default();
        let mut history: Vec<Contribution> = self
            .provenance
            .get(key)
            .map(|p| {
                p.iter()
                    .map(|p| self.format_contribution(key, p, show_sensitive))
                    .collect()
            })
            .unwrap_or_default();
        if meta.is_none() && value.is_none() && history.is_empty() && rejected.is_empty() {
            return Err(ConfigError::UnknownKey {
                key: redact_key_path(
                    key,
                    &self.sensitive_ns,
                    &self.sensitive_keys,
                    &self.known_keys,
                ),
            });
        }
        let winner = history.pop();
        history.reverse();
        Ok(Explanation {
            key: redact_key_path(
                key,
                &self.sensitive_ns,
                &self.sensitive_keys,
                &self.known_keys,
            ),
            value,
            winner,
            shadowed: history,
            rejected,
            meta,
        })
    }

    /// Effective value of `key`, the winning layer with file and `line:col`, every shadowed
    /// value, refused values and the key's declaration (redacting sensitive and unknown keys).
    ///
    /// # Errors
    /// Returns [`ConfigError::UnknownKey`] if `key` is neither registered nor present in any layer.
    ///
    /// # Examples
    /// ```
    /// use ouro_config::{ConfigDirs, KeyPath, OpenOptions, Registry, Store, app_name};
    /// let d = tempfile::tempdir()?;
    /// let (s, _) = Store::open(&OpenOptions::user(app_name!("doc"), ConfigDirs::under(d.path())), &Registry::builder().build()?)?;
    /// assert_eq!(s.explain(&KeyPath::parse("config.strict")?)?.value.as_deref(), Some("false"));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn explain(&self, key: &KeyPath) -> Result<Explanation, ConfigError> {
        self.explain_with(key, false)
    }

    /// List effective entries in sorted key order, optionally filtered by `prefix` and/or
    /// `changed_only` (semantic comparison against compiled defaults, `A-F2`/`B-F10`), with
    /// sensitive and unregistered values redacted (E228).
    pub fn list<'a, 'p>(
        &'a self,
        prefix: Option<&'p KeyPath>,
        changed_only: bool,
    ) -> impl Iterator<Item = Entry<'a>> + use<'a, 'p> {
        let mut keys: Vec<&'a KeyPath> = self
            .provenance
            .keys()
            .filter(|k| prefix.is_none_or(|p| k.starts_with(p)))
            .collect();
        for meta_key in self.metas.keys() {
            if prefix.is_some_and(|p| !meta_key.starts_with(p)) {
                continue;
            }
            let has_in_prov = self
                .provenance
                .range((Bound::Included(meta_key), Bound::Unbounded))
                .next()
                .is_some_and(|(k, _)| k.starts_with(meta_key));
            if !has_in_prov {
                keys.push(meta_key);
            }
        }
        keys.sort();
        keys.into_iter().filter_map(move |key| {
            let effective = item_at(&self.merged, key);
            let default = item_at(&self.defaults, key);
            let changed = !crate::types::items_semantically_equal(effective, default);
            if changed_only && !changed {
                return None;
            }
            let layer = self
                .provenance
                .get(key)
                .and_then(|p| p.last())
                .map_or(Layer::Defaults, |p| p.contribution.layer);
            let shown_key = self.display_keys.get(key).unwrap_or(key);
            Some(Entry {
                key: shown_key,
                value: effective.map(|item| self.format_value(key, item, false)),
                layer,
                changed,
                meta: self.metas.get(key),
            })
        })
    }

    /// Application name.
    ///
    /// # Examples
    /// ```
    /// use ouro_config::{ConfigDirs, OpenOptions, Registry, Store, app_name};
    /// let d = tempfile::tempdir()?;
    /// let (s, _) = Store::open(&OpenOptions::user(app_name!("doc"), ConfigDirs::under(d.path())), &Registry::builder().build()?)?;
    /// assert_eq!(s.app().as_str(), "doc");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn app(&self) -> AppName {
        self.app
    }

    /// Trust mode.
    ///
    /// # Examples
    /// ```
    /// use ouro_config::{ConfigDirs, OpenOptions, Registry, Store, Trust, app_name};
    /// let d = tempfile::tempdir()?;
    /// let (s, _) = Store::open(&OpenOptions::user(app_name!("doc"), ConfigDirs::under(d.path())), &Registry::builder().build()?)?;
    /// assert_eq!(s.trust(), Trust::User);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn trust(&self) -> Trust {
        self.trust
    }

    /// Loaded User-trust layer files (for `cli::Command::Migrate`).
    pub(crate) fn layer_files(&self) -> &[LayerFile] {
        &self.files
    }

    /// Repair a broken User-trust layer file with the real filesystem; see [`Store::repair_with`].
    ///
    /// # Errors
    /// Returns [`ConfigError::ReadOnlyTrust`] in [`Trust::System`], or [`ConfigError::Fs`] on I/O failure.
    ///
    /// # Examples
    /// ```
    /// use ouro_config::{ConfigDirs, OpenOptions, Registry, RepairOutcome, Store, WritableLayer, app_name};
    /// let d = tempfile::tempdir()?;
    /// let (s, _) = Store::open(&OpenOptions::user(app_name!("doc"), ConfigDirs::under(d.path())), &Registry::builder().build()?)?;
    /// assert_eq!(s.repair(WritableLayer::User, |_| true)?, RepairOutcome::NothingToRepair);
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
    /// CAS. System trust is never repaired ([`ConfigError::ReadOnlyTrust`]), and any file
    /// containing a newer-than-binary namespace fails with [`ConfigError::NewerVersion`] before
    /// `confirm` is invoked.
    ///
    /// # Errors
    /// Returns [`ConfigError::ReadOnlyTrust`], [`ConfigError::NewerVersion`], or [`ConfigError::Fs`] on failure.
    ///
    /// # Examples
    /// ```
    /// use ouro_config::{ConfigDirs, OpenOptions, Registry, RepairOutcome, Store, WritableLayer, app_name, fs::RealFs};
    /// let d = tempfile::tempdir()?;
    /// let (s, _) = Store::open(&OpenOptions::user(app_name!("doc"), ConfigDirs::under(d.path())), &Registry::builder().build()?)?;
    /// assert_eq!(s.repair_with(&RealFs, WritableLayer::User, |_| false)?, RepairOutcome::NothingToRepair);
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

    /// Apply format-preserving edits atomically with the real filesystem; see
    /// [`Store::apply_with`].
    pub fn apply(
        &mut self,
        layer: WritableLayer,
        edits: &[Edit<'_>],
        mode: WriteMode,
        conflict: ConflictPolicy,
    ) -> Result<WriteOutcome, ConfigError> {
        self.apply_with(&RealFs, layer, edits, mode, conflict)
    }

    /// Apply format-preserving edits to `layer` atomically through [`crate::fs`] with
    /// fingerprint CAS concurrency and automatic backups (CORE-003 Slice 3).
    ///
    /// Refuses writes in [`Trust::System`] ([`ConfigError::ReadOnlyTrust`]), when the target
    /// writable directory is unavailable ([`ConfigError::NoWritableDir`]), on symlinked targets,
    /// and on files containing newer-than-binary namespaces ([`ConfigError::NewerVersion`]).
    pub fn apply_with<F: FsOps>(
        &mut self,
        fs: &F,
        layer: WritableLayer,
        edits: &[Edit<'_>],
        mode: WriteMode,
        conflict: ConflictPolicy,
    ) -> Result<WriteOutcome, ConfigError> {
        apply::apply(self, fs, layer, edits, mode, conflict)
    }

    /// Look up the [`SectionInfo`] of a registered namespace (feature `schema`).
    #[cfg(feature = "schema")]
    pub(crate) fn section_info(&self, namespace: &str) -> Option<&SectionInfo> {
        self.section_infos.get(namespace)
    }

    /// Whether `key`'s effective value differs semantically from its compiled default.
    #[cfg(feature = "schema")]
    pub(crate) fn is_key_changed(&self, key: &KeyPath) -> bool {
        let effective = item_at(&self.merged, key);
        let default = item_at(&self.defaults, key);
        !crate::types::items_semantically_equal(effective, default)
    }

    /// Display string of `key`'s compiled default, unconditionally redacted for sensitive keys.
    #[cfg(feature = "schema")]
    pub(crate) fn default_display_value(&self, key: &KeyPath, meta: &KeyMeta) -> String {
        if meta.sensitive || is_key_sensitive(key, &self.sensitive_keys) {
            return REDACTED.to_owned();
        }
        item_at(&self.defaults, key)
            .map(redact_item_for_display)
            .unwrap_or_else(|| meta.default.to_owned())
    }
}
