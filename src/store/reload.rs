//! Selective hot reload, per-namespace subtree hashing, last-known-good retention, and exact
//! changed-key diffing (CORE-003 Slice 4).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use toml_edit::{Item, Table};

use super::layers::{LayerFile, LayerInput, defaults_input, display_item, walk};
use super::merge::{Prov, insert, item_at, namespace_table, relative_to};
use super::{Store, Trust, migrate, resolve, user};
use crate::error::{ConfigError, ConfigWarning};
use crate::key::{KeyMeta, KeyPath, Layer, Reload};
use crate::secret::redact_key_path;
use crate::section::{Erased, Registry, Section};

/// Compute a deterministic 64-bit hash of a namespace's merged TOML subtree.
///
/// Independent of comments, whitespace, and key order so formatting-only edits produce an
/// identical hash and skip re-deserialisation (preserving `Arc::ptr_eq`).
pub(crate) fn namespace_hash(table: &Table) -> u64 {
    let mut leaves = Vec::new();
    walk(
        table,
        &KeyPath::from_segments(Vec::<String>::new()),
        None,
        &mut leaves,
    );
    leaves.sort_by(|a, b| a.key.cmp(&b.key));
    let mut hasher = Sha256::new();
    for leaf in &leaves {
        let key_str = leaf.key.to_string();
        hasher.update((key_str.len() as u64).to_le_bytes());
        hasher.update(key_str.as_bytes());
        hasher.update([item_kind_tag(&leaf.item)]);
        let val = display_item(&leaf.item);
        hasher.update((val.len() as u64).to_le_bytes());
        hasher.update(val.as_bytes());
    }
    let digest = hasher.finalize();
    let mut out = [0_u8; 8];
    if let Some(prefix) = digest.get(..8) {
        out.copy_from_slice(prefix);
    }
    u64::from_le_bytes(out)
}

/// Type discriminant so values with identical text representations (if any) hash distinctly.
fn item_kind_tag(item: &Item) -> u8 {
    match item {
        Item::None => 0,
        Item::Value(v) => match v {
            toml_edit::Value::String(_) => 1,
            toml_edit::Value::Integer(_) => 2,
            toml_edit::Value::Float(_) => 3,
            toml_edit::Value::Boolean(_) => 4,
            toml_edit::Value::Datetime(_) => 5,
            toml_edit::Value::Array(_) => 6,
            toml_edit::Value::InlineTable(_) => 7,
        },
        Item::Table(_) => 8,
        Item::ArrayOfTables(_) => 9,
    }
}

/// Retain the last-known-good `LayerInput` for any file whose fresh read failed to parse
/// (`file.syntax.is_some()`), so a syntax error never wipes out valid values from that layer.
pub(crate) fn substitute_broken_syntax_inputs(
    files: &[LayerFile],
    inputs: &mut Vec<LayerInput>,
    last_valid: &BTreeMap<(Layer, PathBuf), LayerInput>,
) {
    let mut broken_files: Vec<(Layer, PathBuf)> = files
        .iter()
        .filter(|f| f.syntax.is_some())
        .map(|f| (f.layer, f.path.clone()))
        .collect();
    if broken_files.is_empty() {
        return;
    }
    broken_files.sort_by_key(|(layer, _)| *layer);
    for (layer, path) in broken_files {
        if let Some(prev) = last_valid.get(&(layer, path)) {
            let mut restored = prev.clone();
            // Detach file index so repair metadata on the broken `LayerFile` is not mixed with
            // the restored valid leaves.
            restored.file = None;
            // Insert at the layer's precedence position (after lower layers, before higher ones).
            let pos = inputs
                .iter()
                .position(|i| i.layer > layer)
                .unwrap_or(inputs.len());
            inputs.insert(pos, restored);
        }
    }
}

/// Snapshot valid file-backed `LayerInput`s by `(layer, path)` for future syntax-error recovery.
pub(crate) fn snapshot_valid_inputs(
    inputs: &[LayerInput],
    files: &[LayerFile],
) -> BTreeMap<(Layer, PathBuf), LayerInput> {
    let mut out = BTreeMap::new();
    for input in inputs {
        let Some(idx) = input.file else {
            continue;
        };
        let Some(file) = files.get(idx) else {
            continue;
        };
        if file.syntax.is_none() {
            out.insert((file.layer, file.path.clone()), input.clone());
        }
    }
    out
}

/// Restore the previous last-known-good section, hash, merged subtree, and provenance for every
/// namespace in `failed_namespaces` (type mismatch, validation error, or migration failure).
#[allow(clippy::too_many_arguments)]
pub(crate) fn restore_failed_namespaces(
    failed_namespaces: &BTreeSet<&'static str>,
    old_sections: &BTreeMap<&'static str, Erased>,
    old_hashes: &BTreeMap<&'static str, u64>,
    old_merged: &Table,
    old_provenance: &BTreeMap<KeyPath, Vec<Prov>>,
    new_sections: &mut BTreeMap<&'static str, Erased>,
    new_hashes: &mut BTreeMap<&'static str, u64>,
    new_merged: &mut Table,
    new_provenance: &mut BTreeMap<KeyPath, Vec<Prov>>,
) {
    for &ns in failed_namespaces {
        if let Some(prev_sec) = old_sections.get(ns) {
            new_sections.insert(ns, Arc::clone(prev_sec));
        }
        if let Some(&prev_hash) = old_hashes.get(ns) {
            new_hashes.insert(ns, prev_hash);
        }
        let ns_key = KeyPath::from_segments(ns.split('.'));
        // Replace merged subtree for `ns`.
        remove_subtree(new_merged, &ns_key);
        let old_sub = namespace_table(old_merged, ns);
        if !old_sub.is_empty() {
            insert(new_merged, &ns_key, Item::Table(old_sub));
        }
        // Replace provenance entries under `ns`.
        let to_remove: Vec<KeyPath> = new_provenance
            .range((Bound::Included(&ns_key), Bound::Unbounded))
            .take_while(|(k, _)| k.starts_with(&ns_key))
            .map(|(k, _)| k.clone())
            .collect();
        for k in to_remove {
            new_provenance.remove(&k);
        }
        for (k, v) in old_provenance
            .range((Bound::Included(&ns_key), Bound::Unbounded))
            .take_while(|(k, _)| k.starts_with(&ns_key))
        {
            new_provenance.insert(k.clone(), v.clone());
        }
    }
}

/// Remove the entry at `key` from `root`.
fn remove_subtree(root: &mut Table, key: &KeyPath) {
    let Some((last, parents)) = key.segments().split_last() else {
        return;
    };
    let mut table = root;
    for seg in parents {
        let Some(next) = table.get_mut(seg).and_then(Item::as_table_mut) else {
            return;
        };
        table = next;
    }
    table.remove(last);
}

/// Diff `old_merged` vs `new_merged` for each registered namespace; returns `(changed_namespaces,
/// changed_keys, restart_required_keys)` with keys redacted per E228.
///
/// If a namespace's hash differed only due to non-semantic formatting (e.g. `1.0` vs `1.00`),
/// restores the old `Arc<S>` so `Arc::ptr_eq` stays true and omits the namespace from the diff.
#[allow(clippy::too_many_arguments)]
pub(crate) fn diff_changes(
    registry: &Registry,
    old_merged: &Table,
    new_merged: &Table,
    old_sections: &BTreeMap<&'static str, Erased>,
    new_sections: &mut BTreeMap<&'static str, Erased>,
    metas: &BTreeMap<KeyPath, KeyMeta>,
    sensitive_ns: &BTreeSet<&'static str>,
    sensitive_keys: &BTreeSet<KeyPath>,
    known_keys: &BTreeSet<KeyPath>,
) -> (Vec<&'static str>, Vec<KeyPath>, Vec<KeyPath>) {
    let mut changed_ns = Vec::new();
    let mut changed_keys = BTreeSet::new();
    let mut restart_keys = BTreeSet::new();

    for info in registry.sections() {
        let ns = info.namespace;
        let same_arc = old_sections
            .get(ns)
            .zip(new_sections.get(ns))
            .is_some_and(|(a, b)| Arc::ptr_eq(a, b));
        if same_arc {
            continue;
        }
        let mut ns_keys = BTreeSet::new();
        collect_ns_keys(old_merged, ns, &mut ns_keys);
        collect_ns_keys(new_merged, ns, &mut ns_keys);
        for m in (info.keys)() {
            ns_keys.insert(KeyPath::field(ns, m.name));
        }
        let mut any_changed = false;
        for key in ns_keys {
            let old_item = item_at(old_merged, &key);
            let new_item = item_at(new_merged, &key);
            if !crate::types::items_semantically_equal(old_item, new_item) {
                any_changed = true;
                let safe = redact_key_path(&key, sensitive_ns, sensitive_keys, known_keys);
                let is_restart = metas
                    .get(&key)
                    .or_else(|| {
                        // Nested key under a registered field inherits its reload policy.
                        relative_to(&key, ns)
                            .and_then(|rel| rel.segments().first().cloned())
                            .and_then(|field| metas.get(&KeyPath::field(ns, &field)))
                    })
                    .is_some_and(|m| m.reload == Reload::Restart);
                if is_restart {
                    restart_keys.insert(safe.clone());
                }
                changed_keys.insert(safe);
            }
        }
        if any_changed {
            changed_ns.push(ns);
        } else if let Some(prev) = old_sections.get(ns) {
            new_sections.insert(ns, Arc::clone(prev));
        }
    }

    (
        changed_ns,
        changed_keys.into_iter().collect(),
        restart_keys.into_iter().collect(),
    )
}

fn collect_ns_keys(root: &Table, ns: &str, out: &mut BTreeSet<KeyPath>) {
    let sub = namespace_table(root, ns);
    if sub.is_empty() {
        return;
    }
    let prefix = KeyPath::from_segments(ns.split('.'));
    let mut leaves = Vec::new();
    walk(&sub, &prefix, None, &mut leaves);
    for leaf in leaves {
        out.insert(leaf.key);
    }
}

impl Store {
    /// Borrowed inotify file descriptor for integration with an external event loop (for example
    /// `ouro_runtime::Exec::watch_fd`).
    ///
    /// Always `None` in [`Trust::System`], when bootstrap `config.watch = false`, or when inotify
    /// initialisation degraded on `EMFILE`/`ENOSPC`.
    ///
    /// ```
    /// use ouro_config::{ConfigDirs, OpenOptions, Registry, Store};
    /// let tmp = tempfile::tempdir()?;
    /// let opts = OpenOptions::user(ouro_config::app_name!("doc"), ConfigDirs::under(tmp.path()));
    /// let (store, _) = Store::open(&opts, &Registry::builder().build()?)?;
    /// assert!(store.watch_fd().is_some());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[cfg(feature = "watch")]
    #[must_use]
    pub fn watch_fd(&self) -> Option<BorrowedFd<'_>> {
        self.watcher.as_ref().and_then(crate::watch::Watcher::fd)
    }

    /// Non-blocking poll for debounced filesystem changes.
    ///
    /// Drains queued inotify events with a 4 KiB stack buffer; once `config.reload_debounce_ms`
    /// has elapsed since the last event, selectively reloads only changed namespaces (preserving
    /// `Arc::ptr_eq` for untouched sections) and returns `Ok(Some(ChangeSet))`. Always `Ok(None)`
    /// in [`Trust::System`] or when watching is disabled.
    ///
    /// ```
    /// use ouro_config::{ConfigDirs, OpenOptions, Registry, Store};
    /// let tmp = tempfile::tempdir()?;
    /// let opts = OpenOptions::user(ouro_config::app_name!("doc"), ConfigDirs::under(tmp.path()));
    /// let (mut store, _) = Store::open(&opts, &Registry::builder().build()?)?;
    /// assert!(store.poll_changes()?.is_none());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[cfg(feature = "watch")]
    pub fn poll_changes(&mut self) -> Result<Option<crate::ChangeSet>, ConfigError> {
        let Some(watcher) = self.watcher.as_mut() else {
            return Ok(None);
        };
        watcher.drain_events();
        let Some(work) = watcher.take_ready() else {
            return Ok(None);
        };
        self.apply_ready_work(work)
    }

    /// Block via `poll` until debounced changes are ready or `timeout` elapses (zero timers and
    /// zero wakeups while idle). Always `Ok(None)` in [`Trust::System`] or when watching is
    /// disabled/degraded.
    ///
    /// ```
    /// use std::time::Duration;
    /// use ouro_config::{ConfigDirs, OpenOptions, Registry, Store};
    /// let tmp = tempfile::tempdir()?;
    /// let opts = OpenOptions::user(ouro_config::app_name!("doc"), ConfigDirs::under(tmp.path()));
    /// let (mut store, _) = Store::open(&opts, &Registry::builder().build()?)?;
    /// assert!(store.wait_changes(Some(Duration::from_millis(5)))?.is_none());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[cfg(feature = "watch")]
    pub fn wait_changes(
        &mut self,
        timeout: Option<Duration>,
    ) -> Result<Option<crate::ChangeSet>, ConfigError> {
        let deadline = timeout.map(|t| Instant::now() + t);
        loop {
            let work = {
                let Some(watcher) = self.watcher.as_mut() else {
                    return Ok(None);
                };
                watcher.wait_until_ready(deadline)
            };
            let Some(work) = work else {
                return Ok(None);
            };
            if let Some(cs) = self.apply_ready_work(work)? {
                return Ok(Some(cs));
            }
            if let Some(dl) = deadline
                && Instant::now() >= dl
            {
                return Ok(None);
            }
        }
    }

    /// Register an extra file or directory (for example `ouro-theme` theme files) to watch under
    /// `tag`. Changes appear in [`crate::ChangeSet::extra`]. Refused in [`Trust::System`] with
    /// [`ConfigError::ReadOnlyTrust`].
    ///
    /// ```
    /// use ouro_config::{ConfigDirs, OpenOptions, Registry, Store, WatchTag};
    /// let tmp = tempfile::tempdir()?;
    /// let opts = OpenOptions::user(ouro_config::app_name!("doc"), ConfigDirs::under(tmp.path()));
    /// let (mut store, _) = Store::open(&opts, &Registry::builder().build()?)?;
    /// store.watch_extra(&tmp.path().join("theme.toml"), WatchTag::new("theme"))?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[cfg(feature = "watch")]
    pub fn watch_extra(&mut self, path: &Path, tag: crate::WatchTag) -> Result<(), ConfigError> {
        if self.trust == Trust::System {
            return Err(ConfigError::ReadOnlyTrust { trust: self.trust });
        }
        if let Some(watcher) = self.watcher.as_mut() {
            watcher.watch_extra(path, tag);
        }
        Ok(())
    }

    /// Explicitly re-read all User-trust layer files, selectively re-deserialising only changed
    /// namespaces (preserving `Arc::ptr_eq` for untouched sections) and retaining last-known-good
    /// values on invalid edits. Works even when inotify is disabled or degraded (`ENOSPC`/`EMFILE`).
    /// Refused in [`Trust::System`] with [`ConfigError::ReadOnlyTrust`].
    ///
    /// ```
    /// use ouro_config::{ConfigDirs, OpenOptions, Registry, Store};
    /// let tmp = tempfile::tempdir()?;
    /// let opts = OpenOptions::user(ouro_config::app_name!("doc"), ConfigDirs::under(tmp.path()));
    /// let (mut store, _) = Store::open(&opts, &Registry::builder().build()?)?;
    /// assert!(store.reload()?.is_none());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[cfg(feature = "watch")]
    pub fn reload(&mut self) -> Result<Option<crate::ChangeSet>, ConfigError> {
        if self.trust == Trust::System {
            return Err(ConfigError::ReadOnlyTrust { trust: self.trust });
        }
        self.reload_inner(Vec::new())
    }

    #[cfg(feature = "watch")]
    fn apply_ready_work(
        &mut self,
        work: crate::watch::ReadyWork,
    ) -> Result<Option<crate::ChangeSet>, ConfigError> {
        if work.reload_config {
            self.reload_inner(work.extra)
        } else if !work.extra.is_empty() {
            Ok(Some(crate::ChangeSet {
                namespaces: Vec::new(),
                keys: Vec::new(),
                restart_required: Vec::new(),
                extra: work.extra,
                warnings: Vec::new(),
            }))
        } else {
            Ok(None)
        }
    }

    #[cfg(feature = "watch")]
    fn reload_inner(
        &mut self,
        extra: Vec<(crate::WatchTag, PathBuf)>,
    ) -> Result<Option<crate::ChangeSet>, ConfigError> {
        let Some(dirs) = self.user_dirs.as_ref() else {
            return Err(ConfigError::ReadOnlyTrust { trust: self.trust });
        };
        let mut warnings = Vec::new();
        let defaults_layer = defaults_input(&self.registry)?;
        let mut inputs = vec![defaults_layer];
        let found = user::collect(
            dirs,
            &self.registry,
            &self.sensitive_ns,
            &self.sensitive_keys,
            &self.known_keys,
            &mut warnings,
        );
        // `MissingLayerTarget` is warn-once per `(layer, name)` (CORE-003 section 5).
        let current_missing: BTreeSet<(Layer, String)> = warnings
            .iter()
            .filter_map(|w| match w {
                ConfigWarning::MissingLayerTarget { layer, name } => Some((*layer, name.clone())),
                _ => None,
            })
            .collect();
        warnings.retain(|w| match w {
            ConfigWarning::MissingLayerTarget { layer, name } => {
                !self.seen_missing_targets.contains(&(*layer, name.clone()))
            }
            _ => true,
        });
        self.seen_missing_targets = current_missing;
        inputs.extend(found.inputs);
        let mut files = found.files;
        let strict = found.bootstrap.strict;

        // Retain last-known-good leaves for any layer file that failed to parse (syntax error).
        substitute_broken_syntax_inputs(&files, &mut inputs, &self.last_valid_inputs);

        let mig = migrate::apply_layer_migrations(
            &self.registry,
            &mut inputs,
            self.trust,
            &self.sensitive_ns,
            &self.sensitive_keys,
            &self.known_keys,
            &mut warnings,
            &mut files,
        )?;
        let mut resolved = resolve::resolve(
            &self.registry,
            &inputs,
            self.trust,
            strict,
            &mig.newer_namespaces,
            mig.rejected,
            &self.sensitive_ns,
            &self.sensitive_keys,
            &self.known_keys,
            &self.metas,
            &mut warnings,
            &mut files,
            Some((&self.ns_hashes, &self.sections)),
        )?;

        // Also treat any namespace whose migration failed during this reload as failed so
        // last-known-good state is retained.
        for w in &warnings {
            if let ConfigWarning::MigrationFailed { namespace, .. } = w {
                resolved.failed_namespaces.insert(*namespace);
            }
        }

        // Restore last-known-good sections/hashes/subtrees/provenance for failed namespaces.
        if !resolved.failed_namespaces.is_empty() {
            restore_failed_namespaces(
                &resolved.failed_namespaces,
                &self.sections,
                &self.ns_hashes,
                &self.merged,
                &self.provenance,
                &mut resolved.sections,
                &mut resolved.ns_hashes,
                &mut resolved.merged.table,
                &mut resolved.merged.provenance,
            );
        }

        let (namespaces, keys, restart_required) = diff_changes(
            &self.registry,
            &self.merged,
            &resolved.merged.table,
            &self.sections,
            &mut resolved.sections,
            &self.metas,
            &self.sensitive_ns,
            &self.sensitive_keys,
            &self.known_keys,
        );

        // Update snapshot of valid file inputs: retain prior snapshots only for files that are
        // currently broken (syntax error), then record every file that parsed cleanly this reload.
        // Deleted files are dropped so recreating a deleted file with a syntax error cannot
        // resurrect its pre-deletion values.
        let broken_keys: BTreeSet<(Layer, PathBuf)> = files
            .iter()
            .filter(|f| f.syntax.is_some())
            .map(|f| (f.layer, f.path.clone()))
            .collect();
        self.last_valid_inputs
            .retain(|k, _| broken_keys.contains(k));
        for (k, v) in snapshot_valid_inputs(&inputs, &files) {
            self.last_valid_inputs.insert(k, v);
        }

        // Refresh display_keys for any new provenance keys.
        let mut display_keys = BTreeMap::new();
        for k in resolved.merged.provenance.keys() {
            let safe = redact_key_path(
                k,
                &self.sensitive_ns,
                &self.sensitive_keys,
                &self.known_keys,
            );
            display_keys.insert(k.clone(), safe);
        }
        for k in self.metas.keys() {
            display_keys.entry(k.clone()).or_insert_with(|| k.clone());
        }

        self.merged = resolved.merged.table;
        self.provenance = resolved.merged.provenance;
        self.rejected = resolved.rejected;
        self.sections = resolved.sections;
        self.ns_hashes = resolved.ns_hashes;
        self.display_keys = display_keys;
        self.files = files;

        // Hot-reload `config.reload_debounce_ms` if it changed.
        if let Some(watcher) = self.watcher.as_mut()
            && let Some(cfg) = self
                .sections
                .get(crate::ConfigSection::NAMESPACE)
                .and_then(|e| e.downcast_ref::<crate::ConfigSection>())
        {
            watcher.set_debounce(Duration::from_millis(u64::from(*cfg.reload_debounce_ms())));
        }

        let cs = crate::ChangeSet {
            namespaces,
            keys,
            restart_required,
            extra,
            warnings,
        };
        if cs.is_empty() {
            Ok(None)
        } else {
            tracing::info!(
                app = self.app.as_str(),
                namespaces = cs.namespaces.len(),
                changed_keys = cs.keys.len(),
                extra = cs.extra.len(),
                warnings = cs.warnings.len(),
                "config.reloaded"
            );
            Ok(Some(cs))
        }
    }
}
