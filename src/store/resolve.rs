//! Typed resolution: unknown keys, then deserialise and validate every namespace, refusing the
//! offending values one by one (User trust) or failing closed (System trust).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use toml_edit::Table;

use super::Trust;
use super::layers::{LayerFile, LayerInput, Leaf, Refused, walk};
use super::merge::{Merged, insert, item_at, merge, namespace_table, relative_to};
use crate::DevBacktrace;
use crate::error::{ConfigError, ConfigWarning, FieldError};
use crate::key::{KeyPath, Rejected, Source};
use crate::migration::apply_migrations_with_moves;
use crate::section::{Erased, LoadError, Registry, SectionInfo};

/// Result of [`resolve`].
pub(crate) struct Resolved {
    pub(crate) merged: Merged,
    pub(crate) sections: BTreeMap<&'static str, Erased>,
    pub(crate) rejected: BTreeMap<KeyPath, Vec<Rejected>>,
    pub(crate) read_only_namespaces: BTreeSet<&'static str>,
}

/// Why a value is refused.
enum Kind {
    Unknown,
    Deserialize(String),
    Invalid(FieldError),
}

impl Kind {
    /// The kind of refusal, without the value (for logs, review B-m8).
    fn name(&self) -> &'static str {
        match self {
            Self::Unknown => "unknown_key",
            Self::Deserialize(_) => "wrong_type",
            Self::Invalid(error) => match error.kind {
                crate::error::FieldErrorKind::OutOfRange { .. } => "out_of_range",
                crate::error::FieldErrorKind::InvalidFormat { .. } => "invalid_format",
                crate::error::FieldErrorKind::Custom(_) => "check_failed",
            },
        }
    }
}

/// Mutable state of one resolution.
struct Ctx<'a> {
    registry: &'a Registry,
    inputs: &'a [LayerInput],
    trust: Trust,
    warnings: &'a mut Vec<ConfigWarning>,
    files: &'a mut [LayerFile],
    rejected: BTreeMap<KeyPath, Vec<Rejected>>,
    excluded: BTreeSet<(usize, KeyPath)>,
}

/// Whether `key` is a `sensitive` registered key or lies beneath one.
fn is_sensitive(registry: &Registry, key: &KeyPath) -> bool {
    registry.sections().iter().any(|section| {
        relative_to(key, section.namespace)
            .and_then(|rel| rel.segments().first().cloned())
            .is_some_and(|field| {
                (section.keys)()
                    .iter()
                    .any(|m| m.name == field && m.sensitive)
            })
    })
}

/// Replace any value-quoting error text with a redacted description for `sensitive` keys
/// (CORE-003 acceptance 9, closing review B-m8).
fn redact_refusal(kind: Kind, reason: String) -> (Kind, String) {
    match kind {
        Kind::Unknown => (Kind::Unknown, reason),
        Kind::Deserialize(_) => {
            let msg = format!("invalid value for sensitive key ({})", crate::REDACTED);
            (Kind::Deserialize(msg.clone()), msg)
        }
        Kind::Invalid(mut error) => {
            let new_kind = match error.kind {
                crate::error::FieldErrorKind::OutOfRange { expected, .. } => {
                    crate::error::FieldErrorKind::OutOfRange {
                        got: crate::REDACTED.to_owned(),
                        expected,
                    }
                }
                crate::error::FieldErrorKind::InvalidFormat { expected } => {
                    crate::error::FieldErrorKind::InvalidFormat { expected }
                }
                crate::error::FieldErrorKind::Custom(_) => crate::error::FieldErrorKind::Custom(
                    format!("validation failed for sensitive key ({})", crate::REDACTED),
                ),
            };
            let msg = new_kind.to_string();
            error.kind = new_kind;
            (Kind::Invalid(error), msg)
        }
    }
}

impl Ctx<'_> {
    /// Refuse the value of `key` from input `index`: an error in System trust (and for invalid
    /// compiled defaults), otherwise a warning, a repair note and an exclusion.
    fn refuse(
        &mut self,
        index: usize,
        key: &KeyPath,
        reason: String,
        kind: Kind,
        override_pos: Option<(Option<u32>, Option<u32>)>,
    ) -> Result<(), ConfigError> {
        let (kind, reason) = if is_sensitive(self.registry, key) {
            redact_refusal(kind, reason)
        } else {
            (kind, reason)
        };
        let input = self
            .inputs
            .get(index)
            .ok_or_else(|| defaults_bug(key, &reason))?;
        let leaf = input.leaves.iter().find(|l| &l.key == key);
        let (line, col) = match (leaf, override_pos) {
            (Some(l), _) => (l.line, l.col),
            (None, Some((line, col))) => (line, col),
            (None, None) => (None, None),
        };
        if self.trust == Trust::System || input.source == Source::Defaults {
            let mut location = input.location(leaf);
            if leaf.is_none() {
                location.line = line;
                location.col = col;
            }
            return Err(match kind {
                Kind::Unknown => ConfigError::StrictUnknownKey {
                    key: key.clone(),
                    location,
                },
                Kind::Deserialize(message) => ConfigError::Deserialize {
                    key: key.clone(),
                    location,
                    message,
                    backtrace: DevBacktrace::capture(),
                },
                Kind::Invalid(error) => ConfigError::Validation {
                    error: Box::new(error),
                    location,
                    backtrace: DevBacktrace::capture(),
                },
            });
        }
        // The reason quotes the refused value, which may be a secret typed into the wrong
        // key: the log names the kind of refusal only (review B-m8).
        tracing::warn!(layer = %input.layer, source = %input.source, key = %key, kind = kind.name(), "config.value_refused");
        let warning = match &input.source {
            Source::File(path) => ConfigWarning::Broken {
                layer: input.layer,
                path: path.clone(),
                line,
                col,
                key: Some(key.clone()),
                reason: reason.clone(),
            },
            Source::Env(name) => ConfigWarning::IgnoredOverride {
                name: name.clone(),
                reason: reason.clone(),
            },
            Source::Override | Source::Defaults => ConfigWarning::IgnoredOverride {
                name: key.to_string(),
                reason: reason.clone(),
            },
        };
        self.warnings.push(warning);
        if let Some(file) = input.file.and_then(|i| self.files.get_mut(i)) {
            file.invalid.push(Refused {
                key: key.clone(),
                lines: leaf.and_then(|l| l.lines),
                reason: reason.clone(),
            });
        }
        if let Some(leaf) = leaf {
            self.rejected
                .entry(key.clone())
                .or_default()
                .push(Rejected {
                    contribution: input.contribution(leaf),
                    reason,
                });
        }
        let mut excluded_any = false;
        for l in &input.leaves {
            if &l.key == key || l.key.starts_with(key) {
                self.excluded.insert((index, l.key.clone()));
                excluded_any = true;
            }
        }
        if !excluded_any {
            self.excluded.insert((index, key.clone()));
        }
        Ok(())
    }
}

/// Error for compiled defaults that do not deserialise or validate (a `section!` bug).
fn defaults_bug(key: &KeyPath, reason: &str) -> ConfigError {
    ConfigError::Defaults {
        namespace: "<registry>",
        message: format!("{key}: {reason}"),
    }
}

/// Resolve `inputs` (index 0 = defaults) against `registry`.
pub(crate) fn resolve(
    registry: &Registry,
    inputs: &mut [LayerInput],
    trust: Trust,
    strict: bool,
    warnings: &mut Vec<ConfigWarning>,
    files: &mut [LayerFile],
) -> Result<Resolved, ConfigError> {
    let mut read_only_namespaces = BTreeSet::new();
    let mut migrated = BTreeSet::new();
    prepare_versions(
        registry,
        inputs,
        trust,
        warnings,
        &mut read_only_namespaces,
        &mut migrated,
    )?;
    let mut ctx = Ctx {
        registry,
        inputs,
        trust,
        warnings,
        files,
        rejected: BTreeMap::new(),
        excluded: BTreeSet::new(),
    };
    check_unknown(registry, &mut ctx, strict)?;
    loop {
        let merged = merge(ctx.inputs, &ctx.excluded);
        let mut sections = BTreeMap::new();
        let mut refused_any = false;
        for info in registry.sections() {
            let table = namespace_table(&merged.table, info.namespace);
            match (info.load)(&table) {
                Ok(value) => {
                    sections.insert(info.namespace, value);
                }
                Err(LoadError::Invalid(errors)) => {
                    for error in errors {
                        let blamed = invalid_culprits(&merged, &error.key);
                        if blamed.is_empty() {
                            return Err(ConfigError::Defaults {
                                namespace: info.namespace,
                                message: error.to_string(),
                            });
                        }
                        let reason = error.kind.to_string();
                        for (input, key) in blamed {
                            let kind = Kind::Invalid(error.clone());
                            ctx.refuse(input, &key, reason.clone(), kind, None)?;
                        }
                    }
                    refused_any = true;
                    break;
                }
                Err(LoadError::Deserialize(message)) => {
                    if let Some((input, key, reason, pos)) =
                        relocate_via_file_view(info, ctx.inputs, &ctx.excluded, &migrated, &merged)
                    {
                        ctx.refuse(
                            input,
                            &key,
                            reason.clone(),
                            Kind::Deserialize(reason),
                            Some(pos),
                        )?;
                    } else {
                        for (input, key, reason) in culprits(info, &merged, &message)? {
                            ctx.refuse(
                                input,
                                &key,
                                reason.clone(),
                                Kind::Deserialize(reason),
                                None,
                            )?;
                        }
                    }
                    refused_any = true;
                    break;
                }
            }
        }
        if !refused_any {
            return Ok(Resolved {
                merged,
                sections,
                rejected: ctx.rejected,
                read_only_namespaces,
            });
        }
    }
}

/// Extract a file path (or source label) for version warnings.
fn source_path(source: &Source) -> PathBuf {
    match source {
        Source::File(path) => path.clone(),
        other => PathBuf::from(other.to_string()),
    }
}

/// Apply per-layer declarative migrations (`version < S::VERSION`) and detect newer-than-binary
/// namespaces (`version > S::VERSION`) in memory without touching disk.
fn prepare_versions(
    registry: &Registry,
    inputs: &mut [LayerInput],
    trust: Trust,
    warnings: &mut Vec<ConfigWarning>,
    read_only_namespaces: &mut BTreeSet<&'static str>,
    migrated: &mut BTreeSet<(usize, &'static str)>,
) -> Result<(), ConfigError> {
    for (index, input) in inputs.iter_mut().enumerate().skip(1) {
        for info in registry.sections() {
            let version_key = KeyPath::field(info.namespace, "version");
            let Some(pos) = input.leaves.iter().position(|l| l.key == version_key) else {
                continue;
            };
            let version_leaf = input.leaves.remove(pos);
            let parsed_version = version_leaf
                .item
                .as_integer()
                .and_then(|n| u32::try_from(n).ok())
                .filter(|&n| n >= 1);
            let Some(found) = parsed_version else {
                let message = "expected positive integer schema version".to_owned();
                if trust == Trust::System {
                    return Err(ConfigError::Deserialize {
                        key: version_key,
                        location: input.location(Some(&version_leaf)),
                        message,
                        backtrace: DevBacktrace::capture(),
                    });
                }
                tracing::warn!(
                    layer = %input.layer,
                    source = %input.source,
                    key = %version_key,
                    kind = "invalid_version",
                    "config.value_refused"
                );
                warnings.push(ConfigWarning::Broken {
                    layer: input.layer,
                    path: source_path(&input.source),
                    line: version_leaf.line,
                    col: version_leaf.col,
                    key: Some(version_key),
                    reason: message,
                });
                continue;
            };

            if found == info.version {
                continue;
            }
            if found > info.version {
                read_only_namespaces.insert(info.namespace);
                tracing::warn!(
                    layer = %input.layer,
                    namespace = info.namespace,
                    found,
                    supported = info.version,
                    "config.newer_version"
                );
                warnings.push(ConfigWarning::NewerVersion {
                    layer: input.layer,
                    path: source_path(&input.source),
                    namespace: info.namespace,
                    found,
                    supported: info.version,
                });
                continue;
            }

            // `found < info.version`: migrate this layer's namespace table in memory.
            let mut ns_table = Table::new();
            for leaf in &input.leaves {
                if let Some(rel) = relative_to(&leaf.key, info.namespace) {
                    insert(&mut ns_table, &rel, leaf.item.clone());
                }
            }
            match apply_migrations_with_moves(
                &mut ns_table,
                found,
                info.version,
                (info.migrations)(),
            ) {
                Ok(moved) => {
                    tracing::info!(
                        layer = %input.layer,
                        namespace = info.namespace,
                        from = found,
                        to = info.version,
                        "config.migrated"
                    );
                    input
                        .leaves
                        .retain(|l| relative_to(&l.key, info.namespace).is_none());
                    let ns_prefix = KeyPath::from_segments(info.namespace.split('.'));
                    walk(&ns_table, &ns_prefix, None, &mut input.leaves);
                    for entry in moved {
                        let mut segs: Vec<String> = Vec::new();
                        if !entry.to_namespace.is_empty() {
                            segs.extend(entry.to_namespace.split('.').map(str::to_owned));
                        }
                        segs.extend(entry.to.split('.').map(str::to_owned));
                        let target_key = KeyPath::from_segments(segs);
                        if let Some(sub) = entry.item.as_table_like() {
                            walk(sub, &target_key, None, &mut input.leaves);
                        } else {
                            input.leaves.push(Leaf {
                                key: target_key,
                                item: entry.item,
                                line: version_leaf.line,
                                col: version_leaf.col,
                                lines: None,
                            });
                        }
                    }
                    migrated.insert((index, info.namespace));
                }
                Err(err) => {
                    tracing::error!(
                        layer = %input.layer,
                        namespace = info.namespace,
                        from = found,
                        to = info.version,
                        error = %err,
                        "config.migration_failed"
                    );
                    if trust == Trust::System {
                        return Err(ConfigError::Migration {
                            namespace: info.namespace,
                            from: found,
                            to: info.version,
                            location: input.location(Some(&version_leaf)),
                            source: Box::new(err),
                            backtrace: DevBacktrace::capture(),
                        });
                    }
                    // User trust: drop this namespace from this layer so lower layers apply.
                    input
                        .leaves
                        .retain(|l| relative_to(&l.key, info.namespace).is_none());
                    warnings.push(ConfigWarning::MigrationFailed {
                        layer: input.layer,
                        path: source_path(&input.source),
                        namespace: info.namespace,
                        from: found,
                        to: info.version,
                        reason: err.to_string(),
                    });
                }
            }
        }
    }
    Ok(())
}

/// The `(input, leaf)` pairs to refuse for a validation error on `key`.
///
/// A leaf key is blamed on its winning input. A table-typed field (`check =` on a map) has no
/// provenance of its own: the error is attributed to the highest input that contributes any
/// leaf below it, and every leaf it won is refused, so the lower layers' table applies (review
/// M3). Empty when only the compiled defaults contribute: their own `check` fails.
fn invalid_culprits(merged: &Merged, key: &KeyPath) -> Vec<(usize, KeyPath)> {
    if let Some(winner) = merged.provenance.get(key).and_then(|p| p.last()) {
        return vec![(winner.input, key.clone())];
    }
    let below: Vec<(usize, &KeyPath)> = merged
        .provenance
        .iter()
        .filter(|(leaf, _)| leaf.starts_with(key))
        .filter_map(|(leaf, provs)| provs.last().map(|p| (p.input, leaf)))
        .collect();
    let Some(top) = below.iter().map(|(input, _)| *input).max() else {
        return Vec::new();
    };
    if top == 0 {
        return Vec::new();
    }
    below
        .into_iter()
        .filter(|(input, _)| *input == top)
        .map(|(input, leaf)| (input, leaf.clone()))
        .collect()
}

/// Locate a deserialisation error using `Section::FileView` over each contributing file layer
/// (highest layer first, CORE-003 section 1 step 4).
///
/// Only runs on file layers that have not yet had any keys excluded in `info.namespace` so
/// subsequent bad keys in a partially-excluded file fall through to `culprits()`.
#[expect(
    clippy::type_complexity,
    reason = "internal tuple carrying layer index, key, reason and optional line/col"
)]
fn relocate_via_file_view(
    info: &SectionInfo,
    inputs: &[LayerInput],
    excluded: &BTreeSet<(usize, KeyPath)>,
    migrated: &BTreeSet<(usize, &'static str)>,
    merged: &Merged,
) -> Option<(usize, KeyPath, String, (Option<u32>, Option<u32>))> {
    let mut contributing: Vec<usize> = merged
        .provenance
        .iter()
        .filter(|(k, _)| relative_to(k, info.namespace).is_some())
        .filter_map(|(_, provs)| provs.last().map(|p| p.input))
        .filter(|&idx| idx > 0)
        .collect();
    contributing.sort_unstable();
    contributing.dedup();
    for index in contributing.into_iter().rev() {
        if migrated.contains(&(index, info.namespace)) {
            continue;
        }
        let input = inputs.get(index)?;
        let Some(raw) = &input.raw else {
            continue;
        };
        let has_excluded = excluded
            .iter()
            .any(|(i, k)| *i == index && relative_to(k, info.namespace).is_some());
        if has_excluded {
            continue;
        }
        let Ok(doc) = toml_edit::Document::parse(raw.clone()) else {
            continue;
        };
        if let Some(located) = (info.relocate)(doc) {
            let key = located
                .key
                .unwrap_or_else(|| KeyPath::from_segments(info.namespace.split('.')));
            // Make sure excluding `key` will exclude at least one currently active leaf in this
            // input; otherwise fall back to `culprits()` so the resolution loop always progresses.
            let will_exclude = input.leaves.iter().any(|l| {
                !excluded.contains(&(index, l.key.clone()))
                    && (l.key == key || l.key.starts_with(&key))
            });
            if will_exclude {
                tracing::debug!(
                    layer = %input.layer,
                    key = %key,
                    line = ?located.line,
                    col = ?located.col,
                    "config.relocate_error"
                );
                return Some((index, key, located.message, (located.line, located.col)));
            }
        }
    }
    None
}

/// The winning non-default values of `info`'s namespace that fail to load on top of the
/// defaults alone. When no single value is to blame, every winning value is refused.
fn culprits(
    info: &SectionInfo,
    merged: &Merged,
    message: &str,
) -> Result<Vec<(usize, KeyPath, String)>, ConfigError> {
    let defaults = (info.defaults)()?;
    let mut candidates = Vec::new();
    for (key, provs) in &merged.provenance {
        let (Some(rel), Some(winner)) = (relative_to(key, info.namespace), provs.last()) else {
            continue;
        };
        if winner.input == 0 {
            continue;
        }
        if let Some(item) = item_at(&merged.table, key) {
            candidates.push((winner.input, key.clone(), rel, item.clone()));
        }
    }
    if candidates.is_empty() {
        return Err(ConfigError::Defaults {
            namespace: info.namespace,
            message: message.to_owned(),
        });
    }
    let mut found = Vec::new();
    for (input, key, rel, item) in &candidates {
        let mut table = defaults.clone();
        insert(&mut table, rel, item.clone());
        let reason = match (info.load)(&table) {
            Ok(_) => continue,
            Err(LoadError::Deserialize(m)) => m,
            Err(LoadError::Invalid(errors)) => errors
                .first()
                .map_or_else(|| message.to_owned(), |e| e.kind.to_string()),
        };
        found.push((*input, key.clone(), reason));
    }
    if found.is_empty() {
        let reason = format!("invalid in combination: {message}");
        found = candidates
            .into_iter()
            .map(|(input, key, _, _)| (input, key, reason.clone()))
            .collect();
    }
    Ok(found)
}

/// Warn about (or, with `config.strict`, refuse) keys no registered section declares.
fn check_unknown(registry: &Registry, ctx: &mut Ctx<'_>, strict: bool) -> Result<(), ConfigError> {
    let all: Vec<String> = registry
        .sections()
        .iter()
        .flat_map(|s| {
            (s.keys)()
                .iter()
                .map(move |m| format!("{}.{}", s.namespace, m.name))
        })
        .collect();
    for (index, input) in ctx.inputs.iter().enumerate().skip(1) {
        for leaf in &input.leaves {
            if is_known(registry, &leaf.key) {
                continue;
            }
            if strict {
                ctx.refuse(
                    index,
                    &leaf.key,
                    "unknown key (config.strict)".to_owned(),
                    Kind::Unknown,
                    None,
                )?;
                continue;
            }
            let suggestion = suggest(&leaf.key.to_string(), &all);
            tracing::warn!(layer = %input.layer, source = %input.source, key = %leaf.key, suggestion = ?suggestion, "config.unknown_key");
            ctx.warnings.push(ConfigWarning::UnknownKey {
                layer: input.layer,
                source: input.source.to_string(),
                key: leaf.key.clone(),
                suggestion,
            });
        }
    }
    Ok(())
}

/// Whether `key` is a registered field or lies below one.
fn is_known(registry: &Registry, key: &KeyPath) -> bool {
    registry.sections().iter().any(|section| {
        relative_to(key, section.namespace)
            .and_then(|rel| rel.segments().first().cloned())
            .is_some_and(|field| (section.keys)().iter().any(|m| m.name == field))
    })
}

/// The registered key closest to `key` by edit distance, if within 2 edits.
fn suggest(key: &str, all: &[String]) -> Option<String> {
    all.iter()
        .map(|candidate| (edit_distance(key, candidate), candidate))
        .filter(|(d, _)| *d <= 2)
        .min_by_key(|(d, _)| *d)
        .map(|(_, c)| c.clone())
}

/// Levenshtein distance over characters.
fn edit_distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut current = Vec::with_capacity(b.len() + 1);
        current.push(i + 1);
        for (j, cb) in b.iter().enumerate() {
            let substitute = previous
                .get(j)
                .map_or(usize::MAX, |p| p + usize::from(ca != *cb));
            let delete = previous.get(j + 1).map_or(usize::MAX, |p| p + 1);
            let insert = current.get(j).map_or(usize::MAX, |p| p + 1);
            current.push(substitute.min(delete).min(insert));
        }
        previous = current;
    }
    previous.last().copied().unwrap_or_default()
}
