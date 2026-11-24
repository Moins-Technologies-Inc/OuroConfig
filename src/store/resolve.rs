//! Typed resolution: unknown keys, then deserialise and validate every namespace, refusing the
//! offending values one by one (User trust) or failing closed (System trust).

use std::collections::{BTreeMap, BTreeSet};

use super::Trust;
use super::layers::{LayerFile, LayerInput, Refused};
use super::merge::{Merged, insert, item_at, merge, namespace_table, relative_to};
use super::version::prepare_versions;
use crate::DevBacktrace;
use crate::error::{ConfigError, ConfigWarning, FieldError};
use crate::key::{KeyPath, Rejected, Source};
use crate::secret::{
    INVALID_SECRET_REF_MSG, redact_deserialize_reason, redact_field_error_kind, redact_key_path,
    registry_may_show_key,
};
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

/// Replace any value-quoting error text with a redacted description for `sensitive` keys
/// (CORE-003 acceptance 9, invariant I1, closing review B-m8).
fn redact_refusal(kind: Kind, reason: String) -> (Kind, String) {
    match kind {
        Kind::Unknown => (Kind::Unknown, reason),
        Kind::Deserialize(_) => {
            let msg = redact_deserialize_reason();
            (Kind::Deserialize(msg.clone()), msg)
        }
        Kind::Invalid(mut error) => {
            let new_kind = redact_field_error_kind(error.kind);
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
        let reported_key = redact_key_path(self.registry, key);
        let must_redact =
            !registry_may_show_key(self.registry, key) || reason.contains(INVALID_SECRET_REF_MSG);
        let (kind, reason) = if must_redact {
            redact_refusal(kind, reason)
        } else {
            (kind, reason)
        };
        let input = self
            .inputs
            .get(index)
            .ok_or_else(|| defaults_bug(&reported_key, &reason))?;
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
                    key: reported_key,
                    location,
                },
                Kind::Deserialize(message) => ConfigError::Deserialize {
                    key: reported_key,
                    location,
                    message,
                    backtrace: DevBacktrace::capture(),
                },
                Kind::Invalid(mut error) => {
                    error.key = redact_key_path(self.registry, &error.key);
                    ConfigError::Validation {
                        error: Box::new(error),
                        location,
                        backtrace: DevBacktrace::capture(),
                    }
                }
            });
        }
        // The reason quotes the refused value, which may be a secret typed into the wrong
        // key: the log names the kind of refusal only (review B-m8, invariant I1(d)).
        tracing::warn!(layer = %input.layer, source = %input.source, key = %reported_key, kind = kind.name(), "config.value_refused");
        let warning = match &input.source {
            Source::File(path) => ConfigWarning::Broken {
                layer: input.layer,
                path: path.clone(),
                line,
                col,
                key: Some(reported_key.clone()),
                reason: reason.clone(),
            },
            Source::Env(name) => ConfigWarning::IgnoredOverride {
                name: name.clone(),
                reason: reason.clone(),
            },
            Source::Override | Source::Defaults => ConfigWarning::IgnoredOverride {
                name: reported_key.to_string(),
                reason: reason.clone(),
            },
        };
        self.warnings.push(warning);
        if let Some(file) = input.file.and_then(|i| self.files.get_mut(i)) {
            file.invalid.push(Refused {
                key: reported_key.clone(),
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
    let mut newer_layer_namespaces = BTreeSet::new();
    let mut migrated = BTreeSet::new();
    let mut rejected = BTreeMap::new();
    prepare_versions(
        registry,
        inputs,
        trust,
        warnings,
        files,
        &mut rejected,
        &mut read_only_namespaces,
        &mut newer_layer_namespaces,
        &mut migrated,
    )?;
    let mut ctx = Ctx {
        registry,
        inputs,
        trust,
        warnings,
        files,
        rejected,
        excluded: BTreeSet::new(),
    };
    check_unknown(registry, &mut ctx, strict, &newer_layer_namespaces)?;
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
                            let message = if !registry_may_show_key(ctx.registry, &error.key) {
                                let redacted = FieldError {
                                    key: redact_key_path(ctx.registry, &error.key),
                                    kind: redact_field_error_kind(error.kind),
                                };
                                redacted.to_string()
                            } else {
                                error.to_string()
                            };
                            return Err(ConfigError::Defaults {
                                namespace: info.namespace,
                                message,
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
                    if let Some((input, key, reason, pos)) = relocate_via_file_view(
                        ctx.registry,
                        info,
                        ctx.inputs,
                        &ctx.excluded,
                        &migrated,
                        &merged,
                    ) {
                        ctx.refuse(
                            input,
                            &key,
                            reason.clone(),
                            Kind::Deserialize(reason),
                            Some(pos),
                        )?;
                    } else {
                        for (input, key, reason) in culprits(ctx.registry, info, &merged, &message)?
                        {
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
        .range(key..)
        .take_while(|(leaf, _)| leaf.starts_with(key))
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
    registry: &Registry,
    info: &SectionInfo,
    inputs: &[LayerInput],
    excluded: &BTreeSet<(usize, KeyPath)>,
    migrated: &BTreeSet<(usize, &'static str)>,
    merged: &Merged,
) -> Option<(usize, KeyPath, String, (Option<u32>, Option<u32>))> {
    let ns_key = KeyPath::from_segments(info.namespace.split('.'));
    let mut contributing: Vec<usize> = merged
        .provenance
        .range(&ns_key..)
        .take_while(|(k, _)| k.starts_with(&ns_key))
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
        let doc = match toml_edit::Document::parse(raw.clone()) {
            Ok(doc) => doc,
            Err(err) => {
                tracing::warn!(
                    layer = %input.layer,
                    namespace = info.namespace,
                    span = ?err.span(),
                    "config.relocate_reparse_failed"
                );
                continue;
            }
        };
        if let Some(located) = (info.relocate)(doc) {
            let key = located
                .key
                .clone()
                .unwrap_or_else(|| KeyPath::from_segments(info.namespace.split('.')));
            // Make sure excluding `key` will exclude at least one currently active leaf in this
            // input; otherwise fall back to `culprits()` so the resolution loop always progresses.
            let will_exclude = input.leaves.iter().any(|l| {
                !excluded.contains(&(index, l.key.clone()))
                    && (l.key == key || l.key.starts_with(&key))
            });
            if will_exclude {
                let safe_key = redact_key_path(registry, &key);
                tracing::debug!(
                    layer = %input.layer,
                    key = %safe_key,
                    line = ?located.line,
                    col = ?located.col,
                    "config.relocate_error"
                );
                return Some((
                    index,
                    key,
                    located.message().to_owned(),
                    (located.line, located.col),
                ));
            }
        }
    }
    None
}

/// The winning non-default values of `info`'s namespace that fail to load on top of the
/// defaults alone. When no single value is to blame, every winning value is refused.
fn culprits(
    registry: &Registry,
    info: &SectionInfo,
    merged: &Merged,
    message: &str,
) -> Result<Vec<(usize, KeyPath, String)>, ConfigError> {
    let defaults = (info.defaults)()?;
    let ns_key = KeyPath::from_segments(info.namespace.split('.'));
    let mut candidates = Vec::new();
    for (key, provs) in merged
        .provenance
        .range(&ns_key..)
        .take_while(|(k, _)| k.starts_with(&ns_key))
    {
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
        let ns_key = KeyPath::from_segments(info.namespace.split('.'));
        let safe_message = if !registry_may_show_key(registry, &ns_key) {
            redact_deserialize_reason()
        } else {
            message.to_owned()
        };
        return Err(ConfigError::Defaults {
            namespace: info.namespace,
            message: safe_message,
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
///
/// Keys inside a newer-than-binary namespace are exempt from `config.strict` refusal ONLY for
/// the specific layer whose file carried `version > S::VERSION` (CORE-003 acceptance 6,
/// invariant I2, B2-F8).
fn check_unknown(
    registry: &Registry,
    ctx: &mut Ctx<'_>,
    strict: bool,
    newer_layer_namespaces: &BTreeSet<(usize, &'static str)>,
) -> Result<(), ConfigError> {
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
            if is_known(registry, &leaf.key, &leaf.item) {
                continue;
            }
            let in_newer_namespace = newer_layer_namespaces
                .iter()
                .any(|&(layer_idx, ns)| layer_idx == index && relative_to(&leaf.key, ns).is_some());
            if strict && !in_newer_namespace {
                ctx.refuse(
                    index,
                    &leaf.key,
                    "unknown key (config.strict)".to_owned(),
                    Kind::Unknown,
                    None,
                )?;
                continue;
            }
            let reported_key = redact_key_path(registry, &leaf.key);
            let suggestion = suggest(&reported_key.to_string(), &all);
            tracing::warn!(layer = %input.layer, source = %input.source, key = %reported_key, suggestion = ?suggestion, "config.unknown_key");
            ctx.warnings.push(ConfigWarning::UnknownKey {
                layer: input.layer,
                source: input.source.to_string(),
                key: reported_key,
                suggestion,
            });
        }
    }
    Ok(())
}

/// Whether `key` is a registered field, lies below one, or is an empty table header for a
/// registered namespace (or its dotted ancestor).
fn is_known(registry: &Registry, key: &KeyPath, item: &toml_edit::Item) -> bool {
    let is_empty_tbl = item
        .as_table_like()
        .is_some_and(toml_edit::TableLike::is_empty);
    registry.sections().iter().any(|section| {
        if is_empty_tbl {
            let ns = KeyPath::from_segments(section.namespace.split('.'));
            if ns.starts_with(key) {
                return true;
            }
        }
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
