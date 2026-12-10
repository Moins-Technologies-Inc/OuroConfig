//! Typed resolution: unknown keys, then deserialise and validate every namespace, relocating
//! errors per layer via `Section::FileView` (step 4), refusing offending values one by one
//! (User trust) or failing closed (System trust) with closed `DecodeErrorKind` (E228).

use std::collections::{BTreeMap, BTreeSet};
#[cfg(feature = "watch")]
use std::sync::Arc;

use super::Trust;
use super::layers::{LayerFile, LayerInput, Refused};
use super::merge::{Merged, insert, item_at, merge, namespace_table, relative_to};
use crate::DevBacktrace;
use crate::error::{
    ConfigError, ConfigWarning, DecodeErrorKind, FieldError, FieldErrorKind, format_decode_kind,
};
use crate::key::{Contribution, KeyMeta, KeyPath, Rejected, Source};
use crate::secret::{REDACTED, is_key_sensitive, redact_env_name, redact_key_path, redact_source};
use crate::section::{Erased, LoadError, Registry, SectionInfo};

/// Result of [`resolve`].
pub(crate) struct Resolved {
    pub(crate) merged: Merged,
    pub(crate) sections: BTreeMap<&'static str, Erased>,
    pub(crate) rejected: BTreeMap<KeyPath, Vec<Rejected>>,
    #[cfg(feature = "watch")]
    pub(crate) ns_hashes: BTreeMap<&'static str, u64>,
    #[cfg(feature = "watch")]
    pub(crate) failed_namespaces: BTreeSet<&'static str>,
}

/// Why a value is refused.
enum Kind {
    Unknown,
    Deserialize(DecodeErrorKind, Option<&'static str>),
    Invalid(FieldError),
}

impl Kind {
    /// The kind of refusal, without the value (for logs, review B-m8).
    fn name(&self) -> &'static str {
        match self {
            Self::Unknown => "unknown_key",
            Self::Deserialize(kind, _) => match kind {
                DecodeErrorKind::Syntax => "syntax",
                DecodeErrorKind::DuplicateKey => "duplicate_key",
                DecodeErrorKind::InvalidUtf8 => "invalid_utf8",
                DecodeErrorKind::RecursionLimit => "recursion_limit",
                DecodeErrorKind::TypeMismatch => "type_mismatch",
                DecodeErrorKind::UnknownVariant => "unknown_variant",
                DecodeErrorKind::UnknownField => "unknown_field",
                DecodeErrorKind::MissingField => "missing_field",
                DecodeErrorKind::InvalidValue => "invalid_value",
                DecodeErrorKind::InvalidSecretRef => "invalid_secret_ref",
                DecodeErrorKind::InvalidDefault => "invalid_default",
            },
            Self::Invalid(error) => match error.kind {
                FieldErrorKind::OutOfRange { .. } => "out_of_range",
                FieldErrorKind::InvalidFormat { .. } => "invalid_format",
                FieldErrorKind::Custom(_) => "check_failed",
            },
        }
    }

    fn decode_kind(&self) -> (DecodeErrorKind, Option<&'static str>) {
        match self {
            Self::Unknown => (DecodeErrorKind::UnknownField, None),
            Self::Deserialize(kind, expected) => (*kind, *expected),
            Self::Invalid(err) => match err.kind {
                FieldErrorKind::OutOfRange { expected }
                | FieldErrorKind::InvalidFormat { expected } => {
                    (DecodeErrorKind::InvalidValue, Some(expected))
                }
                FieldErrorKind::Custom(_) => (DecodeErrorKind::InvalidValue, None),
            },
        }
    }
}

/// Mutable state of one resolution.
struct Ctx<'a> {
    inputs: &'a [LayerInput],
    trust: Trust,
    warnings: &'a mut Vec<ConfigWarning>,
    files: &'a mut [LayerFile],
    rejected: BTreeMap<KeyPath, Vec<Rejected>>,
    excluded: BTreeSet<(usize, KeyPath)>,
    sensitive_ns: &'a BTreeSet<&'static str>,
    sensitive_keys: &'a BTreeSet<KeyPath>,
    known_keys: &'a BTreeSet<KeyPath>,
    metas: &'a BTreeMap<KeyPath, KeyMeta>,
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
    ) -> Result<(), ConfigError> {
        let input = self.inputs.get(index).ok_or(ConfigError::Defaults {
            namespace: "<registry>",
            kind: DecodeErrorKind::InvalidDefault,
        })?;
        let leaf = input.leaves.iter().find(|l| &l.key == key);
        let safe_key =
            redact_key_path(key, self.sensitive_ns, self.sensitive_keys, self.known_keys);
        let safe_source = redact_source(&input.source, self.sensitive_ns, self.sensitive_keys);

        if self.trust == Trust::System || input.source == Source::Defaults {
            let mut location = input.location(leaf);
            location.source = safe_source.to_string();
            return Err(match kind {
                Kind::Unknown => ConfigError::StrictUnknownKey {
                    key: safe_key,
                    location,
                },
                Kind::Deserialize(dk, expected) => ConfigError::Deserialize {
                    key: safe_key,
                    location,
                    kind: dk,
                    expected,
                    backtrace: DevBacktrace::capture(),
                },
                Kind::Invalid(mut error) => {
                    error.key = redact_key_path(
                        &error.key,
                        self.sensitive_ns,
                        self.sensitive_keys,
                        self.known_keys,
                    );
                    ConfigError::Validation {
                        error: Box::new(error),
                        location,
                        backtrace: DevBacktrace::capture(),
                    }
                }
            });
        }

        let (decode_kind, expected) = kind.decode_kind();
        tracing::warn!(
            layer = %input.layer,
            source = %safe_source,
            key = %safe_key,
            kind = kind.name(),
            "config.value_refused"
        );
        let warning = match &input.source {
            Source::File(path) => ConfigWarning::Broken {
                layer: input.layer,
                path: path.clone(),
                line: leaf.and_then(|l| l.line),
                col: leaf.and_then(|l| l.col),
                key: Some(safe_key.clone()),
                kind: decode_kind,
                expected,
            },
            Source::Env(name) => ConfigWarning::IgnoredOverride {
                name: redact_env_name(name, self.sensitive_ns, self.sensitive_keys),
                reason: reason.clone(),
            },
            Source::Override | Source::Defaults => ConfigWarning::IgnoredOverride {
                name: safe_key.to_string(),
                reason: reason.clone(),
            },
        };
        self.warnings.push(warning);
        if let Some(file) = input.file.and_then(|i| self.files.get_mut(i)) {
            file.invalid.push(Refused {
                key: key.clone(),
                display_key: safe_key,
                lines: leaf.and_then(|l| l.lines),
                reason: reason.clone(),
            });
        }
        if let Some(leaf) = leaf {
            // Refused values are ALWAYS redacted in `Rejected.contribution.value` (E228 / D1B-F3).
            self.rejected
                .entry(key.clone())
                .or_default()
                .push(Rejected {
                    contribution: Contribution {
                        layer: input.layer,
                        source: safe_source,
                        line: leaf.line,
                        col: leaf.col,
                        value: REDACTED.to_owned(),
                    },
                    reason,
                });
        }
        self.excluded.insert((index, key.clone()));
        Ok(())
    }

    fn expected_type(&self, key: &KeyPath) -> Option<&'static str> {
        self.metas.get(key).map(|m| m.type_name)
    }
}

/// Previous namespace hashes and typed sections for selective reload (feature `watch`).
#[cfg(feature = "watch")]
pub(crate) type PrevCache<'a> = (
    &'a BTreeMap<&'static str, u64>,
    &'a BTreeMap<&'static str, Erased>,
);

/// Resolve `inputs` (index 0 = defaults) against `registry`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve(
    registry: &Registry,
    inputs: &[LayerInput],
    trust: Trust,
    strict: bool,
    newer_namespaces: &BTreeSet<(usize, &'static str)>,
    pre_rejected: BTreeMap<KeyPath, Vec<Rejected>>,
    sensitive_ns: &BTreeSet<&'static str>,
    sensitive_keys: &BTreeSet<KeyPath>,
    known_keys: &BTreeSet<KeyPath>,
    metas: &BTreeMap<KeyPath, KeyMeta>,
    warnings: &mut Vec<ConfigWarning>,
    files: &mut [LayerFile],
    #[cfg(feature = "watch")] prev_cache: Option<PrevCache<'_>>,
) -> Result<Resolved, ConfigError> {
    let mut ctx = Ctx {
        inputs,
        trust,
        warnings,
        files,
        rejected: pre_rejected,
        excluded: BTreeSet::new(),
        sensitive_ns,
        sensitive_keys,
        known_keys,
        metas,
    };
    check_unknown(registry, &mut ctx, strict, newer_namespaces)?;
    #[cfg(feature = "watch")]
    let mut failed_namespaces: BTreeSet<&'static str> = BTreeSet::new();
    loop {
        let merged = merge(inputs, &ctx.excluded);
        let mut sections = BTreeMap::new();
        #[cfg(feature = "watch")]
        let mut ns_hashes = BTreeMap::new();
        let mut refused_any = false;
        for info in registry.sections() {
            let table = namespace_table(&merged.table, info.namespace);
            #[cfg(feature = "watch")]
            let hash = super::reload::namespace_hash(&table);
            #[cfg(feature = "watch")]
            if let Some((old_hashes, old_sections)) = prev_cache
                && old_hashes.get(info.namespace) == Some(&hash)
                && let Some(prev_arc) = old_sections.get(info.namespace)
            {
                sections.insert(info.namespace, Arc::clone(prev_arc));
                ns_hashes.insert(info.namespace, hash);
                continue;
            }
            match (info.load)(&table) {
                Ok(value) => {
                    sections.insert(info.namespace, value);
                    #[cfg(feature = "watch")]
                    ns_hashes.insert(info.namespace, hash);
                }
                Err(LoadError::Invalid(errors)) => {
                    #[cfg(feature = "watch")]
                    failed_namespaces.insert(info.namespace);
                    for error in errors {
                        let blamed = invalid_culprits(&merged, &error.key);
                        if blamed.is_empty() {
                            return Err(ConfigError::Defaults {
                                namespace: info.namespace,
                                kind: DecodeErrorKind::InvalidDefault,
                            });
                        }
                        let reason = error.kind.to_string();
                        for (input, key) in blamed {
                            let kind = Kind::Invalid(error.clone());
                            ctx.refuse(input, &key, reason.clone(), kind)?;
                        }
                    }
                    refused_any = true;
                    break;
                }
                Err(LoadError::Deserialize(dk)) => {
                    #[cfg(feature = "watch")]
                    failed_namespaces.insert(info.namespace);
                    // Step 4: try per-layer `Section::FileView` relocation first, then fallback.
                    let blamed = relocate_via_file_view(info, &ctx, &merged)
                        .unwrap_or_else(|| culprits(info, &merged, dk));
                    let blamed = blamed?;
                    for (input, key, kind) in blamed {
                        let expected = ctx.expected_type(&key);
                        let reason = format_decode_kind(kind, expected);
                        ctx.refuse(input, &key, reason, Kind::Deserialize(kind, expected))?;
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
                #[cfg(feature = "watch")]
                ns_hashes,
                #[cfg(feature = "watch")]
                failed_namespaces,
            });
        }
    }
}

/// Step-4 `Section::FileView` relocation: re-deserialise `S::FileView` from each contributing
/// file layer alone (highest first). Returns `Some(Ok(culprits))` if a file layer failed.
type BlamedList = Vec<(usize, KeyPath, DecodeErrorKind)>;

fn relocate_via_file_view(
    info: &SectionInfo,
    ctx: &Ctx<'_>,
    merged: &Merged,
) -> Option<Result<BlamedList, ConfigError>> {
    let ns_path = KeyPath::from_segments(info.namespace.split('.'));
    for (index, input) in ctx.inputs.iter().enumerate().enumerate_rev_skip0() {
        let Some(doc) = &input.doc else {
            continue;
        };
        let mut total_ns_leaves = 0usize;
        let mut winning_leaves: Vec<&super::layers::Leaf> = Vec::new();
        for leaf in &input.leaves {
            if leaf.key == ns_path || leaf.key.starts_with(&ns_path) {
                total_ns_leaves += 1;
                if !ctx.excluded.contains(&(index, leaf.key.clone()))
                    && merged
                        .provenance
                        .get(&leaf.key)
                        .and_then(|p| p.last())
                        .is_some_and(|w| w.input == index)
                {
                    winning_leaves.push(leaf);
                }
            }
        }
        if winning_leaves.is_empty() {
            continue;
        }
        let pruned_doc = if winning_leaves.len() < total_ns_leaves {
            let mut table = toml_edit::Table::new();
            for leaf in &winning_leaves {
                insert(&mut table, &leaf.key, leaf.item.clone());
            }
            let rendered = toml_edit::DocumentMut::from(table).to_string();
            toml_edit::Document::parse(rendered).ok()
        } else {
            None
        };
        let target_doc = pruned_doc.as_ref().unwrap_or(doc);
        if let Err(located) = (info.relocate)(target_doc) {
            if let Some(ref key) = located.key {
                let matching: Vec<(usize, KeyPath, DecodeErrorKind)> = winning_leaves
                    .iter()
                    .filter(|l| l.key == *key || l.key.starts_with(key))
                    .map(|l| (index, l.key.clone(), located.kind))
                    .collect();
                if !matching.is_empty() {
                    return Some(Ok(matching));
                }
            } else {
                let all: Vec<(usize, KeyPath, DecodeErrorKind)> = winning_leaves
                    .iter()
                    .map(|l| (index, l.key.clone(), located.kind))
                    .collect();
                if !all.is_empty() {
                    return Some(Ok(all));
                }
            }
        }
    }
    None
}

trait EnumerateRevSkip0<T> {
    fn enumerate_rev_skip0(self) -> Vec<(usize, T)>;
}

impl<I, T> EnumerateRevSkip0<T> for std::iter::Enumerate<I>
where
    I: Iterator<Item = T>,
{
    fn enumerate_rev_skip0(self) -> Vec<(usize, T)> {
        let mut v: Vec<(usize, T)> = self.skip(1).collect();
        v.reverse();
        v
    }
}

/// The `(input, leaf)` pairs to refuse for a validation error on `key`.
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

/// Fallback per-candidate culprit isolation when `FileView` does not pinpoint a single file
/// (e.g. env overrides or cross-layer combination errors).
fn culprits(
    info: &SectionInfo,
    merged: &Merged,
    dk: DecodeErrorKind,
) -> Result<Vec<(usize, KeyPath, DecodeErrorKind)>, ConfigError> {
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
            kind: DecodeErrorKind::InvalidDefault,
        });
    }
    let mut found = Vec::new();
    for (input, key, rel, item) in &candidates {
        let mut table = defaults.clone();
        insert(&mut table, rel, item.clone());
        let kind = match (info.load)(&table) {
            Ok(_) => continue,
            Err(LoadError::Deserialize(k)) => k,
            Err(LoadError::Invalid(_)) => DecodeErrorKind::InvalidValue,
        };
        found.push((*input, key.clone(), kind));
    }
    if found.is_empty() {
        found = candidates
            .into_iter()
            .map(|(input, key, _, _)| (input, key, dk))
            .collect();
    }
    Ok(found)
}

/// Warn about (or, with `config.strict`, refuse) keys no registered section declares.
fn check_unknown(
    registry: &Registry,
    ctx: &mut Ctx<'_>,
    strict: bool,
    newer_namespaces: &BTreeSet<(usize, &'static str)>,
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
            let is_empty_table = leaf
                .item
                .as_table_like()
                .is_some_and(toml_edit::TableLike::is_empty);
            if is_known(registry, &leaf.key, is_empty_table) {
                continue;
            }
            // Newer-than-binary `(layer, namespace)` exemption from `config.strict` (D1B-F8, N20).
            let in_newer_ns = registry.sections().iter().any(|s| {
                relative_to(&leaf.key, s.namespace).is_some()
                    && newer_namespaces.contains(&(index, s.namespace))
            });
            if in_newer_ns {
                continue;
            }
            if strict {
                ctx.refuse(
                    index,
                    &leaf.key,
                    "unknown key (config.strict)".to_owned(),
                    Kind::Unknown,
                )?;
                continue;
            }
            let safe_key = redact_key_path(
                &leaf.key,
                ctx.sensitive_ns,
                ctx.sensitive_keys,
                ctx.known_keys,
            );
            let safe_source = redact_source(&input.source, ctx.sensitive_ns, ctx.sensitive_keys);
            let suggestion = if is_key_sensitive(&leaf.key, ctx.sensitive_keys)
                || crate::secret::sensitive_ns_of(&leaf.key, ctx.sensitive_ns).is_some()
            {
                None
            } else {
                suggest(&safe_key.to_string(), &all)
            };
            tracing::warn!(
                layer = %input.layer,
                source = %safe_source,
                key = %safe_key,
                suggestion = ?suggestion,
                "config.unknown_key"
            );
            ctx.warnings.push(ConfigWarning::UnknownKey {
                layer: input.layer,
                source: safe_source.to_string(),
                key: safe_key,
                suggestion,
            });
        }
    }
    Ok(())
}

/// Whether `key` is a registered field, lies below one, or is an empty table for a registered
/// namespace (or dotted prefix of one).
fn is_known(registry: &Registry, key: &KeyPath, is_empty_table: bool) -> bool {
    registry.sections().iter().any(|section| {
        if is_empty_table {
            let ns = KeyPath::from_segments(section.namespace.split('.'));
            if key == &ns || ns.starts_with(key) {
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
