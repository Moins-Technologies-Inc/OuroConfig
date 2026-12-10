//! Isolated and merged validation, shadowing checks, newer-version checks, and CRLF restoration
//! for [`crate::Store::apply`].

use std::collections::BTreeSet;
use std::path::Path;

use super::Store;
use super::apply::{Edit, EditOp, file_location};
use super::layers::{LayerInput, defaults_input, parse_leaves};
use super::merge::{merge, namespace_table};
use crate::DevBacktrace;
use crate::error::ConfigError;
use crate::key::{Contribution, KeyPath, Layer, Source};
use crate::secret::redact_key_path;
use crate::section::{LoadError, SectionInfo};

pub(crate) fn check_newer_version_in_bytes(store: &Store, bytes: &[u8]) -> Result<(), ConfigError> {
    let Ok((leaves, _)) = parse_leaves(bytes) else {
        return Ok(());
    };
    for s in store.registry.sections() {
        let ver_key = KeyPath::field(s.namespace, "version");
        if let Some(leaf) = leaves.iter().find(|l| l.key == ver_key)
            && let Some(v) = leaf.item.as_integer()
            && let Ok(found) = u32::try_from(v)
            && found > s.version
        {
            return Err(ConfigError::NewerVersion {
                namespace: s.namespace.to_owned(),
                found,
                supported: s.version,
            });
        }
    }
    Ok(())
}

pub(super) struct Simulated {
    pub(super) merged: super::merge::Merged,
}

/// Validate `new_bytes` both isolated on top of defaults (catches invalid values even when
/// shadowed by a higher layer) and in the full merged stack.
pub(super) fn simulate_and_validate(
    store: &Store,
    target_layer: Layer,
    target_path: &Path,
    new_bytes: &[u8],
    edits: &[Edit<'_>],
    strict: bool,
) -> Result<Simulated, ConfigError> {
    let (leaves, doc) = parse_leaves(new_bytes).map_err(|e| ConfigError::Parse {
        location: file_location(target_layer, target_path, e.line, e.col),
        kind: e.kind,
        backtrace: DevBacktrace::capture(),
    })?;

    // Check strict unknown keys introduced by Set edits.
    if strict {
        for edit in edits {
            if matches!(edit.op, EditOp::Set(_))
                && !store
                    .known_keys
                    .iter()
                    .any(|k| edit.key == k || edit.key.starts_with(k))
            {
                let safe_key = redact_key_path(
                    edit.key,
                    &store.sensitive_ns,
                    &store.sensitive_keys,
                    &store.known_keys,
                );
                return Err(ConfigError::StrictUnknownKey {
                    key: safe_key,
                    location: file_location(target_layer, target_path, None, None),
                });
            }
        }
    }

    let defaults_layer = defaults_input(&store.registry)?;
    let target_input = LayerInput {
        layer: target_layer,
        source: Source::File(target_path.to_path_buf()),
        leaves,
        file: None,
        doc: Some(doc),
    };

    // 1. Validate every touched namespace isolated on top of defaults.
    let touched_ns: BTreeSet<&'static str> = store
        .registry
        .sections()
        .iter()
        .filter(|s| {
            let ns_path = KeyPath::from_segments(s.namespace.split('.'));
            edits
                .iter()
                .any(|e| e.key == &ns_path || e.key.starts_with(&ns_path))
        })
        .map(|s| s.namespace)
        .collect();
    let isolated_merged = merge(
        &[defaults_layer.clone(), target_input.clone()],
        &BTreeSet::new(),
    );
    for info in store.registry.sections() {
        if touched_ns.contains(info.namespace) {
            validate_section(
                store,
                info,
                &isolated_merged.table,
                target_layer,
                target_path,
            )?;
        }
    }

    // 2. Build full merged stack with target layer replaced by `target_input`.
    let mut full_inputs = vec![defaults_layer];
    if let Some(dirs) = &store.dirs {
        let mut dummy_warnings = Vec::new();
        let found = super::user::collect(
            dirs,
            &store.registry,
            &store.sensitive_ns,
            &store.sensitive_keys,
            &store.known_keys,
            &mut dummy_warnings,
        );
        let mut replaced = false;
        for inp in found.inputs {
            let is_target = inp.layer == target_layer
                && matches!(&inp.source, Source::File(p) if p == target_path);
            if is_target {
                full_inputs.push(target_input.clone());
                replaced = true;
            } else {
                full_inputs.push(inp);
            }
        }
        if !replaced {
            let pos = full_inputs
                .iter()
                .position(|i| {
                    i.layer > target_layer
                        || (i.layer == target_layer && !matches!(i.source, Source::File(_)))
                })
                .unwrap_or(full_inputs.len());
            full_inputs.insert(pos, target_input);
        }
    } else {
        full_inputs.push(target_input);
    }

    let merged = merge(&full_inputs, &BTreeSet::new());
    for info in store.registry.sections() {
        if touched_ns.contains(info.namespace) {
            validate_section(store, info, &merged.table, target_layer, target_path)?;
        }
    }
    Ok(Simulated { merged })
}

fn validate_section(
    store: &Store,
    info: &SectionInfo,
    table: &toml_edit::Table,
    target_layer: Layer,
    target_path: &Path,
) -> Result<(), ConfigError> {
    let ns_table = namespace_table(table, info.namespace);
    match (info.load)(&ns_table) {
        Ok(_) => Ok(()),
        Err(LoadError::Deserialize(kind)) => Err(ConfigError::Deserialize {
            key: KeyPath::from_segments(info.namespace.split('.')),
            location: file_location(target_layer, target_path, None, None),
            kind,
            expected: None,
            backtrace: DevBacktrace::capture(),
        }),
        Err(LoadError::Invalid(errors)) => {
            let mut err = errors.into_iter().next().unwrap_or_else(|| {
                crate::error::FieldError::new(
                    info.namespace,
                    "value",
                    crate::error::FieldErrorKind::Custom("validation failed".to_owned()),
                )
            });
            err.key = redact_key_path(
                &err.key,
                &store.sensitive_ns,
                &store.sensitive_keys,
                &store.known_keys,
            );
            Err(ConfigError::Validation {
                error: Box::new(err),
                location: file_location(target_layer, target_path, None, None),
                backtrace: DevBacktrace::capture(),
            })
        }
    }
}

pub(super) fn compute_shadowed_by(
    target_layer: Layer,
    target_path: &Path,
    edits: &[Edit<'_>],
    merged: &super::merge::Merged,
) -> Option<Layer> {
    let mut highest: Option<Layer> = None;
    for edit in edits {
        if let Some(winner) = merged
            .provenance
            .get(edit.key)
            .and_then(|p| p.last())
            .map(|p| &p.contribution)
            && is_shadowed(target_layer, target_path, winner)
        {
            highest = Some(highest.map_or(winner.layer, |prev| prev.max(winner.layer)));
        }
    }
    highest
}

fn is_shadowed(target_layer: Layer, target_path: &Path, winner: &Contribution) -> bool {
    if winner.layer > target_layer {
        return true;
    }
    if winner.layer == target_layer {
        return !matches!(&winner.source, Source::File(p) if p == target_path);
    }
    false
}

/// Restore CRLF (`\r\n`) line endings when the original file used CRLF (`toml_edit` normalises
/// line breaks to `\n` during `DocumentMut` parsing).
pub(super) fn restore_crlf(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 32);
    let mut prev_cr = false;
    for ch in text.chars() {
        if ch == '\n' && !prev_cr {
            out.push('\r');
        }
        out.push(ch);
        prev_cr = ch == '\r';
    }
    out
}

/// Validate a full edited file before atomic replacement (`ouro_config::cli` `edit`).
pub(crate) fn validate_edited_file(
    store: &Store,
    target_layer: Layer,
    target_path: &Path,
    new_bytes: &[u8],
    strict: bool,
) -> Result<(), ConfigError> {
    let (leaves, doc) = parse_leaves(new_bytes).map_err(|e| ConfigError::Parse {
        location: file_location(target_layer, target_path, e.line, e.col),
        kind: e.kind,
        backtrace: DevBacktrace::capture(),
    })?;

    if strict {
        for leaf in &leaves {
            let is_version = leaf.key.segments().last().is_some_and(|s| s == "version")
                && store
                    .registry
                    .sections()
                    .iter()
                    .any(|s| leaf.key == KeyPath::field(s.namespace, "version"));
            if !is_version
                && !store
                    .known_keys
                    .iter()
                    .any(|k| &leaf.key == k || leaf.key.starts_with(k))
            {
                let safe_key = redact_key_path(
                    &leaf.key,
                    &store.sensitive_ns,
                    &store.sensitive_keys,
                    &store.known_keys,
                );
                return Err(ConfigError::StrictUnknownKey {
                    key: safe_key,
                    location: file_location(target_layer, target_path, leaf.line, leaf.col),
                });
            }
        }
    }

    let defaults_layer = defaults_input(&store.registry)?;
    let target_input = LayerInput {
        layer: target_layer,
        source: Source::File(target_path.to_path_buf()),
        leaves,
        file: None,
        doc: Some(doc),
    };
    let isolated = merge(&[defaults_layer, target_input], &BTreeSet::new());
    for info in store.registry.sections() {
        validate_section(store, info, &isolated.table, target_layer, target_path)?;
    }
    Ok(())
}
