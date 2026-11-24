//! Per-layer schema version detection and atomic in-memory declarative migrations
//! (CORE-003, invariants I2, I3, I7).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use toml_edit::Table;

use super::Trust;
use super::layers::{LayerFile, LayerInput, Leaf, NewerVersionRecord, Refused, line_col, walk};
use super::merge::{insert, relative_to};
use crate::DevBacktrace;
use crate::error::{ConfigError, ConfigWarning};
use crate::key::{KeyPath, Rejected, Source};
use crate::migration::{
    MigrationError, MovedItem, apply_migrations_with_moves, moved_target_path, paths_overlap,
};
use crate::secret::redact_migration_error;
use crate::section::Registry;

/// Extract a file path (or source label) for version warnings.
fn source_path(source: &Source) -> PathBuf {
    match source {
        Source::File(path) => path.clone(),
        other => PathBuf::from(other.to_string()),
    }
}

/// One section's staged in-memory migration for a single layer, committed only after every
/// destination-conflict check succeeds (invariant I3).
struct StagedMigration {
    namespace: &'static str,
    from: u32,
    to: u32,
    version_leaf: Leaf,
    new_leaves: Vec<Leaf>,
    moved: Vec<MovedItem>,
}

/// Apply per-layer declarative migrations (`version < S::VERSION`) and detect newer-than-binary
/// namespaces (`version > S::VERSION`) in memory without touching disk.
///
/// Non-file inputs (`Source::Env`, `Source::Override`) may not set `<ns>.version` (B-F11).
#[expect(
    clippy::too_many_arguments,
    reason = "internal pipeline step sharing mutable resolution state"
)]
pub(crate) fn prepare_versions(
    registry: &Registry,
    inputs: &mut [LayerInput],
    trust: Trust,
    warnings: &mut Vec<ConfigWarning>,
    files: &mut [LayerFile],
    rejected: &mut BTreeMap<KeyPath, Vec<Rejected>>,
    read_only_namespaces: &mut BTreeSet<&'static str>,
    migrated: &mut BTreeSet<(usize, &'static str)>,
) -> Result<(), ConfigError> {
    for (index, input) in inputs.iter_mut().enumerate().skip(1) {
        if !matches!(input.source, Source::File(_)) {
            strip_non_file_version_overrides(registry, input, warnings);
            continue;
        }
        prepare_file_layer(
            registry,
            index,
            input,
            trust,
            warnings,
            files,
            rejected,
            read_only_namespaces,
            migrated,
        )?;
    }
    Ok(())
}

/// Reject any `OURO_CONFIG__*__VERSION` or programmatic override targeting `<ns>.version`
/// without marking namespaces read-only or emitting `ConfigWarning::Broken` (B-F11).
fn strip_non_file_version_overrides(
    registry: &Registry,
    input: &mut LayerInput,
    warnings: &mut Vec<ConfigWarning>,
) {
    let version_keys: Vec<KeyPath> = registry
        .sections()
        .iter()
        .map(|s| KeyPath::field(s.namespace, "version"))
        .collect();
    let mut kept = Vec::with_capacity(input.leaves.len());
    for leaf in std::mem::take(&mut input.leaves) {
        let targets_version = version_keys
            .iter()
            .any(|vk| leaf.key == *vk || leaf.key.starts_with(vk));
        if targets_version {
            let name = match &input.source {
                Source::Env(name) => name.clone(),
                _ => leaf.key.to_string(),
            };
            tracing::warn!(
                layer = %input.layer,
                source = %input.source,
                key = %leaf.key,
                kind = "version_override_ignored",
                "config.value_refused"
            );
            warnings.push(ConfigWarning::IgnoredOverride {
                name,
                reason: "schema version cannot be overridden via environment or runtime override"
                    .to_owned(),
            });
        } else {
            kept.push(leaf);
        }
    }
    input.leaves = kept;
}

/// Process schema versions and staged migrations for one file layer.
#[expect(
    clippy::too_many_arguments,
    reason = "internal pipeline step sharing mutable resolution state"
)]
fn prepare_file_layer(
    registry: &Registry,
    index: usize,
    input: &mut LayerInput,
    trust: Trust,
    warnings: &mut Vec<ConfigWarning>,
    files: &mut [LayerFile],
    rejected: &mut BTreeMap<KeyPath, Vec<Rejected>>,
    read_only_namespaces: &mut BTreeSet<&'static str>,
    migrated: &mut BTreeSet<(usize, &'static str)>,
) -> Result<(), ConfigError> {
    let mut failed_namespaces: BTreeSet<&'static str> = BTreeSet::new();
    let mut staged: Vec<StagedMigration> = Vec::new();

    // Phase 1: check version keys and compute per-section staged migrations without committing.
    for info in registry.sections() {
        let version_key = KeyPath::field(info.namespace, "version");
        let matching_indices: Vec<usize> = input
            .leaves
            .iter()
            .enumerate()
            .filter(|(_, l)| l.key == version_key || l.key.starts_with(&version_key))
            .map(|(i, _)| i)
            .collect();
        if matching_indices.is_empty() {
            continue;
        }
        let mut version_leaves = Vec::with_capacity(matching_indices.len());
        for i in matching_indices.into_iter().rev() {
            version_leaves.push(input.leaves.remove(i));
        }
        version_leaves.reverse();

        let valid_single = if version_leaves.len() == 1 {
            version_leaves
                .first()
                .filter(|l| l.key == version_key)
                .and_then(|l| l.item.as_integer())
                .and_then(|n| u32::try_from(n).ok())
                .filter(|&n| n >= 1)
        } else {
            None
        };

        let Some(found) = valid_single else {
            handle_invalid_version(
                input,
                info.namespace,
                &version_key,
                &version_leaves,
                trust,
                warnings,
                files,
                rejected,
            )?;
            failed_namespaces.insert(info.namespace);
            continue;
        };

        let Some(version_leaf) = version_leaves.into_iter().next() else {
            continue;
        };

        if found == info.version {
            continue;
        }
        if found > info.version {
            read_only_namespaces.insert(info.namespace);
            if let Some(file) = input.file.and_then(|idx| files.get_mut(idx)) {
                file.newer_versions.push(NewerVersionRecord {
                    namespace: info.namespace,
                    found,
                    supported: info.version,
                });
            }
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

        // `found < info.version`: stage in-memory migration for this section.
        let mut ns_table = Table::new();
        for leaf in &input.leaves {
            if let Some(rel) = relative_to(&leaf.key, info.namespace) {
                insert(&mut ns_table, &rel, leaf.item.clone());
            }
        }
        match apply_migrations_with_moves(&mut ns_table, found, info.version, (info.migrations)()) {
            Ok(moved) => {
                let ns_prefix = KeyPath::from_segments(info.namespace.split('.'));
                let mut new_leaves = Vec::new();
                walk(&ns_table, &ns_prefix, input.raw.as_deref(), &mut new_leaves);
                apply_fallback_spans(&mut new_leaves, &version_leaf);
                staged.push(StagedMigration {
                    namespace: info.namespace,
                    from: found,
                    to: info.version,
                    version_leaf,
                    new_leaves,
                    moved,
                });
            }
            Err(err) => {
                handle_migration_failure(
                    registry,
                    input,
                    info.namespace,
                    found,
                    info.version,
                    &version_leaf,
                    err,
                    trust,
                    warnings,
                )?;
                failed_namespaces.insert(info.namespace);
            }
        }
    }

    // Phase 2: check cross-namespace Move conflicts against all surviving target leaves (I3),
    // skip moves into failed destination namespaces (B-F14), then commit atomically.
    let staged_namespaces: BTreeSet<&'static str> = staged.iter().map(|s| s.namespace).collect();
    let mut active_leaves: Vec<KeyPath> = input
        .leaves
        .iter()
        .filter(|l| {
            !staged_namespaces
                .iter()
                .any(|ns| relative_to(&l.key, ns).is_some())
        })
        .map(|l| l.key.clone())
        .collect();
    for s in &staged {
        active_leaves.extend(s.new_leaves.iter().map(|l| l.key.clone()));
    }

    let mut claimed_move_targets: Vec<KeyPath> = Vec::new();
    for s in staged {
        if let Some(conflict) = find_move_conflict(
            s.namespace,
            &s.moved,
            &active_leaves,
            &claimed_move_targets,
            &failed_namespaces,
        ) {
            // Remove this section's staged leaves from `active_leaves` before rolling it back.
            active_leaves.retain(|k| relative_to(k, s.namespace).is_none());
            handle_migration_failure(
                registry,
                input,
                s.namespace,
                s.from,
                s.to,
                &s.version_leaf,
                conflict,
                trust,
                warnings,
            )?;
            failed_namespaces.insert(s.namespace);
            continue;
        }

        tracing::info!(
            layer = %input.layer,
            namespace = s.namespace,
            from = s.from,
            to = s.to,
            "config.migrated"
        );
        input
            .leaves
            .retain(|l| relative_to(&l.key, s.namespace).is_none());
        input.leaves.extend(s.new_leaves);

        for entry in s.moved {
            if failed_namespaces.contains(entry.to_namespace) {
                continue;
            }
            let target_key = moved_target_path(entry.to_namespace, entry.to);
            claimed_move_targets.push(target_key.clone());
            active_leaves.push(target_key.clone());
            push_moved_item(
                &mut input.leaves,
                target_key,
                entry.item,
                input.raw.as_deref(),
                &s.version_leaf,
            );
        }
        migrated.insert((index, s.namespace));
    }
    Ok(())
}

/// Check whether any `Move` in `moved` collides with an existing leaf outside `source_namespace`
/// or with an earlier committed `Move` target in this layer (invariant I3, A-F5 / B-F5).
fn find_move_conflict(
    source_namespace: &'static str,
    moved: &[MovedItem],
    active_leaves: &[KeyPath],
    claimed_targets: &[KeyPath],
    failed_namespaces: &BTreeSet<&'static str>,
) -> Option<MigrationError> {
    for entry in moved {
        if failed_namespaces.contains(entry.to_namespace) {
            continue;
        }
        let target_key = moved_target_path(entry.to_namespace, entry.to);
        let hits_existing = active_leaves.iter().any(|existing| {
            relative_to(existing, source_namespace).is_none()
                && paths_overlap(existing, &target_key)
        });
        let hits_claimed = claimed_targets
            .iter()
            .any(|claimed| paths_overlap(claimed, &target_key));
        if hits_existing || hits_claimed {
            return Some(MigrationError::Conflict {
                source_key: entry.source_key.to_owned(),
                target: target_key.to_string(),
            });
        }
    }
    None
}

/// Insert a migrated `MovedItem` into `leaves`, preserving spans from `raw` with fallback to
/// `version_leaf` (B-F16).
fn push_moved_item(
    leaves: &mut Vec<Leaf>,
    target_key: KeyPath,
    item: toml_edit::Item,
    raw: Option<&str>,
    version_leaf: &Leaf,
) {
    if let Some(sub) = item.as_table_like()
        && !sub.is_empty()
    {
        let start_len = leaves.len();
        walk(sub, &target_key, raw, leaves);
        if let Some(added) = leaves.get_mut(start_len..) {
            apply_fallback_spans(added, version_leaf);
        }
        return;
    }
    let span = item.span();
    let position = raw.zip(span.as_ref()).map(|(t, s)| line_col(t, s.start));
    let end_line = raw
        .zip(span)
        .map(|(t, s)| line_col(t, s.end.saturating_sub(1)).0);
    leaves.push(Leaf {
        key: target_key,
        item,
        line: position.map(|p| p.0).or(version_leaf.line),
        col: position.map(|p| p.1).or(version_leaf.col),
        lines: position
            .map(|p| (p.0, end_line.unwrap_or(p.0).max(p.0)))
            .or(version_leaf.lines),
    });
}

/// Fill missing line/col/lines spans on migrated leaves with `version_leaf`'s position (B-F16).
fn apply_fallback_spans(leaves: &mut [Leaf], version_leaf: &Leaf) {
    for leaf in leaves {
        if leaf.line.is_none() {
            leaf.line = version_leaf.line;
        }
        if leaf.col.is_none() {
            leaf.col = version_leaf.col;
        }
        if leaf.lines.is_none() {
            leaf.lines = version_leaf.lines;
        }
    }
}

/// Handle an invalid `<ns>.version` leaf or table (A-F6, B-F11, E16).
#[expect(
    clippy::too_many_arguments,
    reason = "internal helper recording refusal across warnings, files, and rejected map"
)]
fn handle_invalid_version(
    input: &mut LayerInput,
    namespace: &'static str,
    version_key: &KeyPath,
    version_leaves: &[Leaf],
    trust: Trust,
    warnings: &mut Vec<ConfigWarning>,
    files: &mut [LayerFile],
    rejected: &mut BTreeMap<KeyPath, Vec<Rejected>>,
) -> Result<(), ConfigError> {
    let message = "expected positive integer schema version".to_owned();
    let first_leaf = version_leaves.first();
    if trust == Trust::System {
        return Err(ConfigError::Deserialize {
            key: version_key.clone(),
            location: input.location(first_leaf),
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
        line: first_leaf.and_then(|l| l.line),
        col: first_leaf.and_then(|l| l.col),
        key: Some(version_key.clone()),
        reason: message.clone(),
    });
    if let Some(file) = input.file.and_then(|i| files.get_mut(i)) {
        for vl in version_leaves {
            file.invalid.push(Refused {
                key: vl.key.clone(),
                lines: vl.lines,
                reason: message.clone(),
            });
        }
    }
    if let Some(vl) = first_leaf {
        rejected
            .entry(version_key.clone())
            .or_default()
            .push(Rejected {
                contribution: input.contribution(vl),
                reason: message,
            });
    }
    // Drop the whole namespace from this layer so lower layers / defaults apply (I7, D5).
    input
        .leaves
        .retain(|l| relative_to(&l.key, namespace).is_none());
    Ok(())
}

/// Handle a failed migration step or destination conflict (invariants I1, I3, E16).
#[expect(
    clippy::too_many_arguments,
    reason = "internal helper handling System fail-closed vs User fallback"
)]
fn handle_migration_failure(
    registry: &Registry,
    input: &mut LayerInput,
    namespace: &'static str,
    from: u32,
    to: u32,
    version_leaf: &Leaf,
    err: MigrationError,
    trust: Trust,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(), ConfigError> {
    let err = redact_migration_error(err, registry, namespace);
    tracing::error!(
        layer = %input.layer,
        namespace,
        from,
        to,
        kind = err.kind_name(),
        "config.migration_failed"
    );
    if trust == Trust::System {
        return Err(ConfigError::Migration {
            namespace,
            from,
            to,
            location: input.location(Some(version_leaf)),
            source: Box::new(err),
            backtrace: DevBacktrace::capture(),
        });
    }
    // User trust: drop this namespace from this layer so lower layers apply.
    input
        .leaves
        .retain(|l| relative_to(&l.key, namespace).is_none());
    warnings.push(ConfigWarning::MigrationFailed {
        layer: input.layer,
        path: source_path(&input.source),
        namespace,
        from,
        to,
        reason: err.to_string(),
    });
    Ok(())
}
