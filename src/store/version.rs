//! Per-layer schema version detection and atomic in-memory declarative migrations
//! (CORE-003, invariants I2, I3, I7, I9).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use toml_edit::{Document, Table};

use super::Trust;
use super::layers::{LayerFile, LayerInput, Leaf, NewerVersionRecord, Refused, line_col, walk};
use super::merge::{insert, item_at, relative_to};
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
/// destination-conflict check and the layer-wide conservation check succeed (invariants I3, I9).
struct StagedMigration {
    namespace: &'static str,
    from: u32,
    to: u32,
    version_leaf: Leaf,
    orig_keys: Vec<KeyPath>,
    removed_or_relocated: Vec<KeyPath>,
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
    newer_layer_namespaces: &mut BTreeSet<(usize, &'static str)>,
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
            newer_layer_namespaces,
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

/// Process schema versions and staged migrations for one file layer in three phases (invariant I9):
///
/// 1. Validate every `<ns>.version` and stage every migration in memory without mutating
///    `input.leaves` for surviving sections.
/// 2. Resolve destination conflicts across ALL surviving sections (including same-namespace moves,
///    B2-F5 / A2-F6) to a fixed point.
/// 3. Materialise `next_leaves` (base leaves, then all migrated section bodies, then all moved
///    items in any registry order — B2-F4), run [`verify_layer_conservation`] (exactly-once
///    conservation), and commit atomically.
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
    newer_layer_namespaces: &mut BTreeSet<(usize, &'static str)>,
    migrated: &mut BTreeSet<(usize, &'static str)>,
) -> Result<(), ConfigError> {
    let mut failed_namespaces: BTreeSet<&'static str> = BTreeSet::new();
    let mut staged: Vec<StagedMigration> = Vec::new();
    let mut stripped_version_keys: BTreeSet<KeyPath> = BTreeSet::new();

    // Pass 1: inspect versions and stage all migrations in memory without committing.
    for info in registry.sections() {
        let version_key = KeyPath::field(info.namespace, "version");
        let version_leaves: Vec<Leaf> = input
            .leaves
            .iter()
            .filter(|l| l.key == version_key || l.key.starts_with(&version_key))
            .cloned()
            .collect();
        if version_leaves.is_empty() {
            continue;
        }
        for vl in &version_leaves {
            stripped_version_keys.insert(vl.key.clone());
        }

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
            newer_layer_namespaces.insert((index, info.namespace));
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
        let mut orig_keys = Vec::new();
        for leaf in &input.leaves {
            if leaf.key == version_key || leaf.key.starts_with(&version_key) {
                continue;
            }
            if let Some(rel) = relative_to(&leaf.key, info.namespace) {
                orig_keys.push(leaf.key.clone());
                insert(&mut ns_table, &rel, leaf.item.clone());
            }
        }
        match apply_migrations_with_moves(&mut ns_table, found, info.version, (info.migrations)()) {
            Ok(outcome) => {
                let ns_prefix = KeyPath::from_segments(info.namespace.split('.'));
                let mut new_leaves = Vec::new();
                walk(&ns_table, &ns_prefix, input.raw.as_deref(), &mut new_leaves);
                apply_fallback_spans(&mut new_leaves, &version_leaf);
                let removed_or_relocated = outcome
                    .removed_or_relocated
                    .into_iter()
                    .map(|rel| {
                        KeyPath::from_segments(
                            info.namespace
                                .split('.')
                                .map(str::to_owned)
                                .chain(rel.segments().iter().cloned()),
                        )
                    })
                    .collect();
                staged.push(StagedMigration {
                    namespace: info.namespace,
                    from: found,
                    to: info.version,
                    version_leaf,
                    orig_keys,
                    removed_or_relocated,
                    new_leaves,
                    moved: outcome.moved,
                });
            }
            Err(err) => {
                report_migration_failure(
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

    // Pass 2: fixed-point destination conflict detection across ALL surviving staged sections
    // (including same-namespace Move conflicts, invariant I9 / B2-F5 / A2-F6).
    let base_leaves: Vec<Leaf> = input
        .leaves
        .iter()
        .filter(|l| !stripped_version_keys.contains(&l.key))
        .cloned()
        .collect();

    loop {
        let staged_namespaces: BTreeSet<&'static str> =
            staged.iter().map(|s| s.namespace).collect();
        let mut active_leaves: Vec<KeyPath> = base_leaves
            .iter()
            .filter(|l| {
                !failed_namespaces
                    .iter()
                    .any(|ns| relative_to(&l.key, ns).is_some())
                    && !staged_namespaces
                        .iter()
                        .any(|ns| relative_to(&l.key, ns).is_some())
            })
            .map(|l| l.key.clone())
            .collect();
        for s in &staged {
            active_leaves.extend(s.new_leaves.iter().map(|l| l.key.clone()));
        }

        let mut claimed_targets: Vec<KeyPath> = Vec::new();
        let mut conflict_idx: Option<(usize, MigrationError)> = None;
        for (idx, s) in staged.iter().enumerate() {
            if let Some(conflict) = find_move_conflict(
                &s.moved,
                &active_leaves,
                &claimed_targets,
                &failed_namespaces,
            ) {
                conflict_idx = Some((idx, conflict));
                break;
            }
            for entry in &s.moved {
                if !failed_namespaces.contains(entry.to_namespace) {
                    claimed_targets.push(moved_target_path(entry.to_namespace, entry.to));
                }
            }
        }

        let Some((idx, conflict)) = conflict_idx else {
            break;
        };
        let failed = staged.remove(idx);
        report_migration_failure(
            registry,
            input,
            failed.namespace,
            failed.from,
            failed.to,
            &failed.version_leaf,
            conflict,
            trust,
            warnings,
        )?;
        failed_namespaces.insert(failed.namespace);
    }

    // Pass 3: build candidate next_leaves (base, then ALL migrated bodies, then ALL moved items
    // in any registry order — B2-F4), verify layer-wide conservation (I9), then commit atomically.
    let staged_namespaces: BTreeSet<&'static str> = staged.iter().map(|s| s.namespace).collect();
    let mut next_leaves: Vec<Leaf> = base_leaves
        .into_iter()
        .filter(|l| {
            !failed_namespaces
                .iter()
                .any(|ns| relative_to(&l.key, ns).is_some())
                && !staged_namespaces
                    .iter()
                    .any(|ns| relative_to(&l.key, ns).is_some())
        })
        .collect();

    for s in &staged {
        next_leaves.extend(s.new_leaves.iter().cloned());
    }
    for s in &staged {
        for entry in &s.moved {
            if failed_namespaces.contains(entry.to_namespace) {
                continue;
            }
            let target_key = moved_target_path(entry.to_namespace, entry.to);
            push_moved_item(
                &mut next_leaves,
                target_key,
                entry.item.clone(),
                input.raw.as_deref(),
                &s.version_leaf,
            );
        }
    }

    if let Err(violation) = verify_layer_conservation(&next_leaves, &staged, &failed_namespaces) {
        let ConservationViolation {
            namespace,
            from,
            to,
            version_leaf,
            error,
        } = *violation;
        report_migration_failure(
            registry,
            input,
            namespace,
            from,
            to,
            &version_leaf,
            error,
            trust,
            warnings,
        )?;
        failed_namespaces.insert(namespace);
        // Drop only the violating namespace and rebuild without its staged changes.
        input.leaves.retain(|l| {
            !stripped_version_keys.contains(&l.key)
                && !failed_namespaces
                    .iter()
                    .any(|f| relative_to(&l.key, f).is_some())
        });
        return Ok(());
    }

    for s in &staged {
        tracing::info!(
            layer = %input.layer,
            namespace = s.namespace,
            from = s.from,
            to = s.to,
            "config.migrated"
        );
        migrated.insert((index, s.namespace));
    }
    input.leaves = next_leaves;
    Ok(())
}

/// Check whether any `Move` in `moved` collides with ANY surviving leaf in the layer (including
/// within the source namespace itself, B2-F5 / A2-F6) or with an earlier claimed move target
/// (invariants I3, I9).
fn find_move_conflict(
    moved: &[MovedItem],
    active_leaves: &[KeyPath],
    claimed_targets: &[KeyPath],
    failed_namespaces: &BTreeSet<&'static str>,
) -> Option<MigrationError> {
    let mut local_targets: Vec<KeyPath> = Vec::with_capacity(moved.len());
    for entry in moved {
        if failed_namespaces.contains(entry.to_namespace) {
            continue;
        }
        let target_key = moved_target_path(entry.to_namespace, entry.to);
        let hits_existing = active_leaves
            .iter()
            .any(|existing| paths_overlap(existing, &target_key));
        let hits_claimed = claimed_targets
            .iter()
            .chain(local_targets.iter())
            .any(|claimed| paths_overlap(claimed, &target_key));
        if hits_existing || hits_claimed {
            return Some(MigrationError::Conflict {
                source_key: entry.source_key.to_owned(),
                target: target_key.to_string(),
            });
        }
        local_targets.push(target_key);
    }
    None
}

/// Diagnostic returned when [`verify_layer_conservation`] detects a conservation violation.
struct ConservationViolation {
    namespace: &'static str,
    from: u32,
    to: u32,
    version_leaf: Leaf,
    error: MigrationError,
}

/// Verify invariant I9 across the whole candidate layer before committing:
/// 1. No two leaves in `next_leaves` overlap (no duplicate key or silent overwrite; `O(n log n)`).
/// 2. Every pre-migration leaf of a surviving staged section is still present or was explicitly
///    removed/renamed/moved by a step, and every non-failed move target landed in `next_leaves`.
fn verify_layer_conservation(
    next_leaves: &[Leaf],
    staged: &[StagedMigration],
    failed_namespaces: &BTreeSet<&'static str>,
) -> Result<(), Box<ConservationViolation>> {
    if staged.is_empty() {
        return Ok(());
    }
    let mut sorted_keys: Vec<&KeyPath> = next_leaves.iter().map(|l| &l.key).collect();
    sorted_keys.sort();
    for pair in sorted_keys.windows(2) {
        if let (Some(&a), Some(&b)) = (pair.first(), pair.get(1))
            && paths_overlap(a, b)
            && let Some(first) = staged.first()
        {
            return Err(Box::new(ConservationViolation {
                namespace: first.namespace,
                from: first.from,
                to: first.to,
                version_leaf: first.version_leaf.clone(),
                error: MigrationError::Conflict {
                    source_key: a.to_string(),
                    target: b.to_string(),
                },
            }));
        }
    }
    let key_set: BTreeSet<&KeyPath> = sorted_keys.into_iter().collect();
    for s in staged {
        for orig in &s.orig_keys {
            let explicitly_touched = s
                .removed_or_relocated
                .iter()
                .any(|r| paths_overlap(orig, r));
            if !explicitly_touched && !key_set.contains(orig) {
                return Err(Box::new(ConservationViolation {
                    namespace: s.namespace,
                    from: s.from,
                    to: s.to,
                    version_leaf: s.version_leaf.clone(),
                    error: MigrationError::Conflict {
                        source_key: orig.to_string(),
                        target: orig.to_string(),
                    },
                }));
            }
        }
        for entry in &s.moved {
            if failed_namespaces.contains(entry.to_namespace) {
                continue;
            }
            let target_key = moved_target_path(entry.to_namespace, entry.to);
            let landed = key_set
                .range::<KeyPath, _>(&target_key..)
                .next()
                .is_some_and(|k| **k == target_key || k.starts_with(&target_key));
            if !landed {
                return Err(Box::new(ConservationViolation {
                    namespace: s.namespace,
                    from: s.from,
                    to: s.to,
                    version_leaf: s.version_leaf.clone(),
                    error: MigrationError::Conflict {
                        source_key: entry.source_key.to_owned(),
                        target: target_key.to_string(),
                    },
                }));
            }
        }
    }
    Ok(())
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

/// Compute the full line span of a table-valued `<ns>.version` (including its `[ns.version]`
/// header line) so `Store::repair` comments out the whole broken table cleanly (B2-F7).
fn version_table_lines(
    raw: Option<&str>,
    version_key: &KeyPath,
    leaves: &[Leaf],
) -> Option<(u32, u32)> {
    let raw = raw?;
    let doc = raw.parse::<Document<String>>().ok()?;
    let span = item_at(doc.as_table(), version_key).and_then(toml_edit::Item::span)?;
    let start_line = line_col(raw, span.start).0;
    let mut end_line = line_col(raw, span.end.saturating_sub(1)).0.max(start_line);
    for leaf in leaves {
        if let Some((_, leaf_end)) = leaf.lines {
            end_line = end_line.max(leaf_end);
        }
    }
    Some((start_line, end_line))
}

/// Handle an invalid `<ns>.version` leaf or table (A-F6, B-F11, B2-F7, E16).
fn handle_invalid_version(
    input: &LayerInput,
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
        let is_table = version_leaves.iter().any(|l| l.key != *version_key)
            || first_leaf.is_some_and(|l| l.item.is_table_like());
        if is_table
            && let Some(table_lines) =
                version_table_lines(input.raw.as_deref(), version_key, version_leaves)
        {
            file.invalid.push(Refused {
                key: version_key.clone(),
                lines: Some(table_lines),
                reason: message.clone(),
            });
        } else {
            for vl in version_leaves {
                file.invalid.push(Refused {
                    key: vl.key.clone(),
                    lines: vl.lines,
                    reason: message.clone(),
                });
            }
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
    Ok(())
}

/// Report a failed migration step or destination conflict (invariants I1, I3, I9, E16).
#[expect(
    clippy::too_many_arguments,
    reason = "internal helper handling System fail-closed vs User warning"
)]
fn report_migration_failure(
    registry: &Registry,
    input: &LayerInput,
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
    warnings.push(ConfigWarning::MigrationFailed {
        layer: input.layer,
        path: source_path(&input.source),
        namespace,
        from,
        to,
        error: err,
    });
    Ok(())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "unit tests for verify_layer_conservation invariant I9"
)]
mod tests {
    use super::*;
    use toml_edit::{Item, Value};

    fn dummy_leaf(path: &str) -> Leaf {
        Leaf {
            key: KeyPath::parse(path).unwrap(),
            item: Item::Value(Value::from(1_i64)),
            line: Some(1),
            col: Some(1),
            lines: Some((1, 1)),
        }
    }

    #[test]
    fn verify_layer_conservation_rejects_overlap_missing_source_and_missing_move() {
        let staged = vec![StagedMigration {
            namespace: "ns",
            from: 1,
            to: 2,
            version_leaf: dummy_leaf("ns.version"),
            orig_keys: vec![KeyPath::parse("ns.keep").unwrap()],
            removed_or_relocated: vec![KeyPath::parse("ns.old").unwrap()],
            new_leaves: vec![dummy_leaf("ns.keep")],
            moved: vec![MovedItem {
                source_key: "old",
                to_namespace: "dst",
                to: "slot",
                item: Item::Value(Value::from(2_i64)),
            }],
        }];
        let failed = BTreeSet::new();
        assert!(
            verify_layer_conservation(
                &[dummy_leaf("ns.keep"), dummy_leaf("dst.slot")],
                &staged,
                &failed
            )
            .is_ok()
        );
        // 1. Overlapping / duplicate key in candidate layer -> Conflict.
        assert!(
            verify_layer_conservation(
                &[
                    dummy_leaf("ns.keep"),
                    dummy_leaf("dst.slot"),
                    dummy_leaf("dst.slot.sub")
                ],
                &staged,
                &failed,
            )
            .is_err()
        );
        // 2. Unmodified source key silently dropped -> Conflict.
        assert!(verify_layer_conservation(&[dummy_leaf("dst.slot")], &staged, &failed).is_err());
        // 3. Moved item silently dropped -> Conflict.
        assert!(verify_layer_conservation(&[dummy_leaf("ns.keep")], &staged, &failed).is_err());
    }
}
