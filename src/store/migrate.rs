//! Per-layer schema version inspection, hostile `version` handling, newer-than-binary detection,
//! and 3-pass cross-namespace migration staging (CORE-003 Slice 2b, E228, OQ-11 Option A).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::path::Path;

use toml_edit::{Document, Item, Table, TableLike, Value};

use super::Trust;
use super::layers::{LayerFile, LayerInput, Leaf, Refused, line_col, walk};
use super::merge::relative_to;
use crate::DevBacktrace;
use crate::error::{ConfigError, ConfigWarning, DecodeErrorKind};
use crate::key::{Contribution, KeyPath, Rejected, Source};
use crate::migration::{
    MigrationError, MigrationOp, bind_map_error, get_mut_at, parse_rel, plan_chain,
    remove_and_prune, rename_in_table,
};
use crate::secret::{REDACTED, redact_key_path};
use crate::section::{Registry, SectionInfo};

/// Output of per-layer version inspection and in-memory migrations.
pub(crate) struct MigrateOutput {
    /// `(input_index, namespace)` pairs whose file declared `version > S::VERSION`.
    pub(crate) newer_namespaces: BTreeSet<(usize, &'static str)>,
    /// Rejected contributions from hostile `version` entries.
    pub(crate) rejected: BTreeMap<KeyPath, Vec<Rejected>>,
}

/// Inspect schema versions and run in-memory migrations on every file layer input.
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_layer_migrations(
    registry: &Registry,
    inputs: &mut [LayerInput],
    trust: Trust,
    sensitive_ns: &BTreeSet<&'static str>,
    sensitive_keys: &BTreeSet<KeyPath>,
    known_keys: &BTreeSet<KeyPath>,
    warnings: &mut Vec<ConfigWarning>,
    files: &mut [LayerFile],
) -> Result<MigrateOutput, ConfigError> {
    let mut newer_namespaces = BTreeSet::new();
    let mut rejected: BTreeMap<KeyPath, Vec<Rejected>> = BTreeMap::new();

    for (input_idx, input) in inputs.iter_mut().enumerate().skip(1) {
        let Source::File(path) = input.source.clone() else {
            continue;
        };
        process_file_layer(
            registry,
            input_idx,
            input,
            &path,
            trust,
            sensitive_ns,
            sensitive_keys,
            known_keys,
            warnings,
            files,
            &mut newer_namespaces,
            &mut rejected,
        )?;
    }

    Ok(MigrateOutput {
        newer_namespaces,
        rejected,
    })
}

/// Status of one registered namespace in a single layer file.
enum NsStatus {
    Current,
    Newer,
    Migrate(u32),
    Hostile,
}

/// A leaf carrying its original file span metadata.
#[derive(Clone)]
struct SpanInfo {
    line: Option<u32>,
    col: Option<u32>,
    lines: Option<(u32, u32)>,
}

/// A cross-namespace move staged during Pass 1.
struct StagedMove {
    to_namespace: &'static str,
    to_rel: KeyPath,
    leaves: Vec<(KeyPath, Item, SpanInfo)>,
}

/// Pass-1 result for a single migrating namespace.
struct MigratedSection {
    leaves: Vec<(KeyPath, Item, SpanInfo)>,
    moves: Vec<StagedMove>,
}

#[allow(clippy::too_many_arguments)]
fn process_file_layer(
    registry: &Registry,
    input_idx: usize,
    input: &mut LayerInput,
    path: &Path,
    trust: Trust,
    sensitive_ns: &BTreeSet<&'static str>,
    sensitive_keys: &BTreeSet<KeyPath>,
    known_keys: &BTreeSet<KeyPath>,
    warnings: &mut Vec<ConfigWarning>,
    files: &mut [LayerFile],
    newer_namespaces: &mut BTreeSet<(usize, &'static str)>,
    rejected: &mut BTreeMap<KeyPath, Vec<Rejected>>,
) -> Result<(), ConfigError> {
    let mut statuses: BTreeMap<&'static str, NsStatus> = BTreeMap::new();
    let mut hostile_ns: BTreeSet<&'static str> = BTreeSet::new();
    let mut newer_in_layer: BTreeSet<&'static str> = BTreeSet::new();

    // Step 1: Inspect `version` per registered namespace in this layer file.
    for info in registry.sections() {
        let ver_key = KeyPath::field(info.namespace, "version");
        let ver_leaves: Vec<&Leaf> = input
            .leaves
            .iter()
            .filter(|l| l.key == ver_key || l.key.starts_with(&ver_key))
            .collect();
        if ver_leaves.is_empty() {
            statuses.insert(info.namespace, NsStatus::Current);
            continue;
        }
        let valid_u32 = if ver_leaves.len() == 1
            && let Some(leaf) = ver_leaves.first()
            && leaf.key == ver_key
        {
            leaf.item
                .as_integer()
                .and_then(|n| u32::try_from(n).ok())
                .filter(|&v| v >= 1)
        } else {
            None
        };
        if let Some(found) = valid_u32 {
            if found > info.version {
                newer_namespaces.insert((input_idx, info.namespace));
                newer_in_layer.insert(info.namespace);
                if let Some(file) = input.file.and_then(|i| files.get_mut(i)) {
                    file.newer_versions
                        .push((info.namespace, found, info.version));
                }
                tracing::warn!(
                    layer = %input.layer,
                    path = %path.display(),
                    namespace = info.namespace,
                    found,
                    supported = info.version,
                    "config.newer_version"
                );
                warnings.push(ConfigWarning::NewerVersion {
                    layer: input.layer,
                    path: path.to_path_buf(),
                    namespace: info.namespace,
                    found,
                    supported: info.version,
                });
                statuses.insert(info.namespace, NsStatus::Newer);
            } else if found < info.version {
                statuses.insert(info.namespace, NsStatus::Migrate(found));
            } else {
                statuses.insert(info.namespace, NsStatus::Current);
            }
        } else {
            // Hostile `version` (scalar 0/neg/overflow/non-int, table, aot, dotted, inline).
            let first_leaf = ver_leaves.first().copied();
            let kind = if ver_leaves.len() == 1
                && first_leaf.is_some_and(|l| l.key == ver_key && l.item.is_integer())
            {
                DecodeErrorKind::InvalidValue
            } else {
                DecodeErrorKind::TypeMismatch
            };
            if trust == Trust::System {
                return Err(ConfigError::Deserialize {
                    key: ver_key,
                    location: input.location(first_leaf),
                    kind,
                    expected: Some("u32 >= 1"),
                    backtrace: DevBacktrace::capture(),
                });
            }
            tracing::warn!(
                layer = %input.layer,
                path = %path.display(),
                key = %ver_key,
                kind = %kind,
                "config.hostile_version"
            );
            warnings.push(ConfigWarning::Broken {
                layer: input.layer,
                path: path.to_path_buf(),
                line: first_leaf.and_then(|l| l.line),
                col: first_leaf.and_then(|l| l.col),
                key: Some(ver_key.clone()),
                kind,
                expected: Some("u32 >= 1"),
            });
            let reason = format!("{kind} (expected u32 >= 1)");
            if let Some(file) = input.file.and_then(|i| files.get_mut(i)) {
                let all_spans = hostile_version_spans(input.doc.as_ref(), &ver_key, &ver_leaves);
                for span_lines in all_spans {
                    file.invalid.push(Refused {
                        key: ver_key.clone(),
                        display_key: ver_key.clone(),
                        lines: span_lines,
                        reason: reason.clone(),
                    });
                }
            }
            rejected.entry(ver_key.clone()).or_default().push(Rejected {
                contribution: Contribution {
                    layer: input.layer,
                    source: input.source.clone(),
                    line: first_leaf.and_then(|l| l.line),
                    col: first_leaf.and_then(|l| l.col),
                    value: REDACTED.to_owned(),
                },
                reason,
            });
            hostile_ns.insert(info.namespace);
            statuses.insert(info.namespace, NsStatus::Hostile);
        }
    }

    // Strip valid `version` leaves and drop leaves of hostile namespaces.
    let mut dropped_ns: BTreeSet<&'static str> = hostile_ns.clone();

    // Pass 1: Run each migrating section on its own working clone.
    let mut staged: BTreeMap<&'static str, MigratedSection> = BTreeMap::new();
    let mut failed: BTreeMap<&'static str, MigrationError> = BTreeMap::new();

    for info in registry.sections() {
        let Some(&NsStatus::Migrate(from_ver)) = statuses.get(info.namespace) else {
            continue;
        };
        let ns_leaves: Vec<&Leaf> = input
            .leaves
            .iter()
            .filter(|l| {
                relative_to(&l.key, info.namespace).is_some_and(|rel| {
                    rel.segments().first().map(String::as_str) != Some("version")
                })
            })
            .collect();
        match run_section_pass1(info, from_ver, &ns_leaves) {
            Ok(mig) => {
                staged.insert(info.namespace, mig);
            }
            Err(err) => {
                failed.insert(info.namespace, err);
            }
        }
    }

    // Pass 2: Fixed-point cross-namespace move validation (O(n log n) via BTreeSet).
    let registered_ns: BTreeSet<&'static str> = registry.namespaces().collect();
    loop {
        let mut newly_failed: Vec<(&'static str, MigrationError)> = Vec::new();

        // Build surviving leaf sets per namespace (post-migration for staged, original otherwise).
        let mut surviving_leaves: BTreeMap<&'static str, BTreeSet<KeyPath>> = BTreeMap::new();
        for info in registry.sections() {
            let ns = info.namespace;
            if failed.contains_key(ns) || dropped_ns.contains(ns) {
                continue;
            }
            let set = surviving_leaves.entry(ns).or_default();
            if let Some(mig) = staged.get(ns) {
                for (rel, _, _) in &mig.leaves {
                    set.insert(rel.clone());
                }
            } else {
                for leaf in &input.leaves {
                    if let Some(rel) = relative_to(&leaf.key, ns)
                        && rel.segments().first().map(String::as_str) != Some("version")
                    {
                        set.insert(rel);
                    }
                }
            }
        }

        // Collect all cross-namespace targets per destination namespace for O(n log n) collision
        // detection (D2B-F10), including duplicate/overlapping moves from the same section.
        let mut claims_by_dst: BTreeMap<&'static str, BTreeMap<KeyPath, usize>> = BTreeMap::new();
        for (&src_ns, mig) in &staged {
            if failed.contains_key(src_ns) {
                continue;
            }
            for mv in &mig.moves {
                *claims_by_dst
                    .entry(mv.to_namespace)
                    .or_default()
                    .entry(mv.to_rel.clone())
                    .or_insert(0) += 1;
            }
        }

        // Check each surviving migrating section's staged cross-namespace moves.
        for (&src_ns, mig) in &staged {
            if failed.contains_key(src_ns) {
                continue;
            }
            for mv in &mig.moves {
                let dst_ns = mv.to_namespace;
                let full_target = join_ns(dst_ns, &mv.to_rel);
                // Unregistered, newer-than-binary, failed, or hostile destination -> Conflict (OQ-11 A).
                if !registered_ns.contains(dst_ns)
                    || newer_in_layer.contains(dst_ns)
                    || failed.contains_key(dst_ns)
                    || dropped_ns.contains(dst_ns)
                {
                    newly_failed.push((src_ns, MigrationError::Conflict { key: full_target }));
                    break;
                }
                // Overlap with surviving leaves of `dst_ns`.
                if let Some(dst_leaves) = surviving_leaves.get(dst_ns)
                    && has_overlap(dst_leaves, &mv.to_rel)
                {
                    newly_failed.push((src_ns, MigrationError::Conflict { key: full_target }));
                    break;
                }
                // Overlap with any other staged move into `dst_ns` (same or different section;
                // N15: every colliding section fails).
                if let Some(claims) = claims_by_dst.get(dst_ns)
                    && has_other_claim_overlap(claims, &mv.to_rel)
                {
                    newly_failed.push((src_ns, MigrationError::Conflict { key: full_target }));
                    break;
                }
            }
        }

        if newly_failed.is_empty() {
            break;
        }
        for (ns, err) in newly_failed {
            staged.remove(ns);
            failed.insert(ns, err);
        }
    }

    // Pass 3: Report failures (System fail closed / User warn + drop) and commit survivors.
    for (ns, err) in failed {
        let redacted_err = redact_migration_error(err, sensitive_ns, sensitive_keys, known_keys);
        if trust == Trust::System {
            return Err(ConfigError::Migration {
                namespace: ns,
                location: input.location(None),
                error: redacted_err,
                backtrace: DevBacktrace::capture(),
            });
        }
        tracing::error!(
            layer = %input.layer,
            path = %path.display(),
            namespace = ns,
            error = %redacted_err,
            "config.migration_failed"
        );
        warnings.push(ConfigWarning::MigrationFailed {
            layer: input.layer,
            path: path.to_path_buf(),
            namespace: ns,
            error: redacted_err,
        });
        dropped_ns.insert(ns);
    }

    // Rebuild `input.leaves`:
    // 1. Keep untouched namespaces (stripping their valid `version` key), drop failed/hostile.
    // 2. Replace surviving migrated sections' own leaves.
    // 3. Insert surviving cross-namespace moves (registry-order-independent).
    let mut new_leaves = Vec::new();
    for leaf in std::mem::take(&mut input.leaves) {
        let mut skip = false;
        for info in registry.sections() {
            let ns = info.namespace;
            if let Some(rel) = relative_to(&leaf.key, ns) {
                if rel.segments().first().map(String::as_str) == Some("version")
                    || dropped_ns.contains(ns)
                    || staged.contains_key(ns)
                {
                    skip = true;
                }
                break;
            }
        }
        if !skip {
            new_leaves.push(leaf);
        }
    }
    for (&ns, mig) in &staged {
        for (rel, item, span) in &mig.leaves {
            new_leaves.push(Leaf {
                key: join_ns(ns, rel),
                item: item.clone(),
                line: span.line,
                col: span.col,
                lines: span.lines,
            });
        }
    }
    for mig in staged.values() {
        for mv in &mig.moves {
            for (rel, item, span) in &mv.leaves {
                new_leaves.push(Leaf {
                    key: join_ns(mv.to_namespace, rel),
                    item: item.clone(),
                    line: span.line,
                    col: span.col,
                    lines: span.lines,
                });
            }
        }
    }
    // Pass 3 O(n log n) no-duplicate and no-overlapping-leaf invariant check.
    let mut seen_keys: BTreeSet<KeyPath> = BTreeSet::new();
    for leaf in &new_leaves {
        if has_overlap(&seen_keys, &leaf.key) {
            let safe_key = redact_key_path(&leaf.key, sensitive_ns, sensitive_keys, known_keys);
            tracing::error!(
                layer = %input.layer,
                key = %safe_key,
                "config.migration_invariant_violation"
            );
            return Err(ConfigError::Migration {
                namespace: "<layer>",
                location: input.location(None),
                error: MigrationError::Conflict { key: safe_key },
                backtrace: DevBacktrace::capture(),
            });
        }
        seen_keys.insert(leaf.key.clone());
    }
    input.leaves = new_leaves;
    Ok(())
}

/// Run Pass 1 for one section on its own working table, preserving spans across Rename/Move.
fn run_section_pass1(
    info: &SectionInfo,
    from_ver: u32,
    ns_leaves: &[&Leaf],
) -> Result<MigratedSection, MigrationError> {
    let chain = plan_chain(from_ver, info.version, (info.migrations)())?;
    let mut working = Table::new();
    let mut spans: BTreeMap<KeyPath, SpanInfo> = BTreeMap::new();
    for leaf in ns_leaves {
        if let Some(rel) = relative_to(&leaf.key, info.namespace) {
            super::merge::insert(&mut working, &rel, leaf.item.clone());
            spans.insert(
                rel,
                SpanInfo {
                    line: leaf.line,
                    col: leaf.col,
                    lines: leaf.lines,
                },
            );
        }
    }

    let mut moves = Vec::new();
    for step in chain {
        for op in step.ops {
            match *op {
                MigrationOp::Rename { from: src, to: dst } => {
                    let src_kp = parse_rel(src, step)?;
                    let dst_kp = parse_rel(dst, step)?;
                    rename_in_table(&mut working, &src_kp, &dst_kp)?;
                    relocate_spans(&mut spans, &src_kp, &dst_kp);
                }
                MigrationOp::Move {
                    from: src,
                    to_namespace,
                    to: dst,
                } => {
                    let src_kp = parse_rel(src, step)?;
                    let dst_kp = parse_rel(dst, step)?;
                    if to_namespace == info.namespace {
                        rename_in_table(&mut working, &src_kp, &dst_kp)?;
                        relocate_spans(&mut spans, &src_kp, &dst_kp);
                    } else if let Some(item) = remove_and_prune(&mut working, src_kp.segments()) {
                        let moved_spans = extract_spans(&mut spans, &src_kp);
                        let moved_leaves = flatten_moved(&dst_kp, &item, &moved_spans);
                        moves.push(StagedMove {
                            to_namespace,
                            to_rel: dst_kp,
                            leaves: moved_leaves,
                        });
                    }
                }
                MigrationOp::Remove { key } => {
                    let kp = parse_rel(key, step)?;
                    let _ = remove_and_prune(&mut working, kp.segments());
                    let _ = extract_spans(&mut spans, &kp);
                }
                MigrationOp::MapValue { key, map } => {
                    let kp = parse_rel(key, step)?;
                    if let Some(item) = get_mut_at(&mut working, kp.segments())
                        && let Err(err) = map(item)
                    {
                        let full = join_ns(info.namespace, &kp);
                        return Err(bind_map_error(full, err));
                    }
                }
            }
        }
    }

    let mut out_raw = Vec::new();
    walk(
        &working,
        &KeyPath::from_segments(Vec::<String>::new()),
        None,
        &mut out_raw,
    );
    let leaves = out_raw
        .into_iter()
        .map(|l| {
            let sp = spans.get(&l.key).cloned().unwrap_or(SpanInfo {
                line: None,
                col: None,
                lines: None,
            });
            (l.key, l.item, sp)
        })
        .collect();

    Ok(MigratedSection { leaves, moves })
}

fn join_ns(ns: &str, rel: &KeyPath) -> KeyPath {
    let mut segs: Vec<String> = ns.split('.').map(str::to_owned).collect();
    segs.extend(rel.segments().iter().cloned());
    KeyPath::from_segments(segs)
}

/// O(d log N) check whether `claims` contains any other claim equal to, an ancestor of, or a
/// descendant of `target` (`D2B-F10`).
fn has_other_claim_overlap(claims: &BTreeMap<KeyPath, usize>, target: &KeyPath) -> bool {
    if claims.get(target).copied().unwrap_or(0) > 1 {
        return true;
    }
    let segs = target.segments();
    for len in 1..segs.len() {
        if let Some(prefix) = segs.get(..len) {
            let anc = KeyPath::from_segments(prefix.iter().cloned());
            if claims.contains_key(&anc) {
                return true;
            }
        }
    }
    claims
        .range((Bound::Excluded(target), Bound::Unbounded))
        .next()
        .is_some_and(|(next, _)| next.starts_with(target))
}

/// O(d log N) overlap check in a sorted `BTreeSet<KeyPath>` (`D2B-F10`).
fn has_overlap(set: &BTreeSet<KeyPath>, target: &KeyPath) -> bool {
    // Check ancestors (and exact match).
    let segs = target.segments();
    for len in 1..=segs.len() {
        if let Some(prefix) = segs.get(..len) {
            let anc = KeyPath::from_segments(prefix.iter().cloned());
            if set.contains(&anc) {
                return true;
            }
        }
    }
    // Check descendants.
    set.range((Bound::Excluded(target), Bound::Unbounded))
        .next()
        .is_some_and(|next| next.starts_with(target))
}

fn relocate_spans(spans: &mut BTreeMap<KeyPath, SpanInfo>, src: &KeyPath, dst: &KeyPath) {
    if src == dst {
        return;
    }
    let moved = extract_spans(spans, src);
    for (suffix, info) in moved {
        let mut segs = dst.segments().to_vec();
        segs.extend(suffix);
        spans.insert(KeyPath::from_segments(segs), info);
    }
}

fn extract_spans(
    spans: &mut BTreeMap<KeyPath, SpanInfo>,
    prefix: &KeyPath,
) -> Vec<(Vec<String>, SpanInfo)> {
    let keys: Vec<KeyPath> = spans
        .range((Bound::Included(prefix), Bound::Unbounded))
        .take_while(|(k, _)| k.starts_with(prefix))
        .map(|(k, _)| k.clone())
        .collect();
    let mut out = Vec::new();
    for k in keys {
        if let Some(info) = spans.remove(&k) {
            let suffix = k
                .segments()
                .get(prefix.segments().len()..)
                .unwrap_or_default()
                .to_vec();
            out.push((suffix, info));
        }
    }
    out
}

fn flatten_moved(
    dst: &KeyPath,
    item: &Item,
    moved_spans: &[(Vec<String>, SpanInfo)],
) -> Vec<(KeyPath, Item, SpanInfo)> {
    let mut span_map: BTreeMap<Vec<String>, SpanInfo> = moved_spans.iter().cloned().collect();
    if let Some(sub) = item.as_table_like()
        && !sub.is_empty()
    {
        let mut raw = Vec::new();
        walk(
            sub,
            &KeyPath::from_segments(Vec::<String>::new()),
            None,
            &mut raw,
        );
        raw.into_iter()
            .map(|l| {
                let sp = span_map.remove(l.key.segments()).unwrap_or(SpanInfo {
                    line: None,
                    col: None,
                    lines: None,
                });
                let mut segs = dst.segments().to_vec();
                segs.extend(l.key.segments().iter().cloned());
                (KeyPath::from_segments(segs), l.item, sp)
            })
            .collect()
    } else {
        let sp = span_map.remove(&Vec::new()).unwrap_or(SpanInfo {
            line: None,
            col: None,
            lines: None,
        });
        vec![(dst.clone(), item.clone(), sp)]
    }
}

/// Recover all line spans of a hostile `version` item (including `[ns.version]` headers,
/// `[[ns.version]]` arrays of tables, dotted `version.foo = 1`, and inline `version = { ... }`).
fn hostile_version_spans(
    doc: Option<&Document<String>>,
    ver_key: &KeyPath,
    ver_leaves: &[&Leaf],
) -> Vec<Option<(u32, u32)>> {
    let mut out = Vec::new();
    if let Some(doc) = doc {
        let raw = doc.raw();
        let segs = ver_key.segments();
        if let Some((last, parents)) = segs.split_last() {
            let mut cur: Option<&dyn TableLike> = Some(doc.as_table());
            for p in parents {
                cur = cur.and_then(|t| t.get(p)).and_then(Item::as_table_like);
            }
            if let Some(parent_tbl) = cur
                && let Some((k, item)) = parent_tbl.get_key_value(last)
            {
                if let Some(is) = item.span() {
                    let start = k.span().map_or(is.start, |ks| ks.start.min(is.start));
                    let first = line_col(raw, start).0;
                    let last_l = line_col(raw, is.end.saturating_sub(1).max(start)).0;
                    out.push(Some((first, last_l.max(first))));
                }
                if let Item::ArrayOfTables(aot) = item {
                    for tbl in aot {
                        if let Some(ts) = tbl.span() {
                            let first = line_col(raw, ts.start).0;
                            let last_l = line_col(raw, ts.end.saturating_sub(1).max(ts.start)).0;
                            out.push(Some((first, last_l.max(first))));
                        }
                        let mut sub_leaves = Vec::new();
                        walk(tbl, ver_key, Some(raw), &mut sub_leaves);
                        for sl in sub_leaves {
                            if let Some(lines) = sl.lines
                                && !out.contains(&Some(lines))
                            {
                                out.push(Some(lines));
                            }
                        }
                    }
                }
                if let Item::Value(Value::InlineTable(_)) = item
                    && let Some(ks) = k.span()
                {
                    let first = line_col(raw, ks.start).0;
                    out.push(Some((first, first)));
                }
            }
        }
    }
    for leaf in ver_leaves {
        if let Some(lines) = leaf.lines
            && !out.contains(&Some(lines))
        {
            out.push(Some(lines));
        }
    }
    if out.is_empty() {
        out.push(None);
    }
    out
}

fn redact_migration_error(
    err: MigrationError,
    sensitive_ns: &BTreeSet<&'static str>,
    sensitive_keys: &BTreeSet<KeyPath>,
    known_keys: &BTreeSet<KeyPath>,
) -> MigrationError {
    match err {
        MigrationError::Conflict { key } => MigrationError::Conflict {
            key: redact_key_path(&key, sensitive_ns, sensitive_keys, known_keys),
        },
        MigrationError::InvalidValue { key, reason } => {
            let is_sens = crate::secret::is_key_sensitive(&key, sensitive_keys)
                || crate::secret::sensitive_ns_of(&key, sensitive_ns).is_some();
            MigrationError::InvalidValue {
                key: redact_key_path(&key, sensitive_ns, sensitive_keys, known_keys),
                reason: if is_sens {
                    REDACTED.to_owned()
                } else {
                    crate::secret::redact_diagnostic(&reason)
                },
            }
        }
        other => other,
    }
}
