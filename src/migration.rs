//! Declarative schema migrations (`MigrationOp`, `Migration`, `apply_migrations`, CORE-003).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::Arc;

use toml_edit::{Item, Table, Value};

/// One declarative schema-migration operation on a configuration table.
///
/// ```
/// use ouro_config::MigrationOp;
/// let op = MigrationOp::Rename { from: "old_key", to: "new_key" };
/// assert!(matches!(op, MigrationOp::Rename { .. }));
/// ```
#[derive(Clone, Copy)]
pub enum MigrationOp {
    /// Rename key `from` to `to` (dotted relative paths allowed).
    Rename {
        /// Existing key path relative to the table.
        from: &'static str,
        /// Replacement key path relative to the table.
        to: &'static str,
    },
    /// Move key `from` into `to_namespace` under key `to`.
    Move {
        /// Existing key path relative to the source table.
        from: &'static str,
        /// Destination namespace (dotted allowed).
        to_namespace: &'static str,
        /// Destination key path inside `to_namespace`.
        to: &'static str,
    },
    /// Remove `key` if present.
    Remove {
        /// Key path relative to the table.
        key: &'static str,
    },
    /// Transform the value at `key` in place, if present.
    MapValue {
        /// Key path relative to the table.
        key: &'static str,
        /// Transformation function applied to the TOML item.
        map: fn(&mut toml_edit::Item) -> Result<(), MigrationError>,
    },
}

impl fmt::Debug for MigrationOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rename { from, to } => f
                .debug_struct("Rename")
                .field("from", from)
                .field("to", to)
                .finish(),
            Self::Move {
                from,
                to_namespace,
                to,
            } => f
                .debug_struct("Move")
                .field("from", from)
                .field("to_namespace", to_namespace)
                .field("to", to)
                .finish(),
            Self::Remove { key } => f.debug_struct("Remove").field("key", key).finish(),
            Self::MapValue { key, .. } => f
                .debug_struct("MapValue")
                .field("key", key)
                .field("map", &"<fn>")
                .finish(),
        }
    }
}

/// One schema migration step from version `from` to version `to`.
///
/// ```
/// use ouro_config::{Migration, MigrationOp};
/// const M: Migration = Migration {
///     from: 1,
///     to: 2,
///     ops: &[MigrationOp::Rename { from: "a", to: "b" }],
/// };
/// assert_eq!((M.from, M.to, M.ops.len()), (1, 2, 1));
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Migration {
    /// Source schema version.
    pub from: u32,
    /// Target schema version (must be greater than `from`).
    pub to: u32,
    /// Operations executed in order for this step.
    pub ops: &'static [MigrationOp],
}

/// Why a schema migration failed; on any error the input table is left unchanged.
///
/// ```
/// use ouro_config::MigrationError;
/// let err = MigrationError::NoPath { from: 1, to: 3 };
/// assert!(err.to_string().contains("1"));
/// ```
#[derive(Debug, Clone, thiserror::Error)]
pub enum MigrationError {
    /// No migration chain reaches `to` from `from`.
    #[error("no migration path from version {from} to version {to}")]
    NoPath {
        /// Current version that could not advance.
        from: u32,
        /// Requested target version.
        to: u32,
    },
    /// A declared migration does not strictly advance the version (`from >= to`).
    #[error("invalid migration step {from} => {to}: target version must exceed source")]
    InvalidStep {
        /// Source version.
        from: u32,
        /// Target version.
        to: u32,
    },
    /// Two declared migrations share the same `(from, to)` edge (A2-F3).
    #[error("duplicate migration step {from} => {to}")]
    DuplicateStep {
        /// Source version.
        from: u32,
        /// Target version.
        to: u32,
    },
    /// Source version is already newer than target version.
    #[error("cannot migrate backwards from version {from} to version {to}")]
    Downgrade {
        /// Found version.
        from: u32,
        /// Supported target version.
        to: u32,
    },
    /// A rename or move destination key already exists in the table (or its parent is non-table).
    #[error("migration target key {target:?} already exists when moving {source_key:?}")]
    Conflict {
        /// Source key being renamed or moved.
        source_key: String,
        /// Existing destination key.
        target: String,
    },
    /// A [`MigrationOp::MapValue`] callback encountered a value of the wrong TOML type.
    #[error("migration transform for key {key:?}: expected {expected}, found {found}")]
    UnexpectedType {
        /// Key being transformed.
        key: String,
        /// Expected TOML type class.
        expected: &'static str,
        /// Observed TOML type class.
        found: &'static str,
    },
    /// A [`MigrationOp::MapValue`] callback rejected a value's domain or format (never quotes the
    /// raw value).
    #[error("migration transform for key {key:?}: expected {expected}")]
    InvalidValue {
        /// Key being transformed.
        key: String,
        /// Static description of the expected format or domain.
        expected: &'static str,
    },
    /// A [`MigrationOp::MapValue`] callback returned an underlying typed error; redacted to
    /// [`MigrationError::RedactedTransform`] by the store whenever `key` is sensitive.
    #[error("migration transform failed for key {key:?}: {source}")]
    TransformSource {
        /// Key being transformed.
        key: String,
        /// Underlying typed error.
        #[source]
        source: Arc<dyn std::error::Error + Send + Sync>,
    },
    /// Redacted transform failure on a `sensitive` key (never holds a secret value or source).
    #[error("migration transform failed for sensitive key {key:?} (<redacted>)")]
    RedactedTransform {
        /// Sensitive key whose transform failed.
        key: String,
    },
}

impl PartialEq for MigrationError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::NoPath { from: a1, to: a2 }, Self::NoPath { from: b1, to: b2 })
            | (Self::InvalidStep { from: a1, to: a2 }, Self::InvalidStep { from: b1, to: b2 })
            | (
                Self::DuplicateStep { from: a1, to: a2 },
                Self::DuplicateStep { from: b1, to: b2 },
            )
            | (Self::Downgrade { from: a1, to: a2 }, Self::Downgrade { from: b1, to: b2 }) => {
                a1 == b1 && a2 == b2
            }
            (
                Self::Conflict {
                    source_key: a1,
                    target: a2,
                },
                Self::Conflict {
                    source_key: b1,
                    target: b2,
                },
            ) => a1 == b1 && a2 == b2,
            (
                Self::UnexpectedType {
                    key: a1,
                    expected: a2,
                    found: a3,
                },
                Self::UnexpectedType {
                    key: b1,
                    expected: b2,
                    found: b3,
                },
            ) => a1 == b1 && a2 == b2 && a3 == b3,
            (
                Self::InvalidValue {
                    key: a1,
                    expected: a2,
                },
                Self::InvalidValue {
                    key: b1,
                    expected: b2,
                },
            ) => a1 == b1 && a2 == b2,
            (
                Self::TransformSource {
                    key: a1,
                    source: a2,
                },
                Self::TransformSource {
                    key: b1,
                    source: b2,
                },
            ) => a1 == b1 && a2.to_string() == b2.to_string(),
            (Self::RedactedTransform { key: a }, Self::RedactedTransform { key: b }) => a == b,
            _ => false,
        }
    }
}

impl Eq for MigrationError {}

impl MigrationError {
    /// Static category name of this failure, safe for structured logs (never quotes values).
    pub(crate) const fn kind_name(&self) -> &'static str {
        match self {
            Self::NoPath { .. } => "no_path",
            Self::InvalidStep { .. } => "invalid_step",
            Self::DuplicateStep { .. } => "duplicate_step",
            Self::Downgrade { .. } => "downgrade",
            Self::Conflict { .. } => "conflict",
            Self::UnexpectedType { .. } => "unexpected_type",
            Self::InvalidValue { .. } => "invalid_value",
            Self::TransformSource { .. } => "transform_source",
            Self::RedactedTransform { .. } => "redacted_transform",
        }
    }
}

/// An item moved out of its source namespace by [`MigrationOp::Move`].
pub(crate) struct MovedItem {
    pub(crate) source_key: &'static str,
    pub(crate) to_namespace: &'static str,
    pub(crate) to: &'static str,
    pub(crate) item: Item,
}

/// Apply declarative migrations from version `from` to version `to` on `table` in memory.
///
/// On any error, `table` is rolled back to its exact pre-call contents.
///
/// # Errors
///
/// Returns [`MigrationError::InvalidStep`] if any step has `from >= to` or duplicates an existing
/// `(from, to)` pair, [`MigrationError::Downgrade`] if `from > to`, [`MigrationError::NoPath`] if
/// no chain reaches `to`, [`MigrationError::Conflict`] if a rename or move collides with an
/// existing key or scalar parent, or a transform error if a `MapValue` callback fails.
///
/// ```
/// use ouro_config::{Migration, MigrationOp, apply_migrations};
/// let mut table = toml_edit::Table::new();
/// table.insert("old", toml_edit::Item::Value(toml_edit::Value::from("ok")));
/// let ms = [Migration {
///     from: 1,
///     to: 2,
///     ops: &[MigrationOp::Rename { from: "old", to: "new" }],
/// }];
/// apply_migrations(&mut table, 1, 2, &ms)?;
/// assert_eq!(table.get("new").and_then(toml_edit::Item::as_str), Some("ok"));
/// # Ok::<(), ouro_config::MigrationError>(())
/// ```
pub fn apply_migrations(
    table: &mut Table,
    from: u32,
    to: u32,
    ms: &[Migration],
) -> Result<(), MigrationError> {
    let mut working = table.clone();
    let outcome = run_migrations(&mut working, from, to, ms, false)?;
    debug_assert!(outcome.moved.is_empty());
    *table = working;
    Ok(())
}

/// Output of [`apply_migrations_with_moves`]: cross-namespace moves plus relative source keys
/// explicitly removed, renamed, or moved by a step (for I9 conservation verification).
pub(crate) struct MigrationOutcome {
    pub(crate) moved: Vec<MovedItem>,
    pub(crate) removed_or_relocated: Vec<crate::KeyPath>,
}

/// Like [`apply_migrations`], but captures [`MigrationOp::Move`] targets separately so the store
/// can insert them into sibling namespaces of the same layer.
pub(crate) fn apply_migrations_with_moves(
    table: &mut Table,
    from: u32,
    to: u32,
    ms: &[Migration],
) -> Result<MigrationOutcome, MigrationError> {
    let mut working = table.clone();
    let outcome = run_migrations(&mut working, from, to, ms, true)?;
    *table = working;
    Ok(outcome)
}

/// Plan a valid migration chain from `from` to `to` via breadth-first search (shortest number of
/// steps; never dead-ends on branching graphs like `1=>3, 1=>2, 2=>4`, A-F8 / B-F20).
fn plan_chain(from: u32, to: u32, ms: &[Migration]) -> Result<Vec<usize>, MigrationError> {
    let mut seen_edges = BTreeSet::new();
    for step in ms {
        if step.from >= step.to {
            return Err(MigrationError::InvalidStep {
                from: step.from,
                to: step.to,
            });
        }
        if !seen_edges.insert((step.from, step.to)) {
            return Err(MigrationError::DuplicateStep {
                from: step.from,
                to: step.to,
            });
        }
    }
    if from > to {
        return Err(MigrationError::Downgrade { from, to });
    }
    if from == to {
        return Ok(Vec::new());
    }

    let mut queue = VecDeque::new();
    let mut prev: BTreeMap<u32, (u32, usize)> = BTreeMap::new();
    queue.push_back(from);
    while let Some(cur) = queue.pop_front() {
        if cur == to {
            break;
        }
        // Prefer larger target jumps first at the same BFS depth.
        let mut outgoing: Vec<(usize, u32)> = ms
            .iter()
            .enumerate()
            .filter(|(_, m)| m.from == cur && m.to <= to)
            .map(|(idx, m)| (idx, m.to))
            .collect();
        outgoing.sort_by_key(|a| std::cmp::Reverse(a.1));
        for (idx, next) in outgoing {
            if next != from && !prev.contains_key(&next) {
                prev.insert(next, (cur, idx));
                queue.push_back(next);
            }
        }
    }
    if !prev.contains_key(&to) {
        return Err(MigrationError::NoPath { from, to });
    }
    let mut chain = Vec::new();
    let mut cur = to;
    while cur != from {
        let Some(&(parent, idx)) = prev.get(&cur) else {
            return Err(MigrationError::NoPath { from, to });
        };
        chain.push(idx);
        cur = parent;
    }
    chain.reverse();
    Ok(chain)
}

/// Core transactional migration loop operating on a cloned working table.
fn run_migrations(
    working: &mut Table,
    from: u32,
    to: u32,
    ms: &[Migration],
    collect_moves: bool,
) -> Result<MigrationOutcome, MigrationError> {
    let chain = plan_chain(from, to, ms)?;
    if chain.is_empty() {
        return Ok(MigrationOutcome {
            moved: Vec::new(),
            removed_or_relocated: Vec::new(),
        });
    }
    let mut moved = Vec::new();
    let mut removed_or_relocated = Vec::new();
    for idx in chain {
        if let Some(step) = ms.get(idx) {
            for op in step.ops {
                match *op {
                    MigrationOp::Remove { key } => {
                        removed_or_relocated.push(crate::KeyPath::from_segments(
                            key.split('.').map(str::to_owned),
                        ));
                    }
                    MigrationOp::Rename { from: fk, .. } | MigrationOp::Move { from: fk, .. } => {
                        removed_or_relocated.push(crate::KeyPath::from_segments(
                            fk.split('.').map(str::to_owned),
                        ));
                    }
                    MigrationOp::MapValue { .. } => {}
                }
                apply_op(working, *op, collect_moves, &mut moved)?;
            }
        }
    }

    if working.contains_key("version") {
        working.insert("version", Item::Value(Value::from(i64::from(to))));
    }
    Ok(MigrationOutcome {
        moved,
        removed_or_relocated,
    })
}

/// Shared conflict guard for invariant I3 (B-F8): returns `true` when `segs` already exists in
/// `table` OR any proper prefix of `segs` is occupied by a non-table value (scalar/array/AoT),
/// which would otherwise be destroyed by inserting intermediate tables.
pub(crate) fn has_conflict(table: &Table, segs: &[&str]) -> bool {
    if get_dotted(table, segs).is_some() {
        return true;
    }
    let Some((first, rest)) = segs.split_first() else {
        return false;
    };
    let Some(mut cur) = table.get(first) else {
        return false;
    };
    for seg in rest {
        let Some(sub) = cur.as_table_like() else {
            return true;
        };
        let Some(next) = sub.get(seg) else {
            return false;
        };
        cur = next;
    }
    true
}

/// Execute one [`MigrationOp`] on `table`.
fn apply_op(
    table: &mut Table,
    op: MigrationOp,
    collect_moves: bool,
    moved: &mut Vec<MovedItem>,
) -> Result<(), MigrationError> {
    match op {
        MigrationOp::Rename { from, to } => {
            let from_segs: Vec<&str> = from.split('.').collect();
            let to_segs: Vec<&str> = to.split('.').collect();
            if get_dotted(table, &from_segs).is_none() {
                return Ok(());
            }
            if from_segs != to_segs && has_conflict(table, &to_segs) {
                return Err(MigrationError::Conflict {
                    source_key: from.to_owned(),
                    target: to.to_owned(),
                });
            }
            if let Some(item) = remove_dotted(table, &from_segs) {
                insert_dotted(table, &to_segs, item);
            }
            Ok(())
        }
        MigrationOp::Move {
            from,
            to_namespace,
            to,
        } => {
            let from_segs: Vec<&str> = from.split('.').collect();
            if get_dotted(table, &from_segs).is_none() {
                return Ok(());
            }
            if collect_moves {
                let target_path = moved_target_path(to_namespace, to);
                if moved.iter().any(|m| {
                    let existing = moved_target_path(m.to_namespace, m.to);
                    paths_overlap(&existing, &target_path)
                }) {
                    return Err(MigrationError::Conflict {
                        source_key: from.to_owned(),
                        target: format!("{to_namespace}.{to}"),
                    });
                }
                if let Some(item) = remove_dotted(table, &from_segs) {
                    moved.push(MovedItem {
                        source_key: from,
                        to_namespace,
                        to,
                        item,
                    });
                }
            } else {
                let mut target_segs: Vec<&str> = Vec::new();
                if !to_namespace.is_empty() {
                    target_segs.extend(to_namespace.split('.'));
                }
                target_segs.extend(to.split('.'));
                if has_conflict(table, &target_segs) {
                    return Err(MigrationError::Conflict {
                        source_key: from.to_owned(),
                        target: target_segs.join("."),
                    });
                }
                if let Some(item) = remove_dotted(table, &from_segs) {
                    insert_dotted(table, &target_segs, item);
                }
            }
            Ok(())
        }
        MigrationOp::Remove { key } => {
            let segs: Vec<&str> = key.split('.').collect();
            if remove_dotted(table, &segs).is_none() {
                tracing::trace!(key, "migration.remove_absent");
            }
            Ok(())
        }
        MigrationOp::MapValue { key, map } => {
            let segs: Vec<&str> = key.split('.').collect();
            if let Some(item) = get_dotted_mut(table, &segs) {
                map(item).map_err(|err| bind_transform_key(err, key))?;
            }
            Ok(())
        }
    }
}

/// Bind any transform failure returned by [`MigrationOp::MapValue`] to the declared `op.key`
/// rather than trusting a callback-supplied key string (invariant I1(c), D1B-F2).
fn bind_transform_key(err: MigrationError, declared_key: &str) -> MigrationError {
    let key = declared_key.to_owned();
    match err {
        MigrationError::UnexpectedType {
            expected, found, ..
        } => MigrationError::UnexpectedType {
            key,
            expected,
            found,
        },
        MigrationError::InvalidValue { expected, .. } => {
            MigrationError::InvalidValue { key, expected }
        }
        MigrationError::TransformSource { source, .. } => {
            MigrationError::TransformSource { key, source }
        }
        MigrationError::RedactedTransform { .. } => MigrationError::RedactedTransform { key },
        other => other,
    }
}

/// Build the full dotted [`crate::KeyPath`] of a [`MigrationOp::Move`] destination.
pub(crate) fn moved_target_path(to_namespace: &str, to: &str) -> crate::KeyPath {
    let mut segs: Vec<String> = Vec::new();
    if !to_namespace.is_empty() {
        segs.extend(to_namespace.split('.').map(str::to_owned));
    }
    segs.extend(to.split('.').map(str::to_owned));
    crate::KeyPath::from_segments(segs)
}

/// Whether two key paths are equal or one is an ancestor of the other (shared conflict check).
pub(crate) fn paths_overlap(a: &crate::KeyPath, b: &crate::KeyPath) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

/// Look up a dotted path inside `table`.
fn get_dotted<'a>(table: &'a Table, segs: &[&str]) -> Option<&'a Item> {
    let (first, rest) = segs.split_first()?;
    let mut item = table.get(first)?;
    for seg in rest {
        item = item.as_table_like()?.get(seg)?;
    }
    Some(item)
}

/// Mutably look up a dotted path inside `table`.
fn get_dotted_mut<'a>(table: &'a mut Table, segs: &[&str]) -> Option<&'a mut Item> {
    let (first, rest) = segs.split_first()?;
    let mut item = table.get_mut(first)?;
    for seg in rest {
        if item.as_value().is_some_and(Value::is_inline_table)
            && let Item::Value(Value::InlineTable(inline)) = std::mem::take(item)
        {
            *item = Item::Table(inline.into_table());
        }
        item = item.as_table_mut()?.get_mut(seg)?;
    }
    Some(item)
}

/// Remove and return the item at dotted path `segs` inside `table`.
fn remove_dotted(table: &mut Table, segs: &[&str]) -> Option<Item> {
    let (last, parents) = segs.split_last()?;
    let mut cur = table;
    for seg in parents {
        let entry = cur.get_mut(seg)?;
        if entry.as_value().is_some_and(Value::is_inline_table)
            && let Item::Value(Value::InlineTable(inline)) = std::mem::take(entry)
        {
            *entry = Item::Table(inline.into_table());
        }
        cur = entry.as_table_mut()?;
    }
    cur.remove(last)
}

/// Insert `item` at dotted path `segs` inside `table`, creating intermediate tables as needed.
fn insert_dotted(table: &mut Table, segs: &[&str], item: Item) {
    let Some((last, parents)) = segs.split_last() else {
        return;
    };
    let mut cur = table;
    for seg in parents {
        let entry = cur.entry(seg).or_insert_with(|| Item::Table(Table::new()));
        if !entry.is_table() {
            let converted = match std::mem::take(entry) {
                Item::Value(Value::InlineTable(inline)) => inline.into_table(),
                _ => Table::new(),
            };
            *entry = Item::Table(converted);
        }
        let Some(next) = entry.as_table_mut() else {
            return;
        };
        cur = next;
    }
    cur.insert(last, item);
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "unit tests for apply_migrations_with_moves"
)]
mod tests {
    use super::*;

    #[test]
    fn apply_migrations_with_moves_rejects_duplicate_target() {
        let mut table = "version = 1\na = 1\nb = 2\n"
            .parse::<toml_edit::DocumentMut>()
            .unwrap()
            .into_table();
        let ms = [Migration {
            from: 1,
            to: 2,
            ops: &[
                MigrationOp::Move {
                    from: "a",
                    to_namespace: "dst",
                    to: "slot",
                },
                MigrationOp::Move {
                    from: "b",
                    to_namespace: "dst",
                    to: "slot",
                },
            ],
        }];
        let err = apply_migrations_with_moves(&mut table, 1, 2, &ms)
            .err()
            .unwrap();
        assert!(matches!(err, MigrationError::Conflict { .. }), "{err:?}");
    }
}
