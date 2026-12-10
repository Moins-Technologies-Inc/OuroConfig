//! Declarative schema migrations: [`MigrationOp`], [`Migration`], [`MigrationError`], and
//! standalone [`apply_migrations`] (CORE-003 Slice 2b, E228).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use toml_edit::{Item, Table, Value};

use crate::key::KeyPath;
use crate::secret::{redact_diagnostic, redact_key_uris};

/// One declarative operation inside a [`Migration`] step.
#[derive(Clone, Copy)]
pub enum MigrationOp {
    /// Rename `from` to `to` within the same namespace table (dotted relative keys allowed).
    Rename {
        /// Source relative key path.
        from: &'static str,
        /// Destination relative key path.
        to: &'static str,
    },
    /// Move `from` to `(to_namespace, to)` (requires [`crate::Store::open`]; rejected by
    /// standalone [`apply_migrations`] with [`MigrationError::InvalidStep`]).
    Move {
        /// Source relative key path.
        from: &'static str,
        /// Target namespace (may equal the source namespace for an in-place move).
        to_namespace: &'static str,
        /// Target relative key path.
        to: &'static str,
    },
    /// Remove `key` (and its subtree if a table) from the namespace table.
    Remove {
        /// Relative key path to remove.
        key: &'static str,
    },
    /// Mutate `key`'s [`toml_edit::Item`] in place (scalar/table shape changes permitted).
    MapValue {
        /// Relative key path to transform.
        key: &'static str,
        /// Transformation callback.
        map: fn(&mut Item) -> Result<(), MigrationError>,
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

/// One version-to-version migration step (`from => to`).
#[derive(Debug, Clone, Copy)]
pub struct Migration {
    /// Source schema version (must be `< to`).
    pub from: u32,
    /// Target schema version (must be `> from`).
    pub to: u32,
    /// Operations executed sequentially.
    pub ops: &'static [MigrationOp],
}

/// Typed failure of [`apply_migrations`] or in-memory migration during [`crate::Store::open`].
///
/// Hand-written redacting [`fmt::Debug`] and [`fmt::Display`] ensure secret URIs never leak.
#[derive(Clone, PartialEq, Eq)]
pub enum MigrationError {
    /// File version is newer than target (`from > to`).
    Downgrade {
        /// File version.
        from: u32,
        /// Target version.
        to: u32,
    },
    /// No migration chain reaches `to` from `from`.
    NoPath {
        /// Start version.
        from: u32,
        /// Target version.
        to: u32,
    },
    /// A step has `from >= to`, an invalid key path, or uses `Move` in standalone mode.
    InvalidStep {
        /// Step start version.
        from: u32,
        /// Step target version.
        to: u32,
    },
    /// Two steps declare the same `(from, to)` transition.
    DuplicateStep {
        /// Start version.
        from: u32,
        /// Target version.
        to: u32,
    },
    /// A `Rename` or `Move` target collides with an existing key, scalar ancestor, or descendant.
    Conflict {
        /// Conflicting key path (redacted/URI-masked).
        key: KeyPath,
    },
    /// A `MapValue` callback rejected the value at `key`.
    InvalidValue {
        /// Declared key path of the `MapValue` op (redacted/URI-masked).
        key: KeyPath,
        /// Redacted diagnostic reason.
        reason: String,
    },
}

impl fmt::Debug for MigrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Downgrade { from, to } => f
                .debug_struct("Downgrade")
                .field("from", from)
                .field("to", to)
                .finish(),
            Self::NoPath { from, to } => f
                .debug_struct("NoPath")
                .field("from", from)
                .field("to", to)
                .finish(),
            Self::InvalidStep { from, to } => f
                .debug_struct("InvalidStep")
                .field("from", from)
                .field("to", to)
                .finish(),
            Self::DuplicateStep { from, to } => f
                .debug_struct("DuplicateStep")
                .field("from", from)
                .field("to", to)
                .finish(),
            Self::Conflict { key } => f
                .debug_struct("Conflict")
                .field("key", &redact_key_uris(key))
                .finish(),
            Self::InvalidValue { key, reason } => f
                .debug_struct("InvalidValue")
                .field("key", &redact_key_uris(key))
                .field("reason", &redact_diagnostic(reason))
                .finish(),
        }
    }
}

impl fmt::Display for MigrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Downgrade { from, to } => {
                write!(f, "cannot downgrade schema from v{from} to v{to}")
            }
            Self::NoPath { from, to } => {
                write!(f, "no migration path from v{from} to v{to}")
            }
            Self::InvalidStep { from, to } => {
                write!(f, "invalid migration step v{from} -> v{to}")
            }
            Self::DuplicateStep { from, to } => {
                write!(f, "duplicate migration step v{from} -> v{to}")
            }
            Self::Conflict { key } => {
                write!(f, "migration conflict at {}", redact_key_uris(key))
            }
            Self::InvalidValue { key, reason } => {
                write!(
                    f,
                    "migration rejected {}: {}",
                    redact_key_uris(key),
                    redact_diagnostic(reason)
                )
            }
        }
    }
}

impl std::error::Error for MigrationError {}

/// Plan the shortest migration chain from `from` to `to` via BFS (ties broken in `ms` order).
pub(crate) fn plan_chain(
    from: u32,
    to: u32,
    ms: &[Migration],
) -> Result<Vec<&Migration>, MigrationError> {
    let mut seen = BTreeSet::new();
    for step in ms {
        if step.from >= step.to {
            return Err(MigrationError::InvalidStep {
                from: step.from,
                to: step.to,
            });
        }
        if !seen.insert((step.from, step.to)) {
            return Err(MigrationError::DuplicateStep {
                from: step.from,
                to: step.to,
            });
        }
    }
    if from == to {
        return Ok(Vec::new());
    }
    if from > to {
        return Err(MigrationError::Downgrade { from, to });
    }
    let mut queue = VecDeque::new();
    let mut visited = BTreeSet::new();
    let mut parent: BTreeMap<u32, (u32, usize)> = BTreeMap::new();
    visited.insert(from);
    queue.push_back(from);
    while let Some(cur) = queue.pop_front() {
        if cur == to {
            let mut chain = Vec::new();
            let mut node = to;
            while node != from {
                let Some(&(prev, idx)) = parent.get(&node) else {
                    return Err(MigrationError::NoPath { from, to });
                };
                if let Some(step) = ms.get(idx) {
                    chain.push(step);
                }
                node = prev;
            }
            chain.reverse();
            return Ok(chain);
        }
        for (idx, step) in ms.iter().enumerate() {
            if step.from == cur && step.to <= to && visited.insert(step.to) {
                parent.insert(step.to, (cur, idx));
                queue.push_back(step.to);
            }
        }
    }
    Err(MigrationError::NoPath { from, to })
}

/// Apply declarative single-table migrations from `from` to `to` transactionally.
///
/// Rolls back `table` untouched on any error. Rejects [`MigrationOp::Move`] with
/// [`MigrationError::InvalidStep`] (multi-namespace moves require [`crate::Store::open`]).
///
/// ```
/// use ouro_config::{Migration, MigrationOp, apply_migrations};
/// let ms = [Migration {
///     from: 1,
///     to: 2,
///     ops: &[MigrationOp::Rename { from: "old", to: "new" }],
/// }];
/// let mut doc: toml_edit::DocumentMut = "old = 42\n".parse().unwrap();
/// apply_migrations(doc.as_table_mut(), 1, 2, &ms)?;
/// assert_eq!(doc["new"].as_integer(), Some(42));
/// assert!(doc.get("old").is_none());
/// # Ok::<(), ouro_config::MigrationError>(())
/// ```
pub fn apply_migrations(
    table: &mut Table,
    from: u32,
    to: u32,
    ms: &[Migration],
) -> Result<(), MigrationError> {
    let chain = plan_chain(from, to, ms)?;
    if chain.is_empty() {
        return Ok(());
    }
    let mut working = table.clone();
    for step in chain {
        for op in step.ops {
            match *op {
                MigrationOp::Rename { from: src, to: dst } => {
                    let src_kp = parse_rel(src, step)?;
                    let dst_kp = parse_rel(dst, step)?;
                    rename_in_table(&mut working, &src_kp, &dst_kp)?;
                }
                MigrationOp::Move { .. } => {
                    return Err(MigrationError::InvalidStep {
                        from: step.from,
                        to: step.to,
                    });
                }
                MigrationOp::Remove { key } => {
                    let kp = parse_rel(key, step)?;
                    let _ = remove_and_prune(&mut working, kp.segments());
                }
                MigrationOp::MapValue { key, map } => {
                    let kp = parse_rel(key, step)?;
                    if let Some(item) = get_mut_at(&mut working, kp.segments())
                        && let Err(err) = map(item)
                    {
                        return Err(bind_map_error(kp, err));
                    }
                }
            }
        }
    }
    *table = working;
    Ok(())
}

/// Bind a `MapValue` callback error to the declared `op.key` (ignoring any spoofed key, R34).
pub(crate) fn bind_map_error(declared_key: KeyPath, err: MigrationError) -> MigrationError {
    let reason = match err {
        MigrationError::InvalidValue { reason, .. } => redact_diagnostic(&reason),
        other => redact_diagnostic(&other.to_string()),
    };
    MigrationError::InvalidValue {
        key: redact_key_uris(&declared_key),
        reason,
    }
}

pub(crate) fn parse_rel(raw: &str, step: &Migration) -> Result<KeyPath, MigrationError> {
    KeyPath::parse(raw).map_err(|_| MigrationError::InvalidStep {
        from: step.from,
        to: step.to,
    })
}

/// Rename `src` to `dst` in `table` following E228 conflict & empty-parent pruning rules.
pub(crate) fn rename_in_table(
    table: &mut Table,
    src: &KeyPath,
    dst: &KeyPath,
) -> Result<(), MigrationError> {
    if src == dst {
        return Ok(());
    }
    let Some(item) = remove_and_prune(table, src.segments()) else {
        return Ok(());
    };
    insert_checked(table, dst, item)
}

/// Remove `segs` from `table` and prune any now-empty ancestor tables along the path.
pub(crate) fn remove_and_prune(table: &mut Table, segs: &[String]) -> Option<Item> {
    let (first, rest) = segs.split_first()?;
    if rest.is_empty() {
        return table.remove(first);
    }
    let child = table.get_mut(first)?;
    let removed = match child {
        Item::Table(sub) => remove_and_prune(sub, rest),
        Item::Value(Value::InlineTable(it)) => {
            let mut sub = std::mem::take(it).into_table();
            let r = remove_and_prune(&mut sub, rest);
            if r.is_some() {
                *child = Item::Table(sub);
            } else {
                *child = Item::Value(Value::InlineTable(sub.into_inline_table()));
            }
            r
        }
        _ => return None,
    };
    if removed.is_some() && child.as_table().is_some_and(Table::is_empty) {
        table.remove(first);
    }
    removed
}

/// Insert `item` at `dst`, failing with `MigrationError::Conflict` if `dst` already exists,
/// any proper ancestor of `dst` is a non-table, or any descendant of `dst` exists.
pub(crate) fn insert_checked(
    table: &mut Table,
    dst: &KeyPath,
    item: Item,
) -> Result<(), MigrationError> {
    let Some((last, parents)) = dst.segments().split_last() else {
        return Err(MigrationError::Conflict { key: dst.clone() });
    };
    // First validate all ancestors without mutating so we leave no partial tables on conflict.
    {
        let mut cur: &Table = table;
        for seg in parents {
            match cur.get(seg) {
                None => break,
                Some(Item::Table(sub)) => cur = sub,
                Some(Item::Value(Value::InlineTable(_))) => {
                    // Valid table-like ancestor; will be promoted below.
                    break;
                }
                Some(_) => {
                    return Err(MigrationError::Conflict {
                        key: redact_key_uris(dst),
                    });
                }
            }
        }
    }
    // Walk and check for existing target or non-table ancestor (including through inline tables).
    let mut cur = table;
    for seg in parents {
        if let Some(existing) = cur.get_mut(seg) {
            if let Item::Value(Value::InlineTable(it)) = existing {
                let converted = std::mem::take(it).into_table();
                *existing = Item::Table(converted);
            }
            if !existing.is_table() {
                return Err(MigrationError::Conflict {
                    key: redact_key_uris(dst),
                });
            }
        } else {
            cur.insert(seg, Item::Table(Table::new()));
        }
        let Some(next) = cur.get_mut(seg).and_then(Item::as_table_mut) else {
            return Err(MigrationError::Conflict {
                key: redact_key_uris(dst),
            });
        };
        cur = next;
    }
    if cur.contains_key(last) {
        return Err(MigrationError::Conflict {
            key: redact_key_uris(dst),
        });
    }
    cur.insert(last, item);
    Ok(())
}

/// Mutable lookup at `segs` (converting intermediate inline tables to tables if needed).
pub(crate) fn get_mut_at<'a>(table: &'a mut Table, segs: &[String]) -> Option<&'a mut Item> {
    let (last, parents) = segs.split_last()?;
    let mut cur = table;
    for seg in parents {
        let entry = cur.get_mut(seg)?;
        if let Item::Value(Value::InlineTable(it)) = entry {
            let converted = std::mem::take(it).into_table();
            *entry = Item::Table(converted);
        }
        cur = entry.as_table_mut()?;
    }
    cur.get_mut(last)
}
