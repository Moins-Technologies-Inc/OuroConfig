//! Deterministic merge of layer inputs with per-key provenance.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use toml_edit::{Item, Table, Value};

use super::layers::LayerInput;
use crate::key::{Contribution, KeyPath};

/// One accepted contribution and the index of its input.
#[derive(Debug, Clone)]
pub(crate) struct Prov {
    pub(crate) input: usize,
    pub(crate) contribution: Contribution,
}

/// The merged table and, per leaf key, the accepted contributions from lowest to highest.
#[derive(Debug, Clone, Default)]
pub(crate) struct Merged {
    pub(crate) table: Table,
    pub(crate) provenance: BTreeMap<KeyPath, Vec<Prov>>,
}

/// Remove every proper ancestor or proper descendant of `key` from `provenance` in
/// O(depth * log N + removed * log N) time (invariant I4, B-F7).
///
/// Lexicographic `Ord` on `KeyPath` (`Vec<String>`) places every proper descendant of `key`
/// contiguously right after `key` in the `BTreeMap`.
fn remove_conflicting_provenance(provenance: &mut BTreeMap<KeyPath, Vec<Prov>>, key: &KeyPath) {
    let segs = key.segments();
    for len in 1..segs.len() {
        let ancestor = KeyPath::from_segments(segs.iter().take(len).cloned());
        provenance.remove(&ancestor);
    }
    let descendants: Vec<KeyPath> = provenance
        .range((Bound::Excluded(key), Bound::Unbounded))
        .take_while(|(k, _)| k.starts_with(key))
        .map(|(k, _)| k.clone())
        .collect();
    for desc in descendants {
        provenance.remove(&desc);
    }
}

/// Merge `inputs` from lowest to highest, skipping the `(input, key)` pairs in `excluded`.
///
/// Tables merge key by key; scalars and arrays are replaced whole. A key replaced by a value of
/// another shape drops the provenance of its old descendants (or ancestors).
pub(crate) fn merge(inputs: &[LayerInput], excluded: &BTreeSet<(usize, KeyPath)>) -> Merged {
    let mut merged = Merged::default();
    for (index, input) in inputs.iter().enumerate() {
        for leaf in &input.leaves {
            if excluded.contains(&(index, leaf.key.clone())) {
                continue;
            }
            insert(&mut merged.table, &leaf.key, leaf.item.clone());
            remove_conflicting_provenance(&mut merged.provenance, &leaf.key);
            merged
                .provenance
                .entry(leaf.key.clone())
                .or_default()
                .push(Prov {
                    input: index,
                    contribution: input.contribution(leaf),
                });
        }
    }
    merged
}

/// Insert `item` at `key`, creating (or replacing non-table values with) parent tables.
pub(crate) fn insert(root: &mut Table, key: &KeyPath, item: Item) {
    let Some((last, parents)) = key.segments().split_last() else {
        return;
    };
    let mut table = root;
    for segment in parents {
        let entry = table
            .entry(segment)
            .or_insert_with(|| Item::Table(Table::new()));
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
        table = next;
    }
    table.insert(last, item);
}

/// The item at `key`, if any.
pub(crate) fn item_at<'a>(root: &'a Table, key: &KeyPath) -> Option<&'a Item> {
    let (first, rest) = key.segments().split_first()?;
    let mut item = root.get(first)?;
    for segment in rest {
        item = item.as_table_like()?.get(segment)?;
    }
    Some(item)
}

/// The table of `namespace` (dotted allowed), or an empty table.
pub(crate) fn namespace_table(root: &Table, namespace: &str) -> Table {
    let key = KeyPath::from_segments(namespace.split('.'));
    item_at(root, &key)
        .and_then(Item::as_table)
        .cloned()
        .unwrap_or_default()
}

/// The path of `key` relative to `namespace`, if `key` lies inside it.
pub(crate) fn relative_to(key: &KeyPath, namespace: &str) -> Option<KeyPath> {
    let ns = KeyPath::from_segments(namespace.split('.'));
    if !key.starts_with(&ns) || key == &ns {
        return None;
    }
    Some(KeyPath::from_segments(
        key.segments().iter().skip(ns.segments().len()).cloned(),
    ))
}
