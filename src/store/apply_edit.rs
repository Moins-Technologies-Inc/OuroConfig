//! Format-preserving `toml_edit::DocumentMut` editing, schema-guided value parsing,
//! conflict key-overlap detection, and redacted diff generation for [`crate::Store::apply`].

use std::collections::{BTreeMap, BTreeSet};

use toml_edit::{Document, DocumentMut, InlineTable, Item, Table, Value};

use super::apply::Edit;
use super::layers::{parse_leaves, walk};
use super::merge::{insert, item_at};
use crate::DevBacktrace;
use crate::error::{ConfigError, DecodeErrorKind, Location};
use crate::key::{KeyMeta, KeyPath};
use crate::secret::{
    REDACTED, REF_MASK, is_key_sensitive, redact_diagnostic, redact_key_path, sensitive_ns_of,
};
use crate::types::items_semantically_equal;

/// Parse a `Set` value as a TOML literal (`true`, `42`, `"x"`, `[1, 2]`, `{ a = 1 }`), falling
/// back to a bare string only when the schema type allows strings or string enums (never shell
/// or env expansion).
pub(crate) fn parse_edit_value(
    raw: &str,
    meta: Option<&KeyMeta>,
    location: &Location,
    safe_key: &KeyPath,
) -> Result<Value, ConfigError> {
    if let Ok(val) = raw.trim().parse::<Value>() {
        return Ok(val);
    }
    if allows_bare_string(meta) {
        return Ok(Value::from(raw));
    }
    Err(ConfigError::Deserialize {
        key: safe_key.clone(),
        location: location.clone(),
        kind: DecodeErrorKind::TypeMismatch,
        expected: meta.map(|m| m.type_name),
        backtrace: DevBacktrace::capture(),
    })
}

/// Whether `meta` permits bare-string fallback when TOML literal parsing fails.
///
/// Rejects known non-string numeric, boolean, and collection types so e.g. `fps = not_a_number`
/// fails immediately with `TypeMismatch`, while permitting `String`, `PathBuf`, `SecretRef`,
/// `Option<String>`, string enums (`ModeChoice`, `AdapterChoice`, ...), and nested keys whose
/// leaf type is validated by `Section` deserialisation.
fn allows_bare_string(meta: Option<&KeyMeta>) -> bool {
    let Some(meta) = meta else {
        return true;
    };
    type_allows_bare_string(meta.type_name)
}

fn type_allows_bare_string(ty: &str) -> bool {
    let trimmed = ty.trim();
    if let Some(inner) = trimmed
        .strip_prefix("Option<")
        .and_then(|s| s.strip_suffix('>'))
    {
        return type_allows_bare_string(inner);
    }
    if let Some(inner) = trimmed
        .strip_prefix("std::option::Option<")
        .and_then(|s| s.strip_suffix('>'))
    {
        return type_allows_bare_string(inner);
    }
    if trimmed.starts_with('[') || trimmed.starts_with('(') {
        return false;
    }
    let head = trimmed.split('<').next().unwrap_or(trimmed).trim();
    let base = head.rsplit("::").next().unwrap_or(head);
    !matches!(
        base,
        "bool"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "f32"
            | "f64"
            | "NonZeroU8"
            | "NonZeroU16"
            | "NonZeroU32"
            | "NonZeroU64"
            | "NonZeroU128"
            | "NonZeroUsize"
            | "NonZeroI8"
            | "NonZeroI16"
            | "NonZeroI32"
            | "NonZeroI64"
            | "NonZeroI128"
            | "NonZeroIsize"
            | "Vec"
            | "VecDeque"
            | "BTreeMap"
            | "HashMap"
            | "BTreeSet"
            | "HashSet"
            | "EnumMap"
            | "DynamicTable"
            | "Duration"
    )
}

/// Apply parsed edits (`Some(Value)` = `Set`, `None` = `Unset`) to `doc` in-place, preserving
/// formatting, inline tables, arrays of tables, CRLF line endings, and trailing comments.
pub(crate) fn apply_edits_to_doc(doc: &mut DocumentMut, edits: &[(KeyPath, Option<Value>)]) {
    for (key, op) in edits {
        match op {
            Some(val) => set_in_table(doc.as_table_mut(), key.segments(), val.clone()),
            None => unset_in_table(doc.as_table_mut(), key.segments()),
        }
    }
}

fn set_in_table(root: &mut Table, segments: &[String], value: Value) {
    let Some((last, parents)) = segments.split_last() else {
        return;
    };
    let mut table = root;
    for (idx, seg) in parents.iter().enumerate() {
        let existing_is_inline = table
            .get(seg)
            .and_then(Item::as_value)
            .is_some_and(Value::is_inline_table);
        if existing_is_inline {
            if let Some(inline) = table
                .get_mut(seg)
                .and_then(Item::as_value_mut)
                .and_then(Value::as_inline_table_mut)
                && let Some(rem) = segments.get(idx + 1..)
            {
                set_in_inline(inline, rem, value);
            }
            return;
        }
        let is_intermediate = idx + 1 < parents.len();
        let entry = table.entry(seg).or_insert_with(|| {
            let mut t = Table::new();
            if is_intermediate {
                t.set_implicit(true);
            }
            Item::Table(t)
        });
        if !entry.is_table() {
            let mut t = Table::new();
            if is_intermediate {
                t.set_implicit(true);
            }
            *entry = Item::Table(t);
        }
        let Some(next) = entry.as_table_mut() else {
            return;
        };
        table = next;
    }

    if let Some(Item::Value(existing)) = table.get_mut(last) {
        let decor = existing.decor().clone();
        *existing = value;
        *existing.decor_mut() = decor;
    } else {
        table.insert(last, Item::Value(value));
    }
}

fn set_in_inline(inline: &mut InlineTable, segments: &[String], value: Value) {
    let Some((last, parents)) = segments.split_last() else {
        return;
    };
    let mut current = inline;
    for seg in parents {
        if !current.contains_key(seg) {
            current.insert(seg, Value::InlineTable(InlineTable::new()));
        }
        let Some(next) = current.get_mut(seg).and_then(Value::as_inline_table_mut) else {
            return;
        };
        current = next;
    }
    if let Some(existing) = current.get_mut(last) {
        let decor = existing.decor().clone();
        *existing = value;
        *existing.decor_mut() = decor;
    } else {
        current.insert(last, value);
    }
}

fn unset_in_table(root: &mut Table, segments: &[String]) {
    let Some((last, parents)) = segments.split_last() else {
        return;
    };
    let mut table = root;
    for (idx, seg) in parents.iter().enumerate() {
        let existing_is_inline = table
            .get(seg)
            .and_then(Item::as_value)
            .is_some_and(Value::is_inline_table);
        if existing_is_inline {
            if let Some(inline) = table
                .get_mut(seg)
                .and_then(Item::as_value_mut)
                .and_then(Value::as_inline_table_mut)
                && let Some(rem) = segments.get(idx + 1..)
            {
                unset_in_inline(inline, rem);
            }
            return;
        }
        let Some(next) = table.get_mut(seg).and_then(Item::as_table_mut) else {
            return;
        };
        table = next;
    }
    table.remove(last);
}

fn unset_in_inline(inline: &mut InlineTable, segments: &[String]) {
    let Some((last, parents)) = segments.split_last() else {
        return;
    };
    let mut current = inline;
    for seg in parents {
        let Some(next) = current.get_mut(seg).and_then(Value::as_inline_table_mut) else {
            return;
        };
        current = next;
    }
    // Preserve trailing space before `}` (which sits on the last entry's suffix).
    let tail = current
        .iter()
        .last()
        .and_then(|(_, v)| v.decor().suffix().cloned());
    current.remove(last);
    if let (Some(tail), Some((_, new_last))) = (tail, current.iter_mut().last()) {
        new_last.decor_mut().set_suffix(tail);
    }
}

/// Whether any key targeted by `edits` (or any overlapping ancestor/descendant) changed between
/// `base_bytes` and `disk_bytes`.
pub(crate) fn targeted_keys_changed(
    base_bytes: Option<&[u8]>,
    disk_bytes: Option<&[u8]>,
    edits: &[Edit<'_>],
) -> bool {
    let base_table = bytes_to_merged_table(base_bytes);
    let disk_table = bytes_to_merged_table(disk_bytes);
    for edit in edits {
        let a = item_at(&base_table, edit.key);
        let b = item_at(&disk_table, edit.key);
        if !items_semantically_equal(a, b) {
            return true;
        }
        // Also detect changes to any ancestor of `edit.key` (e.g. parent table replaced).
        let segs = edit.key.segments();
        for len in 1..segs.len() {
            if let Some(prefix) = segs.get(..len) {
                let anc = KeyPath::from_segments(prefix.iter().cloned());
                let a_is_tbl =
                    item_at(&base_table, &anc).is_some_and(|i| i.as_table_like().is_some());
                let b_is_tbl =
                    item_at(&disk_table, &anc).is_some_and(|i| i.as_table_like().is_some());
                if a_is_tbl != b_is_tbl {
                    return true;
                }
            }
        }
    }
    false
}

fn bytes_to_merged_table(bytes: Option<&[u8]>) -> Table {
    let Some(bytes) = bytes else {
        return Table::new();
    };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Table::new();
    };
    let Ok(doc) = Document::parse(text.to_owned()) else {
        return Table::new();
    };
    let mut leaves = Vec::new();
    walk(
        doc.as_table(),
        &KeyPath::from_segments(Vec::<String>::new()),
        None,
        &mut leaves,
    );
    let mut out = Table::new();
    for leaf in leaves {
        insert(&mut out, &leaf.key, leaf.item);
    }
    out
}

/// Compute a concise line diff between `old_bytes` and `new_bytes` with sensitive keys,
/// sensitive namespaces, and `SecretRef` URIs redacted.
///
/// Diffs raw lines first so a change between two different sensitive values still produces
/// `-key = <redacted>` / `+key = <redacted>` without ever exposing either secret.
pub(crate) fn redacted_diff(
    old_bytes: &[u8],
    new_bytes: &[u8],
    sensitive_ns: &BTreeSet<&'static str>,
    sensitive_keys: &BTreeSet<KeyPath>,
    known_keys: &BTreeSet<KeyPath>,
) -> String {
    if old_bytes == new_bytes {
        return String::new();
    }
    let old_raw = String::from_utf8_lossy(old_bytes);
    let new_raw = String::from_utf8_lossy(new_bytes);
    let old_raw_lines: Vec<&str> = old_raw.lines().collect();
    let new_raw_lines: Vec<&str> = new_raw.lines().collect();
    let old_redacted = redact_document_lines(old_bytes, sensitive_ns, sensitive_keys, known_keys);
    let new_redacted = redact_document_lines(new_bytes, sensitive_ns, sensitive_keys, known_keys);

    let prefix = old_raw_lines
        .iter()
        .zip(new_raw_lines.iter())
        .take_while(|(a, b)| a == b)
        .count();
    let old_rem = old_raw_lines.get(prefix..).unwrap_or_default();
    let new_rem = new_raw_lines.get(prefix..).unwrap_or_default();
    let suffix = old_rem
        .iter()
        .rev()
        .zip(new_rem.iter().rev())
        .take_while(|(a, b)| a == b)
        .count();

    let o_end = old_raw_lines.len().saturating_sub(suffix);
    let n_end = new_raw_lines.len().saturating_sub(suffix);
    let o_slice = old_raw_lines.get(prefix..o_end).unwrap_or_default();
    let n_slice = new_raw_lines.get(prefix..n_end).unwrap_or_default();
    if o_slice.is_empty() && n_slice.is_empty() {
        return String::new();
    }

    let mut counts: BTreeMap<&str, isize> = BTreeMap::new();
    for line in o_slice {
        *counts.entry(*line).or_insert(0) += 1;
    }
    for line in n_slice {
        *counts.entry(*line).or_insert(0) -= 1;
    }

    let mut out = String::new();
    for (rel_idx, raw_line) in o_slice.iter().enumerate() {
        if counts.get(*raw_line).copied().unwrap_or(0) > 0 {
            let shown = old_redacted
                .get(prefix + rel_idx)
                .map_or(REDACTED, String::as_str);
            out.push('-');
            out.push_str(shown);
            out.push('\n');
        }
    }
    for (rel_idx, raw_line) in n_slice.iter().enumerate() {
        if counts.get(*raw_line).copied().unwrap_or(0) < 0 {
            let shown = new_redacted
                .get(prefix + rel_idx)
                .map_or(REDACTED, String::as_str);
            out.push('+');
            out.push_str(shown);
            out.push('\n');
        }
    }
    if out.is_empty() {
        for rel_idx in 0..o_slice.len() {
            let shown = old_redacted
                .get(prefix + rel_idx)
                .map_or(REDACTED, String::as_str);
            out.push('-');
            out.push_str(shown);
            out.push('\n');
        }
        for rel_idx in 0..n_slice.len() {
            let shown = new_redacted
                .get(prefix + rel_idx)
                .map_or(REDACTED, String::as_str);
            out.push('+');
            out.push_str(shown);
            out.push('\n');
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SensitiveLine {
    /// First line of a registered sensitive key: redact value and apply URI masking to `lhs`.
    ExactKey,
    /// First line of a sub-key beneath a sensitive key/namespace: clamp `lhs` to `<redacted>`.
    ClampedKey,
    /// Continuation line of a multi-line sensitive value: redact entire line.
    Continuation,
}

fn format_redacted_header_path(path: &KeyPath) -> String {
    path.segments()
        .iter()
        .map(|seg| {
            if seg == REDACTED || seg == REF_MASK {
                seg.clone()
            } else {
                KeyPath::from_segments([seg.clone()]).to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

fn collect_sensitive_headers(
    table: &Table,
    prefix: &KeyPath,
    text: &str,
    sensitive_ns: &BTreeSet<&'static str>,
    sensitive_keys: &BTreeSet<KeyPath>,
    known_keys: &BTreeSet<KeyPath>,
    out: &mut BTreeMap<u32, String>,
) {
    for (name, item) in table.iter() {
        let key = prefix.child(name);
        match item {
            Item::Table(sub) => {
                if !sub.is_implicit()
                    && let Some(span) = sub.span()
                {
                    let redacted = redact_key_path(&key, sensitive_ns, sensitive_keys, known_keys);
                    if redacted != key {
                        let line_num = crate::toml::line_col(text, span.start).0;
                        out.insert(
                            line_num,
                            format!("[{}]", format_redacted_header_path(&redacted)),
                        );
                    }
                }
                collect_sensitive_headers(
                    sub,
                    &key,
                    text,
                    sensitive_ns,
                    sensitive_keys,
                    known_keys,
                    out,
                );
            }
            Item::ArrayOfTables(aot) => {
                for sub in aot {
                    if let Some(span) = sub.span() {
                        let redacted =
                            redact_key_path(&key, sensitive_ns, sensitive_keys, known_keys);
                        if redacted != key {
                            let line_num = crate::toml::line_col(text, span.start).0;
                            out.insert(
                                line_num,
                                format!("[[{}]]", format_redacted_header_path(&redacted)),
                            );
                        }
                    }
                    collect_sensitive_headers(
                        sub,
                        &key,
                        text,
                        sensitive_ns,
                        sensitive_keys,
                        known_keys,
                        out,
                    );
                }
            }
            _ => {}
        }
    }
}

fn redact_document_lines(
    bytes: &[u8],
    sensitive_ns: &BTreeSet<&'static str>,
    sensitive_keys: &BTreeSet<KeyPath>,
    known_keys: &BTreeSet<KeyPath>,
) -> Vec<String> {
    let text = String::from_utf8_lossy(bytes);
    let mut sensitive_lines: BTreeMap<u32, SensitiveLine> = BTreeMap::new();
    let mut header_redactions: BTreeMap<u32, String> = BTreeMap::new();
    if let Ok((leaves, doc)) = parse_leaves(bytes) {
        collect_sensitive_headers(
            doc.as_table(),
            &KeyPath::from_segments(Vec::<String>::new()),
            &text,
            sensitive_ns,
            sensitive_keys,
            known_keys,
            &mut header_redactions,
        );
        for leaf in leaves {
            let is_sens = is_key_sensitive(&leaf.key, sensitive_keys)
                || sensitive_ns_of(&leaf.key, sensitive_ns).is_some();
            if is_sens && let Some((first, last)) = leaf.lines {
                let clamped = redact_key_path(&leaf.key, sensitive_ns, sensitive_keys, known_keys)
                    != leaf.key;
                let first_kind = if clamped {
                    SensitiveLine::ClampedKey
                } else {
                    SensitiveLine::ExactKey
                };
                sensitive_lines
                    .entry(first)
                    .and_modify(|existing| {
                        if first_kind == SensitiveLine::ClampedKey {
                            *existing = SensitiveLine::ClampedKey;
                        }
                    })
                    .or_insert(first_kind);
                for n in first.saturating_add(1)..=last {
                    sensitive_lines.insert(n, SensitiveLine::Continuation);
                }
            }
        }
    }
    let mut out = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let num = u32::try_from(idx).unwrap_or(u32::MAX).saturating_add(1);
        if let Some(header) = header_redactions.get(&num) {
            out.push(header.clone());
        } else if let Some(kind) = sensitive_lines.get(&num) {
            match kind {
                SensitiveLine::ExactKey => {
                    if let Some((lhs, _)) = raw_line.split_once('=') {
                        out.push(format!(
                            "{} = {REDACTED}",
                            redact_diagnostic(lhs.trim_end())
                        ));
                    } else {
                        out.push(REDACTED.to_owned());
                    }
                }
                SensitiveLine::ClampedKey => {
                    if raw_line.contains('=') {
                        out.push(format!("{REDACTED} = {REDACTED}"));
                    } else {
                        out.push(REDACTED.to_owned());
                    }
                }
                SensitiveLine::Continuation => {
                    out.push(REDACTED.to_owned());
                }
            }
        } else {
            out.push(redact_diagnostic(raw_line));
        }
    }
    out
}
