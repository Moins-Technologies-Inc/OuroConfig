//! Confirmed repair of a broken User-trust layer file (owner rule D5, E16).

use std::collections::BTreeMap;
use std::ffi::CString;
use std::ops::Range;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use toml_edit::{InlineTable, Item, TableLike, Value};

use super::layers::{LayerFile, Refused, display_item, line_col, walk};
use super::{RepairOutcome, RepairPlan, Trust, WritableLayer};
use crate::DevBacktrace;
use crate::error::ConfigError;
use crate::fs::{Dir, Expect, FsOps, ModeSpec, WriteOpts, atomic_replace, fingerprint};
use crate::key::{KeyPath, Layer};

/// Shared write-refusal guard for files containing a newer-than-binary namespace (invariant I2,
/// CORE-003 acceptance 6).
pub(crate) fn check_newer_version(file: &LayerFile) -> Result<(), ConfigError> {
    if let Some(nv) = file.newer_versions.first() {
        return Err(ConfigError::NewerVersion {
            namespace: nv.namespace,
            found: nv.found,
            supported: nv.supported,
        });
    }
    Ok(())
}

/// Plan, confirm and apply the repair of `layer` among `files`.
pub(crate) fn repair<F: FsOps>(
    fs: &F,
    trust: Trust,
    files: &[LayerFile],
    layer: WritableLayer,
    confirm: impl FnOnce(&RepairPlan) -> bool,
) -> Result<RepairOutcome, ConfigError> {
    if trust == Trust::System {
        return Err(ConfigError::ReadOnlyTrust { trust });
    }
    let wanted = match layer {
        WritableLayer::User => Layer::User,
        WritableLayer::Host => Layer::Host,
        WritableLayer::Runtime => Layer::Runtime,
    };
    let Some(file) = files.iter().find(|f| f.layer == wanted && f.writable) else {
        return Ok(RepairOutcome::NothingToRepair);
    };
    check_newer_version(file)?;
    if file.syntax.is_none() && file.invalid.is_empty() {
        return Ok(RepairOutcome::NothingToRepair);
    }
    let (Some(parent), Some(file_name)) = (file.path.parent(), file.path.file_name()) else {
        return Ok(RepairOutcome::NothingToRepair);
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut backup_name = file_name.to_os_string();
    backup_name.push(format!(".bak-{now}"));
    let backup = parent.join(&backup_name);
    let contents = regenerate(file, &backup_name.to_string_lossy(), now);
    if file.syntax.is_none() {
        let original = String::from_utf8_lossy(&file.bytes);
        if !only_comments_out(&original, &contents, &file.invalid) {
            // Defence in depth behind the escaping of comments (review N1): never write a
            // repair that would activate a key or change a value.
            tracing::error!(path = %file.path.display(), "config.repair_refused");
            return Err(ConfigError::RepairRefused {
                path: file.path.clone(),
            });
        }
    }
    let plan = RepairPlan {
        path: file.path.clone(),
        backup: backup.clone(),
        contents,
        reasons: reasons(file),
    };
    if !confirm(&plan) {
        tracing::info!(path = %file.path.display(), "config.repair_declined");
        return Ok(RepairOutcome::Declined);
    }
    let current = std::fs::read(&file.path).map_err(|source| io_error(&file.path, source))?;
    if current != file.bytes {
        return Err(ConfigError::Changed {
            path: file.path.clone(),
        });
    }
    let dir = Dir::open_user(fs, parent)?;
    let name = c_name(file_name.as_bytes(), &file.path)?;
    let stat = fs
        .fstatat_nofollow(dir.as_fd(), &name)
        .map_err(|source| io_error(&file.path, source))?
        .ok_or_else(|| ConfigError::Changed {
            path: file.path.clone(),
        })?;
    let expect = Expect::Fingerprint(fingerprint(&stat, &file.bytes));
    let backup_opts = WriteOpts {
        mode: ModeSpec::Exact(0o600),
        ..WriteOpts::default()
    };
    let backup_c = c_name(backup_name.as_bytes(), &backup)?;
    atomic_replace(
        fs,
        &dir,
        &backup_c,
        &file.bytes,
        &backup_opts,
        &Expect::Absent,
    )?;
    tracing::info!(path = %backup.display(), "config.repair_backup_written");
    atomic_replace(
        fs,
        &dir,
        &name,
        plan.contents.as_bytes(),
        &WriteOpts::default(),
        &expect,
    )?;
    tracing::info!(path = %file.path.display(), problems = plan.reasons.len(), "config.repaired");
    Ok(RepairOutcome::Repaired {
        path: file.path.clone(),
        backup,
    })
}

/// The regenerated content: a header for an unparseable file (defaults apply), otherwise the
/// original bytes with every refused key's lines commented out. A refused key inside a
/// one-line inline table that also holds valid keys keeps those siblings: the original line is
/// commented out and followed by the same line with only the refused entries removed (review
/// m1, acceptance 15).
fn regenerate(file: &LayerFile, backup_name: &str, now: u64) -> String {
    if let Some(reason) = &file.syntax {
        return format!(
            "# ouro: regenerated by repair at {now}: the file did not parse ({}).\n\
             # ouro: the broken file is kept as {backup_name}; compiled defaults apply.\n",
            one_line(reason)
        );
    }
    let text = String::from_utf8_lossy(&file.bytes);
    let edits = inline_edits(&text, &file.invalid);
    let mut out = String::with_capacity(text.len() + 64);
    for (index, line) in text.split_inclusive('\n').enumerate() {
        let number = u32::try_from(index).unwrap_or(u32::MAX).saturating_add(1);
        if let Some(edit) = edits.iter().find(|e| e.lines.contains(&number)) {
            push_commented(&mut out, &edit.reasons, line);
            if number == edit.lines.end.saturating_sub(1) {
                if !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push_str(&edit.replacement);
            }
            continue;
        }
        let refused = file.invalid.iter().find(|r| {
            r.lines
                .is_some_and(|(first, last)| (first..=last).contains(&number))
        });
        match refused {
            Some(refused) => push_commented(&mut out, &one_line(&refused.reason), line),
            None => out.push_str(line),
        }
    }
    out
}

/// `# ouro: invalid (<reason>): <line>`. The reason is one comment line whatever it holds:
/// every control character, line breaks included, is escaped (review N1).
fn push_commented(out: &mut String, reason: &str, line: &str) {
    out.push_str("# ouro: invalid (");
    out.push_str(&comment_text(reason).replace("): ", ") "));
    out.push_str("): ");
    out.push_str(line);
}

/// `text` with every control character escaped (`\n`, `\u{1b}`), so it can never end a TOML
/// comment or a line.
fn comment_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// A key-value line whose inline table loses its refused entries.
struct InlineEdit {
    /// Lines (1-based, end exclusive) the original key-value occupies.
    lines: Range<u32>,
    /// Those lines with the refused entries removed from the inline table.
    replacement: String,
    /// The refused entries and why, on one line.
    reasons: String,
}

/// The edits for refused keys that sit inside an inline table beside valid keys.
fn inline_edits(text: &str, refused: &[Refused]) -> Vec<InlineEdit> {
    let Ok(spanned) = toml_edit::Document::parse(text.to_owned()) else {
        return Vec::new();
    };
    let mut groups: BTreeMap<Vec<String>, Vec<&Refused>> = BTreeMap::new();
    for entry in refused {
        let segments = entry.key.segments();
        if let Some(root) =
            inline_root(spanned.as_table(), segments).and_then(|n| segments.get(..n))
        {
            groups.entry(root.to_vec()).or_default().push(entry);
        }
    }
    let mut planned = Vec::new();
    for (root, entries) in groups {
        let Some(item) = item_at(spanned.as_table(), &root) else {
            continue;
        };
        let (Some(span), Some(table)) = (item.span(), item.as_table_like()) else {
            continue;
        };
        let mut leaves = Vec::new();
        walk(
            table,
            &KeyPath::from_segments(root.iter().cloned()),
            None,
            &mut leaves,
        );
        if leaves
            .iter()
            .all(|l| entries.iter().any(|e| e.key == l.key))
        {
            continue;
        }
        planned.push((root, entries, span));
    }
    let mut doc = spanned.into_mut();
    let mut edits = Vec::new();
    for (root, entries, span) in planned {
        let Some(table) = inline_at_mut(doc.as_table_mut(), &root) else {
            continue;
        };
        // The whitespace before `}` sits on the last entry; keep it when that entry goes.
        let tail = table
            .iter()
            .last()
            .and_then(|(_, v)| v.decor().suffix().cloned());
        for entry in &entries {
            if let Some(rel) = entry.key.segments().get(root.len()..) {
                remove_at(table, rel);
            }
        }
        if let (Some(tail), Some((_, last))) = (tail, table.iter_mut().last()) {
            last.decor_mut().set_suffix(tail);
        }
        let mut value = Value::InlineTable(table.clone());
        value.decor_mut().clear();
        if let Some(edit) = render(text, span, &value.to_string(), &entries) {
            edits.push(edit);
        }
    }
    edits
}

/// The original lines around `span` with the value at `span` replaced by `value`.
fn render(text: &str, span: Range<usize>, value: &str, entries: &[&Refused]) -> Option<InlineEdit> {
    let start = text.get(..span.start)?.rfind('\n').map_or(0, |i| i + 1);
    let end = text
        .get(span.end..)?
        .find('\n')
        .map_or(text.len(), |i| span.end + i + 1);
    let replacement = format!(
        "{}{value}{}",
        text.get(start..span.start)?,
        text.get(span.end..end)?
    );
    let first = line_col(text, start).0;
    let last = line_col(text, end.saturating_sub(1).max(start)).0;
    let reasons = entries
        .iter()
        .map(|e| comment_text(&format!("{}: {}", e.key, one_line(&e.reason))))
        .collect::<Vec<_>>()
        .join("; ");
    Some(InlineEdit {
        lines: first..last.saturating_add(1),
        replacement,
        reasons,
    })
}

/// Number of leading segments of `key` up to and including the first inline-table value.
fn inline_root(table: &dyn TableLike, key: &[String]) -> Option<usize> {
    let mut current = table;
    for (index, segment) in key.iter().enumerate() {
        let item = current.get(segment)?;
        if item.as_value().is_some_and(Value::is_inline_table) {
            return Some(index + 1);
        }
        current = item.as_table_like()?;
    }
    None
}

/// The item at `path` below `table`.
fn item_at<'a>(table: &'a dyn TableLike, path: &[String]) -> Option<&'a Item> {
    let (first, rest) = path.split_first()?;
    let mut item = table.get(first)?;
    for segment in rest {
        item = item.as_table_like()?.get(segment)?;
    }
    Some(item)
}

/// The inline table at `path` below `table`, for editing.
fn inline_at_mut<'a>(table: &'a mut dyn TableLike, path: &[String]) -> Option<&'a mut InlineTable> {
    let (last, parents) = path.split_last()?;
    let mut current = table;
    for segment in parents {
        current = current.get_mut(segment)?.as_table_like_mut()?;
    }
    current.get_mut(last)?.as_value_mut()?.as_inline_table_mut()
}

/// Remove the entry at the relative path `rel` from `table` (nested inline tables allowed).
fn remove_at(table: &mut InlineTable, rel: &[String]) {
    match rel {
        [] => {}
        [last] => {
            table.remove(last);
        }
        [first, rest @ ..] => {
            if let Some(inner) = table.get_mut(first).and_then(Value::as_inline_table_mut) {
                remove_at(inner, rest);
            }
        }
    }
}

/// One line per problem.
fn reasons(file: &LayerFile) -> Vec<String> {
    let mut reasons: Vec<String> = file.syntax.iter().map(|r| one_line(r)).collect();
    reasons.extend(
        file.invalid
            .iter()
            .map(|r| comment_text(&format!("{}: {}", r.key, one_line(&r.reason)))),
    );
    reasons
}

/// `text` on one line.
fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Whether `regenerated` only comments out (D5, acceptance 15, review N1): it parses, every
/// key it holds is in `original` with the same value, and no `refused` key is still active.
fn only_comments_out(original: &str, regenerated: &str, refused: &[Refused]) -> bool {
    let leaves = |text: &str| -> Option<BTreeMap<KeyPath, String>> {
        let doc = toml_edit::Document::parse(text.to_owned()).ok()?;
        let mut out = Vec::new();
        walk(
            doc.as_table(),
            &KeyPath::from_segments(Vec::<String>::new()),
            None,
            &mut out,
        );
        Some(
            out.into_iter()
                .map(|leaf| (leaf.key, display_item(&leaf.item)))
                .collect(),
        )
    };
    let (Some(before), Some(after)) = (leaves(original), leaves(regenerated)) else {
        return false;
    };
    let kept = after
        .iter()
        .all(|(key, value)| before.get(key) == Some(value));
    let dropped = refused.iter().all(|r| !after.contains_key(&r.key));
    kept && dropped
}

fn c_name(bytes: &[u8], path: &Path) -> Result<CString, ConfigError> {
    CString::new(bytes).map_err(|_| ConfigError::InvalidKeyPath {
        raw: path.display().to_string(),
    })
}

fn io_error(path: &Path, source: std::io::Error) -> ConfigError {
    ConfigError::Io {
        path: path.to_path_buf(),
        op: "read",
        source,
        backtrace: DevBacktrace::capture(),
    }
}

#[cfg(test)]
mod tests {
    use super::{Refused, only_comments_out};
    use crate::key::KeyPath;

    fn refused(raw: &str) -> Refused {
        Refused {
            key: KeyPath::parse(raw).unwrap(),
            lines: Some((2, 2)),
            reason: "bad".to_owned(),
        }
    }

    /// Review N1: the final check refuses a regenerated file with a key the original did not
    /// have, a changed value, or a refused key still active.
    #[test]
    fn the_regenerated_file_may_only_lose_keys() {
        let original = "[lt]\nn = 1\nt = \"user\"\n";
        let refused_n = [refused("lt.n")];
        assert!(only_comments_out(
            original,
            "[lt]\n# ouro: invalid (bad): n = 1\nt = \"user\"\n",
            &refused_n
        ));
        assert!(!only_comments_out(
            original,
            "[lt]\n# ouro: invalid (bad): n = 1\nt = \"user\"\nx = 1\n",
            &refused_n
        ));
        assert!(!only_comments_out(
            original,
            "[lt]\n# ouro: invalid (bad): n = 1\nt = \"injected\"\n",
            &refused_n
        ));
        assert!(!only_comments_out(original, original, &refused_n));
        assert!(!only_comments_out(original, "[lt\n", &refused_n));
    }
}
