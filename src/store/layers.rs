//! Layer inputs: parsing a layer file into spanned leaves, the defaults layer, overrides and
//! the bootstrap pass.

use std::collections::BTreeMap;
use std::path::PathBuf;

use toml_edit::{Item, TableLike, Value};

use crate::builtin::{MAX_FILE_BYTES_LIMIT, valid_layer_name};
use crate::error::{ConfigError, Location};
use crate::key::{Contribution, KeyPath, Layer, Source};
use crate::section::Registry;

/// One non-table value of a layer, with its position in the file.
#[derive(Debug, Clone)]
pub(crate) struct Leaf {
    pub(crate) key: KeyPath,
    pub(crate) item: Item,
    pub(crate) line: Option<u32>,
    pub(crate) col: Option<u32>,
    /// First and last line of `key = value`, for repair.
    pub(crate) lines: Option<(u32, u32)>,
}

/// One layer source (a file, an env variable, an override or the defaults) as leaves.
#[derive(Debug, Clone)]
pub(crate) struct LayerInput {
    pub(crate) layer: Layer,
    pub(crate) source: Source,
    pub(crate) leaves: Vec<Leaf>,
    /// Index into the store's repairable files.
    pub(crate) file: Option<usize>,
    /// Raw UTF-8 TOML text of a file input, kept for spanned `Section::FileView` relocation.
    pub(crate) raw: Option<String>,
}

impl LayerInput {
    /// The contribution of `leaf` of this input.
    pub(crate) fn contribution(&self, leaf: &Leaf) -> Contribution {
        Contribution {
            layer: self.layer,
            source: self.source.clone(),
            line: leaf.line,
            col: leaf.col,
            value: display_item(&leaf.item),
        }
    }

    /// Where `leaf` of this input is, for errors.
    pub(crate) fn location(&self, leaf: Option<&Leaf>) -> Location {
        Location {
            layer: self.layer,
            source: self.source.to_string(),
            line: leaf.and_then(|l| l.line),
            col: leaf.and_then(|l| l.col),
        }
    }
}

/// A namespace in a layer file whose schema version is newer than this binary (invariant I2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NewerVersionRecord {
    pub(crate) namespace: &'static str,
    pub(crate) found: u32,
    pub(crate) supported: u32,
}

/// A User-trust layer file kept for [`crate::Store::repair`].
#[derive(Debug, Clone)]
pub(crate) struct LayerFile {
    pub(crate) layer: Layer,
    pub(crate) path: PathBuf,
    pub(crate) bytes: Vec<u8>,
    /// Only files under the user's own directories are rewritten.
    pub(crate) writable: bool,
    /// Syntax error, if the file did not parse.
    pub(crate) syntax: Option<String>,
    /// Refused values.
    pub(crate) invalid: Vec<Refused>,
    /// Namespaces in this file with `version > S::VERSION`; any entry refuses writes (I2).
    pub(crate) newer_versions: Vec<NewerVersionRecord>,
}

/// A refused value of a layer file, for repair.
#[derive(Debug, Clone)]
pub(crate) struct Refused {
    pub(crate) key: KeyPath,
    /// First and last line of `key = value`.
    pub(crate) lines: Option<(u32, u32)>,
    pub(crate) reason: String,
}

/// A syntax error with its position.
pub(crate) struct SyntaxError {
    pub(crate) message: String,
    pub(crate) line: Option<u32>,
    pub(crate) col: Option<u32>,
}

/// Parse `bytes` (UTF-8 TOML) into leaves with positions plus the validated UTF-8 source text.
pub(crate) fn parse_leaves(bytes: &[u8]) -> Result<(Vec<Leaf>, String), SyntaxError> {
    let text = std::str::from_utf8(bytes).map_err(|e| SyntaxError {
        message: format!("not valid UTF-8 at byte {}", e.valid_up_to()),
        line: None,
        col: None,
    })?;
    let owned = text.to_owned();
    let doc = toml_edit::Document::parse(owned.clone()).map_err(|e| {
        let (line, col) = e
            .span()
            .map(|s| line_col(text, s.start))
            .map_or((None, None), |(l, c)| (Some(l), Some(c)));
        SyntaxError {
            message: e.message().trim().to_owned(),
            line,
            col,
        }
    })?;
    let mut leaves = Vec::new();
    walk(
        doc.as_table(),
        &KeyPath::from_segments(Vec::<String>::new()),
        Some(&owned),
        &mut leaves,
    );
    Ok((leaves, owned))
}

/// Precomputed newline byte offsets for O(log L) `(line, col)` lookups across a file (I4).
struct LineIndex<'a> {
    raw: &'a str,
    newlines: Vec<usize>,
}

impl<'a> LineIndex<'a> {
    fn new(raw: &'a str) -> Self {
        let newlines = raw
            .bytes()
            .enumerate()
            .filter_map(|(i, b)| (b == b'\n').then_some(i))
            .collect();
        Self { raw, newlines }
    }

    fn line_col(&self, byte: usize) -> (u32, u32) {
        let clamped = self.raw.floor_char_boundary(byte.min(self.raw.len()));
        let idx = self.newlines.partition_point(|&nl| nl < clamped);
        let line_start = idx
            .checked_sub(1)
            .and_then(|i| self.newlines.get(i))
            .map_or(0, |&nl| nl + 1);
        let line_prefix = self.raw.get(line_start..clamped).unwrap_or_default();
        let visual = line_prefix.strip_suffix('\r').unwrap_or(line_prefix);
        let line = idx.saturating_add(1);
        let col = visual.chars().count().saturating_add(1);
        (
            u32::try_from(line).unwrap_or(u32::MAX),
            u32::try_from(col).unwrap_or(u32::MAX),
        )
    }
}

/// Collect the non-table leaves under `table` (inline tables are descended into).
pub(crate) fn walk(
    table: &dyn TableLike,
    prefix: &KeyPath,
    raw: Option<&str>,
    out: &mut Vec<Leaf>,
) {
    let index = raw.map(LineIndex::new);
    walk_indexed(table, prefix, index.as_ref(), out);
}

/// Recursive inner walker using a precomputed [`LineIndex`] (O(log L) per leaf, invariant I4).
fn walk_indexed(
    table: &dyn TableLike,
    prefix: &KeyPath,
    index: Option<&LineIndex<'_>>,
    out: &mut Vec<Leaf>,
) {
    for (name, item) in table.iter() {
        let key = prefix.child(name);
        if let Some(sub) = item.as_table_like() {
            if !sub.is_empty() {
                walk_indexed(sub, &key, index, out);
                continue;
            }
            if item.as_table().is_some_and(toml_edit::Table::is_implicit) {
                continue;
            }
        }
        let key_start = table
            .get_key_value(name)
            .and_then(|(k, _)| k.span())
            .map(|s| s.start);
        let start = key_start.or_else(|| item.span().map(|s| s.start));
        let position = index.zip(start).map(|(idx, at)| idx.line_col(at));
        let end_line = index
            .zip(item.span())
            .map(|(idx, span)| idx.line_col(span.end.saturating_sub(1)).0);
        out.push(Leaf {
            key,
            item: item.clone(),
            line: position.map(|p| p.0),
            col: position.map(|p| p.1),
            lines: position.map(|p| (p.0, end_line.unwrap_or(p.0).max(p.0))),
        });
    }
}

/// 1-based line and column (in characters) of byte offset `at` in `raw`.
pub(crate) fn line_col(raw: &str, at: usize) -> (u32, u32) {
    crate::toml::line_col(raw, at)
}

/// A value as TOML text, without surrounding whitespace or comments.
pub(crate) fn display_item(item: &Item) -> String {
    match item {
        Item::Value(value) => {
            let mut value = value.clone();
            value.decor_mut().clear();
            value.to_string()
        }
        other => other.to_string().trim().to_owned(),
    }
}

/// The compiled defaults of every registered section, as the lowest layer.
pub(crate) fn defaults_input(registry: &Registry) -> Result<LayerInput, ConfigError> {
    let mut leaves = Vec::new();
    for section in registry.sections() {
        let table = (section.defaults)()?;
        let prefix = KeyPath::from_segments(section.namespace.split('.'));
        walk(&table, &prefix, None, &mut leaves);
    }
    Ok(LayerInput {
        layer: Layer::Defaults,
        source: Source::Defaults,
        leaves,
        file: None,
        raw: None,
    })
}

/// A single-value runtime input (env variable or programmatic override).
pub(crate) fn single_value(source: Source, key: KeyPath, raw: &str) -> LayerInput {
    let value = raw
        .trim()
        .parse::<Value>()
        .unwrap_or_else(|_| Value::from(raw));
    LayerInput {
        layer: Layer::Runtime,
        source,
        leaves: vec![Leaf {
            key,
            item: Item::Value(value),
            line: None,
            col: None,
            lines: None,
        }],
        file: None,
        raw: None,
    }
}

/// Bootstrap keys, read from files before the full merge (CORE-003 "Bootstrap pass").
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Bootstrap {
    pub(crate) preset: String,
    /// Whether a file named the preset (`layers.preset`), rather than the default applying.
    pub(crate) preset_named: bool,
    pub(crate) profile: Option<String>,
    pub(crate) env_overrides: bool,
    pub(crate) strict: bool,
    pub(crate) max_file_bytes: u64,
}

impl Bootstrap {
    /// Read the bootstrap keys from `inputs`, highest precedence first. Values of the wrong type
    /// or out of range are ignored here; the typed pass reports them.
    pub(crate) fn from_inputs(inputs: &[&LayerInput]) -> Self {
        let mut found: BTreeMap<String, &Item> = BTreeMap::new();
        for input in inputs {
            for leaf in &input.leaves {
                found.entry(leaf.key.to_string()).or_insert(&leaf.item);
            }
        }
        let text = |k: &str| found.get(k).and_then(|i| i.as_str()).map(str::to_owned);
        let flag = |k: &str, default| found.get(k).and_then(|i| i.as_bool()).unwrap_or(default);
        let named = text("layers.preset").filter(|p| valid_layer_name(p));
        let preset_named = named.is_some();
        let preset = named.unwrap_or_else(|| String::from("moinstech"));
        let profile = text("layers.profile").filter(|p| valid_layer_name(p));
        let max_file_bytes = found
            .get("config.max_file_bytes")
            .and_then(|i| i.as_integer())
            .and_then(|v| u64::try_from(v).ok())
            .filter(|v| (4096..=u64::from(MAX_FILE_BYTES_LIMIT)).contains(v))
            .unwrap_or(1_048_576);
        Self {
            preset,
            preset_named,
            profile,
            env_overrides: flag("config.env_overrides", true),
            strict: flag("config.strict", false),
            max_file_bytes,
        }
    }
}
