//! Layer inputs: parsing a layer file into spanned leaves, the defaults layer, overrides and
//! the bootstrap pass.

use std::collections::BTreeMap;
use std::path::PathBuf;

use toml_edit::{Document, Item, TableLike, Value};

use crate::builtin::{MAX_FILE_BYTES_LIMIT, valid_layer_name};
use crate::error::{ConfigError, DecodeErrorKind, Location};
use crate::key::{Contribution, KeyPath, Layer, Source};
use crate::section::Registry;
use crate::toml::{classify_parse_error, line_col as toml_line_col};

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
    /// Original spanned document for file layers (used for step-4 `FileView` relocation and
    /// hostile `version` span recovery).
    pub(crate) doc: Option<Document<String>>,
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

/// A User-trust layer file kept for [`crate::Store::repair`].
#[derive(Debug, Clone)]
pub(crate) struct LayerFile {
    pub(crate) layer: Layer,
    pub(crate) path: PathBuf,
    pub(crate) bytes: Vec<u8>,
    /// Only files under the user's own directories are rewritten.
    pub(crate) writable: bool,
    /// Closed parse error kind, if the file did not parse.
    pub(crate) syntax: Option<DecodeErrorKind>,
    /// Refused values.
    pub(crate) invalid: Vec<Refused>,
    /// Newer-than-binary namespaces found in this file `(namespace, found, supported)`.
    pub(crate) newer_versions: Vec<(&'static str, u32, u32)>,
    /// Fingerprint captured from the file descriptor when read, for CAS writes.
    pub(crate) fingerprint: Option<crate::fs::Fingerprint>,
}

/// A refused value of a layer file, for repair.
#[derive(Debug, Clone)]
pub(crate) struct Refused {
    pub(crate) key: KeyPath,
    pub(crate) display_key: KeyPath,
    /// First and last line of `key = value`.
    pub(crate) lines: Option<(u32, u32)>,
    pub(crate) reason: String,
}

/// A syntax error with its closed kind and position (zero parser text).
pub(crate) struct SyntaxError {
    pub(crate) kind: DecodeErrorKind,
    pub(crate) line: Option<u32>,
    pub(crate) col: Option<u32>,
}

/// Parse `bytes` (UTF-8 TOML) into leaves with positions plus the spanned [`Document`].
pub(crate) fn parse_leaves(bytes: &[u8]) -> Result<(Vec<Leaf>, Document<String>), SyntaxError> {
    let text = std::str::from_utf8(bytes).map_err(|_| SyntaxError {
        kind: DecodeErrorKind::InvalidUtf8,
        line: None,
        col: None,
    })?;
    let doc = Document::parse(text.to_owned()).map_err(|e| {
        let (line, col) = e
            .span()
            .map(|s| toml_line_col(text, s.start))
            .map_or((None, None), |(l, c)| (Some(l), Some(c)));
        SyntaxError {
            kind: classify_parse_error(&e),
            line,
            col,
        }
    })?;
    let mut leaves = Vec::new();
    walk(
        doc.as_table(),
        &KeyPath::from_segments(Vec::<String>::new()),
        Some(text),
        &mut leaves,
    );
    Ok((leaves, doc))
}

/// Collect the non-table leaves under `table` (inline tables are descended into).
pub(crate) fn walk(
    table: &dyn TableLike,
    prefix: &KeyPath,
    raw: Option<&str>,
    out: &mut Vec<Leaf>,
) {
    for (name, item) in table.iter() {
        let key = prefix.child(name);
        if let Some(sub) = item.as_table_like()
            && !sub.is_empty()
        {
            walk(sub, &key, raw, out);
            continue;
        }
        let key_start = table
            .get_key_value(name)
            .and_then(|(k, _)| k.span())
            .map(|s| s.start);
        let start = key_start.or_else(|| item.span().map(|s| s.start));
        let position = raw.zip(start).map(|(text, at)| toml_line_col(text, at));
        let end_line = raw
            .zip(item.span())
            .map(|(text, span)| toml_line_col(text, span.end.saturating_sub(1)).0);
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
    toml_line_col(raw, at)
}

/// A value as TOML text, without surrounding whitespace or comments.
pub(crate) fn display_item(item: &Item) -> String {
    if item.as_table_like().is_some_and(TableLike::is_empty) {
        return String::from("{}");
    }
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
        doc: None,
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
        doc: None,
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
    #[cfg(feature = "watch")]
    pub(crate) watch: bool,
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
            #[cfg(feature = "watch")]
            watch: flag("config.watch", true),
            strict: flag("config.strict", false),
            max_file_bytes,
        }
    }
}
