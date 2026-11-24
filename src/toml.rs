//! Spanned TOML helpers shared with CORE-004 (theme files) and CORE-008 (module manifests).

use std::fmt;
use std::io::Read;
use std::ops::Range;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use toml_edit::TableLike;
pub use toml_edit::{Document, Item, Table, Value};

use crate::key::KeyPath;

/// Error returned by [`parse_file`].
///
/// ```
/// use std::path::PathBuf;
/// use ouro_config::toml::TomlFileError;
/// let err = TomlFileError::NotRegularFile { path: PathBuf::from("dir") };
/// assert!(err.to_string().contains("not a regular file"));
/// ```
#[derive(Debug, thiserror::Error)]
pub enum TomlFileError {
    /// I/O error reading the file.
    #[error("cannot read {path}: {source}")]
    Io {
        /// File path.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
    /// Path is a directory, FIFO, socket, or device rather than a regular file.
    #[error("{path} is not a regular file")]
    NotRegularFile {
        /// Path checked.
        path: PathBuf,
    },
    /// File size exceeds the requested cap.
    #[error("{path} is {size} bytes, exceeding the {cap}-byte limit")]
    TooLarge {
        /// File path.
        path: PathBuf,
        /// Observed size in bytes.
        size: u64,
        /// Configured byte cap.
        cap: u64,
    },
    /// File contents are not valid UTF-8.
    #[error("{path} is not valid UTF-8 at byte {valid_up_to}")]
    InvalidUtf8 {
        /// File path.
        path: PathBuf,
        /// Byte offset of the first invalid sequence.
        valid_up_to: usize,
    },
    /// TOML syntax error with optional position.
    #[error("{path}: {message}")]
    Syntax {
        /// File path.
        path: PathBuf,
        /// 1-based line number, if known.
        line: Option<u32>,
        /// 1-based column number, if known.
        col: Option<u32>,
        /// Byte span in the source text, if known.
        span: Option<Range<usize>>,
        /// Parser message.
        message: String,
    },
}

/// A deserialisation error located inside a spanned TOML document.
///
/// ```
/// use ouro_config::toml::Located;
/// let err = Located {
///     key: None,
///     line: Some(2),
///     col: Some(5),
///     span: Some(10..14),
///     message: "invalid type".to_owned(),
/// };
/// assert!(err.to_string().contains("2:5"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub struct Located {
    /// Key path recovered by walking the spanned document, if any.
    pub key: Option<KeyPath>,
    /// 1-based line number, if known.
    pub line: Option<u32>,
    /// 1-based column number, if known.
    pub col: Option<u32>,
    /// Byte span in the document, if known.
    pub span: Option<Range<usize>>,
    /// One-line deserializer error message.
    pub message: String,
}

impl fmt::Display for Located {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(key) = &self.key {
            write!(f, "{key}: ")?;
        }
        f.write_str(&self.message)?;
        if let (Some(line), Some(col)) = (self.line, self.col) {
            write!(f, " ({line}:{col})")?;
        }
        Ok(())
    }
}

/// Read and parse a TOML file into a spanned [`Document`], reusing `buf` and refusing non-regular
/// files or files larger than `cap` bytes.
///
/// ```no_run
/// use std::path::Path;
/// use ouro_config::toml::parse_file;
/// let mut buf = Vec::new();
/// let _doc = parse_file(Path::new("config.toml"), 1024 * 1024, &mut buf)?;
/// # Ok::<(), ouro_config::toml::TomlFileError>(())
/// ```
pub fn parse_file(
    path: &Path,
    cap: u64,
    buf: &mut Vec<u8>,
) -> Result<Document<String>, TomlFileError> {
    buf.clear();
    let meta = std::fs::metadata(path).map_err(|source| TomlFileError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(TomlFileError::NotRegularFile {
            path: path.to_path_buf(),
        });
    }
    let file = crate::fs::open_nonblocking(path).map_err(|source| TomlFileError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let fmeta = file.metadata().map_err(|source| TomlFileError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !fmeta.is_file() {
        return Err(TomlFileError::NotRegularFile {
            path: path.to_path_buf(),
        });
    }
    if fmeta.len() > cap {
        return Err(TomlFileError::TooLarge {
            path: path.to_path_buf(),
            size: fmeta.len(),
            cap,
        });
    }
    file.take(cap.saturating_add(1))
        .read_to_end(buf)
        .map_err(|source| TomlFileError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    let observed = u64::try_from(buf.len()).unwrap_or(u64::MAX);
    if observed > cap {
        return Err(TomlFileError::TooLarge {
            path: path.to_path_buf(),
            size: observed,
            cap,
        });
    }
    let text = std::str::from_utf8(buf).map_err(|e| TomlFileError::InvalidUtf8 {
        path: path.to_path_buf(),
        valid_up_to: e.valid_up_to(),
    })?;
    Document::parse(text.to_owned()).map_err(|e| {
        let span = e.span();
        let (line, col) = span
            .as_ref()
            .map(|s| line_col(text, s.start))
            .map_or((None, None), |(l, c)| (Some(l), Some(c)));
        TomlFileError::Syntax {
            path: path.to_path_buf(),
            line,
            col,
            span,
            message: e.message().trim().to_owned(),
        }
    })
}

/// 1-based `(line, col)` (in Unicode scalar values) of byte offset `byte` in `raw` (LF and CRLF).
///
/// ```
/// assert_eq!(ouro_config::toml::line_col("a = 1\r\nb = 2\r\n", 7), (2, 1));
/// ```
#[must_use]
pub fn line_col(raw: &str, byte: usize) -> (u32, u32) {
    let clamped = raw.floor_char_boundary(byte.min(raw.len()));
    let before = raw.get(..clamped).unwrap_or(raw);
    let line = before.matches('\n').count().saturating_add(1);
    let line_prefix = before.rsplit('\n').next().unwrap_or_default();
    let visual = line_prefix.strip_suffix('\r').unwrap_or(line_prefix);
    let col = visual.chars().count().saturating_add(1);
    (
        u32::try_from(line).unwrap_or(u32::MAX),
        u32::try_from(col).unwrap_or(u32::MAX),
    )
}

/// Best candidate found while walking a spanned document.
struct BestMatch {
    depth: usize,
    width: usize,
    path: KeyPath,
}

impl BestMatch {
    fn consider(
        best: &mut Option<Self>,
        candidate_span: Option<Range<usize>>,
        needle: &Range<usize>,
        path: &KeyPath,
    ) {
        let Some(c) = candidate_span else {
            return;
        };
        if !span_contains(&c, needle) {
            return;
        }
        let depth = path.segments().len();
        let width = c.end.saturating_sub(c.start);
        let better = match best {
            None => true,
            Some(prev) => depth > prev.depth || (depth == prev.depth && width < prev.width),
        };
        if better {
            *best = Some(Self {
                depth,
                width,
                path: path.clone(),
            });
        }
    }
}

/// Whether `outer` contains `needle`.
fn span_contains(outer: &Range<usize>, needle: &Range<usize>) -> bool {
    if needle.start == needle.end {
        outer.start <= needle.start && needle.start <= outer.end
    } else {
        outer.start <= needle.start && needle.end <= outer.end
    }
}

/// Walk a `TableLike` recursively, considering every key and item span.
fn walk_table(
    table: &dyn TableLike,
    prefix: &KeyPath,
    needle: &Range<usize>,
    best: &mut Option<BestMatch>,
) {
    for (name, item) in table.iter() {
        let child = prefix.child(name);
        let key_span = table.get_key_value(name).and_then(|(k, _)| k.span());
        BestMatch::consider(best, key_span, needle, &child);
        walk_item(item, &child, needle, best);
    }
}

/// Walk one `Item` recursively.
fn walk_item(item: &Item, path: &KeyPath, needle: &Range<usize>, best: &mut Option<BestMatch>) {
    BestMatch::consider(best, item.span(), needle, path);
    match item {
        Item::Table(t) => walk_table(t, path, needle, best),
        Item::ArrayOfTables(aot) => {
            for (idx, t) in aot.iter().enumerate() {
                let elem_path = path.child(&idx.to_string());
                BestMatch::consider(best, t.span(), needle, &elem_path);
                walk_table(t, &elem_path, needle, best);
            }
        }
        Item::Value(v) => walk_value(v, path, needle, best),
        Item::None => {}
    }
}

/// Walk a `Value` recursively (inline tables and arrays).
fn walk_value(value: &Value, path: &KeyPath, needle: &Range<usize>, best: &mut Option<BestMatch>) {
    BestMatch::consider(best, value.span(), needle, path);
    match value {
        Value::InlineTable(inline) => walk_table(inline, path, needle, best),
        Value::Array(arr) => {
            for (idx, elem) in arr.iter().enumerate() {
                if let Value::InlineTable(inline) = elem {
                    let elem_path = path.child(&idx.to_string());
                    BestMatch::consider(best, elem.span(), needle, &elem_path);
                    walk_table(inline, &elem_path, needle, best);
                } else {
                    BestMatch::consider(best, elem.span(), needle, path);
                }
            }
        }
        _ => {}
    }
}

/// Recover the deepest [`KeyPath`] in `doc` whose key or value span contains `span`.
///
/// Walks nested tables, dotted keys, inline tables, arrays of tables, and arrays.
///
/// ```
/// use ouro_config::toml::{Document, key_path_at};
/// let raw = "[a.b]\nc = 42\n";
/// let doc = Document::parse(raw.to_owned()).unwrap();
/// let pos = raw.find("42").unwrap();
/// assert_eq!(
///     key_path_at(&doc, pos..pos + 2).map(|k| k.to_string()),
///     Some("a.b.c".to_owned())
/// );
/// ```
#[must_use]
pub fn key_path_at(doc: &Document<String>, span: Range<usize>) -> Option<KeyPath> {
    let mut best = None;
    let root = KeyPath::from_segments(Vec::<String>::new());
    walk_table(doc.as_table(), &root, &span, &mut best);
    best.map(|m| m.path)
}

/// Deserialise `T` from a spanned [`Document`], returning a [`Located`] error with key path and
/// `line:col` on failure.
///
/// ```
/// use std::collections::BTreeMap;
/// use ouro_config::toml::{Document, from_document};
/// let doc = Document::parse("port = \"bad\"\n".to_owned()).unwrap();
/// let err = from_document::<BTreeMap<String, u16>>(doc).unwrap_err();
/// assert_eq!(err.key.map(|k| k.to_string()), Some("port".to_owned()));
/// assert_eq!(err.line, Some(1));
/// ```
pub fn from_document<T: DeserializeOwned>(doc: Document<String>) -> Result<T, Located> {
    let raw = doc.raw().to_owned();
    toml_edit::de::from_document(doc).map_err(|err| {
        let span = err.span();
        let (line, col) = span
            .as_ref()
            .map(|s| line_col(&raw, s.start))
            .map_or((None, None), |(l, c)| (Some(l), Some(c)));
        let key = span.as_ref().and_then(|s| {
            Document::parse(raw.clone())
                .ok()
                .and_then(|spanned| key_path_at(&spanned, s.clone()))
        });
        let message = err
            .message()
            .lines()
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned();
        Located {
            key,
            line,
            col,
            span,
            message,
        }
    })
}
