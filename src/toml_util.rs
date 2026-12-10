//! Spanned TOML helpers shared with downstream crates (`ouro-theme`, `ouro-plugin`) and used
//! internally for per-layer error relocation (CORE-003 Slice 2b, E228).

use std::fmt;
use std::io::Read as _;
use std::ops::Range;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use toml_edit::{Document, Item, TableLike, Value};

use crate::error::DecodeErrorKind;
use crate::key::KeyPath;
use crate::secret::{INVALID_SECRET_REF_SENTINEL, redact_key_uris};

/// Error returned by [`parse_file`].
///
/// Never carries raw `toml_edit` parser text, source excerpts, or a parser error in
/// [`std::error::Error::source`].
pub enum TomlFileError {
    /// I/O error opening or reading `path`.
    Io {
        /// File path.
        path: PathBuf,
        /// Operation (`"stat"`, `"open"`, `"read"`).
        op: &'static str,
        /// Underlying OS error.
        source: std::io::Error,
    },
    /// `path` is not a regular file (e.g. directory, FIFO, socket).
    NotRegularFile {
        /// File path.
        path: PathBuf,
    },
    /// `path` exceeds `cap` bytes.
    TooLarge {
        /// File path.
        path: PathBuf,
        /// Observed size in bytes.
        size: u64,
        /// Configured cap in bytes.
        cap: u64,
    },
    /// UTF-8 or TOML syntax error with a closed [`DecodeErrorKind`].
    Parse {
        /// File path.
        path: PathBuf,
        /// 1-based line, if known.
        line: Option<u32>,
        /// 1-based column, if known.
        col: Option<u32>,
        /// Byte span in the file, if known.
        span: Option<Range<usize>>,
        /// Closed parse error kind.
        kind: DecodeErrorKind,
    },
}

impl fmt::Debug for TomlFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, op, source } => f
                .debug_struct("Io")
                .field("path", path)
                .field("op", op)
                .field("kind", &source.kind())
                .finish(),
            Self::NotRegularFile { path } => f
                .debug_struct("NotRegularFile")
                .field("path", path)
                .finish(),
            Self::TooLarge { path, size, cap } => f
                .debug_struct("TooLarge")
                .field("path", path)
                .field("size", size)
                .field("cap", cap)
                .finish(),
            Self::Parse {
                path,
                line,
                col,
                span,
                kind,
            } => f
                .debug_struct("Parse")
                .field("path", path)
                .field("line", line)
                .field("col", col)
                .field("span", span)
                .field("kind", kind)
                .finish(),
        }
    }
}

impl fmt::Display for TomlFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, op, source } => write!(f, "{op} {}: {source}", path.display()),
            Self::NotRegularFile { path } => write!(f, "{} is not a regular file", path.display()),
            Self::TooLarge { path, size, cap } => {
                write!(f, "{} size {size} exceeds {cap} bytes", path.display())
            }
            Self::Parse {
                path,
                line,
                col,
                kind,
                ..
            } => {
                write!(f, "{}", path.display())?;
                if let (Some(l), Some(c)) = (line, col) {
                    write!(f, ":{l}:{c}")?;
                }
                write!(f, ": {kind}")
            }
        }
    }
}

impl std::error::Error for TomlFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Located deserialisation failure returned by [`from_document`].
///
/// Carries position, recovered key path (URI-masked), and a closed [`DecodeErrorKind`] —
/// never raw `toml_edit`/`serde` parser text or refused values.
///
/// ```
/// use ouro_config::{DecodeErrorKind, toml};
/// let doc = toml_edit::Document::parse("port = \"bad\"\n".to_owned()).unwrap();
/// #[derive(Debug, serde::Deserialize)]
/// struct S { port: u16 }
/// let err = toml::from_document::<S>(doc).unwrap_err();
/// assert_eq!(err.kind, DecodeErrorKind::TypeMismatch);
/// assert_eq!(err.line, Some(1));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Located {
    /// 1-based line, if known.
    pub line: Option<u32>,
    /// 1-based column, if known.
    pub col: Option<u32>,
    /// Byte span in the source document, if known.
    pub span: Option<Range<usize>>,
    /// Key path recovered from `span`, if any.
    pub key: Option<KeyPath>,
    /// Closed decode error kind.
    pub kind: DecodeErrorKind,
}

impl fmt::Debug for Located {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Located")
            .field("line", &self.line)
            .field("col", &self.col)
            .field("span", &self.span)
            .field("key", &self.key.as_ref().map(redact_key_uris))
            .field("kind", &self.kind)
            .finish()
    }
}

impl fmt::Display for Located {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(key) = &self.key {
            write!(f, "{}: ", redact_key_uris(key))?;
        }
        write!(f, "{}", self.kind)?;
        if let (Some(line), Some(col)) = (self.line, self.col) {
            write!(f, " at {line}:{col}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Located {}

/// Read and parse a regular UTF-8 TOML file up to `cap` bytes into a spanned [`Document`].
///
/// Reuses `buf` for the read. Never blocks on FIFOs (`O_NONBLOCK` after metadata check) and
/// classifies parse failures into a closed [`DecodeErrorKind`] with zero parser text.
///
/// ```
/// let dir = tempfile::tempdir()?;
/// let file = dir.path().join("demo.toml");
/// std::fs::write(&file, "k = 1\n")?;
/// let mut buf = Vec::new();
/// let doc = ouro_config::toml::parse_file(&file, 4096, &mut buf)?;
/// assert_eq!(doc["k"].as_integer(), Some(1));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn parse_file(
    path: &Path,
    cap: u64,
    buf: &mut Vec<u8>,
) -> Result<Document<String>, TomlFileError> {
    buf.clear();
    let meta = std::fs::metadata(path).map_err(|source| TomlFileError::Io {
        path: path.to_path_buf(),
        op: "stat",
        source,
    })?;
    if !meta.is_file() {
        return Err(TomlFileError::NotRegularFile {
            path: path.to_path_buf(),
        });
    }
    if meta.len() > cap {
        return Err(TomlFileError::TooLarge {
            path: path.to_path_buf(),
            size: meta.len(),
            cap,
        });
    }
    let file = crate::fs::open_nonblocking(path).map_err(|source| TomlFileError::Io {
        path: path.to_path_buf(),
        op: "open",
        source,
    })?;
    let fmeta = file.metadata().map_err(|source| TomlFileError::Io {
        path: path.to_path_buf(),
        op: "stat",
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
            op: "read",
            source,
        })?;
    let actual = u64::try_from(buf.len()).unwrap_or(u64::MAX);
    if actual > cap {
        return Err(TomlFileError::TooLarge {
            path: path.to_path_buf(),
            size: actual,
            cap,
        });
    }
    let text = std::str::from_utf8(buf).map_err(|e| TomlFileError::Parse {
        path: path.to_path_buf(),
        line: None,
        col: None,
        span: Some(e.valid_up_to()..e.valid_up_to()),
        kind: DecodeErrorKind::InvalidUtf8,
    })?;
    Document::parse(text.to_owned()).map_err(|e| {
        let span = e.span();
        let (line, col) = span
            .as_ref()
            .map(|s| line_col(text, s.start))
            .map_or((None, None), |(l, c)| (Some(l), Some(c)));
        TomlFileError::Parse {
            path: path.to_path_buf(),
            line,
            col,
            span,
            kind: classify_parse_error(&e),
        }
    })
}

/// 1-based `(line, col)` (in Unicode scalar values) of byte offset `byte` in `raw`.
///
/// Handles LF, CRLF, out-of-bounds offsets, and mid-UTF-8 byte offsets without panicking.
///
/// ```
/// assert_eq!(ouro_config::toml::line_col("a\r\nb\nc", 3), (2, 1));
/// ```
#[must_use]
pub fn line_col(raw: &str, byte: usize) -> (u32, u32) {
    let mut clamped = byte.min(raw.len());
    while clamped > 0 && !raw.is_char_boundary(clamped) {
        clamped -= 1;
    }
    let before = raw.get(..clamped).unwrap_or("");
    let line = before.matches('\n').count().saturating_add(1);
    let col = before
        .rsplit('\n')
        .next()
        .unwrap_or_default()
        .chars()
        .count()
        .saturating_add(1);
    (
        u32::try_from(line).unwrap_or(u32::MAX),
        u32::try_from(col).unwrap_or(u32::MAX),
    )
}

/// Recover the deepest [`KeyPath`] in `doc` whose item or key span contains `span`.
///
/// Returns `None` for inverted spans (`span.start > span.end`) or when no item encloses `span`.
///
/// ```
/// let raw = "[render]\nmax_fps = 60\n";
/// let doc = toml_edit::Document::parse(raw.to_owned()).unwrap();
/// let pos = raw.find("60").unwrap();
/// let kp = ouro_config::toml::key_path_at(&doc, pos..pos + 2).unwrap();
/// assert_eq!(kp.to_string(), "render.max_fps");
/// ```
#[must_use]
pub fn key_path_at(doc: &Document<String>, span: Range<usize>) -> Option<KeyPath> {
    if span.start > span.end {
        return None;
    }
    let mut best: Option<(usize, usize, Vec<String>)> = None;
    let mut path = Vec::new();
    walk_table_span(doc.as_table(), &span, &mut path, &mut best);
    best.map(|(_, _, segs)| KeyPath::from_segments(segs))
}

fn span_contains(outer: &Range<usize>, inner: &Range<usize>) -> bool {
    outer.start <= inner.start && inner.end <= outer.end
}

fn record_best(
    best: &mut Option<(usize, usize, Vec<String>)>,
    outer: &Range<usize>,
    path: &[String],
) {
    if path.is_empty() {
        return;
    }
    let depth = path.len();
    let width = outer.end.saturating_sub(outer.start);
    let better = match best {
        None => true,
        Some((best_depth, best_width, _)) => {
            depth > *best_depth || (depth == *best_depth && width < *best_width)
        }
    };
    if better {
        *best = Some((depth, width, path.to_vec()));
    }
}

fn walk_table_span(
    table: &dyn TableLike,
    target: &Range<usize>,
    path: &mut Vec<String>,
    best: &mut Option<(usize, usize, Vec<String>)>,
) {
    for (name, item) in table.iter() {
        path.push(name.to_owned());
        if let Some((k, _)) = table.get_key_value(name)
            && let Some(ks) = k.span()
            && span_contains(&ks, target)
        {
            record_best(best, &ks, path);
        }
        if let Some(is) = item.span()
            && span_contains(&is, target)
        {
            record_best(best, &is, path);
        }
        walk_item_span(item, target, path, best);
        path.pop();
    }
}

fn walk_item_span(
    item: &Item,
    target: &Range<usize>,
    path: &mut Vec<String>,
    best: &mut Option<(usize, usize, Vec<String>)>,
) {
    match item {
        Item::None => {}
        Item::Table(t) => walk_table_span(t, target, path, best),
        Item::ArrayOfTables(aot) => {
            for t in aot {
                if let Some(ts) = t.span()
                    && span_contains(&ts, target)
                {
                    record_best(best, &ts, path);
                }
                walk_table_span(t, target, path, best);
            }
        }
        Item::Value(v) => walk_value_span(v, target, path, best),
    }
}

fn walk_value_span(
    value: &Value,
    target: &Range<usize>,
    path: &mut Vec<String>,
    best: &mut Option<(usize, usize, Vec<String>)>,
) {
    match value {
        Value::InlineTable(it) => walk_table_span(it, target, path, best),
        Value::Array(arr) => {
            for elem in arr {
                if let Some(es) = elem.span()
                    && span_contains(&es, target)
                {
                    record_best(best, &es, path);
                }
                walk_value_span(elem, target, path, best);
            }
        }
        _ => {}
    }
}

/// Deserialise `T` from a spanned [`Document`], returning a [`Located`] closed error on failure.
///
/// ```
/// #[derive(serde::Deserialize)]
/// struct Demo { port: u16 }
/// let doc = toml_edit::Document::parse("port = 443\n".to_owned()).unwrap();
/// let d: Demo = ouro_config::toml::from_document(doc)?;
/// assert_eq!(d.port, 443);
/// # Ok::<(), ouro_config::Located>(())
/// ```
pub fn from_document<T: DeserializeOwned>(doc: Document<String>) -> Result<T, Located> {
    let cloned = doc.clone();
    toml_edit::de::from_document(cloned).map_err(|e| {
        let span = e.span();
        let (line, col) = span
            .as_ref()
            .map(|s| line_col(doc.raw(), s.start))
            .map_or((None, None), |(l, c)| (Some(l), Some(c)));
        let key = span
            .as_ref()
            .and_then(|s| key_path_at(&doc, s.clone()))
            .map(|k| redact_key_uris(&k));
        Located {
            line,
            col,
            span,
            key,
            kind: classify_de_error(&e),
        }
    })
}

/// Fail-closed classification of `toml_edit::TomlError` into [`DecodeErrorKind`].
/// Never retains or exposes `err.message()`.
pub(crate) fn classify_parse_error(err: &toml_edit::TomlError) -> DecodeErrorKind {
    let msg = err.message();
    if msg.contains("duplicate") {
        DecodeErrorKind::DuplicateKey
    } else if msg.contains("recursion") {
        DecodeErrorKind::RecursionLimit
    } else {
        DecodeErrorKind::Syntax
    }
}

/// Fail-closed classification of `toml_edit::de::Error` into [`DecodeErrorKind`].
/// Never retains or exposes `err.message()`.
pub(crate) fn classify_de_error(err: &toml_edit::de::Error) -> DecodeErrorKind {
    let msg = err.message();
    if msg.contains(INVALID_SECRET_REF_SENTINEL) {
        DecodeErrorKind::InvalidSecretRef
    } else if msg.contains("unknown variant") {
        DecodeErrorKind::UnknownVariant
    } else if msg.contains("unknown field") {
        DecodeErrorKind::UnknownField
    } else if msg.contains("missing field") {
        DecodeErrorKind::MissingField
    } else if msg.contains("duplicate") {
        DecodeErrorKind::DuplicateKey
    } else if msg.contains("recursion") {
        DecodeErrorKind::RecursionLimit
    } else if msg.contains("invalid type") {
        DecodeErrorKind::TypeMismatch
    } else {
        DecodeErrorKind::InvalidValue
    }
}
