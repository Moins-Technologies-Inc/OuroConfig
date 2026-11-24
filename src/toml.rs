//! Spanned TOML helpers shared with CORE-004 (theme files) and CORE-008 (module manifests).

use std::fmt;
use std::ops::Range;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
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
    _cap: u64,
    _buf: &mut Vec<u8>,
) -> Result<Document<String>, TomlFileError> {
    Err(TomlFileError::NotRegularFile {
        path: path.to_path_buf(),
    })
}

/// 1-based `(line, col)` (in Unicode scalar values) of byte offset `byte` in `raw` (LF and CRLF).
///
/// ```
/// assert_eq!(ouro_config::toml::line_col("a = 1\nb = 2\n", 0), (1, 1));
/// ```
#[must_use]
pub fn line_col(_raw: &str, _byte: usize) -> (u32, u32) {
    (1, 1)
}

/// Recover the deepest [`KeyPath`] in `doc` whose key or value span contains `span`.
///
/// ```
/// use ouro_config::toml::{Document, key_path_at};
/// let doc = Document::parse("a = 1\n".to_owned()).unwrap();
/// let _ = key_path_at(&doc, 4..5);
/// ```
#[must_use]
pub fn key_path_at(_doc: &Document<String>, _span: Range<usize>) -> Option<KeyPath> {
    None
}

/// Deserialise `T` from a spanned [`Document`], returning a [`Located`] error with key path and
/// `line:col` on failure.
///
/// ```
/// use ouro_config::toml::{Document, from_document};
/// let doc = Document::parse("".to_owned()).unwrap();
/// let _ = from_document::<std::collections::BTreeMap<String, u32>>(doc);
/// ```
pub fn from_document<T: DeserializeOwned>(_doc: Document<String>) -> Result<T, Located> {
    Err(Located {
        key: None,
        line: None,
        col: None,
        span: None,
        message: "stub".to_owned(),
    })
}
