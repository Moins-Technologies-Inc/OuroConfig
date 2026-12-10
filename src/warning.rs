//! Non-fatal warnings of [`crate::Store::open`] in User trust (owner rule D5, E16, E228).

use std::fmt;
use std::path::PathBuf;

use crate::error::DecodeErrorKind;
use crate::key::{KeyPath, Layer};
use crate::migration::MigrationError;
use crate::secret::{redact_diagnostic, redact_key_uris, redact_segment};

/// Non-fatal finding of [`crate::Store::open`] in User trust (owner rule D5, E16, E228).
///
/// Apps surface [`ConfigWarning::Broken`] to the user (notification, banner or stderr line) and
/// offer [`crate::Store::repair`]; nothing is rewritten without confirmation and a backup.
#[derive(Clone, PartialEq, Eq)]
pub enum ConfigWarning {
    /// A layer file failed to parse, or one of its values failed to deserialise or validate.
    /// The file (syntax) or the value is ignored; lower layers keep their values.
    Broken {
        /// Layer.
        layer: Layer,
        /// File.
        path: PathBuf,
        /// 1-based line, if known.
        line: Option<u32>,
        /// 1-based column, if known.
        col: Option<u32>,
        /// Offending key (redacted under sensitive parents/namespaces), if one value is to blame.
        key: Option<KeyPath>,
        /// Closed error kind (zero parser text or refused values).
        kind: DecodeErrorKind,
        /// Optional static schema expectation.
        expected: Option<&'static str>,
    },
    /// A key no registered section declares; kept in the file, ignored in typed values.
    UnknownKey {
        /// Layer.
        layer: Layer,
        /// File or env name (redacted when under sensitive parents/namespaces or URI-bearing).
        source: String,
        /// Key (redacted under sensitive parents/namespaces or URI-bearing).
        key: KeyPath,
        /// Closest registered key, if near enough.
        suggestion: Option<String>,
    },
    /// The selected preset or profile exists in no search directory.
    MissingLayerTarget {
        /// [`Layer::Preset`] or [`Layer::Profile`].
        layer: Layer,
        /// Requested name.
        name: String,
    },
    /// The host name is not a safe file name; the host layer is skipped.
    UnsafeHostname {
        /// Rejected name.
        raw: String,
    },
    /// An env override or programmatic override was ignored.
    IgnoredOverride {
        /// Variable name or key (never the value; redacted under sensitive parents/namespaces).
        name: String,
        /// Redacted reason.
        reason: String,
    },
    /// In-memory schema migration failed for a namespace in User trust (rolled back; sibling
    /// sections survive).
    MigrationFailed {
        /// Layer.
        layer: Layer,
        /// File path.
        path: PathBuf,
        /// Namespace.
        namespace: &'static str,
        /// Structured migration failure.
        error: MigrationError,
    },
    /// A namespace in a layer file has `version > S::VERSION`: known keys were loaded,
    /// `config.strict` is exempt for this `(layer, namespace)`, and the file is read-only.
    NewerVersion {
        /// Layer.
        layer: Layer,
        /// File path.
        path: PathBuf,
        /// Namespace.
        namespace: &'static str,
        /// Version found in the file.
        found: u32,
        /// Version supported by this binary.
        supported: u32,
    },
    /// A layer file could not be read (permission, not a regular file, I/O).
    UnreadableLayer {
        /// Layer.
        layer: Layer,
        /// File.
        path: PathBuf,
        /// Reason.
        reason: String,
    },
    /// A layer file exceeds `config.max_file_bytes`.
    OversizedLayer {
        /// Layer.
        layer: Layer,
        /// File.
        path: PathBuf,
        /// Size found.
        size: u64,
        /// Cap.
        cap: u64,
    },
}

impl fmt::Debug for ConfigWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Broken {
                layer,
                path,
                line,
                col,
                key,
                kind,
                expected,
            } => f
                .debug_struct("Broken")
                .field("layer", layer)
                .field("path", path)
                .field("line", line)
                .field("col", col)
                .field("key", &key.as_ref().map(redact_key_uris))
                .field("kind", kind)
                .field("expected", expected)
                .finish(),
            Self::UnknownKey {
                layer,
                source,
                key,
                suggestion,
            } => f
                .debug_struct("UnknownKey")
                .field("layer", layer)
                .field("source", &redact_segment(source))
                .field("key", &redact_key_uris(key))
                .field("suggestion", suggestion)
                .finish(),
            Self::MissingLayerTarget { layer, name } => f
                .debug_struct("MissingLayerTarget")
                .field("layer", layer)
                .field("name", &redact_segment(name))
                .finish(),
            Self::UnsafeHostname { raw } => f
                .debug_struct("UnsafeHostname")
                .field("raw", &redact_segment(raw))
                .finish(),
            Self::IgnoredOverride { name, reason } => f
                .debug_struct("IgnoredOverride")
                .field("name", &redact_segment(name))
                .field("reason", &redact_diagnostic(reason))
                .finish(),
            Self::MigrationFailed {
                layer,
                path,
                namespace,
                error,
            } => f
                .debug_struct("MigrationFailed")
                .field("layer", layer)
                .field("path", path)
                .field("namespace", namespace)
                .field("error", error)
                .finish(),
            Self::NewerVersion {
                layer,
                path,
                namespace,
                found,
                supported,
            } => f
                .debug_struct("NewerVersion")
                .field("layer", layer)
                .field("path", path)
                .field("namespace", namespace)
                .field("found", found)
                .field("supported", supported)
                .finish(),
            Self::UnreadableLayer {
                layer,
                path,
                reason,
            } => f
                .debug_struct("UnreadableLayer")
                .field("layer", layer)
                .field("path", path)
                .field("reason", &redact_diagnostic(reason))
                .finish(),
            Self::OversizedLayer {
                layer,
                path,
                size,
                cap,
            } => f
                .debug_struct("OversizedLayer")
                .field("layer", layer)
                .field("path", path)
                .field("size", size)
                .field("cap", cap)
                .finish(),
        }
    }
}
