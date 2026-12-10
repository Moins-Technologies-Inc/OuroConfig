//! Typed errors and warnings of the store, closed [`DecodeErrorKind`], and redacting `Debug`
//! (CORE-003 E228, PROVISIONAL Option A of OQ-8 / OQ-9).

use std::fmt;
use std::path::PathBuf;

use crate::DevBacktrace;
use crate::key::{KeyPath, Layer};
use crate::migration::MigrationError;
use crate::secret::{REDACTED, redact_diagnostic, redact_key_uris, redact_segment};
use crate::store::Trust;

/// Closed TOML parse, decode, and defaults error kind (E228).
///
/// Never carries `toml_edit`/`serde` parser text, source excerpts, or refused values.
///
/// ```
/// use ouro_config::DecodeErrorKind;
/// assert_eq!(DecodeErrorKind::TypeMismatch.to_string(), "type mismatch");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DecodeErrorKind {
    /// Invalid TOML syntax.
    Syntax,
    /// Duplicate TOML key.
    DuplicateKey,
    /// File is not valid UTF-8.
    InvalidUtf8,
    /// Parser or deserializer recursion limit exceeded.
    RecursionLimit,
    /// Value has the wrong TOML/Rust type.
    TypeMismatch,
    /// Unknown enum or `EnumMap` variant.
    UnknownVariant,
    /// Unknown struct field.
    UnknownField,
    /// Missing required field.
    MissingField,
    /// Value failed deserialisation (fail-closed fallback).
    InvalidValue,
    /// Invalid `SecretRef` URI.
    InvalidSecretRef,
    /// Section compiled defaults failed serialisation, deserialisation, or validation.
    InvalidDefault,
}

impl fmt::Display for DecodeErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Syntax => "invalid TOML syntax",
            Self::DuplicateKey => "duplicate key",
            Self::InvalidUtf8 => "invalid UTF-8",
            Self::RecursionLimit => "recursion limit exceeded",
            Self::TypeMismatch => "type mismatch",
            Self::UnknownVariant => "unknown variant",
            Self::UnknownField => "unknown field",
            Self::MissingField => "missing field",
            Self::InvalidValue => "invalid value",
            Self::InvalidSecretRef => "invalid secret reference",
            Self::InvalidDefault => "invalid compiled default",
        })
    }
}

/// Format a [`DecodeErrorKind`] with an optional static schema expectation.
pub(crate) fn format_decode_kind(kind: DecodeErrorKind, expected: Option<&'static str>) -> String {
    match expected {
        Some(exp) => format!("{kind} (expected {exp})"),
        None => kind.to_string(),
    }
}

/// The System-trust rule a file or directory violated (R9, F4, E16).
///
/// ```
/// let rule = ouro_config::TrustRule::Missing;
/// assert_eq!(rule.to_string(), "missing");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustRule {
    /// A required file (`system.toml`, `<app>.toml`) or one of its directories does not exist.
    Missing,
    /// Owner is not the trusted uid (0 in production).
    NonRootOwner {
        /// Trusted uid.
        expected_uid: u32,
        /// Owner found.
        actual_uid: u32,
    },
    /// Group-writable (`0o020`).
    GroupWritable {
        /// Mode bits found.
        mode: u32,
    },
    /// World-writable (`0o002`).
    WorldWritable {
        /// Mode bits found.
        mode: u32,
    },
    /// A symlink or magic link in the file or one of its directories.
    SymlinkOrMagicLink,
    /// The file is not a regular file.
    NotRegularFile,
    /// A directory component is not a directory.
    NotDirectory,
    /// Larger than the fixed 1 MiB System-trust cap.
    ExceedsSizeCap {
        /// Size found.
        size: u64,
        /// Cap.
        cap: u64,
    },
    /// The path escaped the root or held a refused component.
    UnsafePath,
    /// Open, stat or read failed with this errno.
    Unreadable {
        /// Raw OS error, or 0 when unknown.
        errno: i32,
    },
}

impl fmt::Display for TrustRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("missing"),
            Self::NonRootOwner {
                expected_uid,
                actual_uid,
            } => write!(f, "owner uid {actual_uid}, expected uid {expected_uid}"),
            Self::GroupWritable { mode } => write!(f, "group-writable (mode {mode:o})"),
            Self::WorldWritable { mode } => write!(f, "world-writable (mode {mode:o})"),
            Self::SymlinkOrMagicLink => f.write_str("symlink or magic link"),
            Self::NotRegularFile => f.write_str("not a regular file"),
            Self::NotDirectory => f.write_str("not a directory"),
            Self::ExceedsSizeCap { size, cap } => write!(f, "size {size} exceeds {cap} bytes"),
            Self::UnsafePath => f.write_str("unsafe path"),
            Self::Unreadable { errno } => write!(f, "unreadable (errno {errno})"),
        }
    }
}

/// Why a field failed [`crate::Section::validate`].
///
/// Under E228 / PROVISIONAL Option A of `OQ-9`, [`FieldErrorKind::OutOfRange`] omits the refused
/// value and carries only the static `expected` range.
///
/// ```
/// let kind = ouro_config::FieldErrorKind::OutOfRange { expected: "1..=10" };
/// assert_eq!(kind.to_string(), "out of range (expected 1..=10)");
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum FieldErrorKind {
    /// Outside the declared `range` (never carries the refused value).
    OutOfRange {
        /// The declared range, as written in `section!`.
        expected: &'static str,
    },
    /// Does not match the expected format.
    InvalidFormat {
        /// Expected format.
        expected: &'static str,
    },
    /// Any other rule (URI-bearing strings are redacted on display/debug).
    Custom(String),
}

impl fmt::Debug for FieldErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfRange { expected } => f
                .debug_struct("OutOfRange")
                .field("expected", expected)
                .finish(),
            Self::InvalidFormat { expected } => f
                .debug_struct("InvalidFormat")
                .field("expected", expected)
                .finish(),
            Self::Custom(msg) => f
                .debug_tuple("Custom")
                .field(&redact_diagnostic(msg))
                .finish(),
        }
    }
}

impl fmt::Display for FieldErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfRange { expected } => write!(f, "out of range (expected {expected})"),
            Self::InvalidFormat { expected } => write!(f, "expected {expected}"),
            Self::Custom(msg) => f.write_str(&redact_diagnostic(msg)),
        }
    }
}

/// One validation failure, with the full key path (`render.max_fps`).
///
/// ```
/// use ouro_config::{FieldError, FieldErrorKind};
/// let e = FieldError::new("render", "max_fps", FieldErrorKind::Custom("bad".into()));
/// assert_eq!(e.to_string(), "render.max_fps: bad");
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct FieldError {
    /// Full key path.
    pub key: KeyPath,
    /// Reason.
    pub kind: FieldErrorKind,
}

impl fmt::Debug for FieldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FieldError")
            .field("key", &redact_key_uris(&self.key))
            .field("kind", &self.kind)
            .finish()
    }
}

impl FieldError {
    /// Error for `field` of `namespace` (dotted namespaces allowed).
    #[must_use]
    pub fn new(namespace: &str, field: &str, kind: FieldErrorKind) -> Self {
        Self {
            key: KeyPath::field(namespace, field),
            kind,
        }
    }
}

impl fmt::Display for FieldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", redact_key_uris(&self.key), self.kind)
    }
}

/// Where a bad value came from: layer, file (or env name) and position.
///
/// ```
/// use ouro_config::{Layer, Location};
/// let loc = Location { layer: Layer::User, source: "config.toml".into(), line: Some(3), col: Some(1) };
/// assert_eq!(loc.to_string(), "config.toml:3:1 (user)");
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Location {
    /// Layer.
    pub layer: Layer,
    /// File path, env variable name, or `<override>` / `<defaults>`.
    pub source: String,
    /// 1-based line.
    pub line: Option<u32>,
    /// 1-based column.
    pub col: Option<u32>,
}

impl fmt::Debug for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Location")
            .field("layer", &self.layer)
            .field("source", &redact_segment(&self.source))
            .field("line", &self.line)
            .field("col", &self.col)
            .finish()
    }
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&redact_segment(&self.source))?;
        if let (Some(line), Some(col)) = (self.line, self.col) {
            write!(f, ":{line}:{col}")?;
        }
        write!(f, " ({})", self.layer)
    }
}

/// Typed error of the store and of the configuration API (E228; closes B-m8).
///
/// Carries closed [`DecodeErrorKind`] values and hand-written redacting [`fmt::Debug`], never
/// quoting raw parser text, TOML excerpts, or refused values.
#[derive(thiserror::Error)]
pub enum ConfigError {
    /// `app` does not match `[a-z][a-z0-9_-]{0,31}`.
    #[error(
        "invalid application name {:?}: expected [a-z][a-z0-9_-]{{0,31}}",
        redact_segment(app)
    )]
    InvalidAppName {
        /// Rejected name.
        app: String,
    },
    /// Invalid [`crate::SecretRef`] URI (never echoes the input).
    #[error("invalid secret reference: expected lowercase secret-service:// or bitwarden:// URI")]
    InvalidSecretRef,
    /// A System-trust file or directory failed a trust rule (fail closed, E16).
    #[error("untrusted system config {path}: {rule}")]
    Untrusted {
        /// Path as the production layout names it (`/etc/ouro/privileged.toml`).
        path: PathBuf,
        /// Rule violated.
        rule: TrustRule,
        /// Dev-build backtrace.
        backtrace: DevBacktrace,
    },
    /// System trust: a System file names a preset or profile (`layers.preset`,
    /// `layers.profile`) that does not exist (fail closed, E16; review B-M4).
    #[error(
        "{layer} {:?} is named by the system configuration but {path} does not exist",
        redact_segment(name)
    )]
    MissingLayerTarget {
        /// [`Layer::Preset`] or [`Layer::Profile`].
        layer: Layer,
        /// The name the System file gives.
        name: String,
        /// The file that should exist, as the production layout names it.
        path: PathBuf,
        /// Dev-build backtrace.
        backtrace: DevBacktrace,
    },
    /// A write or repair in a read-only trust mode.
    #[error(
        "{trust:?} configuration is read-only here (system config is changed through ouro priv)"
    )]
    ReadOnlyTrust {
        /// Active trust mode.
        trust: Trust,
    },
    /// A file contains a namespace with `version > S::VERSION` and cannot be repaired or written.
    #[error(
        "namespace {namespace:?} is schema v{found} (binary supports up to v{supported}); read-only"
    )]
    NewerVersion {
        /// Namespace name.
        namespace: String,
        /// Version found in the file.
        found: u32,
        /// Version compiled into this binary.
        supported: u32,
    },
    /// The key is neither registered nor present in any layer.
    #[error("unknown configuration key {}", redact_key_uris(key))]
    UnknownKey {
        /// Key.
        key: KeyPath,
    },
    /// The section type is not in the registry.
    #[error("unknown configuration namespace {namespace:?}")]
    UnknownNamespace {
        /// Namespace.
        namespace: String,
    },
    /// Two sections declare the same namespace, or one namespace contains another.
    #[error("configuration namespace {namespace:?} conflicts with {other:?}")]
    DuplicateNamespace {
        /// Namespace being registered.
        namespace: String,
        /// Namespace already registered.
        other: String,
    },
    /// A namespace is not `[a-z][a-z0-9_]*` segments joined by dots.
    #[error("invalid configuration namespace {:?}", redact_segment(namespace))]
    InvalidNamespace {
        /// Namespace.
        namespace: String,
    },
    /// A key path does not parse (`a.b."c.d"` syntax).
    #[error("invalid key path")]
    InvalidKeyPath {
        /// Input (redacted in `Debug` if URI-bearing).
        raw: String,
    },
    /// TOML syntax error (System trust; User trust reports [`ConfigWarning::Broken`]).
    #[error("{location}: {kind}")]
    Parse {
        /// Where.
        location: Location,
        /// Closed error kind.
        kind: DecodeErrorKind,
        /// Dev-build backtrace.
        backtrace: DevBacktrace,
    },
    /// A value failed deserialisation (System trust; User trust warns and keeps lower layers).
    #[error("{}: {} in {location}", redact_key_uris(key), format_decode_kind(*.kind, *.expected))]
    Deserialize {
        /// Offending key (the namespace when no single key is to blame).
        key: KeyPath,
        /// Where the value came from.
        location: Location,
        /// Closed error kind.
        kind: DecodeErrorKind,
        /// Optional static schema expectation (e.g. Rust type name).
        expected: Option<&'static str>,
        /// Dev-build backtrace.
        backtrace: DevBacktrace,
    },
    /// A value failed validation (System trust, or invalid compiled defaults).
    #[error("{error} in {location}")]
    Validation {
        /// The failure.
        error: Box<FieldError>,
        /// Where the value came from.
        location: Location,
        /// Dev-build backtrace.
        backtrace: DevBacktrace,
    },
    /// `config.strict` rejected an unknown key (System trust).
    #[error("unknown key {} in {location}", redact_key_uris(key))]
    StrictUnknownKey {
        /// Unknown key.
        key: KeyPath,
        /// Where.
        location: Location,
    },
    /// In-memory schema migration failed (System trust fails closed, E16).
    #[error("migration failed for namespace {namespace:?} in {location}: {error}")]
    Migration {
        /// Namespace.
        namespace: &'static str,
        /// Where.
        location: Location,
        /// Structured migration failure.
        error: MigrationError,
        /// Dev-build backtrace.
        backtrace: DevBacktrace,
    },
    /// A section's compiled defaults failed serialisation, deserialisation, or validation.
    #[error("defaults of namespace {namespace:?} are invalid: {kind}")]
    Defaults {
        /// Namespace.
        namespace: &'static str,
        /// Closed error kind (`DecodeErrorKind::InvalidDefault`).
        kind: DecodeErrorKind,
    },
    /// The regenerated repair would have activated a key or changed a value, so nothing was
    /// written (D5: repair only comments out; review N1).
    #[error("refused to repair {path}: the result would not only comment out refused keys")]
    RepairRefused {
        /// File.
        path: PathBuf,
    },
    /// The file to repair changed since it was loaded.
    #[error("{path} changed since it was loaded; reload before repairing")]
    Changed {
        /// File.
        path: PathBuf,
    },
    /// Error of the shared atomic writer.
    #[error(transparent)]
    Fs(#[from] crate::fs::FsError),
    /// Other I/O error (User-trust reads go through `std::fs`).
    #[error("{op} {path}: {source}")]
    Io {
        /// File.
        path: PathBuf,
        /// Operation.
        op: &'static str,
        /// OS error.
        #[source]
        source: std::io::Error,
        /// Dev-build backtrace.
        backtrace: DevBacktrace,
    },
}

impl fmt::Debug for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAppName { app } => f
                .debug_struct("InvalidAppName")
                .field("app", &redact_segment(app))
                .finish(),
            Self::InvalidSecretRef => f.write_str("InvalidSecretRef"),
            Self::Untrusted { path, rule, .. } => f
                .debug_struct("Untrusted")
                .field("path", path)
                .field("rule", rule)
                .finish(),
            Self::MissingLayerTarget {
                layer, name, path, ..
            } => f
                .debug_struct("MissingLayerTarget")
                .field("layer", layer)
                .field("name", &redact_segment(name))
                .field("path", path)
                .finish(),
            Self::ReadOnlyTrust { trust } => f
                .debug_struct("ReadOnlyTrust")
                .field("trust", trust)
                .finish(),
            Self::NewerVersion {
                namespace,
                found,
                supported,
            } => f
                .debug_struct("NewerVersion")
                .field("namespace", namespace)
                .field("found", found)
                .field("supported", supported)
                .finish(),
            Self::UnknownKey { key } => f
                .debug_struct("UnknownKey")
                .field("key", &redact_key_uris(key))
                .finish(),
            Self::UnknownNamespace { namespace } => f
                .debug_struct("UnknownNamespace")
                .field("namespace", namespace)
                .finish(),
            Self::DuplicateNamespace { namespace, other } => f
                .debug_struct("DuplicateNamespace")
                .field("namespace", namespace)
                .field("other", other)
                .finish(),
            Self::InvalidNamespace { namespace } => f
                .debug_struct("InvalidNamespace")
                .field("namespace", &redact_segment(namespace))
                .finish(),
            Self::InvalidKeyPath { raw } => f
                .debug_struct("InvalidKeyPath")
                .field("raw", &redact_diagnostic(raw))
                .finish(),
            Self::Parse { location, kind, .. } => f
                .debug_struct("Parse")
                .field("location", location)
                .field("kind", kind)
                .finish(),
            Self::Deserialize {
                key,
                location,
                kind,
                expected,
                ..
            } => f
                .debug_struct("Deserialize")
                .field("key", &redact_key_uris(key))
                .field("location", location)
                .field("kind", kind)
                .field("expected", expected)
                .finish(),
            Self::Validation {
                error, location, ..
            } => f
                .debug_struct("Validation")
                .field("error", error)
                .field("location", location)
                .finish(),
            Self::StrictUnknownKey { key, location } => f
                .debug_struct("StrictUnknownKey")
                .field("key", &redact_key_uris(key))
                .field("location", location)
                .finish(),
            Self::Migration {
                namespace,
                location,
                error,
                ..
            } => f
                .debug_struct("Migration")
                .field("namespace", namespace)
                .field("location", location)
                .field("error", error)
                .finish(),
            Self::Defaults { namespace, kind } => f
                .debug_struct("Defaults")
                .field("namespace", namespace)
                .field("kind", kind)
                .finish(),
            Self::RepairRefused { path } => {
                f.debug_struct("RepairRefused").field("path", path).finish()
            }
            Self::Changed { path } => f.debug_struct("Changed").field("path", path).finish(),
            Self::Fs(err) => f.debug_tuple("Fs").field(err).finish(),
            Self::Io {
                path, op, source, ..
            } => f
                .debug_struct("Io")
                .field("path", path)
                .field("op", op)
                .field("kind", &source.kind())
                .finish(),
        }
    }
}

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

/// Redact a `FieldError` whose key is sensitive or whose `Custom` message contains a secret URI.
pub(crate) fn redact_field_error(mut err: FieldError, is_sensitive: bool) -> FieldError {
    if is_sensitive && let FieldErrorKind::Custom(_) = err.kind {
        err.kind = FieldErrorKind::Custom(REDACTED.to_owned());
    } else if let FieldErrorKind::Custom(msg) = err.kind {
        err.kind = FieldErrorKind::Custom(redact_diagnostic(&msg));
    }
    err
}
