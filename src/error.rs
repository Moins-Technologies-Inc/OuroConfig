//! Typed errors and warnings of the store, and the dev-build backtrace.

use std::fmt;
use std::path::PathBuf;

use crate::DevBacktrace;
use crate::key::{KeyPath, Layer};
use crate::store::Trust;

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
/// ```
/// let kind = ouro_config::FieldErrorKind::Custom("bad".into());
/// assert_eq!(kind.to_string(), "bad");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldErrorKind {
    /// Outside the declared `range`.
    OutOfRange {
        /// Value found (`Debug` form).
        got: String,
        /// The declared range, as written in `section!`.
        expected: &'static str,
    },
    /// Does not match the expected format.
    InvalidFormat {
        /// Expected format.
        expected: &'static str,
    },
    /// Any other rule.
    Custom(String),
}

impl fmt::Display for FieldErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfRange { got, expected } => write!(f, "{got} is outside {expected}"),
            Self::InvalidFormat { expected } => write!(f, "expected {expected}"),
            Self::Custom(msg) => f.write_str(msg),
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldError {
    /// Full key path.
    pub key: KeyPath,
    /// Reason.
    pub kind: FieldErrorKind,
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
        write!(f, "{}: {}", self.key, self.kind)
    }
}

/// Where a bad value came from: layer, file (or env name) and position.
///
/// ```
/// use ouro_config::{Layer, Location};
/// let loc = Location { layer: Layer::User, source: "config.toml".into(), line: Some(3), col: Some(1) };
/// assert_eq!(loc.to_string(), "config.toml:3:1 (user)");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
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

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.source)?;
        if let (Some(line), Some(col)) = (self.line, self.col) {
            write!(f, ":{line}:{col}")?;
        }
        write!(f, " ({})", self.layer)
    }
}

/// Typed error of the store and of the configuration API.
///
/// Redaction (CORE-003 acceptance 9, closing review B-m8): values of `sensitive` keys and
/// rejected [`crate::SecretRef`] inputs are redacted before constructing `ConfigError`, so
/// `Display` never prints them. Non-sensitive parse or deserialisation messages may still quote
/// offending tokens; structured logs emit refusal kinds rather than raw values.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// `app` does not match `[a-z][a-z0-9_-]{0,31}`.
    #[error("invalid application name {app:?}: expected [a-z][a-z0-9_-]{{0,31}}")]
    InvalidAppName {
        /// Rejected name.
        app: String,
    },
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
    #[error("{layer} {name:?} is named by the system configuration but {path} does not exist")]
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
    /// The key is neither registered nor present in any layer.
    #[error("unknown configuration key {key}")]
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
    #[error("invalid configuration namespace {namespace:?}")]
    InvalidNamespace {
        /// Namespace.
        namespace: String,
    },
    /// A key path does not parse (`a.b."c.d"` syntax).
    #[error("invalid key path {raw:?}")]
    InvalidKeyPath {
        /// Input.
        raw: String,
    },
    /// A [`crate::SecretRef`] input is not a valid `secret-service://` or `bitwarden://` reference
    /// (never quotes the rejected input, invariant I1).
    #[error(
        "invalid secret reference: expected a non-empty secret-service:// or bitwarden:// reference without whitespace or control characters"
    )]
    InvalidSecretRef,
    /// TOML syntax error (System trust; User trust reports [`ConfigWarning::Broken`]).
    #[error("{location}: {message}")]
    Parse {
        /// Where.
        location: Location,
        /// Parser message.
        message: String,
        /// Dev-build backtrace.
        backtrace: DevBacktrace,
    },
    /// A value has the wrong type (System trust; User trust warns and keeps lower layers).
    #[error("{key}: {message} in {location}")]
    Deserialize {
        /// Offending key (the namespace when no single key is to blame).
        key: KeyPath,
        /// Where the value came from.
        location: Location,
        /// Deserializer message.
        message: String,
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
    #[error("unknown key {key} in {location}")]
    StrictUnknownKey {
        /// Unknown key.
        key: KeyPath,
        /// Where.
        location: Location,
    },
    /// A section's compiled defaults could not be serialised to TOML (a `section!` bug).
    #[error("defaults of namespace {namespace:?} cannot be represented in TOML: {message}")]
    Defaults {
        /// Namespace.
        namespace: &'static str,
        /// Serializer message.
        message: String,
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
    /// A schema migration failed in System trust (fail closed; file untouched).
    #[error("cannot migrate {namespace} v{from}->v{to} in {location}: {source}")]
    Migration {
        /// Namespace being migrated.
        namespace: &'static str,
        /// Source version declared in the file.
        from: u32,
        /// Target version compiled into the binary.
        to: u32,
        /// Where the versioned table came from.
        location: Location,
        /// Underlying migration error.
        #[source]
        source: Box<crate::migration::MigrationError>,
        /// Dev-build backtrace.
        backtrace: DevBacktrace,
    },
    /// Attempted to write a namespace whose on-disk schema version is newer than this binary.
    #[error(
        "namespace {namespace:?} is version {found}, newer than supported version {supported}; read-only"
    )]
    NewerVersion {
        /// Namespace.
        namespace: &'static str,
        /// Version found on disk.
        found: u32,
        /// Version supported by this binary.
        supported: u32,
    },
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

/// Non-fatal finding of [`crate::Store::open`] in User trust (owner rule D5, E16).
///
/// Apps surface [`ConfigWarning::Broken`] to the user (notification, banner or stderr line) and
/// offer [`crate::Store::repair`]; nothing is rewritten without confirmation and a backup.
#[derive(Debug, Clone, PartialEq, Eq)]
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
        /// Offending key, if one value is to blame.
        key: Option<KeyPath>,
        /// Reason.
        reason: String,
    },
    /// A key no registered section declares; kept in the file, ignored in typed values.
    UnknownKey {
        /// Layer.
        layer: Layer,
        /// File or env name.
        source: String,
        /// Key.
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
        /// Variable name or key (never the value).
        name: String,
        /// Reason.
        reason: String,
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
    /// A declarative migration failed in User trust; that namespace fell back to lower layers
    /// without touching the file on disk.
    MigrationFailed {
        /// Layer.
        layer: Layer,
        /// File path (or source description).
        path: PathBuf,
        /// Namespace that failed to migrate.
        namespace: &'static str,
        /// Source version declared in the file.
        from: u32,
        /// Target version compiled into the binary.
        to: u32,
        /// Typed migration failure (redacted for `sensitive` keys).
        error: crate::migration::MigrationError,
    },
    /// A layer declares a namespace schema version newer than this binary (`version > S::VERSION`):
    /// known keys are still loaded, and the namespace is marked read-only.
    NewerVersion {
        /// Layer.
        layer: Layer,
        /// File path (or source description).
        path: PathBuf,
        /// Namespace.
        namespace: &'static str,
        /// Version found in the layer.
        found: u32,
        /// Version supported by this binary.
        supported: u32,
    },
}
