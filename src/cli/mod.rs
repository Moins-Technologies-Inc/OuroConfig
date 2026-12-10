//! Clap-free CLI library surface for `ouro config` (CORE-003 Slice 6, ruling R3).
//!
//! `ouro-cli` parses arguments with `clap` and dispatches directly to [`run`]. `ouro-config`
//! itself has zero `clap` dependency, and `--json` / `schema` formatting are gated on the
//! `schema` feature so `--no-default-features -F fs,store` stays free of `serde_json` and
//! `schemars` (CORE-003 acceptance 11).
//!
//! ```
//! use ouro_config::cli::{Command, ExitCode, RunContext, run_with};
//! use ouro_config::{ConfigDirs, Registry, app_name};
//! use std::io::Cursor;
//!
//! let tmp = tempfile::tempdir()?;
//! let registry = Registry::builder().build()?;
//! let mut input = Cursor::new(b"" as &[u8]);
//! let mut ctx = RunContext::new(app_name!("doc"), ConfigDirs::under(tmp.path()), &mut input);
//! let mut out = Vec::new();
//! let code = run_with(
//!     Command::Get { key: "config.strict", layer: None, json: false },
//!     &registry,
//!     &mut ctx,
//!     &mut out,
//! )?;
//! assert_eq!(code, ExitCode::OK);
//! assert_eq!(String::from_utf8(out)?.trim(), "false");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod edit;
mod read;
mod write;

use std::ffi::OsString;
use std::fmt;
use std::io::{BufRead, Write};
use std::path::Path;

use crate::error::ConfigError;
use crate::fs::FsError;
use crate::key::Layer;
use crate::secret::{REDACTED, redact_diagnostic};
use crate::section::{AppName, Registry};
use crate::store::{ConfigDirs, Trust, WritableLayer};
use crate::trust::SystemRoot;

/// Process exit code shared across all `ouro` subcommands (CORE-003 section 1).
///
/// ```
/// use ouro_config::cli::ExitCode;
/// assert_eq!(ExitCode::OK.code(), 0);
/// assert_eq!(ExitCode::UNTRUSTED.code(), 6);
/// assert_eq!(ExitCode::TEMPFAIL.code(), 75);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExitCode(u8);

impl ExitCode {
    /// Success (`0`).
    pub const OK: Self = Self(0);
    /// Configuration or validation failed (`1`).
    pub const VALIDATION: Self = Self(1);
    /// Invalid CLI usage, bad key syntax, or disabled feature (`2`).
    pub const USAGE: Self = Self(2);
    /// Filesystem I/O, permission, symlink refusal, or read-only trust (`3`).
    pub const IO: Self = Self(3);
    /// Concurrent write conflict detected by fingerprint CAS (`4`).
    pub const CONFLICT: Self = Self(4);
    /// Target file contains a newer-than-binary schema version (`5`).
    pub const NEWER_VERSION: Self = Self(5);
    /// Untrusted or missing required System-trust configuration (`6`).
    pub const UNTRUSTED: Self = Self(6);
    /// Service not responding (`75`, `EX_TEMPFAIL`).
    pub const TEMPFAIL: Self = Self(75);

    /// Numeric exit status.
    #[must_use]
    pub const fn code(self) -> u8 {
        self.0
    }
}

impl From<ExitCode> for u8 {
    fn from(value: ExitCode) -> Self {
        value.0
    }
}

impl From<ExitCode> for std::process::ExitCode {
    fn from(value: ExitCode) -> Self {
        Self::from(value.0)
    }
}

impl fmt::Display for ExitCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Typed error returned by [`run`] and [`run_with`], with E228-redacting [`fmt::Debug`] and
/// [`fmt::Display`] and a deterministic mapping to [`ExitCode`].
///
/// ```
/// use ouro_config::cli::{CliError, ExitCode};
/// assert_eq!(CliError::MissingEditor.exit_code(), ExitCode::USAGE);
/// assert_eq!(CliError::ServiceUnavailable.exit_code(), ExitCode::TEMPFAIL);
/// ```
pub enum CliError {
    /// Store or filesystem error.
    Config(ConfigError),
    /// Invalid CLI usage or argument (redacted on display/debug).
    Usage(String),
    /// Requested subcommand or flag requires an optional crate feature.
    FeatureDisabled {
        /// Required cargo feature name (e.g. `"schema"`).
        feature: &'static str,
    },
    /// Neither `$VISUAL` nor `$EDITOR` is set for `edit`.
    MissingEditor,
    /// Editor process failed to launch or exited with a non-zero status.
    EditorFailed {
        /// Exit status code if the process exited normally.
        status: Option<i32>,
    },
    /// Output or input stream I/O error.
    Io(std::io::Error),
    /// Backing service did not respond (`EX_TEMPFAIL`, exit 75).
    ServiceUnavailable,
}

impl CliError {
    /// Map this error to the shared `ouro` CLI [`ExitCode`].
    #[must_use]
    pub fn exit_code(&self) -> ExitCode {
        match self {
            Self::Config(err) => config_error_exit_code(err),
            Self::Usage(_) | Self::FeatureDisabled { .. } | Self::MissingEditor => ExitCode::USAGE,
            Self::EditorFailed { .. } | Self::Io(_) => ExitCode::IO,
            Self::ServiceUnavailable => ExitCode::TEMPFAIL,
        }
    }
}

/// Map a [`ConfigError`] to its documented CLI [`ExitCode`].
fn config_error_exit_code(err: &ConfigError) -> ExitCode {
    match err {
        ConfigError::Untrusted { .. } | ConfigError::MissingLayerTarget { .. } => {
            ExitCode::UNTRUSTED
        }
        ConfigError::NewerVersion { .. } => ExitCode::NEWER_VERSION,
        ConfigError::Conflict { .. } | ConfigError::Changed { .. } => ExitCode::CONFLICT,
        ConfigError::InvalidKeyPath { .. }
        | ConfigError::InvalidAppName { .. }
        | ConfigError::InvalidNamespace { .. }
        | ConfigError::DuplicateNamespace { .. } => ExitCode::USAGE,
        ConfigError::ReadOnlyTrust { .. }
        | ConfigError::NoWritableDir { .. }
        | ConfigError::Io { .. } => ExitCode::IO,
        ConfigError::Fs(fs_err) => match fs_err {
            FsError::Conflict { .. } | FsError::Exists { .. } => ExitCode::CONFLICT,
            _ => ExitCode::IO,
        },
        ConfigError::Parse { .. }
        | ConfigError::Deserialize { .. }
        | ConfigError::Validation { .. }
        | ConfigError::StrictUnknownKey { .. }
        | ConfigError::Migration { .. }
        | ConfigError::Defaults { .. }
        | ConfigError::InvalidSecretRef
        | ConfigError::UnknownKey { .. }
        | ConfigError::UnknownNamespace { .. }
        | ConfigError::RepairRefused { .. } => ExitCode::VALIDATION,
    }
}

impl fmt::Debug for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(err) => f.debug_tuple("Config").field(err).finish(),
            Self::Usage(msg) => f
                .debug_tuple("Usage")
                .field(&redact_diagnostic(msg))
                .finish(),
            Self::FeatureDisabled { feature } => f
                .debug_struct("FeatureDisabled")
                .field("feature", feature)
                .finish(),
            Self::MissingEditor => f.write_str("MissingEditor"),
            Self::EditorFailed { status } => f
                .debug_struct("EditorFailed")
                .field("status", status)
                .finish(),
            Self::Io(err) => f.debug_struct("Io").field("kind", &err.kind()).finish(),
            Self::ServiceUnavailable => f.write_str("ServiceUnavailable"),
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(err) => write!(f, "{err}"),
            Self::Usage(msg) => f.write_str(&redact_diagnostic(msg)),
            Self::FeatureDisabled { feature } => {
                write!(f, "command requires the `{feature}` feature")
            }
            Self::MissingEditor => f.write_str("no editor configured; set VISUAL or EDITOR"),
            Self::EditorFailed { status: Some(code) } => {
                write!(f, "editor exited with status {code}")
            }
            Self::EditorFailed { status: None } => f.write_str("editor terminated by signal"),
            Self::Io(err) => write!(f, "I/O error: {}", err.kind()),
            Self::ServiceUnavailable => f.write_str("service not responding"),
        }
    }
}

impl std::error::Error for CliError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Config(err) => Some(err),
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ConfigError> for CliError {
    fn from(value: ConfigError) -> Self {
        Self::Config(value)
    }
}

impl From<FsError> for CliError {
    fn from(value: FsError) -> Self {
        Self::Config(ConfigError::Fs(value))
    }
}

impl From<std::io::Error> for CliError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

/// Subcommands of `ouro config` (CORE-003 section 1).
///
/// Hand-written [`fmt::Debug`] redacts [`Command::Set`]'s `value` so sensitive inputs never leak
/// via `{:?}`.
///
/// ```
/// use ouro_config::cli::Command;
/// use ouro_config::Trust;
/// let cmd = Command::Paths { trust: Trust::User };
/// assert!(format!("{cmd:?}").contains("Paths"));
/// ```
pub enum Command<'a> {
    /// Print the effective value of `key`, or its contribution in a single `layer`.
    Get {
        /// Full key path (`render.adapter`).
        key: &'a str,
        /// Optional layer filter.
        layer: Option<Layer>,
        /// Emit JSON object (requires feature `schema`).
        json: bool,
    },
    /// Set `key` to `value` in `layer` with `ConflictPolicy::Report`.
    Set {
        /// Full key path.
        key: &'a str,
        /// TOML literal or schema-guided bare string.
        value: &'a str,
        /// Target writable layer.
        layer: WritableLayer,
        /// Validate and print diff without writing to disk.
        dry_run: bool,
    },
    /// Remove `key` from `layer` with `ConflictPolicy::Report`.
    Unset {
        /// Full key path.
        key: &'a str,
        /// Target writable layer.
        layer: WritableLayer,
    },
    /// Print full provenance, shadowed values, metadata, and docs for `key`.
    Explain {
        /// Full key path.
        key: &'a str,
        /// Reveal values of `sensitive` keys (still redacts `KeyMeta.default`).
        show_sensitive: bool,
    },
    /// List effective entries, optionally filtered by `prefix` and/or `changed` from defaults.
    List {
        /// Optional key-path prefix (`render`).
        prefix: Option<&'a str>,
        /// Show only keys whose effective value differs from compiled defaults.
        changed: bool,
    },
    /// Validate configuration under `trust` (optionally rejecting unknown keys with `strict`).
    Validate {
        /// Treat unknown keys as validation failures.
        strict: bool,
        /// Trust mode (`User` or `System`).
        trust: Trust,
    },
    /// Emit draft-07 JSON Schema (requires feature `schema`).
    Schema {
        /// Optional namespace filter; empty emits all registered sections.
        namespaces: Vec<&'a str>,
        /// Optional output file path; `None` writes to `out`.
        out: Option<&'a Path>,
    },
    /// Preview or write in-memory schema migrations back to writable User-trust files.
    Migrate {
        /// Write upgraded files with `<file>.bak-<unix>` backups; `false` previews only.
        write: bool,
    },
    /// Open `layer` in `$VISUAL`/`$EDITOR` via a private `0600` temp copy and validate before
    /// atomic replacement.
    Edit {
        /// Target writable layer.
        layer: WritableLayer,
    },
    /// Show repair diff for a broken writable layer, confirm (or `--yes`), back up, and write.
    Repair {
        /// Target writable layer.
        layer: WritableLayer,
        /// Skip interactive confirmation prompt.
        yes: bool,
    },
    /// Reload configuration from disk.
    Reload,
    /// Print the configuration search paths for `trust`.
    Paths {
        /// Trust mode (`User` or `System`).
        trust: Trust,
    },
}

impl fmt::Debug for Command<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Get { key, layer, json } => f
                .debug_struct("Get")
                .field("key", &redact_diagnostic(key))
                .field("layer", layer)
                .field("json", json)
                .finish(),
            Self::Set {
                key,
                layer,
                dry_run,
                ..
            } => f
                .debug_struct("Set")
                .field("key", &redact_diagnostic(key))
                .field("value", &REDACTED)
                .field("layer", layer)
                .field("dry_run", dry_run)
                .finish(),
            Self::Unset { key, layer } => f
                .debug_struct("Unset")
                .field("key", &redact_diagnostic(key))
                .field("layer", layer)
                .finish(),
            Self::Explain {
                key,
                show_sensitive,
            } => f
                .debug_struct("Explain")
                .field("key", &redact_diagnostic(key))
                .field("show_sensitive", show_sensitive)
                .finish(),
            Self::List { prefix, changed } => f
                .debug_struct("List")
                .field("prefix", &prefix.map(redact_diagnostic))
                .field("changed", changed)
                .finish(),
            Self::Validate { strict, trust } => f
                .debug_struct("Validate")
                .field("strict", strict)
                .field("trust", trust)
                .finish(),
            Self::Schema { namespaces, out } => f
                .debug_struct("Schema")
                .field("namespaces", namespaces)
                .field("out", out)
                .finish(),
            Self::Migrate { write } => f.debug_struct("Migrate").field("write", write).finish(),
            Self::Edit { layer } => f.debug_struct("Edit").field("layer", layer).finish(),
            Self::Repair { layer, yes } => f
                .debug_struct("Repair")
                .field("layer", layer)
                .field("yes", yes)
                .finish(),
            Self::Reload => f.write_str("Reload"),
            Self::Paths { trust } => f.debug_struct("Paths").field("trust", trust).finish(),
        }
    }
}

/// Execution context for [`run_with`], allowing hermetic tests without mutating process env.
///
/// ```
/// use ouro_config::cli::RunContext;
/// use ouro_config::{ConfigDirs, app_name};
/// use std::io::Cursor;
///
/// let mut input = Cursor::new(b"" as &[u8]);
/// let ctx = RunContext::new(app_name!("demo"), ConfigDirs::under(std::path::Path::new("/tmp")), &mut input);
/// assert!(format!("{ctx:?}").contains("RunContext"));
/// ```
pub struct RunContext<'a> {
    pub(crate) app: AppName,
    pub(crate) dirs: ConfigDirs,
    pub(crate) system_root: Option<SystemRoot>,
    pub(crate) input: &'a mut dyn BufRead,
    pub(crate) editor: Option<OsString>,
}

impl fmt::Debug for RunContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunContext")
            .field("app", &self.app)
            .field("dirs", &self.dirs)
            .field("has_system_root", &self.system_root.is_some())
            .field("has_editor", &self.editor.is_some())
            .finish()
    }
}

impl<'a> RunContext<'a> {
    /// Capture process environment (`ConfigDirs::from_env`, `$VISUAL` / `$EDITOR`) with `input`.
    #[must_use]
    pub fn from_env(input: &'a mut dyn BufRead) -> Self {
        let editor = std::env::var_os("VISUAL")
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var_os("EDITOR").filter(|v| !v.is_empty()));
        Self {
            app: crate::app_name!("ouro"),
            dirs: ConfigDirs::from_env(),
            system_root: None,
            input,
            editor,
        }
    }

    /// Construct a hermetic context for `app`, `dirs`, and confirmation `input`.
    #[must_use]
    pub fn new(app: AppName, dirs: ConfigDirs, input: &'a mut dyn BufRead) -> Self {
        Self {
            app,
            dirs,
            system_root: None,
            input,
            editor: None,
        }
    }

    /// Supply a [`SystemRoot`] (e.g. a fixture root in tests) for `Trust::System` commands.
    #[must_use]
    pub fn with_system_root(mut self, root: SystemRoot) -> Self {
        self.system_root = Some(root);
        self
    }

    /// Override the editor command (`$VISUAL` / `$EDITOR`) used by [`Command::Edit`].
    #[must_use]
    pub fn with_editor(mut self, editor: impl Into<OsString>) -> Self {
        let val = editor.into();
        self.editor = if val.is_empty() { None } else { Some(val) };
        self
    }
}

/// Execute `cmd` against the process environment (`ConfigDirs::from_env`, `stdin`, `$VISUAL` /
/// `$EDITOR`) and write output to `out`.
///
/// ```
/// use ouro_config::cli::{Command, ExitCode, run};
/// use ouro_config::Registry;
///
/// let registry = Registry::builder().build()?;
/// let mut out = Vec::new();
/// let code = run(Command::Paths { trust: ouro_config::Trust::System }, &registry, &mut out)?;
/// assert_eq!(code, ExitCode::OK);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run(
    cmd: Command<'_>,
    registry: &Registry,
    out: &mut dyn Write,
) -> Result<ExitCode, CliError> {
    let stdin = std::io::stdin();
    let mut locked = stdin.lock();
    let mut ctx = RunContext::from_env(&mut locked);
    run_with(cmd, registry, &mut ctx, out)
}

/// Execute `cmd` with an explicit [`RunContext`] (hermetic directories, fixture system root,
/// confirmation reader, and editor override).
pub fn run_with(
    cmd: Command<'_>,
    registry: &Registry,
    ctx: &mut RunContext<'_>,
    out: &mut dyn Write,
) -> Result<ExitCode, CliError> {
    match cmd {
        Command::Get { key, layer, json } => read::cmd_get(key, layer, json, registry, ctx, out),
        Command::Set {
            key,
            value,
            layer,
            dry_run,
        } => write::cmd_set(key, value, layer, dry_run, registry, ctx, out),
        Command::Unset { key, layer } => write::cmd_unset(key, layer, registry, ctx, out),
        Command::Explain {
            key,
            show_sensitive,
        } => read::cmd_explain(key, show_sensitive, registry, ctx, out),
        Command::List { prefix, changed } => read::cmd_list(prefix, changed, registry, ctx, out),
        Command::Validate { strict, trust } => {
            read::cmd_validate(strict, trust, registry, ctx, out)
        }
        Command::Schema {
            namespaces,
            out: file_out,
        } => read::cmd_schema(&namespaces, file_out, registry, out),
        Command::Migrate { write } => write::cmd_migrate(write, registry, ctx, out),
        Command::Edit { layer } => edit::cmd_edit(layer, registry, ctx, out),
        Command::Repair { layer, yes } => write::cmd_repair(layer, yes, registry, ctx, out),
        Command::Reload => read::cmd_reload(registry, ctx, out),
        Command::Paths { trust } => read::cmd_paths(trust, registry, ctx, out),
    }
}
