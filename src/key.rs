//! Key paths, layers, key metadata and `explain` results.

use std::fmt;
use std::path::PathBuf;

use crate::error::ConfigError;

/// A dotted key path such as `render.max_fps` or `modules."a.b".x` (quoted segments).
///
/// ```
/// use ouro_config::KeyPath;
/// let key = KeyPath::parse(r#"a.b."c.d""#)?;
/// assert_eq!(key.segments(), ["a", "b", "c.d"]);
/// assert_eq!(key.to_string(), r#"a.b."c.d""#);
/// # Ok::<(), ouro_config::ConfigError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyPath {
    segments: Vec<String>,
}

impl KeyPath {
    /// Parse `raw`: bare segments `[A-Za-z0-9_-]+` or `"quoted"` segments (`\"` and `\\`
    /// escapes), joined by `.`; no whitespace, no empty segment.
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        let invalid = || ConfigError::InvalidKeyPath {
            raw: raw.to_owned(),
        };
        let mut segments = Vec::new();
        let mut chars = raw.chars().peekable();
        loop {
            let mut segment = String::new();
            if chars.peek() == Some(&'"') {
                chars.next();
                let mut closed = false;
                while let Some(c) = chars.next() {
                    match c {
                        '"' => {
                            closed = true;
                            break;
                        }
                        '\\' => segment.push(chars.next().ok_or_else(invalid)?),
                        other => segment.push(other),
                    }
                }
                if !closed || segment.is_empty() {
                    return Err(invalid());
                }
            } else {
                while let Some(&c) = chars.peek() {
                    if !is_bare(c) {
                        break;
                    }
                    segment.push(c);
                    chars.next();
                }
                if segment.is_empty() {
                    return Err(invalid());
                }
            }
            segments.push(segment);
            match chars.next() {
                None => return Ok(Self { segments }),
                Some('.') => {}
                Some(_) => return Err(invalid()),
            }
        }
    }

    /// Key path from already split segments (no validation).
    #[must_use]
    pub fn from_segments<I, S>(segments: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            segments: segments.into_iter().map(Into::into).collect(),
        }
    }

    /// `namespace.field`, where `namespace` may be dotted (`modules.wifi`).
    #[must_use]
    pub fn field(namespace: &str, field: &str) -> Self {
        let mut segments: Vec<String> = namespace.split('.').map(str::to_owned).collect();
        segments.push(field.to_owned());
        Self { segments }
    }

    /// The segments.
    #[must_use]
    pub fn segments(&self) -> &[String] {
        &self.segments
    }

    /// Whether `prefix` is this path or one of its ancestors.
    #[must_use]
    pub fn starts_with(&self, prefix: &Self) -> bool {
        self.segments.starts_with(&prefix.segments)
    }

    /// This path with `segment` appended.
    #[must_use]
    pub fn child(&self, segment: &str) -> Self {
        let mut segments = self.segments.clone();
        segments.push(segment.to_owned());
        Self { segments }
    }
}

/// Characters allowed in a bare (unquoted) key segment.
fn is_bare(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

impl fmt::Display for KeyPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, segment) in self.segments.iter().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            if !segment.is_empty() && segment.chars().all(is_bare) {
                f.write_str(segment)?;
            } else {
                f.write_str("\"")?;
                for c in segment.chars() {
                    if c == '"' || c == '\\' {
                        f.write_str("\\")?;
                    }
                    write!(f, "{c}")?;
                }
                f.write_str("\"")?;
            }
        }
        Ok(())
    }
}

/// Configuration layers, lowest to highest: `defaults < preset < profile < host < system <
/// user < runtime`. `system` exists only in System trust, `user` and `runtime` only in User trust.
///
/// ```
/// use ouro_config::Layer;
/// assert!(Layer::Defaults < Layer::Preset && Layer::User < Layer::Runtime);
/// assert_eq!(Layer::Host.to_string(), "host");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Layer {
    /// Compiled `section!` defaults.
    Defaults,
    /// `presets/<layers.preset>.toml`.
    Preset,
    /// `profiles/<layers.profile>.toml`.
    Profile,
    /// `hosts/<hostname>.toml`.
    Host,
    /// `/etc/ouro/system.toml`, then `/etc/ouro/<app>.toml` (System trust only).
    System,
    /// `$XDG_CONFIG_HOME/ouro/config.toml`.
    User,
    /// `$XDG_RUNTIME_DIR/ouro/runtime.toml`, then `OURO_CONFIG__*`, then programmatic overrides.
    Runtime,
}

impl fmt::Display for Layer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Defaults => "defaults",
            Self::Preset => "preset",
            Self::Profile => "profile",
            Self::Host => "host",
            Self::System => "system",
            Self::User => "user",
            Self::Runtime => "runtime",
        })
    }
}

/// Where a value was defined.
///
/// ```
/// let s = ouro_config::Source::Env("OURO_CONFIG__RENDER__MAX_FPS".into());
/// assert_eq!(s.to_string(), "env OURO_CONFIG__RENDER__MAX_FPS");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// Compiled default.
    Defaults,
    /// A layer file.
    File(PathBuf),
    /// An `OURO_CONFIG__*` variable (User trust only).
    Env(String),
    /// A programmatic runtime override.
    Override,
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Defaults => f.write_str("<defaults>"),
            Self::File(path) => write!(f, "{}", path.display()),
            Self::Env(name) => write!(f, "env {name}"),
            Self::Override => f.write_str("<override>"),
        }
    }
}

/// One layer's value for a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contribution {
    /// Layer.
    pub layer: Layer,
    /// File, env variable, override or defaults.
    pub source: Source,
    /// 1-based line of the key in the file.
    pub line: Option<u32>,
    /// 1-based column of the key in the file.
    pub col: Option<u32>,
    /// The value as TOML text.
    pub value: String,
}

impl fmt::Display for Contribution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} = {} ({}", self.layer, self.value, self.source)?;
        if let (Some(line), Some(col)) = (self.line, self.col) {
            write!(f, ":{line}:{col}")?;
        }
        f.write_str(")")
    }
}

/// When a changed key takes effect.
///
/// ```
/// assert_ne!(ouro_config::Reload::Hot, ouro_config::Reload::Restart);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reload {
    /// Applied on reload.
    Hot,
    /// Needs a restart.
    Restart,
}

/// Widget hint for generated settings UIs.
///
/// ```
/// use ouro_config::UiHint;
/// assert_ne!(UiHint::Toggle, UiHint::Slider { step: Some(10) });
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiHint {
    /// On/off switch.
    Toggle,
    /// One of a fixed set.
    Choice,
    /// Numeric slider, with an optional step increment (`ui = slider(step = 10)`).
    Slider {
        /// Optional step increment (`None` when declared as plain `ui = slider`).
        step: Option<u64>,
    },
    /// Free text.
    Text,
    /// Nested group.
    Group,
}

/// Metadata of one key, generated by `section!` (the only place a key exists, R6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyMeta {
    /// Field name inside the namespace.
    pub name: &'static str,
    /// Doc comment lines, each followed by `\n`.
    pub doc: &'static str,
    /// Rust type as written.
    pub type_name: &'static str,
    /// Default expression as written.
    pub default: &'static str,
    /// Allowed values (`0 | 30..=480`), if declared.
    pub range: Option<&'static str>,
    /// Reload policy.
    pub reload: Reload,
    /// UI hint, if declared.
    pub ui: Option<UiHint>,
    /// Whether the key is hidden behind an "advanced" section in generated UIs.
    pub advanced: bool,
    /// Whether the key holds a secret or secret reference whose value is redacted in logs,
    /// errors, warnings and default `explain` output.
    pub sensitive: bool,
}

impl KeyMeta {
    /// The doc comment as one trimmed paragraph.
    #[must_use]
    pub fn doc_text(&self) -> String {
        self.doc
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Result of [`crate::Store::list`]: one effective key entry, its winning layer, whether it
/// differs from its compiled default, and its declaration metadata.
///
/// ```
/// use ouro_config::{Entry, KeyPath, Layer};
/// let entry = Entry {
///     key: KeyPath::field("demo", "n"),
///     value: Some("5".to_owned()),
///     layer: Layer::Defaults,
///     changed: false,
///     meta: None,
/// };
/// assert!(!entry.changed);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Entry<'a> {
    /// Full key path.
    pub key: KeyPath,
    /// Effective value as TOML text (`None` if unset; redacted to `"<redacted>"` for
    /// `sensitive` keys).
    pub value: Option<String>,
    /// Winning layer (`Layer::Defaults` if not overridden by any higher layer).
    pub layer: Layer,
    /// Whether the effective value differs from the compiled default.
    pub changed: bool,
    /// Declaration metadata, if the key is registered.
    pub meta: Option<&'a KeyMeta>,
}

/// Debug wrapper for [`KeyMeta`] that redacts `default` when `redacted` is `true` (B-F17).
struct RedactedMeta<'a> {
    meta: &'a KeyMeta,
    redacted: bool,
}

impl fmt::Debug for RedactedMeta<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let default = if self.redacted {
            crate::secret::REDACTED
        } else {
            self.meta.default
        };
        f.debug_struct("KeyMeta")
            .field("name", &self.meta.name)
            .field("doc", &self.meta.doc)
            .field("type_name", &self.meta.type_name)
            .field("default", &default)
            .field("range", &self.meta.range)
            .field("reload", &self.meta.reload)
            .field("ui", &self.meta.ui)
            .field("advanced", &self.meta.advanced)
            .field("sensitive", &self.meta.sensitive)
            .finish()
    }
}

impl fmt::Debug for Entry<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let meta = self.meta.map(|m| RedactedMeta {
            meta: m,
            redacted: m.sensitive,
        });
        f.debug_struct("Entry")
            .field("key", &self.key)
            .field("value", &self.value)
            .field("layer", &self.layer)
            .field("changed", &self.changed)
            .field("meta", &meta)
            .finish()
    }
}

/// A value that was refused (type or validation error) and so does not take effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejected {
    /// The refused value and where it came from.
    pub contribution: Contribution,
    /// Why.
    pub reason: String,
}

/// Result of [`crate::Store::explain`]: effective value, winner, shadowed and refused values.
#[derive(Clone, PartialEq, Eq)]
pub struct Explanation {
    /// Key.
    pub key: KeyPath,
    /// Effective value as TOML text (`None`: unset, e.g. an absent optional key).
    pub value: Option<String>,
    /// The contribution that won.
    pub winner: Option<Contribution>,
    /// Lower contributions it shadows, highest first.
    pub shadowed: Vec<Contribution>,
    /// Values refused for this key.
    pub rejected: Vec<Rejected>,
    /// Declaration metadata, if the key is registered.
    pub meta: Option<KeyMeta>,
    /// Whether redaction was active when this explanation was built.
    pub(crate) redacted: bool,
}

impl fmt::Debug for Explanation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let meta = self.meta.as_ref().map(|m| RedactedMeta {
            meta: m,
            redacted: self.redacted && m.sensitive,
        });
        f.debug_struct("Explanation")
            .field("key", &self.key)
            .field("value", &self.value)
            .field("winner", &self.winner)
            .field("shadowed", &self.shadowed)
            .field("rejected", &self.rejected)
            .field("meta", &meta)
            .finish()
    }
}

impl fmt::Display for Explanation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "{} = {}",
            self.key,
            self.value.as_deref().unwrap_or("<unset>")
        )?;
        if let Some(winner) = &self.winner {
            writeln!(f, "  from {winner}")?;
        }
        for shadowed in &self.shadowed {
            writeln!(f, "  shadows {shadowed}")?;
        }
        for rejected in &self.rejected {
            writeln!(
                f,
                "  refused {} ({})",
                rejected.contribution, rejected.reason
            )?;
        }
        if let Some(meta) = &self.meta {
            let shown_default = if self.redacted && meta.sensitive {
                crate::secret::REDACTED
            } else {
                meta.default
            };
            writeln!(
                f,
                "  type {}, default {}, reload {:?}",
                meta.type_name, shown_default, meta.reload
            )?;
            if let Some(range) = meta.range {
                writeln!(f, "  range {range}")?;
            }
            writeln!(f, "  {}", meta.doc_text())?;
        }
        Ok(())
    }
}
