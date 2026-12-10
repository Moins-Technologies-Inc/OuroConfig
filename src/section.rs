//! The [`Section`] trait, the type-erased [`Registry`] and application names ([`AppName`]).

use std::any::Any;
use std::sync::Arc;

use serde::Serialize;
use serde::de::DeserializeOwned;
use toml_edit::{DocumentMut, Table};

use crate::error::{ConfigError, FieldError};
use crate::key::KeyMeta;

/// A typed configuration namespace. Implemented only by [`crate::section!`] (R6): the store is
/// generic over sections, and the macro is the single place a key, its default and its doc live.
///
/// The trait is sealed: a hand-written implementation does not compile.
///
/// ```compile_fail,E0277
/// use ouro_config::__private::serde;
/// #[derive(Default, serde::Serialize, serde::Deserialize)]
/// #[serde(crate = "ouro_config::__private::serde")]
/// struct Manual {}
/// impl ouro_config::Section for Manual {
///     const NAMESPACE: &'static str = "manual";
///     const VERSION: u32 = 1;
///     fn keys() -> &'static [ouro_config::KeyMeta] {
///         &[]
///     }
///     fn validate(&self, _errors: &mut Vec<ouro_config::FieldError>) {}
/// }
/// ```
pub trait Section:
    crate::__private::Sealed + Serialize + DeserializeOwned + Default + Send + Sync + 'static
{
    /// Namespace (`render`, `modules.wifi`).
    const NAMESPACE: &'static str;
    /// Schema version of the namespace.
    const VERSION: u32;
    /// Metadata of every key, in declaration order.
    fn keys() -> &'static [KeyMeta];
    /// Push every rule violation (declared `range`, `check` functions) onto `errors`.
    fn validate(&self, errors: &mut Vec<FieldError>);
}

/// A deserialised section, type-erased for the registry.
pub(crate) type Erased = Arc<dyn Any + Send + Sync>;

/// Why a namespace table did not produce a section.
#[derive(Debug)]
pub(crate) enum LoadError {
    /// Type mismatch, invalid enum value, ...
    Deserialize(String),
    /// Deserialised, but [`Section::validate`] failed.
    Invalid(Vec<FieldError>),
}

/// Type-erased entry points of one [`Section`]. Not part of the public semver contract.
#[doc(hidden)]
#[derive(Clone, Copy)]
pub struct SectionInfo {
    pub(crate) namespace: &'static str,
    pub(crate) keys: fn() -> &'static [KeyMeta],
    pub(crate) defaults: fn() -> Result<Table, ConfigError>,
    pub(crate) load: fn(&Table) -> Result<Erased, LoadError>,
}

impl SectionInfo {
    fn of<S: Section>() -> Self {
        Self {
            namespace: S::NAMESPACE,
            keys: S::keys,
            defaults: defaults_of::<S>,
            load: load_of::<S>,
        }
    }
}

/// Construct a [`SectionInfo`] for `S` (used by [`crate::registry!`]).
#[doc(hidden)]
#[must_use]
pub fn __section_info<S: Section>() -> SectionInfo {
    SectionInfo::of::<S>()
}

/// `S::default()` as a TOML table (the defaults layer of the namespace).
fn defaults_of<S: Section>() -> Result<Table, ConfigError> {
    toml_edit::ser::to_document(&S::default())
        .map(DocumentMut::into_table)
        .map_err(|e| ConfigError::Defaults {
            namespace: S::NAMESPACE,
            message: e.to_string(),
        })
}

/// Deserialise and validate `S` from its merged namespace table.
fn load_of<S: Section>(table: &Table) -> Result<Erased, LoadError> {
    let doc = DocumentMut::from(table.clone());
    let value: S =
        toml_edit::de::from_document(doc).map_err(|e| LoadError::Deserialize(one_line(&e)))?;
    let mut errors = Vec::new();
    value.validate(&mut errors);
    if errors.is_empty() {
        Ok(Arc::new(value))
    } else {
        Err(LoadError::Invalid(errors))
    }
}

/// A deserializer message on one line (toml_edit appends a context block after a newline).
fn one_line(err: &toml_edit::de::Error) -> String {
    err.message()
        .lines()
        .next()
        .unwrap_or_default()
        .trim()
        .to_owned()
}

/// The sections a binary knows. Built with [`Registry::builder`] or [`crate::registry!`]; the
/// crate's own namespaces `layers` ([`crate::LayersConfig`]) and `config`
/// ([`crate::ConfigSection`]) are always present.
///
/// ```
/// let registry = ouro_config::Registry::builder().build()?;
/// assert_eq!(registry.namespaces().collect::<Vec<_>>(), ["layers", "config"]);
/// # Ok::<(), ouro_config::ConfigError>(())
/// ```
pub struct Registry {
    sections: Vec<SectionInfo>,
}

impl Registry {
    /// Start a registry with the built-in sections.
    #[must_use]
    pub fn builder() -> RegistryBuilder {
        RegistryBuilder {
            sections: vec![
                SectionInfo::of::<crate::LayersConfig>(),
                SectionInfo::of::<crate::ConfigSection>(),
            ],
        }
    }

    /// Build from sections whose namespaces were validated at compile time by [`crate::registry!`].
    #[doc(hidden)]
    #[must_use]
    pub fn __from_validated_sections(sections: Vec<SectionInfo>) -> Self {
        Self { sections }
    }

    /// Registered namespaces in registration order.
    pub fn namespaces(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.sections.iter().map(|s| s.namespace)
    }

    /// Key metadata of `namespace`, if registered.
    #[must_use]
    pub fn keys(&self, namespace: &str) -> Option<&'static [KeyMeta]> {
        self.find(namespace).map(|s| (s.keys)())
    }

    pub(crate) fn sections(&self) -> &[SectionInfo] {
        &self.sections
    }

    pub(crate) fn find(&self, namespace: &str) -> Option<&SectionInfo> {
        self.sections.iter().find(|s| s.namespace == namespace)
    }
}

/// Builder of a [`Registry`]; [`RegistryBuilder::build`] checks namespaces.
pub struct RegistryBuilder {
    sections: Vec<SectionInfo>,
}

impl RegistryBuilder {
    /// Add section `S`.
    #[must_use]
    pub fn with<S: Section>(mut self) -> Self {
        self.sections.push(SectionInfo::of::<S>());
        self
    }

    /// Check that every namespace is `[a-z][a-z0-9_]*` segments joined by `.`, and that no
    /// namespace equals or contains another, then build.
    pub fn build(self) -> Result<Registry, ConfigError> {
        for (i, section) in self.sections.iter().enumerate() {
            if !is_valid_namespace(section.namespace) {
                return Err(ConfigError::InvalidNamespace {
                    namespace: section.namespace.to_owned(),
                });
            }
            for earlier in self.sections.iter().take(i) {
                if namespaces_overlap(section.namespace, earlier.namespace) {
                    return Err(ConfigError::DuplicateNamespace {
                        namespace: section.namespace.to_owned(),
                        other: earlier.namespace.to_owned(),
                    });
                }
            }
        }
        Ok(Registry {
            sections: self.sections,
        })
    }
}

/// `[a-z][a-z0-9_]*` segments joined by `.` (usable in `const` context).
pub(crate) const fn is_valid_namespace(ns: &str) -> bool {
    let mut rest = ns.as_bytes();
    if rest.is_empty() {
        return false;
    }
    let mut at_segment_start = true;
    while let [b, tail @ ..] = rest {
        if at_segment_start {
            if !b.is_ascii_lowercase() {
                return false;
            }
            at_segment_start = false;
        } else if *b == b'.' {
            at_segment_start = true;
        } else if !(b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_') {
            return false;
        }
        rest = tail;
    }
    !at_segment_start
}

/// Whether `short` equals `long` or is a dotted prefix of `long` (usable in `const` context).
const fn is_dotted_prefix(short: &[u8], long: &[u8]) -> bool {
    if short.len() > long.len() {
        return false;
    }
    let mut rs = short;
    let mut rl = long;
    while let ([bs, ts @ ..], [bl, tl @ ..]) = (rs, rl) {
        if *bs != *bl {
            return false;
        }
        rs = ts;
        rl = tl;
    }
    matches!(rl, [] | [b'.', ..])
}

/// Whether one namespace equals the other or is a dotted prefix of it (usable in `const` context).
pub(crate) const fn namespaces_overlap(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    is_dotted_prefix(ab, bb) || is_dotted_prefix(bb, ab)
}

/// A validated application name (`[a-z][a-z0-9_-]{0,31}`, except the reserved `system` and
/// `hosts`). In System trust it selects
/// `/etc/ouro/<app>.toml`. Use [`crate::app_name!`] for a compile-time checked constant.
///
/// ```
/// use ouro_config::AppName;
/// const APP: AppName = ouro_config::app_name!("pam_selector");
/// assert_eq!(APP.as_str(), "pam_selector");
/// assert!(AppName::new("Bad").is_err());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppName(&'static str);

impl AppName {
    /// Whether `name` matches `[a-z][a-z0-9_-]{0,31}` and is not reserved (usable in `const`
    /// context). `system` and `hosts` are reserved: `/etc/ouro/system.toml` is the shared half
    /// of every System-trust pair and `/etc/ouro/hosts/` holds the host layer.
    #[must_use]
    pub const fn is_valid(name: &str) -> bool {
        let bytes = name.as_bytes();
        if bytes.len() > 32 {
            return false;
        }
        if let b"system" | b"hosts" = bytes {
            return false;
        }
        let [first, rest @ ..] = bytes else {
            return false;
        };
        if !first.is_ascii_lowercase() {
            return false;
        }
        let mut rest = rest;
        while let [b, tail @ ..] = rest {
            if !(b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-') {
                return false;
            }
            rest = tail;
        }
        true
    }

    /// Validate `name` at run time.
    pub fn new(name: &'static str) -> Result<Self, ConfigError> {
        if Self::is_valid(name) {
            Ok(Self(name))
        } else {
            Err(ConfigError::InvalidAppName {
                app: name.to_owned(),
            })
        }
    }

    /// Used by [`crate::app_name!`] after its compile-time check.
    #[doc(hidden)]
    #[must_use]
    pub const fn __checked(name: &'static str) -> Self {
        Self(name)
    }

    /// The name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}
