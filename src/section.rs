//! The [`Section`] trait, the type-erased [`Registry`] and application names ([`AppName`]).

use std::any::Any;
use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;

use serde::Serialize;
use serde::de::{Deserialize, DeserializeOwned, Deserializer, IgnoredAny, MapAccess, Visitor};
use toml_edit::{Document, DocumentMut, Table};

use crate::error::{ConfigError, DecodeErrorKind, FieldError};
use crate::key::KeyMeta;
use crate::migration::Migration;
use crate::toml::{Located, classify_de_error, from_document};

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
///     type FileView = Manual;
///     fn keys() -> &'static [ouro_config::KeyMeta] {
///         &[]
///     }
///     fn validate(&self, _errors: &mut Vec<ouro_config::FieldError>) {}
///     fn migrations() -> &'static [ouro_config::Migration] {
///         &[]
///     }
/// }
/// ```
pub trait Section:
    crate::__private::Sealed + Serialize + DeserializeOwned + Default + Send + Sync + 'static
{
    /// Namespace (`render`, `modules.wifi`).
    const NAMESPACE: &'static str;
    /// Schema version of the namespace.
    const VERSION: u32;
    /// Per-file deserialisation view used for error relocation (CORE-003 step 4).
    type FileView: DeserializeOwned;
    /// Metadata of every key, in declaration order.
    fn keys() -> &'static [KeyMeta];
    /// Push every rule violation (declared `range`, `check` functions) onto `errors`.
    fn validate(&self, errors: &mut Vec<FieldError>);
    /// Declarative schema migrations for this namespace.
    fn migrations() -> &'static [Migration];
    /// Generate the JSON Schema for this section, including doc comments, ranges, and `x-ouro`
    /// metadata (feature `schema`).
    #[cfg(feature = "schema")]
    fn schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema;
}

/// Generic [`Section::FileView`] wrapper that walks down `S::NAMESPACE` (including dotted
/// namespaces like `"modules.wifi"`) inside a single layer [`Document`] and deserialises `S`
/// with `#[serde(default)]`, preserving exact `toml_edit` error spans for step-4 relocation.
#[doc(hidden)]
pub struct NamespaceFileView<S: Section>(PhantomData<S>);

impl<'de, S: Section> Deserialize<'de> for NamespaceFileView<S> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let segs: Vec<&'static str> = S::NAMESPACE.split('.').collect();
        deserializer.deserialize_map(PathVisitor::<S> {
            segs: &segs,
            _marker: PhantomData,
        })?;
        Ok(Self(PhantomData))
    }
}

struct PathVisitor<'a, S: Section> {
    segs: &'a [&'static str],
    _marker: PhantomData<S>,
}

impl<'de, S: Section> Visitor<'de> for PathVisitor<'_, S> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a configuration table")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<(), A::Error> {
        let Some((&target, rest)) = self.segs.split_first() else {
            while access.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            return Ok(());
        };
        while let Some(key) = access.next_key::<String>()? {
            if key == target {
                if rest.is_empty() {
                    let _: S = access.next_value()?;
                } else {
                    access.next_value_seed(NestedSeed::<S> {
                        segs: rest,
                        _marker: PhantomData,
                    })?;
                }
            } else {
                let _: IgnoredAny = access.next_value()?;
            }
        }
        Ok(())
    }
}

struct NestedSeed<'a, S: Section> {
    segs: &'a [&'static str],
    _marker: PhantomData<S>,
}

impl<'de, S: Section> serde::de::DeserializeSeed<'de> for NestedSeed<'_, S> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(PathVisitor::<S> {
            segs: self.segs,
            _marker: PhantomData,
        })
    }
}

/// A deserialised section, type-erased for the registry.
pub(crate) type Erased = Arc<dyn Any + Send + Sync>;

/// Why a namespace table did not produce a section.
#[derive(Debug)]
pub(crate) enum LoadError {
    /// Type mismatch, invalid enum value, invalid secret ref, ...
    Deserialize(DecodeErrorKind),
    /// Deserialised, but [`Section::validate`] failed.
    Invalid(Vec<FieldError>),
}

/// Type-erased entry points of one [`Section`]. Not part of the public semver contract.
#[doc(hidden)]
#[derive(Clone, Copy)]
pub struct SectionInfo {
    pub(crate) namespace: &'static str,
    pub(crate) version: u32,
    pub(crate) keys: fn() -> &'static [KeyMeta],
    pub(crate) migrations: fn() -> &'static [Migration],
    pub(crate) defaults: fn() -> Result<Table, ConfigError>,
    pub(crate) load: fn(&Table) -> Result<Erased, LoadError>,
    pub(crate) relocate: fn(&Document<String>) -> Result<(), Located>,
    #[cfg(feature = "schema")]
    pub(crate) schema: fn(&mut schemars::SchemaGenerator) -> schemars::Schema,
}

impl SectionInfo {
    fn of<S: Section>() -> Self {
        Self {
            namespace: S::NAMESPACE,
            version: S::VERSION,
            keys: S::keys,
            migrations: S::migrations,
            defaults: defaults_of::<S>,
            load: load_of::<S>,
            relocate: relocate_of::<S>,
            #[cfg(feature = "schema")]
            schema: S::schema,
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
        .map_err(|_| ConfigError::Defaults {
            namespace: S::NAMESPACE,
            kind: DecodeErrorKind::InvalidDefault,
        })
}

/// Deserialise and validate `S` from its merged namespace table.
fn load_of<S: Section>(table: &Table) -> Result<Erased, LoadError> {
    let doc = DocumentMut::from(table.clone());
    let value: S = toml_edit::de::from_document(doc)
        .map_err(|e| LoadError::Deserialize(classify_de_error(&e)))?;
    let mut errors = Vec::new();
    value.validate(&mut errors);
    if errors.is_empty() {
        Ok(Arc::new(value))
    } else {
        Err(LoadError::Invalid(errors))
    }
}

/// Attempt to deserialise `S::FileView` from a single layer document to locate an error.
fn relocate_of<S: Section>(doc: &Document<String>) -> Result<(), Located> {
    from_document::<S::FileView>(doc.clone()).map(|_| ())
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
#[derive(Clone)]
pub struct Registry {
    sections: Vec<SectionInfo>,
}

impl Registry {
    /// Start a registry with the built-in sections.
    ///
    /// # Examples
    ///
    /// ```
    /// let registry = ouro_config::Registry::builder().build()?;
    /// assert!(registry.keys("layers").is_some());
    /// # Ok::<(), ouro_config::ConfigError>(())
    /// ```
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
    ///
    /// # Examples
    ///
    /// ```
    /// let registry = ouro_config::Registry::builder().build()?;
    /// assert_eq!(registry.namespaces().collect::<Vec<_>>(), ["layers", "config"]);
    /// # Ok::<(), ouro_config::ConfigError>(())
    /// ```
    pub fn namespaces(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.sections.iter().map(|s| s.namespace)
    }

    /// Key metadata of `namespace`, if registered.
    ///
    /// # Examples
    ///
    /// ```
    /// let registry = ouro_config::Registry::builder().build()?;
    /// assert!(registry.keys("config").is_some());
    /// assert!(registry.keys("unknown").is_none());
    /// # Ok::<(), ouro_config::ConfigError>(())
    /// ```
    #[must_use]
    pub fn keys(&self, namespace: &str) -> Option<&'static [KeyMeta]> {
        self.find(namespace).map(|s| (s.keys)())
    }

    pub(crate) fn sections(&self) -> &[SectionInfo] {
        &self.sections
    }

    pub(crate) fn clone_internal(&self) -> Self {
        Self {
            sections: self.sections.clone(),
        }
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
    ///
    /// # Examples
    ///
    /// ```
    /// ouro_config::section! {
    ///     /// Demo section.
    ///     pub struct Demo in "demo" (version = 1) {
    ///         /// Toggle.
    ///         enabled: bool = true, reload = hot;
    ///     }
    /// }
    /// let registry = ouro_config::Registry::builder().with::<Demo>().build()?;
    /// assert!(registry.keys("demo").is_some());
    /// # Ok::<(), ouro_config::ConfigError>(())
    /// ```
    #[must_use]
    pub fn with<S: Section>(mut self) -> Self {
        self.sections.push(SectionInfo::of::<S>());
        self
    }

    /// Check that every namespace is `[a-z][a-z0-9_]*` segments joined by `.`, and that no
    /// namespace equals or contains another, then build.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidNamespace`] if any namespace has invalid syntax, or
    /// [`ConfigError::DuplicateNamespace`] if two namespaces collide or overlap.
    ///
    /// # Examples
    ///
    /// ```
    /// let registry = ouro_config::Registry::builder().build()?;
    /// assert_eq!(registry.namespaces().count(), 2);
    /// # Ok::<(), ouro_config::ConfigError>(())
    /// ```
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
    ///
    /// # Examples
    ///
    /// ```
    /// use ouro_config::AppName;
    /// assert!(AppName::is_valid("ouro-files"));
    /// assert!(!AppName::is_valid("system"));
    /// ```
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
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidAppName`] if [`AppName::is_valid`] returns `false`.
    ///
    /// # Examples
    ///
    /// ```
    /// use ouro_config::AppName;
    /// assert_eq!(AppName::new("ouro-files")?.as_str(), "ouro-files");
    /// assert!(AppName::new("BadName").is_err());
    /// # Ok::<(), ouro_config::ConfigError>(())
    /// ```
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
    ///
    /// # Examples
    ///
    /// ```
    /// let app = ouro_config::app_name!("ouro-files");
    /// assert_eq!(app.as_str(), "ouro-files");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}
