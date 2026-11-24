//! The [`Section`] trait, the type-erased [`Registry`] and application names ([`AppName`]).

use std::any::Any;
use std::borrow::Cow;
use std::sync::Arc;

use serde::Serialize;
use serde::de::DeserializeOwned;
use toml_edit::{DocumentMut, Table};

use crate::error::{ConfigError, FieldError};
use crate::key::KeyMeta;
use crate::migration::Migration;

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
///     type FileView = ();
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
    /// Spanned per-layer view used to relocate deserialisation errors to exact keys and lines.
    type FileView: DeserializeOwned;
    /// Metadata of every key, in declaration order.
    fn keys() -> &'static [KeyMeta];
    /// Push every rule violation (declared `range`, `check` functions) onto `errors`.
    fn validate(&self, errors: &mut Vec<FieldError>);
    /// Declarative schema migrations for this namespace.
    fn migrations() -> &'static [Migration];
}

/// Spanned per-layer file view of a [`Section`] (supports both single-segment and dotted
/// namespaces while ignoring sibling namespaces).
#[doc(hidden)]
pub struct NamespaceFileView<S: Section>(std::marker::PhantomData<S>);

impl<S: Section> std::fmt::Debug for NamespaceFileView<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("NamespaceFileView")
            .field(&S::NAMESPACE)
            .finish()
    }
}

impl<'de, S: Section> serde::Deserialize<'de> for NamespaceFileView<S> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let seed = NamespaceSeed::<S> {
            remaining: S::NAMESPACE,
            _marker: std::marker::PhantomData,
        };
        serde::de::DeserializeSeed::deserialize(seed, deserializer)?;
        Ok(Self(std::marker::PhantomData))
    }
}

/// Recursive `DeserializeSeed` descending along `remaining` (`"render"` or `"modules.wifi"`).
struct NamespaceSeed<S: Section> {
    remaining: &'static str,
    _marker: std::marker::PhantomData<S>,
}

impl<'de, S: Section> serde::de::DeserializeSeed<'de> for NamespaceSeed<S> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        struct NsVisitor<S: Section> {
            remaining: &'static str,
            _marker: std::marker::PhantomData<S>,
        }

        impl<'de, S: Section> serde::de::Visitor<'de> for NsVisitor<S> {
            type Value = ();

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a configuration table")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
                let (target, tail) = match self.remaining.split_once('.') {
                    Some((head, rest)) => (head, Some(rest)),
                    None => (self.remaining, None),
                };
                while let Some(key) = map.next_key::<String>()? {
                    if key == target {
                        match tail {
                            Some(rest) => {
                                map.next_value_seed(NamespaceSeed::<S> {
                                    remaining: rest,
                                    _marker: std::marker::PhantomData,
                                })?;
                            }
                            None => {
                                let _: S = map.next_value()?;
                            }
                        }
                    } else {
                        let _: serde::de::IgnoredAny = map.next_value()?;
                    }
                }
                Ok(())
            }
        }

        deserializer.deserialize_map(NsVisitor::<S> {
            remaining: self.remaining,
            _marker: std::marker::PhantomData,
        })
    }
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

/// Type-erased entry points of one [`Section`].
#[doc(hidden)]
#[derive(Clone, Copy)]
pub struct SectionInfo {
    pub(crate) namespace: &'static str,
    pub(crate) version: u32,
    pub(crate) keys: fn() -> &'static [KeyMeta],
    pub(crate) migrations: fn() -> &'static [Migration],
    pub(crate) defaults: fn() -> Result<Table, ConfigError>,
    pub(crate) load: fn(&Table) -> Result<Erased, LoadError>,
    pub(crate) relocate: fn(toml_edit::Document<String>) -> Option<crate::toml::Located>,
}

impl SectionInfo {
    /// Construct type-erased metadata for section `S` (usable in `const` context for `registry!`).
    #[must_use]
    pub const fn of<S: Section>() -> Self {
        Self {
            namespace: S::NAMESPACE,
            version: S::VERSION,
            keys: S::keys,
            migrations: S::migrations,
            defaults: defaults_of::<S>,
            load: load_of::<S>,
            relocate: relocate_of::<S>,
        }
    }
}

/// Relocate a deserialisation error in one layer document via [`Section::FileView`].
fn relocate_of<S: Section>(doc: toml_edit::Document<String>) -> Option<crate::toml::Located> {
    crate::toml::from_document::<S::FileView>(doc).err()
}

/// `S::default()` as a TOML table (the defaults layer of the namespace).
fn defaults_of<S: Section>() -> Result<Table, ConfigError> {
    toml_edit::ser::to_document(&S::default())
        .map(DocumentMut::into_table)
        .map_err(|e| {
            let message = if S::keys().iter().any(|k| k.sensitive) {
                format!(
                    "failed to serialise defaults for sensitive section ({})",
                    crate::secret::REDACTED
                )
            } else {
                crate::toml::sanitize_parser_message(&e.to_string())
            };
            ConfigError::Defaults {
                namespace: S::NAMESPACE,
                message,
            }
        })
}

/// Deserialise and validate `S` from its merged namespace table.
fn load_of<S: Section>(table: &Table) -> Result<Erased, LoadError> {
    let doc = DocumentMut::from(table.clone());
    let value: S = toml_edit::de::from_document(doc)
        .map_err(|e| LoadError::Deserialize(crate::toml::sanitize_parser_message(&one_line(&e))))?;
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
    sections: Cow<'static, [SectionInfo]>,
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

    /// Construct a static registry from validated section metadata (used by [`crate::registry!`]).
    #[doc(hidden)]
    #[must_use]
    pub const fn __from_static(sections: &'static [SectionInfo]) -> Self {
        Self {
            sections: Cow::Borrowed(sections),
        }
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
            if !valid_namespace(section.namespace) {
                return Err(ConfigError::InvalidNamespace {
                    namespace: section.namespace.to_owned(),
                });
            }
            for earlier in self.sections.iter().take(i) {
                if overlaps(section.namespace, earlier.namespace) {
                    return Err(ConfigError::DuplicateNamespace {
                        namespace: section.namespace.to_owned(),
                        other: earlier.namespace.to_owned(),
                    });
                }
            }
        }
        Ok(Registry {
            sections: Cow::Owned(self.sections),
        })
    }
}

/// `[a-z][a-z0-9_]*` segments joined by `.` (usable in `const` context).
pub(crate) const fn valid_namespace(ns: &str) -> bool {
    let bytes = ns.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut rest = bytes;
    let mut expect_first = true;
    while let [b, tail @ ..] = rest {
        if expect_first {
            if !b.is_ascii_lowercase() {
                return false;
            }
            expect_first = false;
        } else if *b == b'.' {
            expect_first = true;
        } else if !(b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_') {
            return false;
        }
        rest = tail;
    }
    !expect_first
}

/// Whether `short` equals `long` or is a dotted prefix of `long` (usable in `const` context).
const fn is_dotted_prefix(short: &[u8], long: &[u8]) -> bool {
    let mut s = short;
    let mut l = long;
    while let ([sb, s_tail @ ..], [lb, l_tail @ ..]) = (s, l) {
        if *sb != *lb {
            return false;
        }
        s = s_tail;
        l = l_tail;
    }
    if !s.is_empty() {
        return false;
    }
    matches!(l, [] | [b'.', ..])
}

/// Whether one namespace equals the other or is a dotted prefix of it (usable in `const` context).
pub(crate) const fn overlaps(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    is_dotted_prefix(ab, bb) || is_dotted_prefix(bb, ab)
}

/// Compile-time check used by [`crate::registry!`].
#[doc(hidden)]
pub const fn validate_registry_namespaces(sections: &[SectionInfo]) {
    let mut rest = sections;
    while let [current, tail @ ..] = rest {
        assert!(
            valid_namespace(current.namespace),
            "registry!: invalid configuration namespace (expected [a-z][a-z0-9_]* segments joined by '.')"
        );
        let mut check = tail;
        while let [other, check_tail @ ..] = check {
            assert!(
                !overlaps(current.namespace, other.namespace),
                "registry!: duplicate or overlapping configuration namespace"
            );
            check = check_tail;
        }
        rest = tail;
    }
}

/// Whether `s` contains at least one non-ASCII-whitespace byte.
const fn has_non_whitespace(s: &str) -> bool {
    let mut rest = s.as_bytes();
    while let [b, tail @ ..] = rest {
        if !b.is_ascii_whitespace() {
            return true;
        }
        rest = tail;
    }
    false
}

/// Whether two ASCII/UTF-8 string slices are byte-equal (usable in `const` context).
const fn str_eq(a: &str, b: &str) -> bool {
    let mut ab = a.as_bytes();
    let mut bb = b.as_bytes();
    while let ([ca, a_tail @ ..], [cb, b_tail @ ..]) = (ab, bb) {
        if *ca != *cb {
            return false;
        }
        ab = a_tail;
        bb = b_tail;
    }
    ab.is_empty() && bb.is_empty()
}

/// Compile-time check of `KeyMeta` invariants emitted by [`crate::section!`].
#[doc(hidden)]
pub const fn assert_key_meta_invariants(version: u32, keys: &[KeyMeta]) {
    assert!(version >= 1, "section!: version must be at least 1");
    let mut rest = keys;
    while let [key, tail @ ..] = rest {
        assert!(
            !str_eq(key.name, "version"),
            "section!: field name `version` is reserved for the schema version"
        );
        assert!(
            has_non_whitespace(key.doc),
            "section!: every key must have a non-empty doc comment"
        );
        assert!(
            has_non_whitespace(key.default),
            "section!: every key must have a default expression"
        );
        if let Some(crate::UiHint::Slider { step: Some(step) }) = key.ui {
            assert!(step > 0, "section!: slider step must be greater than zero");
        }
        rest = tail;
    }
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
