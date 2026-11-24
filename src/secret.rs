//! Secret references ([`SecretRef`]) and the shared redaction engine (CORE-003 acceptance 9,
//! invariant I1).

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::marker::PhantomData;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::ser::{Serialize, Serializer};
use toml_edit::{Item, TableLike, Value};

use crate::error::FieldErrorKind;
use crate::key::{KeyMeta, KeyPath};
use crate::migration::MigrationError;
use crate::section::Registry;
use crate::store::layers::display_item;
use crate::store::merge::relative_to;

/// Replacement string used wherever a `sensitive` key's value would otherwise be formatted.
///
/// ```
/// assert_eq!(ouro_config::REDACTED, "<redacted>");
/// ```
pub const REDACTED: &str = "<redacted>";

/// Replacement string used for [`SecretRef`] locators in logs, `Debug`/`Display`, and
/// defense-in-depth value redaction.
pub(crate) const REF_REDACTED: &str = "<ref>";

/// Vault back end referenced by a [`SecretRef`].
///
/// ```
/// use ouro_config::SecretProvider;
/// assert_ne!(SecretProvider::SecretService, SecretProvider::Bitwarden);
/// assert_eq!(SecretProvider::SecretService.scheme(), "secret-service");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecretProvider {
    /// Freedesktop Secret Service (`secret-service://<locator>`).
    SecretService,
    /// Bitwarden vault (`bitwarden://<locator>`).
    Bitwarden,
}

impl SecretProvider {
    /// URI scheme prefix (`"secret-service"` or `"bitwarden"`).
    #[must_use]
    pub const fn scheme(self) -> &'static str {
        match self {
            Self::SecretService => "secret-service",
            Self::Bitwarden => "bitwarden",
        }
    }
}

/// Error returned when parsing an invalid [`SecretRef`]; never quotes the rejected input.
///
/// ```
/// use ouro_config::SecretRefError;
/// let err = SecretRefError::InvalidReference;
/// assert!(err.to_string().contains("secret-service://"));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SecretRefError {
    /// Input is not a valid `secret-service://<locator>` or `bitwarden://<locator>` reference.
    #[error(
        "invalid secret reference: expected a non-empty secret-service:// or bitwarden:// reference without whitespace or control characters"
    )]
    InvalidReference,
}

/// A validated reference to a secret stored in Secret Service or Bitwarden.
///
/// Never holds a raw plaintext secret; [`fmt::Debug`] and [`fmt::Display`] always print `<ref>`.
///
/// ```
/// use ouro_config::{SecretProvider, SecretRef};
/// let r = SecretRef::parse("secret-service://ouro/demo/token")?;
/// assert_eq!(r.provider(), SecretProvider::SecretService);
/// assert_eq!(format!("{r}"), "<ref>");
/// assert_eq!(format!("{r:?}"), "<ref>");
/// # Ok::<(), ouro_config::SecretRefError>(())
/// ```
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SecretRef {
    provider: SecretProvider,
    locator: String,
}

/// Whether `locator` is non-empty and free of whitespace or control characters.
fn valid_locator(locator: &str) -> bool {
    !locator.is_empty() && !locator.chars().any(|c| c.is_whitespace() || c.is_control())
}

impl SecretRef {
    /// Parse a `secret-service://<locator>` or `bitwarden://<locator>` URI.
    ///
    /// Raw plaintext secrets and unknown schemes are rejected without echoing the input.
    ///
    /// # Errors
    ///
    /// Returns [`SecretRefError::InvalidReference`] when `raw` does not start with
    /// `secret-service://` or `bitwarden://`, has an empty locator, or contains whitespace or
    /// control characters.
    pub fn parse(raw: &str) -> Result<Self, SecretRefError> {
        let (provider, locator) = if let Some(rest) = raw.strip_prefix("secret-service://") {
            (SecretProvider::SecretService, rest)
        } else if let Some(rest) = raw.strip_prefix("bitwarden://") {
            (SecretProvider::Bitwarden, rest)
        } else {
            return Err(SecretRefError::InvalidReference);
        };
        if !valid_locator(locator) {
            return Err(SecretRefError::InvalidReference);
        }
        Ok(Self {
            provider,
            locator: locator.to_owned(),
        })
    }

    /// Construct a Secret Service reference (`secret-service://<locator>`).
    ///
    /// # Errors
    ///
    /// Returns [`SecretRefError::InvalidReference`] when `locator` is empty or contains
    /// whitespace or control characters.
    pub fn secret_service(locator: impl Into<String>) -> Result<Self, SecretRefError> {
        let locator = locator.into();
        if !valid_locator(&locator) {
            return Err(SecretRefError::InvalidReference);
        }
        Ok(Self {
            provider: SecretProvider::SecretService,
            locator,
        })
    }

    /// Construct a Bitwarden reference (`bitwarden://<locator>`).
    ///
    /// # Errors
    ///
    /// Returns [`SecretRefError::InvalidReference`] when `locator` is empty or contains
    /// whitespace or control characters.
    pub fn bitwarden(locator: impl Into<String>) -> Result<Self, SecretRefError> {
        let locator = locator.into();
        if !valid_locator(&locator) {
            return Err(SecretRefError::InvalidReference);
        }
        Ok(Self {
            provider: SecretProvider::Bitwarden,
            locator,
        })
    }

    /// Vault back end.
    #[must_use]
    pub const fn provider(&self) -> SecretProvider {
        self.provider
    }

    /// Provider-relative locator path (explicit accessor for vault lookup only).
    #[must_use]
    pub fn locator(&self) -> &str {
        &self.locator
    }

    /// Canonical URI string (`"<scheme>://<locator>"`) for serialisation or vault lookup.
    #[must_use]
    pub fn as_uri(&self) -> String {
        format!("{}://{}", self.provider.scheme(), self.locator)
    }
}

impl fmt::Debug for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REF_REDACTED)
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REF_REDACTED)
    }
}

impl Serialize for SecretRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.as_uri())
    }
}

impl<'de> Deserialize<'de> for SecretRef {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RefVisitor;
        impl<'de> Visitor<'de> for RefVisitor {
            type Value = SecretRef;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a secret-service:// or bitwarden:// reference")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                SecretRef::parse(v).map_err(|e| E::custom(e.to_string()))
            }
            fn visit_bool<E: de::Error>(self, _v: bool) -> Result<Self::Value, E> {
                Err(E::custom(SecretRefError::InvalidReference.to_string()))
            }
            fn visit_i64<E: de::Error>(self, _v: i64) -> Result<Self::Value, E> {
                Err(E::custom(SecretRefError::InvalidReference.to_string()))
            }
            fn visit_u64<E: de::Error>(self, _v: u64) -> Result<Self::Value, E> {
                Err(E::custom(SecretRefError::InvalidReference.to_string()))
            }
            fn visit_i128<E: de::Error>(self, _v: i128) -> Result<Self::Value, E> {
                Err(E::custom(SecretRefError::InvalidReference.to_string()))
            }
            fn visit_u128<E: de::Error>(self, _v: u128) -> Result<Self::Value, E> {
                Err(E::custom(SecretRefError::InvalidReference.to_string()))
            }
            fn visit_f64<E: de::Error>(self, _v: f64) -> Result<Self::Value, E> {
                Err(E::custom(SecretRefError::InvalidReference.to_string()))
            }
            fn visit_char<E: de::Error>(self, _v: char) -> Result<Self::Value, E> {
                Err(E::custom(SecretRefError::InvalidReference.to_string()))
            }
            fn visit_bytes<E: de::Error>(self, _v: &[u8]) -> Result<Self::Value, E> {
                Err(E::custom(SecretRefError::InvalidReference.to_string()))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Err(E::custom(SecretRefError::InvalidReference.to_string()))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Err(E::custom(SecretRefError::InvalidReference.to_string()))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, _seq: A) -> Result<Self::Value, A::Error> {
                Err(de::Error::custom(
                    SecretRefError::InvalidReference.to_string(),
                ))
            }
            fn visit_map<A: MapAccess<'de>>(self, _map: A) -> Result<Self::Value, A::Error> {
                Err(de::Error::custom(
                    SecretRefError::InvalidReference.to_string(),
                ))
            }
        }
        deserializer.deserialize_any(RefVisitor)
    }
}

// ---- Type-level secret detection (invariant I1: automatic SecretRef redaction) ----

/// Marker trait for types that contain a [`SecretRef`] at any nesting depth (internal).
#[doc(hidden)]
pub trait HasSecret {
    /// Whether this type contains a [`SecretRef`].
    fn has_secret() -> bool;
}

impl HasSecret for SecretRef {
    fn has_secret() -> bool {
        true
    }
}

impl<T: HasSecret> HasSecret for Option<T> {
    fn has_secret() -> bool {
        T::has_secret()
    }
}

impl<T: HasSecret> HasSecret for Vec<T> {
    fn has_secret() -> bool {
        T::has_secret()
    }
}

impl<T: HasSecret> HasSecret for Box<T> {
    fn has_secret() -> bool {
        T::has_secret()
    }
}

impl<K: crate::KeyEnum, T: HasSecret> HasSecret for crate::EnumMap<K, T> {
    fn has_secret() -> bool {
        T::has_secret()
    }
}

impl<K, T: HasSecret> HasSecret for BTreeMap<K, T> {
    fn has_secret() -> bool {
        T::has_secret()
    }
}

impl<K, T: HasSecret, S> HasSecret for HashMap<K, T, S> {
    fn has_secret() -> bool {
        T::has_secret()
    }
}

/// Zero-sized autoref probe used by `section!` and `section_type!` to detect [`SecretRef`]
/// fields without requiring unrelated user types to implement a trait (internal).
#[doc(hidden)]
pub struct SecretProbe<T: ?Sized>(PhantomData<fn() -> T>);

impl<T: ?Sized> SecretProbe<T> {
    /// Const constructor for macro expansions.
    pub const NEW: Self = Self(PhantomData);
}

/// High-priority autoref dispatch for types implementing [`HasSecret`] (internal).
#[doc(hidden)]
pub trait SecretProbeKnown {
    /// Whether the probed type contains a [`SecretRef`].
    fn is_secret(&self) -> bool;
}

impl<T: HasSecret> SecretProbeKnown for &SecretProbe<T> {
    fn is_secret(&self) -> bool {
        T::has_secret()
    }
}

/// Fallback autoref dispatch for arbitrary non-secret types (internal).
#[doc(hidden)]
pub trait SecretProbeFallback {
    /// Always `false` for types without a [`HasSecret`] implementation.
    fn is_secret(&self) -> bool;
}

impl<T: ?Sized> SecretProbeFallback for SecretProbe<T> {
    fn is_secret(&self) -> bool {
        false
    }
}

// ---- Shared redaction helpers (single enforcement point for invariant I1) ----

/// Whether `s` starts with a [`SecretRef`] URI scheme.
#[must_use]
pub(crate) fn is_secret_ref_uri(s: &str) -> bool {
    s.starts_with("secret-service://") || s.starts_with("bitwarden://")
}

/// Redact any value-bearing [`FieldErrorKind`] for a `sensitive` key (shared by
/// `section!::validate()`, `resolve::redact_refusal`, and `ConfigError::Defaults`).
#[doc(hidden)]
#[must_use]
pub fn redact_field_error_kind(kind: FieldErrorKind) -> FieldErrorKind {
    match kind {
        FieldErrorKind::OutOfRange { expected, .. } => FieldErrorKind::OutOfRange {
            got: REDACTED.to_owned(),
            expected,
        },
        FieldErrorKind::InvalidFormat { expected } => FieldErrorKind::InvalidFormat { expected },
        FieldErrorKind::Custom(_) => {
            FieldErrorKind::Custom(format!("validation failed for sensitive key ({REDACTED})"))
        }
    }
}

/// Redacted deserialisation error reason for a `sensitive` key.
#[must_use]
pub(crate) fn redact_deserialize_reason() -> String {
    format!("invalid value for sensitive key ({REDACTED})")
}

/// Whether `key` is a `sensitive` registered key or lies beneath one.
#[must_use]
pub(crate) fn key_is_sensitive_or_child(metas: &BTreeMap<KeyPath, KeyMeta>, key: &KeyPath) -> bool {
    metas
        .iter()
        .any(|(k, m)| m.sensitive && (k == key || key.starts_with(k)))
}

/// Whether `key` is a `sensitive` registered key, lies beneath one, OR is an ancestor (including
/// a section namespace) containing at least one `sensitive` key.
#[must_use]
pub(crate) fn key_touches_secret(metas: &BTreeMap<KeyPath, KeyMeta>, key: &KeyPath) -> bool {
    metas
        .iter()
        .any(|(k, m)| m.sensitive && (k == key || key.starts_with(k) || k.starts_with(key)))
}

/// Registry-backed version of [`key_touches_secret`], used during resolution and migrations.
#[must_use]
pub(crate) fn registry_key_touches_secret(registry: &Registry, key: &KeyPath) -> bool {
    registry.sections().iter().any(|section| {
        let ns_path = KeyPath::from_segments(section.namespace.split('.'));
        if ns_path == *key || ns_path.starts_with(key) {
            return (section.keys)().iter().any(|m| m.sensitive);
        }
        relative_to(key, section.namespace)
            .and_then(|rel| rel.segments().first().cloned())
            .is_some_and(|field| {
                (section.keys)()
                    .iter()
                    .any(|m| m.name == field && m.sensitive)
            })
    })
}

/// Format `item` at `key` for display (`Store::explain`, `Store::list`), redacting every
/// `sensitive` key (leaf, child, or descendant of an ancestor table) and every `SecretRef` URI
/// string unless `show_sensitive` is `true`.
#[must_use]
pub(crate) fn redact_item_display(
    item: &Item,
    key: &KeyPath,
    metas: &BTreeMap<KeyPath, KeyMeta>,
    show_sensitive: bool,
) -> String {
    if show_sensitive {
        return display_item(item);
    }
    if key_is_sensitive_or_child(metas, key) {
        return REDACTED.to_owned();
    }
    let mut cloned = item.clone();
    redact_item_in_place(&mut cloned, key, metas);
    display_item(&cloned)
}

/// Recursively redact sensitive descendants and `SecretRef` URI strings inside `item`.
fn redact_item_in_place(item: &mut Item, path: &KeyPath, metas: &BTreeMap<KeyPath, KeyMeta>) {
    if key_is_sensitive_or_child(metas, path) {
        *item = Item::Value(Value::from(REDACTED));
        return;
    }
    match item {
        Item::Value(val) => redact_value_in_place(val, path, metas),
        Item::Table(table) => redact_table_in_place(table, path, metas),
        Item::ArrayOfTables(aot) => {
            for (idx, table) in aot.iter_mut().enumerate() {
                let elem_path = path.child(&idx.to_string());
                redact_table_in_place(table, &elem_path, metas);
            }
        }
        Item::None => {}
    }
}

/// Recursively redact a `TableLike` container in place.
fn redact_table_in_place(
    table: &mut dyn TableLike,
    path: &KeyPath,
    metas: &BTreeMap<KeyPath, KeyMeta>,
) {
    let keys: Vec<String> = table.iter().map(|(k, _)| k.to_owned()).collect();
    for k in keys {
        let child_path = path.child(&k);
        if let Some(child) = table.get_mut(&k) {
            redact_item_in_place(child, &child_path, metas);
        }
    }
}

/// Recursively redact a [`toml_edit::Value`] in place.
fn redact_value_in_place(val: &mut Value, path: &KeyPath, metas: &BTreeMap<KeyPath, KeyMeta>) {
    match val {
        Value::String(s) => {
            if is_secret_ref_uri(s.value()) {
                *val = Value::from(REF_REDACTED);
            }
        }
        Value::Array(arr) => {
            for (idx, elem) in arr.iter_mut().enumerate() {
                let elem_path = path.child(&idx.to_string());
                redact_value_in_place(elem, &elem_path, metas);
            }
        }
        Value::InlineTable(inline) => {
            let keys: Vec<String> = inline.iter().map(|(k, _)| k.to_owned()).collect();
            for k in keys {
                let child_path = path.child(&k);
                if key_is_sensitive_or_child(metas, &child_path) {
                    inline.insert(&k, Value::from(REDACTED));
                } else if let Some(child) = inline.get_mut(&k) {
                    redact_value_in_place(child, &child_path, metas);
                }
            }
        }
        _ => {}
    }
}

/// Redact a rendered contribution string (used for `winner`, `shadowed`, `rejected` in
/// `Store::explain`).
#[must_use]
pub(crate) fn redact_contribution_value(
    value: &str,
    sensitive: bool,
    show_sensitive: bool,
) -> String {
    if show_sensitive {
        return value.to_owned();
    }
    if sensitive {
        return REDACTED.to_owned();
    }
    if value.contains("secret-service://") || value.contains("bitwarden://") {
        return REF_REDACTED.to_owned();
    }
    value.to_owned()
}

/// Redact any sensitive-key transform detail (including any `#[source]` error chain) inside a
/// [`MigrationError`] before it enters `ConfigError::Migration` or `ConfigWarning::MigrationFailed`.
#[must_use]
pub(crate) fn redact_migration_error(
    err: MigrationError,
    registry: &Registry,
    namespace: &str,
) -> MigrationError {
    match err {
        MigrationError::TransformSource { key, source } => {
            let full = KeyPath::from_segments(namespace.split('.').chain(key.split('.')));
            if registry_key_touches_secret(registry, &full) {
                MigrationError::RedactedTransform { key }
            } else {
                MigrationError::TransformSource { key, source }
            }
        }
        MigrationError::UnexpectedType {
            key,
            expected,
            found,
        } => {
            let full = KeyPath::from_segments(namespace.split('.').chain(key.split('.')));
            if registry_key_touches_secret(registry, &full) {
                MigrationError::RedactedTransform { key }
            } else {
                MigrationError::UnexpectedType {
                    key,
                    expected,
                    found,
                }
            }
        }
        MigrationError::InvalidValue { key, expected } => {
            let full = KeyPath::from_segments(namespace.split('.').chain(key.split('.')));
            if registry_key_touches_secret(registry, &full) {
                MigrationError::RedactedTransform { key }
            } else {
                MigrationError::InvalidValue { key, expected }
            }
        }
        other => other,
    }
}
