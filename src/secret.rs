//! `SecretRef` validation and shared fail-closed redaction helpers (invariant I1, CORE-003
//! acceptance 9).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::marker::PhantomData;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::ser::{Serialize, Serializer};
use toml_edit::{Item, Table, TableLike, Value};

use crate::error::{ConfigError, FieldErrorKind};
use crate::key::{KeyMeta, KeyPath, Layer, Reload};
use crate::migration::MigrationError;
use crate::section::{AppName, Registry};
use crate::store::Trust;
use crate::store::layers::display_item;
use crate::store::merge::relative_to;

/// Replacement string used wherever a secret or unclassified key's value would otherwise be shown.
pub(crate) const REDACTED: &str = "<redacted>";

/// Replacement string used for [`SecretRef`] locators in logs, `Debug`/`Display`, and value/key
/// redaction.
pub(crate) const REF_REDACTED: &str = "<ref>";

/// Vault back end referenced by a [`SecretRef`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SecretProvider {
    /// Freedesktop Secret Service (`secret-service://<locator>`).
    SecretService,
    /// Bitwarden vault (`bitwarden://<locator>`).
    Bitwarden,
}

impl SecretProvider {
    /// URI scheme prefix (`"secret-service"` or `"bitwarden"`).
    const fn scheme(self) -> &'static str {
        match self {
            Self::SecretService => "secret-service",
            Self::Bitwarden => "bitwarden",
        }
    }
}

/// Static error message for invalid [`SecretRef`] deserialisation (never quotes rejected input).
pub(crate) const INVALID_SECRET_REF_MSG: &str = "invalid secret reference: expected a non-empty secret-service:// or bitwarden:// reference without whitespace or control characters";

/// A validated reference to a secret stored in Secret Service or Bitwarden.
///
/// Never holds a raw plaintext secret; [`fmt::Debug`] and [`fmt::Display`] always print `<ref>`.
///
/// ```
/// use ouro_config::SecretRef;
/// let r = SecretRef::parse("secret-service://ouro/demo/token")?;
/// assert_eq!(r.scheme(), "secret-service");
/// assert_eq!(format!("{r}"), "<ref>");
/// assert_eq!(format!("{r:?}"), "<ref>");
/// # Ok::<(), ouro_config::ConfigError>(())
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
    /// Returns [`ConfigError::InvalidSecretRef`] when `raw` does not start with
    /// `secret-service://` or `bitwarden://`, has an empty locator, or contains whitespace or
    /// control characters.
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        let (provider, locator) = if let Some(rest) = raw.strip_prefix("secret-service://") {
            (SecretProvider::SecretService, rest)
        } else if let Some(rest) = raw.strip_prefix("bitwarden://") {
            (SecretProvider::Bitwarden, rest)
        } else {
            return Err(ConfigError::InvalidSecretRef);
        };
        if !valid_locator(locator) {
            return Err(ConfigError::InvalidSecretRef);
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
    /// Returns [`ConfigError::InvalidSecretRef`] when `locator` is empty or contains
    /// whitespace or control characters.
    pub fn secret_service(locator: impl Into<String>) -> Result<Self, ConfigError> {
        let locator = locator.into();
        if !valid_locator(&locator) {
            return Err(ConfigError::InvalidSecretRef);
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
    /// Returns [`ConfigError::InvalidSecretRef`] when `locator` is empty or contains
    /// whitespace or control characters.
    pub fn bitwarden(locator: impl Into<String>) -> Result<Self, ConfigError> {
        let locator = locator.into();
        if !valid_locator(&locator) {
            return Err(ConfigError::InvalidSecretRef);
        }
        Ok(Self {
            provider: SecretProvider::Bitwarden,
            locator,
        })
    }

    /// URI scheme prefix (`"secret-service"` or `"bitwarden"`).
    #[must_use]
    pub const fn scheme(&self) -> &'static str {
        self.provider.scheme()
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
                Err(E::custom(INVALID_SECRET_REF_MSG))
            }
            fn visit_i64<E: de::Error>(self, _v: i64) -> Result<Self::Value, E> {
                Err(E::custom(INVALID_SECRET_REF_MSG))
            }
            fn visit_u64<E: de::Error>(self, _v: u64) -> Result<Self::Value, E> {
                Err(E::custom(INVALID_SECRET_REF_MSG))
            }
            fn visit_i128<E: de::Error>(self, _v: i128) -> Result<Self::Value, E> {
                Err(E::custom(INVALID_SECRET_REF_MSG))
            }
            fn visit_u128<E: de::Error>(self, _v: u128) -> Result<Self::Value, E> {
                Err(E::custom(INVALID_SECRET_REF_MSG))
            }
            fn visit_f64<E: de::Error>(self, _v: f64) -> Result<Self::Value, E> {
                Err(E::custom(INVALID_SECRET_REF_MSG))
            }
            fn visit_char<E: de::Error>(self, _v: char) -> Result<Self::Value, E> {
                Err(E::custom(INVALID_SECRET_REF_MSG))
            }
            fn visit_bytes<E: de::Error>(self, _v: &[u8]) -> Result<Self::Value, E> {
                Err(E::custom(INVALID_SECRET_REF_MSG))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Err(E::custom(INVALID_SECRET_REF_MSG))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Err(E::custom(INVALID_SECRET_REF_MSG))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, _seq: A) -> Result<Self::Value, A::Error> {
                Err(de::Error::custom(INVALID_SECRET_REF_MSG))
            }
            fn visit_map<A: MapAccess<'de>>(self, _map: A) -> Result<Self::Value, A::Error> {
                Err(de::Error::custom(INVALID_SECRET_REF_MSG))
            }
        }
        deserializer.deserialize_any(RefVisitor)
    }
}

// ---- Fail-closed compile-time secret classification (private, OQ-4, I1(b), A2-F2) ----

/// Internal classification of whether a field type can hold a [`SecretRef`] or opaque secrets.
///
/// Any type without a [`SecretSafety`] implementation falls through [`SecretProbeFallback`] to
/// `true` (**fail closed**). Never part of the public API (OQ-4).
#[doc(hidden)]
pub trait SecretSafety {
    /// `false` ONLY when the type is positively known not to contain a [`SecretRef`] or opaque
    /// table; `true` otherwise.
    fn may_contain_secret() -> bool;
}

macro_rules! impl_non_secret {
    ($($ty:ty),* $(,)?) => {
        $(
            impl SecretSafety for $ty {
                fn may_contain_secret() -> bool {
                    false
                }
            }
        )*
    };
}

impl_non_secret!(
    bool,
    char,
    i8,
    i16,
    i32,
    i64,
    i128,
    isize,
    u8,
    u16,
    u32,
    u64,
    u128,
    usize,
    f32,
    f64,
    String,
    PathBuf,
    Duration,
    IpAddr,
    Ipv4Addr,
    Ipv6Addr,
    SocketAddr,
    SocketAddrV4,
    SocketAddrV6,
    KeyPath,
    AppName,
    Layer,
    Reload,
    Trust,
);

impl SecretSafety for SecretRef {
    fn may_contain_secret() -> bool {
        true
    }
}

impl SecretSafety for crate::DynamicTable {
    fn may_contain_secret() -> bool {
        true
    }
}

impl<T: SecretSafety> SecretSafety for Option<T> {
    fn may_contain_secret() -> bool {
        T::may_contain_secret()
    }
}

impl<T: SecretSafety> SecretSafety for Box<T> {
    fn may_contain_secret() -> bool {
        T::may_contain_secret()
    }
}

impl<T: SecretSafety> SecretSafety for Arc<T> {
    fn may_contain_secret() -> bool {
        T::may_contain_secret()
    }
}

impl<T: SecretSafety> SecretSafety for Vec<T> {
    fn may_contain_secret() -> bool {
        T::may_contain_secret()
    }
}

impl<T: SecretSafety> SecretSafety for VecDeque<T> {
    fn may_contain_secret() -> bool {
        T::may_contain_secret()
    }
}

impl<T: SecretSafety> SecretSafety for BTreeSet<T> {
    fn may_contain_secret() -> bool {
        T::may_contain_secret()
    }
}

impl<T: SecretSafety, S> SecretSafety for HashSet<T, S> {
    fn may_contain_secret() -> bool {
        T::may_contain_secret()
    }
}

impl<T: SecretSafety, const N: usize> SecretSafety for [T; N] {
    fn may_contain_secret() -> bool {
        T::may_contain_secret()
    }
}

impl<A: SecretSafety, B: SecretSafety> SecretSafety for (A, B) {
    fn may_contain_secret() -> bool {
        A::may_contain_secret() || B::may_contain_secret()
    }
}

impl<A: SecretSafety, B: SecretSafety, C: SecretSafety> SecretSafety for (A, B, C) {
    fn may_contain_secret() -> bool {
        A::may_contain_secret() || B::may_contain_secret() || C::may_contain_secret()
    }
}

impl<A: SecretSafety, B: SecretSafety, C: SecretSafety, D: SecretSafety> SecretSafety
    for (A, B, C, D)
{
    fn may_contain_secret() -> bool {
        A::may_contain_secret()
            || B::may_contain_secret()
            || C::may_contain_secret()
            || D::may_contain_secret()
    }
}

impl<K: crate::KeyEnum, T: SecretSafety> SecretSafety for crate::EnumMap<K, T> {
    fn may_contain_secret() -> bool {
        T::may_contain_secret()
    }
}

impl<K: SecretSafety, V: SecretSafety> SecretSafety for BTreeMap<K, V> {
    fn may_contain_secret() -> bool {
        K::may_contain_secret() || V::may_contain_secret()
    }
}

impl<K: SecretSafety, V: SecretSafety, S> SecretSafety for HashMap<K, V, S> {
    fn may_contain_secret() -> bool {
        K::may_contain_secret() || V::may_contain_secret()
    }
}

/// Zero-sized autoref probe used by `section!` and `section_type!` (internal).
///
/// Types implementing [`SecretSafety`] resolve to the inherent method below; every other type
/// falls back to [`SecretProbeFallback::may_contain_secret`] which returns `true` (**fail
/// closed**). Paired with [`ProbeSentinel`] so callers need zero `#[allow(unused_imports)]`.
#[doc(hidden)]
pub struct SecretProbe<T: ?Sized>(PhantomData<fn() -> T>);

impl<T: ?Sized> SecretProbe<T> {
    /// Const constructor for macro expansions.
    pub const NEW: Self = Self(PhantomData);
}

impl<T: SecretSafety> SecretProbe<T> {
    /// Inherent high-priority probe for classified types (internal).
    #[must_use]
    pub fn may_contain_secret(&self) -> bool {
        T::may_contain_secret()
    }
}

/// Fail-closed fallback probe for any unclassified custom type (internal).
#[doc(hidden)]
pub trait SecretProbeFallback {
    /// Always `true` (fail closed) for unclassified types.
    fn may_contain_secret(&self) -> bool {
        true
    }
}

impl<T: ?Sized> SecretProbeFallback for &SecretProbe<T> {}

/// Sentinel whose method call always exercises `SecretProbeFallback`, avoiding any
/// `unused_imports` warning in macro expansions without `#[allow]` (invariant I10, A2-F2).
#[doc(hidden)]
pub struct ProbeSentinel;

impl SecretProbeFallback for ProbeSentinel {}

// ---- Shared fail-closed redaction helpers (single enforcement point for invariant I1) ----

/// Whether `s` parses as a [`SecretRef`] in any form accepted by [`SecretRef::parse`] (I1(b),
/// B2-F11).
#[must_use]
pub(crate) fn is_secret_ref_string(s: &str) -> bool {
    SecretRef::parse(s).is_ok()
}

/// Single fail-closed redaction decision (invariant I1(b)) against `Store`'s key metadata map.
///
/// Returns `true` ONLY when `key` is positively known by the schema to be non-sensitive (exact
/// registered key or child of a registered non-sensitive table key). Every sensitive key,
/// `DynamicTable`, `SecretRef`, unclassified custom type, unknown key, legacy key, or
/// newer-version key returns `false` (**fail closed**).
#[must_use]
pub(crate) fn may_show_key(metas: &BTreeMap<KeyPath, KeyMeta>, key: &KeyPath) -> bool {
    if let Some(meta) = metas.get(key) {
        return !meta.sensitive;
    }
    let segs = key.segments();
    for len in (1..segs.len()).rev() {
        if let Some(prefix) = segs.get(..len) {
            let anc = KeyPath::from_segments(prefix.iter().cloned());
            if let Some(meta) = metas.get(&anc) {
                return !meta.sensitive;
            }
        }
    }
    false
}

/// Whether `key` is a strict ancestor of at least one registered key (e.g. a namespace like
/// `vault` or dotted parent like `modules` / `modules.wifi`).
#[must_use]
fn has_registered_descendant(metas: &BTreeMap<KeyPath, KeyMeta>, key: &KeyPath) -> bool {
    metas
        .range((std::ops::Bound::Excluded(key), std::ops::Bound::Unbounded))
        .next()
        .is_some_and(|(k, _)| k.starts_with(key))
}

/// Single fail-closed redaction decision against [`Registry`] during resolution and migrations
/// (invariant I1(b)).
#[must_use]
pub(crate) fn registry_may_show_key(registry: &Registry, key: &KeyPath) -> bool {
    let mut matched_ancestor = false;
    for section in registry.sections() {
        let ns_path = KeyPath::from_segments(section.namespace.split('.'));
        if ns_path == *key || ns_path.starts_with(key) {
            matched_ancestor = true;
            if (section.keys)().iter().any(|m| m.sensitive) {
                return false;
            }
            continue;
        }
        if let Some(rel) = relative_to(key, section.namespace) {
            return rel
                .segments()
                .first()
                .and_then(|field| (section.keys)().iter().find(|m| m.name == field.as_str()))
                .is_some_and(|m| !m.sensitive);
        }
    }
    matched_ancestor
}

/// Clamp or sanitize a [`KeyPath`] before emitting it in any warning, error, or log (invariant
/// I1(d), B2-F6).
///
/// If `key` lies strictly beneath a registered non-showable parent (a `sensitive` map,
/// `EnumMap<K, SecretRef>`, or `DynamicTable`), returns that registered parent so secret child
/// key names never leak. Also masks any individual segment parsing as a [`SecretRef`].
#[must_use]
pub(crate) fn redact_key_path(registry: &Registry, key: &KeyPath) -> KeyPath {
    for section in registry.sections() {
        if let Some(rel) = relative_to(key, section.namespace)
            && rel.segments().len() > 1
            && let Some(field) = rel.segments().first()
        {
            let parent = KeyPath::from_segments(
                section
                    .namespace
                    .split('.')
                    .chain(std::iter::once(field.as_str())),
            );
            if !registry_may_show_key(registry, &parent) {
                return parent;
            }
        }
    }
    if key.segments().iter().any(|s| is_secret_ref_string(s)) {
        KeyPath::from_segments(key.segments().iter().map(|s| {
            if is_secret_ref_string(s) {
                REF_REDACTED.to_owned()
            } else {
                s.clone()
            }
        }))
    } else {
        key.clone()
    }
}

/// Redact any value-bearing [`FieldErrorKind`] for a non-showable key (shared by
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

/// Redacted deserialisation error reason for a non-showable key.
#[must_use]
pub(crate) fn redact_deserialize_reason() -> String {
    format!("invalid value for sensitive key ({REDACTED})")
}

/// Format `item` at `key` for display (`Store::explain`, `Store::list`), enforcing invariant I1(b)
/// and I1(d) unless `show_sensitive` is `true`.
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
    if has_registered_descendant(metas, key) && item.is_table_like() {
        let mut cloned = item.clone();
        redact_ancestor_item(&mut cloned, key, metas);
        return display_item(&cloned);
    }
    if item.as_str().is_some_and(is_secret_ref_string) {
        return REF_REDACTED.to_owned();
    }
    if !may_show_key(metas, key) {
        return REDACTED.to_owned();
    }
    let mut cloned = item.clone();
    redact_uris_in_item(&mut cloned);
    display_item(&cloned)
}

/// Recursively redact a namespace/ancestor table, preserving visible non-secret registered
/// siblings while redacting every non-showable key (whole subtable + key names) and every
/// `SecretRef` URI.
fn redact_ancestor_item(item: &mut Item, path: &KeyPath, metas: &BTreeMap<KeyPath, KeyMeta>) {
    match item {
        Item::Table(table) => redact_ancestor_table(table, path, metas),
        Item::Value(Value::InlineTable(inline)) => redact_ancestor_table(inline, path, metas),
        _ => {
            if item.as_str().is_some_and(is_secret_ref_string) {
                *item = Item::Value(Value::from(REF_REDACTED));
            } else if !may_show_key(metas, path) {
                *item = Item::Value(Value::from(REDACTED));
            } else {
                redact_uris_in_item(item);
            }
        }
    }
}

fn redact_ancestor_table(
    table: &mut dyn TableLike,
    prefix: &KeyPath,
    metas: &BTreeMap<KeyPath, KeyMeta>,
) {
    let keys: Vec<String> = table.iter().map(|(k, _)| k.to_owned()).collect();
    for name in keys {
        let child_path = prefix.child(&name);
        if is_secret_ref_string(&name) {
            table.remove(&name);
            table.insert(REF_REDACTED, Item::Value(Value::from(REDACTED)));
            continue;
        }
        if let Some(child_item) = table.get_mut(&name) {
            if has_registered_descendant(metas, &child_path) && child_item.is_table_like() {
                redact_ancestor_item(child_item, &child_path, metas);
            } else if child_item.as_str().is_some_and(is_secret_ref_string) {
                *child_item = Item::Value(Value::from(REF_REDACTED));
            } else if !may_show_key(metas, &child_path) {
                *child_item = Item::Value(Value::from(REDACTED));
            } else {
                redact_uris_in_item(child_item);
            }
        }
    }
}

/// Redact any `SecretRef` URI values and key names inside an otherwise showable item.
fn redact_uris_in_item(item: &mut Item) {
    match item {
        Item::Value(val) => redact_uris_in_value(val),
        Item::Table(table) => redact_uris_in_table(table),
        Item::ArrayOfTables(aot) => {
            for table in aot.iter_mut() {
                redact_uris_in_table(table);
            }
        }
        Item::None => {}
    }
}

fn redact_uris_in_table(table: &mut dyn TableLike) {
    let keys: Vec<String> = table.iter().map(|(k, _)| k.to_owned()).collect();
    for name in keys {
        if is_secret_ref_string(&name) {
            if let Some(mut val) = table.remove(&name) {
                redact_uris_in_item(&mut val);
                table.insert(REF_REDACTED, val);
            }
            continue;
        }
        if let Some(child) = table.get_mut(&name) {
            redact_uris_in_item(child);
        }
    }
}

fn redact_uris_in_value(value: &mut Value) {
    match value {
        Value::String(s) => {
            if is_secret_ref_string(s.value()) {
                *value = Value::from(REF_REDACTED);
            }
        }
        Value::InlineTable(inline) => redact_uris_in_table(inline),
        Value::Array(arr) => {
            for elem in arr.iter_mut() {
                redact_uris_in_value(elem);
            }
        }
        _ => {}
    }
}

/// Clone a `toml_edit::Table` with every `SecretRef` URI string and key name redacted to `<ref>`
/// for manual `DynamicTable::Debug` (invariant I1(e), B2-F12).
#[must_use]
pub(crate) fn redact_table_for_debug(table: &Table) -> Table {
    let mut cloned = table.clone();
    redact_uris_in_table(&mut cloned);
    cloned
}

/// Redact a stored contribution value string (`winner`, `shadowed`, `rejected`) in
/// `Store::explain`, using structured TOML value parsing aligned with [`is_secret_ref_string`]
/// (invariants I1(b), B2-F11).
#[must_use]
pub(crate) fn redact_contribution_value(raw: &str, may_show: bool, show_sensitive: bool) -> String {
    if show_sensitive {
        return raw.to_owned();
    }
    if let Ok(mut val) = raw.trim().parse::<Value>() {
        if let Value::String(s) = &val
            && is_secret_ref_string(s.value())
        {
            return REF_REDACTED.to_owned();
        }
        if !may_show {
            return REDACTED.to_owned();
        }
        redact_uris_in_value(&mut val);
        return val.to_string().trim().to_owned();
    }
    if !may_show {
        return REDACTED.to_owned();
    }
    if is_secret_ref_string(raw.trim().trim_matches('"')) {
        return REF_REDACTED.to_owned();
    }
    raw.to_owned()
}

/// Redact migration errors by construction (invariant I1(c), B2-F2).
///
/// Any `MigrationError::TransformSource` (arbitrary caller error) is unconditionally redacted to
/// `RedactedTransform` so no secret value or URI can ever leak under an old or new schema.
/// `UnexpectedType` and `InvalidValue` on non-showable (or legacy pre-rename/pre-move) keys are
/// also redacted to `RedactedTransform`.
#[must_use]
pub(crate) fn redact_migration_error(
    err: MigrationError,
    registry: &Registry,
    namespace: &str,
) -> MigrationError {
    match err {
        MigrationError::TransformSource { key, .. } => MigrationError::RedactedTransform { key },
        MigrationError::UnexpectedType {
            key,
            expected,
            found,
        } => {
            let full = KeyPath::from_segments(namespace.split('.').chain(key.split('.')));
            if !registry_may_show_key(registry, &full) {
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
            if !registry_may_show_key(registry, &full) {
                MigrationError::RedactedTransform { key }
            } else {
                MigrationError::InvalidValue { key, expected }
            }
        }
        other => other,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "unit tests for registry_may_show_key")]
mod tests {
    use super::*;

    #[test]
    fn registry_may_show_key_blocks_sensitive_namespace_and_allows_public_namespace() {
        crate::section! {
            /// Section with a sensitive field under a dotted namespace.
            pub struct SensNs in "mod.sens" (version = 1) {
                /// Secret token.
                tok: String = String::new(), reload = hot, sensitive;
            }
        }
        crate::section! {
            /// Section with only non-sensitive fields.
            pub struct PubNs in "pubns" (version = 1) {
                /// Public label.
                label: String = String::new(), reload = hot;
            }
        }
        let reg = Registry::builder()
            .with::<SensNs>()
            .with::<PubNs>()
            .build()
            .unwrap();
        let _ = (SensNs::default().tok(), PubNs::default().label());
        assert!(!registry_may_show_key(
            &reg,
            &KeyPath::parse("mod.sens").unwrap()
        ));
        assert!(!registry_may_show_key(
            &reg,
            &KeyPath::parse("mod").unwrap()
        ));
        assert!(registry_may_show_key(
            &reg,
            &KeyPath::parse("pubns").unwrap()
        ));
        assert!(!registry_may_show_key(
            &reg,
            &KeyPath::parse("unknown").unwrap()
        ));
    }
}
