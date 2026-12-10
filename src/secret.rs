//! Secret references ([`SecretRef`]), compile-time non-secret classification ([`NonSecret`]),
//! and redaction helpers (CORE-003 E228).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::num::{
    NonZeroI8, NonZeroI16, NonZeroI32, NonZeroI64, NonZeroI128, NonZeroIsize, NonZeroU8,
    NonZeroU16, NonZeroU32, NonZeroU64, NonZeroU128, NonZeroUsize,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use toml_edit::{Array, ArrayOfTables, InlineTable, Item, Table, TableLike, Value};

use crate::error::{ConfigError, DecodeErrorKind};
use crate::key::{KeyPath, Layer, Reload, Source, UiHint};
use crate::section::AppName;
use crate::store::{ConflictPolicy, Trust, WritableLayer, WriteMode};
use crate::types::{EnumMap, KeyEnum};

/// Redacted placeholder emitted for sensitive values and redacted diagnostics.
pub(crate) const REDACTED: &str = "<redacted>";

/// Placeholder emitted when masking a `secret-service://` or `bitwarden://` URI.
pub(crate) const REF_MASK: &str = "<ref>";

/// Internal serde error sentinel so `classify_de_error` maps invalid `SecretRef` values
/// to [`DecodeErrorKind::InvalidSecretRef`] without ever quoting the refused input.
pub(crate) const INVALID_SECRET_REF_SENTINEL: &str = "ouro_config::invalid_secret_ref";

/// Lowercase schemes accepted by [`SecretRef::parse`].
const SCHEMES: [&str; 2] = ["secret-service://", "bitwarden://"];

/// A reference to an external secret (`secret-service://...` or `bitwarden://...`).
///
/// `SecretRef` never implements [`NonSecret`], so any `section!` or `section_type!` field
/// holding a `SecretRef` (directly or inside a container) must be marked `, sensitive`.
/// Both [`fmt::Display`] and [`fmt::Debug`] always redact to `<redacted>` /
/// `SecretRef(<redacted>)`.
///
/// ```
/// use ouro_config::SecretRef;
/// let r = SecretRef::parse("secret-service://ouro/api-key")?;
/// assert_eq!(r.as_str(), "secret-service://ouro/api-key");
/// assert_eq!(r.to_string(), "<redacted>");
/// assert_eq!(format!("{r:?}"), "SecretRef(<redacted>)");
/// assert!(SecretRef::parse("SECRET-SERVICE://ouro/api-key").is_err());
/// # Ok::<(), ouro_config::ConfigError>(())
/// ```
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretRef(String);

impl SecretRef {
    /// Parse a strict lowercase `secret-service://` or `bitwarden://` reference.
    ///
    /// Rejects uppercase/mixed-case schemes, empty bodies, whitespace, and control characters
    /// with [`ConfigError::InvalidSecretRef`] (never echoing `raw`).
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        let Some(rest) = SCHEMES.iter().find_map(|s| raw.strip_prefix(s)) else {
            return Err(ConfigError::InvalidSecretRef);
        };
        if !is_valid_ref_body(rest) {
            return Err(ConfigError::InvalidSecretRef);
        }
        Ok(Self(raw.to_owned()))
    }

    /// Return the underlying reference URI for lookup in the secret backend.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validate the non-empty body after `scheme://`.
fn is_valid_ref_body(body: &str) -> bool {
    !body.is_empty()
        && !body
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl fmt::Debug for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretRef(<redacted>)")
    }
}

impl Serialize for SecretRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SecretRef {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(|_| serde::de::Error::custom(INVALID_SECRET_REF_SENTINEL))
    }
}

/// Compile-time marker for configuration types that do not carry a [`SecretRef`] (E228).
///
/// Every field in [`crate::section!`] or [`crate::section_type!`] not marked `, sensitive` must
/// implement `NonSecret`. [`SecretRef`] and [`crate::DynamicTable`] never implement `NonSecret`.
/// Downstream plain types opt in with [`crate::non_secret_type!`].
///
/// ```
/// use ouro_config::NonSecret;
/// fn require<T: NonSecret>() {}
/// require::<String>();
/// require::<Option<Vec<u16>>>();
/// ```
///
/// `SecretRef` without `, sensitive` fails to compile:
///
/// ```compile_fail,E0277
/// ouro_config::section! {
///     /// Missing sensitive marker.
///     pub struct Bad1 in "bad1" (version = 1) {
///         /// Secret ref.
///         k: ouro_config::SecretRef = ouro_config::SecretRef::parse("bitwarden://a").unwrap(), reload = hot;
///     }
/// }
/// ```
///
/// Custom struct without `non_secret_type!` fails to compile:
///
/// ```compile_fail,E0277
/// #[derive(Debug, Clone, PartialEq, Default, ouro_config::__private::serde::Serialize, ouro_config::__private::serde::Deserialize)]
/// #[serde(crate = "ouro_config::__private::serde")]
/// struct Unmarked(u8);
/// ouro_config::section! {
///     /// Missing opt-in.
///     pub struct Bad2 in "bad2" (version = 1) {
///         /// Custom.
///         k: Unmarked = Unmarked(0), reload = hot;
///     }
/// }
/// ```
///
/// Containers of `SecretRef` without `, sensitive` fail to compile (`Option`, `Vec`, `VecDeque`,
/// array, tuple, `EnumMap`, `BTreeMap` key/value, `HashMap` key/value, sensitive `section_type!`):
///
/// ```compile_fail,E0277
/// ouro_config::section! {
///     /// Option of SecretRef.
///     pub struct BadOpt in "bad_opt" (version = 1) {
///         /// Secret ref.
///         k: Option<ouro_config::SecretRef> = None, reload = hot;
///     }
/// }
/// ```
///
/// ```compile_fail,E0277
/// ouro_config::section! {
///     /// Vec of SecretRef.
///     pub struct BadVec in "bad_vec" (version = 1) {
///         /// Secret refs.
///         k: Vec<ouro_config::SecretRef> = Vec::new(), reload = hot;
///     }
/// }
/// ```
///
/// ```compile_fail,E0277
/// ouro_config::section! {
///     /// VecDeque of SecretRef.
///     pub struct BadDeque in "bad_deque" (version = 1) {
///         /// Secret refs.
///         k: std::collections::VecDeque<ouro_config::SecretRef> = std::collections::VecDeque::new(), reload = hot;
///     }
/// }
/// ```
///
/// ```compile_fail,E0277
/// ouro_config::section! {
///     /// Array of SecretRef.
///     pub struct BadArr in "bad_arr" (version = 1) {
///         /// Secret refs.
///         k: [Option<ouro_config::SecretRef>; 1] = [None], reload = hot;
///     }
/// }
/// ```
///
/// ```compile_fail,E0277
/// ouro_config::section! {
///     /// Tuple of SecretRef.
///     pub struct BadTup in "bad_tup" (version = 1) {
///         /// Secret refs.
///         k: (String, Option<ouro_config::SecretRef>) = (String::new(), None), reload = hot;
///     }
/// }
/// ```
///
/// ```compile_fail,E0277
/// #[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// enum Slot { A }
/// impl ouro_config::KeyEnum for Slot {
///     const ALL: &'static [Self] = &[Self::A];
///     fn name(self) -> &'static str { "a" }
/// }
/// ouro_config::section! {
///     /// EnumMap of SecretRef.
///     pub struct BadEnumMap in "bad_em" (version = 1) {
///         /// Secret refs.
///         k: ouro_config::EnumMap<Slot, ouro_config::SecretRef> = ouro_config::EnumMap::EMPTY, reload = hot;
///     }
/// }
/// ```
///
/// ```compile_fail,E0277
/// ouro_config::section! {
///     /// BTreeMap key SecretRef (must fail on NonSecret E0277, not Ord).
///     pub struct BadBTreeKey in "bad_btk" (version = 1) {
///         /// Secret refs.
///         k: std::collections::BTreeMap<ouro_config::SecretRef, String> = std::collections::BTreeMap::new(), reload = hot;
///     }
/// }
/// ```
///
/// ```compile_fail,E0277
/// ouro_config::section! {
///     /// BTreeMap value SecretRef.
///     pub struct BadBTreeVal in "bad_btv" (version = 1) {
///         /// Secret refs.
///         k: std::collections::BTreeMap<String, ouro_config::SecretRef> = std::collections::BTreeMap::new(), reload = hot;
///     }
/// }
/// ```
///
/// ```compile_fail,E0277
/// ouro_config::section! {
///     /// HashMap key SecretRef (must fail on NonSecret E0277, not Hash).
///     pub struct BadHashKey in "bad_hmk" (version = 1) {
///         /// Secret refs.
///         k: std::collections::HashMap<ouro_config::SecretRef, String> = std::collections::HashMap::new(), reload = hot;
///     }
/// }
/// ```
///
/// ```compile_fail,E0277
/// ouro_config::section! {
///     /// HashMap value SecretRef.
///     pub struct BadHashVal in "bad_hmv" (version = 1) {
///         /// Secret refs.
///         k: std::collections::HashMap<String, ouro_config::SecretRef> = std::collections::HashMap::new(), reload = hot;
///     }
/// }
/// ```
///
/// ```compile_fail,E0277
/// ouro_config::section_type! {
///     /// Nested type holding a sensitive SecretRef.
///     pub struct InnerSens {
///         /// Ref.
///         r: Option<ouro_config::SecretRef> = None, sensitive;
///     }
/// }
/// ouro_config::section! {
///     /// Enclosing section missing sensitive on InnerSens.
///     pub struct BadNested in "bad_nested" (version = 1) {
///         /// Nested.
///         inner: InnerSens = InnerSens::default(), reload = hot;
///     }
/// }
/// ```
///
/// `DynamicTable` does not implement `NonSecret` (PROVISIONAL OQ-7 Option A):
///
/// ```compile_fail,E0277
/// ouro_config::section! {
///     /// DynamicTable without sensitive.
///     pub struct BadDyn in "bad_dyn" (version = 1) {
///         /// Opaque table.
///         extra: ouro_config::DynamicTable = ouro_config::DynamicTable::new(), reload = hot;
///     }
/// }
/// ```
pub trait NonSecret {}

macro_rules! impl_non_secret {
    ($($ty:ty),+ $(,)?) => {
        $(impl NonSecret for $ty {})+
    };
}

impl_non_secret!(
    bool,
    char,
    u8,
    u16,
    u32,
    u64,
    u128,
    usize,
    i8,
    i16,
    i32,
    i64,
    i128,
    isize,
    f32,
    f64,
    (),
    NonZeroU8,
    NonZeroU16,
    NonZeroU32,
    NonZeroU64,
    NonZeroU128,
    NonZeroUsize,
    NonZeroI8,
    NonZeroI16,
    NonZeroI32,
    NonZeroI64,
    NonZeroI128,
    NonZeroIsize,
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
    UiHint,
    WritableLayer,
    ConflictPolicy,
    WriteMode,
    DecodeErrorKind,
);

impl<T: NonSecret> NonSecret for Option<T> {}
impl<T: NonSecret> NonSecret for Box<T> {}
impl<T: NonSecret> NonSecret for Arc<T> {}
impl<T: NonSecret> NonSecret for Vec<T> {}
impl<T: NonSecret> NonSecret for VecDeque<T> {}
impl<T: NonSecret> NonSecret for BTreeSet<T> {}
impl<T: NonSecret, S> NonSecret for HashSet<T, S> {}
impl<T: NonSecret, const N: usize> NonSecret for [T; N] {}
impl<K: KeyEnum, T: NonSecret> NonSecret for EnumMap<K, T> {}
impl<K: NonSecret, V: NonSecret> NonSecret for BTreeMap<K, V> {}
impl<K: NonSecret, V: NonSecret, S> NonSecret for HashMap<K, V, S> {}

macro_rules! impl_non_secret_tuples {
    ($($($t:ident),+ ;)+) => {
        $(impl<$($t: NonSecret),+> NonSecret for ($($t,)+) {})+
    };
}

impl_non_secret_tuples!(
    T1;
    T1, T2;
    T1, T2, T3;
    T1, T2, T3, T4;
    T1, T2, T3, T4, T5;
    T1, T2, T3, T4, T5, T6;
    T1, T2, T3, T4, T5, T6, T7;
    T1, T2, T3, T4, T5, T6, T7, T8;
);

/// ASCII case-insensitive substring check for `secret-service://` or `bitwarden://` (rule (b)).
pub(crate) fn contains_secret_uri_ci(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    SCHEMES.iter().any(|s| lower.contains(s))
}

/// Whether the entire string is a `SecretRef` URI under ASCII case-insensitive scheme matching
/// (rule (a): preserves ordinary prose mentioning a scheme while masking whole URI values).
pub(crate) fn is_secret_uri_value_ci(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let Some(prefix_len) = SCHEMES
        .iter()
        .find_map(|s| lower.starts_with(s).then_some(s.len()))
    else {
        return false;
    };
    text.get(prefix_len..).is_some_and(is_valid_ref_body)
}

/// Redact a free-form diagnostic string (rule (b)): if it contains a secret URI scheme
/// anywhere (case-insensitively), replace the entire string with `<redacted>`.
pub(crate) fn redact_diagnostic(text: &str) -> String {
    if contains_secret_uri_ci(text) {
        REDACTED.to_owned()
    } else {
        text.to_owned()
    }
}

/// Redact a single key segment or env var name (rule (b)): if it contains a secret URI scheme
/// anywhere (case-insensitively), replace the entire segment with `<ref>`.
pub(crate) fn redact_segment(segment: &str) -> String {
    if contains_secret_uri_ci(segment) {
        REF_MASK.to_owned()
    } else {
        segment.to_owned()
    }
}

/// Redact every segment of `key` for URI substrings (rule (b)).
pub(crate) fn redact_key_uris(key: &KeyPath) -> KeyPath {
    KeyPath::from_segments(key.segments().iter().map(|s| redact_segment(s)))
}

/// Whether `key` equals or lies below any sensitive registered key.
pub(crate) fn is_key_sensitive(key: &KeyPath, sensitive_keys: &BTreeSet<KeyPath>) -> bool {
    sensitive_keys.iter().any(|s| key.starts_with(s))
}

/// Find the sensitive namespace that `key` lies inside, if any.
pub(crate) fn sensitive_ns_of<'a>(
    key: &KeyPath,
    sensitive_ns: &BTreeSet<&'a str>,
) -> Option<&'a str> {
    sensitive_ns.iter().copied().find(|ns| {
        let ns_path = KeyPath::from_segments(ns.split('.'));
        key.starts_with(&ns_path)
    })
}

/// Clamp and URI-redact `key` according to E228:
/// - Below a sensitive registered key `s`: clamp to `s.<redacted>` (hiding sub-key names).
/// - Inside a sensitive namespace and not a known registered key: clamp to `<ns>.<redacted>`.
/// - Otherwise: apply rule (b) URI masking to every segment.
pub(crate) fn redact_key_path(
    key: &KeyPath,
    sensitive_ns: &BTreeSet<&'static str>,
    sensitive_keys: &BTreeSet<KeyPath>,
    known_keys: &BTreeSet<KeyPath>,
) -> KeyPath {
    if let Some(parent) = sensitive_keys
        .iter()
        .find(|s| key.starts_with(s) && key != *s)
    {
        return parent.child(REDACTED);
    }
    if let Some(ns) = sensitive_ns_of(key, sensitive_ns) {
        let is_registered = known_keys.iter().any(|k| key == k || key.starts_with(k));
        if !is_registered {
            let ns_path = KeyPath::from_segments(ns.split('.'));
            return ns_path.child(REDACTED);
        }
    }
    redact_key_uris(key)
}

/// Redact an env variable name (`OURO_CONFIG__...`) when it targets a sensitive parent/namespace
/// or contains a secret URI substring.
pub(crate) fn redact_env_name(
    name: &str,
    sensitive_ns: &BTreeSet<&'static str>,
    sensitive_keys: &BTreeSet<KeyPath>,
) -> String {
    if let Some(rest) = name.strip_prefix(crate::store::dirs::ENV_PREFIX) {
        let segs: Vec<String> = rest
            .split("__")
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
            .collect();
        if !segs.is_empty() {
            let kp = KeyPath::from_segments(segs);
            if is_key_sensitive(&kp, sensitive_keys) || sensitive_ns_of(&kp, sensitive_ns).is_some()
            {
                return REDACTED.to_owned();
            }
        }
    }
    redact_segment(name)
}

/// Redact a [`Source`] (specifically `Source::Env` names) for sensitive namespaces/URIs.
pub(crate) fn redact_source(
    source: &Source,
    sensitive_ns: &BTreeSet<&'static str>,
    sensitive_keys: &BTreeSet<KeyPath>,
) -> Source {
    match source {
        Source::Env(name) => Source::Env(redact_env_name(name, sensitive_ns, sensitive_keys)),
        other => other.clone(),
    }
}

/// Format a non-sensitive TOML [`Item`] for `explain`/`list`, applying defence-in-depth rule (a)
/// (whole string values matching `SecretRef` URI syntax case-insensitively become `<ref>`) and
/// rule (b) on nested table keys.
pub(crate) fn redact_item_for_display(item: &Item) -> String {
    let masked = mask_item(item);
    crate::store::layers::display_item(&masked)
}

fn mask_item(item: &Item) -> Item {
    match item {
        Item::None => Item::None,
        Item::Value(v) => Item::Value(mask_value(v)),
        Item::Table(t) => Item::Table(mask_table(t)),
        Item::ArrayOfTables(aot) => {
            let mut out = ArrayOfTables::new();
            for t in aot {
                out.push(mask_table(t));
            }
            Item::ArrayOfTables(out)
        }
    }
}

fn mask_table(table: &dyn TableLike) -> Table {
    let mut out = Table::new();
    for (k, v) in table.iter() {
        let mk = redact_segment(k);
        out.insert(&mk, mask_item(v));
    }
    out
}

fn mask_value(value: &Value) -> Value {
    match value {
        Value::String(s) => {
            if is_secret_uri_value_ci(s.value()) {
                Value::from(REF_MASK)
            } else {
                Value::from(s.value())
            }
        }
        Value::Array(arr) => {
            let mut out = Array::new();
            for elem in arr {
                out.push(mask_value(elem));
            }
            Value::Array(out)
        }
        Value::InlineTable(it) => {
            let mut out = InlineTable::new();
            for (k, v) in it.iter() {
                let mk = redact_segment(k);
                out.insert(&mk, mask_value(v));
            }
            Value::InlineTable(out)
        }
        other => {
            let mut cloned = other.clone();
            cloned.decor_mut().clear();
            cloned
        }
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for SecretRef {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("SecretRef")
    }

    fn schema_id() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("ouro_config::SecretRef")
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let mut x_ouro = serde_json::Map::new();
        x_ouro.insert("secret_ref".to_owned(), serde_json::Value::Bool(true));
        let mut obj = serde_json::Map::new();
        obj.insert(
            "type".to_owned(),
            serde_json::Value::String("string".to_owned()),
        );
        obj.insert(
            "pattern".to_owned(),
            serde_json::Value::String(r"^(secret-service|bitwarden)://\S+$".to_owned()),
        );
        obj.insert(
            "description".to_owned(),
            serde_json::Value::String(
                "Reference to an external secret (secret-service://... or bitwarden://...); never stores a literal secret.".to_owned(),
            ),
        );
        obj.insert("x-ouro".to_owned(), serde_json::Value::Object(x_ouro));
        schemars::Schema::from(obj)
    }
}
