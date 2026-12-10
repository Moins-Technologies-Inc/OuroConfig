//! Generic configuration field types: [`KeyEnum`], [`EnumMap`] and [`DynamicTable`].

use std::fmt;

use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use toml_edit::{
    Array, ArrayOfTables, Datetime, Formatted, InlineTable, Item, Table, TableLike, Value,
};

/// Internal serde field name used by `toml_edit` / `toml_datetime` for TOML datetimes.
const DATETIME_FIELD: &str = "$__toml_private_datetime";

/// A finite enum whose variants map to static TOML key names for [`EnumMap`].
///
/// Implemented by enum macros such as `OuroTheme`'s `roles!` (`SurfaceRole`, `GlassRole`).
///
/// ```
/// use ouro_config::{EnumMap, KeyEnum};
///
/// #[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// enum Role { Panel, Popup }
///
/// impl KeyEnum for Role {
///     const ALL: &'static [Self] = &[Self::Panel, Self::Popup];
///     fn name(self) -> &'static str {
///         match self {
///             Self::Panel => "panel",
///             Self::Popup => "popup",
///         }
///     }
/// }
///
/// let mut map = EnumMap::<Role, u8>::EMPTY;
/// map.insert(Role::Popup, 2);
/// map.insert(Role::Panel, 1);
/// assert_eq!(map.keys().collect::<Vec<_>>(), [Role::Panel, Role::Popup]);
/// ```
pub trait KeyEnum: Copy + 'static {
    /// Every variant in canonical display and serialisation order.
    const ALL: &'static [Self];

    /// Stable TOML key name of this variant.
    fn name(self) -> &'static str;
}

/// Rank of `key` inside `K::ALL`.
fn variant_rank<K: KeyEnum>(key: K) -> usize {
    let target = key.name();
    K::ALL
        .iter()
        .position(|v| v.name() == target)
        .unwrap_or(usize::MAX)
}

/// Enum-keyed map with every key optional, kept strictly in [`KeyEnum::ALL`] order.
///
/// Unknown variant names are refused during deserialisation.
///
/// ```
/// use ouro_config::{EnumMap, KeyEnum};
///
/// #[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// enum Side { Left, Right }
///
/// impl KeyEnum for Side {
///     const ALL: &'static [Self] = &[Self::Left, Self::Right];
///     fn name(self) -> &'static str {
///         match self {
///             Self::Left => "left",
///             Self::Right => "right",
///         }
///     }
/// }
///
/// const EMPTY: EnumMap<Side, u16> = EnumMap::EMPTY;
/// assert!(EMPTY.is_empty());
/// ```
pub struct EnumMap<K: KeyEnum, T> {
    entries: Vec<(K, T)>,
}

impl<K: KeyEnum, T> EnumMap<K, T> {
    /// An empty map, usable in `const` defaults of [`crate::section!`].
    pub const EMPTY: Self = Self {
        entries: Vec::new(),
    };

    /// Create an empty map.
    #[must_use]
    pub const fn new() -> Self {
        Self::EMPTY
    }

    /// Number of present entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no entries are present.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Look up `key`.
    #[must_use]
    pub fn get(&self, key: K) -> Option<&T> {
        let target = key.name();
        self.entries
            .iter()
            .find(|(k, _)| k.name() == target)
            .map(|(_, v)| v)
    }

    /// Mutable lookup of `key`.
    #[must_use]
    pub fn get_mut(&mut self, key: K) -> Option<&mut T> {
        let target = key.name();
        self.entries
            .iter_mut()
            .find(|(k, _)| k.name() == target)
            .map(|(_, v)| v)
    }

    /// Whether `key` is present.
    #[must_use]
    pub fn contains_key(&self, key: K) -> bool {
        self.get(key).is_some()
    }

    /// Insert or replace `key`, keeping entries in [`KeyEnum::ALL`] order.
    pub fn insert(&mut self, key: K, value: T) -> Option<T> {
        let target_name = key.name();
        if let Some((_, existing)) = self
            .entries
            .iter_mut()
            .find(|(k, _)| k.name() == target_name)
        {
            return Some(std::mem::replace(existing, value));
        }
        let target_rank = variant_rank(key);
        let pos = self
            .entries
            .iter()
            .position(|(k, _)| variant_rank(*k) > target_rank)
            .unwrap_or(self.entries.len());
        self.entries.insert(pos, (key, value));
        None
    }

    /// Remove `key` and return its previous value, if any.
    pub fn remove(&mut self, key: K) -> Option<T> {
        let target = key.name();
        let pos = self.entries.iter().position(|(k, _)| k.name() == target)?;
        Some(self.entries.remove(pos).1)
    }

    /// Iterate over `(key, &value)` pairs in [`KeyEnum::ALL`] order.
    pub fn iter(&self) -> impl Iterator<Item = (K, &T)> {
        self.entries.iter().map(|(k, v)| (*k, v))
    }

    /// Iterate over `(key, &mut value)` pairs in [`KeyEnum::ALL`] order.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (K, &mut T)> {
        self.entries.iter_mut().map(|(k, v)| (*k, v))
    }

    /// Iterate over present keys in [`KeyEnum::ALL`] order.
    pub fn keys(&self) -> impl Iterator<Item = K> + '_ {
        self.entries.iter().map(|(k, _)| *k)
    }

    /// Iterate over present values in [`KeyEnum::ALL`] order.
    pub fn values(&self) -> impl Iterator<Item = &T> {
        self.entries.iter().map(|(_, v)| v)
    }
}

impl<K: KeyEnum, T> Default for EnumMap<K, T> {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl<K: KeyEnum, T: Clone> Clone for EnumMap<K, T> {
    fn clone(&self) -> Self {
        Self {
            entries: self.entries.clone(),
        }
    }
}

impl<K: KeyEnum, T: PartialEq> PartialEq for EnumMap<K, T> {
    fn eq(&self, other: &Self) -> bool {
        self.entries.len() == other.entries.len()
            && self
                .entries
                .iter()
                .zip(&other.entries)
                .all(|((k1, v1), (k2, v2))| k1.name() == k2.name() && v1 == v2)
    }
}

impl<K: KeyEnum, T: Eq> Eq for EnumMap<K, T> {}

impl<K: KeyEnum, T: fmt::Debug> fmt::Debug for EnumMap<K, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        for (k, v) in &self.entries {
            map.entry(&k.name(), v);
        }
        map.finish()
    }
}

impl<K: KeyEnum, T> IntoIterator for EnumMap<K, T> {
    type Item = (K, T);
    type IntoIter = std::vec::IntoIter<(K, T)>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}

impl<'a, K: KeyEnum, T> IntoIterator for &'a EnumMap<K, T> {
    type Item = (K, &'a T);
    type IntoIter = std::iter::Map<std::slice::Iter<'a, (K, T)>, fn(&'a (K, T)) -> (K, &'a T)>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter().map(|(k, v)| (*k, v))
    }
}

impl<K: KeyEnum, T: Serialize> Serialize for EnumMap<K, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.entries.len()))?;
        for (k, v) in &self.entries {
            map.serialize_entry(k.name(), v)?;
        }
        map.end()
    }
}

impl<'de, K: KeyEnum, T: Deserialize<'de>> Deserialize<'de> for EnumMap<K, T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct EnumMapVisitor<K, T>(std::marker::PhantomData<(K, T)>);

        impl<'de, K: KeyEnum, T: Deserialize<'de>> Visitor<'de> for EnumMapVisitor<K, T> {
            type Value = EnumMap<K, T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a table keyed by enum variant names")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
                let mut out = EnumMap::EMPTY;
                while let Some(raw_key) = access.next_key::<String>()? {
                    let Some(&variant) = K::ALL.iter().find(|v| v.name() == raw_key) else {
                        return Err(serde::de::Error::custom("unknown variant"));
                    };
                    if out.contains_key(variant) {
                        return Err(serde::de::Error::duplicate_field(variant.name()));
                    }
                    let value = access.next_value::<T>()?;
                    out.insert(variant, value);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_map(EnumMapVisitor(std::marker::PhantomData))
    }
}

/// An opaque TOML table validated at runtime by its owner (e.g. external plugin settings).
///
/// Its [`fmt::Debug`] implementation prints only `DynamicTable(<N> entries)` so keys and values
/// are never exposed through debug formatting.
///
/// ```
/// use ouro_config::DynamicTable;
///
/// let empty = DynamicTable::new();
/// assert!(empty.is_empty());
/// assert_eq!(format!("{empty:?}"), "DynamicTable(0 entries)");
/// ```
#[derive(Clone, Default)]
pub struct DynamicTable(Table);

impl DynamicTable {
    /// An empty dynamic table.
    #[must_use]
    pub fn new() -> Self {
        Self(Table::new())
    }

    /// Number of top-level entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the table has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether `key` is present at the top level.
    #[must_use]
    pub fn contains_key(&self, key: &str) -> bool {
        self.0.contains_key(key)
    }

    /// Top-level key names in table order.
    pub fn keys(&self) -> impl Iterator<Item = &str> + '_ {
        self.0.iter().map(|(k, _)| k)
    }

    /// Top-level string value at `key`, if present and a string.
    #[must_use]
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(Item::as_str)
    }

    /// Top-level integer value at `key`, if present and an integer.
    #[must_use]
    pub fn get_i64(&self, key: &str) -> Option<i64> {
        self.0.get(key).and_then(Item::as_integer)
    }

    /// Top-level floating-point value at `key`, if present and a float.
    #[must_use]
    pub fn get_f64(&self, key: &str) -> Option<f64> {
        self.0.get(key).and_then(Item::as_float)
    }

    /// Top-level boolean value at `key`, if present and a bool.
    #[must_use]
    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.0.get(key).and_then(Item::as_bool)
    }

    /// Nested table at `key`, cloned into a [`DynamicTable`].
    #[must_use]
    pub fn get_table(&self, key: &str) -> Option<Self> {
        let item = self.0.get(key)?;
        match item {
            Item::Table(t) => Some(Self(t.clone())),
            Item::Value(Value::InlineTable(it)) => Some(Self(it.clone().into_table())),
            _ => None,
        }
    }

    /// Render the table as TOML text, preserving datetimes and special floats (including `-nan`).
    #[must_use]
    pub fn to_toml_string(&self) -> String {
        toml_edit::DocumentMut::from(self.0.clone()).to_string()
    }
}

impl fmt::Debug for DynamicTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DynamicTable({} entries)", self.0.len())
    }
}

impl PartialEq for DynamicTable {
    fn eq(&self, other: &Self) -> bool {
        table_like_eq(&self.0, &other.0)
    }
}

impl Eq for DynamicTable {}

impl Serialize for DynamicTable {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_table_like(&self.0, serializer)
    }
}

impl<'de> Deserialize<'de> for DynamicTable {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TableVisitor;

        impl<'de> Visitor<'de> for TableVisitor {
            type Value = DynamicTable;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a TOML table")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
                let mut entries = Vec::new();
                while let Some((k, v)) = access.next_entry::<String, DynamicItem>()? {
                    entries.push((k, v.0));
                }
                Ok(DynamicTable(build_table(entries)))
            }
        }

        deserializer.deserialize_map(TableVisitor)
    }
}

/// Wrapper for serialising a [`toml_edit::Item`] via serde.
struct ItemRef<'a>(&'a Item);

impl Serialize for ItemRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Item::None => serializer.serialize_none(),
            Item::Value(v) => ValueRef(v).serialize(serializer),
            Item::Table(t) => serialize_table_like(t, serializer),
            Item::ArrayOfTables(aot) => {
                let mut seq = serializer.serialize_seq(Some(aot.len()))?;
                for table in aot {
                    seq.serialize_element(&TableLikeRef(table))?;
                }
                seq.end()
            }
        }
    }
}

/// Wrapper for serialising a [`toml_edit::Value`] via serde.
struct ValueRef<'a>(&'a Value);

impl Serialize for ValueRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Value::String(s) => serializer.serialize_str(s.value()),
            Value::Integer(i) => serializer.serialize_i64(*i.value()),
            Value::Float(f) => serializer.serialize_f64(*f.value()),
            Value::Boolean(b) => serializer.serialize_bool(*b.value()),
            Value::Datetime(dt) => dt.value().serialize(serializer),
            Value::Array(arr) => {
                let mut seq = serializer.serialize_seq(Some(arr.len()))?;
                for elem in arr {
                    seq.serialize_element(&ValueRef(elem))?;
                }
                seq.end()
            }
            Value::InlineTable(it) => serialize_table_like(it, serializer),
        }
    }
}

/// Wrapper for serialising any [`TableLike`] as a serde map.
struct TableLikeRef<'a>(&'a dyn TableLike);

impl Serialize for TableLikeRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_table_like(self.0, serializer)
    }
}

fn serialize_table_like<S: Serializer>(
    table: &dyn TableLike,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let mut map = serializer.serialize_map(Some(table.len()))?;
    for (k, item) in table.iter() {
        map.serialize_entry(k, &ItemRef(item))?;
    }
    map.end()
}

/// Deserialiser target for any TOML item inside a [`DynamicTable`].
struct DynamicItem(Item);

impl<'de> Deserialize<'de> for DynamicItem {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ItemVisitor;

        impl<'de> Visitor<'de> for ItemVisitor {
            type Value = DynamicItem;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any TOML value or table")
            }

            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(DynamicItem(Item::Value(Value::from(v))))
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(DynamicItem(Item::Value(Value::from(v))))
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                let i = i64::try_from(v).map_err(|_| E::custom("integer out of TOML i64 range"))?;
                Ok(DynamicItem(Item::Value(Value::from(i))))
            }

            fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
                Ok(DynamicItem(Item::Value(Value::from(v))))
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(DynamicItem(Item::Value(Value::from(v))))
            }

            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(DynamicItem(Item::Value(Value::from(v))))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(elem) = seq.next_element::<DynamicItem>()? {
                    items.push(elem.0);
                }
                if !items.is_empty() && items.iter().all(Item::is_table) {
                    let mut aot = ArrayOfTables::new();
                    for item in items {
                        if let Item::Table(t) = item {
                            aot.push(t);
                        }
                    }
                    return Ok(DynamicItem(Item::ArrayOfTables(aot)));
                }
                let mut arr = Array::new();
                for item in items {
                    arr.push(item_into_value(item));
                }
                Ok(DynamicItem(Item::Value(Value::Array(arr))))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
                let Some((first_key, first_val)) = access.next_entry::<String, DynamicItem>()?
                else {
                    return Ok(DynamicItem(Item::Value(Value::InlineTable(
                        InlineTable::new(),
                    ))));
                };
                if first_key == DATETIME_FIELD
                    && let Item::Value(Value::String(ref raw)) = first_val.0
                    && let Ok(dt) = raw.value().parse::<Datetime>()
                {
                    if let Some((next_key, next_val)) =
                        access.next_entry::<String, DynamicItem>()?
                    {
                        let mut entries = vec![(first_key, first_val.0), (next_key, next_val.0)];
                        while let Some((k, v)) = access.next_entry::<String, DynamicItem>()? {
                            entries.push((k, v.0));
                        }
                        return Ok(DynamicItem(Item::Table(build_table(entries))));
                    }
                    return Ok(DynamicItem(Item::Value(Value::Datetime(Formatted::new(
                        dt,
                    )))));
                }
                let mut entries = vec![(first_key, first_val.0)];
                while let Some((k, v)) = access.next_entry::<String, DynamicItem>()? {
                    entries.push((k, v.0));
                }
                Ok(DynamicItem(Item::Table(build_table(entries))))
            }
        }

        deserializer.deserialize_any(ItemVisitor)
    }
}

/// Build a [`Table`] placing scalar/value items before sub-table and array-of-tables items so
/// `Table::to_string()` always emits valid TOML without mis-scoping scalar keys.
fn build_table(entries: Vec<(String, Item)>) -> Table {
    let mut table = Table::new();
    let mut deferred = Vec::new();
    for (k, v) in entries {
        if matches!(v, Item::Table(_) | Item::ArrayOfTables(_)) {
            deferred.push((k, v));
        } else {
            table.insert(&k, v);
        }
    }
    for (k, v) in deferred {
        table.insert(&k, v);
    }
    table
}

/// Convert an `Item` into a `Value` for placement inside a TOML array.
fn item_into_value(item: Item) -> Value {
    match item {
        Item::Value(v) => v,
        Item::Table(t) => Value::InlineTable(table_into_inline(t)),
        Item::ArrayOfTables(aot) => {
            let mut arr = Array::new();
            for t in aot {
                arr.push(Value::InlineTable(table_into_inline(t)));
            }
            Value::Array(arr)
        }
        Item::None => Value::InlineTable(InlineTable::new()),
    }
}

/// Recursively convert a `Table` into an `InlineTable`.
fn table_into_inline(table: Table) -> InlineTable {
    let mut inline = InlineTable::new();
    for (k, v) in table {
        inline.insert(k, item_into_value(v));
    }
    inline
}

/// Semantic equality between two optional TOML items, ignoring formatting/quotes/decor.
pub(crate) fn items_semantically_equal(a: Option<&Item>, b: Option<&Item>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => item_eq(a, b),
        _ => false,
    }
}

/// Semantic equality between two TOML items.
fn item_eq(a: &Item, b: &Item) -> bool {
    if let (Some(ta), Some(tb)) = (a.as_table_like(), b.as_table_like()) {
        return table_like_eq(ta, tb);
    }
    match (a, b) {
        (Item::None, Item::None) => true,
        (Item::Value(va), Item::Value(vb)) => value_eq(va, vb),
        (Item::ArrayOfTables(aa), Item::ArrayOfTables(ab)) => {
            aa.len() == ab.len()
                && aa
                    .iter()
                    .zip(ab.iter())
                    .all(|(ta, tb)| table_like_eq(ta, tb))
        }
        (Item::ArrayOfTables(aot), Item::Value(Value::Array(arr)))
        | (Item::Value(Value::Array(arr)), Item::ArrayOfTables(aot)) => {
            aot.len() == arr.len()
                && aot
                    .iter()
                    .zip(arr.iter())
                    .all(|(t, v)| v.as_inline_table().is_some_and(|it| table_like_eq(t, it)))
        }
        _ => false,
    }
}

/// Semantic equality between two TOML tables (standard or inline).
fn table_like_eq(a: &dyn TableLike, b: &dyn TableLike) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .all(|(k, va)| b.get(k).is_some_and(|vb| item_eq(va, vb)))
}

/// Semantic equality between two TOML values (distinguishing `nan` from `-nan`).
fn value_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::String(sa), Value::String(sb)) => sa.value() == sb.value(),
        (Value::Integer(ia), Value::Integer(ib)) => ia.value() == ib.value(),
        (Value::Float(fa), Value::Float(fb)) => float_eq(*fa.value(), *fb.value()),
        (Value::Boolean(ba), Value::Boolean(bb)) => ba.value() == bb.value(),
        (Value::Datetime(da), Value::Datetime(db)) => da.value() == db.value(),
        (Value::Array(aa), Value::Array(ab)) => {
            aa.len() == ab.len() && aa.iter().zip(ab.iter()).all(|(x, y)| value_eq(x, y))
        }
        (Value::InlineTable(ta), Value::InlineTable(tb)) => table_like_eq(ta, tb),
        _ => false,
    }
}

/// Float equality that treats `nan == nan`, `-nan == -nan`, and `nan != -nan`.
fn float_eq(a: f64, b: f64) -> bool {
    if a.is_nan() && b.is_nan() {
        a.is_sign_negative() == b.is_sign_negative()
    } else {
        a == b && a.is_sign_negative() == b.is_sign_negative()
    }
}

#[cfg(feature = "schema")]
impl<K: KeyEnum, T: schemars::JsonSchema> schemars::JsonSchema for EnumMap<K, T> {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        let full = std::any::type_name::<K>();
        let short = full.rsplit("::").next().unwrap_or(full);
        std::borrow::Cow::Owned(format!("EnumMap_{short}_{}", T::schema_name()))
    }

    fn schema_id() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Owned(format!(
            "ouro_config::EnumMap<{}, {}>",
            std::any::type_name::<K>(),
            T::schema_id()
        ))
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let mut properties = serde_json::Map::new();
        for &variant in K::ALL {
            let sub = generator.subschema_for::<T>();
            properties.insert(variant.name().to_owned(), sub.into());
        }
        let mut obj = serde_json::Map::new();
        obj.insert(
            "type".to_owned(),
            serde_json::Value::String("object".to_owned()),
        );
        obj.insert(
            "properties".to_owned(),
            serde_json::Value::Object(properties),
        );
        obj.insert(
            "additionalProperties".to_owned(),
            serde_json::Value::Bool(false),
        );
        schemars::Schema::from(obj)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for DynamicTable {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("DynamicTable")
    }

    fn schema_id() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("ouro_config::DynamicTable")
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let mut obj = serde_json::Map::new();
        obj.insert(
            "type".to_owned(),
            serde_json::Value::String("object".to_owned()),
        );
        obj.insert(
            "additionalProperties".to_owned(),
            serde_json::Value::Bool(true),
        );
        obj.insert(
            "description".to_owned(),
            serde_json::Value::String(
                "Opaque TOML table validated at runtime by its owning module.".to_owned(),
            ),
        );
        schemars::Schema::from(obj)
    }
}
