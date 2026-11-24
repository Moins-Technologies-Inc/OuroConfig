//! Generic configuration field types: [`KeyEnum`], [`EnumMap`] and [`DynamicTable`] (CORE-003).

use std::fmt;
use std::marker::PhantomData;

use serde::de::{self, Deserialize, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::ser::{Serialize, SerializeMap, SerializeSeq, Serializer};
use toml_edit::{Array, InlineTable, Item, Table, TableLike, Value};

/// An enum whose variants serve as keys of an [`EnumMap`].
///
/// ```
/// use ouro_config::KeyEnum;
/// #[derive(Clone, Copy)]
/// enum Role { Bar, Panel }
/// impl KeyEnum for Role {
///     const ALL: &'static [Self] = &[Self::Bar, Self::Panel];
///     fn name(self) -> &'static str {
///         match self { Self::Bar => "bar", Self::Panel => "panel" }
///     }
/// }
/// assert_eq!(Role::ALL.len(), 2);
/// ```
pub trait KeyEnum: Copy + 'static {
    /// Every variant of the enum, in declaration order.
    const ALL: &'static [Self];
    /// Canonical TOML key name for this variant.
    fn name(self) -> &'static str;
}

/// Enum-keyed map with every key optional (`render.surfaces`, `theme.*.glass`).
///
/// Entries are kept in [`KeyEnum::ALL`] declaration order, unknown keys are refused during
/// deserialisation, and [`EnumMap::EMPTY`] is usable as a `const` default in [`crate::section!`].
///
/// ```
/// use ouro_config::{EnumMap, KeyEnum};
/// #[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// enum Role { Bar, Panel }
/// impl KeyEnum for Role {
///     const ALL: &'static [Self] = &[Self::Bar, Self::Panel];
///     fn name(self) -> &'static str {
///         match self { Self::Bar => "bar", Self::Panel => "panel" }
///     }
/// }
/// let mut map: EnumMap<Role, u32> = EnumMap::EMPTY;
/// map.insert(Role::Panel, 2);
/// map.insert(Role::Bar, 1);
/// assert_eq!(map.get(Role::Bar), Some(&1));
/// assert_eq!(map.iter().map(|(k, _)| k).collect::<Vec<_>>(), [Role::Bar, Role::Panel]);
/// ```
pub struct EnumMap<K: KeyEnum, T> {
    entries: Vec<(K, T)>,
}

impl<K: KeyEnum, T> EnumMap<K, T> {
    /// An empty [`EnumMap`] usable as a `section!` default expression.
    pub const EMPTY: Self = Self {
        entries: Vec::new(),
    };

    /// Create an empty map.
    #[must_use]
    pub const fn new() -> Self {
        Self::EMPTY
    }

    /// Declaration-order index of `key` in `K::ALL`.
    fn rank(key: K) -> usize {
        let name = key.name();
        K::ALL
            .iter()
            .position(|k| k.name() == name)
            .unwrap_or(usize::MAX)
    }

    /// Look up `key`.
    #[must_use]
    pub fn get(&self, key: K) -> Option<&T> {
        let name = key.name();
        self.entries
            .iter()
            .find(|(k, _)| k.name() == name)
            .map(|(_, v)| v)
    }

    /// Look up `key` mutably.
    #[must_use]
    pub fn get_mut(&mut self, key: K) -> Option<&mut T> {
        let name = key.name();
        self.entries
            .iter_mut()
            .find(|(k, _)| k.name() == name)
            .map(|(_, v)| v)
    }

    /// Insert `value` for `key`, maintaining `K::ALL` order, and return any previous value.
    pub fn insert(&mut self, key: K, value: T) -> Option<T> {
        let name = key.name();
        if let Some((_, existing)) = self.entries.iter_mut().find(|(k, _)| k.name() == name) {
            return Some(std::mem::replace(existing, value));
        }
        let target_rank = Self::rank(key);
        let pos = self
            .entries
            .iter()
            .position(|(k, _)| Self::rank(*k) > target_rank)
            .unwrap_or(self.entries.len());
        self.entries.insert(pos, (key, value));
        None
    }

    /// Remove `key`, returning its value if present.
    pub fn remove(&mut self, key: K) -> Option<T> {
        let name = key.name();
        let pos = self.entries.iter().position(|(k, _)| k.name() == name)?;
        Some(self.entries.remove(pos).1)
    }

    /// Whether `key` has a value.
    #[must_use]
    pub fn contains_key(&self, key: K) -> bool {
        self.get(key).is_some()
    }

    /// Number of populated entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no entries are set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterate over `(key, &value)` in `K::ALL` declaration order.
    pub fn iter(&self) -> impl Iterator<Item = (K, &T)> {
        self.entries.iter().map(|(k, v)| (*k, v))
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

impl<K: KeyEnum, T: fmt::Debug> fmt::Debug for EnumMap<K, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        for (k, v) in &self.entries {
            map.entry(&k.name(), v);
        }
        map.finish()
    }
}

impl<K: KeyEnum, T: PartialEq> PartialEq for EnumMap<K, T> {
    fn eq(&self, other: &Self) -> bool {
        self.entries.len() == other.entries.len()
            && self
                .entries
                .iter()
                .zip(&other.entries)
                .all(|((ka, va), (kb, vb))| ka.name() == kb.name() && va == vb)
    }
}

impl<K: KeyEnum, T: Eq> Eq for EnumMap<K, T> {}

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
        struct EnumKeySeed<K>(PhantomData<K>);

        impl<'de, K: KeyEnum> DeserializeSeed<'de> for EnumKeySeed<K> {
            type Value = K;

            fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<K, D::Error> {
                let raw_key = String::deserialize(deserializer)?;
                K::ALL
                    .iter()
                    .copied()
                    .find(|k| k.name() == raw_key)
                    .ok_or_else(|| {
                        let expected: Vec<&str> = K::ALL.iter().map(|k| k.name()).collect();
                        if crate::secret::is_secret_ref_string(&raw_key) {
                            de::Error::custom(format!(
                                "unknown variant (<ref>), expected one of {}",
                                expected.join(", ")
                            ))
                        } else {
                            de::Error::custom(format!(
                                "unknown variant `{raw_key}`, expected one of {}",
                                expected.join(", ")
                            ))
                        }
                    })
            }
        }

        struct EnumMapVisitor<K, T>(PhantomData<(K, T)>);

        impl<'de, K: KeyEnum, T: Deserialize<'de>> Visitor<'de> for EnumMapVisitor<K, T> {
            type Value = EnumMap<K, T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a table keyed by enum variant names")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
                let mut out = EnumMap::new();
                while let Some(variant) = access.next_key_seed(EnumKeySeed::<K>(PhantomData))? {
                    if out.contains_key(variant) {
                        return Err(de::Error::duplicate_field(variant.name()));
                    }
                    let value = access.next_value::<T>()?;
                    out.insert(variant, value);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_map(EnumMapVisitor(PhantomData))
    }
}

/// Opaque TOML table validated at runtime by its owner (CORE-008 external module settings).
///
/// [`fmt::Debug`] redacts any [`crate::SecretRef`] URI string values and key names (invariant
/// I1(e)). Note: TOML `Datetime` values round-trip via `toml_edit`'s internal
/// `$__toml_private_datetime` serde sentinel, so literal 1-entry tables using that reserved key
/// name are not distinct from TOML datetimes when round-tripped through serde (B2-F13).
///
/// ```
/// use ouro_config::DynamicTable;
/// let mut table = DynamicTable::new();
/// table.as_table_mut().insert("enabled", toml_edit::value(true));
/// assert_eq!(table.len(), 1);
/// ```
#[derive(Clone, Default)]
pub struct DynamicTable(toml_edit::Table);

impl fmt::Debug for DynamicTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe = crate::secret::redact_table_for_debug(&self.0);
        f.debug_tuple("DynamicTable").field(&safe).finish()
    }
}

impl DynamicTable {
    /// Create an empty dynamic table.
    #[must_use]
    pub fn new() -> Self {
        Self(Table::new())
    }

    /// Wrap an existing [`toml_edit::Table`].
    #[must_use]
    pub fn from_table(table: Table) -> Self {
        Self(table)
    }

    /// Unwrap the inner [`toml_edit::Table`].
    #[must_use]
    pub fn into_table(self) -> Table {
        self.0
    }

    /// Borrow the inner [`toml_edit::Table`].
    #[must_use]
    pub fn as_table(&self) -> &Table {
        &self.0
    }

    /// Mutably borrow the inner [`toml_edit::Table`].
    #[must_use]
    pub fn as_table_mut(&mut self) -> &mut Table {
        &mut self.0
    }

    /// Look up a top-level entry by key.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Item> {
        self.0.get(key)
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
}

impl From<Table> for DynamicTable {
    fn from(table: Table) -> Self {
        Self(table)
    }
}

impl From<DynamicTable> for Table {
    fn from(table: DynamicTable) -> Self {
        table.0
    }
}

impl PartialEq for DynamicTable {
    fn eq(&self, other: &Self) -> bool {
        table_like_eq(&self.0, &other.0)
    }
}

/// Semantic equality on TOML tables, ignoring formatting and trivia.
fn table_like_eq(a: &dyn TableLike, b: &dyn TableLike) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .all(|(k, va)| b.get(k).is_some_and(|vb| item_eq(va, vb)))
}

/// Semantic equality on TOML items.
pub(crate) fn item_eq(a: &Item, b: &Item) -> bool {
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
        (Item::ArrayOfTables(aa), Item::Value(Value::Array(ab)))
        | (Item::Value(Value::Array(ab)), Item::ArrayOfTables(aa)) => {
            aa.len() == ab.len()
                && aa
                    .iter()
                    .zip(ab.iter())
                    .all(|(ta, vb)| vb.as_inline_table().is_some_and(|tb| table_like_eq(ta, tb)))
        }
        _ => false,
    }
}

/// Semantic equality on TOML values.
fn value_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::String(x), Value::String(y)) => x.value() == y.value(),
        (Value::Integer(x), Value::Integer(y)) => x.value() == y.value(),
        (Value::Float(x), Value::Float(y)) => {
            (x.value().is_nan() && y.value().is_nan()) || x.value().to_bits() == y.value().to_bits()
        }
        (Value::Boolean(x), Value::Boolean(y)) => x.value() == y.value(),
        (Value::Datetime(x), Value::Datetime(y)) => x.value().to_string() == y.value().to_string(),
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y.iter()).all(|(va, vb)| value_eq(va, vb))
        }
        (Value::InlineTable(x), Value::InlineTable(y)) => table_like_eq(x, y),
        _ => false,
    }
}

/// Wrapper for serialising a [`toml_edit::Item`].
struct SerItem<'a>(&'a Item);

impl Serialize for SerItem<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Item::None => serializer.serialize_unit(),
            Item::Value(v) => SerValue(v).serialize(serializer),
            Item::Table(t) => SerTable(t).serialize(serializer),
            Item::ArrayOfTables(aot) => {
                let mut seq = serializer.serialize_seq(Some(aot.len()))?;
                for table in aot.iter() {
                    seq.serialize_element(&SerTable(table))?;
                }
                seq.end()
            }
        }
    }
}

/// Wrapper for serialising any [`TableLike`].
struct SerTable<'a>(&'a dyn TableLike);

impl Serialize for SerTable<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (k, v) in self.0.iter() {
            map.serialize_entry(k, &SerItem(v))?;
        }
        map.end()
    }
}

/// Wrapper for serialising a [`toml_edit::Value`].
struct SerValue<'a>(&'a Value);

impl Serialize for SerValue<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Value::String(s) => serializer.serialize_str(s.value()),
            Value::Integer(i) => serializer.serialize_i64(*i.value()),
            Value::Float(f) => serializer.serialize_f64(*f.value()),
            Value::Boolean(b) => serializer.serialize_bool(*b.value()),
            Value::Datetime(d) => d.value().serialize(serializer),
            Value::Array(arr) => {
                let mut seq = serializer.serialize_seq(Some(arr.len()))?;
                for elem in arr.iter() {
                    seq.serialize_element(&SerValue(elem))?;
                }
                seq.end()
            }
            Value::InlineTable(inline) => SerTable(inline).serialize(serializer),
        }
    }
}

impl Serialize for DynamicTable {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        SerTable(&self.0).serialize(serializer)
    }
}

/// Deserialise any TOML-representable serde value into a [`toml_edit::Item`].
struct DeItem(Item);

impl<'de> Deserialize<'de> for DeItem {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ItemVisitor;

        impl<'de> Visitor<'de> for ItemVisitor {
            type Value = DeItem;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a TOML value or table")
            }

            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(DeItem(Item::Value(Value::from(v))))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(DeItem(Item::Value(Value::from(v))))
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                let signed = i64::try_from(v)
                    .map_err(|_| E::custom("integer exceeds TOML signed 64-bit range"))?;
                Ok(DeItem(Item::Value(Value::from(signed))))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                Ok(DeItem(Item::Value(Value::from(v))))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(DeItem(Item::Value(Value::from(v))))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(DeItem(Item::Value(Value::from(v))))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut arr = Array::new();
                while let Some(elem) = seq.next_element::<DeItem>()? {
                    let val = item_into_value(elem.0).map_err(de::Error::custom)?;
                    arr.push(val);
                }
                Ok(DeItem(Item::Value(Value::Array(arr))))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                const DATETIME_FIELD: &str = "$__toml_private_datetime";
                let mut table = Table::new();
                if let Some((first_k, first_v)) = map.next_entry::<String, DeItem>()? {
                    if first_k == DATETIME_FIELD
                        && let Some(raw_dt) = first_v.0.as_str()
                    {
                        if let Some((second_k, second_v)) = map.next_entry::<String, DeItem>()? {
                            table.insert(&first_k, first_v.0);
                            table.insert(&second_k, second_v.0);
                        } else {
                            let dt = raw_dt
                                .parse::<toml_edit::Datetime>()
                                .map_err(|_| de::Error::custom("invalid TOML datetime value"))?;
                            return Ok(DeItem(Item::Value(Value::from(dt))));
                        }
                    } else {
                        table.insert(&first_k, first_v.0);
                    }
                }
                while let Some((k, v)) = map.next_entry::<String, DeItem>()? {
                    table.insert(&k, v.0);
                }
                Ok(DeItem(Item::Table(table)))
            }
        }

        deserializer.deserialize_any(ItemVisitor)
    }
}

/// Convert a [`toml_edit::Item`] into a [`toml_edit::Value`] (turning tables into inline tables
/// when nested inside an array).
fn item_into_value(item: Item) -> Result<Value, &'static str> {
    match item {
        Item::Value(v) => Ok(v),
        Item::Table(t) => Ok(Value::InlineTable(table_into_inline(t)?)),
        Item::ArrayOfTables(aot) => {
            let mut arr = Array::new();
            for t in aot {
                arr.push(Value::InlineTable(table_into_inline(t)?));
            }
            Ok(Value::Array(arr))
        }
        Item::None => Err("cannot represent empty TOML item inside an array"),
    }
}

/// Convert a [`Table`] into an [`InlineTable`] recursively.
fn table_into_inline(table: Table) -> Result<InlineTable, &'static str> {
    let mut inline = InlineTable::new();
    for (k, v) in table {
        inline.insert(&k, item_into_value(v)?);
    }
    Ok(inline)
}

impl<'de> Deserialize<'de> for DynamicTable {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TableVisitor;

        impl<'de> Visitor<'de> for TableVisitor {
            type Value = DynamicTable;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a TOML table")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut table = Table::new();
                while let Some((k, v)) = map.next_entry::<String, DeItem>()? {
                    table.insert(&k, v.0);
                }
                Ok(DynamicTable(table))
            }
        }

        deserializer.deserialize_map(TableVisitor)
    }
}
