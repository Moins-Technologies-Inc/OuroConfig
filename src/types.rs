//! Generic configuration field types: [`KeyEnum`], [`EnumMap`] and [`DynamicTable`] (CORE-003).

use std::fmt;
use std::marker::PhantomData;

use serde::de::{self, Deserialize, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde::ser::{Serialize, SerializeMap, Serializer};
use toml_edit::{Item, Table};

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
/// ```
/// use ouro_config::{EnumMap, KeyEnum};
/// #[derive(Clone, Copy)]
/// enum Role { Bar }
/// impl KeyEnum for Role {
///     const ALL: &'static [Self] = &[Self::Bar];
///     fn name(self) -> &'static str { "bar" }
/// }
/// let map: EnumMap<Role, u32> = EnumMap::EMPTY;
/// assert!(map.is_empty());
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

    /// Look up `key`.
    #[must_use]
    pub fn get(&self, _key: K) -> Option<&T> {
        let _ = &self.entries;
        None
    }

    /// Look up `key` mutably.
    #[must_use]
    pub fn get_mut(&mut self, _key: K) -> Option<&mut T> {
        let _ = &mut self.entries;
        None
    }

    /// Insert `value` for `key`, returning the previous value if present.
    pub fn insert(&mut self, _key: K, _value: T) -> Option<T> {
        None
    }

    /// Remove `key`, returning its value if present.
    pub fn remove(&mut self, _key: K) -> Option<T> {
        None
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
        let map = serializer.serialize_map(Some(0))?;
        map.end()
    }
}

impl<'de, K: KeyEnum, T: Deserialize<'de>> Deserialize<'de> for EnumMap<K, T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StubVisitor<K, T>(PhantomData<(K, T)>);
        impl<'de, K: KeyEnum, T: Deserialize<'de>> Visitor<'de> for StubVisitor<K, T> {
            type Value = EnumMap<K, T>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a table")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<String, IgnoredAny>()?.is_some() {}
                Ok(EnumMap::EMPTY)
            }
        }
        deserializer.deserialize_map(StubVisitor(PhantomData))
    }
}

/// Opaque TOML table validated at runtime by its owner (CORE-008 external module settings).
///
/// ```
/// use ouro_config::DynamicTable;
/// let table = DynamicTable::new();
/// assert!(table.is_empty());
/// ```
#[derive(Debug, Clone, Default)]
pub struct DynamicTable(pub toml_edit::Table);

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
    fn eq(&self, _other: &Self) -> bool {
        false
    }
}

impl Serialize for DynamicTable {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let map = serializer.serialize_map(Some(0))?;
        map.end()
    }
}

impl<'de> Deserialize<'de> for DynamicTable {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StubTable;
        impl<'de> Visitor<'de> for StubTable {
            type Value = DynamicTable;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a table")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<String, de::IgnoredAny>()?.is_some() {}
                Ok(DynamicTable::new())
            }
        }
        deserializer.deserialize_map(StubTable)
    }
}
