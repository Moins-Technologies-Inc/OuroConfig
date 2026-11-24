//! `KeyEnum`, `EnumMap<K, T>`, and `DynamicTable` (CORE-003 slice 2, issue #8).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

use ouro_config::__private::toml_edit;
use ouro_config::{
    ConfigDirs, ConfigWarning, DynamicTable, EnumMap, KeyEnum, OpenOptions, Registry, Store,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SurfaceRole {
    Bar,
    Panel,
    Popup,
    Tooltip,
    Osd,
}

impl KeyEnum for SurfaceRole {
    const ALL: &'static [Self] = &[
        Self::Bar,
        Self::Panel,
        Self::Popup,
        Self::Tooltip,
        Self::Osd,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Bar => "bar",
            Self::Panel => "panel",
            Self::Popup => "popup",
            Self::Tooltip => "tooltip",
            Self::Osd => "osd",
        }
    }
}

ouro_config::section_type! {
    /// One surface role's render overrides.
    pub struct SurfaceRender {
        /// Optional look override.
        look: Option<String> = None;
    }
}

ouro_config::section! {
    /// Test section combining `EnumMap` and `DynamicTable`.
    pub struct TypesConfig in "types_test" (version = 1) {
        /// Per-surface overrides.
        surfaces: EnumMap<SurfaceRole, SurfaceRender> = EnumMap::EMPTY, reload = hot, ui = group;
        /// External module opaque settings.
        external: DynamicTable = DynamicTable::new(), reload = hot, ui = group;
    }
}

#[test]
fn enum_map_empty_default_and_mutations() {
    const EMPTY: EnumMap<SurfaceRole, u32> = EnumMap::EMPTY;
    assert!(EMPTY.is_empty());
    assert_eq!(EMPTY.len(), 0);
    assert_eq!(EMPTY, EnumMap::default());

    let mut map: EnumMap<SurfaceRole, u32> = EnumMap::new();
    assert_eq!(map.insert(SurfaceRole::Osd, 5), None);
    assert_eq!(map.insert(SurfaceRole::Bar, 1), None);
    assert_eq!(map.insert(SurfaceRole::Osd, 50), Some(5));
    assert_eq!(map.len(), 2);
    assert!(map.contains_key(SurfaceRole::Bar));
    assert!(!map.contains_key(SurfaceRole::Popup));
    assert_eq!(map.get(SurfaceRole::Osd), Some(&50));
    if let Some(v) = map.get_mut(SurfaceRole::Bar) {
        *v = 10;
    }
    // Iteration follows `K::ALL` declaration order regardless of insertion order.
    let pairs: Vec<_> = map.iter().map(|(k, v)| (k, *v)).collect();
    assert_eq!(pairs, [(SurfaceRole::Bar, 10), (SurfaceRole::Osd, 50)]);
    assert_eq!(map.remove(SurfaceRole::Bar), Some(10));
    assert_eq!(map.len(), 1);
}

#[test]
fn enum_map_deserializes_and_serializes_in_declaration_order() {
    let raw = r#"
[osd]
look = "solid"

[bar]
look = "glass"
"#;
    let map: EnumMap<SurfaceRole, SurfaceRender> = toml_edit::de::from_str(raw).unwrap();
    assert_eq!(map.len(), 2);
    assert_eq!(
        map.get(SurfaceRole::Bar).and_then(|s| s.look.as_deref()),
        Some("glass")
    );
    assert_eq!(
        map.get(SurfaceRole::Osd).and_then(|s| s.look.as_deref()),
        Some("solid")
    );
    assert_eq!(map.get(SurfaceRole::Panel), None);

    let keys: Vec<_> = map.iter().map(|(k, _)| k.name()).collect();
    assert_eq!(keys, ["bar", "osd"]);

    let serialized = toml_edit::ser::to_string(&map).unwrap();
    let roundtrip: EnumMap<SurfaceRole, SurfaceRender> =
        toml_edit::de::from_str(&serialized).unwrap();
    assert_eq!(roundtrip, map);
}

#[test]
fn enum_map_refuses_unknown_variant() {
    let raw = "[bogus]\nlook = \"glass\"\n";
    let err = toml_edit::de::from_str::<EnumMap<SurfaceRole, SurfaceRender>>(raw).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("bogus") && msg.contains("bar") && msg.contains("panel"),
        "{msg}"
    );
}

#[test]
fn dynamic_table_round_trips_nested_toml_structures() {
    let raw = r#"
flag = true
count = 42
ratio = 1.5
label = "wifi"
tags = ["a", "b"]
inline = { x = 1, y = "two" }

[nested]
enabled = false
ports = [80, 443]
"#;
    let table: DynamicTable = toml_edit::de::from_str(raw).unwrap();
    assert!(!table.is_empty());
    assert_eq!(table.get("count").and_then(|v| v.as_integer()), Some(42));
    assert_eq!(table.get("label").and_then(|v| v.as_str()), Some("wifi"));
    assert_eq!(
        table
            .as_table()
            .get("nested")
            .and_then(|n| n.get("enabled"))
            .and_then(|v| v.as_bool()),
        Some(false)
    );

    let encoded = toml_edit::ser::to_string(&table).unwrap();
    let decoded: DynamicTable = toml_edit::de::from_str(&encoded).unwrap();
    assert_eq!(decoded, table);

    let empty = DynamicTable::new();
    assert!(empty.is_empty());
    assert_eq!(empty, DynamicTable::default());
}

#[test]
fn enum_map_and_dynamic_table_merge_across_store_layers() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    std::fs::create_dir_all(base.join("config/ouro/presets")).unwrap();
    std::fs::write(
        base.join("config/ouro/presets/moinstech.toml"),
        "[types_test.surfaces.bar]\nlook = \"glass\"\n[types_test.external]\na = 1\nb = \"preset\"\n",
    )
    .unwrap();
    std::fs::write(
        base.join("config/ouro/config.toml"),
        "[types_test.surfaces.panel]\nlook = \"solid\"\n[types_test.external]\nb = \"user\"\nc = [1, 2]\n",
    )
    .unwrap();

    let registry = Registry::builder().with::<TypesConfig>().build().unwrap();
    let opts = OpenOptions::user(ouro_config::app_name!("types"), ConfigDirs::under(base));
    let (store, warnings) = Store::open(&opts, &registry).unwrap();
    assert!(
        !warnings
            .iter()
            .any(|w| matches!(w, ConfigWarning::Broken { .. })),
        "{warnings:?}"
    );
    let cfg = store.get::<TypesConfig>().unwrap();
    assert_eq!(
        cfg.surfaces()
            .get(SurfaceRole::Bar)
            .and_then(|s| s.look.as_deref()),
        Some("glass")
    );
    assert_eq!(
        cfg.surfaces()
            .get(SurfaceRole::Panel)
            .and_then(|s| s.look.as_deref()),
        Some("solid")
    );
    assert_eq!(
        cfg.external().get("a").and_then(|v| v.as_integer()),
        Some(1)
    );
    assert_eq!(
        cfg.external().get("b").and_then(|v| v.as_str()),
        Some("user")
    );
}
