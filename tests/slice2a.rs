//! Slice 2a (CORE-003, issue #20): `section!` metadata, `section_type!`, `registry!`,
//! `KeyEnum`, `EnumMap`, `DynamicTable`, `walk()` empty-table preservation (`B-F12`),
//! `repair` empty-parent fix (`D2B-F5`), and `Store::list` (`A-F2`/`B-F10`).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::float_cmp,
    reason = "test code"
)]

use ouro_config::__private::toml_edit;
use ouro_config::{
    ConfigDirs, ConfigWarning, DynamicTable, EnumMap, FieldError, FieldErrorKind, KeyEnum, KeyMeta,
    KeyPath, Layer, OpenOptions, RepairOutcome, Section, Store, UiHint, WritableLayer,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Panel,
    Popup,
    Dock,
}

impl KeyEnum for Role {
    const ALL: &'static [Self] = &[Self::Panel, Self::Popup, Self::Dock];

    fn name(self) -> &'static str {
        match self {
            Self::Panel => "panel",
            Self::Popup => "popup",
            Self::Dock => "dock",
        }
    }
}

fn non_empty(s: &str) -> Result<(), FieldErrorKind> {
    if s.is_empty() {
        Err(FieldErrorKind::Custom("empty".to_owned()))
    } else {
        Ok(())
    }
}

ouro_config::section_type! {
    /// Per-surface overrides.
    pub struct SurfaceRender {
        look: Option<String> = None;
        /// Blur radius.
        blur: u8 = 10, range = 0..=100;
        /// Optional tag.
        tag: String = String::from("std"), check = non_empty;
    }
}

ouro_config::section! {
    /// Slice 2a test section.
    pub struct RenderDemo in "render_demo" (version = 2) {
        /// Frame-rate cap.
        max_fps: u16 = 0, range = 0 | 30..=480, reload = hot, ui = slider(step = 10), advanced;
        /// Bare slider without explicit step.
        brightness: u8 = 50, range = 0..=100, reload = hot, ui = slider;
        /// Advanced without UI hint.
        release_after_s: u32 = 30, range = 0..=3600, reload = hot, advanced;
        /// Display name.
        name: String = String::from("ouro"), reload = restart, ui = text;
        /// Optional label.
        label: Option<String> = None, reload = hot;
        /// Nested section_type! default.
        surface: SurfaceRender = SurfaceRender::default(), reload = hot, ui = group;
        /// Role overrides.
        surfaces: EnumMap<Role, SurfaceRender> = EnumMap::EMPTY, reload = hot, ui = group;
        /// Opaque plugin settings.
        extra: DynamicTable = DynamicTable::new(), reload = hot, sensitive;
    }
}

ouro_config::section! {
    /// Second section for `registry!`.
    pub struct ExtraDemo in "extra_demo" (version = 1) {
        /// A simple flag.
        flag: bool = false, reload = hot, ui = toggle;
    }
}

ouro_config::registry!(
    /// Static test registry.
    pub static DEMO_REGISTRY = [RenderDemo, ExtraDemo]
);

#[test]
fn section_key_meta_has_advanced_sensitive_and_slider_step() {
    let keys: &[KeyMeta] = RenderDemo::keys();
    assert_eq!(keys[0].name, "max_fps");
    assert_eq!(keys[0].ui, Some(UiHint::Slider { step: Some(10) }));
    assert!(keys[0].advanced);
    assert!(!keys[0].sensitive);

    assert_eq!(keys[1].name, "brightness");
    assert_eq!(keys[1].ui, Some(UiHint::Slider { step: None }));
    assert!(!keys[1].advanced);
    assert!(!keys[1].sensitive);

    assert_eq!(keys[2].name, "release_after_s");
    assert_eq!(keys[2].ui, None);
    assert!(keys[2].advanced);
    assert!(!keys[2].sensitive);

    assert!(keys.iter().all(|k| k.sensitive == (k.name == "extra")));
}

#[test]
fn section_type_defaults_getters_serde_and_validate() {
    let def = SurfaceRender::default();
    assert_eq!(def.look(), &None);
    assert_eq!(*def.blur(), 10);
    assert_eq!(def.tag(), "std");

    let parsed: SurfaceRender = toml_edit::de::from_str("blur = 42\n").unwrap();
    assert_eq!(*parsed.blur(), 42);
    assert_eq!(parsed.tag(), "std");

    let bad: SurfaceRender = toml_edit::de::from_str("blur = 200\ntag = \"\"\n").unwrap();
    let mut errs: Vec<FieldError> = Vec::new();
    bad.validate("render_demo.surface", &mut errs);
    assert_eq!(errs.len(), 2, "{errs:?}");
    assert_eq!(errs[0].key.to_string(), "render_demo.surface.blur");
    assert_eq!(errs[1].key.to_string(), "render_demo.surface.tag");
}

#[test]
fn registry_macro_includes_builtins_and_declared_sections() {
    assert_eq!(
        DEMO_REGISTRY.namespaces().collect::<Vec<_>>(),
        ["layers", "config", "render_demo", "extra_demo"]
    );
    let tmp = tempfile::tempdir().unwrap();
    let preset_dir = tmp.path().join("config/ouro/presets");
    std::fs::create_dir_all(&preset_dir).unwrap();
    std::fs::write(preset_dir.join("moinstech.toml"), "").unwrap();
    let opts = OpenOptions::user(
        ouro_config::app_name!("slice2a"),
        ConfigDirs::under(tmp.path()),
    );
    let (store, warnings) = Store::open(&opts, &DEMO_REGISTRY).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert!(!*store.get::<ExtraDemo>().unwrap().flag());
}

#[test]
fn enum_map_maintains_canonical_order_and_roundtrips() {
    const EMPTY: EnumMap<Role, u32> = EnumMap::EMPTY;
    assert!(EMPTY.is_empty());
    assert_eq!(EMPTY.len(), 0);

    let mut map = EnumMap::<Role, u32>::default();
    assert_eq!(map.insert(Role::Dock, 3), None);
    assert_eq!(map.insert(Role::Panel, 1), None);
    assert_eq!(map.insert(Role::Popup, 2), None);
    assert_eq!(map.insert(Role::Popup, 20), Some(2));
    assert_eq!(map.len(), 3);
    assert_eq!(map.get(Role::Popup), Some(&20));
    assert!(map.contains_key(Role::Panel));

    let ordered: Vec<(Role, u32)> = map.iter().map(|(k, v)| (k, *v)).collect();
    assert_eq!(
        ordered,
        vec![(Role::Panel, 1), (Role::Popup, 20), (Role::Dock, 3)]
    );

    // Reverse key order in TOML still deserializes into K::ALL order.
    let parsed: EnumMap<Role, u32> =
        toml_edit::de::from_str("dock = 3\npopup = 20\npanel = 1\n").unwrap();
    assert_eq!(parsed, map);
    let keys: Vec<Role> = parsed.keys().collect();
    assert_eq!(keys, vec![Role::Panel, Role::Popup, Role::Dock]);

    // Round-trip via serialize -> TOML -> deserialize.
    let doc = toml_edit::ser::to_document(&map).unwrap();
    let reparsed: EnumMap<Role, u32> = toml_edit::de::from_document(doc).unwrap();
    assert_eq!(reparsed, map);

    assert_eq!(map.remove(Role::Popup), Some(20));
    assert!(!map.contains_key(Role::Popup));
    assert_eq!(map.len(), 2);
}

#[test]
fn enum_map_refuses_unknown_variant_populated_and_empty() {
    // Direct deserialize refuses unknown variant.
    let err = toml_edit::de::from_str::<EnumMap<Role, u32>>("bogus = 1\n");
    assert!(err.is_err());

    // Via Store::open: both populated AND empty `[render_demo.surfaces.bogus]` (B-F12) are refused.
    for body in [
        "[render_demo.surfaces.bogus]\nblur = 5\n",
        "[render_demo.surfaces.bogus]\n",
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_dir = tmp.path().join("config/ouro");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(cfg_dir.join("config.toml"), body).unwrap();
        let opts = OpenOptions::user(
            ouro_config::app_name!("slice2a"),
            ConfigDirs::under(tmp.path()),
        );
        let (store, warnings) = Store::open(&opts, &DEMO_REGISTRY).unwrap();
        assert!(
            warnings
                .iter()
                .any(|w| matches!(w, ConfigWarning::Broken { .. })),
            "expected Broken warning for {body:?}, got {warnings:?}"
        );
        assert!(store.get::<RenderDemo>().unwrap().surfaces().is_empty());
    }
}

#[test]
fn dynamic_table_opaque_debug_and_fidelity() {
    let raw = r#"
s = "hello\n\"world\""
i_min = -9223372036854775808
i_max = 9223372036854775807
f_inf = inf
f_ninf = -inf
f_nan = nan
f_nnan = -nan
b = true
dt_utc = 1979-05-27T07:32:00Z
dt_off = 1979-05-27T00:32:00-07:00
dt_local = 1979-05-27T07:32:00
d_local = 1979-05-27
t_local = 07:32:00
empty_arr = []
empty_tbl = {}

[nested]
flag = true
"#;
    let dt: DynamicTable = toml_edit::de::from_str(raw).unwrap();
    assert_eq!(dt.len(), 16);
    assert!(!dt.is_empty());
    assert_eq!(dt.get_str("s"), Some("hello\n\"world\""));
    assert_eq!(dt.get_i64("i_min"), Some(i64::MIN));
    assert_eq!(dt.get_i64("i_max"), Some(i64::MAX));
    assert_eq!(dt.get_bool("b"), Some(true));
    assert!(dt.get_f64("f_inf").unwrap().is_infinite());
    assert!(dt.get_f64("f_ninf").unwrap().is_sign_negative());
    let pos_nan = dt.get_f64("f_nan").unwrap();
    let neg_nan = dt.get_f64("f_nnan").unwrap();
    assert!(pos_nan.is_nan() && !pos_nan.is_sign_negative());
    assert!(neg_nan.is_nan() && neg_nan.is_sign_negative());
    assert!(dt.get_table("empty_tbl").unwrap().is_empty());
    assert_eq!(dt.get_table("nested").unwrap().get_bool("flag"), Some(true));

    // Opaque Debug never leaks keys or values.
    let dbg = format!("{dt:?}");
    assert_eq!(dbg, "DynamicTable(16 entries)");
    assert!(!dbg.contains("hello"));
    assert!(!dbg.contains("nested"));

    // Round-trip via to_toml_string preserves Datetime (all 5 forms) and -nan.
    assert!(dt.get_table("dt_utc").is_none());
    let rendered = dt.to_toml_string();
    assert!(!rendered.contains("__toml_private_datetime"), "{rendered}");
    assert!(
        rendered.contains("dt_utc = 1979-05-27T07:32:00Z"),
        "{rendered}"
    );
    assert!(
        rendered.contains("dt_off = 1979-05-27T00:32:00-07:00"),
        "{rendered}"
    );
    assert!(
        rendered.contains("dt_local = 1979-05-27T07:32:00"),
        "{rendered}"
    );
    assert!(rendered.contains("d_local = 1979-05-27"), "{rendered}");
    assert!(rendered.contains("t_local = 07:32:00"), "{rendered}");
    assert!(rendered.contains("f_nnan = -nan"), "{rendered}");

    let reparsed: DynamicTable = toml_edit::de::from_str(&rendered).unwrap();
    assert_eq!(reparsed, dt);

    // Distinct NaN signs are not equal.
    let dt_pos: DynamicTable = toml_edit::de::from_str("x = nan\n").unwrap();
    let dt_neg: DynamicTable = toml_edit::de::from_str("x = -nan\n").unwrap();
    assert_ne!(dt_pos, dt_neg);
}

#[test]
fn dynamic_table_empty_subtable_and_merge_scaling() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("config/ouro");
    std::fs::create_dir_all(cfg_dir.join("presets")).unwrap();
    std::fs::write(cfg_dir.join("presets/moinstech.toml"), "").unwrap();
    let mut big = String::from("[render_demo.extra]\n");
    for i in 0..3_000 {
        big.push_str(&format!("k{i} = {i}\n"));
    }
    big.push_str("[render_demo.extra.empty_sub]\n");
    std::fs::write(cfg_dir.join("config.toml"), &big).unwrap();
    let opts = OpenOptions::user(
        ouro_config::app_name!("slice2a"),
        ConfigDirs::under(tmp.path()),
    );
    let (store, warnings) = Store::open(&opts, &DEMO_REGISTRY).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    let extra = store.get::<RenderDemo>().unwrap();
    assert!(extra.extra().contains_key("empty_sub"));
    assert!(extra.extra().get_table("empty_sub").unwrap().is_empty());
    assert_eq!(extra.extra().get_i64("k2999"), Some(2999));
}

#[test]
fn repair_single_key_broken_table_succeeds_d2b_f5() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("config/ouro");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    let user_file = cfg_dir.join("config.toml");
    std::fs::write(&user_file, "[render_demo]\nmax_fps = \"not_a_number\"\n").unwrap();

    let opts = OpenOptions::user(
        ouro_config::app_name!("slice2a"),
        ConfigDirs::under(tmp.path()),
    );
    let (store, warnings) = Store::open(&opts, &DEMO_REGISTRY).unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| matches!(w, ConfigWarning::Broken { .. }))
    );

    let outcome = store.repair(WritableLayer::User, |_| true).unwrap();
    assert!(
        matches!(outcome, RepairOutcome::Repaired { .. }),
        "{outcome:?}"
    );

    // Re-opening the repaired file (which now has an empty `[render_demo]` header) produces zero
    // warnings and preserves lower-layer values.
    let preset_dir = cfg_dir.join("presets");
    std::fs::create_dir_all(&preset_dir).unwrap();
    std::fs::write(
        preset_dir.join("moinstech.toml"),
        "[render_demo]\nmax_fps = 120\n",
    )
    .unwrap();
    let (reopened, warnings2) = Store::open(&opts, &DEMO_REGISTRY).unwrap();
    assert!(warnings2.is_empty(), "{warnings2:?}");
    assert_eq!(*reopened.get::<RenderDemo>().unwrap().max_fps(), 120);
}

#[test]
fn store_list_prefix_and_semantic_changed_only() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("config/ouro");
    std::fs::create_dir_all(cfg_dir.join("presets")).unwrap();
    std::fs::write(cfg_dir.join("presets/moinstech.toml"), "").unwrap();
    // Set `max_fps = +0` (same semantic value as default 0), `name = 'ouro'` (single-quoted
    // same string as default "ouro"), `brightness = 80` (changed), `label = "hi"` (changed Option).
    // Leave `surface` (`section_type!`) untouched.
    std::fs::write(
        cfg_dir.join("config.toml"),
        "[render_demo]\nmax_fps = +0\nname = 'ouro'\nbrightness = 80\nlabel = \"hi\"\n",
    )
    .unwrap();

    let opts = OpenOptions::user(
        ouro_config::app_name!("slice2a"),
        ConfigDirs::under(tmp.path()),
    );
    let (store, warnings) = Store::open(&opts, &DEMO_REGISTRY).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");

    // Full list under `render_demo` includes all keys.
    let prefix = KeyPath::parse("render_demo").unwrap();
    let all: Vec<_> = store.list(Some(&prefix), false).collect();
    assert!(
        all.iter()
            .any(|e| e.key.to_string() == "render_demo.max_fps" && !e.changed)
    );
    assert!(
        all.iter()
            .any(|e| e.key.to_string() == "render_demo.name" && !e.changed)
    );
    assert!(
        all.iter()
            .any(|e| e.key.to_string() == "render_demo.brightness"
                && e.changed
                && e.layer == Layer::User
                && e.value.as_deref() == Some("80"))
    );
    assert!(all.iter().any(|e| e.key.to_string() == "render_demo.label"
        && e.changed
        && e.value.as_deref() == Some("\"hi\"")));

    // changed_only = true excludes untouched defaults, untouched section_type! defaults,
    // and semantically-equal overrides (`+0` == `0`, 'ouro' == "ouro").
    let changed: Vec<String> = store
        .list(Some(&prefix), true)
        .map(|e| e.key.to_string())
        .collect();
    assert_eq!(changed, vec!["render_demo.brightness", "render_demo.label"]);

    // Unset Option<T> appears in full list with value = None, changed = false.
    let tmp2 = tempfile::tempdir().unwrap();
    let opts2 = OpenOptions::user(
        ouro_config::app_name!("slice2a"),
        ConfigDirs::under(tmp2.path()),
    );
    let (store2, _) = Store::open(&opts2, &DEMO_REGISTRY).unwrap();
    let label = store2
        .list(Some(&KeyPath::parse("render_demo.label").unwrap()), false)
        .next()
        .unwrap();
    assert_eq!(label.value, None);
    assert!(!label.changed);
    assert_eq!(label.layer, Layer::Defaults);
    assert!(label.meta.is_some());
    assert_eq!(store2.list(None, true).count(), 0);
}
