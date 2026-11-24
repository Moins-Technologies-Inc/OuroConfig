//! `section!` extensions (`advanced`, `sensitive`, `ui = slider(step = N)`, `migrations`),
//! backward compatibility, `section_type!`, and `registry!` (CORE-003 slice 2, issue #8).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

use ouro_config::__private::toml_edit;
use ouro_config::{
    ConfigDirs, MigrationError, MigrationOp, OpenOptions, Reload, Section, Store, UiHint,
};

fn noop_map(_item: &mut toml_edit::Item) -> Result<(), MigrationError> {
    Ok(())
}

// Backward compatibility: exact Slice 1 `section!` syntax without `advanced`, `sensitive`,
// `slider(step = N)`, or `migrations`.
ouro_config::section! {
    /// Legacy Slice-1 syntax section (proves ouro-runtime / Slice 1 compatibility).
    pub struct LegacySection in "legacy" (version = 1) {
        /// Plain slider without step.
        fps: u16 = 60, range = 0 | 30..=480, reload = hot, ui = slider;
        /// Plain toggle.
        enabled: bool = true, reload = restart, ui = toggle;
        /// Plain field without UI hint.
        label: String = String::from("ok"), reload = hot;
    }
}

ouro_config::section_type! {
    /// Semicolon-separated nested struct (CORE-003 `SurfaceRender` style).
    pub struct SurfaceRender {
        /// Optional look override.
        look: Option<String> = None;
        /// Opacity percentage.
        opacity: u8 = 90;
    }
}

ouro_config::section_type! {
    /// Comma-separated nested struct (CORE-006 `LayerSpec` style).
    pub struct LayerSpec {
        namespace: String = String::from("ouro"),
        width: u32 = 420,
        height: u32 = 640,
        autohide: bool = true,
    }
}

ouro_config::section! {
    /// Section using every Slice 2 metadata and migration extension.
    pub struct ExtendedSection in "extended" (version = 3) {
        /// Frame-rate cap with typed slider step and advanced flag.
        max_fps: u16 = 0, range = 0 | 30..=480, reload = hot, ui = slider(step = 10), advanced;
        /// Sensitive token without UI hint.
        token: String = String::new(), reload = restart, sensitive;
        /// Both flags in `advanced, sensitive` order.
        both_a: String = String::new(), reload = hot, ui = text, advanced, sensitive;
        /// Both flags in `sensitive, advanced` order.
        both_b: String = String::new(), reload = hot, sensitive, advanced;
        /// Nested section_type field.
        surface: SurfaceRender = SurfaceRender::default(), reload = hot, ui = group;
        /// Nested comma-style section_type field.
        window: LayerSpec = LayerSpec::default(), reload = restart, ui = group, advanced;
    }
    migrations {
        1 => 2: rename("old_fps", "max_fps"), remove("obsolete");
        2 => 3: move("moved_key", "other", "dest_key"), map("max_fps", noop_map);
    }
}

ouro_config::registry!(pub static SLICE2_REGISTRY = [LegacySection, ExtendedSection]);

#[test]
fn legacy_section_syntax_keeps_compiling_with_slice2_defaults() {
    let cfg = LegacySection::default();
    assert_eq!(*cfg.fps(), 60);
    assert!(*cfg.enabled());
    assert_eq!(cfg.label(), "ok");
    assert!(LegacySection::migrations().is_empty());

    let keys = LegacySection::keys();
    assert_eq!(keys.len(), 3);
    assert_eq!(keys[0].ui, Some(UiHint::Slider { step: None }));
    assert!(!keys[0].advanced);
    assert!(!keys[0].sensitive);
    assert_eq!(keys[1].ui, Some(UiHint::Toggle));
    assert!(!keys[1].advanced);
    assert!(!keys[1].sensitive);
    assert_eq!(keys[2].ui, None);
    assert!(!keys[2].advanced);
    assert!(!keys[2].sensitive);
}

#[test]
fn extended_section_emits_advanced_sensitive_and_slider_step_metadata() {
    let keys = ExtendedSection::keys();
    assert_eq!(keys.len(), 6);

    assert_eq!(keys[0].name, "max_fps");
    assert_eq!(keys[0].reload, Reload::Hot);
    assert_eq!(keys[0].ui, Some(UiHint::Slider { step: Some(10) }));
    assert!(keys[0].advanced);
    assert!(!keys[0].sensitive);

    assert_eq!(keys[1].name, "token");
    assert_eq!(keys[1].reload, Reload::Restart);
    assert_eq!(keys[1].ui, None);
    assert!(!keys[1].advanced);
    assert!(keys[1].sensitive);

    assert_eq!(keys[2].name, "both_a");
    assert_eq!(keys[2].ui, Some(UiHint::Text));
    assert!(keys[2].advanced);
    assert!(keys[2].sensitive);

    assert_eq!(keys[3].name, "both_b");
    assert!(keys[3].advanced);
    assert!(keys[3].sensitive);

    assert_eq!(keys[4].name, "surface");
    assert_eq!(keys[4].ui, Some(UiHint::Group));
    assert!(!keys[4].advanced);
    assert!(!keys[4].sensitive);

    assert_eq!(keys[5].name, "window");
    assert_eq!(keys[5].ui, Some(UiHint::Group));
    assert!(keys[5].advanced);
    assert!(!keys[5].sensitive);
}

#[test]
fn section_migrations_block_expands_all_ops() {
    let ms = ExtendedSection::migrations();
    assert_eq!(ms.len(), 2);

    assert_eq!(ms[0].from, 1);
    assert_eq!(ms[0].to, 2);
    assert_eq!(ms[0].ops.len(), 2);
    assert!(matches!(
        ms[0].ops[0],
        MigrationOp::Rename {
            from: "old_fps",
            to: "max_fps"
        }
    ));
    assert!(matches!(
        ms[0].ops[1],
        MigrationOp::Remove { key: "obsolete" }
    ));

    assert_eq!(ms[1].from, 2);
    assert_eq!(ms[1].to, 3);
    assert_eq!(ms[1].ops.len(), 2);
    assert!(matches!(
        ms[1].ops[0],
        MigrationOp::Move {
            from: "moved_key",
            to_namespace: "other",
            to: "dest_key"
        }
    ));
    assert!(matches!(
        ms[1].ops[1],
        MigrationOp::MapValue { key: "max_fps", .. }
    ));
}

#[test]
fn section_type_round_trips_and_applies_defaults() {
    let default_sr = SurfaceRender::default();
    assert_eq!(default_sr.look, None);
    assert_eq!(default_sr.opacity, 90);

    let partial: SurfaceRender = toml_edit::de::from_str("look = \"glass\"\n").unwrap();
    assert_eq!(partial.look.as_deref(), Some("glass"));
    assert_eq!(partial.opacity, 90);

    let encoded = toml_edit::ser::to_string(&partial).unwrap();
    let decoded: SurfaceRender = toml_edit::de::from_str(&encoded).unwrap();
    assert_eq!(decoded, partial);

    let partial_layer: LayerSpec = toml_edit::de::from_str("width = 500\n").unwrap();
    assert_eq!(partial_layer.namespace, "ouro");
    assert_eq!(partial_layer.width, 500);
    assert_eq!(partial_layer.height, 640);
    assert!(partial_layer.autohide);

    let encoded_layer = toml_edit::ser::to_string(&partial_layer).unwrap();
    let decoded_layer: LayerSpec = toml_edit::de::from_str(&encoded_layer).unwrap();
    assert_eq!(decoded_layer, partial_layer);
}

#[test]
fn registry_macro_registers_builtins_and_sections_and_opens_store() {
    let namespaces: Vec<_> = SLICE2_REGISTRY.namespaces().collect();
    assert_eq!(namespaces, ["layers", "config", "legacy", "extended"]);
    let keys = SLICE2_REGISTRY.keys("extended").unwrap();
    assert_eq!(keys[0].ui, Some(UiHint::Slider { step: Some(10) }));

    let tmp = tempfile::tempdir().unwrap();
    let opts = OpenOptions::user(
        ouro_config::app_name!("slice2"),
        ConfigDirs::under(tmp.path()),
    );
    let (store, _warnings) = Store::open(&opts, &SLICE2_REGISTRY).unwrap();
    assert_eq!(*store.get::<LegacySection>().unwrap().fps(), 60);
    assert_eq!(store.get::<ExtendedSection>().unwrap().window().width, 420);
}
