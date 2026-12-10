//! Unit tests for toolkit-neutral `FormModel` (`form_model`) in CORE-003 Slice 5 (OuroConfig#11).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test code"
)]

use ouro_config::{
    ConfigDirs, ConfigError, Layer, OpenOptions, Registry, Reload, SecretRef, Store, UiHint,
    form_model,
};

#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    ouro_config::__private::serde::Serialize,
    ouro_config::__private::serde::Deserialize,
    ouro_config::__private::schemars::JsonSchema,
)]
#[serde(crate = "ouro_config::__private::serde", rename_all = "snake_case")]
#[schemars(crate = "ouro_config::__private::schemars")]
enum Mode {
    Fast,
    Balanced,
    Quality,
}

ouro_config::non_secret_type!(Mode);

ouro_config::section! {
    /// Fixture section for `FormModel` tests.
    pub struct FormFixture in "form_demo" (version = 2) {
        /// Enable feature toggle.
        enabled: bool = true, reload = hot, ui = toggle;
        /// Operating mode.
        mode: Mode = Mode::Balanced, reload = restart, ui = choice;
        /// Frame-rate cap.
        max_fps: u16 = 60, range = 0 | 30..=480, reload = hot, ui = slider(step = 10), advanced;
        /// Brightness percentage.
        brightness: u8 = 80, range = 10..=100, reload = hot, ui = slider;
        /// Display label.
        label: String = String::from("default-label"), reload = hot, ui = text;
        /// Secret API token reference.
        api_key: Option<SecretRef> = None, reload = restart, sensitive;
        /// Sensitive string with secret default.
        secret_note: String = String::from("MARKER_FORM_DEFAULT_SECRET_111"), reload = restart, advanced, sensitive;
    }
}

ouro_config::section! {
    /// Dotted namespace for `FormModel` test.
    pub struct DottedForm in "modules.net" (version = 1) {
        /// Polling interval in seconds.
        interval_s: u32 = 30, range = 5..=300, reload = hot;
    }
}

#[test]
fn form_model_unknown_namespace_returns_error() {
    let tmp = tempfile::tempdir().unwrap();
    let registry = Registry::builder().with::<FormFixture>().build().unwrap();
    let opts = OpenOptions::user(
        ouro_config::app_name!("formtest"),
        ConfigDirs::under(tmp.path()),
    );
    let (store, _) = Store::open(&opts, &registry).unwrap();

    let err = form_model(&store, "nonexistent").unwrap_err();
    assert!(matches!(
        err,
        ConfigError::UnknownNamespace { ref namespace } if namespace == "nonexistent"
    ));
}

#[test]
fn form_model_reflects_layered_values_changed_origin_shadowing_ui_reload_and_constraints() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("config/ouro");
    let presets_dir = cfg_dir.join("presets");
    std::fs::create_dir_all(&presets_dir).unwrap();

    std::fs::write(
        presets_dir.join("moinstech.toml"),
        "[form_demo]\nmax_fps = 120\nmode = \"fast\"\n",
    )
    .unwrap();
    std::fs::write(
        cfg_dir.join("config.toml"),
        "[form_demo]\nmax_fps = 240\nenabled = false\nlabel = \"custom\"\n",
    )
    .unwrap();

    let registry = Registry::builder()
        .with::<FormFixture>()
        .with::<DottedForm>()
        .build()
        .unwrap();
    let opts = OpenOptions::user(
        ouro_config::app_name!("formtest"),
        ConfigDirs::under(tmp.path()),
    );
    let (store, warnings) = Store::open(&opts, &registry).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");

    let model = form_model(&store, "form_demo").unwrap();
    assert_eq!(model.namespace, "form_demo");
    assert_eq!(model.version, 2);

    // Declaration order preserved.
    let names: Vec<&str> = model.fields.iter().map(|f| f.name).collect();
    assert_eq!(
        names,
        [
            "enabled",
            "mode",
            "max_fps",
            "brightness",
            "label",
            "api_key",
            "secret_note"
        ]
    );

    // `enabled`: overridden in User layer, toggle, hot, not advanced.
    let enabled = &model.fields[0];
    assert_eq!(enabled.key.to_string(), "form_demo.enabled");
    assert_eq!(enabled.value.as_deref(), Some("false"));
    assert_eq!(enabled.default, "true");
    assert!(enabled.changed);
    assert_eq!(enabled.layer, Layer::User);
    assert_eq!(enabled.reload, Reload::Hot);
    assert_eq!(enabled.ui, Some(UiHint::Toggle));
    assert!(!enabled.advanced);
    assert!(!enabled.sensitive);
    assert_eq!(enabled.constraints.schema_type.as_deref(), Some("boolean"));

    // `mode`: overridden in Preset layer, choice, restart, enum choices extracted.
    let mode = &model.fields[1];
    assert_eq!(mode.value.as_deref(), Some("\"fast\""));
    assert_eq!(mode.default, "\"balanced\"");
    assert!(mode.changed);
    assert_eq!(mode.layer, Layer::Preset);
    assert_eq!(mode.reload, Reload::Restart);
    assert_eq!(mode.ui, Some(UiHint::Choice));
    assert_eq!(mode.constraints.choices, ["fast", "balanced", "quality"]);

    // `max_fps`: overridden in Preset (120) then User (240) -> shadows Preset + Defaults.
    let max_fps = &model.fields[2];
    assert_eq!(max_fps.value.as_deref(), Some("240"));
    assert_eq!(max_fps.default, "60");
    assert!(max_fps.changed);
    assert_eq!(max_fps.layer, Layer::User);
    assert_eq!(max_fps.origin.as_ref().map(|o| o.layer), Some(Layer::User));
    assert!(
        max_fps
            .shadowed
            .iter()
            .any(|c| c.layer == Layer::Preset && c.value == "120"),
        "expected preset shadowed contribution: {:?}",
        max_fps.shadowed
    );
    assert_eq!(max_fps.ui, Some(UiHint::Slider { step: Some(10) }));
    assert!(max_fps.advanced);
    assert_eq!(max_fps.constraints.range, Some("0 | 30..=480"));

    // `brightness`: untouched default -> changed == false, Layer::Defaults, numeric bounds.
    let brightness = &model.fields[3];
    assert_eq!(brightness.value.as_deref(), Some("80"));
    assert_eq!(brightness.default, "80");
    assert!(!brightness.changed);
    assert_eq!(brightness.layer, Layer::Defaults);
    assert_eq!(brightness.ui, Some(UiHint::Slider { step: None }));
    assert_eq!(brightness.constraints.minimum, Some(10.0));
    assert_eq!(brightness.constraints.maximum, Some(100.0));

    // `label`: text hint.
    let label = &model.fields[4];
    assert_eq!(label.ui, Some(UiHint::Text));
    assert_eq!(label.value.as_deref(), Some("\"custom\""));
    assert!(label.changed);

    // Dotted namespace works too.
    let net_model = form_model(&store, "modules.net").unwrap();
    assert_eq!(net_model.namespace, "modules.net");
    assert_eq!(net_model.fields.len(), 1);
    assert_eq!(
        net_model.fields[0].key.to_string(),
        "modules.net.interval_s"
    );
    assert_eq!(net_model.fields[0].constraints.minimum, Some(5.0));
    assert_eq!(net_model.fields[0].constraints.maximum, Some(300.0));
}

#[test]
fn form_model_redacts_sensitive_fields_and_secret_uris() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("config/ouro");
    let presets_dir = cfg_dir.join("presets");
    std::fs::create_dir_all(&presets_dir).unwrap();

    std::fs::write(
        presets_dir.join("moinstech.toml"),
        "[form_demo]\napi_key = \"bitwarden://MARKER_PRESET_SECRET_222\"\nsecret_note = \"MARKER_PRESET_NOTE_333\"\n",
    )
    .unwrap();
    std::fs::write(
        cfg_dir.join("config.toml"),
        "[form_demo]\napi_key = \"secret-service://ouro/MARKER_USER_SECRET_444\"\nsecret_note = \"MARKER_USER_NOTE_555\"\nlabel = \"secret-service://ouro/MARKER_DEFENSE_IN_DEPTH_666\"\n",
    )
    .unwrap();

    let registry = Registry::builder().with::<FormFixture>().build().unwrap();
    let opts = OpenOptions::user(
        ouro_config::app_name!("formtest"),
        ConfigDirs::under(tmp.path()),
    );
    let (store, warnings) = Store::open(&opts, &registry).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");

    let model = form_model(&store, "form_demo").unwrap();

    let api_key = model.fields.iter().find(|f| f.name == "api_key").unwrap();
    assert!(api_key.sensitive);
    assert_eq!(api_key.value.as_deref(), Some("<redacted>"));
    assert_eq!(api_key.default, "<redacted>");
    assert_eq!(
        api_key.origin.as_ref().map(|o| o.value.as_str()),
        Some("<redacted>")
    );
    for s in &api_key.shadowed {
        assert_eq!(s.value, "<redacted>");
    }

    let secret_note = model
        .fields
        .iter()
        .find(|f| f.name == "secret_note")
        .unwrap();
    assert!(secret_note.sensitive);
    assert!(secret_note.advanced);
    assert_eq!(secret_note.value.as_deref(), Some("<redacted>"));
    assert_eq!(secret_note.default, "<redacted>");

    // Non-sensitive string containing a SecretRef URI is masked to `<ref>`.
    let label = model.fields.iter().find(|f| f.name == "label").unwrap();
    assert_eq!(label.value.as_deref(), Some("\"<ref>\""));

    // Debug output and JSON schemas must contain ZERO secret markers.
    let dbg = format!("{model:?}");
    let dbg_pretty = format!("{model:#?}");
    for marker in [
        "MARKER_FORM_DEFAULT_SECRET_111",
        "MARKER_PRESET_SECRET_222",
        "MARKER_PRESET_NOTE_333",
        "MARKER_USER_SECRET_444",
        "MARKER_USER_NOTE_555",
        "MARKER_DEFENSE_IN_DEPTH_666",
    ] {
        assert!(!dbg.contains(marker), "Debug leaked {marker}");
        assert!(!dbg_pretty.contains(marker), "Pretty Debug leaked {marker}");
        for field in &model.fields {
            let schema_str = serde_json::to_string(&field.constraints.schema).unwrap();
            assert!(!schema_str.contains(marker), "Field schema leaked {marker}");
        }
    }
}

#[test]
fn form_model_captures_rejected_contributions_and_redacts_manual_debug() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("config/ouro");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    std::fs::write(
        cfg_dir.join("config.toml"),
        "[form_demo]\nbrightness = 250\n",
    )
    .unwrap();

    let registry = Registry::builder().with::<FormFixture>().build().unwrap();
    let opts = OpenOptions::user(
        ouro_config::app_name!("formtest"),
        ConfigDirs::under(tmp.path()),
    );
    let (store, warnings) = Store::open(&opts, &registry).unwrap();
    assert!(!warnings.is_empty());

    let model = form_model(&store, "form_demo").unwrap();
    let brightness = model
        .fields
        .iter()
        .find(|f| f.name == "brightness")
        .unwrap();
    assert_eq!(brightness.value.as_deref(), Some("80"));
    assert!(!brightness.changed);
    assert!(!brightness.rejected.is_empty());

    // Manual FormField with sensitive = true must still redact in Debug.
    let mut manual = brightness.clone();
    manual.sensitive = true;
    manual.value = Some("MARKER_MANUAL_SENSITIVE_VAL_999".to_owned());
    manual.default = "MARKER_MANUAL_SENSITIVE_DEF_999".to_owned();
    let dbg = format!("{manual:?}");
    assert!(!dbg.contains("MARKER_MANUAL_SENSITIVE_VAL_999"));
    assert!(!dbg.contains("MARKER_MANUAL_SENSITIVE_DEF_999"));
    assert!(dbg.contains("<redacted>"));
}
