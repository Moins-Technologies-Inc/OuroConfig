//! `section!`, the registry, key paths and app names (CORE-003 acceptance 1, R6).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

use ouro_config::__private::toml_edit;
use ouro_config::{
    AppName, ConfigError, ConfigSection, FieldErrorKind, KeyPath, LayersConfig, Registry, Reload,
    Section, UiHint,
};

fn not_empty(name: &str) -> Result<(), FieldErrorKind> {
    if name.is_empty() {
        Err(FieldErrorKind::Custom("must not be empty".to_owned()))
    } else {
        Ok(())
    }
}

ouro_config::section! {
    /// Test settings.
    pub struct TestConfig in "test" (version = 2) {
        /// Frame-rate cap; 0 = display rate.
        max_fps: u16 = 0, range = 0 | 30..=480, reload = hot, ui = slider;
        /// Display name.
        name: String = String::from("ouro"), check = not_empty, reload = restart;
        /// Feature switch.
        enabled: bool = true, reload = hot, ui = toggle;
    }
}

ouro_config::section! {
    /// Nested namespace under `test`.
    pub struct NestedConfig in "test.sub" (version = 1) {
        /// A value.
        value: u8 = 1, reload = hot;
    }
}

ouro_config::section! {
    /// Same namespace as `TestConfig`.
    pub struct TwinConfig in "test" (version = 1) {
        /// A value.
        value: u8 = 1, reload = hot;
    }
}

ouro_config::section! {
    /// Invalid namespace.
    pub struct BadNamespace in "Bad" (version = 1) {
        /// A value.
        value: u8 = 1, reload = hot;
    }
}

fn parse(toml: &str) -> TestConfig {
    toml_edit::de::from_str(toml).unwrap()
}

fn errors(config: &TestConfig) -> Vec<ouro_config::FieldError> {
    let mut errors = Vec::new();
    config.validate(&mut errors);
    errors
}

#[test]
fn defaults_come_from_the_declaration() {
    let config = TestConfig::default();
    assert_eq!(*config.max_fps(), 0);
    assert_eq!(config.name(), "ouro");
    assert!(*config.enabled());
    assert_eq!(TestConfig::NAMESPACE, "test");
    assert_eq!(TestConfig::VERSION, 2);
}

#[test]
fn missing_keys_take_their_defaults_and_unknown_keys_are_ignored() {
    let config = parse("max_fps = 60\nunknown = 1\n");
    assert_eq!(*config.max_fps(), 60);
    assert_eq!(config.name(), "ouro");
}

#[test]
fn key_metadata_is_generated() {
    let keys = TestConfig::keys();
    assert_eq!(keys.len(), 3);
    let fps = &keys[0];
    assert_eq!(fps.name, "max_fps");
    assert_eq!(fps.doc_text(), "Frame-rate cap; 0 = display rate.");
    assert_eq!(fps.type_name, "u16");
    assert_eq!(fps.default, "0");
    assert_eq!(fps.range, Some("0 | 30..=480"));
    assert_eq!(fps.reload, Reload::Hot);
    assert_eq!(fps.ui, Some(UiHint::Slider { step: None }));
    assert_eq!(keys[1].reload, Reload::Restart);
    assert_eq!(keys[1].ui, None);
}

#[test]
fn every_registered_key_has_a_doc_and_a_default() {
    let registry = Registry::builder().with::<TestConfig>().build().unwrap();
    let mut count = 0;
    for ns in registry.namespaces() {
        for key in registry.keys(ns).unwrap() {
            assert!(!key.doc_text().is_empty(), "{ns}.{} has no doc", key.name);
            assert!(!key.default.is_empty(), "{ns}.{} has no default", key.name);
            count += 1;
        }
    }
    assert_eq!(count, 2 + 9 + 3);
}

#[test]
fn range_accepts_alternatives_and_bounds() {
    for ok in [0, 30, 240, 480] {
        assert!(
            errors(&parse(&format!("max_fps = {ok}"))).is_empty(),
            "{ok}"
        );
    }
    for bad in [1, 29, 481] {
        let errs = errors(&parse(&format!("max_fps = {bad}")));
        assert_eq!(errs.len(), 1, "{bad}");
        assert_eq!(errs[0].key.to_string(), "test.max_fps");
        assert_eq!(
            errs[0].kind,
            FieldErrorKind::OutOfRange {
                got: bad.to_string(),
                expected: "0 | 30..=480"
            }
        );
    }
}

#[test]
fn check_functions_run_in_validate() {
    let errs = errors(&parse("name = \"\""));
    assert_eq!(errs.len(), 1);
    assert_eq!(errs[0].key.to_string(), "test.name");
    assert_eq!(errs[0].to_string(), "test.name: must not be empty");
}

#[test]
fn registry_contains_the_builtin_namespaces_first() {
    let registry = Registry::builder().with::<TestConfig>().build().unwrap();
    assert_eq!(
        registry.namespaces().collect::<Vec<_>>(),
        ["layers", "config", "test"]
    );
}

#[test]
fn registry_rejects_a_duplicate_namespace() {
    let err = Registry::builder()
        .with::<TestConfig>()
        .with::<TwinConfig>()
        .build()
        .err()
        .unwrap();
    assert!(
        matches!(err, ConfigError::DuplicateNamespace { .. }),
        "{err:?}"
    );
}

#[test]
fn registry_rejects_a_namespace_nested_in_another() {
    let err = Registry::builder()
        .with::<TestConfig>()
        .with::<NestedConfig>()
        .build()
        .err()
        .unwrap();
    assert!(
        matches!(err, ConfigError::DuplicateNamespace { .. }),
        "{err:?}"
    );
}

#[test]
fn registry_accepts_a_dotted_namespace_alone() {
    assert!(Registry::builder().with::<NestedConfig>().build().is_ok());
}

#[test]
fn registry_rejects_an_invalid_namespace() {
    let err = Registry::builder()
        .with::<BadNamespace>()
        .build()
        .err()
        .unwrap();
    assert!(
        matches!(err, ConfigError::InvalidNamespace { .. }),
        "{err:?}"
    );
}

#[test]
fn builtin_defaults_match_the_plan_key_table() {
    let layers = LayersConfig::default();
    assert_eq!(layers.preset(), "moinstech");
    assert_eq!(layers.profile(), "");
    let config = ConfigSection::default();
    assert!(!*config.strict());
    assert!(*config.env_overrides());
    assert!(*config.watch());
    assert_eq!(*config.max_file_bytes(), 1_048_576);
    assert_eq!(*config.reload_debounce_ms(), 150);
    assert!(*config.write_backups());
    assert_eq!(*config.backup_keep(), 5);
    assert_eq!(*config.write_retries(), 1);
    assert_eq!(config.new_file_mode(), "0600");
    let mut errs = Vec::new();
    config.validate(&mut errs);
    layers.validate(&mut errs);
    assert!(errs.is_empty(), "{errs:?}");
}

#[test]
fn builtin_rules_reject_bad_values() {
    let layers: LayersConfig =
        toml_edit::de::from_str("preset = \"Bad Name\"\nprofile = \"../x\"").unwrap();
    let mut errs = Vec::new();
    layers.validate(&mut errs);
    assert_eq!(errs.len(), 2, "{errs:?}");
    let config: ConfigSection =
        toml_edit::de::from_str("max_file_bytes = 10\nnew_file_mode = \"0777\"").unwrap();
    let mut errs = Vec::new();
    config.validate(&mut errs);
    assert_eq!(errs.len(), 2, "{errs:?}");
}

#[test]
fn app_names_are_validated() {
    for good in ["a", "privileged", "pam_selector", "x-1", &"a".repeat(32)] {
        let leaked: &'static str = Box::leak(good.to_owned().into_boxed_str());
        assert!(AppName::new(leaked).is_ok(), "{good}");
    }
    for bad in ["", "9a", "A", "a/b", "a.b", "../x", "a b"] {
        assert!(
            matches!(AppName::new(bad), Err(ConfigError::InvalidAppName { .. })),
            "{bad}"
        );
    }
    assert!(!AppName::is_valid(&"a".repeat(33)));
}

#[test]
fn reserved_app_names_are_refused() {
    // `/etc/ouro/system.toml` is the shared file and `/etc/ouro/hosts/` the host layer: an
    // app named `system` would read one file as both halves of the pair (review m7).
    for reserved in ["system", "hosts"] {
        assert!(!AppName::is_valid(reserved), "{reserved}");
        assert!(
            matches!(
                AppName::new(reserved),
                Err(ConfigError::InvalidAppName { .. })
            ),
            "{reserved}"
        );
    }
    for near in ["systems", "system_ui", "host", "hosts2"] {
        let leaked: &'static str = Box::leak(near.to_owned().into_boxed_str());
        assert!(AppName::new(leaked).is_ok(), "{near}");
    }
}

#[test]
fn app_name_macro_builds_a_constant() {
    const APP: AppName = ouro_config::app_name!("privileged");
    assert_eq!(APP.as_str(), "privileged");
}

#[test]
fn key_paths_parse_and_display() {
    let key = KeyPath::parse("modules.\"a.b\".x_y-z").unwrap();
    assert_eq!(key.segments(), ["modules", "a.b", "x_y-z"]);
    assert_eq!(key.to_string(), "modules.\"a.b\".x_y-z");
    assert!(key.starts_with(&KeyPath::parse("modules").unwrap()));
    assert!(!key.starts_with(&KeyPath::parse("modules.a").unwrap()));
    assert_eq!(
        KeyPath::field("modules.wifi", "on").to_string(),
        "modules.wifi.on"
    );
    for bad in ["", "a..b", "a b", ".a", "a.", "\"open", "a.\"\""] {
        assert!(
            matches!(KeyPath::parse(bad), Err(ConfigError::InvalidKeyPath { .. })),
            "{bad:?}"
        );
    }
}
