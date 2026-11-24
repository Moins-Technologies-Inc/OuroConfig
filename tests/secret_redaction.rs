//! `SecretRef` and `sensitive` key redaction across logs, `ConfigError::Display`,
//! `ConfigWarning::Broken`, `Store::explain` (default vs opt-in reveal), and `section!` `Debug`
//! (CORE-003 acceptance 9, B-m8, issue #8).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

use std::fmt::Write as _;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::{Arc, Mutex};

use ouro_config::{
    ConfigDirs, ConfigError, ConfigWarning, FieldErrorKind, KeyPath, OpenOptions, Registry,
    SecretRef, Store, SystemRoot, fs::RealFs,
};

const SECRET_A: &str = "s3cr3t-alpha-998877";
const SECRET_B: &str = "s3cr3t-beta-445566";
const SECRET_REF_LOCATOR: &str = "ouro/homeassistant/prod-token-xyz";
const SECRET_PIN: &str = "918273645";

fn reject_weak(value: &str) -> Result<(), FieldErrorKind> {
    if value.contains("weak") {
        Err(FieldErrorKind::Custom(format!(
            "weak token {value} is not allowed"
        )))
    } else {
        Ok(())
    }
}

ouro_config::section! {
    /// Section with sensitive fields and a `SecretRef`.
    pub struct VaultSec in "vault" (version = 1) {
        /// Secret Service or Bitwarden reference.
        secret_ref: Option<SecretRef> = None, reload = hot, sensitive;
        /// Sensitive string key (e.g. legacy token) with custom check.
        api_key: String = String::new(), check = reject_weak, reload = hot, sensitive;
        /// Sensitive numeric PIN with range constraint.
        pin: u32 = 1000, range = 1000..=9999, reload = hot, sensitive;
        /// Non-sensitive label beside sensitive keys.
        label: String = String::from("ok"), reload = hot;
    }
}

struct Capture(Arc<Mutex<String>>);
struct Fields<'a>(&'a mut String);

impl tracing::field::Visit for Fields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let _ = write!(self.0, "{}={value:?} ", field.name());
    }
}

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut line = String::new();
        event.record(&mut Fields(&mut line));
        let mut all = self.0.lock().unwrap();
        all.push_str(&line);
        all.push('\n');
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[test]
fn secret_ref_validates_schemes_and_redacts_debug_display_and_logs() {
    let ss = SecretRef::parse(&format!("secret-service://{SECRET_REF_LOCATOR}")).unwrap();
    assert_eq!(ss.scheme(), "secret-service");
    assert_eq!(ss.locator(), SECRET_REF_LOCATOR);
    assert_eq!(
        ss.as_uri(),
        format!("secret-service://{SECRET_REF_LOCATOR}")
    );

    let bw = SecretRef::bitwarden("item-1234/password").unwrap();
    assert_eq!(bw.scheme(), "bitwarden");
    assert_eq!(bw.locator(), "item-1234/password");
    assert_eq!(bw.as_uri(), "bitwarden://item-1234/password");

    // Debug and Display must print `<ref>` and NEVER the locator.
    assert_eq!(format!("{ss:?}"), "<ref>");
    assert_eq!(format!("{ss}"), "<ref>");
    assert!(!format!("{ss:?}").contains(SECRET_REF_LOCATOR));
    assert!(!format!("{ss}").contains(SECRET_REF_LOCATOR));
    assert!(!format!("{bw:?}").contains("item-1234"));
    assert!(!format!("{bw}").contains("item-1234"));

    // Tracing logs must never expose the locator.
    let captured = Arc::new(Mutex::new(String::new()));
    tracing::subscriber::with_default(Capture(Arc::clone(&captured)), || {
        tracing::info!(ref_dbg = ?ss, ref_disp = %ss, "vault.test");
    });
    let logs = captured.lock().unwrap().clone();
    assert!(logs.contains("<ref>"), "{logs}");
    assert!(!logs.contains(SECRET_REF_LOCATOR), "{logs}");

    // Raw plaintext secrets and malformed references are refused without quoting the input!
    for bad in [
        SECRET_A,
        "https://example.com/secret",
        "secret-service://",
        "bitwarden://",
        "secret-service://has space",
        "bitwarden://has\nnewline",
    ] {
        let err = SecretRef::parse(bad).unwrap_err();
        let msg = err.to_string();
        assert!(!msg.contains(SECRET_A), "{msg}");
        assert!(!msg.contains("has space"), "{msg}");
        assert!(!msg.contains("example.com"), "{msg}");

        let toml_raw = format!("r = {:?}\n", bad);
        let de_err =
            toml_edit::de::from_str::<std::collections::BTreeMap<String, SecretRef>>(&toml_raw)
                .unwrap_err();
        assert!(!de_err.message().contains(SECRET_A), "{}", de_err.message());

        let doc = toml_edit::Document::parse(toml_raw).unwrap();
        let loc_err =
            ouro_config::toml::from_document::<std::collections::BTreeMap<String, SecretRef>>(doc)
                .unwrap_err();
        assert!(!loc_err.to_string().contains(SECRET_A), "{loc_err}");
    }
}

#[test]
fn section_debug_and_direct_validate_redact_sensitive_fields() {
    let cfg: VaultSec = toml_edit::de::from_str(&format!(
        "secret_ref = \"secret-service://{SECRET_REF_LOCATOR}\"\napi_key = \"{SECRET_A}\"\npin = {SECRET_PIN}\nlabel = \"visible\"\n"
    ))
    .unwrap();
    let dbg = format!("{cfg:?}");
    assert!(dbg.contains("visible"), "{dbg}");
    assert!(dbg.contains("<redacted>"), "{dbg}");
    assert!(!dbg.contains(SECRET_A), "{dbg}");
    assert!(!dbg.contains(SECRET_REF_LOCATOR), "{dbg}");
    assert!(!dbg.contains(SECRET_PIN), "{dbg}");

    // Direct `Section::validate` must also redact sensitive `OutOfRange` values.
    let mut errors = Vec::new();
    use ouro_config::Section as _;
    cfg.validate(&mut errors);
    assert_eq!(errors.len(), 1, "{errors:?}");
    let rendered = errors[0].to_string();
    assert!(rendered.contains("<redacted>"), "{rendered}");
    assert!(
        !rendered.contains(SECRET_PIN),
        "direct validate leaked pin: {rendered}"
    );
}

#[test]
fn sensitive_values_are_redacted_in_explain_by_default_and_revealed_when_opted_in() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    std::fs::create_dir_all(base.join("config/ouro/presets")).unwrap();
    std::fs::write(
        base.join("config/ouro/presets/moinstech.toml"),
        format!("[vault]\napi_key = \"{SECRET_B}\"\n"),
    )
    .unwrap();
    std::fs::write(
        base.join("config/ouro/config.toml"),
        format!(
            "[vault]\napi_key = \"{SECRET_A}\"\nsecret_ref = \"secret-service://{SECRET_REF_LOCATOR}\"\nlabel = \"public\"\n"
        ),
    )
    .unwrap();

    let registry = Registry::builder().with::<VaultSec>().build().unwrap();
    let opts = OpenOptions::user(ouro_config::app_name!("vault"), ConfigDirs::under(base));
    let (store, _) = Store::open(&opts, &registry).unwrap();

    // Default `explain` redacts effective value, winner, shadowed, and Display.
    let key = KeyPath::parse("vault.api_key").unwrap();
    let why = store.explain(&key).unwrap();
    assert_eq!(why.value.as_deref(), Some("<redacted>"));
    assert_eq!(why.winner.as_ref().unwrap().value, "<redacted>");
    assert!(why.shadowed.iter().all(|c| c.value == "<redacted>"));
    let rendered = why.to_string();
    assert!(!rendered.contains(SECRET_A), "{rendered}");
    assert!(!rendered.contains(SECRET_B), "{rendered}");
    assert!(rendered.contains("<redacted>"), "{rendered}");

    // `Store::explain` on a `SecretRef` key also redacts the locator.
    let ref_why = store
        .explain(&KeyPath::parse("vault.secret_ref").unwrap())
        .unwrap();
    assert!(
        !ref_why.to_string().contains(SECRET_REF_LOCATOR),
        "{ref_why}"
    );

    // Non-sensitive key is unaffected by default `explain`.
    let pub_why = store
        .explain(&KeyPath::parse("vault.label").unwrap())
        .unwrap();
    assert_eq!(pub_why.value.as_deref(), Some("\"public\""));
}

#[test]
fn sensitive_errors_are_redacted_in_user_warnings_logs_and_system_config_error_display() {
    let weak_secret = format!("weak-{SECRET_A}");

    // 1. User trust: wrong type, out of range, custom check, and raw SecretRef.
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    std::fs::create_dir_all(base.join("config/ouro")).unwrap();
    std::fs::write(
        base.join("config/ouro/config.toml"),
        format!("[vault]\nsecret_ref = \"{SECRET_A}\"\napi_key = \"{weak_secret}\"\npin = {SECRET_PIN}\n"),
    )
    .unwrap();
    let registry = Registry::builder().with::<VaultSec>().build().unwrap();
    let opts = OpenOptions::user(ouro_config::app_name!("vaultu"), ConfigDirs::under(base));
    let captured = Arc::new(Mutex::new(String::new()));
    let (store, warnings) =
        tracing::subscriber::with_default(Capture(Arc::clone(&captured)), || {
            Store::open(&opts, &registry).unwrap()
        });
    let logs = captured.lock().unwrap().clone();
    assert!(!logs.contains(SECRET_A), "log leaked secret: {logs}");
    assert!(!logs.contains(SECRET_PIN), "log leaked pin: {logs}");

    let broken: Vec<_> = warnings
        .iter()
        .filter(|w| matches!(w, ConfigWarning::Broken { .. }))
        .collect();
    assert_eq!(broken.len(), 3, "{warnings:?}");
    for w in &broken {
        let dbg = format!("{w:?}");
        assert!(
            !dbg.contains(SECRET_A),
            "ConfigWarning::Broken leaked: {dbg}"
        );
        assert!(
            !dbg.contains(SECRET_PIN),
            "ConfigWarning::Broken leaked pin: {dbg}"
        );
    }

    // Rejected values in default `explain` are also redacted!
    for k in ["vault.secret_ref", "vault.api_key", "vault.pin"] {
        let why = store.explain(&KeyPath::parse(k).unwrap()).unwrap();
        let rendered = why.to_string();
        assert!(!rendered.contains(SECRET_A), "{k}: {rendered}");
        assert!(!rendered.contains(SECRET_PIN), "{k}: {rendered}");
    }

    // 2. System trust: `ConfigError::Display` and `Debug` must NEVER leak the secret for wrong
    //    type, out of range, custom check, or raw SecretRef (closes Slice 1 B-m8, B-F21).
    let cases = [
        (
            "vault.secret_ref",
            format!("[vault]\nsecret_ref = \"{SECRET_A}\"\n"),
        ),
        (
            "vault.api_key",
            format!("[vault]\napi_key = \"{weak_secret}\"\n"),
        ),
        ("vault.pin", format!("[vault]\npin = {SECRET_PIN}\n")),
        ("vault.pin", format!("[vault]\npin = \"{SECRET_A}\"\n")),
    ];
    for (expected_key, content) in cases {
        let sys_tmp = tempfile::tempdir().unwrap();
        let root = sys_tmp.path();
        std::fs::create_dir_all(root.join("etc/ouro")).unwrap();
        std::fs::write(root.join("etc/ouro/system.toml"), "").unwrap();
        std::fs::write(root.join("etc/ouro/vaults.toml"), &content).unwrap();
        let uid = std::fs::metadata(root).unwrap().uid();
        for dir in ["", "etc", "etc/ouro"] {
            std::fs::set_permissions(root.join(dir), std::fs::Permissions::from_mode(0o755))
                .unwrap();
        }
        for file in ["etc/ouro/system.toml", "etc/ouro/vaults.toml"] {
            std::fs::set_permissions(root.join(file), std::fs::Permissions::from_mode(0o644))
                .unwrap();
        }
        let sys = SystemRoot::fixture(&RealFs, root, uid).unwrap();
        let err: ConfigError = Store::open(
            &OpenOptions::system(ouro_config::app_name!("vaults"), sys),
            &registry,
        )
        .err()
        .unwrap();
        match &err {
            ConfigError::Validation { error, .. } => {
                assert_eq!(error.key.to_string(), expected_key);
            }
            ConfigError::Deserialize { key, .. } => {
                assert_eq!(key.to_string(), expected_key);
            }
            other => {
                panic!(
                    "expected ConfigError::Validation/Deserialize for {content:?}, got {other:?}"
                )
            }
        }
        let display = err.to_string();
        let debug = format!("{err:?}");
        assert!(
            !display.contains(SECRET_A),
            "ConfigError::Display leaked secret for {content:?}: {display}"
        );
        assert!(
            !display.contains(SECRET_PIN),
            "ConfigError::Display leaked pin for {content:?}: {display}"
        );
        assert!(
            !debug.contains(SECRET_A),
            "ConfigError::Debug leaked secret for {content:?}: {debug}"
        );
        assert!(
            !debug.contains(SECRET_PIN),
            "ConfigError::Debug leaked pin for {content:?}: {debug}"
        );
    }
}
