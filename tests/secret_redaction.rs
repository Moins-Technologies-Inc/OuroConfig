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

use ouro_config::__private::toml_edit;
use ouro_config::{
    ConfigDirs, ConfigError, ConfigWarning, FieldErrorKind, KeyPath, OpenOptions, REDACTED,
    Registry, SecretProvider, SecretRef, Store, SystemRoot, fs::RealFs,
};

const SECRET_A: &str = "s3cr3t-alpha-998877";
const SECRET_B: &str = "s3cr3t-beta-445566";
const SECRET_REF_LOCATOR: &str = "ouro/homeassistant/prod-token-xyz";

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
        pin: u16 = 1000, range = 1000..=9999, reload = hot, sensitive;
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
    assert_eq!(ss.provider(), SecretProvider::SecretService);
    assert_eq!(ss.locator(), SECRET_REF_LOCATOR);
    assert_eq!(
        ss.as_uri(),
        format!("secret-service://{SECRET_REF_LOCATOR}")
    );

    let bw = SecretRef::bitwarden("item-1234/password").unwrap();
    assert_eq!(bw.provider(), SecretProvider::Bitwarden);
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

        let doc = ouro_config::toml::Document::parse(toml_raw).unwrap();
        let loc_err =
            ouro_config::toml::from_document::<std::collections::BTreeMap<String, SecretRef>>(doc)
                .unwrap_err();
        assert!(!loc_err.to_string().contains(SECRET_A), "{loc_err}");
    }
}

#[test]
fn section_debug_and_direct_validate_redact_sensitive_fields() {
    let cfg: VaultSec = toml_edit::de::from_str(&format!(
        "secret_ref = \"secret-service://{SECRET_REF_LOCATOR}\"\napi_key = \"{SECRET_A}\"\npin = 77\nlabel = \"visible\"\n"
    ))
    .unwrap();
    let dbg = format!("{cfg:?}");
    assert!(dbg.contains("visible"), "{dbg}");
    assert!(dbg.contains(REDACTED), "{dbg}");
    assert!(!dbg.contains(SECRET_A), "{dbg}");
    assert!(!dbg.contains(SECRET_REF_LOCATOR), "{dbg}");
    assert!(!dbg.contains("77"), "{dbg}");

    // Direct `Section::validate` must also redact sensitive `OutOfRange` values.
    let mut errors = Vec::new();
    use ouro_config::Section as _;
    cfg.validate(&mut errors);
    assert_eq!(errors.len(), 1, "{errors:?}");
    let rendered = errors[0].to_string();
    assert!(rendered.contains(REDACTED), "{rendered}");
    assert!(
        !rendered.contains("77"),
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
    assert_eq!(why.value.as_deref(), Some(REDACTED));
    assert_eq!(why.winner.as_ref().unwrap().value, REDACTED);
    assert!(why.shadowed.iter().all(|c| c.value == REDACTED));
    let rendered = why.to_string();
    assert!(!rendered.contains(SECRET_A), "{rendered}");
    assert!(!rendered.contains(SECRET_B), "{rendered}");
    assert!(rendered.contains(REDACTED), "{rendered}");

    // Opt-in reveal (`show_sensitive = true`) exposes the real values.
    let revealed = store.explain_with(&key, true).unwrap();
    assert!(revealed.value.as_deref().unwrap().contains(SECRET_A));
    assert!(revealed.winner.as_ref().unwrap().value.contains(SECRET_A));
    assert!(revealed.shadowed[0].value.contains(SECRET_B));
    assert!(revealed.to_string().contains(SECRET_A));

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
        format!("[vault]\nsecret_ref = \"{SECRET_A}\"\napi_key = \"{weak_secret}\"\npin = 77\n"),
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
    assert!(!logs.contains("77"), "log leaked pin: {logs}");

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
            !dbg.contains("77"),
            "ConfigWarning::Broken leaked pin: {dbg}"
        );
    }

    // Rejected values in default `explain` are also redacted!
    for k in ["vault.secret_ref", "vault.api_key", "vault.pin"] {
        let why = store.explain(&KeyPath::parse(k).unwrap()).unwrap();
        let rendered = why.to_string();
        assert!(!rendered.contains(SECRET_A), "{k}: {rendered}");
        assert!(!rendered.contains("77"), "{k}: {rendered}");
    }

    // 2. System trust: `ConfigError::Display` must NEVER leak the secret for wrong type,
    //    out of range, custom check, or raw SecretRef (closes Slice 1 B-m8).
    let cases = [
        format!("[vault]\nsecret_ref = \"{SECRET_A}\"\n"),
        format!("[vault]\napi_key = \"{weak_secret}\"\n"),
        "[vault]\npin = 77\n".to_owned(),
        format!("[vault]\npin = \"{SECRET_A}\"\n"),
    ];
    for content in cases {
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
        let display = err.to_string();
        assert!(
            !display.contains(SECRET_A),
            "ConfigError::Display leaked secret for {content:?}: {display}"
        );
        assert!(
            !display.contains("77"),
            "ConfigError::Display leaked pin for {content:?}: {display}"
        );
    }
}
