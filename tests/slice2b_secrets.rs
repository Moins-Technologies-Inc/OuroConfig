//! Slice 2b RED/GREEN tests: `SecretRef`, `NonSecret`, `non_secret_type!`, `, sensitive`,
//! closed `DecodeErrorKind`, hand-written redacting `Debug`, and marker-secret sweep.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};

use common::{tmp, write};
use ouro_config::{
    ConfigDirs, ConfigError, ConfigWarning, DecodeErrorKind, DynamicTable, FieldErrorKind, KeyMeta,
    KeyPath, NonSecret, OpenOptions, Registry, Reload, SecretRef, Section, Store,
};

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(ouro_config::__private::schemars::JsonSchema),
    schemars(crate = "ouro_config::__private::schemars")
)]
struct PlainCustom(String);
ouro_config::non_secret_type!(PlainCustom);

ouro_config::section_type! {
    /// Non-secret nested type.
    pub struct SafeSub {
        /// Label.
        label: String = String::from("ok");
    }
}

ouro_config::section_type! {
    /// Nested type containing a sensitive field (must NOT implement `NonSecret`).
    pub struct CredSub {
        /// Credential reference.
        cred: Option<SecretRef> = None, sensitive;
    }
}

ouro_config::section! {
    /// Section exercising sensitive fields, `SecretRef`, `DynamicTable`, and custom `NonSecret`.
    pub struct VaultDemo in "vault_demo" (version = 1) {
        /// Public label.
        label: String = String::from("default-label"), reload = hot;
        /// Bounded number.
        limit: u16 = 10, range = 1..=100, reload = hot;
        /// Custom plain type.
        custom: PlainCustom = PlainCustom(String::from("plain")), reload = hot;
        /// Nested safe sub-table.
        safe_sub: SafeSub = SafeSub::default(), reload = hot;
        /// Sensitive reference.
        api_ref: Option<SecretRef> = None, reload = restart, sensitive;
        /// Sensitive default expression check (D2B-F11).
        pass_hint: String = String::from("CANARY_DEFAULT_EXPR_9911"), reload = restart, sensitive;
        /// Nested sensitive sub-table.
        cred_sub: CredSub = CredSub::default(), reload = restart, sensitive;
        /// DynamicTable requires `, sensitive` under PROVISIONAL OQ-7 Option A.
        extra: DynamicTable = DynamicTable::new(), reload = hot, sensitive;
        /// Composite list for defence-in-depth URI masking.
        tags: Vec<String> = Vec::new(), reload = hot;
        /// Composite map for defence-in-depth URI masking.
        notes: BTreeMap<String, String> = BTreeMap::new(), reload = hot;
        /// Custom check callback.
        checked: String = String::from("ok"), check = check_not_bad, reload = hot;
    }
}

fn check_not_bad(val: &str) -> Result<(), FieldErrorKind> {
    if val.starts_with("bad") {
        Err(FieldErrorKind::Custom(String::from("bad value prefix")))
    } else if val.starts_with("uri") {
        // Simulates a callback mentioning a URI scheme in diagnostic prose.
        Err(FieldErrorKind::Custom(String::from(
            "cannot accept bitwarden://CANARY_CHECK_URI_7733 here",
        )))
    } else {
        Ok(())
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

fn assert_no_marker_in_error(err: &dyn std::error::Error, marker: &str) {
    let disp = err.to_string();
    assert!(!disp.contains(marker), "Display leaked {marker}: {disp}");
    let mut cur = err.source();
    while let Some(src) = cur {
        let s = src.to_string();
        assert!(!s.contains(marker), "Error::source leaked {marker}: {s}");
        cur = src.source();
    }
}

#[test]
fn secret_ref_parse_and_redaction() {
    let canary = String::from("CANARY_SREF_4412");
    let raw = format!("secret-service://ouro/{canary}");
    let parsed = SecretRef::parse(&raw).unwrap();
    assert_eq!(parsed.as_str(), raw);
    assert_eq!(parsed.to_string(), "<redacted>");
    assert_eq!(format!("{parsed:?}"), "SecretRef(<redacted>)");
    assert_eq!(format!("{parsed:#?}"), "SecretRef(<redacted>)");

    let bw = SecretRef::parse("bitwarden://vault/item-1").unwrap();
    assert_eq!(bw.to_string(), "<redacted>");
    assert_ne!(parsed, bw);

    // Strict lowercase scheme enforcement.
    for bad in [
        format!("SECRET-SERVICE://ouro/{canary}"),
        format!("Bitwarden://ouro/{canary}"),
        format!("http://ouro/{canary}"),
        String::from("secret-service://"),
        format!("secret-service://bad space/{canary}"),
        format!("bitwarden://bad\nline/{canary}"),
    ] {
        let err = SecretRef::parse(&bad).unwrap_err();
        assert!(matches!(err, ConfigError::InvalidSecretRef));
        assert_no_marker_in_error(&err, &canary);
        assert!(!format!("{err:?}").contains(&canary));
    }

    // `SecretRef` implements `Ord` and `Hash` so map-key compile-fail tests fail on `NonSecret`.
    let mut bmap = BTreeMap::new();
    bmap.insert(parsed.clone(), 1);
    let mut hmap = HashMap::new();
    hmap.insert(parsed, 1);
    assert_eq!(bmap.len(), 1);
    assert_eq!(hmap.len(), 1);
}

#[test]
fn non_secret_impls_and_key_meta_redaction() {
    fn assert_non_secret<T: NonSecret>() {}
    assert_non_secret::<bool>();
    assert_non_secret::<u16>();
    assert_non_secret::<String>();
    assert_non_secret::<PlainCustom>();
    assert_non_secret::<SafeSub>();
    assert_non_secret::<Option<Vec<SafeSub>>>();
    assert_non_secret::<BTreeMap<String, u32>>();
    assert_non_secret::<HashMap<String, PlainCustom>>();

    // KeyMeta.default for `, sensitive` is unconditionally `"<redacted>"` (D2B-F11).
    let pass_meta = VaultDemo::keys()
        .iter()
        .find(|m| m.name == "pass_hint")
        .unwrap();
    assert!(pass_meta.sensitive);
    assert_eq!(pass_meta.default, "<redacted>");
    assert!(!format!("{pass_meta:?}").contains("CANARY_DEFAULT_EXPR_9911"));

    // Manually constructed KeyMeta with sensitive=true still redacts default in Debug (OQ-8).
    let manual = KeyMeta {
        name: "k",
        doc: "doc\n",
        type_name: "String",
        default: "CANARY_MANUAL_META_8821",
        range: None,
        reload: Reload::Hot,
        ui: None,
        advanced: false,
        sensitive: true,
    };
    let dbg = format!("{manual:?}");
    assert!(!dbg.contains("CANARY_MANUAL_META_8821"), "{dbg}");
    assert!(dbg.contains("<redacted>"), "{dbg}");
}

#[test]
fn marker_secret_sweep_across_store_surfaces() {
    let t = tmp();
    let m_sens = String::from("CANARY_SENS_1001");
    let m_type = String::from("CANARY_TYPE_1002");
    let m_env = String::from("CANARY_ENV_1003");
    let m_uri = String::from("CANARY_URI_1004");
    let m_unk = String::from("CANARY_UNK_1005");

    let cfg = format!(
        "[vault_demo]\n\
         pass_hint = \"{m_sens}\"\n\
         limit = \"{m_type}\"\n\
         {m_unk} = 1\n\
         tags = [\"plain prose mentioning secret-service:// ok\", \"SECRET-SERVICE://app/{m_uri}\"]\n\
         [vault_demo.extra]\n\
         sub_secret = \"{m_sens}\"\n\
         [vault_demo.notes]\n\
         k = \"BitWarden://vault/{m_uri}\"\n"
    );
    write(&t.path().join("config/ouro/config.toml"), &cfg);

    let mut dirs = ConfigDirs::under(t.path());
    dirs.env.push((
        String::from("OURO_CONFIG__VAULT_DEMO__PASS_HINT"),
        m_env.clone(),
    ));
    dirs.overrides.push((
        KeyPath::parse("vault_demo.pass_hint").unwrap(),
        format!("\"{m_env}\""),
    ));

    // ConfigDirs & OpenOptions redacting Debug (OQ-8 Option A).
    let dirs_dbg = format!("{dirs:?}");
    assert!(!dirs_dbg.contains(&m_env), "{dirs_dbg}");
    assert!(dirs_dbg.contains("<1 env entries>"), "{dirs_dbg}");
    assert!(dirs_dbg.contains("<1 overrides>"), "{dirs_dbg}");

    let opts = OpenOptions::user(ouro_config::app_name!("vault"), dirs);
    let opts_dbg = format!("{opts:?}");
    assert!(!opts_dbg.contains(&m_env), "{opts_dbg}");

    let registry = Registry::builder().with::<VaultDemo>().build().unwrap();
    let captured = Arc::new(Mutex::new(String::new()));
    let (store, warnings) =
        tracing::subscriber::with_default(Capture(Arc::clone(&captured)), || {
            Store::open(&opts, &registry).unwrap()
        });
    let logs = captured.lock().unwrap().clone();

    // Verify zero markers in warnings, logs, explain, list, and section Debug.
    let warn_dbg = format!("{warnings:?}");
    let sec = store.get::<VaultDemo>().unwrap();
    let sec_dbg = format!("{sec:?}");
    assert!(!sec_dbg.contains(&m_sens), "{sec_dbg}");
    assert!(!sec_dbg.contains(&m_env), "{sec_dbg}");
    assert!(sec_dbg.contains("<redacted>"), "{sec_dbg}");

    for marker in [
        &m_sens,
        &m_type,
        &m_env,
        &m_uri,
        &m_unk,
        "CANARY_DEFAULT_EXPR_9911",
    ] {
        assert!(
            !warn_dbg.contains(marker),
            "warnings leaked {marker}: {warn_dbg}"
        );
        assert!(!logs.contains(marker), "logs leaked {marker}: {logs}");
    }

    // Broken warning uses closed DecodeErrorKind::TypeMismatch.
    assert!(warnings.iter().any(|w| matches!(
        w,
        ConfigWarning::Broken {
            kind: DecodeErrorKind::TypeMismatch,
            ..
        }
    )));

    // Explain on sensitive key redacts value, winner, shadowed, and default.
    let exp_sens = store
        .explain(&KeyPath::parse("vault_demo.pass_hint").unwrap())
        .unwrap();
    let exp_sens_str = format!("{exp_sens}\n{exp_sens:?}\n{exp_sens:#?}");
    assert!(!exp_sens_str.contains(&m_sens), "{exp_sens_str}");
    assert!(!exp_sens_str.contains(&m_env), "{exp_sens_str}");
    assert!(
        !exp_sens_str.contains("CANARY_DEFAULT_EXPR_9911"),
        "{exp_sens_str}"
    );
    assert!(exp_sens_str.contains("<redacted>"), "{exp_sens_str}");

    // Explain on non-sensitive composite key masks whole URI to `<ref>` but keeps prose.
    let exp_tags = store
        .explain(&KeyPath::parse("vault_demo.tags").unwrap())
        .unwrap();
    let tags_val = exp_tags.value.as_deref().unwrap();
    assert!(
        tags_val.contains("plain prose mentioning secret-service:// ok"),
        "{tags_val}"
    );
    assert!(tags_val.contains("<ref>"), "{tags_val}");
    assert!(!tags_val.contains(&m_uri), "{tags_val}");

    // List redacts sensitive values and masks URIs.
    for entry in store.list(None, false) {
        let s = format!("{entry} {entry:?}");
        for marker in [
            &m_sens,
            &m_type,
            &m_env,
            &m_uri,
            &m_unk,
            "CANARY_DEFAULT_EXPR_9911",
        ] {
            assert!(!s.contains(marker), "list leaked {marker}: {s}");
        }
    }
}

#[test]
fn direct_validate_redacts_uri_in_custom_and_sensitive_checks() {
    let doc = toml_edit::Document::parse("checked = \"uri-trigger\"\n".to_owned()).unwrap();
    let sec: VaultDemo = toml_edit::de::from_document(doc).unwrap();
    let mut errs = Vec::new();
    sec.validate(&mut errs);
    assert_eq!(errs.len(), 1);
    let disp = errs[0].to_string();
    let dbg = format!("{:?}", errs[0]);
    assert!(!disp.contains("CANARY_CHECK_URI_7733"), "{disp}");
    assert!(!dbg.contains("CANARY_CHECK_URI_7733"), "{dbg}");
    assert!(disp.contains("<redacted>"), "{disp}");
}

#[test]
fn invalid_secret_ref_and_repair_plan_redaction_sweep() {
    let t = tmp();
    let canary = String::from("CANARY_BAD_REF_6601");
    let cfg = format!("[vault_demo]\napi_ref = \"HTTP://bad/{canary}\"\n");
    write(&t.path().join("config/ouro/config.toml"), &cfg);

    let reg = Registry::builder().with::<VaultDemo>().build().unwrap();
    let opts = OpenOptions::user(ouro_config::app_name!("vault"), ConfigDirs::under(t.path()));
    let captured = Arc::new(Mutex::new(String::new()));
    let (store, warnings) =
        tracing::subscriber::with_default(Capture(Arc::clone(&captured)), || {
            Store::open(&opts, &reg).unwrap()
        });
    let logs = captured.lock().unwrap().clone();
    assert!(!logs.contains(&canary), "{logs}");
    assert!(warnings.iter().any(|w| matches!(
        w,
        ConfigWarning::Broken {
            kind: DecodeErrorKind::InvalidSecretRef,
            ..
        }
    )));
    assert!(!format!("{warnings:?}").contains(&canary));

    let exp = store
        .explain(&KeyPath::parse("vault_demo.api_ref").unwrap())
        .unwrap();
    assert_eq!(exp.rejected.len(), 1);
    assert_eq!(exp.rejected[0].contribution.value, "<redacted>");
    assert!(!format!("{exp} {exp:?} {exp:#?}").contains(&canary));

    // RepairPlan Debug summarises contents by byte count, never exposing config text (OQ-8).
    let mut plan_dbg = String::new();
    let _ = store
        .repair(ouro_config::WritableLayer::User, |plan| {
            plan_dbg = format!("{plan:?}");
            false
        })
        .unwrap();
    assert!(!plan_dbg.contains(&canary), "{plan_dbg}");
    assert!(plan_dbg.contains("<redacted "), "{plan_dbg}");
}

#[test]
fn repair_plan_redacts_sensitive_ns_unknown_key_and_inline_subkey() {
    let t = tmp();
    let c_unk = String::from("CANARY_REPAIR_UNK_A2");
    let c_sub = String::from("CANARY_INLINE_SUB_A2");
    write(&t.path().join("config/ouro/presets/moinstech.toml"), "");
    write(
        &t.path().join("config/ouro/config.toml"),
        &format!(
            "[config]\nstrict = true\n[vault_demo]\n{c_unk} = \"val\"\npass_hint = {{ {c_sub} = 1 }}\n"
        ),
    );
    let reg = Registry::builder().with::<VaultDemo>().build().unwrap();
    let opts = OpenOptions::user(ouro_config::app_name!("vault"), ConfigDirs::under(t.path()));
    let (store, _warnings) = Store::open(&opts, &reg).unwrap();

    let mut plan_reasons = Vec::new();
    let mut plan_dbg = String::new();
    let _ = store
        .repair(ouro_config::WritableLayer::User, |plan| {
            plan_reasons = plan.reasons.clone();
            plan_dbg = format!("{plan:?}");
            false
        })
        .unwrap();
    assert!(!plan_reasons.is_empty());
    let reasons_joined = plan_reasons.join("\n");
    assert!(!reasons_joined.contains(&c_unk), "{reasons_joined}");
    assert!(!reasons_joined.contains(&c_sub), "{reasons_joined}");
    assert!(!plan_dbg.contains(&c_unk), "{plan_dbg}");
    assert!(!plan_dbg.contains(&c_sub), "{plan_dbg}");
    assert!(
        reasons_joined.contains(r#"vault_demo."<redacted>""#),
        "{reasons_joined}"
    );
}

#[test]
fn malformed_env_var_targeting_sensitive_ns_is_redacted() {
    let t = tmp();
    write(&t.path().join("config/ouro/presets/moinstech.toml"), "");
    let c1 = String::from("CANARY_ENV_MALFORMED_A3A");
    let c2 = String::from("CANARY_ENV_MALFORMED_A3B");
    let mut dirs = ConfigDirs::under(t.path());
    dirs.env.push((
        format!("OURO_CONFIG__VAULT_DEMO____{c1}"),
        String::from("1"),
    ));
    dirs.env.push((
        format!("OURO_CONFIG____VAULT_DEMO__{c2}"),
        String::from("1"),
    ));

    let reg = Registry::builder().with::<VaultDemo>().build().unwrap();
    let opts = OpenOptions::user(ouro_config::app_name!("vault"), dirs);
    let captured = Arc::new(Mutex::new(String::new()));
    let (_store, warnings) =
        tracing::subscriber::with_default(Capture(Arc::clone(&captured)), || {
            Store::open(&opts, &reg).unwrap()
        });
    let logs = captured.lock().unwrap().clone();
    let warn_dbg = format!("{warnings:?}");
    for canary in [&c1, &c2] {
        assert!(!warn_dbg.contains(canary), "{warn_dbg}");
        assert!(!logs.contains(canary), "{logs}");
    }
    assert!(warnings.iter().any(|w| matches!(
        w,
        ConfigWarning::IgnoredOverride { name, .. } if name == "<redacted>"
    )));
}

#[test]
fn programmatic_version_override_redaction_and_nested_version_key() {
    ouro_config::section_type! {
        /// Nested type with a legitimate `version` field (Track B NB1).
        pub struct NestedMeta {
            /// Nested version label.
            version: String = String::from("v0");
        }
    }
    ouro_config::section! {
        /// Section holding a nested `version` field.
        pub struct MetaSec in "meta_sec" (version = 1) {
            /// Nested metadata.
            meta: NestedMeta = NestedMeta::default(), reload = hot;
        }
    }

    let t = tmp();
    write(&t.path().join("config/ouro/presets/moinstech.toml"), "");
    let mut dirs = ConfigDirs::under(t.path());
    // A4: programmatic `<sensitive_ns>.version` must be clamped to `vault_demo.<redacted>`.
    dirs.overrides.push((
        KeyPath::parse("vault_demo.version").unwrap(),
        String::from("99"),
    ));
    // Track B NB1: nested `meta_sec.meta.version` must NOT be treated as a schema version override.
    dirs.env.push((
        String::from("OURO_CONFIG__META_SEC__META__VERSION"),
        String::from("env-v1"),
    ));
    dirs.overrides.push((
        KeyPath::parse("meta_sec.meta.version").unwrap(),
        String::from("prog-v2"),
    ));

    let reg = Registry::builder()
        .with::<VaultDemo>()
        .with::<MetaSec>()
        .build()
        .unwrap();
    let opts = OpenOptions::user(ouro_config::app_name!("vault"), dirs);
    let captured = Arc::new(Mutex::new(String::new()));
    let (store, warnings) =
        tracing::subscriber::with_default(Capture(Arc::clone(&captured)), || {
            Store::open(&opts, &reg).unwrap()
        });
    let logs = captured.lock().unwrap().clone();
    assert!(!logs.contains("vault_demo.version"), "{logs}");
    assert!(warnings.iter().any(|w| matches!(
        w,
        ConfigWarning::IgnoredOverride { name, .. } if name == "vault_demo.\"<redacted>\""
    )));
    assert!(!warnings.iter().any(|w| matches!(
        w,
        ConfigWarning::IgnoredOverride { name, .. } if name.contains("meta")
    )));
    assert_eq!(store.get::<MetaSec>().unwrap().meta().version(), "prog-v2");
}

#[test]
fn config_error_display_redacts_uri_bearing_strings() {
    let err_app = ouro_config::AppName::new("secret-service://CANARY_A5_APP").unwrap_err();
    let disp_app = err_app.to_string();
    assert!(!disp_app.contains("CANARY_A5_APP"), "{disp_app}");
    assert!(disp_app.contains("<ref>"), "{disp_app}");

    let err_unk = ConfigError::UnknownKey {
        key: KeyPath::from_segments(["ns", "secret-service://CANARY_A5_UNK"]),
    };
    let disp_unk = err_unk.to_string();
    assert!(!disp_unk.contains("CANARY_A5_UNK"), "{disp_unk}");
    assert!(disp_unk.contains("<ref>"), "{disp_unk}");

    let err_ns = ConfigError::InvalidNamespace {
        namespace: String::from("bitwarden://CANARY_A5_NS"),
    };
    let disp_ns = err_ns.to_string();
    assert!(!disp_ns.contains("CANARY_A5_NS"), "{disp_ns}");
    assert!(disp_ns.contains("<ref>"), "{disp_ns}");

    // StrictUnknownKey via System trust.
    let t = tmp();
    write(
        &t.path().join("etc/ouro/system.toml"),
        "[config]\nstrict = true\n[vault_demo]\n\"secret-service://CANARY_A5_STRICT\" = 1\n",
    );
    write(&t.path().join("etc/ouro/app.toml"), "");
    let uid = rustix::process::getuid().as_raw();
    let root = ouro_config::SystemRoot::fixture(&ouro_config::fs::RealFs, t.path(), uid).unwrap();
    let reg = Registry::builder().with::<VaultDemo>().build().unwrap();
    let err_strict = Store::open(
        &OpenOptions::system(ouro_config::app_name!("app"), root),
        &reg,
    )
    .err()
    .unwrap();
    let disp_strict = err_strict.to_string();
    assert!(!disp_strict.contains("CANARY_A5_STRICT"), "{disp_strict}");
}

#[test]
fn explain_masks_secret_ref_uris_in_array_of_tables_contributions() {
    ouro_config::section_type! {
        /// Non-sensitive endpoint record.
        pub struct Endpoint {
            /// Endpoint URL.
            url: String = String::new();
        }
    }
    ouro_config::section! {
        /// Section with an ArrayOfTables leaf.
        pub struct AotSec in "aot_sec" (version = 1) {
            /// Endpoints list.
            endpoints: Vec<Endpoint> = Vec::new(), reload = hot;
        }
    }
    let t = tmp();
    let c_preset = "CANARY_A6_PRESET";
    let c_user = "CANARY_A6_USER";
    write(
        &t.path().join("config/ouro/presets/moinstech.toml"),
        &format!("[[aot_sec.endpoints]]\nurl = \"secret-service://{c_preset}\"\n"),
    );
    write(
        &t.path().join("config/ouro/config.toml"),
        &format!("[[aot_sec.endpoints]]\nurl = \"bitwarden://{c_user}\"\n"),
    );
    let reg = Registry::builder().with::<AotSec>().build().unwrap();
    let opts = OpenOptions::user(ouro_config::app_name!("aot"), ConfigDirs::under(t.path()));
    let (store, _warnings) = Store::open(&opts, &reg).unwrap();
    let exp = store
        .explain(&KeyPath::parse("aot_sec.endpoints").unwrap())
        .unwrap();
    let val = exp.value.as_deref().unwrap();
    let winner_val = &exp.winner.as_ref().unwrap().value;
    let shadowed_val = &exp.shadowed[0].value;
    for (label, text) in [
        ("value", val),
        ("winner", winner_val.as_str()),
        ("shadowed", shadowed_val.as_str()),
    ] {
        assert!(!text.contains(c_preset), "{label} leaked preset: {text}");
        assert!(!text.contains(c_user), "{label} leaked user: {text}");
        assert!(text.contains("<ref>"), "{label} missing <ref>: {text}");
    }
}

#[test]
fn system_trust_unsafe_hostname_is_redacted_in_warnings_and_logs() {
    let t = tmp();
    write(&t.path().join("etc/ouro/system.toml"), "");
    write(&t.path().join("etc/ouro/app.toml"), "");
    let uid = rustix::process::getuid().as_raw();
    let root = ouro_config::SystemRoot::fixture(&ouro_config::fs::RealFs, t.path(), uid)
        .unwrap()
        .with_hostname(Some("secret-service://CANARY_A7_HOST"));
    let reg = Registry::builder().build().unwrap();
    let opts = OpenOptions::system(ouro_config::app_name!("app"), root);
    let captured = Arc::new(Mutex::new(String::new()));
    let (_store, warnings) =
        tracing::subscriber::with_default(Capture(Arc::clone(&captured)), || {
            Store::open(&opts, &reg).unwrap()
        });
    let logs = captured.lock().unwrap().clone();
    let warn_dbg = format!("{warnings:?}");
    assert!(!logs.contains("CANARY_A7_HOST"), "{logs}");
    assert!(!warn_dbg.contains("CANARY_A7_HOST"), "{warn_dbg}");
    assert!(warnings.iter().any(|w| matches!(
        w,
        ConfigWarning::UnsafeHostname { raw } if raw.contains("<ref>")
    )));
}
