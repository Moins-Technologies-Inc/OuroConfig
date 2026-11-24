//! Fix Round 2 tests for majors and minors: B2-F6 (sensitive map/DynamicTable key names),
//! B2-F12 (`DynamicTable` / `section_type!` `Debug`), B2-F13 (`-nan` equality), A2-F1
//! (`Explanation` Slice 1 compatibility), A2-F2 (zero lint attrs in macros), A2-F3
//! (`MigrationError::DuplicateStep`).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "integration tests"
)]

use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use ouro_config::{
    ConfigDirs, ConfigError, ConfigWarning, DynamicTable, Explanation, KeyPath, Migration,
    MigrationError, OpenOptions, Registry, SecretRef, Store, SystemRoot, apply_migrations,
    fs::RealFs,
};

fn setup_sys_root(sys_toml: &str, app: &str, app_toml: &str) -> (tempfile::TempDir, SystemRoot) {
    let tmp = tempfile::tempdir().unwrap();
    let etc = tmp.path().join("etc/ouro");
    std::fs::create_dir_all(&etc).unwrap();
    std::fs::write(etc.join("system.toml"), sys_toml).unwrap();
    std::fs::write(etc.join(format!("{app}.toml")), app_toml).unwrap();
    for d in ["", "etc", "etc/ouro"] {
        std::fs::set_permissions(tmp.path().join(d), std::fs::Permissions::from_mode(0o755))
            .unwrap();
    }
    for f in ["etc/ouro/system.toml", &format!("etc/ouro/{app}.toml")] {
        std::fs::set_permissions(tmp.path().join(f), std::fs::Permissions::from_mode(0o644))
            .unwrap();
    }
    let uid = std::fs::metadata(tmp.path()).unwrap().uid();
    let root = SystemRoot::fixture(&RealFs, tmp.path(), uid).unwrap();
    (tmp, root)
}

fn assert_no_marker_in_error(err: &dyn std::error::Error, marker: &str, ctx: &str) {
    assert!(!err.to_string().contains(marker), "{ctx} Display: {err}");
    assert!(!format!("{err:?}").contains(marker), "{ctx} Debug: {err:?}");
    assert!(
        !format!("{err:#?}").contains(marker),
        "{ctx} Pretty: {err:#?}"
    );
    let mut hop = err.source();
    while let Some(src) = hop {
        assert!(
            !src.to_string().contains(marker),
            "{ctx} source Display: {src}"
        );
        assert!(
            !format!("{src:?}").contains(marker),
            "{ctx} source Debug: {src:?}"
        );
        hop = src.source();
    }
}

#[test]
fn b2_f6_sensitive_map_and_dynamic_table_key_names_redacted() {
    ouro_config::section! {
        /// Section with sensitive map and sensitive DynamicTable.
        pub struct SensKeys in "skeys" (version = 1) {
            /// Sensitive map.
            kv: BTreeMap<String, u32> = BTreeMap::new(), reload = hot, sensitive;
            /// Sensitive DynamicTable.
            bag: DynamicTable = DynamicTable::new(), reload = hot, sensitive;
        }
    }
    let m_map = "MK-SENS-MAPKEY-601";
    let m_dyn = "MK-SENS-DYNKEY-602";
    let raw = format!("[skeys.kv]\n\"{m_map}\" = \"bad\"\n[skeys.bag]\n\"{m_dyn}\" = \"v\"\n");
    let reg = Registry::builder().with::<SensKeys>().build().unwrap();

    // User trust: Broken warning clamps key to skeys.kv; explain & list redact skeys.bag key names.
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("config/ouro")).unwrap();
    std::fs::write(tmp.path().join("config/ouro/config.toml"), &raw).unwrap();
    let (store, warns) = Store::open(
        &OpenOptions::user(
            ouro_config::app_name!("b2f6u"),
            ConfigDirs::under(tmp.path()),
        ),
        &reg,
    )
    .unwrap();
    assert!(warns.iter().any(|w| matches!(
        w,
        ConfigWarning::Broken { key: Some(k), reason, .. }
            if k.to_string() == "skeys.kv" && reason.contains("<redacted>")
    )));
    assert!(!format!("{warns:?}").contains(m_map), "{warns:?}");
    let bag_why = store
        .explain(&KeyPath::parse("skeys.bag").unwrap())
        .unwrap();
    assert_eq!(bag_why.value.as_deref(), Some("<redacted>"));
    assert!(!format!("{bag_why:?}").contains(m_dyn));
    let ns_why = store.explain(&KeyPath::parse("skeys").unwrap()).unwrap();
    assert!(!ns_why.to_string().contains(m_dyn));
    assert!(!ns_why.to_string().contains(m_map));

    // System trust: fails closed with key clamped to skeys.kv, m_map absent.
    let (_stmp, sys) = setup_sys_root(&raw, "b2f6s", "");
    let err = Store::open(
        &OpenOptions::system(ouro_config::app_name!("b2f6s"), sys),
        &reg,
    )
    .err()
    .unwrap();
    assert!(
        matches!(&err, ConfigError::Deserialize { key, message, .. }
            if key.to_string() == "skeys.kv" && message.contains("<redacted>")),
        "{err:?}"
    );
    assert_no_marker_in_error(&err, m_map, "B2-F6 System Deserialize");
}

#[test]
fn b2_f12_dynamic_table_and_section_type_debug_redact_secrets() {
    ouro_config::section_type! {
        /// Nested type with SecretRef and plain field.
        pub struct NestedDbg {
            /// Secret ref.
            cred: Option<SecretRef> = None;
            /// Visible label.
            label: String = String::from("ok");
        }
    }
    let m_val = "MK-DYN-DBG-VAL-121";
    let m_key = "MK-DYN-DBG-KEY-122";
    let mut dt = DynamicTable::new();
    dt.as_table_mut().insert(
        "tok",
        toml_edit::value(format!("secret-service://ouro/{m_val}")),
    );
    dt.as_table_mut().insert(
        &format!("bitwarden://ouro/{m_key}"),
        toml_edit::value("other"),
    );
    let dbg = format!("{dt:?}");
    assert!(!dbg.contains(m_val), "DynamicTable Debug leaked val: {dbg}");
    assert!(!dbg.contains(m_key), "DynamicTable Debug leaked key: {dbg}");
    assert!(dbg.contains("<ref>"), "expected <ref> in Debug: {dbg}");

    let nested = NestedDbg {
        cred: Some(SecretRef::bitwarden("ouro/nested/m123").unwrap()),
        label: String::from("visible-label"),
    };
    let ndbg = format!("{nested:?}");
    assert!(!ndbg.contains("m123"), "section_type Debug leaked: {ndbg}");
    assert!(ndbg.contains("<redacted>"), "expected <redacted>: {ndbg}");
    assert!(
        ndbg.contains("visible-label"),
        "visible sibling preserved: {ndbg}"
    );
}

#[test]
fn b2_f13_dynamic_table_nan_and_neg_nan_partial_eq() {
    let a: DynamicTable = toml_edit::de::from_str("x = nan\n").unwrap();
    let b: DynamicTable = toml_edit::de::from_str("x = -nan\n").unwrap();
    assert_eq!(a, b);
    let ser = toml_edit::ser::to_string(&b).unwrap();
    let rt: DynamicTable = toml_edit::de::from_str(&ser).unwrap();
    assert_eq!(b, rt);
}

#[test]
fn a2_f1_explanation_struct_literal_and_destructuring_compat() {
    let e1 = Explanation {
        key: KeyPath::parse("app.port").unwrap(),
        value: Some("8080".to_owned()),
        winner: None,
        shadowed: Vec::new(),
        rejected: Vec::new(),
        meta: None,
    };
    let e2 = e1.clone();
    assert_eq!(e1, e2);
    let Explanation {
        key,
        value,
        winner,
        shadowed,
        rejected,
        meta,
    } = e1;
    assert_eq!(key.to_string(), "app.port");
    assert_eq!(value.as_deref(), Some("8080"));
    assert!(winner.is_none() && shadowed.is_empty() && rejected.is_empty() && meta.is_none());
}

mod a2_f2_strict_caller {
    #![forbid(unused_imports, dead_code)]

    use ouro_config::SecretRef;

    #[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
    pub struct UnclassifiedCustom(pub String);

    ouro_config::section_type! {
        /// Nested section type under forbid(unused_imports, dead_code).
        pub struct StrictNested {
            /// Secret ref.
            pub_ref: Option<SecretRef> = None;
            /// Plain value.
            count: u32 = 1;
        }
    }

    ouro_config::section! {
        /// Legacy syntax section under forbid(unused_imports, dead_code).
        pub struct StrictLegacy in "strictleg" (version = 1) {
            /// Plain flag.
            flag: bool = true, reload = hot;
        }
    }

    ouro_config::section! {
        /// Extended syntax section under forbid(unused_imports, dead_code).
        pub struct StrictExt in "strictext" (version = 1) {
            /// Nested struct.
            nested: StrictNested = StrictNested::default(), reload = hot, advanced;
            /// Unclassified custom type.
            custom: UnclassifiedCustom = UnclassifiedCustom(String::new()), reload = hot;
        }
    }

    ouro_config::registry! {
        /// Strict test registry under forbid(unused_imports, dead_code).
        pub static STRICT_REG = [StrictLegacy, StrictExt];
    }
}

#[test]
fn a2_f2_macros_compile_cleanly_under_forbid_unused_imports_and_dead_code() {
    let reg: &Registry = &a2_f2_strict_caller::STRICT_REG;
    let _ = a2_f2_strict_caller::StrictLegacy::default().flag();
    let ext = a2_f2_strict_caller::StrictExt::default();
    let _ = (
        ext.nested().pub_ref.as_ref(),
        ext.nested().count,
        &ext.custom().0,
    );
    assert!(reg.namespaces().any(|n| n == "strictleg"));
    assert!(reg.namespaces().any(|n| n == "strictext"));
}

#[test]
fn a2_f3_duplicate_migration_step_returns_typed_duplicate_step_error() {
    let mut table = "version = 1\na = 1\n"
        .parse::<toml_edit::DocumentMut>()
        .unwrap()
        .into_table();
    let dup = [
        Migration {
            from: 1,
            to: 2,
            ops: &[],
        },
        Migration {
            from: 1,
            to: 2,
            ops: &[],
        },
    ];
    let err = apply_migrations(&mut table, 1, 2, &dup).unwrap_err();
    assert_eq!(err, MigrationError::DuplicateStep { from: 1, to: 2 });
    assert!(
        err.to_string().contains("duplicate migration step 1 => 2"),
        "{err}"
    );
    assert!(!err.to_string().contains("must exceed source"), "{err}");
}
