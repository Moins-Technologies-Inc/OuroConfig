//! Missing mutant-killer tests for all 10 surviving Track B mutants (B01, B04, B05, B07, B10,
//! B12, B15, B16, B21, B23) plus minor/nit regression tests (B-F18, B-F22, A-F8).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use ouro_config::{
    ConfigDirs, ConfigError, ConfigWarning, FieldErrorKind, KeyPath, Migration, MigrationError,
    MigrationOp, OpenOptions, Registry, SecretRef, Store, SystemRoot, apply_migrations, fs::RealFs,
};

// Kills B01 (child of sensitive table key redacted in Store::explain).
#[test]
fn b01_explain_redacts_child_key_beneath_sensitive_table() {
    ouro_config::section! {
        /// Section with sensitive table.
        pub struct SensTbl in "senstbl" (version = 1) {
            /// Sensitive table of credentials.
            creds: BTreeMap<String, String> = BTreeMap::new(), reload = hot, sensitive;
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("config/ouro")).unwrap();
    std::fs::write(
        tmp.path().join("config/ouro/config.toml"),
        "[senstbl.creds]\ndb_pass = \"top-secret-999\"\n",
    )
    .unwrap();
    let reg = Registry::builder().with::<SensTbl>().build().unwrap();
    let (store, _) = Store::open(
        &OpenOptions::user(ouro_config::app_name!("b01"), ConfigDirs::under(tmp.path())),
        &reg,
    )
    .unwrap();
    let why = store
        .explain(&KeyPath::parse("senstbl.creds.db_pass").unwrap())
        .unwrap();
    assert_eq!(why.value.as_deref(), Some("<redacted>"));
    assert!(!why.to_string().contains("top-secret-999"), "{why}");
    assert!(!format!("{why:?}").contains("top-secret-999"), "{why:?}");
}

// Kills B04 (Explanation::Display and Debug redact literal meta.default on sensitive key, B-F17).
#[test]
fn b04_explain_display_and_debug_redact_sensitive_default_expression() {
    ouro_config::section! {
        /// Section with non-empty sensitive literal default.
        pub struct SensDef in "sensdef" (version = 1) {
            /// Sensitive token with literal default.
            tok: String = String::from("lit-default-secret"), reload = hot, sensitive;
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let reg = Registry::builder().with::<SensDef>().build().unwrap();
    let (store, _) = Store::open(
        &OpenOptions::user(ouro_config::app_name!("b04"), ConfigDirs::under(tmp.path())),
        &reg,
    )
    .unwrap();
    let why = store
        .explain(&KeyPath::parse("sensdef.tok").unwrap())
        .unwrap();
    let rendered = why.to_string();
    let debug = format!("{why:?}");
    assert!(!rendered.contains("lit-default-secret"), "{rendered}");
    assert!(rendered.contains("default <redacted>"), "{rendered}");
    assert!(!debug.contains("lit-default-secret"), "{debug}");

    let entry = store
        .list(Some(&KeyPath::parse("sensdef.tok").unwrap()), false)
        .next()
        .unwrap();
    assert!(
        !format!("{entry:?}").contains("lit-default-secret"),
        "{entry:?}"
    );
}

// Kills B05 (redact_field_error_kind redacts OutOfRange.got returned by custom check on sensitive key).
#[test]
fn b05_resolve_redacts_out_of_range_from_custom_check_on_sensitive_key() {
    fn check_pin(v: &u16) -> Result<(), FieldErrorKind> {
        if *v == 7777 {
            Err(FieldErrorKind::OutOfRange {
                got: format!("SECRET_PIN_{v}"),
                expected: "1..=999",
            })
        } else {
            Ok(())
        }
    }
    ouro_config::section! {
        /// Sensitive key with custom OutOfRange check.
        pub struct SensChk in "senschk" (version = 1) {
            /// PIN.
            pin: u16 = 500, check = check_pin, reload = hot, sensitive;
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("config/ouro")).unwrap();
    std::fs::write(
        tmp.path().join("config/ouro/config.toml"),
        "[senschk]\npin = 7777\n",
    )
    .unwrap();
    let reg = Registry::builder().with::<SensChk>().build().unwrap();
    let (_, warnings) = Store::open(
        &OpenOptions::user(ouro_config::app_name!("b05"), ConfigDirs::under(tmp.path())),
        &reg,
    )
    .unwrap();
    let broken = format!("{warnings:?}");
    assert!(!broken.contains("SECRET_PIN_7777"), "{broken}");
    assert!(!broken.contains("7777"), "{broken}");
    assert!(broken.contains("<redacted>"), "{broken}");
}

// Kills B07 (SecretRef rejects non-whitespace control characters like NUL, BEL, ESC).
#[test]
fn b07_secret_ref_rejects_non_whitespace_control_characters() {
    for bad in [
        "secret-service://a\0b",
        "bitwarden://a\x07b",
        "secret-service://a\x1b[31mb",
    ] {
        let err = SecretRef::parse(bad).unwrap_err();
        assert!(matches!(err, ConfigError::InvalidSecretRef), "{err:?}");
    }
    assert!(matches!(
        SecretRef::secret_service("a\0b"),
        Err(ConfigError::InvalidSecretRef)
    ));
    assert!(matches!(
        SecretRef::bitwarden("a\x1bb"),
        Err(ConfigError::InvalidSecretRef)
    ));
}

// Kills B10 (prepare_versions rejects version = 0 in User and System trust).
#[test]
fn b10_store_rejects_zero_schema_version() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("config/ouro")).unwrap();
    std::fs::write(
        tmp.path().join("config/ouro/config.toml"),
        "[config]\nversion = 0\n",
    )
    .unwrap();
    let reg = Registry::builder().build().unwrap();
    let (_, warnings) = Store::open(
        &OpenOptions::user(ouro_config::app_name!("b10"), ConfigDirs::under(tmp.path())),
        &reg,
    )
    .unwrap();
    assert!(
        warnings.iter().any(|w| matches!(
            w,
            ConfigWarning::Broken { key: Some(k), .. } if k.to_string() == "config.version"
        )),
        "{warnings:?}"
    );

    // System trust also fails closed on version = 0.
    let sys_tmp = tempfile::tempdir().unwrap();
    let root = sys_tmp.path();
    std::fs::create_dir_all(root.join("etc/ouro")).unwrap();
    std::fs::write(root.join("etc/ouro/system.toml"), "").unwrap();
    std::fs::write(root.join("etc/ouro/b10s.toml"), "[config]\nversion = 0\n").unwrap();
    let uid = std::fs::metadata(root).unwrap().uid();
    for d in ["", "etc", "etc/ouro"] {
        std::fs::set_permissions(root.join(d), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    for f in ["etc/ouro/system.toml", "etc/ouro/b10s.toml"] {
        std::fs::set_permissions(root.join(f), std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let sys = SystemRoot::fixture(&RealFs, root, uid).unwrap();
    let err = Store::open(
        &OpenOptions::system(ouro_config::app_name!("b10s"), sys),
        &reg,
    )
    .err()
    .unwrap();
    assert!(
        matches!(err, ConfigError::Deserialize { ref key, .. } if key.to_string() == "config.version"),
        "{err:?}"
    );
}

// Kills B12 (apply_migrations with from == to is a no-op, not Downgrade).
#[test]
fn b12_apply_migrations_same_version_is_idempotent_noop() {
    let mut table = "a = 1\nversion = 2\n"
        .parse::<toml_edit::DocumentMut>()
        .unwrap()
        .into_table();
    apply_migrations(&mut table, 2, 2, &[]).unwrap();
    assert_eq!(table.get("a").and_then(|v| v.as_integer()), Some(1));
    assert_eq!(table.get("version").and_then(|v| v.as_integer()), Some(2));
}

// Kills B15 (MigrationOp::Rename self-rename from == to succeeds without Conflict).
#[test]
fn b15_apply_migrations_self_rename_does_not_conflict() {
    let mut table = "a = 1\n"
        .parse::<toml_edit::DocumentMut>()
        .unwrap()
        .into_table();
    let ms = [Migration {
        from: 1,
        to: 2,
        ops: &[MigrationOp::Rename { from: "a", to: "a" }],
    }];
    apply_migrations(&mut table, 1, 2, &ms).unwrap();
    assert_eq!(table.get("a").and_then(|v| v.as_integer()), Some(1));
}

// Kills B16 (duplicate Move target in same Store migration fails with Conflict).
#[test]
fn b16_store_migration_rejects_duplicate_move_targets() {
    ouro_config::section! {
        /// Dest.
        pub struct DupDest in "dupdest" (version = 1) {
            /// Target field.
            target: String = String::new(), reload = hot;
        }
    }
    ouro_config::section! {
        /// Source with two conflicting moves to dupdest.target.
        pub struct DupMove in "dupmove" (version = 2) {
            /// Dummy.
            ok: bool = true, reload = hot;
        }
        migrations {
            1 => 2: move("a", "dupdest", "target"), move("b", "dupdest", "target");
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("config/ouro")).unwrap();
    std::fs::write(
        tmp.path().join("config/ouro/config.toml"),
        "[dupmove]\nversion = 1\na = \"1\"\nb = \"2\"\n",
    )
    .unwrap();
    let reg = Registry::builder()
        .with::<DupDest>()
        .with::<DupMove>()
        .build()
        .unwrap();
    let (_, warnings) = Store::open(
        &OpenOptions::user(ouro_config::app_name!("b16"), ConfigDirs::under(tmp.path())),
        &reg,
    )
    .unwrap();
    assert!(
        warnings.iter().any(|w| matches!(
            w,
            ConfigWarning::MigrationFailed {
                namespace: "dupmove",
                error: MigrationError::Conflict { .. },
                ..
            }
        )),
        "{warnings:?}"
    );
}

// Kills B21 (BestMatch::consider narrower-span tiebreaker at equal depth) + B-F18 span edges.
#[test]
fn b21_and_b_f18_key_path_at_narrower_span_nested_arrays_and_inverted_span() {
    // Interleaved `[[a]]` causes `Item::ArrayOfTables("a")` (depth 1) to span across `[b]`
    // (also depth 1), exercising the narrower-span tiebreaker (`width < prev.width`).
    let raw = "[[a]]\nx = 1\n[b]\ny = 2\n[[a]]\nz = 3\n";
    let doc = toml_edit::Document::parse(raw.to_owned()).unwrap();
    let pos = raw.find("[b]").unwrap();
    assert_eq!(
        ouro_config::toml::key_path_at(&doc, pos..pos + 3).map(|k| k.to_string()),
        Some("b".to_owned())
    );

    // B-F18: nested arrays recurse into inner inline tables.
    let nested = "matrix = [[{ port = \"bad\" }]]\n";
    let nested_doc = toml_edit::Document::parse(nested.to_owned()).unwrap();
    let bad_pos = nested.find("\"bad\"").unwrap();
    assert_eq!(
        ouro_config::toml::key_path_at(&nested_doc, bad_pos..bad_pos + 5).map(|k| k.to_string()),
        Some("matrix.0.0.port".to_owned())
    );
    // B-F18: inverted span (start > end) returns None.
    assert_eq!(
        ouro_config::toml::key_path_at(&nested_doc, std::ops::Range { start: 10, end: 5 }),
        None
    );
}

// Kills B23 (toml::line_col clamps mid-UTF-8-codepoint byte offset instead of panicking).
#[test]
fn b23_line_col_handles_mid_utf8_codepoint_without_panicking() {
    let raw = "a = \"é\"\n"; // 'é' occupies bytes 5..7
    assert_eq!(ouro_config::toml::line_col(raw, 6), (1, 6));
}
