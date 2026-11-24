//! Fix Round 2 killer tests for all ten Track B Delta-1 surviving mutants (B2-F9: N07, N08, N09,
//! N13, N15, N18, N19, N20, N28, N29), plus B2-F8 and A2-F4.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "integration tests"
)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};

use ouro_config::{
    ConfigDirs, ConfigError, ConfigWarning, DynamicTable, FieldErrorKind, KeyPath, MigrationError,
    OpenOptions, Registry, RepairOutcome, Store, SystemRoot, WritableLayer, fs::RealFs,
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

// ---- N07 + A2-F4: namespace-level deserialize & culprits redaction on sensitive section ----

#[test]
fn kill_n07_a2_f4_namespace_level_deserialize_error_redacts_sensitive_section() {
    fn reject_at_ns(v: &String) -> Result<(), FieldErrorKind> {
        if v.starts_with("MK-") {
            return Err(FieldErrorKind::Custom(format!("rejected secret {v}")));
        }
        Ok(())
    }
    ouro_config::section! {
        /// Section with sensitive keys to exercise namespace-level errors and `culprits`.
        pub struct NsSens in "nssens" (version = 1) {
            /// Secret string.
            tok: String = String::new(), check = reject_at_ns, reload = hot, sensitive;
            /// Secret pin (wrong type via env exercises `culprits` with `ns_key`).
            pin: u32 = 1, reload = hot, sensitive;
        }
    }
    let marker = "MK-RAW-SECRET-N07";
    let reg = Registry::builder().with::<NsSens>().build().unwrap();

    // 1. Env override wrong type (`input.raw == None` -> `culprits` checks `ns_key`).
    let t_env = tempfile::tempdir().unwrap();
    let mut dirs = ConfigDirs::under(t_env.path());
    dirs.env
        .push(("OURO_CONFIG__NSSENS__PIN".to_owned(), marker.to_owned()));
    let (_, env_warns) = Store::open(
        &OpenOptions::user(ouro_config::app_name!("kn07e"), dirs),
        &reg,
    )
    .unwrap();
    let ign = env_warns
        .iter()
        .find_map(|w| match w {
            ConfigWarning::IgnoredOverride { reason, .. } => Some(reason.clone()),
            _ => None,
        })
        .expect("expected IgnoredOverride warning for env override");
    assert!(ign.contains("<redacted>"), "expected <redacted>, got {ign}");
    assert!(!format!("{env_warns:?}").contains(marker), "{env_warns:?}");

    // 2. Non-table scalar at namespace level (`nssens = "MK-..."`) never leaks.
    let raw_scalar = format!("nssens = \"{marker}\"\n");
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("config/ouro")).unwrap();
    std::fs::write(tmp.path().join("config/ouro/config.toml"), &raw_scalar).unwrap();
    let (store, scalar_warns) = Store::open(
        &OpenOptions::user(
            ouro_config::app_name!("kn07u"),
            ConfigDirs::under(tmp.path()),
        ),
        &reg,
    )
    .unwrap();
    assert!(
        !format!("{scalar_warns:?}").contains(marker),
        "{scalar_warns:?}"
    );

    // 3. System trust check failure on sensitive key redacts Display/Debug/source.
    let raw_tok = format!("[nssens]\ntok = \"{marker}\"\n");
    let (_stmp, sys) = setup_sys_root(&raw_tok, "kn07s", "");
    let err = Store::open(
        &OpenOptions::system(ouro_config::app_name!("kn07s"), sys),
        &reg,
    )
    .err()
    .unwrap();
    assert!(
        matches!(&err, ConfigError::Validation { error, .. }
            if error.key.to_string() == "nssens.tok" && error.to_string().contains("<redacted>")),
        "{err:?}"
    );
    assert_no_marker_in_error(&err, marker, "N07 System Validation");

    // 4. Explain on namespace `nssens` redacts sensitive children.
    let why_ns = store.explain(&KeyPath::parse("nssens").unwrap()).unwrap();
    assert!(
        why_ns
            .value
            .as_deref()
            .is_some_and(|v| v.contains("<redacted>")),
        "expected <redacted> in namespace explain, got {why_ns}"
    );
}

// ---- N08, N09, B2-F11: SecretRef URI redaction in DynamicTable AND non-sensitive String ----

#[test]
fn kill_n08_n09_b2_f11_secret_ref_uris_redacted_in_dynamic_table_and_plain_string() {
    ouro_config::section! {
        /// Section with both a DynamicTable and a plain non-sensitive String field.
        pub struct DynUri in "dynuri" (version = 1) {
            /// Opaque table.
            tbl: DynamicTable = DynamicTable::new(), reload = hot;
            /// Plain non-sensitive string.
            note: String = String::from("ok"), reload = hot;
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("config/ouro")).unwrap();
    std::fs::write(
        tmp.path().join("config/ouro/config.toml"),
        "[dynuri]\nnote = \"bitwarden://ouro/plain/n09-marker\"\n\
         [dynuri.tbl]\ntok = \"secret-service://ouro/dyn/n08-marker\"\n",
    )
    .unwrap();
    let reg = Registry::builder().with::<DynUri>().build().unwrap();
    let (store, _) = Store::open(
        &OpenOptions::user(
            ouro_config::app_name!("kn08"),
            ConfigDirs::under(tmp.path()),
        ),
        &reg,
    )
    .unwrap();

    // DynamicTable child holding a SecretRef URI -> <ref> (kills N08 & N09).
    let why_dyn = store
        .explain(&KeyPath::parse("dynuri.tbl.tok").unwrap())
        .unwrap();
    assert_eq!(why_dyn.value.as_deref(), Some("<ref>"));
    assert_eq!(why_dyn.winner.as_ref().unwrap().value, "<ref>");
    assert!(!format!("{why_dyn:?}").contains("n08-marker"));

    // Plain non-sensitive String holding a bitwarden:// URI -> <ref> everywhere.
    let why_note = store
        .explain(&KeyPath::parse("dynuri.note").unwrap())
        .unwrap();
    assert_eq!(why_note.value.as_deref(), Some("<ref>"));
    assert_eq!(why_note.winner.as_ref().unwrap().value, "<ref>");
    assert!(!why_note.to_string().contains("n09-marker"));
    assert!(!format!("{why_note:?}").contains("n09-marker"));

    let note_entry = store
        .list(Some(&KeyPath::parse("dynuri.note").unwrap()), false)
        .next()
        .unwrap();
    assert_eq!(note_entry.value.as_deref(), Some("<ref>"));

    let tbl_entry = store
        .list(Some(&KeyPath::parse("dynuri.tbl").unwrap()), false)
        .next()
        .unwrap();
    assert_eq!(tbl_entry.value.as_deref(), Some("<redacted>"));
}

// ---- N13: paths_overlap ancestor/descendant conflict on Store Move ----

#[test]
fn kill_n13_store_move_into_scalar_parent_refuses_conflict() {
    ouro_config::section! {
        /// Dest with scalar field.
        pub struct ScalarDest in "sdest" (version = 1) {
            /// Scalar.
            x: i64 = 1, reload = hot;
        }
    }
    ouro_config::section! {
        /// Source moving into sdest.x.child.
        pub struct ChildMove in "cmove" (version = 2) {
            /// Dummy.
            ok: bool = true, reload = hot;
        }
        migrations { 1 => 2: move("old", "sdest", "x.child"); }
    }
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("config/ouro")).unwrap();
    std::fs::write(
        tmp.path().join("config/ouro/config.toml"),
        "[sdest]\nx = 5\n[cmove]\nversion = 1\nold = 9\n",
    )
    .unwrap();
    let reg = Registry::builder()
        .with::<ScalarDest>()
        .with::<ChildMove>()
        .build()
        .unwrap();
    let (store, warns) = Store::open(
        &OpenOptions::user(
            ouro_config::app_name!("kn13"),
            ConfigDirs::under(tmp.path()),
        ),
        &reg,
    )
    .unwrap();
    assert_eq!(*store.get::<ScalarDest>().unwrap().x(), 5);
    assert!(warns.iter().any(|w| matches!(
        w,
        ConfigWarning::MigrationFailed {
            namespace: "cmove",
            error: MigrationError::Conflict { .. },
            ..
        }
    )));
}

// ---- N15: two sections moving into same target conflicts second ----

#[test]
fn kill_n15_two_sections_moving_to_same_target_conflicts_second() {
    ouro_config::section! {
        /// Shared dest.
        pub struct SharedDest in "shdest" (version = 1) {
            /// Target.
            slot: String = String::from("def"), reload = hot;
        }
    }
    ouro_config::section! {
        /// First mover.
        pub struct Mover1 in "mov1" (version = 2) {
            /// Dummy.
            ok: bool = true, reload = hot;
        }
        migrations { 1 => 2: move("a", "shdest", "slot"); }
    }
    ouro_config::section! {
        /// Second mover targeting same slot.
        pub struct Mover2 in "mov2" (version = 2) {
            /// Dummy.
            ok: bool = true, reload = hot;
        }
        migrations { 1 => 2: move("b", "shdest", "slot"); }
    }
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("config/ouro")).unwrap();
    std::fs::write(
        tmp.path().join("config/ouro/config.toml"),
        "[mov1]\nversion = 1\na = \"first\"\n[mov2]\nversion = 1\nb = \"second\"\n",
    )
    .unwrap();
    let reg = Registry::builder()
        .with::<SharedDest>()
        .with::<Mover1>()
        .with::<Mover2>()
        .build()
        .unwrap();
    let (store, warns) = Store::open(
        &OpenOptions::user(
            ouro_config::app_name!("kn15"),
            ConfigDirs::under(tmp.path()),
        ),
        &reg,
    )
    .unwrap();
    assert_eq!(store.get::<SharedDest>().unwrap().slot(), "first");
    assert!(warns.iter().any(|w| matches!(
        w,
        ConfigWarning::MigrationFailed {
            namespace: "mov2",
            error: MigrationError::Conflict { .. },
            ..
        }
    )));
}

// ---- N18 & N19: exact newer-version boundary (S::VERSION vs S::VERSION + 1) ----

#[test]
fn kill_n18_n19_newer_version_exact_boundary() {
    ouro_config::section! {
        /// Version-2 section.
        pub struct Ver2 in "ver2" (version = 2) {
            /// Number.
            n: u16 = 1, reload = hot;
        }
    }
    let reg = Registry::builder().with::<Ver2>().build().unwrap();

    // Exact match (version = 2) -> NO NewerVersion, repairable (kills N18).
    let t_eq = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(t_eq.path().join("config/ouro")).unwrap();
    std::fs::write(
        t_eq.path().join("config/ouro/config.toml"),
        "[ver2]\nversion = 2\nn = \"bad\"\n",
    )
    .unwrap();
    let (s_eq, w_eq) = Store::open(
        &OpenOptions::user(
            ouro_config::app_name!("kn18"),
            ConfigDirs::under(t_eq.path()),
        ),
        &reg,
    )
    .unwrap();
    assert!(
        !w_eq
            .iter()
            .any(|w| matches!(w, ConfigWarning::NewerVersion { .. }))
    );
    assert!(matches!(
        s_eq.repair(WritableLayer::User, |_| true),
        Ok(RepairOutcome::Repaired { .. })
    ));

    // Exact boundary +1 (version = 3) -> NewerVersion, repair refused (kills N19).
    let t_gt = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(t_gt.path().join("config/ouro")).unwrap();
    std::fs::write(
        t_gt.path().join("config/ouro/config.toml"),
        "[ver2]\nversion = 3\nn = 5\n",
    )
    .unwrap();
    let (s_gt, w_gt) = Store::open(
        &OpenOptions::user(
            ouro_config::app_name!("kn19"),
            ConfigDirs::under(t_gt.path()),
        ),
        &reg,
    )
    .unwrap();
    assert!(w_gt.iter().any(|w| matches!(
        w,
        ConfigWarning::NewerVersion {
            namespace: "ver2",
            found: 3,
            supported: 2,
            ..
        }
    )));
    assert!(matches!(
        s_gt.repair(WritableLayer::User, |_| true),
        Err(ConfigError::NewerVersion {
            namespace: "ver2",
            found: 3,
            supported: 2
        })
    ));
}

// ---- N20 & B2-F8: config.strict exemption scoped per namespace AND per layer ----

#[test]
fn kill_n20_b2_f8_strict_exemption_is_per_namespace_and_per_layer() {
    ouro_config::section! {
        /// Newer namespace.
        pub struct N20A in "n20a" (version = 1) {
            /// Flag.
            ok: bool = true, reload = hot;
        }
    }
    ouro_config::section! {
        /// Sibling namespace.
        pub struct N20B in "n20b" (version = 1) {
            /// Flag.
            ok: bool = true, reload = hot;
        }
    }
    let reg = Registry::builder()
        .with::<N20A>()
        .with::<N20B>()
        .build()
        .unwrap();

    // 1. Sibling namespace in same layer is NOT exempt (kills N20).
    let (_t1, sys1) = setup_sys_root(
        "[config]\nstrict = true\n[n20a]\nversion = 2\nfuture = 1\n[n20b]\nunknown_sib = 1\n",
        "priv",
        "",
    );
    let err1 = Store::open(
        &OpenOptions::system(ouro_config::app_name!("priv"), sys1),
        &reg,
    )
    .err()
    .unwrap();
    assert!(
        matches!(&err1, ConfigError::StrictUnknownKey { key, .. } if key.to_string() == "n20b.unknown_sib"),
        "{err1:?}"
    );

    // 2. Same namespace in ANOTHER layer at supported version = 1 is NOT exempt (B2-F8).
    let (_t2, sys2) = setup_sys_root(
        "[config]\nstrict = true\n[n20a]\nversion = 2\nfuture = 1\n",
        "priv",
        "[n20a]\nversion = 1\ntypo_in_v1_layer = 9\n",
    );
    let err2 = Store::open(
        &OpenOptions::system(ouro_config::app_name!("priv"), sys2),
        &reg,
    )
    .err()
    .unwrap();
    assert!(
        matches!(&err2, ConfigError::StrictUnknownKey { key, .. } if key.to_string() == "n20a.typo_in_v1_layer"),
        "{err2:?}"
    );
}

// ---- N28: MapValue transformed item keeps fallback version span ----

#[test]
fn kill_n28_map_value_transformed_item_keeps_fallback_version_span() {
    fn to_bad_str(item: &mut toml_edit::Item) -> Result<(), MigrationError> {
        *item = toml_edit::Item::Value(toml_edit::Value::from("not_a_u16"));
        Ok(())
    }
    ouro_config::section! {
        /// Section with MapValue creating a span-less invalid Item.
        pub struct MapSpan in "mapspan" (version = 2) {
            /// Target u16.
            n: u16 = 1, reload = hot;
        }
        migrations { 1 => 2: map("n", to_bad_str); }
    }
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("config/ouro")).unwrap();
    std::fs::write(
        tmp.path().join("config/ouro/config.toml"),
        "[mapspan]\nversion = 1\nn = 5\n",
    )
    .unwrap();
    let reg = Registry::builder().with::<MapSpan>().build().unwrap();
    let (_, warns) = Store::open(
        &OpenOptions::user(
            ouro_config::app_name!("kn28"),
            ConfigDirs::under(tmp.path()),
        ),
        &reg,
    )
    .unwrap();
    let pos = warns
        .iter()
        .find_map(|w| match w {
            ConfigWarning::Broken {
                key: Some(k),
                line,
                col,
                ..
            } if k.to_string() == "mapspan.n" => Some((*line, *col)),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        pos.0,
        Some(2),
        "expected fallback to version line 2, got {pos:?}"
    );
}

// ---- N29: failed section releases its claimed move target for a surviving section ----

#[test]
fn kill_n29_failed_section_releases_claimed_target_for_later_section() {
    ouro_config::section! {
        /// Blocking target.
        pub struct Blk29 in "blk29" (version = 1) {
            /// Already occupied key.
            taken: i64 = 1, reload = hot;
        }
    }
    ouro_config::section! {
        /// Shared target slot.
        pub struct Dest29 in "dst29" (version = 1) {
            /// Target slot.
            slot: String = String::from("def"), reload = hot;
        }
    }
    ouro_config::section! {
        /// Section A claims dst29.slot first, then conflicts on blk29.taken and must roll back.
        pub struct FailA29 in "fa29" (version = 2) {
            /// Flag.
            ok: bool = true, reload = hot;
        }
        migrations {
            1 => 2: move("claim", "dst29", "slot"), move("collide", "blk29", "taken");
        }
    }
    ouro_config::section! {
        /// Section B moves into dst29.slot, which must be free once fa29 rolls back.
        pub struct PassB29 in "pb29" (version = 2) {
            /// Flag.
            ok: bool = true, reload = hot;
        }
        migrations { 1 => 2: move("val", "dst29", "slot"); }
    }
    ouro_config::section! {
        /// Section C ALSO conflicts with blk29.taken after fa29 is dropped (catches Pass-2 early break).
        pub struct FailC29 in "fc29" (version = 2) {
            /// Flag.
            ok: bool = true, reload = hot;
        }
        migrations { 1 => 2: move("clash", "blk29", "taken"); }
    }
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("config/ouro")).unwrap();
    std::fs::write(
        tmp.path().join("config/ouro/config.toml"),
        "[blk29]\ntaken = 7\n\
         [fa29]\nversion = 1\nclaim = \"from_a\"\ncollide = 99\n\
         [pb29]\nversion = 1\nval = \"from_b\"\n\
         [fc29]\nversion = 1\nclash = 88\n",
    )
    .unwrap();
    let reg = Registry::builder()
        .with::<Blk29>()
        .with::<Dest29>()
        .with::<FailA29>()
        .with::<PassB29>()
        .with::<FailC29>()
        .build()
        .unwrap();
    let (store, warns) = Store::open(
        &OpenOptions::user(
            ouro_config::app_name!("kn29"),
            ConfigDirs::under(tmp.path()),
        ),
        &reg,
    )
    .unwrap();
    assert!(warns.iter().any(|w| matches!(
        w,
        ConfigWarning::MigrationFailed {
            namespace: "fa29",
            error: MigrationError::Conflict { .. },
            ..
        }
    )));
    assert!(warns.iter().any(|w| matches!(
        w,
        ConfigWarning::MigrationFailed {
            namespace: "fc29",
            error: MigrationError::Conflict { .. },
            ..
        }
    )));
    assert!(!warns.iter().any(|w| matches!(
        w,
        ConfigWarning::MigrationFailed {
            namespace: "pb29",
            ..
        }
    )));
    assert_eq!(store.get::<Dest29>().unwrap().slot(), "from_b");
    assert_eq!(*store.get::<Blk29>().unwrap().taken(), 7);
}
