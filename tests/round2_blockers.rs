//! Fix Round 2 RED reproducers for Track B delta blockers B2-F1..B2-F5 and partial-fix residuals
//! (B-F3 source/Debug leak, B-F11 `[ns.version]` table repair = B2-F7).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::error::Error as _;
use std::fmt::{Debug, Write as _};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::{Arc, Mutex};

use ouro_config::{
    ConfigDirs, ConfigError, ConfigWarning, DynamicTable, KeyPath, MigrationError, OpenOptions,
    Registry, RepairOutcome, SecretRef, Section, Store, SystemRoot, WritableLayer, fs::RealFs,
};

fn assert_no_marker_in_error(err: &dyn std::error::Error, marker: &str, ctx: &str) {
    let disp = err.to_string();
    let dbg = format!("{err:?}");
    let pretty = format!("{err:#?}");
    assert!(
        !disp.contains(marker),
        "{ctx}: Display leaked {marker}: {disp}"
    );
    assert!(!dbg.contains(marker), "{ctx}: Debug leaked {marker}: {dbg}");
    assert!(
        !pretty.contains(marker),
        "{ctx}: Pretty Debug leaked {marker}: {pretty}"
    );
    let mut hop = err.source();
    let mut depth = 1usize;
    while let Some(src) = hop {
        let s_disp = src.to_string();
        let s_dbg = format!("{src:?}");
        let s_pretty = format!("{src:#?}");
        assert!(
            !s_disp.contains(marker),
            "{ctx}: source({depth}) Display leaked {marker}: {s_disp}"
        );
        assert!(
            !s_dbg.contains(marker),
            "{ctx}: source({depth}) Debug leaked {marker}: {s_dbg}"
        );
        assert!(
            !s_pretty.contains(marker),
            "{ctx}: source({depth}) Pretty leaked {marker}: {s_pretty}"
        );
        hop = src.source();
        depth += 1;
    }
}

fn assert_no_marker_in_debug(val: &dyn Debug, marker: &str, ctx: &str) {
    let dbg = format!("{val:?}");
    let pretty = format!("{val:#?}");
    assert!(!dbg.contains(marker), "{ctx}: Debug leaked {marker}: {dbg}");
    assert!(
        !pretty.contains(marker),
        "{ctx}: Pretty Debug leaked {marker}: {pretty}"
    );
}

struct Capture(Arc<Mutex<String>>);
struct Fields<'a>(&'a mut String);
impl tracing::field::Visit for Fields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn Debug) {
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
        let mut s = self.0.lock().unwrap();
        event.record(&mut Fields(&mut s));
        s.push('\n');
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

fn setup_sys_root(
    system_toml: &str,
    app_name: &str,
    app_toml: &str,
) -> (tempfile::TempDir, SystemRoot) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("etc/ouro")).unwrap();
    std::fs::write(root.join("etc/ouro/system.toml"), system_toml).unwrap();
    std::fs::write(root.join(format!("etc/ouro/{app_name}.toml")), app_toml).unwrap();
    let uid = std::fs::metadata(root).unwrap().uid();
    for d in ["", "etc", "etc/ouro"] {
        std::fs::set_permissions(root.join(d), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    for f in [
        "etc/ouro/system.toml".to_owned(),
        format!("etc/ouro/{app_name}.toml"),
    ] {
        std::fs::set_permissions(root.join(f), std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let sys = SystemRoot::fixture(&RealFs, root, uid).unwrap();
    (tmp, sys)
}

#[test]
fn b2_f1_located_and_toml_file_error_syntax_never_leak_source_excerpts() {
    let m_plain = "MK-LOCATED-PLAINTEXT-101";
    let doc1 = toml_edit::Document::parse(format!("r = \"{m_plain}\"\n")).unwrap();
    let err1 = ouro_config::toml::from_document::<BTreeMap<String, SecretRef>>(doc1).unwrap_err();
    assert!(err1.source().is_some());
    assert!(
        err1.to_string().contains("invalid secret reference"),
        "{err1}"
    );
    assert_no_marker_in_error(&err1, m_plain, "Located plaintext SecretRef");

    let m_int = "887766554";
    let doc2 = toml_edit::Document::parse(format!("r = {m_int}\n")).unwrap();
    let err2 = ouro_config::toml::from_document::<BTreeMap<String, SecretRef>>(doc2).unwrap_err();
    assert!(err2.source().is_some());
    assert!(
        err2.to_string().contains("invalid secret reference"),
        "{err2}"
    );
    assert_no_marker_in_error(&err2, m_int, "Located int SecretRef");

    let m_syn = "MK-SYNTAX-LINE-SECRET-102";
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("broken.toml");
    std::fs::write(&path, format!("[vault]\napi_key = \"{m_syn}\n")).unwrap();
    let mut buf = Vec::new();
    let err3 = ouro_config::toml::parse_file(&path, 1024 * 1024, &mut buf).unwrap_err();
    assert!(err3.source().is_some());
    assert!(err3.to_string().contains(":2:"), "{err3}");
    assert_no_marker_in_error(&err3, m_syn, "TomlFileError::Syntax");
}

#[derive(Debug)]
struct RawMigErr(String);
impl std::fmt::Display for RawMigErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for RawMigErr {}

fn fail_with_item_value(item: &mut toml_edit::Item) -> Result<(), MigrationError> {
    Err(MigrationError::TransformSource {
        key: "legacy_api_key".to_owned(),
        source: Arc::new(RawMigErr(format!(
            "cannot transform {}",
            item.as_str().unwrap_or("<non-str>")
        ))),
    })
}

fn fail_pre_move(item: &mut toml_edit::Item) -> Result<(), MigrationError> {
    Err(MigrationError::TransformSource {
        key: "legacy_tok".to_owned(),
        source: Arc::new(RawMigErr(format!(
            "move failed on {}",
            item.as_str().unwrap_or("<non-str>")
        ))),
    })
}

fn fail_nonsens_uri(item: &mut toml_edit::Item) -> Result<(), MigrationError> {
    Err(MigrationError::TransformSource {
        key: "plain_note".to_owned(),
        source: Arc::new(RawMigErr(format!(
            "bad plain {}",
            item.as_str().unwrap_or("<non-str>")
        ))),
    })
}

#[test]
fn b2_f2_migration_pre_rename_pre_move_and_uri_errors_redacted() {
    ouro_config::section! {
        /// Target section for pre-move secret.
        pub struct MigDest in "msdest" (version = 1) {
            /// Secret destination.
            dest_secret: String = String::new(), reload = hot, sensitive;
        }
    }
    ouro_config::section! {
        /// Section migrating a legacy sensitive key via map + rename.
        pub struct PreRenSec in "preren" (version = 2) {
            /// Renamed sensitive key.
            api_key: String = String::new(), reload = hot, sensitive;
        }
        migrations {
            1 => 2: map("legacy_api_key", fail_with_item_value), rename("legacy_api_key", "api_key");
        }
    }
    ouro_config::section! {
        /// Section migrating a legacy sensitive key via map + move.
        pub struct PreMoveSec in "premove" (version = 2) {
            /// Flag.
            ok: bool = true, reload = hot;
        }
        migrations {
            1 => 2: map("legacy_tok", fail_pre_move), move("legacy_tok", "msdest", "dest_secret");
        }
    }
    ouro_config::section! {
        /// Non-sensitive section receiving a SecretRef URI during MapValue.
        pub struct PlainMigSec in "plainmig" (version = 2) {
            /// Plain string key.
            plain_note: String = String::new(), reload = hot;
        }
        migrations {
            1 => 2: map("plain_note", fail_nonsens_uri);
        }
    }

    let m_ren = "MK-PREREN-SECRET-201";
    let m_mov = "MK-PREMOVE-SECRET-202";
    let m_uri = "secret-service://ouro/mig-uri-203";
    let reg = Registry::builder()
        .with::<MigDest>()
        .with::<PreRenSec>()
        .with::<PreMoveSec>()
        .with::<PlainMigSec>()
        .build()
        .unwrap();

    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("config/ouro")).unwrap();
    std::fs::write(
        tmp.path().join("config/ouro/config.toml"),
        format!(
            "[preren]\nversion = 1\nlegacy_api_key = \"{m_ren}\"\n\
             [premove]\nversion = 1\nlegacy_tok = \"{m_mov}\"\n\
             [plainmig]\nversion = 1\nplain_note = \"{m_uri}\"\n"
        ),
    )
    .unwrap();
    let cap = Arc::new(Mutex::new(String::new()));
    let (_store, warns) = tracing::subscriber::with_default(Capture(Arc::clone(&cap)), || {
        Store::open(
            &OpenOptions::user(
                ouro_config::app_name!("b2f2u"),
                ConfigDirs::under(tmp.path()),
            ),
            &reg,
        )
        .unwrap()
    });
    let logs = cap.lock().unwrap().clone();
    let mig_warns: Vec<_> = warns
        .iter()
        .filter(|w| matches!(w, ConfigWarning::MigrationFailed { .. }))
        .collect();
    assert_eq!(mig_warns.len(), 3, "{warns:?}");
    for m in [m_ren, m_mov, m_uri] {
        assert!(!logs.contains(m), "logs leaked {m}: {logs}");
        for w in &mig_warns {
            assert_no_marker_in_debug(w, m, "ConfigWarning::MigrationFailed");
        }
    }
    for w in &mig_warns {
        if let ConfigWarning::MigrationFailed { error, .. } = w {
            assert!(
                matches!(error, MigrationError::RedactedTransform { .. }),
                "{error:?}"
            );
            for m in [m_ren, m_mov, m_uri] {
                assert_no_marker_in_error(error, m, "MigrationFailed.error");
            }
        }
    }

    let (_stmp, sys) = setup_sys_root(
        "",
        "b2f2s",
        &format!("[preren]\nversion = 1\nlegacy_api_key = \"{m_ren}\"\n"),
    );
    let err = Store::open(
        &OpenOptions::system(ouro_config::app_name!("b2f2s"), sys),
        &reg,
    )
    .err()
    .unwrap();
    assert!(
        matches!(
            err,
            ConfigError::Migration {
                namespace: "preren",
                ..
            }
        ),
        "{err:?}"
    );
    assert_no_marker_in_error(&err, m_ren, "System ConfigError::Migration");
    assert!(err.to_string().contains("<redacted>"), "{err}");
}

#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
struct UnmarkedCustomHolder {
    r: Option<SecretRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
enum CustomAuthEnum {
    #[default]
    None,
    Vault(SecretRef),
}

#[test]
fn b2_f3_unmarked_custom_types_and_containers_fail_closed() {
    ouro_config::section! {
        /// Section with unmarked custom types & containers holding SecretRef.
        pub struct FailClosedSec in "fcsec" (version = 1) {
            /// Plain custom struct.
            custom_holder: UnmarkedCustomHolder = UnmarkedCustomHolder::default(), reload = hot;
            /// Fixed array of SecretRef.
            fixed_arr: [SecretRef; 2] = [
                SecretRef::secret_service("def/a").unwrap(),
                SecretRef::secret_service("def/b").unwrap(),
            ], reload = hot;
            /// VecDeque of SecretRef.
            deque_refs: VecDeque<SecretRef> = VecDeque::new(), reload = hot;
            /// Tuple containing SecretRef.
            pair_ref: Option<(String, SecretRef)> = None, reload = hot;
            /// Custom enum holding SecretRef.
            custom_enum: CustomAuthEnum = CustomAuthEnum::None, reload = hot;
            /// Map with SecretRef as KEY.
            key_ref_map: HashMap<SecretRef, String> = HashMap::new(), reload = hot;
            /// DynamicTable (opaque, may hold secrets).
            dyn_tbl: DynamicTable = DynamicTable::new(), reload = hot;
            /// Known non-secret scalar (must stay non-sensitive).
            visible: String = String::from("ok"), reload = hot;
        }
    }

    let keys = FailClosedSec::keys();
    for name in [
        "custom_holder",
        "fixed_arr",
        "deque_refs",
        "pair_ref",
        "custom_enum",
        "key_ref_map",
        "dyn_tbl",
    ] {
        let meta = keys.iter().find(|k| k.name == name).unwrap();
        assert!(
            meta.sensitive,
            "field {name} must fail closed with sensitive == true"
        );
    }
    assert!(!keys.iter().find(|k| k.name == "visible").unwrap().sensitive);

    let reg = Registry::builder().with::<FailClosedSec>().build().unwrap();
    let m_plain = "MK-UNMARKED-PLAIN-301";
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("config/ouro")).unwrap();
    std::fs::write(
        tmp.path().join("config/ouro/config.toml"),
        format!("[fcsec]\nvisible = \"shown\"\n[fcsec.custom_holder]\nr = \"{m_plain}\"\n"),
    )
    .unwrap();
    let (store, warns) = Store::open(
        &OpenOptions::user(
            ouro_config::app_name!("b2f3u"),
            ConfigDirs::under(tmp.path()),
        ),
        &reg,
    )
    .unwrap();
    let broken: Vec<_> = warns
        .iter()
        .filter(|w| matches!(w, ConfigWarning::Broken { .. }))
        .collect();
    assert!(!broken.is_empty(), "{warns:?}");
    for w in &broken {
        assert_no_marker_in_debug(w, m_plain, "unmarked custom Broken warning");
    }
    let why = store
        .explain(&KeyPath::parse("fcsec.custom_holder.r").unwrap())
        .unwrap();
    assert!(!why.rejected.is_empty());
    assert!(!why.to_string().contains(m_plain), "{why}");
    assert_no_marker_in_debug(&why, m_plain, "unmarked custom explain");

    let m_int = "554433221";
    let (_stmp, sys) = setup_sys_root(&format!("[fcsec]\ncustom_holder = {m_int}\n"), "b2f3s", "");
    let err = Store::open(
        &OpenOptions::system(ouro_config::app_name!("b2f3s"), sys),
        &reg,
    )
    .err()
    .unwrap();
    assert!(matches!(err, ConfigError::Deserialize { .. }), "{err:?}");
    assert_no_marker_in_error(&err, m_int, "unmarked custom System Deserialize");
    assert!(err.to_string().contains("<redacted>"), "{err}");
}

#[test]
fn b2_f4_both_migrating_a_moves_into_b_preserves_moved_key_in_both_registry_orders() {
    ouro_config::section! {
        /// Source section A moving a key into B.
        pub struct DualMigA in "dmiga" (version = 2) {
            /// Own field.
            a_keep: i64 = 1, reload = hot;
        }
        migrations {
            1 => 2: move("x", "dmigb", "imported");
        }
    }
    ouro_config::section! {
        /// Destination section B also migrating in the same layer.
        pub struct DualMigB in "dmigb" (version = 2) {
            /// Imported from A.
            imported: String = String::from("default_b"), reload = hot;
            /// Own renamed field.
            new_b: i64 = 0, reload = hot;
        }
        migrations {
            1 => 2: rename("old_b", "new_b");
        }
    }

    let raw = "[dmiga]\nversion = 1\na_keep = 5\nx = \"precious_from_a\"\n\
               [dmigb]\nversion = 1\nold_b = 7\n";
    let reg_ab = Registry::builder()
        .with::<DualMigA>()
        .with::<DualMigB>()
        .build()
        .unwrap();
    let reg_ba = Registry::builder()
        .with::<DualMigB>()
        .with::<DualMigA>()
        .build()
        .unwrap();

    for (label, reg) in [("A-then-B", reg_ab), ("B-then-A", reg_ba)] {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("config/ouro")).unwrap();
        let file = tmp.path().join("config/ouro/config.toml");
        std::fs::write(&file, raw).unwrap();
        let (store, warns) = Store::open(
            &OpenOptions::user(
                ouro_config::app_name!("b2f4"),
                ConfigDirs::under(tmp.path()),
            ),
            &reg,
        )
        .unwrap();
        assert!(
            !warns
                .iter()
                .any(|w| matches!(w, ConfigWarning::MigrationFailed { .. })),
            "{label}: {warns:?}"
        );
        let b = store.get::<DualMigB>().unwrap();
        assert_eq!(
            b.imported(),
            "precious_from_a",
            "{label}: moved key vanished"
        );
        assert_eq!(*b.new_b(), 7, "{label}");
        assert_eq!(*store.get::<DualMigA>().unwrap().a_keep(), 5);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), raw);
    }
}

#[test]
fn b2_f5_same_namespace_move_conflict_refuses_in_user_and_system_trust() {
    ouro_config::section! {
        /// Section with same-namespace Move targeting an already-explicit key.
        pub struct SelfMov in "selfmov" (version = 2) {
            /// Existing target field.
            target: String = String::from("default_target"), reload = hot;
        }
        migrations {
            1 => 2: move("legacy", "selfmov", "target");
        }
    }

    let reg = Registry::builder().with::<SelfMov>().build().unwrap();
    let raw = "[selfmov]\nversion = 1\nlegacy = \"overwriter\"\ntarget = \"explicit_keep\"\n";

    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("config/ouro")).unwrap();
    let file = tmp.path().join("config/ouro/config.toml");
    std::fs::write(&file, raw).unwrap();
    let (store, warns) = Store::open(
        &OpenOptions::user(
            ouro_config::app_name!("b2f5u"),
            ConfigDirs::under(tmp.path()),
        ),
        &reg,
    )
    .unwrap();
    assert!(
        warns.iter().any(|w| matches!(
            w,
            ConfigWarning::MigrationFailed {
                namespace: "selfmov",
                error: MigrationError::Conflict { .. },
                ..
            }
        )),
        "{warns:?}"
    );
    assert_ne!(store.get::<SelfMov>().unwrap().target(), "overwriter");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), raw);

    let (_stmp, sys) = setup_sys_root("", "b2f5s", raw);
    let err = Store::open(
        &OpenOptions::system(ouro_config::app_name!("b2f5s"), sys),
        &reg,
    )
    .err()
    .unwrap();
    assert!(
        matches!(
            err,
            ConfigError::Migration {
                namespace: "selfmov",
                ..
            }
        ),
        "{err:?}"
    );
    assert!(
        matches!(
            &err,
            ConfigError::Migration {
                namespace: "selfmov",
                source,
                ..
            } if matches!(source.as_ref(), MigrationError::Conflict { .. })
        ) && err.source().is_some(),
        "{err:?}"
    );
}

#[test]
fn b2_f7_b_f11_table_named_version_repairs_cleanly_in_user_and_fails_closed_in_system() {
    ouro_config::section! {
        /// Normal section receiving a `[verhost.version]` table.
        pub struct VerHost in "verhost" (version = 2) {
            /// Value.
            val: i64 = 10, reload = hot;
        }
    }

    let reg = Registry::builder().with::<VerHost>().build().unwrap();
    let raw = "[verhost]\nval = 99\n[verhost.version]\nfoo = 1\n";

    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("config/ouro")).unwrap();
    std::fs::write(tmp.path().join("config/ouro/config.toml"), raw).unwrap();
    let opts = OpenOptions::user(
        ouro_config::app_name!("b2f7u"),
        ConfigDirs::under(tmp.path()),
    );
    let (store, warns) = Store::open(&opts, &reg).unwrap();
    assert_eq!(*store.get::<VerHost>().unwrap().val(), 10);
    assert!(
        warns
            .iter()
            .any(|w| matches!(w, ConfigWarning::Broken { .. }))
    );
    let outcome = store.repair(WritableLayer::User, |_| true).unwrap();
    assert!(
        matches!(outcome, RepairOutcome::Repaired { .. }),
        "{outcome:?}"
    );
    let (store2, warns2) = Store::open(&opts, &reg).unwrap();
    assert!(
        !warns2
            .iter()
            .any(|w| matches!(w, ConfigWarning::Broken { .. })),
        "{warns2:?}"
    );
    assert_eq!(*store2.get::<VerHost>().unwrap().val(), 99);

    let (_stmp, sys) = setup_sys_root("", "b2f7s", raw);
    let err = Store::open(
        &OpenOptions::system(ouro_config::app_name!("b2f7s"), sys),
        &reg,
    )
    .err()
    .unwrap();
    assert!(matches!(err, ConfigError::Deserialize { .. }), "{err:?}");
}
