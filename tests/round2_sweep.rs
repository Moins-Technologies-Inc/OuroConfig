//! Fix Round 2 property-style sweep for invariant I1 across every public API that can return
//! an error, warning, explanation, list entry, debug representation, or tracing log.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

use std::collections::BTreeMap;
use std::fmt::{Debug, Write as _};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::{Arc, Mutex};

use ouro_config::{
    ConfigDirs, DynamicTable, EnumMap, FieldErrorKind, KeyEnum, KeyPath, Migration, MigrationError,
    MigrationOp, OpenOptions, Registry, SecretRef, Section, Store, SystemRoot, apply_migrations,
    fs::RealFs,
};

fn assert_no_marker_in_error(err: &dyn std::error::Error, marker: &str, ctx: &str) {
    assert!(
        !err.to_string().contains(marker),
        "{ctx}: Display leaked {marker}: {err}"
    );
    assert!(
        !format!("{err:?}").contains(marker),
        "{ctx}: Debug leaked {marker}: {err:?}"
    );
    assert!(
        !format!("{err:#?}").contains(marker),
        "{ctx}: Pretty leaked {marker}: {err:#?}"
    );
    let mut hop = err.source();
    let mut depth = 1usize;
    while let Some(src) = hop {
        assert!(
            !src.to_string().contains(marker),
            "{ctx}: source({depth}) Display leaked {marker}: {src}"
        );
        assert!(
            !format!("{src:?}").contains(marker),
            "{ctx}: source({depth}) Debug leaked {marker}: {src:?}"
        );
        assert!(
            !format!("{src:#?}").contains(marker),
            "{ctx}: source({depth}) Pretty leaked {marker}: {src:#?}"
        );
        hop = src.source();
        depth += 1;
    }
}

fn assert_no_marker_in_debug(val: &dyn Debug, marker: &str, ctx: &str) {
    assert!(
        !format!("{val:?}").contains(marker),
        "{ctx}: Debug leaked {marker}: {val:?}"
    );
    assert!(
        !format!("{val:#?}").contains(marker),
        "{ctx}: Pretty leaked {marker}: {val:#?}"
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SweepRole {
    Primary,
}
impl KeyEnum for SweepRole {
    const ALL: &'static [Self] = &[Self::Primary];
    fn name(self) -> &'static str {
        "primary"
    }
}

#[derive(Debug)]
struct SweepRawErr(String);
impl std::fmt::Display for SweepRawErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for SweepRawErr {}

fn sweep_check(v: &str) -> Result<(), FieldErrorKind> {
    if v.contains("MK-SWEEP") {
        Err(FieldErrorKind::Custom(format!("rejected {v}")))
    } else {
        Ok(())
    }
}

fn sweep_mig_fail(item: &mut toml_edit::Item) -> Result<(), MigrationError> {
    Err(MigrationError::TransformSource {
        key: "old_secret".to_owned(),
        source: Arc::new(SweepRawErr(format!("bad {}", item.as_str().unwrap_or("")))),
    })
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
fn i1_property_sweep_no_marker_leaks_across_all_error_and_warning_apis() {
    ouro_config::section! {
        /// Sweep section exercising values, maps, EnumMap, DynamicTable, and migrations.
        pub struct SweepSec in "sweep" (version = 2) {
            /// Sensitive string with custom check.
            tok: String = String::new(), check = sweep_check, reload = hot, sensitive;
            /// Sensitive map (secret key names + values).
            smap: BTreeMap<String, u32> = BTreeMap::new(), reload = hot, sensitive;
            /// EnumMap of SecretRef.
            rmap: EnumMap<SweepRole, SecretRef> = EnumMap::EMPTY, reload = hot;
            /// DynamicTable.
            dt: DynamicTable = DynamicTable::new(), reload = hot;
        }
        migrations {
            1 => 2: map("old_secret", sweep_mig_fail), rename("old_secret", "tok");
        }
    }

    let m_val = "MK-SWEEP-VAL-901";
    let m_key = "MK-SWEEP-KEY-902";
    let m_enum_key = "MK-SWEEP-EKEY-903";
    let m_dyn_key = "secret-service://ouro/sweep-dkey-904";
    let m_legacy = "MK-SWEEP-LEG-905";
    let m_malformed = "MK-SWEEP-SYN-906";
    let m_wrong_int = "776655443";
    let all_markers = [
        m_val,
        m_key,
        m_enum_key,
        m_dyn_key,
        m_legacy,
        m_malformed,
        m_wrong_int,
    ];

    for e in [
        SecretRef::parse(m_val).unwrap_err(),
        SecretRef::secret_service(format!("{m_val} bad")).unwrap_err(),
        SecretRef::bitwarden(format!("{m_val}\0bad")).unwrap_err(),
    ] {
        assert_no_marker_in_error(&e, m_val, "SecretRef constructor");
    }

    let tmp = tempfile::tempdir().unwrap();
    let bad_path = tmp.path().join("malformed.toml");
    std::fs::write(&bad_path, format!("k = \"{m_malformed}\n")).unwrap();
    let mut buf = Vec::new();
    let pf_err = ouro_config::toml::parse_file(&bad_path, 1024 * 1024, &mut buf).unwrap_err();
    assert_no_marker_in_error(&pf_err, m_malformed, "toml::parse_file");

    let doc_wrong = toml_edit::Document::parse(format!("r = {m_wrong_int}\n")).unwrap();
    let fd_err =
        ouro_config::toml::from_document::<BTreeMap<String, SecretRef>>(doc_wrong).unwrap_err();
    assert_no_marker_in_error(&fd_err, m_wrong_int, "toml::from_document");

    let bad_sec: SweepSec = toml_edit::de::from_str(&format!("tok = \"{m_val}\"\n")).unwrap();
    let mut ferrs = Vec::new();
    bad_sec.validate(&mut ferrs);
    assert_eq!(ferrs.len(), 1);
    assert!(!ferrs[0].to_string().contains(m_val), "{}", ferrs[0]);
    assert_no_marker_in_debug(&ferrs[0], m_val, "Section::validate");

    let reg = Registry::builder().with::<SweepSec>().build().unwrap();
    let u_tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(u_tmp.path().join("config/ouro")).unwrap();
    std::fs::write(
        u_tmp.path().join("config/ouro/config.toml"),
        format!(
            "[sweep]\ntok = \"{m_val}\"\n\
             [sweep.smap]\n\"{m_key}\" = \"bad\"\n\
             [sweep.rmap]\n\"{m_enum_key}\" = \"secret-service://ok\"\n\
             [sweep.dt]\n\"{m_dyn_key}\" = 1\n"
        ),
    )
    .unwrap();
    let cap = Arc::new(Mutex::new(String::new()));
    let (store, warns) = tracing::subscriber::with_default(Capture(Arc::clone(&cap)), || {
        Store::open(
            &OpenOptions::user(
                ouro_config::app_name!("swpu"),
                ConfigDirs::under(u_tmp.path()),
            ),
            &reg,
        )
        .unwrap()
    });
    let logs = cap.lock().unwrap().clone();
    for m in all_markers {
        assert!(!logs.contains(m), "User logs leaked {m}: {logs}");
        for w in &warns {
            assert_no_marker_in_debug(w, m, "User ConfigWarning");
        }
        for entry in store.list(None, false) {
            assert_no_marker_in_debug(&entry, m, "Store::list Entry");
            if let Some(v) = &entry.value {
                assert!(!v.contains(m), "Store::list value leaked {m}: {v}");
            }
        }
        for k in ["sweep", "sweep.tok", "sweep.smap", "sweep.rmap", "sweep.dt"] {
            let why = store.explain(&KeyPath::parse(k).unwrap()).unwrap();
            assert!(
                !why.to_string().contains(m),
                "explain({k}) leaked {m}: {why}"
            );
            assert_no_marker_in_debug(&why, m, &format!("explain({k})"));
        }
        let dt_dbg = format!("{:?}", store.get::<SweepSec>().unwrap().dt());
        assert!(
            !dt_dbg.contains(m),
            "DynamicTable::Debug leaked {m}: {dt_dbg}"
        );
    }

    let m_tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(m_tmp.path().join("config/ouro")).unwrap();
    std::fs::write(
        m_tmp.path().join("config/ouro/config.toml"),
        format!("[sweep]\nversion = 1\nold_secret = \"{m_legacy}\"\n"),
    )
    .unwrap();
    let (_, m_warns) = Store::open(
        &OpenOptions::user(
            ouro_config::app_name!("swpm"),
            ConfigDirs::under(m_tmp.path()),
        ),
        &reg,
    )
    .unwrap();
    for w in &m_warns {
        assert_no_marker_in_debug(w, m_legacy, "User legacy migration warning");
    }

    let (_stmp, sys) = setup_sys_root(
        "",
        "swps",
        &format!("[sweep]\nversion = 1\nold_secret = \"{m_legacy}\"\n"),
    );
    let sys_err = Store::open(
        &OpenOptions::system(ouro_config::app_name!("swps"), sys),
        &reg,
    )
    .err()
    .unwrap();
    assert_no_marker_in_error(&sys_err, m_legacy, "System legacy migration error");

    let mut tbl = format!("old = \"{m_val}\"\nnew = \"kept\"\n")
        .parse::<toml_edit::DocumentMut>()
        .unwrap()
        .into_table();
    let ms = [Migration {
        from: 1,
        to: 2,
        ops: &[MigrationOp::Rename {
            from: "old",
            to: "new",
        }],
    }];
    let mig_err = apply_migrations(&mut tbl, 1, 2, &ms).unwrap_err();
    assert_no_marker_in_error(&mig_err, m_val, "direct apply_migrations");
}
