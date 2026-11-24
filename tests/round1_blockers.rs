//! Failing reproducer tests for Fix Round 1 blockers: Track A F1 and Track B F1 to F7.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

use std::fmt::Write as _;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ouro_config::fs::RealFs;
use ouro_config::{
    ConfigDirs, ConfigError, ConfigWarning, DynamicTable, EnumMap, FieldErrorKind, KeyEnum,
    KeyPath, MigrationError, OpenOptions, Registry, SecretRef, Section, Store, SystemRoot,
    WritableLayer,
};

const SECRET_A: &str = "s3cr3t-alpha-998877";
const SECRET_B: &str = "s3cr3t-beta-445566";
const SECRET_LOC: &str = "ouro/prod/db-master-key-xyz";
const SECRET_INT_MARKER: &str = "987654321";

fn reject_weak(v: &str) -> Result<(), FieldErrorKind> {
    if v.contains("weak") {
        Err(FieldErrorKind::Custom(format!("weak {v}")))
    } else {
        Ok(())
    }
}

#[derive(Debug)]
struct LeakyTransformErr(String);

impl std::fmt::Display for LeakyTransformErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LeakyTransformErr {}

fn mig_fail_sensitive(item: &mut toml_edit::Item) -> Result<(), MigrationError> {
    Err(MigrationError::TransformSource {
        key: "api_key".to_owned(),
        source: Arc::new(LeakyTransformErr(format!(
            "bad {}",
            item.as_str().unwrap_or("")
        ))),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Primary,
}

impl KeyEnum for Role {
    const ALL: &'static [Self] = &[Self::Primary];
    fn name(self) -> &'static str {
        match self {
            Self::Primary => "primary",
        }
    }
}

ouro_config::section_type! {
    /// Nested struct carrying a `SecretRef` without a top-level `, sensitive` attribute.
    pub struct NestedCred {
        /// Vault reference inside a nested struct.
        cred: Option<SecretRef> = None;
        /// Non-secret note beside it.
        note: String = String::from("ok");
    }
}

ouro_config::section! {
    /// Vault section exercising B-F1, B-F2, B-F3.
    pub struct BlockerVault in "vault" (version = 1) {
        /// Marked sensitive with custom `check`.
        api_key: String = String::new(), check = reject_weak, reload = hot, sensitive;
        /// Marked sensitive `SecretRef`.
        marked_ref: Option<SecretRef> = None, reload = hot, sensitive;
        /// `SecretRef` without `, sensitive` (must still redact by type).
        forgot_ref: Option<SecretRef> = None, reload = hot;
        /// `SecretRef` nested inside `section_type!` without `, sensitive`.
        nested: NestedCred = NestedCred::default(), reload = hot;
        /// `SecretRef` nested inside `EnumMap` without `, sensitive`.
        role_refs: EnumMap<Role, SecretRef> = EnumMap::EMPTY, reload = hot;
        /// Plain visible label.
        label: String = String::from("visible"), reload = hot;
    }
}

ouro_config::section! {
    /// Dotted namespace section exercising ancestor `explain` (B-F1).
    pub struct WifiSec in "modules.wifi" (version = 1) {
        /// Sensitive Wi-Fi PSK.
        psk: String = String::new(), reload = hot, sensitive;
        /// Visible SSID.
        ssid: String = String::from("corp"), reload = hot;
    }
}

ouro_config::section! {
    /// Sensitive section with failing migration transform (B-F4).
    pub struct SensitiveMig in "smig" (version = 2) {
        /// Sensitive key.
        api_key: String = String::new(), reload = hot, sensitive;
    }
    migrations {
        1 => 2: map("api_key", mig_fail_sensitive);
    }
}

ouro_config::section! {
    /// Destination namespace for Move conflict (B-F5).
    pub struct DestSec in "dest" (version = 1) {
        /// Imported setting.
        imported: String = String::from("default"), reload = hot;
    }
}

ouro_config::section! {
    /// Source namespace with Move migration and version 2 (B-F5, B-F6 / A-F1).
    pub struct MigSec in "mig" (version = 2) {
        /// Scale factor.
        scale: i64 = 1, reload = hot;
    }
    migrations {
        1 => 2: move("legacy", "dest", "imported");
    }
}

ouro_config::section! {
    /// Section with a `DynamicTable` for O(n log n) merge bound (B-F7).
    pub struct BigDynSec in "bigdyn" (version = 1) {
        /// Dynamic settings table.
        settings: DynamicTable = DynamicTable::new(), reload = hot;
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

fn chmod_0644_dir_0755(path: &std::path::Path) {
    let meta = std::fs::metadata(path).unwrap();
    let mode = if meta.is_dir() { 0o755 } else { 0o644 };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn make_system_root(base: &std::path::Path, system_toml: &str, app_toml: &str) -> SystemRoot {
    let etc = base.join("etc/ouro");
    std::fs::create_dir_all(&etc).unwrap();
    std::fs::write(etc.join("system.toml"), system_toml).unwrap();
    std::fs::write(etc.join("privileged.toml"), app_toml).unwrap();
    chmod_0644_dir_0755(base);
    chmod_0644_dir_0755(&base.join("etc"));
    chmod_0644_dir_0755(&etc);
    chmod_0644_dir_0755(&etc.join("system.toml"));
    chmod_0644_dir_0755(&etc.join("privileged.toml"));
    let uid = std::fs::metadata(base).unwrap().uid();
    SystemRoot::fixture(&RealFs, base, uid).unwrap()
}

/// B-F1: `Store::explain` on parent/ancestor tables must not dump secrets in plaintext.
#[test]
fn b_f1_explain_parent_and_dotted_ancestor_redacts_all_secrets() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("config/ouro")).unwrap();
    std::fs::write(
        tmp.path().join("config/ouro/config.toml"),
        format!(
            "[vault]\n\
             marked_ref = \"secret-service://{SECRET_LOC}\"\n\
             label = \"visible\"\n\
             [modules.wifi]\n\
             psk = \"{SECRET_B}\"\n\
             ssid = \"corp\"\n"
        ),
    )
    .unwrap();

    let reg = Registry::builder()
        .with::<BlockerVault>()
        .with::<WifiSec>()
        .build()
        .unwrap();
    let (store, _) = Store::open(
        &OpenOptions::user(ouro_config::app_name!("bf1"), ConfigDirs::under(tmp.path())),
        &reg,
    )
    .unwrap();

    let vault_why = store.explain(&KeyPath::parse("vault").unwrap()).unwrap();
    let vault_disp = vault_why.to_string();
    let vault_dbg = format!("{vault_why:?}");
    assert!(
        !vault_disp.contains(SECRET_LOC),
        "B-F1 vault Display leak: {vault_disp}"
    );
    assert!(
        !vault_dbg.contains(SECRET_LOC),
        "B-F1 vault Debug leak: {vault_dbg}"
    );

    for ancestor in ["modules.wifi", "modules"] {
        let why = store.explain(&KeyPath::parse(ancestor).unwrap()).unwrap();
        let disp = why.to_string();
        let dbg = format!("{why:?}");
        assert!(
            !disp.contains(SECRET_B),
            "B-F1 {ancestor} Display leak: {disp}"
        );
        assert!(!dbg.contains(SECRET_B), "B-F1 {ancestor} Debug leak: {dbg}");
    }
}

/// B-F2: direct `Section::validate()` must redact custom `check = ...` errors on `sensitive` keys.
#[test]
fn b_f2_direct_validate_redacts_check_error_on_sensitive_field() {
    let v: BlockerVault =
        toml_edit::de::from_str(&format!("api_key = \"weak-{SECRET_A}\"\n")).unwrap();
    let mut errs = Vec::new();
    v.validate(&mut errs);
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert_eq!(errs[0].key.to_string(), "vault.api_key");
    let disp = errs[0].to_string();
    let dbg = format!("{:?}", errs[0]);
    assert!(!disp.contains(SECRET_A), "B-F2 Display leak: {disp}");
    assert!(!dbg.contains(SECRET_A), "B-F2 Debug leak: {dbg}");
    assert!(
        disp.contains("<redacted>"),
        "expected redaction marker: {disp}"
    );
}

/// B-F3: `SecretRef` redaction is enforced by type even without `, sensitive` or when nested,
/// and wrong-type / rejected plaintext inputs never leak.
#[test]
fn b_f3_secret_ref_type_enforced_redaction_nested_and_wrong_type() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("config/ouro")).unwrap();
    std::fs::write(
        tmp.path().join("config/ouro/config.toml"),
        format!(
            "[vault]\n\
             forgot_ref = \"secret-service://{SECRET_LOC}\"\n\
             [vault.nested]\n\
             cred = \"bitwarden://{SECRET_LOC}-nested\"\n\
             note = \"ok\"\n\
             [vault.role_refs]\n\
             primary = \"secret-service://{SECRET_LOC}-map\"\n"
        ),
    )
    .unwrap();

    let reg = Registry::builder().with::<BlockerVault>().build().unwrap();
    let (store, _) = Store::open(
        &OpenOptions::user(ouro_config::app_name!("bf3"), ConfigDirs::under(tmp.path())),
        &reg,
    )
    .unwrap();

    for key_str in [
        "vault.forgot_ref",
        "vault.nested",
        "vault.nested.cred",
        "vault.role_refs",
        "vault.role_refs.primary",
    ] {
        let k = KeyPath::parse(key_str).unwrap();
        let why = store.explain(&k).unwrap();
        let disp = why.to_string();
        assert!(
            !disp.contains(SECRET_LOC),
            "B-F3 explain({key_str}) leaked: {disp}"
        );
    }
    for entry in store.list(None, false) {
        if let Some(val) = &entry.value {
            assert!(
                !val.contains(SECRET_LOC),
                "B-F3 list({}) leaked: {val}",
                entry.key
            );
        }
    }

    // Rejected raw plaintext secret in a `SecretRef` field without `, sensitive`:
    let tmp2 = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp2.path().join("config/ouro")).unwrap();
    std::fs::write(
        tmp2.path().join("config/ouro/config.toml"),
        format!("[vault]\nforgot_ref = \"{SECRET_A}\"\n"),
    )
    .unwrap();
    let (store2, warnings2) = Store::open(
        &OpenOptions::user(
            ouro_config::app_name!("bf3p"),
            ConfigDirs::under(tmp2.path()),
        ),
        &reg,
    )
    .unwrap();
    assert!(
        !format!("{warnings2:?}").contains(SECRET_A),
        "B-F3 warning leaked plaintext: {warnings2:?}"
    );
    let why2 = store2
        .explain(&KeyPath::parse("vault.forgot_ref").unwrap())
        .unwrap();
    assert!(
        !why2.to_string().contains(SECRET_A),
        "B-F3 explain rejected leaked plaintext: {why2}"
    );

    // Wrong TOML type (integer) in a `SecretRef` field: standalone `from_document` AND `Store::open`
    let doc = toml_edit::Document::parse(format!("forgot_ref = {SECRET_INT_MARKER}\n")).unwrap();
    let located = ouro_config::toml::from_document::<BlockerVault>(doc).unwrap_err();
    assert!(
        !located.to_string().contains(SECRET_INT_MARKER),
        "B-F3 from_document leaked int: {located}"
    );

    let tmp3 = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp3.path().join("config/ouro")).unwrap();
    std::fs::write(
        tmp3.path().join("config/ouro/config.toml"),
        format!("[vault]\nforgot_ref = {SECRET_INT_MARKER}\n"),
    )
    .unwrap();
    let (_, warnings3) = Store::open(
        &OpenOptions::user(
            ouro_config::app_name!("bf3i"),
            ConfigDirs::under(tmp3.path()),
        ),
        &reg,
    )
    .unwrap();
    assert!(
        !format!("{warnings3:?}").contains(SECRET_INT_MARKER),
        "B-F3 warning leaked int: {warnings3:?}"
    );
}

/// B-F4: `MigrationError` on a `sensitive` key must not leak in logs, warnings, or `ConfigError::Migration`.
#[test]
fn b_f4_migration_error_on_sensitive_key_is_redacted_everywhere() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("config/ouro")).unwrap();
    std::fs::write(
        tmp.path().join("config/ouro/config.toml"),
        format!("[smig]\nversion = 1\napi_key = \"{SECRET_A}\"\n"),
    )
    .unwrap();
    let reg = Registry::builder().with::<SensitiveMig>().build().unwrap();

    let logs = Arc::new(Mutex::new(String::new()));
    let subscriber = Capture(Arc::clone(&logs));
    let (_, warnings) = tracing::subscriber::with_default(subscriber, || {
        Store::open(
            &OpenOptions::user(ouro_config::app_name!("bf4"), ConfigDirs::under(tmp.path())),
            &reg,
        )
        .unwrap()
    });
    let captured = logs.lock().unwrap().clone();
    assert!(!captured.contains(SECRET_A), "B-F4 log leak: {captured}");
    assert!(
        warnings.iter().any(|w| matches!(
            w,
            ConfigWarning::MigrationFailed {
                namespace: "smig",
                ..
            }
        )),
        "{warnings:?}"
    );
    assert!(
        !format!("{warnings:?}").contains(SECRET_A),
        "B-F4 warning leak: {warnings:?}"
    );

    // System trust: error Display, Debug, and source chain must all be free of SECRET_A.
    let sys_tmp = tempfile::tempdir().unwrap();
    let root = make_system_root(
        sys_tmp.path(),
        &format!("[smig]\nversion = 1\napi_key = \"{SECRET_A}\"\n"),
        "",
    );
    let err = Store::open(
        &OpenOptions::system(ouro_config::app_name!("privileged"), root),
        &reg,
    )
    .err()
    .unwrap();
    assert!(
        matches!(
            err,
            ConfigError::Migration {
                namespace: "smig",
                ..
            }
        ),
        "{err:?}"
    );
    assert!(
        !err.to_string().contains(SECRET_A),
        "B-F4 System Display leak: {err}"
    );
    assert!(
        !format!("{err:?}").contains(SECRET_A),
        "B-F4 System Debug leak: {err:?}"
    );
    let mut src: Option<&dyn std::error::Error> = std::error::Error::source(&err);
    while let Some(s) = src {
        assert!(
            !s.to_string().contains(SECRET_A),
            "B-F4 System source leak: {s}"
        );
        src = s.source();
    }
}

/// B-F5: `MigrationOp::Move` in `Store::open` must refuse destination conflicts instead of overwriting.
#[test]
fn b_f5_move_conflict_in_store_refuses_and_preserves_explicit_dest() {
    let reg = Registry::builder()
        .with::<DestSec>()
        .with::<MigSec>()
        .build()
        .unwrap();
    let raw = "[mig]\nversion = 1\nlegacy = \"from_mig\"\n[dest]\nimported = \"explicit\"\n";

    // User trust: dest keeps explicit value, mig falls back, MigrationFailed emitted, disk untouched.
    let t1 = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(t1.path().join("config/ouro")).unwrap();
    let f1 = t1.path().join("config/ouro/config.toml");
    std::fs::write(&f1, raw).unwrap();
    let (s1, w1) = Store::open(
        &OpenOptions::user(ouro_config::app_name!("bf5u"), ConfigDirs::under(t1.path())),
        &reg,
    )
    .unwrap();
    assert_eq!(s1.get::<DestSec>().unwrap().imported(), "explicit");
    assert!(
        w1.iter().any(|w| matches!(
            w,
            ConfigWarning::MigrationFailed {
                namespace: "mig",
                ..
            }
        )),
        "{w1:?}"
    );
    assert_eq!(std::fs::read_to_string(&f1).unwrap(), raw);

    // System trust: fails closed with ConfigError::Migration wrapping MigrationError::Conflict.
    let t2 = tempfile::tempdir().unwrap();
    let root = make_system_root(t2.path(), raw, "");
    let err = Store::open(
        &OpenOptions::system(ouro_config::app_name!("privileged"), root),
        &reg,
    )
    .err()
    .unwrap();
    match err {
        ConfigError::Migration {
            namespace: "mig",
            source,
            ..
        } => {
            assert!(
                matches!(*source, MigrationError::Conflict { .. }),
                "{source:?}"
            );
        }
        other => panic!("expected Migration Conflict, got {other:?}"),
    }
}

/// A-F1 / B-F6: `Store::repair` must refuse to rewrite a file containing a newer-than-binary namespace.
#[test]
fn a_f1_b_f6_repair_refuses_newer_than_binary_file_and_leaves_disk_untouched() {
    let reg = Registry::builder()
        .with::<DestSec>()
        .with::<MigSec>()
        .build()
        .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let cfg_dir = tmp.path().join("config/ouro");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    let cfg_file = cfg_dir.join("config.toml");
    let raw = "[mig]\nversion = 9\nscale = \"not_an_int\"\n";
    std::fs::write(&cfg_file, raw).unwrap();

    let (store, warnings) = Store::open(
        &OpenOptions::user(ouro_config::app_name!("bf6"), ConfigDirs::under(tmp.path())),
        &reg,
    )
    .unwrap();
    assert!(
        warnings.iter().any(|w| matches!(
            w,
            ConfigWarning::NewerVersion {
                namespace: "mig",
                found: 9,
                supported: 2,
                ..
            }
        )),
        "{warnings:?}"
    );

    let mut confirm_called = false;
    let res = store.repair(WritableLayer::User, |_| {
        confirm_called = true;
        true
    });
    assert!(
        !confirm_called,
        "confirm must not be called for a newer-version file"
    );
    assert!(
        matches!(
            res,
            Err(ConfigError::NewerVersion {
                namespace: "mig",
                found: 9,
                supported: 2
            })
        ),
        "expected NewerVersion, got {res:?}"
    );
    assert_eq!(std::fs::read_to_string(&cfg_file).unwrap(), raw);
    // Zero backup files created.
    let entries: Vec<_> = std::fs::read_dir(&cfg_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["config.toml".to_owned()]);
}

/// B-F7: 10,000 keys in a `DynamicTable` must resolve well under the O(n log n) bound
/// (quadratic code takes ~9.9s in debug on the workstation; 2s deadline catches it by ~5x).
#[test]
fn b_f7_ten_thousand_dynamic_table_keys_resolve_within_bound() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("config/ouro")).unwrap();
    let mut content = String::with_capacity(200_000);
    content.push_str("[bigdyn.settings]\n");
    for i in 0..10_000 {
        let _ = writeln!(content, "k{i:05} = {i}");
    }
    std::fs::write(tmp.path().join("config/ouro/config.toml"), &content).unwrap();

    let reg = Registry::builder().with::<BigDynSec>().build().unwrap();
    let opts = OpenOptions::user(ouro_config::app_name!("bf7"), ConfigDirs::under(tmp.path()));

    let start = Instant::now();
    let (store, warnings) = Store::open(&opts, &reg).unwrap();
    let elapsed = start.elapsed();

    assert!(
        warnings
            .iter()
            .all(|w| !matches!(w, ConfigWarning::Broken { .. })),
        "{warnings:?}"
    );
    let sec = store.get::<BigDynSec>().unwrap();
    assert_eq!(sec.settings().len(), 10_000);
    assert!(
        elapsed < Duration::from_secs(2),
        "B-F7 O(N^2) merge regression: 10,000 keys took {elapsed:?} (limit 2s)"
    );
}
