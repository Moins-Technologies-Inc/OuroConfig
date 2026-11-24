//! Integration tests for Fix Round 1 major findings:
//! A-F2, A-F4, A-F5, A-F6, A-F8 and B-F8 to B-F16, B-F20, B-F22, B-F23.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

use std::collections::BTreeMap;
use std::error::Error as _;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use ouro_config::fs::RealFs;
use ouro_config::{
    ConfigDirs, ConfigError, ConfigWarning, DynamicTable, EnumMap, FieldErrorKind, KeyEnum,
    KeyPath, Migration, MigrationError, MigrationOp, OpenOptions, Registry, Store, SystemRoot,
    WritableLayer, apply_migrations,
};

const SECRET_DEF: &str = "def-s3cr3t-table-919191";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Bar,
}

impl KeyEnum for Role {
    const ALL: &'static [Self] = &[Self::Bar];
    fn name(self) -> &'static str {
        match self {
            Self::Bar => "bar",
        }
    }
}

ouro_config::section_type! {
    /// Nested struct with non-empty defaults (A-F2 / B-F10).
    pub struct SurfaceCfg {
        /// Opacity percentage.
        opacity: u8 = 90;
        /// Style note.
        note: String = String::from("default_note");
    }
}

ouro_config::section! {
    /// Section with `section_type!` default, `EnumMap`, and `DynamicTable`.
    pub struct TablesSec in "tbls" (version = 1) {
        /// Nested section_type with non-empty defaults.
        surface: SurfaceCfg = SurfaceCfg::default(), reload = hot;
        /// Enum-keyed role map.
        roles: EnumMap<Role, SurfaceCfg> = EnumMap::EMPTY, reload = hot;
        /// Dynamic table.
        extra: DynamicTable = DynamicTable::new(), reload = hot;
    }
}

fn bad_table_default(map: &BTreeMap<String, String>) -> Result<(), FieldErrorKind> {
    if map.is_empty() {
        Err(FieldErrorKind::Custom(format!(
            "leaked default secret {SECRET_DEF}: {map:?}"
        )))
    } else {
        Ok(())
    }
}

fn bad_option_default(v: &Option<String>) -> Result<(), FieldErrorKind> {
    if v.is_none() {
        Err(FieldErrorKind::Custom(format!(
            "leaked option default {SECRET_DEF}"
        )))
    } else {
        Ok(())
    }
}

ouro_config::section! {
    /// Section whose compiled empty-map default fails `check` on a sensitive key (B-F9).
    pub struct BadSensitiveDefault in "badtdef" (version = 1) {
        /// Sensitive credentials map.
        creds: BTreeMap<String, String> = BTreeMap::new(), check = bad_table_default, reload = hot, sensitive;
    }
}

ouro_config::section! {
    /// Section whose compiled `None` default fails `check` on a sensitive key (`ConfigError::Defaults`, B-F9).
    pub struct BadSensitiveOptionDefault in "badodef" (version = 1) {
        /// Sensitive optional token.
        tok: Option<String> = None, check = bad_option_default, reload = hot, sensitive;
    }
}

fn always_fail_dest(_item: &mut toml_edit::Item) -> Result<(), MigrationError> {
    Err(MigrationError::NoPath { from: 1, to: 2 })
}

ouro_config::section! {
    /// Destination namespace whose own v1->v2 migration fails (B-F14).
    pub struct FailDest in "fdest" (version = 2) {
        /// Imported setting.
        imported: String = String::from("default"), reload = hot;
        /// Value whose transform fails.
        trigger: i64 = 1, reload = hot;
    }
    migrations {
        1 => 2: map("trigger", always_fail_dest);
    }
}

ouro_config::section! {
    /// Source namespace moving a key into `fdest` (B-F14).
    pub struct MoveIntoFailDest in "mfail" (version = 2) {
        /// Flag.
        ok: bool = true, reload = hot;
    }
    migrations {
        1 => 2: move("legacy", "fdest", "imported");
    }
}

ouro_config::section! {
    /// Versioned section for B-F11, B-F15, B-F16.
    pub struct VerSec in "versec" (version = 2) {
        /// Scale factor.
        scale: u16 = 10, reload = hot;
        /// Name.
        name: String = String::from("default"), reload = hot;
    }
    migrations {
        1 => 2: rename("old_scale", "scale");
    }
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

/// A-F2 / B-F10 / I8: `Store::list(..., changed_only = true)` must NOT mark untouched
/// `section_type!` / table defaults as changed, and must mark them changed when overridden.
#[test]
fn a_f2_b_f10_list_changed_only_section_type_and_table_defaults() {
    let reg = Registry::builder().with::<TablesSec>().build().unwrap();

    // 1. Zero config files on disk: nothing is changed.
    let t1 = tempfile::tempdir().unwrap();
    let (s1, _) = Store::open(
        &OpenOptions::user(ouro_config::app_name!("af2a"), ConfigDirs::under(t1.path())),
        &reg,
    )
    .unwrap();
    let changed: Vec<String> = s1
        .list(Some(&KeyPath::parse("tbls").unwrap()), true)
        .map(|e| e.key.to_string())
        .collect();
    assert!(
        changed.is_empty(),
        "untouched section_type/table defaults falsely marked changed: {changed:?}"
    );

    // 2. Override a field to the SAME value as default: still unchanged.
    let t2 = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(t2.path().join("config/ouro")).unwrap();
    std::fs::write(
        t2.path().join("config/ouro/config.toml"),
        "[tbls.surface]\nopacity = 90\n",
    )
    .unwrap();
    let (s2, _) = Store::open(
        &OpenOptions::user(ouro_config::app_name!("af2b"), ConfigDirs::under(t2.path())),
        &reg,
    )
    .unwrap();
    let changed2: Vec<String> = s2
        .list(Some(&KeyPath::parse("tbls").unwrap()), true)
        .map(|e| e.key.to_string())
        .collect();
    assert!(
        changed2.is_empty(),
        "same-as-default section_type override falsely marked changed: {changed2:?}"
    );

    // 3. Override a field to a DIFFERENT value: now `tbls.surface` IS changed.
    let t3 = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(t3.path().join("config/ouro")).unwrap();
    std::fs::write(
        t3.path().join("config/ouro/config.toml"),
        "[tbls.surface]\nopacity = 55\n",
    )
    .unwrap();
    let (s3, _) = Store::open(
        &OpenOptions::user(ouro_config::app_name!("af2c"), ConfigDirs::under(t3.path())),
        &reg,
    )
    .unwrap();
    let changed3: Vec<String> = s3
        .list(Some(&KeyPath::parse("tbls").unwrap()), true)
        .map(|e| e.key.to_string())
        .collect();
    assert_eq!(changed3, vec!["tbls.surface".to_owned()]);
}

/// B-F12 / I7: empty tables are preserved by `walk()` so unknown empty `EnumMap` variants are
/// refused in both User and System trust, and empty subtables survive `DynamicTable` round-trip.
#[test]
fn b_f12_empty_tables_preserved_for_enum_map_refusal_and_dynamic_table() {
    let reg = Registry::builder().with::<TablesSec>().build().unwrap();

    // 1. Unknown empty EnumMap variant `[tbls.roles.bogus_empty]` must fail in System trust
    //    and warn in User trust.
    let bad_toml = "[tbls.roles.bogus_empty]\n";
    let t_sys = tempfile::tempdir().unwrap();
    let root = make_system_root(t_sys.path(), bad_toml, "");
    let sys_err = Store::open(
        &OpenOptions::system(ouro_config::app_name!("privileged"), root),
        &reg,
    )
    .err();
    assert!(
        matches!(sys_err, Some(ConfigError::Deserialize { .. })),
        "B-F12: System trust accepted unknown empty EnumMap variant: {sys_err:?}"
    );

    let t_user = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(t_user.path().join("config/ouro")).unwrap();
    std::fs::write(t_user.path().join("config/ouro/config.toml"), bad_toml).unwrap();
    let (_, user_warns) = Store::open(
        &OpenOptions::user(
            ouro_config::app_name!("bf12u"),
            ConfigDirs::under(t_user.path()),
        ),
        &reg,
    )
    .unwrap();
    assert!(
        user_warns
            .iter()
            .any(|w| matches!(w, ConfigWarning::Broken { .. })),
        "B-F12: User trust failed to warn on unknown empty EnumMap variant: {user_warns:?}"
    );

    // 2. Empty subtables inside `DynamicTable` survive `Store::open`.
    let t_dyn = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(t_dyn.path().join("config/ouro")).unwrap();
    std::fs::write(
        t_dyn.path().join("config/ouro/config.toml"),
        "[tbls.extra]\ninline_empty = {}\n[tbls.extra.empty_sub]\n",
    )
    .unwrap();
    let (s_dyn, warns_dyn) = Store::open(
        &OpenOptions::user(
            ouro_config::app_name!("bf12d"),
            ConfigDirs::under(t_dyn.path()),
        ),
        &reg,
    )
    .unwrap();
    assert!(
        warns_dyn
            .iter()
            .all(|w| !matches!(w, ConfigWarning::Broken { .. })),
        "{warns_dyn:?}"
    );
    let extra = s_dyn.get::<TablesSec>().unwrap();
    assert!(
        extra
            .extra()
            .get("empty_sub")
            .is_some_and(|i| i.as_table_like().is_some()),
        "B-F12: empty_sub lost from DynamicTable: {:?}",
        extra.extra()
    );
    assert!(
        extra
            .extra()
            .get("inline_empty")
            .is_some_and(|i| i.as_table_like().is_some()),
        "B-F12: inline_empty lost from DynamicTable: {:?}",
        extra.extra()
    );
}

/// B-F13 / I7: TOML `Datetime` values survive `DynamicTable` deserialise & serialise round-trip.
#[test]
fn b_f13_dynamic_table_preserves_toml_datetime_round_trip() {
    let raw = "ts = 2026-11-24T12:00:00Z\nd = 2026-11-24\nt = 12:34:56\n";
    let dt: DynamicTable = toml_edit::de::from_str(raw).unwrap();
    assert!(
        dt.get("ts")
            .and_then(|i| i.as_value())
            .is_some_and(|v| v.is_datetime()),
        "B-F13: ts was not deserialized as Datetime: {:?}",
        dt.get("ts")
    );
    assert!(
        dt.get("d")
            .and_then(|i| i.as_value())
            .is_some_and(|v| v.is_datetime()),
        "B-F13: d was not deserialized as Datetime: {:?}",
        dt.get("d")
    );
    assert!(
        dt.get("t")
            .and_then(|i| i.as_value())
            .is_some_and(|v| v.is_datetime()),
        "B-F13: t was not deserialized as Datetime: {:?}",
        dt.get("t")
    );

    let reserialized = toml_edit::ser::to_string(&dt).unwrap();
    let rt: DynamicTable = toml_edit::de::from_str(&reserialized).unwrap();
    assert!(
        rt.get("ts")
            .and_then(|i| i.as_value())
            .is_some_and(|v| v.is_datetime()),
        "B-F13: ts lost Datetime type after re-serialize: {reserialized}"
    );
    assert_eq!(dt, rt);
}

/// A-F4 / B-F18 / B-F23 / I6: `TomlFileError::Syntax` preserves `Error::source()` and formats
/// `line:col`, and `Located` preserves `Error::source()`.
#[test]
fn a_f4_b_f23_error_sources_and_syntax_line_col_display() {
    let tmp = tempfile::tempdir().unwrap();
    let bad = tmp.path().join("bad.toml");
    std::fs::write(&bad, "ok = 1\nbroken = [\n").unwrap();
    let mut buf = Vec::new();
    let err = ouro_config::toml::parse_file(&bad, 4096, &mut buf).unwrap_err();
    assert!(
        err.source().is_some(),
        "A-F4: TomlFileError::Syntax lost Error::source(): {err:?}"
    );
    let disp = err.to_string();
    assert!(
        disp.contains(":2:"),
        "A-F7 / B-F18: TomlFileError::Syntax Display missing line:col: {disp}"
    );

    let doc = toml_edit::Document::parse("port = \"bad\"\n".to_owned()).unwrap();
    let loc = ouro_config::toml::from_document::<BTreeMap<String, u16>>(doc).unwrap_err();
    assert!(
        loc.source().is_some(),
        "A-F4: Located lost Error::source(): {loc:?}"
    );
}

/// B-F8 / I3: `Rename` and `Move` refuse clobbering an existing scalar parent.
#[test]
fn b_f8_rename_and_move_refuse_clobbering_scalar_parent() {
    let mut table = "version = 1\na = 1\nx = 2\n"
        .parse::<toml_edit::DocumentMut>()
        .unwrap()
        .into_table();
    let ms = [Migration {
        from: 1,
        to: 2,
        ops: &[MigrationOp::Rename {
            from: "x",
            to: "a.b",
        }],
    }];
    let err = apply_migrations(&mut table, 1, 2, &ms).unwrap_err();
    assert!(matches!(err, MigrationError::Conflict { .. }), "{err:?}");
    assert_eq!(table.get("a").and_then(|v| v.as_integer()), Some(1));
    assert_eq!(table.get("x").and_then(|v| v.as_integer()), Some(2));
}

/// B-F9 / I1: failing compiled defaults on sensitive table & optional keys must redact secrets.
#[test]
fn b_f9_defaults_error_on_sensitive_table_redacts_secret() {
    // 1. Empty-map sensitive default -> redacted Validation (Defaults layer).
    let reg = Registry::builder()
        .with::<BadSensitiveDefault>()
        .build()
        .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let err = Store::open(
        &OpenOptions::user(ouro_config::app_name!("bf9"), ConfigDirs::under(tmp.path())),
        &reg,
    )
    .err()
    .unwrap();
    assert!(
        matches!(
            err,
            ConfigError::Validation { .. }
                | ConfigError::Defaults {
                    namespace: "badtdef",
                    ..
                }
        ),
        "{err:?}"
    );
    assert!(!err.to_string().contains(SECRET_DEF), "B-F9 leak: {err}");
    assert!(
        !format!("{err:?}").contains(SECRET_DEF),
        "B-F9 debug leak: {err:?}"
    );

    // 2. Absent `Option = None` sensitive default -> `ConfigError::Defaults` (blamed.is_empty()),
    //    must also redact SECRET_DEF.
    let reg2 = Registry::builder()
        .with::<BadSensitiveOptionDefault>()
        .build()
        .unwrap();
    let err2 = Store::open(
        &OpenOptions::user(
            ouro_config::app_name!("bf9b"),
            ConfigDirs::under(tmp.path()),
        ),
        &reg2,
    )
    .err()
    .unwrap();
    assert!(
        matches!(
            err2,
            ConfigError::Defaults {
                namespace: "badodef",
                ..
            }
        ),
        "{err2:?}"
    );
    assert!(
        !err2.to_string().contains(SECRET_DEF),
        "B-F9 Defaults Display leak: {err2}"
    );
    assert!(
        !format!("{err2:?}").contains(SECRET_DEF),
        "B-F9 Defaults Debug leak: {err2:?}"
    );
}

/// A-F6 / B-F11 / I7: hostile `version` (`[ns.version]` table, negative/zero scalar, env override).
#[test]
fn a_f6_b_f11_hostile_version_table_scalar_repair_and_env_override() {
    let reg = Registry::builder().with::<VerSec>().build().unwrap();

    // 1. `[versec.version]` table in System trust MUST fail closed (E16).
    let t_sys = tempfile::tempdir().unwrap();
    let root = make_system_root(t_sys.path(), "[versec.version]\nfoo = 1\n", "");
    let sys_err = Store::open(
        &OpenOptions::system(ouro_config::app_name!("privileged"), root),
        &reg,
    )
    .err()
    .unwrap();
    assert!(
        matches!(sys_err, ConfigError::Deserialize { ref key, .. } if key.to_string() == "versec.version"),
        "B-F11: System trust must fail closed on [versec.version] table: {sys_err:?}"
    );

    // 2. Invalid scalar `version = -1` in User trust: drops namespace leaves (falls back to
    //    default `scale = 10`), records repairable Refused entry so `Store::repair` comments it out,
    //    and records `Rejected` for `Store::explain("versec.version")`.
    let t_user = tempfile::tempdir().unwrap();
    let cfg_dir = t_user.path().join("config/ouro");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    let cfg_file = cfg_dir.join("config.toml");
    std::fs::write(&cfg_file, "[versec]\nversion = -1\nscale = 999\n").unwrap();
    let (store, warns) = Store::open(
        &OpenOptions::user(
            ouro_config::app_name!("bf11u"),
            ConfigDirs::under(t_user.path()),
        ),
        &reg,
    )
    .unwrap();
    assert!(
        warns.iter().any(|w| matches!(
            w,
            ConfigWarning::Broken { key: Some(k), .. } if k.to_string() == "versec.version"
        )),
        "{warns:?}"
    );
    assert_eq!(*store.get::<VerSec>().unwrap().scale(), 10);
    let why = store
        .explain(&KeyPath::parse("versec.version").unwrap())
        .unwrap();
    assert!(
        !why.rejected.is_empty(),
        "expected rejected entry for versec.version"
    );
    let repaired = store.repair(WritableLayer::User, |_| true).unwrap();
    assert!(
        matches!(repaired, ouro_config::RepairOutcome::Repaired { .. }),
        "B-F11: Store::repair must repair invalid version line, got {repaired:?}"
    );
    let after = std::fs::read_to_string(&cfg_file).unwrap();
    assert!(after.contains("# ouro: invalid"), "{after}");

    // 3. Env override `OURO_CONFIG__VERSEC__VERSION=99` must NOT mark read-only or emit Broken.
    let t_env = tempfile::tempdir().unwrap();
    let mut dirs = ConfigDirs::under(t_env.path());
    dirs.env
        .push(("OURO_CONFIG__VERSEC__VERSION".to_owned(), "99".to_owned()));
    let (_, env_warns) = Store::open(
        &OpenOptions::user(ouro_config::app_name!("bf11e"), dirs),
        &reg,
    )
    .unwrap();
    assert!(
        env_warns
            .iter()
            .any(|w| matches!(w, ConfigWarning::IgnoredOverride { name, .. } if name == "OURO_CONFIG__VERSEC__VERSION")),
        "{env_warns:?}"
    );
    assert!(
        env_warns.iter().all(|w| !matches!(
            w,
            ConfigWarning::NewerVersion { .. } | ConfigWarning::Broken { .. }
        )),
        "{env_warns:?}"
    );
}

/// B-F14 / I3: cross-namespace `Move` must not leak leaves into a destination namespace whose own
/// migration failed in the same layer.
#[test]
fn b_f14_cross_namespace_move_does_not_leak_into_failed_destination() {
    let reg = Registry::builder()
        .with::<FailDest>()
        .with::<MoveIntoFailDest>()
        .build()
        .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("config/ouro")).unwrap();
    std::fs::write(
        tmp.path().join("config/ouro/config.toml"),
        "[fdest]\nversion = 1\ntrigger = 5\n[mfail]\nversion = 1\nlegacy = \"leaked\"\n",
    )
    .unwrap();
    let (store, warns) = Store::open(
        &OpenOptions::user(
            ouro_config::app_name!("bf14"),
            ConfigDirs::under(tmp.path()),
        ),
        &reg,
    )
    .unwrap();
    assert!(
        warns.iter().any(|w| matches!(
            w,
            ConfigWarning::MigrationFailed {
                namespace: "fdest",
                ..
            }
        )),
        "{warns:?}"
    );
    assert_eq!(
        store.get::<FailDest>().unwrap().imported(),
        "default",
        "B-F14: Move leaked into failed destination namespace"
    );
}

/// B-F15 / I2: `config.strict = true` allows unknown future keys in newer-than-binary namespaces.
#[test]
fn b_f15_strict_mode_allows_future_keys_in_newer_than_binary_namespace() {
    let reg = Registry::builder().with::<VerSec>().build().unwrap();
    let raw =
        "[config]\nstrict = true\n[versec]\nversion = 9\nname = \"future\"\nfuture_field = 123\n";
    let tmp = tempfile::tempdir().unwrap();
    let root = make_system_root(tmp.path(), raw, "");
    let (store, warns) = Store::open(
        &OpenOptions::system(ouro_config::app_name!("privileged"), root),
        &reg,
    )
    .unwrap();
    assert_eq!(store.get::<VerSec>().unwrap().name(), "future");
    assert!(
        warns.iter().any(|w| matches!(
            w,
            ConfigWarning::NewerVersion {
                namespace: "versec",
                found: 9,
                supported: 2,
                ..
            }
        )),
        "{warns:?}"
    );
}

/// B-F16 / I3: migrated leaves retain source `line`/`col` spans for errors and repair.
#[test]
fn b_f16_migrated_leaves_preserve_source_spans_for_errors_and_repair() {
    let reg = Registry::builder().with::<VerSec>().build().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("config/ouro")).unwrap();
    std::fs::write(
        tmp.path().join("config/ouro/config.toml"),
        "[versec]\nversion = 1\nold_scale = \"not_a_u16\"\n",
    )
    .unwrap();
    let (_, warns) = Store::open(
        &OpenOptions::user(
            ouro_config::app_name!("bf16"),
            ConfigDirs::under(tmp.path()),
        ),
        &reg,
    )
    .unwrap();
    let broken = warns
        .iter()
        .find_map(|w| match w {
            ConfigWarning::Broken {
                key: Some(k),
                line,
                col,
                ..
            } if k.to_string() == "versec.scale" => Some((*line, *col)),
            _ => None,
        })
        .unwrap();
    assert!(
        broken.0.is_some() && broken.1.is_some(),
        "B-F16: lost span {broken:?}"
    );
}

/// A-F8 / B-F20: BFS migration planner finds `1 -> 2 -> 4` even when `1 => 3` exists, and rejects
/// duplicate `(from, to)` steps.
#[test]
fn b_f20_a_f8_bfs_migration_planner_and_duplicate_step_rejection() {
    let mut table = "version = 1\na = 1\n"
        .parse::<toml_edit::DocumentMut>()
        .unwrap()
        .into_table();
    let branching = [
        Migration {
            from: 1,
            to: 3,
            ops: &[MigrationOp::Rename {
                from: "a",
                to: "dead",
            }],
        },
        Migration {
            from: 1,
            to: 2,
            ops: &[MigrationOp::Rename { from: "a", to: "b" }],
        },
        Migration {
            from: 2,
            to: 4,
            ops: &[MigrationOp::Rename { from: "b", to: "c" }],
        },
    ];
    apply_migrations(&mut table, 1, 4, &branching).unwrap();
    assert_eq!(table.get("c").and_then(|v| v.as_integer()), Some(1));
    assert_eq!(table.get("version").and_then(|v| v.as_integer()), Some(4));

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
    assert!(matches!(
        apply_migrations(&mut table, 1, 2, &dup),
        Err(MigrationError::DuplicateStep { from: 1, to: 2 })
    ));
}
