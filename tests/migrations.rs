//! Declarative migrations (`apply_migrations`, `Store::open` integration, newer-than-binary
//! read-only detection) (CORE-003 slice 2, issue #8).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

use ouro_config::{
    ConfigDirs, ConfigError, ConfigWarning, Layer, Migration, MigrationError, MigrationOp,
    OpenOptions, Registry, Store, SystemRoot, WritableLayer, apply_migrations, fs::RealFs,
};
use toml_edit::{DocumentMut, Item, Table, Value};

fn double_int(item: &mut Item) -> Result<(), MigrationError> {
    let Some(n) = item.as_integer() else {
        return Err(MigrationError::UnexpectedType {
            key: "scale".to_owned(),
            expected: "integer",
            found: item.type_name(),
        });
    };
    *item = Item::Value(Value::from(n * 2));
    Ok(())
}

fn always_fail(_item: &mut Item) -> Result<(), MigrationError> {
    Err(MigrationError::InvalidValue {
        key: "bad".to_owned(),
        expected: "valid value",
    })
}

ouro_config::section! {
    /// Target namespace receiving moved keys.
    pub struct DestSec in "dest" (version = 1) {
        /// Key moved in from `mig`.
        imported: String = String::from("default"), reload = hot;
    }
}

ouro_config::section! {
    /// Section with chained migrations 1 -> 2 -> 3.
    pub struct MigSec in "mig" (version = 3) {
        /// Renamed from `old_name` in 1 => 2.
        name: String = String::from("default"), reload = hot;
        /// Transformed by `double_int` in 2 => 3.
        scale: i64 = 10, reload = hot;
    }
    migrations {
        1 => 2: rename("old_name", "name"), remove("obsolete");
        2 => 3: move("legacy_dest", "dest", "imported"), map("scale", double_int);
    }
}

ouro_config::section! {
    /// Section whose migration fails when `trigger` is present.
    pub struct FailingMigSec in "fmig" (version = 2) {
        /// Value that should fall back to lower layer on migration failure.
        label: String = String::from("default"), reload = hot;
    }
    migrations {
        1 => 2: map("trigger", always_fail);
    }
}

fn parse_table(raw: &str) -> Table {
    raw.parse::<DocumentMut>().unwrap().into_table()
}

#[test]
fn apply_migrations_supports_rename_move_remove_and_map_value() {
    let mut table =
        parse_table("old_a = \"hello\"\ndrop_me = true\nto_move = 7\nscale = 5\nversion = 1\n");
    let ms = [
        Migration {
            from: 1,
            to: 2,
            ops: &[
                MigrationOp::Rename {
                    from: "old_a",
                    to: "new_a",
                },
                MigrationOp::Remove { key: "drop_me" },
            ],
        },
        Migration {
            from: 2,
            to: 3,
            ops: &[
                MigrationOp::Move {
                    from: "to_move",
                    to_namespace: "other",
                    to: "moved_val",
                },
                MigrationOp::MapValue {
                    key: "scale",
                    map: double_int,
                },
            ],
        },
    ];
    apply_migrations(&mut table, 1, 3, &ms).unwrap();

    assert!(table.get("old_a").is_none());
    assert!(table.get("drop_me").is_none());
    assert!(table.get("to_move").is_none());
    assert_eq!(table.get("new_a").and_then(Item::as_str), Some("hello"));
    assert_eq!(table.get("scale").and_then(Item::as_integer), Some(10));
    assert_eq!(
        table
            .get("other")
            .and_then(|o| o.get("moved_val"))
            .and_then(Item::as_integer),
        Some(7)
    );
    assert_eq!(table.get("version").and_then(Item::as_integer), Some(3));
}

#[test]
fn apply_migrations_rolls_back_transactional_in_memory_on_error() {
    let original = "old_a = \"keep\"\nscale = \"not_an_int\"\nversion = 1\n";
    let mut table = parse_table(original);
    let ms = [
        Migration {
            from: 1,
            to: 2,
            ops: &[MigrationOp::Rename {
                from: "old_a",
                to: "new_a",
            }],
        },
        Migration {
            from: 2,
            to: 3,
            ops: &[MigrationOp::MapValue {
                key: "scale",
                map: double_int,
            }],
        },
    ];
    let err = apply_migrations(&mut table, 1, 3, &ms).unwrap_err();
    assert!(
        matches!(err, MigrationError::UnexpectedType { .. }),
        "{err:?}"
    );
    // Step 1's rename must be completely rolled back!
    assert_eq!(table.get("old_a").and_then(Item::as_str), Some("keep"));
    assert!(table.get("new_a").is_none());
    assert_eq!(
        table.get("scale").and_then(Item::as_str),
        Some("not_an_int")
    );
    assert_eq!(table.get("version").and_then(Item::as_integer), Some(1));
}

#[test]
fn apply_migrations_rejects_missing_path_invalid_step_downgrade_and_conflict() {
    let mut table = parse_table("a = 1\nb = 2\n");
    assert!(matches!(
        apply_migrations(&mut table, 1, 3, &[]),
        Err(MigrationError::NoPath { from: 1, to: 3 })
    ));
    assert!(matches!(
        apply_migrations(&mut table, 3, 2, &[]),
        Err(MigrationError::Downgrade { from: 3, to: 2 })
    ));
    let bad_step = [Migration {
        from: 2,
        to: 2,
        ops: &[],
    }];
    assert!(matches!(
        apply_migrations(&mut table, 1, 2, &bad_step),
        Err(MigrationError::InvalidStep { from: 2, to: 2 })
    ));
    let conflict = [Migration {
        from: 1,
        to: 2,
        ops: &[MigrationOp::Rename { from: "a", to: "b" }],
    }];
    assert!(matches!(
        apply_migrations(&mut table, 1, 2, &conflict),
        Err(MigrationError::Conflict { .. })
    ));
    // Still untouched after conflict.
    assert_eq!(table.get("a").and_then(Item::as_integer), Some(1));
    assert_eq!(table.get("b").and_then(Item::as_integer), Some(2));
}

#[test]
fn store_migrates_old_version_in_memory_without_touching_disk() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    std::fs::create_dir_all(base.join("config/ouro")).unwrap();
    let original = "[mig]\nversion = 1\nold_name = \"migrated\"\nobsolete = 99\nlegacy_dest = \"moved_over\"\nscale = 21\n";
    let user_file = base.join("config/ouro/config.toml");
    std::fs::write(&user_file, original).unwrap();

    let registry = Registry::builder()
        .with::<DestSec>()
        .with::<MigSec>()
        .build()
        .unwrap();
    let opts = OpenOptions::user(ouro_config::app_name!("migtest"), ConfigDirs::under(base));
    let (store, warnings) = Store::open(&opts, &registry).unwrap();
    assert!(
        !warnings.iter().any(|w| matches!(
            w,
            ConfigWarning::Broken { .. }
                | ConfigWarning::MigrationFailed { .. }
                | ConfigWarning::UnknownKey { .. }
        )),
        "{warnings:?}"
    );
    let mig = store.get::<MigSec>().unwrap();
    assert_eq!(mig.name(), "migrated");
    assert_eq!(*mig.scale(), 42);
    assert_eq!(store.get::<DestSec>().unwrap().imported(), "moved_over");
    // File on disk must be byte-identical.
    assert_eq!(std::fs::read_to_string(&user_file).unwrap(), original);
}

#[test]
fn store_migration_failure_falls_back_to_lower_layer_and_leaves_disk_untouched() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    std::fs::create_dir_all(base.join("config/ouro/presets")).unwrap();
    std::fs::write(
        base.join("config/ouro/presets/moinstech.toml"),
        "[fmig]\nversion = 2\nlabel = \"from_preset\"\n",
    )
    .unwrap();
    let user_raw =
        "[fmig]\nversion = 1\nlabel = \"from_user\"\ntrigger = 1\n[dest]\nimported = \"kept\"\n";
    let user_file = base.join("config/ouro/config.toml");
    std::fs::write(&user_file, user_raw).unwrap();

    let registry = Registry::builder()
        .with::<DestSec>()
        .with::<FailingMigSec>()
        .build()
        .unwrap();
    let opts = OpenOptions::user(ouro_config::app_name!("fmig"), ConfigDirs::under(base));
    let (store, warnings) = Store::open(&opts, &registry).unwrap();
    assert!(
        warnings.iter().any(|w| matches!(
            w,
            ConfigWarning::MigrationFailed {
                layer: Layer::User,
                namespace: "fmig",
                from: 1,
                to: 2,
                ..
            }
        )),
        "{warnings:?}"
    );
    // Fell back to preset for `fmig`, while sibling namespace `dest` from the same file still applied.
    assert_eq!(store.get::<FailingMigSec>().unwrap().label(), "from_preset");
    assert_eq!(store.get::<DestSec>().unwrap().imported(), "kept");
    // Disk untouched.
    assert_eq!(std::fs::read_to_string(&user_file).unwrap(), user_raw);

    // System trust fails closed on migration error.
    let sys_tmp = tempfile::tempdir().unwrap();
    let root = sys_tmp.path();
    std::fs::create_dir_all(root.join("etc/ouro")).unwrap();
    std::fs::write(root.join("etc/ouro/system.toml"), "").unwrap();
    std::fs::write(
        root.join("etc/ouro/fmigapp.toml"),
        "[fmig]\nversion = 1\ntrigger = 1\n",
    )
    .unwrap();
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let uid = std::fs::metadata(root).unwrap().uid();
    for dir in ["", "etc", "etc/ouro"] {
        std::fs::set_permissions(root.join(dir), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    for file in ["etc/ouro/system.toml", "etc/ouro/fmigapp.toml"] {
        std::fs::set_permissions(root.join(file), std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let sys = SystemRoot::fixture(&RealFs, root, uid).unwrap();
    let err = Store::open(
        &OpenOptions::system(ouro_config::app_name!("fmigapp"), sys),
        &registry,
    )
    .err()
    .unwrap();
    assert!(
        matches!(
            err,
            ConfigError::Migration {
                namespace: "fmig",
                from: 1,
                to: 2,
                ..
            }
        ),
        "{err:?}"
    );
}

#[test]
fn newer_than_binary_namespace_loads_known_keys_and_marks_read_only() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    std::fs::create_dir_all(base.join("config/ouro")).unwrap();
    let raw =
        "[mig]\nversion = 9\nname = \"future_value\"\nscale = 77\nfuture_field = \"ignored\"\n";
    std::fs::write(base.join("config/ouro/config.toml"), raw).unwrap();

    let registry = Registry::builder()
        .with::<DestSec>()
        .with::<MigSec>()
        .build()
        .unwrap();
    let opts = OpenOptions::user(ouro_config::app_name!("future"), ConfigDirs::under(base));
    let (store, warnings) = Store::open(&opts, &registry).unwrap();
    assert!(
        warnings.iter().any(|w| matches!(
            w,
            ConfigWarning::NewerVersion {
                layer: Layer::User,
                namespace: "mig",
                found: 9,
                supported: 3,
                ..
            }
        )),
        "{warnings:?}"
    );
    let mig = store.get::<MigSec>().unwrap();
    assert_eq!(mig.name(), "future_value");
    assert_eq!(*mig.scale(), 77);
    // Proves read-only enforcement via the planned public API (`ConfigError::NewerVersion`).
    assert!(matches!(
        store.repair(WritableLayer::User, |_| true),
        Err(ConfigError::NewerVersion {
            namespace: "mig",
            found: 9,
            supported: 3
        })
    ));
}
