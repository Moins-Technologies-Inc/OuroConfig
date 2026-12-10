//! Slice 2b RED/GREEN tests: declarative migrations (`apply_migrations` + `Store::open_with`).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use common::{tmp, write};
use ouro_config::{
    ConfigDirs, ConfigWarning, Migration, MigrationError, MigrationOp, OpenOptions, Registry,
    Store, apply_migrations,
};

fn split_to_table(item: &mut toml_edit::Item) -> Result<(), MigrationError> {
    if let Some(s) = item.as_str() {
        let mut t = toml_edit::Table::new();
        t.insert("raw", toml_edit::value(s));
        *item = toml_edit::Item::Table(t);
    }
    Ok(())
}

ouro_config::section! {
    /// Section A migrating v1 -> v2 with rename and cross-namespace move.
    pub struct SecA in "sec_a" (version = 2) {
        /// New name for `old_name`.
        new_name: String = String::from("default_a"), reload = hot;
    }
    migrations {
        1 => 2: rename("old_name", "new_name"), move("handoff", "sec_b", "received");
    }
}

ouro_config::section! {
    /// Section B receiving moved key from SecA.
    pub struct SecB in "sec_b" (version = 2) {
        /// Key moved from SecA.
        received: String = String::from("default_b"), reload = hot;
        /// Kept key.
        kept: u32 = 1, reload = hot;
    }
    migrations {
        1 => 2: remove("legacy_drop");
    }
}

#[test]
fn standalone_apply_migrations_rename_remove_map_and_rollback() {
    let ms = [
        Migration {
            from: 1,
            to: 2,
            ops: &[
                MigrationOp::Rename { from: "a", to: "b" },
                MigrationOp::Remove { key: "gone" },
            ],
        },
        Migration {
            from: 2,
            to: 3,
            ops: &[MigrationOp::MapValue {
                key: "b",
                map: split_to_table,
            }],
        },
    ];
    let mut doc = "a = \"hello\"\ngone = 1\n"
        .parse::<toml_edit::DocumentMut>()
        .unwrap();
    apply_migrations(doc.as_table_mut(), 1, 3, &ms).unwrap();
    assert!(doc.get("a").is_none());
    assert!(doc.get("gone").is_none());
    assert_eq!(doc["b"]["raw"].as_str(), Some("hello"));

    // Move is rejected in standalone apply_migrations.
    let bad_ms = [Migration {
        from: 1,
        to: 2,
        ops: &[MigrationOp::Move {
            from: "x",
            to_namespace: "other",
            to: "y",
        }],
    }];
    let mut t = toml_edit::Table::new();
    let err = apply_migrations(&mut t, 1, 2, &bad_ms).unwrap_err();
    assert!(matches!(
        err,
        MigrationError::InvalidStep { from: 1, to: 2 }
    ));

    // Downgrade rejected.
    let err = apply_migrations(&mut t, 3, 1, &ms).unwrap_err();
    assert!(matches!(err, MigrationError::Downgrade { from: 3, to: 1 }));
}

#[test]
fn store_open_runs_cross_namespace_migration_without_rewriting_disk() {
    let t = tmp();
    let cfg_path = t.path().join("config/ouro/config.toml");
    let raw = "[sec_a]\nversion = 1\nold_name = \"migrated\"\nhandoff = \"from_a\"\n[sec_b]\nversion = 1\nkept = 7\nlegacy_drop = true\n";
    write(&t.path().join("config/ouro/presets/moinstech.toml"), "");
    write(&cfg_path, raw);

    // Registry order [SecA, SecB] and [SecB, SecA] both succeed (D1B-F4).
    for reg in [
        Registry::builder()
            .with::<SecA>()
            .with::<SecB>()
            .build()
            .unwrap(),
        Registry::builder()
            .with::<SecB>()
            .with::<SecA>()
            .build()
            .unwrap(),
    ] {
        let opts = OpenOptions::user(ouro_config::app_name!("mig"), ConfigDirs::under(t.path()));
        let (store, warnings) = Store::open(&opts, &reg).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(store.get::<SecA>().unwrap().new_name(), "migrated");
        assert_eq!(store.get::<SecB>().unwrap().received(), "from_a");
        assert_eq!(*store.get::<SecB>().unwrap().kept(), 7);
    }
    // File on disk untouched.
    assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), raw);
}

#[test]
fn cross_namespace_move_conflict_rolls_back_atomically() {
    let t = tmp();
    write(
        &t.path().join("config/ouro/config.toml"),
        "[sec_a]\nversion = 1\nold_name = \"should_rollback\"\nhandoff = \"clash\"\n[sec_b]\nversion = 2\nreceived = \"already_here\"\nkept = 9\n",
    );
    let reg = Registry::builder()
        .with::<SecA>()
        .with::<SecB>()
        .build()
        .unwrap();
    let opts = OpenOptions::user(ouro_config::app_name!("mig"), ConfigDirs::under(t.path()));
    let (store, warnings) = Store::open(&opts, &reg).unwrap();

    // SecA rolls back completely to defaults; SecB survives unaffected.
    assert_eq!(store.get::<SecA>().unwrap().new_name(), "default_a");
    assert_eq!(store.get::<SecB>().unwrap().received(), "already_here");
    assert_eq!(*store.get::<SecB>().unwrap().kept(), 9);
    assert!(warnings.iter().any(|w| matches!(
        w,
        ConfigWarning::MigrationFailed {
            namespace: "sec_a",
            error: MigrationError::Conflict { .. },
            ..
        }
    )));
}

fn fail_spoofed(_item: &mut toml_edit::Item) -> Result<(), MigrationError> {
    Err(MigrationError::InvalidValue {
        key: ouro_config::KeyPath::parse("spoofed.other").unwrap(),
        reason: String::from("bad bitwarden://CANARY_MIG_9123"),
    })
}

fn collapse_to_scalar(item: &mut toml_edit::Item) -> Result<(), MigrationError> {
    if let Some(t) = item.as_table_like()
        && let Some(raw) = t.get("raw").and_then(toml_edit::Item::as_str)
    {
        *item = toml_edit::value(raw);
    }
    Ok(())
}

#[test]
fn standalone_migration_edge_cases_and_bfs_tiebreak() {
    let mut doc: toml_edit::DocumentMut = "x = 1\n".parse().unwrap();
    apply_migrations(doc.as_table_mut(), 2, 2, &[]).unwrap();
    assert_eq!(doc["x"].as_integer(), Some(1));

    let ms = [Migration {
        from: 1,
        to: 2,
        ops: &[
            MigrationOp::Rename { from: "x", to: "x" },
            MigrationOp::Rename {
                from: "Foo",
                to: "foo",
            },
            MigrationOp::Rename {
                from: "t.sub",
                to: "t",
            },
        ],
    }];
    let mut doc: toml_edit::DocumentMut = "x = 1\nFoo = 2\n[t]\nsub = 3\n".parse().unwrap();
    apply_migrations(doc.as_table_mut(), 1, 2, &ms).unwrap();
    assert_eq!(doc["foo"].as_integer(), Some(2));
    assert!(doc.get("Foo").is_none());
    assert_eq!(doc["t"].as_integer(), Some(3));

    let conflict_ms = [
        Migration {
            from: 1,
            to: 2,
            ops: &[MigrationOp::Rename { from: "a", to: "b" }],
        },
        Migration {
            from: 2,
            to: 3,
            ops: &[MigrationOp::Rename {
                from: "b",
                to: "scalar.child",
            }],
        },
    ];
    let mut doc: toml_edit::DocumentMut = "a = 1\nscalar = 9\n".parse().unwrap();
    let err = apply_migrations(doc.as_table_mut(), 1, 3, &conflict_ms).unwrap_err();
    assert!(matches!(err, MigrationError::Conflict { .. }));
    assert_eq!(doc["a"].as_integer(), Some(1));
    assert!(doc.get("b").is_none());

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
        apply_migrations(doc.as_table_mut(), 1, 2, &dup),
        Err(MigrationError::DuplicateStep { from: 1, to: 2 })
    ));
    let inv = [Migration {
        from: 2,
        to: 2,
        ops: &[],
    }];
    assert!(matches!(
        apply_migrations(doc.as_table_mut(), 1, 2, &inv),
        Err(MigrationError::InvalidStep { from: 2, to: 2 })
    ));
    assert!(matches!(
        apply_migrations(doc.as_table_mut(), 1, 4, &ms),
        Err(MigrationError::NoPath { from: 1, to: 4 })
    ));

    let bfs_ms = [
        Migration {
            from: 1,
            to: 2,
            ops: &[MigrationOp::Rename {
                from: "k",
                to: "via2",
            }],
        },
        Migration {
            from: 2,
            to: 4,
            ops: &[MigrationOp::Rename {
                from: "via2",
                to: "out",
            }],
        },
        Migration {
            from: 1,
            to: 3,
            ops: &[MigrationOp::Rename {
                from: "k",
                to: "via3",
            }],
        },
        Migration {
            from: 3,
            to: 4,
            ops: &[MigrationOp::Rename {
                from: "via3",
                to: "out3",
            }],
        },
    ];
    let mut doc: toml_edit::DocumentMut = "k = 7\n".parse().unwrap();
    apply_migrations(doc.as_table_mut(), 1, 4, &bfs_ms).unwrap();
    assert_eq!(doc["out"].as_integer(), Some(7));

    let map_ms = [Migration {
        from: 1,
        to: 2,
        ops: &[MigrationOp::MapValue {
            key: "m",
            map: collapse_to_scalar,
        }],
    }];
    let mut doc: toml_edit::DocumentMut = "[m]\nraw = \"flat\"\n".parse().unwrap();
    apply_migrations(doc.as_table_mut(), 1, 2, &map_ms).unwrap();
    assert_eq!(doc["m"].as_str(), Some("flat"));

    let spoof_ms = [Migration {
        from: 1,
        to: 2,
        ops: &[MigrationOp::MapValue {
            key: "real_k",
            map: fail_spoofed,
        }],
    }];
    let mut doc: toml_edit::DocumentMut = "real_k = 1\n".parse().unwrap();
    let err = apply_migrations(doc.as_table_mut(), 1, 2, &spoof_ms).unwrap_err();
    match &err {
        MigrationError::InvalidValue { key, reason } => {
            assert_eq!(key.to_string(), "real_k");
            assert!(!reason.contains("CANARY_MIG_9123"));
            assert_eq!(reason, "<redacted>");
        }
        other => panic!("unexpected {other:?}"),
    }
}

ouro_config::section! {
    /// Cycle section 1.
    pub struct Cyc1 in "cyc1" (version = 2) {
        /// Value.
        v: String = String::from("d1"), reload = hot;
    }
    migrations {
        1 => 2: move("v", "cyc2", "v");
    }
}

ouro_config::section! {
    /// Cycle section 2.
    pub struct Cyc2 in "cyc2" (version = 2) {
        /// Value.
        v: String = String::from("d2"), reload = hot;
    }
    migrations {
        1 => 2: move("v", "cyc3", "v");
    }
}

ouro_config::section! {
    /// Cycle section 3.
    pub struct Cyc3 in "cyc3" (version = 2) {
        /// Value.
        v: String = String::from("d3"), reload = hot;
    }
    migrations {
        1 => 2: move("v", "cyc1", "v");
    }
}

#[test]
fn three_namespace_cycle_succeeds_in_all_six_registry_permutations() {
    let t = tmp();
    write(&t.path().join("config/ouro/presets/moinstech.toml"), "");
    write(
        &t.path().join("config/ouro/config.toml"),
        "[cyc1]\nversion = 1\nv = \"from1\"\n[cyc2]\nversion = 1\nv = \"from2\"\n[cyc3]\nversion = 1\nv = \"from3\"\n",
    );
    let regs = [
        Registry::builder()
            .with::<Cyc1>()
            .with::<Cyc2>()
            .with::<Cyc3>()
            .build()
            .unwrap(),
        Registry::builder()
            .with::<Cyc1>()
            .with::<Cyc3>()
            .with::<Cyc2>()
            .build()
            .unwrap(),
        Registry::builder()
            .with::<Cyc2>()
            .with::<Cyc1>()
            .with::<Cyc3>()
            .build()
            .unwrap(),
        Registry::builder()
            .with::<Cyc2>()
            .with::<Cyc3>()
            .with::<Cyc1>()
            .build()
            .unwrap(),
        Registry::builder()
            .with::<Cyc3>()
            .with::<Cyc1>()
            .with::<Cyc2>()
            .build()
            .unwrap(),
        Registry::builder()
            .with::<Cyc3>()
            .with::<Cyc2>()
            .with::<Cyc1>()
            .build()
            .unwrap(),
    ];
    for reg in regs {
        let opts = OpenOptions::user(ouro_config::app_name!("cyc"), ConfigDirs::under(t.path()));
        let (store, warnings) = Store::open(&opts, &reg).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(store.get::<Cyc1>().unwrap().v(), "from3");
        assert_eq!(store.get::<Cyc2>().unwrap().v(), "from1");
        assert_eq!(store.get::<Cyc3>().unwrap().v(), "from2");
    }
}

#[test]
fn two_sections_moving_to_same_target_both_fail_order_independently() {
    ouro_config::section! {
        /// Contender 1.
        pub struct Cont1 in "cont1" (version = 2) {
            /// Own key.
            own: String = String::from("d1"), reload = hot;
        }
        migrations {
            1 => 2: move("x", "target_ns", "slot");
        }
    }
    ouro_config::section! {
        /// Contender 2.
        pub struct Cont2 in "cont2" (version = 2) {
            /// Own key.
            own: String = String::from("d2"), reload = hot;
        }
        migrations {
            1 => 2: move("y", "target_ns", "slot");
        }
    }
    ouro_config::section! {
        /// Target section.
        pub struct TargetNs in "target_ns" (version = 1) {
            /// Slot.
            slot: String = String::from("dt"), reload = hot;
        }
    }
    let t = tmp();
    write(&t.path().join("config/ouro/presets/moinstech.toml"), "");
    write(
        &t.path().join("config/ouro/config.toml"),
        "[cont1]\nversion = 1\nown = \"c1\"\nx = \"a\"\n[cont2]\nversion = 1\nown = \"c2\"\ny = \"b\"\n",
    );
    for reg in [
        Registry::builder()
            .with::<Cont1>()
            .with::<Cont2>()
            .with::<TargetNs>()
            .build()
            .unwrap(),
        Registry::builder()
            .with::<Cont2>()
            .with::<Cont1>()
            .with::<TargetNs>()
            .build()
            .unwrap(),
    ] {
        let opts = OpenOptions::user(ouro_config::app_name!("n15"), ConfigDirs::under(t.path()));
        let (store, warnings) = Store::open(&opts, &reg).unwrap();
        assert_eq!(store.get::<Cont1>().unwrap().own(), "d1");
        assert_eq!(store.get::<Cont2>().unwrap().own(), "d2");
        assert_eq!(store.get::<TargetNs>().unwrap().slot(), "dt");
        let failed: Vec<&str> = warnings
            .iter()
            .filter_map(|w| match w {
                ConfigWarning::MigrationFailed { namespace, .. } => Some(*namespace),
                _ => None,
            })
            .collect();
        assert!(
            failed.contains(&"cont1") && failed.contains(&"cont2"),
            "{failed:?}"
        );
    }
}

#[test]
fn same_section_duplicate_and_overlapping_cross_namespace_moves_conflict() {
    ouro_config::section! {
        /// Destination for duplicate/overlapping same-section moves (B1).
        pub struct DstDup in "dst_dup" (version = 1) {
            /// Target slot.
            slot: String = String::from("d"), reload = hot;
        }
    }
    ouro_config::section! {
        /// Single section staging two moves to the same destination key.
        pub struct DupMove in "dup_move" (version = 2) {
            /// Own key.
            own: String = String::from("own_d"), reload = hot;
        }
        migrations {
            1 => 2: move("a", "dst_dup", "slot"), move("b", "dst_dup", "slot");
        }
    }
    ouro_config::section! {
        /// Single section staging two overlapping moves to the same destination namespace.
        pub struct OverlapMove in "overlap_move" (version = 2) {
            /// Own key.
            own: String = String::from("ov_d"), reload = hot;
        }
        migrations {
            1 => 2: move("a", "dst_dup", "slot"), move("b", "dst_dup", "slot.sub");
        }
    }

    // Duplicate exact target.
    let t1 = tmp();
    write(&t1.path().join("config/ouro/presets/moinstech.toml"), "");
    write(
        &t1.path().join("config/ouro/config.toml"),
        "[dup_move]\nversion = 1\nown = \"changed\"\na = \"v1\"\nb = \"v2\"\n",
    );
    let reg1 = Registry::builder()
        .with::<DupMove>()
        .with::<DstDup>()
        .build()
        .unwrap();
    let (s1, w1) = Store::open(
        &OpenOptions::user(ouro_config::app_name!("dup"), ConfigDirs::under(t1.path())),
        &reg1,
    )
    .unwrap();
    assert_eq!(s1.get::<DupMove>().unwrap().own(), "own_d");
    assert_eq!(s1.get::<DstDup>().unwrap().slot(), "d");
    assert!(w1.iter().any(|w| matches!(
        w,
        ConfigWarning::MigrationFailed {
            namespace: "dup_move",
            error: MigrationError::Conflict { .. },
            ..
        }
    )));

    // Overlapping ancestor/descendant target.
    let t2 = tmp();
    write(&t2.path().join("config/ouro/presets/moinstech.toml"), "");
    write(
        &t2.path().join("config/ouro/config.toml"),
        "[overlap_move]\nversion = 1\nown = \"changed\"\na = \"v1\"\nb = \"v2\"\n",
    );
    let reg2 = Registry::builder()
        .with::<OverlapMove>()
        .with::<DstDup>()
        .build()
        .unwrap();
    let (s2, w2) = Store::open(
        &OpenOptions::user(ouro_config::app_name!("ov"), ConfigDirs::under(t2.path())),
        &reg2,
    )
    .unwrap();
    assert_eq!(s2.get::<OverlapMove>().unwrap().own(), "ov_d");
    assert_eq!(s2.get::<DstDup>().unwrap().slot(), "d");
    assert!(w2.iter().any(|w| matches!(
        w,
        ConfigWarning::MigrationFailed {
            namespace: "overlap_move",
            error: MigrationError::Conflict { .. },
            ..
        }
    )));
}

#[test]
fn oq11_move_into_failed_hostile_unregistered_or_newer_destination_rolls_back_source() {
    ouro_config::section! {
        /// Destination whose migration always fails via invalid map.
        pub struct FailDst in "fail_dst" (version = 2) {
            /// Value.
            val: String = String::from("fd"), reload = hot;
        }
        migrations {
            1 => 2: map("boom", |_| Err(MigrationError::InvalidValue {
                key: ouro_config::KeyPath::parse("fail_dst.boom").unwrap(),
                reason: String::from("forced"),
            }));
        }
    }
    ouro_config::section! {
        /// Source moving into `fail_dst`.
        pub struct SrcToFail in "src_fail" (version = 2) {
            /// Own key.
            own: String = String::from("sf_d"), reload = hot;
        }
        migrations {
            1 => 2: move("x", "fail_dst", "val");
        }
    }
    ouro_config::section! {
        /// Source moving into an unregistered namespace.
        pub struct SrcToUnreg in "src_unreg" (version = 2) {
            /// Own key.
            own: String = String::from("su_d"), reload = hot;
        }
        migrations {
            1 => 2: move("x", "no_such_ns", "val");
        }
    }

    // (a) Destination failed its own migration; (b) destination has hostile version;
    // (c) destination is unregistered; (d) destination is newer-than-binary.
    let cases = [
        (
            "[fail_dst]\nversion = 1\nboom = 1\n[src_fail]\nversion = 1\nown = \"kept\"\nx = \"m\"\n",
            "src_fail",
        ),
        (
            "[fail_dst]\nversion = \"bad\"\n[src_fail]\nversion = 1\nown = \"kept\"\nx = \"m\"\n",
            "src_fail",
        ),
        (
            "[src_unreg]\nversion = 1\nown = \"kept\"\nx = \"m\"\n",
            "src_unreg",
        ),
        (
            "[fail_dst]\nversion = 99\n[src_fail]\nversion = 1\nown = \"kept\"\nx = \"m\"\n",
            "src_fail",
        ),
    ];
    let reg = Registry::builder()
        .with::<FailDst>()
        .with::<SrcToFail>()
        .with::<SrcToUnreg>()
        .build()
        .unwrap();
    for (cfg, expected_ns) in cases {
        let t = tmp();
        write(&t.path().join("config/ouro/presets/moinstech.toml"), "");
        write(&t.path().join("config/ouro/config.toml"), cfg);
        let (store, warnings) = Store::open(
            &OpenOptions::user(ouro_config::app_name!("oq11"), ConfigDirs::under(t.path())),
            &reg,
        )
        .unwrap();
        assert_eq!(store.get::<SrcToFail>().unwrap().own(), "sf_d");
        assert_eq!(store.get::<SrcToUnreg>().unwrap().own(), "su_d");
        assert!(
            warnings.iter().any(|w| matches!(
                w,
                ConfigWarning::MigrationFailed {
                    namespace,
                    error: MigrationError::Conflict { .. },
                    ..
                } if *namespace == expected_ns
            )),
            "expected MigrationFailed(Conflict) for {expected_ns} in {cfg}: {warnings:?}"
        );
    }
}

#[test]
fn system_trust_migration_failure_fails_closed_e16() {
    let t = tmp();
    write(
        &t.path().join("etc/ouro/system.toml"),
        "[sec_a]\nversion = 1\nhandoff = \"from_a\"\n[sec_b]\nversion = 2\nreceived = \"existing\"\n",
    );
    write(&t.path().join("etc/ouro/app.toml"), "");
    let uid = rustix::process::getuid().as_raw();
    let root = ouro_config::SystemRoot::fixture(&ouro_config::fs::RealFs, t.path(), uid).unwrap();
    let reg = Registry::builder()
        .with::<SecA>()
        .with::<SecB>()
        .build()
        .unwrap();
    let err = Store::open(
        &OpenOptions::system(ouro_config::app_name!("app"), root),
        &reg,
    )
    .err()
    .unwrap();
    assert!(
        matches!(
            err,
            ouro_config::ConfigError::Migration {
                namespace: "sec_a",
                error: MigrationError::Conflict { .. },
                ..
            }
        ),
        "expected ConfigError::Migration(Conflict), got {err:?}"
    );
}

#[test]
fn migration_preserves_line_col_spans_and_writes_nothing_on_readonly_dir() {
    use std::os::unix::fs::PermissionsExt as _;

    let t = tmp();
    write(&t.path().join("config/ouro/presets/moinstech.toml"), "");
    let cfg_dir = t.path().join("config/ouro");
    write(
        &cfg_dir.join("config.toml"),
        "# line 1\n[sec_a]\nversion = 1\nold_name = \"renamed\"\nhandoff = \"moved\"\n",
    );
    // Make config dir read-only (0o555) to prove `Store::open` performs zero disk writes.
    std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    let reg = Registry::builder()
        .with::<SecA>()
        .with::<SecB>()
        .build()
        .unwrap();
    let res = Store::open(
        &OpenOptions::user(ouro_config::app_name!("span"), ConfigDirs::under(t.path())),
        &reg,
    );
    std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

    let (store, warnings) = res.unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    let exp_renamed = store
        .explain(&ouro_config::KeyPath::parse("sec_a.new_name").unwrap())
        .unwrap();
    assert_eq!(exp_renamed.winner.as_ref().unwrap().line, Some(4));
    let exp_moved = store
        .explain(&ouro_config::KeyPath::parse("sec_b.received").unwrap())
        .unwrap();
    assert_eq!(exp_moved.winner.as_ref().unwrap().line, Some(5));
}
