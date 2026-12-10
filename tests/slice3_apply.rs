//! Slice 3 unit & integration tests: value parsing (TOML literal vs bare string), validation,
//! `shadowed_by`/`effective_changed`, refusals (`ReadOnlyTrust`, `$HOME` unset, newer-version,
//! symlink), `new_file_mode`, backups & pruning, and in-memory `Store` refresh.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use std::os::unix::fs::symlink;

use common::{chmod, mode_of, my_uid, precreate_lock_dir, tmp, write};
use ouro_config::fs::{FsError, FsUnsafeRule, RealFs};
use ouro_config::{
    ConfigDirs, ConfigError, ConfigSection, ConflictPolicy, Edit, EditOp, KeyPath, Layer,
    OpenOptions, Registry, Store, SystemRoot, WritableLayer, WriteMode,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
/// Mode enum for bare-string tests.
#[cfg_attr(
    feature = "schema",
    derive(ouro_config::__private::schemars::JsonSchema),
    schemars(crate = "ouro_config::__private::schemars")
)]
pub enum ModeChoice {
    /// Automatic mode.
    #[default]
    Auto,
    /// Liquid glass look.
    LiquidGlass,
    /// Minimal look.
    Minimal,
}
ouro_config::non_secret_type!(ModeChoice);

ouro_config::section! {
    /// App section for Slice 3 apply tests.
    pub struct AppCfg in "app" (version = 1) {
        /// Frame rate cap.
        fps: u16 = 60, range = 0 | 30..=480, reload = hot;
        /// Feature flag.
        enabled: bool = true, reload = hot;
        /// Display label.
        label: String = String::from("hello"), reload = hot;
        /// String enum choice.
        mode: ModeChoice = ModeChoice::Auto, reload = hot;
        /// Tag list.
        tags: Vec<String> = Vec::new(), reload = hot;
    }
}

fn registry() -> Registry {
    Registry::builder().with::<AppCfg>().build().unwrap()
}

fn open_user(dirs: ConfigDirs) -> Store {
    let opts = OpenOptions::user(ouro_config::app_name!("applytest"), dirs);
    Store::open(&opts, &registry()).unwrap().0
}

#[test]
fn literal_vs_bare_string_and_no_shell_expansion() {
    let dir = tmp();
    let mut store = open_user(ConfigDirs::under(dir.path()));

    // TOML literals: bool, integer, array, quoted string
    let k_fps = KeyPath::parse("app.fps").unwrap();
    let k_enabled = KeyPath::parse("app.enabled").unwrap();
    let k_tags = KeyPath::parse("app.tags").unwrap();
    let k_label = KeyPath::parse("app.label").unwrap();
    let k_mode = KeyPath::parse("app.mode").unwrap();

    store
        .apply(
            WritableLayer::User,
            &[
                Edit {
                    key: &k_fps,
                    op: EditOp::Set("120"),
                },
                Edit {
                    key: &k_enabled,
                    op: EditOp::Set("false"),
                },
                Edit {
                    key: &k_tags,
                    op: EditOp::Set("[\"a\", \"b\"]"),
                },
                // Bare string with shell-like chars: NEVER expanded!
                Edit {
                    key: &k_label,
                    op: EditOp::Set("$HOME/$(whoami)/~/raw"),
                },
                // Bare string enum variant
                Edit {
                    key: &k_mode,
                    op: EditOp::Set("liquid-glass"),
                },
            ],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();

    let app = store.get::<AppCfg>().unwrap();
    assert_eq!(*app.fps(), 120);
    assert!(!*app.enabled());
    assert_eq!(app.tags(), &vec!["a".to_owned(), "b".to_owned()]);
    assert_eq!(app.label(), "$HOME/$(whoami)/~/raw");
    assert_eq!(*app.mode(), ModeChoice::LiquidGlass);

    // Leading-zero string like "0644" is invalid TOML int -> bare-string fallback for String
    let k_nfm = KeyPath::parse("config.new_file_mode").unwrap();
    store
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &k_nfm,
                op: EditOp::Set("0644"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();
    assert_eq!(
        store.get::<ConfigSection>().unwrap().new_file_mode(),
        "0644"
    );

    // Bare string on numeric/bool field MUST fail with Deserialize (never silently coerced)
    let err = store
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &k_fps,
                op: EditOp::Set("not_a_number"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap_err();
    match err {
        ConfigError::Deserialize {
            ref key,
            kind,
            expected,
            ..
        } => {
            assert_eq!(key.to_string(), "app.fps");
            assert_eq!(kind, ouro_config::DecodeErrorKind::TypeMismatch);
            assert_eq!(expected, Some("u16"));
        }
        other => panic!("expected ConfigError::Deserialize, got {other:?}"),
    }
}

#[test]
fn validation_rejects_out_of_range_even_when_shadowed_by_higher_layer() {
    let dir = tmp();
    write(
        &dir.path().join("run/ouro/runtime.toml"),
        "[app]\nfps = 120\n",
    );
    let mut store = open_user(ConfigDirs::under(dir.path()));
    let k_fps = KeyPath::parse("app.fps").unwrap();
    let err = store
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &k_fps,
                op: EditOp::Set("9999"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap_err();
    assert!(matches!(err, ConfigError::Validation { .. }), "got {err:?}");
    assert!(!dir.path().join("config/ouro/config.toml").exists());
}

#[test]
fn shadowed_by_and_effective_changed_reporting() {
    let dir = tmp();
    let mut dirs = ConfigDirs::under(dir.path());
    dirs.hostname = Some("laptop".to_owned());
    write(
        &dir.path().join("config/ouro/config.toml"),
        "[app]\nfps = 120\n",
    );
    let mut store = open_user(dirs);
    let k_fps = KeyPath::parse("app.fps").unwrap();

    // Writing Host layer while User sets app.fps -> shadowed_by = Some(User), effective_changed = false
    let out = store
        .apply(
            WritableLayer::Host,
            &[Edit {
                key: &k_fps,
                op: EditOp::Set("90"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();
    assert_eq!(out.shadowed_by, Some(Layer::User));
    assert!(!out.effective_changed);
    assert_eq!(*store.get::<AppCfg>().unwrap().fps(), 120);

    // Unsetting User layer -> falls back to Host (90) -> effective_changed = true, shadowed_by = None
    let out2 = store
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &k_fps,
                op: EditOp::Unset,
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();
    assert_eq!(out2.shadowed_by, None);
    assert!(out2.effective_changed);
    assert_eq!(*store.get::<AppCfg>().unwrap().fps(), 90);

    // Writing same value again -> effective_changed = false
    let out3 = store
        .apply(
            WritableLayer::Host,
            &[Edit {
                key: &k_fps,
                op: EditOp::Set("90"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();
    assert!(!out3.effective_changed);
    assert_eq!(out3.shadowed_by, None);
}

#[test]
fn env_override_shadows_runtime_file_write() {
    let dir = tmp();
    let mut dirs = ConfigDirs::under(dir.path());
    dirs.env = vec![("OURO_CONFIG__APP__FPS".to_owned(), "240".to_owned())];
    let mut store = open_user(dirs);
    let k_fps = KeyPath::parse("app.fps").unwrap();
    let out = store
        .apply(
            WritableLayer::Runtime,
            &[Edit {
                key: &k_fps,
                op: EditOp::Set("120"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();
    assert_eq!(out.shadowed_by, Some(Layer::Runtime));
    assert!(!out.effective_changed);
    assert_eq!(*store.get::<AppCfg>().unwrap().fps(), 240);
}

#[test]
fn refuses_system_trust_before_newer_version() {
    let dir = tmp();
    let root_path = dir.path();
    precreate_lock_dir(root_path);
    write(
        &root_path.join("etc/ouro/system.toml"),
        "[app]\nversion = 99\nfps = 60\n",
    );
    write(&root_path.join("etc/ouro/applytest.toml"), "");
    for rel in [
        "etc",
        "etc/ouro",
        "etc/ouro/system.toml",
        "etc/ouro/applytest.toml",
    ] {
        chmod(&root_path.join(rel), 0o755);
    }
    chmod(&root_path.join("etc/ouro/system.toml"), 0o644);
    chmod(&root_path.join("etc/ouro/applytest.toml"), 0o644);

    let sys_root = SystemRoot::fixture(&RealFs, root_path, my_uid(root_path)).unwrap();
    let opts = OpenOptions::system(ouro_config::app_name!("applytest"), sys_root);
    let (mut store, _) = Store::open(&opts, &registry()).unwrap();
    let k_fps = KeyPath::parse("app.fps").unwrap();
    let err = store
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &k_fps,
                op: EditOp::Set("120"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap_err();
    assert!(
        matches!(err, ConfigError::ReadOnlyTrust { .. }),
        "got {err:?}"
    );
}

#[test]
fn refuses_when_home_unset() {
    let dir = tmp();
    let mut dirs = ConfigDirs::under(dir.path());
    dirs.config_dir = None;
    let mut store = open_user(dirs);
    let k_fps = KeyPath::parse("app.fps").unwrap();
    let err = store
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &k_fps,
                op: EditOp::Set("120"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap_err();
    assert!(
        matches!(
            err,
            ConfigError::NoWritableDir {
                layer: WritableLayer::User
            }
        ),
        "got {err:?}"
    );
}

#[test]
fn refuses_newer_version_namespace_without_writing_or_backup() {
    let dir = tmp();
    let cfg_path = dir.path().join("config/ouro/config.toml");
    let initial = "[app]\nversion = 99\nfps = 60\n";
    write(&cfg_path, initial);
    let mut store = open_user(ConfigDirs::under(dir.path()));
    let k_fps = KeyPath::parse("app.fps").unwrap();
    let err = store
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &k_fps,
                op: EditOp::Set("120"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap_err();
    assert!(
        matches!(err, ConfigError::NewerVersion { ref namespace, found: 99, supported: 1 } if namespace == "app"),
        "got {err:?}"
    );
    assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), initial);
    let entries: Vec<_> = std::fs::read_dir(cfg_path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(entries, vec!["config.toml"]);
}

#[test]
fn refuses_symlinked_target_without_writing_or_backup() {
    let dir = tmp();
    let real_file = dir.path().join("dotfile.toml");
    let cfg_dir = dir.path().join("config/ouro");
    let cfg_path = cfg_dir.join("config.toml");
    write(&real_file, "[app]\nfps = 60\n");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    chmod(&cfg_dir, 0o700);
    symlink(&real_file, &cfg_path).unwrap();

    let mut store = open_user(ConfigDirs::under(dir.path()));
    let k_fps = KeyPath::parse("app.fps").unwrap();
    let err = store
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &k_fps,
                op: EditOp::Set("120"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap_err();
    assert!(
        matches!(
            err,
            ConfigError::Fs(FsError::Unsafe {
                rule: FsUnsafeRule::SymlinkOrMagicLink,
                ..
            })
        ),
        "got {err:?}"
    );
    assert_eq!(
        std::fs::read_to_string(&real_file).unwrap(),
        "[app]\nfps = 60\n"
    );
    let backups: Vec<_> = std::fs::read_dir(&cfg_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.contains(".bak-"))
        .collect();
    assert!(backups.is_empty(), "unexpected backups: {backups:?}");
}

#[test]
fn new_file_mode_0600_and_0644_and_dir_creation() {
    let dir = tmp();
    let cfg_path = dir.path().join("config/ouro/config.toml");
    let mut store = open_user(ConfigDirs::under(dir.path()));
    let k_fps = KeyPath::parse("app.fps").unwrap();
    store
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &k_fps,
                op: EditOp::Set("120"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();
    assert_eq!(mode_of(cfg_path.parent().unwrap()), 0o700);
    assert_eq!(mode_of(&cfg_path), 0o600);

    // Configure new_file_mode = "0644" and create a brand-new runtime.toml
    let k_nfm = KeyPath::parse("config.new_file_mode").unwrap();
    store
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &k_nfm,
                op: EditOp::Set("0644"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();
    let run_path = dir.path().join("run/ouro/runtime.toml");
    store
        .apply(
            WritableLayer::Runtime,
            &[Edit {
                key: &k_fps,
                op: EditOp::Set("144"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();
    assert_eq!(mode_of(&run_path), 0o644);
}

#[test]
fn backups_created_byte_identical_pruned_to_backup_keep_and_skippable() {
    let dir = tmp();
    let cfg_dir = dir.path().join("config/ouro");
    let cfg_path = cfg_dir.join("config.toml");
    let initial = "[config]\nwrite_backups = true\nbackup_keep = 2\n[app]\nfps = 60\n";
    write(&cfg_path, initial);
    chmod(&cfg_dir, 0o700);

    let mut store = open_user(ConfigDirs::under(dir.path()));
    let k_fps = KeyPath::parse("app.fps").unwrap();

    // Write 1: backup of initial
    store
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &k_fps,
                op: EditOp::Set("90"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();
    let list_baks = || -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(&cfg_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.starts_with("config.toml.bak-"))
            .collect();
        v.sort();
        v
    };
    let b1 = list_baks();
    assert_eq!(b1.len(), 1);
    assert_eq!(
        std::fs::read_to_string(cfg_dir.join(&b1[0])).unwrap(),
        initial
    );
    assert_eq!(mode_of(&cfg_dir.join(&b1[0])), 0o600);

    // Write 2 & Write 3: backup_keep = 2 prunes oldest (initial)
    let after1 = std::fs::read_to_string(&cfg_path).unwrap();
    store
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &k_fps,
                op: EditOp::Set("120"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();
    let after2 = std::fs::read_to_string(&cfg_path).unwrap();
    store
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &k_fps,
                op: EditOp::Set("144"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();
    let b3 = list_baks();
    assert_eq!(b3.len(), 2, "expected 2 backups, got {b3:?}");
    assert_eq!(
        std::fs::read_to_string(cfg_dir.join(&b3[0])).unwrap(),
        after1
    );
    assert_eq!(
        std::fs::read_to_string(cfg_dir.join(&b3[1])).unwrap(),
        after2
    );

    // Disable write_backups = false -> subsequent write creates no new backup
    let k_wb = KeyPath::parse("config.write_backups").unwrap();
    store
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &k_wb,
                op: EditOp::Set("false"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();
    let before_skip = list_baks();
    store
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &k_fps,
                op: EditOp::Set("240"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();
    assert_eq!(list_baks(), before_skip);
}
