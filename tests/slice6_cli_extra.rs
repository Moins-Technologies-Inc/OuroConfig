//! Additional regression and mutant-killing integration tests for `ouro_config::cli`
//! (CORE-003 Slice 6, OuroConfig#12, Round-2 fixes B2/B3/B4).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "integration tests"
)]

use std::fs;
use std::io::Cursor;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::Command as ProcessCommand;

use ouro_config::cli::{CliError, Command, ExitCode, RunContext, run_with};
use ouro_config::fs::{FsError, FsOps, FsUnsafeRule, RealFs};
use ouro_config::{
    ConfigDirs, ConfigError, ConflictPolicy, Edit, EditOp, KeyPath, Layer, OpenOptions, Registry,
    SecretRef, Store, SystemRoot, Trust, WritableLayer, WriteMode, app_name,
};

ouro_config::section! {
    /// Demo section for Slice 6 extra tests.
    pub struct DemoExtra in "demo" (version = 2) {
        /// Frame-rate cap.
        max_fps: u16 = 60, range = 0 | 30..=480, reload = hot;
        /// Display label.
        label: String = String::from("default-label"), reload = hot;
        /// Sensitive token reference.
        token: Option<SecretRef> = None, reload = restart, sensitive;
    }
    migrations {
        1 => 2: rename("old_label", "label");
    }
}

ouro_config::section! {
    /// Source section with cross-namespace Move migration.
    pub struct MoveSrc in "move_src" (version = 2) {
        /// Retained key after rename.
        kept: String = String::from("k"), reload = hot;
    }
    migrations {
        1 => 2: rename("old_kept", "kept"), move("handoff", "move_dst", "received");
    }
}

ouro_config::section! {
    /// Destination section receiving key from `MoveSrc`.
    pub struct MoveDst in "move_dst" (version = 2) {
        /// Key moved from `move_src`.
        received: String = String::from("default-dst"), reload = hot;
    }
}

fn demo_registry() -> Registry {
    Registry::builder()
        .with::<DemoExtra>()
        .build()
        .expect("registry builds")
}

fn move_registry() -> Registry {
    Registry::builder()
        .with::<MoveSrc>()
        .with::<MoveDst>()
        .build()
        .expect("move registry builds")
}

fn setup_dirs() -> (tempfile::TempDir, ConfigDirs) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base = tmp.path();
    for rel in [
        "config/ouro/hosts",
        "config/ouro/presets",
        "config/ouro/profiles",
        "run/ouro",
    ] {
        let p = base.join(rel);
        fs::create_dir_all(&p).unwrap();
    }
    for rel in [
        "config/ouro",
        "config/ouro/hosts",
        "config/ouro/presets",
        "config/ouro/profiles",
        "run/ouro",
    ] {
        fs::set_permissions(base.join(rel), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut dirs = ConfigDirs::under(base);
    dirs.hostname = Some("testhost".into());
    (tmp, dirs)
}

fn run_cmd(
    cmd: Command<'_>,
    registry: &Registry,
    dirs: &ConfigDirs,
    editor: Option<&str>,
) -> (Result<ExitCode, CliError>, String) {
    let mut input = Cursor::new(Vec::<u8>::new());
    let mut ctx = RunContext::new(app_name!("demo"), dirs.clone(), &mut input);
    if let Some(ed) = editor {
        ctx = ctx.with_editor(ed);
    }
    let mut out = Vec::new();
    let res = run_with(cmd, registry, &mut ctx, &mut out);
    (res, String::from_utf8(out).expect("utf8 output"))
}

fn list_edit_temps(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .expect("read_dir")
        .filter_map(|e| {
            let name = e.ok()?.file_name().to_string_lossy().into_owned();
            if name.contains(".ouro-edit-") && name.ends_with(".tmp") {
                Some(name)
            } else {
                None
            }
        })
        .collect()
}

fn make_editor_script(dir: &Path, name: &str, body: &str) -> String {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path.to_string_lossy().into_owned()
}

// --- M1: Command::Get (plain and --json) redacts sensitive keys ---

#[test]
fn m1_get_plain_and_layer_redacts_sensitive_key() {
    let (_tmp, dirs) = setup_dirs();
    let cfg_dir = dirs.config_dir.as_ref().unwrap();
    let canary = "CANARY_SECRET_TOKEN_98765";
    fs::write(
        cfg_dir.join("config.toml"),
        format!("[demo]\nversion = 2\ntoken = \"secret-service://ouro/{canary}\"\n"),
    )
    .unwrap();
    let reg = demo_registry();

    // Effective value (layer = None)
    let (res, out) = run_cmd(
        Command::Get {
            key: "demo.token",
            layer: None,
            json: false,
        },
        &reg,
        &dirs,
        None,
    );
    assert_eq!(res.unwrap(), ExitCode::OK);
    assert_eq!(out.trim(), "<redacted>");
    assert!(!out.contains(canary), "canary leaked in plain get: {out}");

    // Explicit layer filter (layer = Some(Layer::User))
    let (res_layer, out_layer) = run_cmd(
        Command::Get {
            key: "demo.token",
            layer: Some(Layer::User),
            json: false,
        },
        &reg,
        &dirs,
        None,
    );
    assert_eq!(res_layer.unwrap(), ExitCode::OK);
    assert_eq!(out_layer.trim(), "<redacted>");
    assert!(
        !out_layer.contains(canary),
        "canary leaked in layer get: {out_layer}"
    );
}

#[cfg(feature = "schema")]
#[test]
fn m1_get_json_redacts_sensitive_key() {
    let (_tmp, dirs) = setup_dirs();
    let cfg_dir = dirs.config_dir.as_ref().unwrap();
    let canary = "CANARY_JSON_SECRET_54321";
    fs::write(
        cfg_dir.join("config.toml"),
        format!("[demo]\nversion = 2\ntoken = \"secret-service://ouro/{canary}\"\n"),
    )
    .unwrap();
    let reg = demo_registry();

    for layer in [None, Some(Layer::User)] {
        let (res, out) = run_cmd(
            Command::Get {
                key: "demo.token",
                layer,
                json: true,
            },
            &reg,
            &dirs,
            None,
        );
        assert_eq!(res.unwrap(), ExitCode::OK);
        assert!(!out.contains(canary), "canary leaked in json get: {out}");
        assert!(
            out.contains("\"<redacted>\""),
            "expected redacted value in json: {out}"
        );
    }
}

// --- M2: Command::Edit cleans up private temp files on all paths ---

#[test]
fn m2_edit_cleans_up_temp_file_on_failure_validation_and_success() {
    let (tmp, dirs) = setup_dirs();
    let cfg_dir = dirs.config_dir.as_ref().unwrap();
    fs::write(
        cfg_dir.join("config.toml"),
        "[demo]\nversion = 2\nmax_fps = 60\n",
    )
    .unwrap();
    let reg = demo_registry();

    // 1. Editor exits non-zero
    let ed_fail = make_editor_script(tmp.path(), "ed_fail.sh", "exit 7");
    let (res, _) = run_cmd(
        Command::Edit {
            layer: WritableLayer::User,
        },
        &reg,
        &dirs,
        Some(&ed_fail),
    );
    assert!(matches!(
        res,
        Err(CliError::EditorFailed { status: Some(7) })
    ));
    assert!(
        list_edit_temps(cfg_dir).is_empty(),
        "temp leaked after editor non-zero exit"
    );

    // 2. Editor writes invalid value (range violation: max_fps = 15)
    let ed_bad = make_editor_script(
        tmp.path(),
        "ed_bad.sh",
        "printf '[demo]\\nversion = 2\\nmax_fps = 15\\n' > \"$1\"",
    );
    let (res, _) = run_cmd(
        Command::Edit {
            layer: WritableLayer::User,
        },
        &reg,
        &dirs,
        Some(&ed_bad),
    );
    let err = res.unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::VALIDATION);
    assert!(
        list_edit_temps(cfg_dir).is_empty(),
        "temp leaked after validation rejection"
    );

    // 3. Editor writes valid update and commits
    let ed_ok = make_editor_script(
        tmp.path(),
        "ed_ok.sh",
        "printf '[demo]\\nversion = 2\\nmax_fps = 144\\n' > \"$1\"",
    );
    let (res, out) = run_cmd(
        Command::Edit {
            layer: WritableLayer::User,
        },
        &reg,
        &dirs,
        Some(&ed_ok),
    );
    assert_eq!(res.unwrap(), ExitCode::OK);
    assert!(out.contains("saved "), "unexpected output: {out}");
    assert!(
        list_edit_temps(cfg_dir).is_empty(),
        "temp leaked after successful edit"
    );
    let on_disk = fs::read_to_string(cfg_dir.join("config.toml")).unwrap();
    assert!(on_disk.contains("max_fps = 144"));
}

// --- M3: ReadOnlyTrust maps to ExitCode::IO (never ExitCode::OK) ---

#[test]
fn m3_read_only_trust_maps_to_io_exit_code() {
    let direct = CliError::from(ConfigError::ReadOnlyTrust {
        trust: Trust::System,
    });
    assert_eq!(direct.exit_code(), ExitCode::IO);
    assert_ne!(direct.exit_code(), ExitCode::OK);

    // Exercise real Store::open(Trust::System) -> apply / repair -> CliError::from -> ExitCode::IO
    let tmp = tempfile::tempdir().unwrap();
    let root_path = tmp.path();
    fs::create_dir_all(root_path.join("etc/ouro")).unwrap();
    fs::create_dir_all(root_path.join("usr/share/ouro")).unwrap();
    fs::set_permissions(
        root_path.join("etc/ouro"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    fs::write(
        root_path.join("etc/ouro/system.toml"),
        "[demo]\nversion = 2\nmax_fps = 60\n",
    )
    .unwrap();
    fs::set_permissions(
        root_path.join("etc/ouro/system.toml"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    fs::write(
        root_path.join("etc/ouro/demo.toml"),
        "[demo]\nversion = 2\nmax_fps = 60\n",
    )
    .unwrap();
    fs::set_permissions(
        root_path.join("etc/ouro/demo.toml"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let sys_root = SystemRoot::fixture(&RealFs, root_path, RealFs.geteuid()).unwrap();
    let reg = demo_registry();
    let opts = OpenOptions::system(app_name!("demo"), sys_root);
    let (mut store, _) = Store::open(&opts, &reg).unwrap();

    let kp = KeyPath::parse("demo.max_fps").unwrap();
    let apply_err = store
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &kp,
                op: EditOp::Set("120"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap_err();
    assert!(matches!(apply_err, ConfigError::ReadOnlyTrust { .. }));
    let cli_apply = CliError::from(apply_err);
    assert_eq!(cli_apply.exit_code(), ExitCode::IO);
    assert_ne!(cli_apply.exit_code(), ExitCode::OK);

    let repair_err = store.repair(WritableLayer::User, |_| true).unwrap_err();
    assert!(matches!(repair_err, ConfigError::ReadOnlyTrust { .. }));
    let cli_repair = CliError::from(repair_err);
    assert_eq!(cli_repair.exit_code(), ExitCode::IO);
    assert_ne!(cli_repair.exit_code(), ExitCode::OK);
}

// --- B2: edit refuses symlink and non-regular (FIFO) targets without blocking ---

#[test]
fn b2_edit_refuses_symlink_and_fifo_targets() {
    let (tmp, dirs) = setup_dirs();
    let cfg_dir = dirs.config_dir.as_ref().unwrap();
    let reg = demo_registry();
    let ed_noop = make_editor_script(tmp.path(), "ed_noop.sh", "exit 0");

    // 1. Symlink target
    let outside = tmp.path().join("outside.toml");
    fs::write(&outside, "[demo]\nversion = 2\nmax_fps = 60\n").unwrap();
    let target = cfg_dir.join("config.toml");
    symlink(&outside, &target).unwrap();

    let (res, _) = run_cmd(
        Command::Edit {
            layer: WritableLayer::User,
        },
        &reg,
        &dirs,
        Some(&ed_noop),
    );
    let err = res.unwrap_err();
    assert_eq!(err.exit_code(), ExitCode::IO);
    assert!(
        matches!(
            err,
            CliError::Config(ConfigError::Fs(FsError::Unsafe {
                rule: FsUnsafeRule::SymlinkOrMagicLink,
                ..
            }))
        ),
        "expected SymlinkOrMagicLink, got {err:?}"
    );
    fs::remove_file(&target).unwrap();

    // 2. FIFO target (must fail immediately without blocking)
    let status = ProcessCommand::new("mkfifo")
        .arg(&target)
        .status()
        .expect("mkfifo available on Linux");
    assert!(status.success(), "mkfifo failed");

    let (res_fifo, _) = run_cmd(
        Command::Edit {
            layer: WritableLayer::User,
        },
        &reg,
        &dirs,
        Some(&ed_noop),
    );
    let err_fifo = res_fifo.unwrap_err();
    assert_eq!(err_fifo.exit_code(), ExitCode::IO);
    assert!(
        matches!(
            err_fifo,
            CliError::Config(ConfigError::Fs(FsError::Unsafe {
                rule: FsUnsafeRule::NotRegularFile,
                ..
            }))
        ),
        "expected NotRegularFile for FIFO, got {err_fifo:?}"
    );
}

// --- B3: migrate ignores Preset/Profile, rejects hostile version, supports Move ---

#[test]
fn b3_migrate_ignores_user_dir_preset_and_profile_layers() {
    let (_tmp, dirs) = setup_dirs();
    let cfg_dir = dirs.config_dir.as_ref().unwrap();

    let preset_path = cfg_dir.join("presets/dark.toml");
    let profile_path = cfg_dir.join("profiles/work.toml");
    let preset_bytes = "[demo]\nversion = 1\nold_label = \"from-preset\"\n";
    let profile_bytes = "[demo]\nversion = 1\nold_label = \"from-profile\"\n";
    fs::write(&preset_path, preset_bytes).unwrap();
    fs::write(&profile_path, profile_bytes).unwrap();
    fs::write(
        cfg_dir.join("config.toml"),
        "[layers]\npreset = \"dark\"\nprofile = \"work\"\n\n[demo]\nversion = 2\nmax_fps = 120\n",
    )
    .unwrap();

    let reg = demo_registry();
    let (pre_store, _) =
        Store::open(&OpenOptions::user(app_name!("demo"), dirs.clone()), &reg).unwrap();
    assert_eq!(
        pre_store.get::<DemoExtra>().unwrap().label(),
        "from-profile"
    );
    let (res, out) = run_cmd(Command::Migrate { write: true }, &reg, &dirs, None);
    assert_eq!(res.unwrap(), ExitCode::OK);
    assert!(
        out.contains("nothing to migrate"),
        "preset/profile should not be migrated, got: {out}"
    );
    assert_eq!(fs::read_to_string(&preset_path).unwrap(), preset_bytes);
    assert_eq!(fs::read_to_string(&profile_path).unwrap(), profile_bytes);
}

#[test]
fn b3_migrate_rejects_hostile_version_values() {
    let reg = demo_registry();
    let hostile_cases = [
        "[demo]\nversion = 0\nold_label = \"x\"\n",
        "[demo]\nversion = -1\nold_label = \"x\"\n",
        "[demo]\nversion = \"1\"\nold_label = \"x\"\n",
        "[demo]\nold_label = \"x\"\n[demo.version]\nn = 1\n",
        "[demo]\nversion = [1]\nold_label = \"x\"\n",
        "[demo]\nversion = { n = 1 }\nold_label = \"x\"\n",
    ];

    for (idx, body) in hostile_cases.iter().enumerate() {
        let (_tmp, dirs) = setup_dirs();
        let cfg_dir = dirs.config_dir.as_ref().unwrap();
        let cfg_path = cfg_dir.join("config.toml");
        fs::write(&cfg_path, body).unwrap();

        for write in [false, true] {
            let (res, _) = run_cmd(Command::Migrate { write }, &reg, &dirs, None);
            let err = res.expect_err(&format!(
                "case {idx} (write={write}) must reject hostile version"
            ));
            assert_eq!(
                err.exit_code(),
                ExitCode::VALIDATION,
                "case {idx} wrong exit code: {err:?}"
            );
            // File must remain untouched
            assert_eq!(fs::read_to_string(&cfg_path).unwrap(), *body);
        }
    }
}

#[test]
fn b3_migrate_supports_cross_namespace_move() {
    let (_tmp, dirs) = setup_dirs();
    let cfg_dir = dirs.config_dir.as_ref().unwrap();
    let cfg_path = cfg_dir.join("config.toml");
    fs::write(
        &cfg_path,
        "[move_src]\nversion = 1\nold_kept = \"hello\"\nhandoff = \"moved-val\"\n",
    )
    .unwrap();

    let reg = move_registry();

    // Dry-run reports plan without modifying disk
    let (res_dry, out_dry) = run_cmd(Command::Migrate { write: false }, &reg, &dirs, None);
    assert_eq!(res_dry.unwrap(), ExitCode::OK);
    assert!(
        out_dry.contains("move_src v1 -> v2"),
        "expected plan in dry-run: {out_dry}"
    );
    assert!(fs::read_to_string(&cfg_path).unwrap().contains("handoff"));

    // --write migrates cross-namespace Move cleanly
    let (res_write, out_write) = run_cmd(Command::Migrate { write: true }, &reg, &dirs, None);
    assert_eq!(res_write.unwrap(), ExitCode::OK);
    assert!(
        out_write.contains("migrated "),
        "expected migrated output: {out_write}"
    );

    let on_disk = fs::read_to_string(&cfg_path).unwrap();
    assert!(
        !on_disk.contains("handoff"),
        "old moved key still present:\n{on_disk}"
    );
    assert!(
        on_disk.contains("kept = \"hello\""),
        "renamed key missing:\n{on_disk}"
    );
    assert!(
        on_disk.contains("received = \"moved-val\""),
        "moved key missing in dst:\n{on_disk}"
    );

    // Reload via Store::open and verify typed sections
    let opts = OpenOptions::user(app_name!("demo"), dirs);
    let (store, _warnings) = Store::open(&opts, &reg).unwrap();
    assert_eq!(store.get::<MoveSrc>().unwrap().kept(), "hello");
    assert_eq!(store.get::<MoveDst>().unwrap().received(), "moved-val");
}
