//! Integration tests for `ouro_config::cli` (CORE-003 Slice 6, OuroConfig#12).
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

use ouro_config::cli::{CliError, Command, ExitCode, RunContext, run_with};
use ouro_config::fs::RealFs;
use ouro_config::{
    ConfigDirs, Layer, Registry, SecretRef, SystemRoot, Trust, WritableLayer, app_name,
};

ouro_config::section! {
    /// Demo section for Slice 6 CLI tests.
    pub struct DemoCli in "demo" (version = 2) {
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

fn demo_registry() -> Registry {
    Registry::builder()
        .with::<DemoCli>()
        .build()
        .expect("registry builds")
}

fn setup_dirs() -> (tempfile::TempDir, ConfigDirs) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base = tmp.path();
    for rel in ["config/ouro/hosts", "run/ouro"] {
        let p = base.join(rel);
        fs::create_dir_all(&p).unwrap();
    }
    for rel in ["config/ouro", "config/ouro/hosts", "run/ouro"] {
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
    stdin_text: &str,
) -> (Result<ExitCode, CliError>, String) {
    let mut input = Cursor::new(stdin_text.as_bytes());
    let mut ctx = RunContext::new(app_name!("demo"), dirs.clone(), &mut input);
    let mut out = Vec::new();
    let res = run_with(cmd, registry, &mut ctx, &mut out);
    (res, String::from_utf8(out).expect("utf8 output"))
}

#[test]
fn get_plain_and_layer_and_usage_error() {
    let (_tmp, dirs) = setup_dirs();
    let cfg_dir = dirs.config_dir.as_ref().unwrap();
    fs::write(
        cfg_dir.join("hosts/testhost.toml"),
        "[demo]\nversion = 2\nmax_fps = 120\n",
    )
    .unwrap();
    fs::write(
        cfg_dir.join("config.toml"),
        "[demo]\nversion = 2\nmax_fps = 240\n",
    )
    .unwrap();
    let reg = demo_registry();

    let (res, out) = run_cmd(
        Command::Get {
            key: "demo.max_fps",
            layer: None,
            json: false,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap(), ExitCode::OK);
    assert_eq!(out.trim(), "240");

    let (res, out) = run_cmd(
        Command::Get {
            key: "demo.max_fps",
            layer: Some(Layer::Host),
            json: false,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap(), ExitCode::OK);
    assert_eq!(out.trim(), "120");

    let (res, _) = run_cmd(
        Command::Get {
            key: "",
            layer: None,
            json: false,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap_err().exit_code(), ExitCode::USAGE);

    let (res, _) = run_cmd(
        Command::Get {
            key: "demo.nonexistent_key",
            layer: None,
            json: false,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap_err().exit_code(), ExitCode::VALIDATION);
}

#[cfg(feature = "schema")]
#[test]
fn get_json_output_shape_and_schema_command() {
    let (tmp, dirs) = setup_dirs();
    let cfg_dir = dirs.config_dir.as_ref().unwrap();
    fs::write(
        cfg_dir.join("config.toml"),
        "[demo]\nversion = 2\nmax_fps = 144\n",
    )
    .unwrap();
    let reg = demo_registry();

    let (res, out) = run_cmd(
        Command::Get {
            key: "demo.max_fps",
            layer: None,
            json: true,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap(), ExitCode::OK);
    let val: serde_json::Value = serde_json::from_str(&out).expect("valid json");
    assert_eq!(val["key"], "demo.max_fps");
    assert_eq!(val["value"], "144");
    assert_eq!(val["layer"], "user");
    assert!(val["source"].as_str().unwrap().ends_with("config.toml"));
    assert_eq!(val["line"], 3);

    let (res, out) = run_cmd(
        Command::Schema {
            namespaces: vec!["demo"],
            out: None,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap(), ExitCode::OK);
    let schema: serde_json::Value = serde_json::from_str(&out).expect("valid schema json");
    assert_eq!(schema["$schema"], "http://json-schema.org/draft-07/schema#");
    assert!(schema["properties"]["demo"].is_object());
    assert!(schema["properties"]["config"].is_null());

    let out_file = tmp.path().join("config/ouro/demo.schema.json");
    let (res, _) = run_cmd(
        Command::Schema {
            namespaces: vec!["demo"],
            out: Some(&out_file),
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap(), ExitCode::OK);
    let parsed: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&out_file).unwrap()).unwrap();
    assert_eq!(parsed["$schema"], "http://json-schema.org/draft-07/schema#");
}

#[cfg(not(feature = "schema"))]
#[test]
fn schema_gated_commands_return_usage_without_schema_feature() {
    let (_tmp, dirs) = setup_dirs();
    let reg = demo_registry();

    let (res, _) = run_cmd(
        Command::Get {
            key: "demo.max_fps",
            layer: None,
            json: true,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap_err().exit_code(), ExitCode::USAGE);

    let (res, _) = run_cmd(
        Command::Schema {
            namespaces: vec![],
            out: None,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap_err().exit_code(), ExitCode::USAGE);
}

#[test]
fn set_dry_run_write_and_unset_and_validation_failure() {
    let (_tmp, dirs) = setup_dirs();
    let cfg_path = dirs.config_dir.as_ref().unwrap().join("config.toml");
    let reg = demo_registry();

    let (res, out) = run_cmd(
        Command::Set {
            key: "demo.max_fps",
            value: "120",
            layer: WritableLayer::User,
            dry_run: true,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap(), ExitCode::OK);
    assert!(!cfg_path.exists());
    assert!(out.contains("max_fps"));

    let (res, _) = run_cmd(
        Command::Set {
            key: "demo.max_fps",
            value: "120",
            layer: WritableLayer::User,
            dry_run: false,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap(), ExitCode::OK);
    assert!(cfg_path.exists());

    let (res, _) = run_cmd(
        Command::Set {
            key: "demo.label",
            value: "my-custom-label",
            layer: WritableLayer::User,
            dry_run: false,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap(), ExitCode::OK);
    let (_, val) = run_cmd(
        Command::Get {
            key: "demo.label",
            layer: None,
            json: false,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(val.trim(), "\"my-custom-label\"");

    let (res, _) = run_cmd(
        Command::Set {
            key: "demo.max_fps",
            value: "15",
            layer: WritableLayer::User,
            dry_run: false,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap_err().exit_code(), ExitCode::VALIDATION);

    let (res, _) = run_cmd(
        Command::Unset {
            key: "demo.max_fps",
            layer: WritableLayer::User,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap(), ExitCode::OK);
    let (_, val) = run_cmd(
        Command::Get {
            key: "demo.max_fps",
            layer: None,
            json: false,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(val.trim(), "60");
}

#[test]
fn explain_golden_text_and_sensitive_redaction() {
    let (_tmp, dirs) = setup_dirs();
    let cfg_path = dirs.config_dir.as_ref().unwrap().join("config.toml");
    fs::write(
        &cfg_path,
        "[demo]\nversion = 2\nmax_fps = 144\ntoken = \"secret-service://ouro/cli-test-marker\"\n",
    )
    .unwrap();
    let reg = demo_registry();

    let (res, out) = run_cmd(
        Command::Explain {
            key: "demo.max_fps",
            show_sensitive: false,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap(), ExitCode::OK);
    let expected = format!(
        "demo.max_fps = 144\n  from user = 144 ({}:3:1)\n  shadows defaults = 60 (<defaults>)\n  type u16, default 60, reload Hot\n  range 0 | 30..=480\n  Frame-rate cap.\n",
        cfg_path.display()
    );
    assert_eq!(out, expected);

    let (res, out_redacted) = run_cmd(
        Command::Explain {
            key: "demo.token",
            show_sensitive: false,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap(), ExitCode::OK);
    assert!(out_redacted.contains("demo.token = <redacted>"));
    assert!(!out_redacted.contains("cli-test-marker"));
    assert!(out_redacted.contains("default <redacted>"));

    let (res, out_shown) = run_cmd(
        Command::Explain {
            key: "demo.token",
            show_sensitive: true,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap(), ExitCode::OK);
    assert!(out_shown.contains("secret-service://ouro/cli-test-marker"));
    assert!(out_shown.contains("default <redacted>"));
}

#[test]
fn list_prefix_changed_and_redaction() {
    let (_tmp, dirs) = setup_dirs();
    let cfg_path = dirs.config_dir.as_ref().unwrap().join("config.toml");
    fs::write(
        &cfg_path,
        "[demo]\nversion = 2\nmax_fps = 90\ntoken = \"bitwarden://vault/list-secret-marker\"\n",
    )
    .unwrap();
    let reg = demo_registry();

    let (res, out) = run_cmd(
        Command::List {
            prefix: Some("demo"),
            changed: true,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap(), ExitCode::OK);
    assert!(out.contains("demo.max_fps = 90 (user)"));
    assert!(out.contains("demo.token = <redacted> (user)"));
    assert!(!out.contains("list-secret-marker"));
    assert!(!out.contains("demo.label"));
}

#[test]
fn validate_user_strict_and_system_untrusted_exit_6() {
    let (tmp, dirs) = setup_dirs();
    let cfg_path = dirs.config_dir.as_ref().unwrap().join("config.toml");
    let reg = demo_registry();

    fs::write(&cfg_path, "[demo]\nversion = 2\nmax_fps = 120\n").unwrap();
    let (res, _) = run_cmd(
        Command::Validate {
            strict: true,
            trust: Trust::User,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap(), ExitCode::OK);

    fs::write(
        &cfg_path,
        "[demo]\nversion = 2\nmax_fps = 120\nunknown_field = 1\n",
    )
    .unwrap();
    let (res, _) = run_cmd(
        Command::Validate {
            strict: false,
            trust: Trust::User,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap(), ExitCode::OK);
    let (res, out) = run_cmd(
        Command::Validate {
            strict: true,
            trust: Trust::User,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap(), ExitCode::VALIDATION);
    assert!(
        out.contains(r#"unknown key demo."<redacted>""#),
        "got: {out}"
    );

    fs::write(&cfg_path, "[demo]\nmax_fps = [\n").unwrap();
    let (res, _) = run_cmd(
        Command::Validate {
            strict: false,
            trust: Trust::User,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap(), ExitCode::VALIDATION);

    // System trust with missing required files -> exit 6 (UNTRUSTED).
    let sys_root_dir = tmp.path().join("sysroot");
    fs::create_dir_all(&sys_root_dir).unwrap();
    let sys_root = SystemRoot::fixture(&RealFs, &sys_root_dir, 0).unwrap();
    let mut input = Cursor::new(b"" as &[u8]);
    let mut ctx =
        RunContext::new(app_name!("demo"), dirs.clone(), &mut input).with_system_root(sys_root);
    let mut out = Vec::new();
    let res = run_with(
        Command::Validate {
            strict: false,
            trust: Trust::System,
        },
        &reg,
        &mut ctx,
        &mut out,
    );
    assert_eq!(res.unwrap_err().exit_code(), ExitCode::UNTRUSTED);
}

#[test]
fn symlink_refusal_exit_3_and_newer_version_exit_5() {
    let (tmp, dirs) = setup_dirs();
    let cfg_path = dirs.config_dir.as_ref().unwrap().join("config.toml");
    let target = tmp.path().join("dotfiles-target.toml");
    fs::write(&target, "[demo]\nversion = 2\nmax_fps = 60\n").unwrap();
    symlink(&target, &cfg_path).unwrap();
    let reg = demo_registry();

    let (res, _) = run_cmd(
        Command::Set {
            key: "demo.max_fps",
            value: "120",
            layer: WritableLayer::User,
            dry_run: false,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap_err().exit_code(), ExitCode::IO);

    fs::remove_file(&cfg_path).unwrap();
    fs::write(&cfg_path, "[demo]\nversion = 99\nmax_fps = 120\n").unwrap();

    let (res, _) = run_cmd(
        Command::Set {
            key: "demo.max_fps",
            value: "60",
            layer: WritableLayer::User,
            dry_run: false,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap_err().exit_code(), ExitCode::NEWER_VERSION);

    let (res, _) = run_cmd(Command::Migrate { write: true }, &reg, &dirs, "");
    assert_eq!(res.unwrap_err().exit_code(), ExitCode::NEWER_VERSION);

    let (res, _) = run_cmd(
        Command::Repair {
            layer: WritableLayer::User,
            yes: true,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap_err().exit_code(), ExitCode::NEWER_VERSION);
}

#[test]
fn repair_declines_without_yes_and_repairs_with_backup_on_yes() {
    let (_tmp, dirs) = setup_dirs();
    let cfg_dir = dirs.config_dir.as_ref().unwrap();
    let cfg_path = cfg_dir.join("config.toml");
    let broken = "[demo]\nversion = 2\nmax_fps = \"not-a-number\"\nlabel = \"kept\"\n";
    fs::write(&cfg_path, broken).unwrap();
    let reg = demo_registry();

    let (res, out) = run_cmd(
        Command::Repair {
            layer: WritableLayer::User,
            yes: false,
        },
        &reg,
        &dirs,
        "n\n",
    );
    assert_eq!(res.unwrap(), ExitCode::OK);
    assert!(out.contains("declined"));
    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), broken);

    let (res, out) = run_cmd(
        Command::Repair {
            layer: WritableLayer::User,
            yes: true,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap(), ExitCode::OK);
    assert!(out.contains("repaired"));

    let backups: Vec<_> = fs::read_dir(cfg_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("config.toml.bak-")
        })
        .collect();
    assert_eq!(backups.len(), 1);
    assert_eq!(fs::read_to_string(backups[0].path()).unwrap(), broken);

    let repaired = fs::read_to_string(&cfg_path).unwrap();
    assert!(repaired.contains("label = \"kept\""));
    assert!(repaired.contains("# ouro: invalid"));

    let (res, _) = run_cmd(
        Command::Validate {
            strict: false,
            trust: Trust::User,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap(), ExitCode::OK);
}

#[test]
fn migrate_preview_and_write_with_backup() {
    let (_tmp, dirs) = setup_dirs();
    let cfg_dir = dirs.config_dir.as_ref().unwrap();
    let cfg_path = cfg_dir.join("config.toml");
    let v1 = "[demo]\nversion = 1\nold_label = \"migrated-val\"\nmax_fps = 120\n";
    fs::write(&cfg_path, v1).unwrap();
    let reg = demo_registry();

    let (res, out) = run_cmd(Command::Migrate { write: false }, &reg, &dirs, "");
    assert_eq!(res.unwrap(), ExitCode::OK);
    assert!(out.contains("demo"));
    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), v1);

    let (res, _) = run_cmd(Command::Migrate { write: true }, &reg, &dirs, "");
    assert_eq!(res.unwrap(), ExitCode::OK);

    let backups: Vec<_> = fs::read_dir(cfg_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("config.toml.bak-")
        })
        .collect();
    assert_eq!(backups.len(), 1);
    assert_eq!(fs::read_to_string(backups[0].path()).unwrap(), v1);

    let upgraded = fs::read_to_string(&cfg_path).unwrap();
    assert!(upgraded.contains("version = 2"));
    assert!(upgraded.contains("label = \"migrated-val\""));
    assert!(!upgraded.contains("old_label"));
}

#[test]
fn edit_with_fake_editor_checks_0600_and_validates_before_replace() {
    let (tmp, dirs) = setup_dirs();
    let cfg_path = dirs.config_dir.as_ref().unwrap().join("config.toml");
    let orig = "[demo]\nversion = 2\nmax_fps = 60\n";
    fs::write(&cfg_path, orig).unwrap();
    let reg = demo_registry();

    let bad_editor = tmp.path().join("bad-editor.sh");
    fs::write(
        &bad_editor,
        "#!/bin/sh\nset -e\nmode=$(stat -c '%a' \"$1\")\n[ \"$mode\" = \"600\" ]\nprintf '[demo]\\nversion = 2\\nmax_fps = 12\\n' > \"$1\"\n",
    )
    .unwrap();
    fs::set_permissions(&bad_editor, fs::Permissions::from_mode(0o700)).unwrap();

    let mut input = Cursor::new(b"" as &[u8]);
    let mut ctx =
        RunContext::new(app_name!("demo"), dirs.clone(), &mut input).with_editor(&bad_editor);
    let mut out = Vec::new();
    let res = run_with(
        Command::Edit {
            layer: WritableLayer::User,
        },
        &reg,
        &mut ctx,
        &mut out,
    );
    assert_eq!(res.unwrap_err().exit_code(), ExitCode::VALIDATION);
    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), orig);

    let good_editor = tmp.path().join("good-editor.sh");
    fs::write(
        &good_editor,
        "#!/bin/sh\nset -e\nmode=$(stat -c '%a' \"$1\")\n[ \"$mode\" = \"600\" ]\nprintf '[demo]\\nversion = 2\\nmax_fps = 144\\n' > \"$1\"\n",
    )
    .unwrap();
    fs::set_permissions(&good_editor, fs::Permissions::from_mode(0o700)).unwrap();

    let mut input = Cursor::new(b"" as &[u8]);
    let mut ctx =
        RunContext::new(app_name!("demo"), dirs.clone(), &mut input).with_editor(&good_editor);
    let mut out = Vec::new();
    let res = run_with(
        Command::Edit {
            layer: WritableLayer::User,
        },
        &reg,
        &mut ctx,
        &mut out,
    );
    assert_eq!(res.unwrap(), ExitCode::OK);
    assert!(
        fs::read_to_string(&cfg_path)
            .unwrap()
            .contains("max_fps = 144")
    );

    // Concurrent edit during editor session -> exit 4 (CONFLICT).
    let race_editor = tmp.path().join("race-editor.sh");
    fs::write(
        &race_editor,
        format!(
            "#!/bin/sh\nset -e\nprintf '[demo]\\nversion = 2\\nmax_fps = 240\\n' > '{}'\nprintf '[demo]\\nversion = 2\\nmax_fps = 300\\n' > \"$1\"\n",
            cfg_path.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&race_editor, fs::Permissions::from_mode(0o700)).unwrap();

    let mut input = Cursor::new(b"" as &[u8]);
    let mut ctx =
        RunContext::new(app_name!("demo"), dirs.clone(), &mut input).with_editor(&race_editor);
    let mut out = Vec::new();
    let res = run_with(
        Command::Edit {
            layer: WritableLayer::User,
        },
        &reg,
        &mut ctx,
        &mut out,
    );
    assert_eq!(res.unwrap_err().exit_code(), ExitCode::CONFLICT);
    assert!(
        fs::read_to_string(&cfg_path)
            .unwrap()
            .contains("max_fps = 240")
    );
}

#[test]
fn reload_paths_exit_codes_and_error_redaction() {
    let (_tmp, dirs) = setup_dirs();
    let reg = demo_registry();

    let (res, out) = run_cmd(Command::Reload, &reg, &dirs, "");
    assert_eq!(res.unwrap(), ExitCode::OK);
    assert!(out.contains("reloaded"));

    let (res, out_user) = run_cmd(Command::Paths { trust: Trust::User }, &reg, &dirs, "");
    assert_eq!(res.unwrap(), ExitCode::OK);
    assert!(out_user.contains("config.toml"));
    assert!(out_user.contains("runtime.toml"));

    let (res, out_sys) = run_cmd(
        Command::Paths {
            trust: Trust::System,
        },
        &reg,
        &dirs,
        "",
    );
    assert_eq!(res.unwrap(), ExitCode::OK);
    assert!(out_sys.contains("system.toml"));
    assert!(out_sys.contains("demo.toml"));

    assert_eq!(ExitCode::OK.code(), 0);
    assert_eq!(ExitCode::VALIDATION.code(), 1);
    assert_eq!(ExitCode::USAGE.code(), 2);
    assert_eq!(ExitCode::IO.code(), 3);
    assert_eq!(ExitCode::CONFLICT.code(), 4);
    assert_eq!(ExitCode::NEWER_VERSION.code(), 5);
    assert_eq!(ExitCode::UNTRUSTED.code(), 6);
    assert_eq!(ExitCode::TEMPFAIL.code(), 75);
    assert_eq!(CliError::ServiceUnavailable.exit_code(), ExitCode::TEMPFAIL);

    let uri_err = CliError::Usage("secret-service://ouro/redaction-marker".into());
    assert!(!format!("{uri_err}").contains("redaction-marker"));
    assert!(!format!("{uri_err:?}").contains("redaction-marker"));

    let mut input = Cursor::new(b"" as &[u8]);
    let mut ctx = RunContext::new(app_name!("demo"), dirs.clone(), &mut input).with_editor("");
    let mut out = Vec::new();
    let res = run_with(
        Command::Edit {
            layer: WritableLayer::User,
        },
        &reg,
        &mut ctx,
        &mut out,
    );
    assert_eq!(res.unwrap_err().exit_code(), ExitCode::USAGE);

    let mut input = Cursor::new(b"" as &[u8]);
    let mut ctx = RunContext::new(app_name!("demo"), dirs, &mut input).with_editor("/bin/false");
    let mut out = Vec::new();
    let res = run_with(
        Command::Edit {
            layer: WritableLayer::User,
        },
        &reg,
        &mut ctx,
        &mut out,
    );
    assert_eq!(res.unwrap_err().exit_code(), ExitCode::IO);
}
