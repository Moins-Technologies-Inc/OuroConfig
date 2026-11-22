//! `ConfigDirs::from_env` (review m5): relative XDG values are ignored, `OURO_CONFIG_DIR`
//! replaces the config directory, `OURO_HOST` is lowercased, and only `OURO_CONFIG__*`
//! variables are captured. Each case runs in a child process with a controlled environment,
//! so the test process's own environment is never read or changed.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

use std::path::{Path, PathBuf};
use std::process::Command;

use ouro_config::ConfigDirs;

/// Run the ignored child test `name` with exactly `vars` as its environment.
fn run_child(name: &str, vars: &[(&str, &str)]) {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([name, "--exact", "--ignored", "--test-threads=1"])
        .env_clear()
        .env("OURO_TEST_CHILD", "1");
    for (key, value) in vars {
        command.env(key, value);
    }
    let out = command.output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "child {name} failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("1 passed"), "{stdout}");
}

/// `from_env`, only inside a child started by [`run_child`].
fn child_dirs() -> Option<ConfigDirs> {
    std::env::var_os("OURO_TEST_CHILD").map(|_| ConfigDirs::from_env())
}

#[test]
#[ignore = "child process of xdg_values_and_overrides_are_captured"]
fn child_xdg_values_and_overrides() {
    let Some(dirs) = child_dirs() else { return };
    assert_eq!(
        dirs.config_dir.as_deref(),
        Some(Path::new("/xdg/config/ouro"))
    );
    assert_eq!(
        dirs.runtime_dir.as_deref(),
        Some(Path::new("/run/user/1/ouro"))
    );
    assert_eq!(dirs.hostname.as_deref(), Some("box1"));
    assert_eq!(
        dirs.env,
        [
            ("OURO_CONFIG__A__B".to_owned(), "1".to_owned()),
            ("OURO_CONFIG__Z__Y".to_owned(), "2".to_owned()),
        ]
    );
    assert_eq!(dirs.share_dir, PathBuf::from("/usr/share/ouro"));
    assert_eq!(dirs.etc_dir, PathBuf::from("/etc/ouro"));
    assert!(dirs.overrides.is_empty());
}

#[test]
fn xdg_values_and_overrides_are_captured() {
    run_child(
        "child_xdg_values_and_overrides",
        &[
            ("HOME", "/unused-home"),
            ("XDG_CONFIG_HOME", "/xdg/config"),
            ("XDG_RUNTIME_DIR", "/run/user/1"),
            ("OURO_HOST", "BOX1"),
            ("OURO_CONFIG__Z__Y", "2"),
            ("OURO_CONFIG__A__B", "1"),
            ("OURO_OTHER", "ignored"),
        ],
    );
}

#[test]
#[ignore = "child process of relative_xdg_values_are_ignored"]
fn child_relative_xdg_values() {
    let Some(dirs) = child_dirs() else { return };
    assert_eq!(
        dirs.config_dir.as_deref(),
        Some(Path::new("/h/.config/ouro"))
    );
    assert_eq!(dirs.runtime_dir, None);
    assert!(dirs.env.is_empty());
}

#[test]
fn relative_xdg_values_are_ignored() {
    run_child(
        "child_relative_xdg_values",
        &[
            ("HOME", "/h"),
            ("XDG_CONFIG_HOME", "relative/config"),
            ("XDG_RUNTIME_DIR", "relative/run"),
        ],
    );
}

#[test]
#[ignore = "child process of ouro_config_dir_replaces_the_config_directory"]
fn child_ouro_config_dir() {
    let Some(dirs) = child_dirs() else { return };
    assert_eq!(dirs.config_dir.as_deref(), Some(Path::new("/fixture/ouro")));
}

#[test]
fn ouro_config_dir_replaces_the_config_directory() {
    run_child(
        "child_ouro_config_dir",
        &[
            ("HOME", "/h"),
            ("XDG_CONFIG_HOME", "/xdg"),
            ("OURO_CONFIG_DIR", "/fixture/ouro"),
        ],
    );
}

#[test]
#[ignore = "child process of without_home_there_is_no_config_directory"]
fn child_without_home() {
    let Some(dirs) = child_dirs() else { return };
    assert_eq!(dirs.config_dir, None);
    assert_eq!(dirs.runtime_dir, None);
    let expected = rustix::system::uname()
        .nodename()
        .to_str()
        .ok()
        .map(str::to_ascii_lowercase);
    assert_eq!(
        dirs.hostname, expected,
        "without OURO_HOST: lowercase uname"
    );
}

#[test]
fn without_home_there_is_no_config_directory() {
    run_child("child_without_home", &[("OURO_CONFIG_DIR", "relative")]);
}
