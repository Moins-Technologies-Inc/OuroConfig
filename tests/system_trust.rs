//! System trust (R9, F4, E16; CORE-003 acceptance 10, 13): root-owned files only, one rule per
//! test, fail closed. The fixture root stands in for `/` with the test's own uid as the trusted
//! owner (production passes 0); hermetic, never the live `/etc/ouro`.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use std::ffi::CString;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use common::{RecFs, chmod, my_uid, tmp, write};
use ouro_config::fs::{FsOps, RealFs};
use ouro_config::{
    AppName, ConfigError, ConfigWarning, KeyPath, Layer, OpenOptions, Registry, Source, Store,
    SystemRoot, TrustRule, WritableLayer,
};

ouro_config::section! {
    /// Stand-in for the helper's `privileged` namespace.
    pub struct Privileged in "privileged" (version = 1) {
        /// a.
        a: String = String::from("default"), reload = hot;
        /// b.
        b: String = String::from("default"), reload = hot;
        /// A bounded number.
        n: u16 = 5, range = 1..=10, reload = hot;
    }
}

ouro_config::section! {
    /// Stand-in for the PAM module's namespace.
    pub struct PamSelector in "pam_selector" (version = 1) {
        /// Method.
        method: String = String::from("password"), reload = hot;
    }
}

const PRIV: AppName = ouro_config::app_name!("privileged");
const PAM: AppName = ouro_config::app_name!("pam_selector");

/// A fixture tree: `etc/ouro/{system,privileged,pam_selector}.toml`, dirs 0755, files 0644.
fn fixture() -> tempfile::TempDir {
    let t = tmp();
    write(
        &t.path().join("etc/ouro/system.toml"),
        "[privileged]\na = \"system\"\nb = \"system\"\n",
    );
    write(
        &t.path().join("etc/ouro/privileged.toml"),
        "[privileged]\nb = \"app\"\n",
    );
    write(
        &t.path().join("etc/ouro/pam_selector.toml"),
        "[pam_selector]\nmethod = \"fido\"\n",
    );
    for dir in ["etc", "etc/ouro"] {
        chmod(&t.path().join(dir), 0o755);
    }
    for file in ["system.toml", "privileged.toml", "pam_selector.toml"] {
        chmod(&t.path().join("etc/ouro").join(file), 0o644);
    }
    chmod(t.path(), 0o755);
    t
}

fn registry() -> Registry {
    Registry::builder()
        .with::<Privileged>()
        .with::<PamSelector>()
        .build()
        .unwrap()
}

fn open_as<F: FsOps>(
    fs: &F,
    root: &Path,
    app: AppName,
    hostname: Option<&str>,
) -> Result<(Store, Vec<ConfigWarning>), ConfigError> {
    let sys = SystemRoot::fixture(&RealFs, root, my_uid(root))
        .unwrap()
        .with_hostname(hostname);
    Store::open_with(fs, &OpenOptions::system(app, sys), &registry())
}

fn open(root: &Path) -> Result<(Store, Vec<ConfigWarning>), ConfigError> {
    open_as(&RealFs, root, PRIV, None)
}

fn untrusted(result: Result<(Store, Vec<ConfigWarning>), ConfigError>) -> (PathBuf, TrustRule) {
    match result {
        Err(ConfigError::Untrusted { path, rule, .. }) => (path, rule),
        Err(other) => panic!("expected Untrusted, got {other:?}"),
        Ok(_) => panic!("expected Untrusted, store opened"),
    }
}

#[test]
fn reads_system_toml_then_the_app_file() {
    let t = fixture();
    let (store, warnings) = open(t.path()).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    let p = store.get::<Privileged>().unwrap();
    assert_eq!((p.a().as_str(), p.b().as_str()), ("system", "app"));
    let winner = store
        .explain(&KeyPath::parse("privileged.b").unwrap())
        .unwrap()
        .winner
        .unwrap();
    assert_eq!(winner.layer, Layer::System);
    assert_eq!(
        winner.source,
        Source::File(PathBuf::from("/etc/ouro/privileged.toml"))
    );
    assert_eq!(store.trust(), ouro_config::Trust::System);
}

#[test]
fn pam_selector_reads_its_own_pair_of_files() {
    let t = fixture();
    let (store, _) = open_as(&RealFs, t.path(), PAM, None).unwrap();
    assert_eq!(store.get::<PamSelector>().unwrap().method(), "fido");
    assert_eq!(store.get::<Privileged>().unwrap().b(), "system");
}

#[test]
fn a_missing_system_toml_fails_closed() {
    let t = fixture();
    std::fs::remove_file(t.path().join("etc/ouro/system.toml")).unwrap();
    assert_eq!(
        untrusted(open(t.path())),
        (PathBuf::from("/etc/ouro/system.toml"), TrustRule::Missing)
    );
}

#[test]
fn a_missing_app_file_fails_closed_for_each_app() {
    for (app, file) in [(PRIV, "privileged.toml"), (PAM, "pam_selector.toml")] {
        let t = fixture();
        std::fs::remove_file(t.path().join("etc/ouro").join(file)).unwrap();
        let (path, rule) = untrusted(open_as(&RealFs, t.path(), app, None));
        assert_eq!(path, Path::new("/etc/ouro").join(file));
        assert_eq!(rule, TrustRule::Missing);
    }
}

#[test]
fn a_missing_etc_ouro_directory_fails_closed() {
    let t = tmp();
    assert_eq!(untrusted(open(t.path())).1, TrustRule::Missing);
}

#[test]
fn a_file_owned_by_another_uid_is_untrusted() {
    let t = fixture();
    let fs = RecFs::default();
    *fs.fake_owner.borrow_mut() = Some((
        CString::new("privileged.toml").unwrap(),
        my_uid(t.path()) + 1,
    ));
    let (path, rule) = untrusted(open_as(&fs, t.path(), PRIV, None));
    assert_eq!(path, PathBuf::from("/etc/ouro/privileged.toml"));
    assert!(matches!(rule, TrustRule::NonRootOwner { .. }), "{rule:?}");
}

#[test]
fn a_parent_directory_owned_by_another_uid_is_untrusted() {
    let t = fixture();
    let fs = RecFs::default();
    *fs.fake_owner.borrow_mut() = Some((CString::new("ouro").unwrap(), my_uid(t.path()) + 1));
    let (path, rule) = untrusted(open_as(&fs, t.path(), PRIV, None));
    assert_eq!(path, PathBuf::from("/etc/ouro"));
    assert!(matches!(rule, TrustRule::NonRootOwner { .. }), "{rule:?}");
}

#[test]
fn a_root_owned_by_another_uid_is_untrusted() {
    let t = fixture();
    let sys = SystemRoot::fixture(&RealFs, t.path(), my_uid(t.path()) + 1).unwrap();
    let (path, rule) = untrusted(Store::open(&OpenOptions::system(PRIV, sys), &registry()));
    assert_eq!(path, PathBuf::from("/"));
    assert!(matches!(rule, TrustRule::NonRootOwner { .. }), "{rule:?}");
}

#[test]
fn a_group_writable_file_is_untrusted() {
    let t = fixture();
    chmod(&t.path().join("etc/ouro/privileged.toml"), 0o664);
    assert!(matches!(
        untrusted(open(t.path())).1,
        TrustRule::GroupWritable { .. }
    ));
}

#[test]
fn a_world_writable_file_is_untrusted() {
    let t = fixture();
    chmod(&t.path().join("etc/ouro/system.toml"), 0o646);
    let (path, rule) = untrusted(open(t.path()));
    assert_eq!(path, PathBuf::from("/etc/ouro/system.toml"));
    assert!(matches!(rule, TrustRule::WorldWritable { .. }), "{rule:?}");
}

#[test]
fn a_world_writable_parent_is_untrusted() {
    let t = fixture();
    chmod(&t.path().join("etc/ouro"), 0o757);
    let (path, rule) = untrusted(open(t.path()));
    assert_eq!(path, PathBuf::from("/etc/ouro"));
    assert!(matches!(rule, TrustRule::WorldWritable { .. }), "{rule:?}");
}

#[test]
fn a_group_writable_parent_is_untrusted() {
    let t = fixture();
    chmod(&t.path().join("etc"), 0o775);
    let (path, rule) = untrusted(open(t.path()));
    assert_eq!(path, PathBuf::from("/etc"));
    assert!(matches!(rule, TrustRule::GroupWritable { .. }), "{rule:?}");
}

#[test]
fn a_symlinked_file_is_untrusted() {
    let t = fixture();
    let file = t.path().join("etc/ouro/privileged.toml");
    std::fs::rename(&file, t.path().join("etc/ouro/real.toml")).unwrap();
    symlink("real.toml", &file).unwrap();
    assert_eq!(untrusted(open(t.path())).1, TrustRule::SymlinkOrMagicLink);
}

#[test]
fn a_symlinked_parent_is_untrusted() {
    let t = fixture();
    std::fs::rename(t.path().join("etc/ouro"), t.path().join("etc/real")).unwrap();
    symlink("real", t.path().join("etc/ouro")).unwrap();
    let (path, rule) = untrusted(open(t.path()));
    assert_eq!(path, PathBuf::from("/etc/ouro"));
    assert_eq!(rule, TrustRule::SymlinkOrMagicLink);
}

#[test]
fn a_non_regular_file_is_untrusted() {
    let t = fixture();
    let file = t.path().join("etc/ouro/privileged.toml");
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    chmod(&file, 0o755);
    assert_eq!(untrusted(open(t.path())).1, TrustRule::NotRegularFile);
}

#[test]
fn a_file_over_one_mib_is_untrusted() {
    let t = fixture();
    let mut big = String::from("[privileged]\na = \"x\"\n");
    big.push_str(&"#".repeat(1024 * 1024));
    std::fs::write(t.path().join("etc/ouro/privileged.toml"), big).unwrap();
    assert!(matches!(
        untrusted(open(t.path())).1,
        TrustRule::ExceedsSizeCap { .. }
    ));
}

#[test]
fn a_syntax_error_fails_closed() {
    let t = fixture();
    std::fs::write(t.path().join("etc/ouro/privileged.toml"), "[privileged\n").unwrap();
    let err = open(t.path()).err().unwrap();
    assert!(matches!(err, ConfigError::Parse { .. }), "{err:?}");
}

#[test]
fn a_wrong_type_fails_closed() {
    let t = fixture();
    std::fs::write(
        t.path().join("etc/ouro/privileged.toml"),
        "[privileged]\na = 1\n",
    )
    .unwrap();
    match open(t.path()).err().unwrap() {
        ConfigError::Deserialize { key, location, .. } => {
            assert_eq!(key.to_string(), "privileged.a");
            assert_eq!(location.layer, Layer::System);
            assert_eq!((location.line, location.col), (Some(2), Some(1)));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_invalid_value_fails_closed() {
    let t = fixture();
    std::fs::write(
        t.path().join("etc/ouro/privileged.toml"),
        "[privileged]\nn = 50\n",
    )
    .unwrap();
    let err = open(t.path()).err().unwrap();
    assert!(matches!(err, ConfigError::Validation { .. }), "{err:?}");
}

#[test]
fn an_unknown_key_warns_without_strict_and_fails_closed_with_strict() {
    let t = fixture();
    std::fs::write(
        t.path().join("etc/ouro/privileged.toml"),
        "[privileged]\nzz = 1\n",
    )
    .unwrap();
    let (_, warnings) = open(t.path()).unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| matches!(w, ConfigWarning::UnknownKey { .. })),
        "{warnings:?}"
    );
    std::fs::write(
        t.path().join("etc/ouro/system.toml"),
        "[config]\nstrict = true\n",
    )
    .unwrap();
    let err = open(t.path()).err().unwrap();
    assert!(
        matches!(err, ConfigError::StrictUnknownKey { .. }),
        "{err:?}"
    );
}

#[test]
fn the_host_layer_is_read_below_the_system_files() {
    let t = fixture();
    write(
        &t.path().join("etc/ouro/hosts/box1.toml"),
        "[privileged]\na = \"host\"\nb = \"host\"\nn = 7\n",
    );
    chmod(&t.path().join("etc/ouro/hosts"), 0o755);
    chmod(&t.path().join("etc/ouro/hosts/box1.toml"), 0o644);
    let (store, warnings) = open_as(&RealFs, t.path(), PRIV, Some("box1")).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    let p = store.get::<Privileged>().unwrap();
    assert_eq!(
        (p.a().as_str(), p.b().as_str(), *p.n()),
        ("system", "app", 7)
    );
}

#[test]
fn an_uppercase_hostname_reads_the_lowercase_host_file() {
    let t = fixture();
    write(
        &t.path().join("etc/ouro/hosts/box1.toml"),
        "[privileged]\nn = 7\n",
    );
    chmod(&t.path().join("etc/ouro/hosts"), 0o755);
    chmod(&t.path().join("etc/ouro/hosts/box1.toml"), 0o644);
    let (store, warnings) = open_as(&RealFs, t.path(), PRIV, Some("BOX1")).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(*store.get::<Privileged>().unwrap().n(), 7);
    let winner = store
        .explain(&KeyPath::parse("privileged.n").unwrap())
        .unwrap()
        .winner
        .unwrap();
    assert_eq!(
        winner.source,
        Source::File(PathBuf::from("/etc/ouro/hosts/box1.toml"))
    );
}

/// The lowercase `uname` node name, as the host layer uses it.
fn uname_host() -> String {
    rustix::system::uname()
        .nodename()
        .to_str()
        .unwrap()
        .to_ascii_lowercase()
}

#[test]
fn an_unsafe_hostname_skips_the_host_layer_with_a_warning() {
    for bad in ["../x", "a/b"] {
        let t = fixture();
        let (store, warnings) = open_as(&RealFs, t.path(), PRIV, Some(bad)).unwrap();
        assert_eq!(
            warnings,
            [ConfigWarning::UnsafeHostname {
                raw: bad.to_owned()
            }]
        );
        assert_eq!(*store.get::<Privileged>().unwrap().n(), 5);
    }
}

#[test]
fn an_untrusted_host_file_fails_closed() {
    let t = fixture();
    write(
        &t.path().join("etc/ouro/hosts/box1.toml"),
        "[privileged]\nn = 7\n",
    );
    chmod(&t.path().join("etc/ouro/hosts"), 0o755);
    chmod(&t.path().join("etc/ouro/hosts/box1.toml"), 0o666);
    let (path, rule) = untrusted(open_as(&RealFs, t.path(), PRIV, Some("box1")));
    assert_eq!(path, PathBuf::from("/etc/ouro/hosts/box1.toml"));
    assert!(matches!(rule, TrustRule::GroupWritable { .. }), "{rule:?}");
}

#[test]
fn a_preset_is_read_from_usr_share_ouro() {
    let t = fixture();
    write(
        &t.path().join("usr/share/ouro/presets/moinstech.toml"),
        "[privileged]\nn = 3\n",
    );
    for dir in [
        "usr",
        "usr/share",
        "usr/share/ouro",
        "usr/share/ouro/presets",
    ] {
        chmod(&t.path().join(dir), 0o755);
    }
    chmod(
        &t.path().join("usr/share/ouro/presets/moinstech.toml"),
        0o644,
    );
    let (store, _) = open(t.path()).unwrap();
    assert_eq!(*store.get::<Privileged>().unwrap().n(), 3);
    let winner = store
        .explain(&KeyPath::parse("privileged.n").unwrap())
        .unwrap()
        .winner
        .unwrap();
    assert_eq!(winner.layer, Layer::Preset);
}

#[test]
fn system_trust_is_never_repaired() {
    let t = fixture();
    let (store, _) = open(t.path()).unwrap();
    let err = store.repair(WritableLayer::User, |_| true).unwrap_err();
    assert!(matches!(err, ConfigError::ReadOnlyTrust { .. }), "{err:?}");
}

/// Runs only inside the child started by `env_home_and_xdg_are_ignored`.
#[test]
#[ignore = "child process of env_home_and_xdg_are_ignored"]
fn child_system_trust_ignores_the_environment() {
    let Some(root) = std::env::var_os("OURO_TEST_FIXTURE") else {
        return;
    };
    let root = Path::new(&root);
    let sys = SystemRoot::fixture(&RealFs, root, my_uid(root))
        .unwrap()
        .with_uname_hostname();
    let (store, warnings) =
        Store::open_with(&RealFs, &OpenOptions::system(PRIV, sys), &registry()).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    let p = store.get::<Privileged>().unwrap();
    // `n = 7` comes from the host file of the `uname` node name; `OURO_HOST`'s file says 8.
    assert_eq!(
        (p.a().as_str(), p.b().as_str(), *p.n()),
        ("system", "app", 7)
    );
}

#[test]
fn env_home_and_xdg_are_ignored() {
    let t = fixture();
    let host = uname_host();
    assert_ne!(
        host, "box1",
        "the test needs OURO_HOST to differ from the node name"
    );
    for (name, n) in [(host.as_str(), 7), ("box1", 8)] {
        let file = t.path().join(format!("etc/ouro/hosts/{name}.toml"));
        write(&file, &format!("[privileged]\nn = {n}\n"));
        chmod(&file, 0o644);
    }
    chmod(&t.path().join("etc/ouro/hosts"), 0o755);
    let home = t.path().join("home");
    write(
        &home.join(".config/ouro/config.toml"),
        "[privileged]\na = \"user\"\nn = 9\n",
    );
    write(
        &home.join(".config/ouro/hosts/box1.toml"),
        "[privileged]\nn = 8\n",
    );
    write(
        &t.path().join("run/ouro/runtime.toml"),
        "[privileged]\nb = \"runtime\"\n",
    );
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "child_system_trust_ignores_the_environment",
            "--exact",
            "--ignored",
            "--test-threads=1",
        ])
        .env("OURO_TEST_FIXTURE", t.path())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_RUNTIME_DIR", t.path().join("run"))
        .env("OURO_HOST", "box1")
        .env("OURO_CONFIG__PRIVILEGED__A", "\"env\"")
        .env("OURO_CONFIG_DIR", home.join(".config/ouro"))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "child failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("1 passed"), "{stdout}");
}
