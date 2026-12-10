//! Slice 2b RED/GREEN tests: newer-than-binary namespace detection, `config.strict` exemption,
//! hostile `version` handling, and `Store::repair` refusal before confirmation.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use common::{tmp, write};
use ouro_config::{
    ConfigDirs, ConfigError, ConfigWarning, OpenOptions, Registry, Store, WritableLayer,
};

ouro_config::section! {
    /// Versioned section at v2.
    pub struct VerSec in "ver_sec" (version = 2) {
        /// Known key.
        known: u16 = 10, reload = hot;
    }
}

ouro_config::section! {
    /// Sibling section at v1.
    pub struct SibSec in "sib_sec" (version = 1) {
        /// Sibling key.
        flag: bool = false, reload = hot;
    }
}

#[test]
fn newer_version_reads_known_keys_exempts_strict_and_blocks_repair_before_confirm() {
    let t = tmp();
    write(
        &t.path().join("config/ouro/config.toml"),
        "[config]\nstrict = true\n[ver_sec]\nversion = 3\nknown = 42\nfuture_key = \"ok\"\n[sib_sec]\nversion = 1\nflag = true\n",
    );
    let reg = Registry::builder()
        .with::<VerSec>()
        .with::<SibSec>()
        .build()
        .unwrap();
    let opts = OpenOptions::user(ouro_config::app_name!("ver"), ConfigDirs::under(t.path()));
    let (store, warnings) = Store::open(&opts, &reg).unwrap();

    assert_eq!(*store.get::<VerSec>().unwrap().known(), 42);
    assert!(*store.get::<SibSec>().unwrap().flag());
    assert!(warnings.iter().any(|w| matches!(
        w,
        ConfigWarning::NewerVersion {
            namespace: "ver_sec",
            found: 3,
            supported: 2,
            ..
        }
    )));
    // `future_key` in newer-than-binary `ver_sec` must NOT be rejected by `config.strict`.
    assert!(
        !warnings
            .iter()
            .any(|w| matches!(w, ConfigWarning::Broken { .. }))
    );

    // `Store::repair` must return `ConfigError::NewerVersion` BEFORE invoking `confirm`.
    let mut confirm_called = false;
    let err = store
        .repair(WritableLayer::User, |_| {
            confirm_called = true;
            true
        })
        .unwrap_err();
    assert!(
        !confirm_called,
        "confirm must not be invoked on NewerVersion"
    );
    assert!(matches!(
        err,
        ConfigError::NewerVersion {
            ref namespace,
            found: 3,
            supported: 2,
        } if namespace == "ver_sec"
    ));
}

#[test]
fn env_version_override_is_ignored_with_warning() {
    let t = tmp();
    let mut dirs = ConfigDirs::under(t.path());
    dirs.env.push((
        String::from("OURO_CONFIG__VER_SEC__VERSION"),
        String::from("99"),
    ));
    let reg = Registry::builder().with::<VerSec>().build().unwrap();
    let opts = OpenOptions::user(ouro_config::app_name!("ver"), dirs);
    let (_store, warnings) = Store::open(&opts, &reg).unwrap();
    assert!(warnings.iter().any(|w| matches!(
        w,
        ConfigWarning::IgnoredOverride { name, .. } if name == "OURO_CONFIG__VER_SEC__VERSION"
    )));
    assert!(
        !warnings
            .iter()
            .any(|w| matches!(w, ConfigWarning::NewerVersion { .. }))
    );
}

#[test]
fn strict_exemption_is_scoped_strictly_to_newer_layer_and_namespace() {
    let t = tmp();
    write(&t.path().join("config/ouro/presets/moinstech.toml"), "");
    write(
        &t.path().join("config/ouro/config.toml"),
        "[config]\nstrict = true\n[ver_sec]\nversion = 3\nfuture_ok = 1\n[sib_sec]\nversion = 1\nunknown_sib = 1\n",
    );
    let reg = Registry::builder()
        .with::<VerSec>()
        .with::<SibSec>()
        .build()
        .unwrap();
    let opts = OpenOptions::user(ouro_config::app_name!("ver"), ConfigDirs::under(t.path()));
    let (_store, warnings) = Store::open(&opts, &reg).unwrap();
    // Sibling namespace `sib_sec` is still strict-checked (D1B-F8 / N20).
    assert!(warnings.iter().any(|w| matches!(
        w,
        ConfigWarning::Broken {
            key: Some(k),
            ..
        } if k.to_string() == "sib_sec.unknown_sib"
    )));
    assert!(!warnings.iter().any(|w| matches!(
        w,
        ConfigWarning::Broken {
            key: Some(k),
            ..
        } if k.to_string() == "ver_sec.future_ok"
    )));
}

#[test]
fn hostile_version_matrix_warns_and_repairs_in_user_trust() {
    let cases = [
        "[ver_sec]\nversion = 0\nknown = 5\n",
        "[ver_sec]\nversion = -1\nknown = 5\n",
        "[ver_sec]\nversion = 4294967296\nknown = 5\n",
        "[ver_sec]\nversion = 1.5\nknown = 5\n",
        "[ver_sec]\nversion = \"2\"\nknown = 5\n",
        "[ver_sec]\nversion = true\nknown = 5\n",
        "[ver_sec]\nversion = 2026-01-01T00:00:00Z\nknown = 5\n",
        "[ver_sec]\nversion = [1]\nknown = 5\n",
        "[ver_sec]\nversion = { foo = 1 }\nknown = 5\n",
        "[ver_sec]\nversion.foo = 1\nknown = 5\n",
        "[ver_sec]\nknown = 5\n[ver_sec.version]\nfoo = 1\n",
        "[ver_sec]\nknown = 5\n[[ver_sec.version]]\nfoo = 1\n",
    ];
    let reg = Registry::builder().with::<VerSec>().build().unwrap();
    for raw in cases {
        let t = tmp();
        write(&t.path().join("config/ouro/presets/moinstech.toml"), "");
        write(&t.path().join("config/ouro/config.toml"), raw);
        let opts = OpenOptions::user(ouro_config::app_name!("hv"), ConfigDirs::under(t.path()));
        let (store, warnings) = Store::open(&opts, &reg).unwrap();
        // Namespace leaves dropped -> falls back to default 10.
        assert_eq!(*store.get::<VerSec>().unwrap().known(), 10, "case: {raw}");
        assert!(
            warnings
                .iter()
                .any(|w| matches!(w, ConfigWarning::Broken { .. })),
            "expected Broken warning for {raw}: {warnings:?}"
        );
        // Repair succeeds and comments out the hostile version cleanly.
        let outcome = store
            .repair(WritableLayer::User, |_| true)
            .unwrap_or_else(|e| panic!("case {raw:?}: {e:?}"));
        assert!(
            matches!(outcome, ouro_config::RepairOutcome::Repaired { .. }),
            "repair failed for {raw}: {outcome:?}"
        );
    }
}

#[test]
fn system_trust_checks_read_only_before_newer_version() {
    let t = tmp();
    write(
        &t.path().join("etc/ouro/system.toml"),
        "[ver_sec]\nversion = 9\nknown = 77\n",
    );
    write(&t.path().join("etc/ouro/app.toml"), "");
    let uid = rustix::process::getuid().as_raw();
    let root = ouro_config::SystemRoot::fixture(&ouro_config::fs::RealFs, t.path(), uid).unwrap();
    let opts = OpenOptions::system(ouro_config::app_name!("app"), root);
    let reg = Registry::builder().with::<VerSec>().build().unwrap();
    let (store, warnings) = Store::open(&opts, &reg).unwrap();
    assert_eq!(*store.get::<VerSec>().unwrap().known(), 77);
    assert!(warnings.iter().any(|w| matches!(
        w,
        ConfigWarning::NewerVersion {
            namespace: "ver_sec",
            found: 9,
            supported: 2,
            ..
        }
    )));
    // System trust checks ReadOnlyTrust BEFORE NewerVersion.
    let err = store.repair(WritableLayer::User, |_| true).unwrap_err();
    assert!(matches!(
        err,
        ConfigError::ReadOnlyTrust {
            trust: ouro_config::Trust::System
        }
    ));
}

#[test]
fn strict_exemption_does_not_leak_to_same_namespace_in_older_layer() {
    // User trust: Preset has `ver_sec` v2 (<= binary v2) with unknown key; User has `ver_sec` v3
    // (> binary v2) with unknown key and `config.strict = true`. Only the v3 layer is exempt.
    let t = tmp();
    write(
        &t.path().join("config/ouro/presets/moinstech.toml"),
        "[ver_sec]\nversion = 2\nold_layer_unknown = 1\n",
    );
    write(
        &t.path().join("config/ouro/config.toml"),
        "[config]\nstrict = true\n[ver_sec]\nversion = 3\nfuture_ok = 1\n",
    );
    let reg = Registry::builder().with::<VerSec>().build().unwrap();
    let opts = OpenOptions::user(ouro_config::app_name!("ver"), ConfigDirs::under(t.path()));
    let (_store, warnings) = Store::open(&opts, &reg).unwrap();
    assert!(
        warnings.iter().any(|w| matches!(
            w,
            ConfigWarning::Broken {
                layer: ouro_config::Layer::Preset,
                key: Some(k),
                ..
            } if k.to_string() == "ver_sec.old_layer_unknown"
        )),
        "expected Broken on older-layer unknown key: {warnings:?}"
    );
    assert!(!warnings.iter().any(|w| matches!(
        w,
        ConfigWarning::Broken {
            key: Some(k),
            ..
        } if k.to_string() == "ver_sec.future_ok"
    )));

    // System trust: same cross-layer scenario fails closed with StrictUnknownKey on the older layer.
    let ts = tmp();
    write(
        &ts.path().join("etc/ouro/system.toml"),
        "[ver_sec]\nversion = 2\nold_layer_unknown = 1\n",
    );
    write(
        &ts.path().join("etc/ouro/app.toml"),
        "[config]\nstrict = true\n[ver_sec]\nversion = 3\nfuture_ok = 1\n",
    );
    let uid = rustix::process::getuid().as_raw();
    let root = ouro_config::SystemRoot::fixture(&ouro_config::fs::RealFs, ts.path(), uid).unwrap();
    let err = Store::open(
        &OpenOptions::system(ouro_config::app_name!("app"), root),
        &reg,
    )
    .err()
    .unwrap();
    assert!(
        matches!(
            err,
            ConfigError::StrictUnknownKey { ref key, .. }
                if key.to_string() == "ver_sec.old_layer_unknown"
        ),
        "expected StrictUnknownKey on older layer, got {err:?}"
    );
}
