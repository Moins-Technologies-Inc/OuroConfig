//! A `check =` rule on a table-typed field (review M3): the failure is attributed to the
//! layer that contributed the table's entries. User trust warns and falls back to the lower
//! layer (D5/E16); System trust fails closed with a validation error naming that file.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;

use common::{chmod, my_uid, tmp, write};
use ouro_config::fs::RealFs;
use ouro_config::{
    ConfigDirs, ConfigError, ConfigWarning, FieldErrorKind, Layer, OpenOptions, Registry, Store,
    SystemRoot,
};

/// At most one entry.
fn at_most_one(map: &BTreeMap<String, u32>) -> Result<(), FieldErrorKind> {
    if map.len() <= 1 {
        Ok(())
    } else {
        Err(FieldErrorKind::Custom("at most one entry".to_owned()))
    }
}

ouro_config::section! {
    /// A section with a checked table field.
    pub struct Tc in "tc" (version = 1) {
        /// A table with at most one entry.
        m: BTreeMap<String, u32> = BTreeMap::new(), check = at_most_one, reload = hot;
        /// A plain value beside it.
        x: u32 = 1, reload = hot;
    }
}

fn registry() -> Registry {
    Registry::builder().with::<Tc>().build().unwrap()
}

#[test]
fn user_trust_warns_and_falls_back_to_the_lower_layer() {
    let t = tmp();
    let mut dirs = ConfigDirs::under(t.path());
    dirs.hostname = Some("box1".to_owned());
    write(
        &t.path().join("config/ouro/hosts/box1.toml"),
        "[tc.m]\na = 1\n",
    );
    write(
        &t.path().join("config/ouro/config.toml"),
        "[tc]\nx = 2\n[tc.m]\na = 1\nb = 2\n",
    );
    let opts = OpenOptions::user(ouro_config::app_name!("test"), dirs);
    let (store, warnings) = Store::open(&opts, &registry()).unwrap();
    let tc = store.get::<Tc>().unwrap();
    assert_eq!(
        tc.m()
            .iter()
            .map(|(k, v)| (k.as_str(), *v))
            .collect::<Vec<_>>(),
        [("a", 1)]
    );
    assert_eq!(*tc.x(), 2, "the file's other keys still apply");
    let broken: Vec<_> = warnings
        .iter()
        .filter_map(|w| match w {
            ConfigWarning::Broken {
                layer, key, reason, ..
            } => Some((
                *layer,
                key.as_ref().map(ToString::to_string),
                reason.clone(),
            )),
            _ => None,
        })
        .collect();
    assert!(!broken.is_empty(), "{warnings:?}");
    for (layer, key, reason) in &broken {
        assert_eq!(*layer, Layer::User, "{broken:?}");
        assert!(
            key.as_deref().is_some_and(|k| k.starts_with("tc.m.")),
            "{broken:?}"
        );
        assert!(reason.contains("at most one entry"), "{broken:?}");
    }
}

#[test]
fn user_trust_without_a_lower_layer_falls_back_to_the_defaults() {
    let t = tmp();
    write(
        &t.path().join("config/ouro/config.toml"),
        "[tc.m]\na = 1\nb = 2\n",
    );
    let opts = OpenOptions::user(ouro_config::app_name!("test"), ConfigDirs::under(t.path()));
    let (store, warnings) = Store::open(&opts, &registry()).unwrap();
    assert!(store.get::<Tc>().unwrap().m().is_empty());
    assert!(
        warnings
            .iter()
            .any(|w| matches!(w, ConfigWarning::Broken { .. })),
        "{warnings:?}"
    );
}

fn system_fixture(app_file: &str) -> tempfile::TempDir {
    let t = tmp();
    write(&t.path().join("etc/ouro/system.toml"), "");
    write(&t.path().join("etc/ouro/tcapp.toml"), app_file);
    for dir in ["", "etc", "etc/ouro"] {
        chmod(&t.path().join(dir), 0o755);
    }
    for file in ["system.toml", "tcapp.toml"] {
        chmod(&t.path().join("etc/ouro").join(file), 0o644);
    }
    t
}

fn open_system(root: &Path) -> Result<(Store, Vec<ConfigWarning>), ConfigError> {
    let sys = SystemRoot::fixture(&RealFs, root, my_uid(root)).unwrap();
    let opts = OpenOptions::system(ouro_config::app_name!("tcapp"), sys);
    Store::open(&opts, &registry())
}

#[test]
fn system_trust_fails_closed_with_a_validation_error_naming_the_file() {
    let t = system_fixture("[tc.m]\na = 1\nb = 2\n");
    match open_system(t.path()) {
        Err(ConfigError::Validation {
            error, location, ..
        }) => {
            assert_eq!(location.layer, Layer::System);
            assert_eq!(location.source, "/etc/ouro/tcapp.toml");
            assert_eq!(error.key.to_string(), "tc.m");
        }
        Err(other) => panic!("expected Validation, got {other:?}"),
        Ok(_) => panic!("expected Validation, store opened"),
    }
}

#[test]
fn system_trust_accepts_a_table_that_passes_its_check() {
    let t = system_fixture("[tc.m]\na = 1\n");
    let (store, warnings) = open_system(t.path()).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(store.get::<Tc>().unwrap().m().len(), 1);
}
