//! `Store::list(prefix, changed_only)` (CORE-003 slice 2, issue #8).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

use std::collections::BTreeMap;

use ouro_config::{ConfigDirs, Entry, KeyPath, Layer, OpenOptions, REDACTED, Registry, Store};

ouro_config::section! {
    /// Primary namespace for list tests.
    pub struct AlphaSec in "alpha" (version = 1) {
        /// Number key.
        num: u32 = 10, reload = hot;
        /// String key.
        name: String = String::from("default"), reload = hot;
        /// Optional unset key.
        note: Option<String> = None, reload = hot;
        /// Sensitive key (must be redacted in `Store::list`).
        token: String = String::new(), reload = hot, sensitive;
        /// Table key.
        weights: BTreeMap<String, u32> = BTreeMap::new(), reload = hot;
    }
}

ouro_config::section! {
    /// Sibling namespace whose name shares a string prefix (`alpha_extra` vs `alpha`).
    pub struct AlphaExtraSec in "alpha_extra" (version = 1) {
        /// Flag.
        enabled: bool = false, reload = hot;
    }
}

fn open_fixture(user_toml: &str) -> Store {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    std::fs::create_dir_all(base.join("config/ouro")).unwrap();
    std::fs::write(base.join("config/ouro/config.toml"), user_toml).unwrap();
    let registry = Registry::builder()
        .with::<AlphaSec>()
        .with::<AlphaExtraSec>()
        .build()
        .unwrap();
    let opts = OpenOptions::user(ouro_config::app_name!("listtest"), ConfigDirs::under(base));
    Store::open(&opts, &registry).unwrap().0
}

#[test]
fn list_full_includes_builtins_and_all_registered_keys() {
    let store = open_fixture("");
    let all: Vec<Entry<'_>> = store.list(None, false).collect();
    // 2 (layers) + 9 (config) + 5 (alpha) + 1 (alpha_extra) = 17 registered keys
    assert_eq!(all.len(), 17, "{all:?}");
    assert!(all.iter().all(|e| !e.changed));
    assert!(all.iter().all(|e| e.layer == Layer::Defaults));
    assert!(all.iter().all(|e| e.meta.is_some()));

    let note = all
        .iter()
        .find(|e| e.key.to_string() == "alpha.note")
        .unwrap();
    assert_eq!(note.value, None);
    assert!(!note.changed);
}

#[test]
fn list_prefix_filters_by_segment_boundary() {
    let store = open_fixture("[alpha]\nnum = 42\n[alpha_extra]\nenabled = true\n");
    let prefix = KeyPath::parse("alpha").unwrap();
    let filtered: Vec<String> = store
        .list(Some(&prefix), false)
        .map(|e| e.key.to_string())
        .collect();
    // Must match `alpha.*` only, NEVER `alpha_extra.enabled`.
    assert_eq!(
        filtered,
        [
            "alpha.name",
            "alpha.note",
            "alpha.num",
            "alpha.token",
            "alpha.weights",
        ]
    );

    let single = KeyPath::parse("alpha.num").unwrap();
    let one: Vec<Entry<'_>> = store.list(Some(&single), false).collect();
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].value.as_deref(), Some("42"));
    assert_eq!(one[0].layer, Layer::User);
    assert!(one[0].changed);
}

#[test]
fn list_changed_only_filters_unchanged_and_same_as_default_keys_and_redacts_sensitive() {
    let secret = "list-secret-98765";
    let store = open_fixture(&format!(
        "[alpha]\nnum = 10\nname = \"custom\"\ntoken = \"{secret}\"\n[alpha.weights]\nx = 1\n"
    ));
    let prefix = KeyPath::parse("alpha").unwrap();

    // `num = 10` equals its default (10), so `changed_only = true` skips it,
    // while `changed_only = false` still includes it (OCA-001a contract).
    let all_alpha: Vec<Entry<'_>> = store.list(Some(&prefix), false).collect();
    let num_entry = all_alpha
        .iter()
        .find(|e| e.key.to_string() == "alpha.num")
        .unwrap();
    assert_eq!(num_entry.layer, Layer::User);
    assert!(!num_entry.changed);

    let changed: Vec<Entry<'_>> = store.list(Some(&prefix), true).collect();
    let names: Vec<String> = changed.iter().map(|e| e.key.to_string()).collect();
    assert_eq!(names, ["alpha.name", "alpha.token", "alpha.weights"]);

    let token_entry = changed
        .iter()
        .find(|e| e.key.to_string() == "alpha.token")
        .unwrap();
    assert_eq!(token_entry.value.as_deref(), Some(REDACTED));
    assert!(!format!("{token_entry:?}").contains(secret));

    let weights_entry = changed
        .iter()
        .find(|e| e.key.to_string() == "alpha.weights")
        .unwrap();
    assert_eq!(weights_entry.layer, Layer::User);
    assert!(weights_entry.changed);
}
