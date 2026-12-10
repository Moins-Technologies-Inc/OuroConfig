//! CORE-003 Slice 4 (`watch` feature): editor two-syscall coalesce, vim rename-over,
//! directory-created-after-open, system-dir edit, `watch_extra`, and injected
//! `ENOSPC`/`EMFILE`/`NetworkFs` degradation.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use std::fmt::Write as _;
use std::io::Write as _;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{tmp, write};
use ouro_config::{AppName, ConfigDirs, OpenOptions, Registry, Store, WatchFault, WatchTag};

ouro_config::section! {
    /// Test section for lifecycle tests.
    pub struct Demo in "demo" (version = 1) {
        /// Numeric setting.
        fps: u16 = 0, range = 0 | 30..=480, reload = hot;
        /// String setting.
        theme: String = String::from("default"), reload = hot;
    }
}

const APP: AppName = ouro_config::app_name!("watch_life");

fn reg() -> Registry {
    Registry::builder().with::<Demo>().build().unwrap()
}

struct Capture(Arc<Mutex<Vec<String>>>);

struct Fields<'a>(&'a mut String);

impl tracing::field::Visit for Fields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let _ = write!(self.0, " {}={value:?}", field.name());
    }
}

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut line = format!("[{}]", event.metadata().level());
        event.record(&mut Fields(&mut line));
        self.0.lock().unwrap().push(line);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[test]
fn two_syscall_editor_write_coalesces_into_one_reload() {
    let t = tmp();
    let cfg = t.path().join("config/ouro/config.toml");
    write(
        &cfg,
        "[config]\nreload_debounce_ms = 80\n[demo]\nfps = 60\n",
    );
    let opts = OpenOptions::user(APP, ConfigDirs::under(t.path()));
    let (mut store, _) = Store::open(&opts, &reg()).unwrap();

    // Syscall 1: truncate and write incomplete TOML; wait 20ms (< 80ms debounce);
    // Syscall 2: write the remaining bytes and close.
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&cfg)
            .unwrap();
        f.write_all(b"[config]\nreload_debounce_ms = 80\n[demo]\nfps = ")
            .unwrap();
        f.flush().unwrap();
        std::thread::sleep(Duration::from_millis(20));
        f.write_all(b"120\n").unwrap();
        f.flush().unwrap();
    }

    let cs = store
        .wait_changes(Some(Duration::from_secs(2)))
        .unwrap()
        .expect("expected coalesced ChangeSet");
    assert_eq!(cs.namespaces, vec!["demo"]);
    assert!(
        cs.warnings.is_empty(),
        "should not have seen partial parse: {:?}",
        cs.warnings
    );
    assert_eq!(*store.get::<Demo>().unwrap().fps(), 120);

    // No second spurious reload.
    assert!(
        store
            .wait_changes(Some(Duration::from_millis(120)))
            .unwrap()
            .is_none()
    );
}

#[test]
fn vim_rename_over_reloads() {
    let t = tmp();
    let dir = t.path().join("config/ouro");
    let cfg = dir.join("config.toml");
    write(
        &cfg,
        "[config]\nreload_debounce_ms = 30\n[demo]\nfps = 60\n",
    );
    let opts = OpenOptions::user(APP, ConfigDirs::under(t.path()));
    let (mut store, _) = Store::open(&opts, &reg()).unwrap();

    let staging = dir.join("config.toml.new");
    write(
        &staging,
        "[config]\nreload_debounce_ms = 30\n[demo]\nfps = 240\n",
    );
    std::fs::rename(&staging, &cfg).unwrap();

    let cs = store
        .wait_changes(Some(Duration::from_secs(2)))
        .unwrap()
        .expect("expected reload after rename-over");
    assert_eq!(cs.namespaces, vec!["demo"]);
    assert_eq!(*store.get::<Demo>().unwrap().fps(), 240);
}

#[test]
fn directory_created_after_open_gets_watched_and_reloads() {
    let t = tmp();
    // Do NOT create config/ouro yet before Store::open.
    let opts = OpenOptions::user(APP, ConfigDirs::under(t.path()));
    let (mut store, _) = Store::open(&opts, &reg()).unwrap();
    assert_eq!(*store.get::<Demo>().unwrap().fps(), 0);

    let cfg = t.path().join("config/ouro/config.toml");
    write(
        &cfg,
        "[config]\nreload_debounce_ms = 30\n[demo]\nfps = 90\n",
    );

    let cs = store
        .wait_changes(Some(Duration::from_secs(2)))
        .unwrap()
        .expect("expected reload after dir creation");
    assert_eq!(cs.namespaces, vec!["config", "demo"]);
    assert_eq!(*store.get::<Demo>().unwrap().fps(), 90);
}

#[test]
fn system_dir_edit_reloads() {
    let t = tmp();
    let preset = t.path().join("share/ouro/presets/moinstech.toml");
    write(
        &preset,
        "[config]\nreload_debounce_ms = 30\n[demo]\nfps = 60\n",
    );
    let opts = OpenOptions::user(APP, ConfigDirs::under(t.path()));
    let (mut store, _) = Store::open(&opts, &reg()).unwrap();
    assert_eq!(*store.get::<Demo>().unwrap().fps(), 60);

    write(
        &preset,
        "[config]\nreload_debounce_ms = 30\n[demo]\nfps = 165\n",
    );
    let cs = store
        .wait_changes(Some(Duration::from_secs(2)))
        .unwrap()
        .expect("expected reload on system preset edit");
    assert_eq!(cs.namespaces, vec!["demo"]);
    assert_eq!(*store.get::<Demo>().unwrap().fps(), 165);
}

#[test]
fn watch_extra_fires_on_theme_file_edit_and_preserves_config_arc_ptr_eq() {
    let t = tmp();
    let cfg = t.path().join("config/ouro/config.toml");
    write(
        &cfg,
        "[config]\nreload_debounce_ms = 30\n[demo]\nfps = 60\n",
    );
    let opts = OpenOptions::user(APP, ConfigDirs::under(t.path()));
    let (mut store, _) = Store::open(&opts, &reg()).unwrap();
    let demo_before = store.get::<Demo>().unwrap();

    let theme_file = t.path().join("themes/custom/palette.toml");
    let tag = WatchTag::new("theme");
    store.watch_extra(&theme_file, tag.clone()).unwrap();

    // Directory didn't exist at registration time; create it and write the theme file.
    write(&theme_file, "accent = \"#112233\"\n");

    let cs = store
        .wait_changes(Some(Duration::from_secs(2)))
        .unwrap()
        .expect("expected ChangeSet for watch_extra");
    assert!(cs.namespaces.is_empty());
    assert!(cs.keys.is_empty());
    assert_eq!(cs.extra, vec![(tag, theme_file)]);
    assert!(Arc::ptr_eq(&demo_before, &store.get::<Demo>().unwrap()));
}

#[test]
fn watch_extra_steady_state_fires_on_target_and_ignores_sibling() {
    let t = tmp();
    let cfg = t.path().join("config/ouro/config.toml");
    write(
        &cfg,
        "[config]\nreload_debounce_ms = 30\n[demo]\nfps = 60\n",
    );
    let theme_dir = t.path().join("themes/custom");
    let palette = theme_dir.join("palette.toml");
    let sibling = theme_dir.join("other.toml");
    write(&palette, "accent = \"#000000\"\n");
    write(&sibling, "accent = \"#ffffff\"\n");

    let opts = OpenOptions::user(APP, ConfigDirs::under(t.path()));
    let (mut store, _) = Store::open(&opts, &reg()).unwrap();
    let demo_before = store.get::<Demo>().unwrap();

    let tag = WatchTag::new("theme");
    store.watch_extra(&palette, tag.clone()).unwrap();

    // Editing a sibling file in the same already-watched directory must NOT fire `tag`.
    write(&sibling, "accent = \"#222222\"\n");
    let cs_sib = store
        .wait_changes(Some(Duration::from_millis(120)))
        .unwrap();
    assert!(
        cs_sib.is_none(),
        "sibling file edit must not fire watch_extra tag: {cs_sib:?}"
    );

    // Editing the watched target file itself MUST fire `tag` while preserving config Arc ptr_eq.
    write(&palette, "accent = \"#112233\"\n");
    let cs = store
        .wait_changes(Some(Duration::from_secs(2)))
        .unwrap()
        .expect("expected ChangeSet for steady-state watch_extra edit");
    assert!(cs.namespaces.is_empty());
    assert!(cs.keys.is_empty());
    assert_eq!(cs.extra, vec![(tag, palette)]);
    assert!(Arc::ptr_eq(&demo_before, &store.get::<Demo>().unwrap()));
}

#[test]
fn injected_enospc_emfile_and_network_fs_warn_once_and_reload_still_works() {
    for (fault, expected_event) in [
        (WatchFault::InitEmfile, "config.watch_degraded"),
        (WatchFault::InitEnospc, "config.watch_degraded"),
        (WatchFault::AddWatchEnospc, "config.watch_degraded"),
        (WatchFault::NetworkFs, "config.watch_network_fs"),
    ] {
        let t = tmp();
        let cfg = t.path().join("config/ouro/config.toml");
        write(&cfg, "[demo]\nfps = 60\n");
        let captured = Arc::new(Mutex::new(Vec::new()));
        let opts = OpenOptions::user(APP, ConfigDirs::under(t.path())).with_watch_fault(fault);
        let (mut store, _) =
            tracing::subscriber::with_default(Capture(Arc::clone(&captured)), || {
                Store::open(&opts, &reg()).unwrap()
            });
        if matches!(fault, WatchFault::InitEmfile | WatchFault::InitEnospc) {
            assert!(store.watch_fd().is_none(), "{fault:?} should have no fd");
        }
        let warn_count = captured
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains("[WARN]") && l.contains(expected_event))
            .count();
        assert_eq!(
            warn_count,
            1,
            "expected exactly one warn for {fault:?}, got: {:?}",
            captured.lock().unwrap()
        );

        // Explicit reload MUST still pick up edits even when inotify is degraded.
        write(&cfg, "[demo]\nfps = 120\n");
        let cs = store
            .reload()
            .unwrap()
            .expect("Store::reload() must still work when degraded");
        assert_eq!(cs.namespaces, vec!["demo"]);
        assert_eq!(*store.get::<Demo>().unwrap().fps(), 120);
    }
}
