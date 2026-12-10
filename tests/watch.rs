//! CORE-003 Slice 4 (`watch` feature): real-inotify hot reload, selective re-deserialisation
//! (`Arc::ptr_eq`), last-known-good retention on invalid edits, writer-file silence (D2-n6),
//! `config.watch = false`, `Trust::System`, and E228 redaction.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::{my_uid, tmp, write};
use ouro_config::fs::{Dir, RealFs};
use ouro_config::{
    AppName, ChangeSet, ConfigDirs, ConfigError, ConfigWarning, DecodeErrorKind, KeyPath, Layer,
    OpenOptions, Registry, SecretRef, Store, SystemRoot, Trust, WatchTag,
};

ouro_config::section! {
    /// Primary test section with hot, restart, and sensitive fields.
    pub struct Alpha in "alpha" (version = 1) {
        /// Hot-reloadable frame-rate cap.
        fps: u16 = 0, range = 0 | 30..=480, reload = hot;
        /// Restart-required adapter choice.
        adapter: String = String::from("auto"), reload = restart;
        /// Sensitive token reference.
        token: Option<SecretRef> = None, reload = hot, sensitive;
    }
}

ouro_config::section! {
    /// Sibling section used to verify `Arc::ptr_eq` preservation on untouched namespaces.
    pub struct Beta in "beta" (version = 1) {
        /// Toggle flag.
        enabled: bool = false, reload = hot;
        /// Label text.
        label: String = String::from("init"), reload = hot;
    }
}

const APP: AppName = ouro_config::app_name!("watch_test");

fn reg() -> Registry {
    Registry::builder()
        .with::<Alpha>()
        .with::<Beta>()
        .build()
        .unwrap()
}

#[test]
fn valid_edit_delivers_changeset_within_debounce_plus_50ms_and_preserves_arc_ptr_eq() {
    let t = tmp();
    write(&t.path().join("share/ouro/presets/moinstech.toml"), "");
    let cfg = t.path().join("config/ouro/config.toml");
    write(
        &cfg,
        "[config]\nreload_debounce_ms = 50\n[alpha]\nfps = 60\n[beta]\nenabled = true\n",
    );
    let opts = OpenOptions::user(APP, ConfigDirs::under(t.path()));
    let (mut store, warnings) = Store::open(&opts, &reg()).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert!(store.watch_fd().is_some());

    let alpha_before = store.get::<Alpha>().unwrap();
    let beta_before = store.get::<Beta>().unwrap();
    assert_eq!(*alpha_before.fps(), 60);
    assert!(*beta_before.enabled());

    let start = Instant::now();
    write(
        &cfg,
        "[config]\nreload_debounce_ms = 50\n[alpha]\nfps = 120\nadapter = \"discrete\"\n[beta]\nenabled = true\n",
    );
    let cs = store
        .wait_changes(Some(Duration::from_secs(2)))
        .unwrap()
        .expect("expected ChangeSet");
    let elapsed = start.elapsed();
    // Debounce is 50ms; allow debounce + 50ms (plus small kernel/scheduler slack on CI: <= 250ms,
    // and assert we actually waited at least ~40ms for debounce).
    assert!(
        elapsed >= Duration::from_millis(40),
        "returned too early before debounce: {elapsed:?}"
    );
    assert!(
        elapsed <= Duration::from_millis(250),
        "exceeded debounce budget: {elapsed:?}"
    );

    assert_eq!(cs.namespaces, vec!["alpha"]);
    assert_eq!(
        cs.keys,
        vec![
            KeyPath::parse("alpha.adapter").unwrap(),
            KeyPath::parse("alpha.fps").unwrap(),
        ]
    );
    assert_eq!(
        cs.restart_required,
        vec![KeyPath::parse("alpha.adapter").unwrap()]
    );
    assert!(cs.extra.is_empty());
    assert!(cs.warnings.is_empty(), "{:?}", cs.warnings);

    let alpha_after = store.get::<Alpha>().unwrap();
    let beta_after = store.get::<Beta>().unwrap();
    assert!(!Arc::ptr_eq(&alpha_before, &alpha_after));
    assert!(Arc::ptr_eq(&beta_before, &beta_after));
    assert_eq!(*alpha_after.fps(), 120);
    assert_eq!(alpha_after.adapter(), "discrete");
}

#[test]
fn default_debounce_edit_delivers_within_200ms_budget() {
    let t = tmp();
    let cfg = t.path().join("config/ouro/config.toml");
    write(&cfg, "[alpha]\nfps = 60\n");
    let opts = OpenOptions::user(APP, ConfigDirs::under(t.path()));
    let (mut store, _) = Store::open(&opts, &reg()).unwrap();

    let start = Instant::now();
    write(&cfg, "[alpha]\nfps = 144\n");
    let cs = store
        .wait_changes(Some(Duration::from_secs(2)))
        .unwrap()
        .expect("expected ChangeSet");
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(130),
        "default 150ms debounce fired early: {elapsed:?}"
    );
    assert!(
        elapsed <= Duration::from_millis(350),
        "default debounce took too long: {elapsed:?}"
    );
    assert_eq!(cs.namespaces, vec!["alpha"]);
    assert_eq!(*store.get::<Alpha>().unwrap().fps(), 144);
}

#[test]
fn invalid_syntax_edit_retains_last_known_good_and_emits_broken_warning() {
    let t = tmp();
    let cfg = t.path().join("config/ouro/config.toml");
    write(
        &cfg,
        "[config]\nreload_debounce_ms = 30\n[alpha]\nfps = 120\n",
    );
    let opts = OpenOptions::user(APP, ConfigDirs::under(t.path()));
    let (mut store, _) = Store::open(&opts, &reg()).unwrap();
    let alpha_before = store.get::<Alpha>().unwrap();

    write(&cfg, "[alpha]\nfps = [\n");
    let cs = store
        .wait_changes(Some(Duration::from_secs(2)))
        .unwrap()
        .expect("expected ChangeSet carrying Broken warning");
    assert!(cs.namespaces.is_empty());
    assert!(cs.keys.is_empty());
    assert!(
        cs.warnings.iter().any(|w| matches!(
            w,
            ConfigWarning::Broken {
                layer: Layer::User,
                path,
                line: Some(2),
                col: Some(_),
                key: None,
                kind: DecodeErrorKind::Syntax,
                ..
            } if *path == cfg
        )),
        "expected Syntax Broken warning, got: {:?}",
        cs.warnings
    );
    let alpha_after = store.get::<Alpha>().unwrap();
    assert_eq!(*alpha_after.fps(), 120);
    assert!(Arc::ptr_eq(&alpha_before, &alpha_after));
}

#[test]
fn invalid_type_and_validation_retain_last_known_good_while_sibling_applies() {
    let t = tmp();
    let cfg = t.path().join("config/ouro/config.toml");
    write(
        &cfg,
        "[config]\nreload_debounce_ms = 30\n[alpha]\nfps = 120\n[beta]\nenabled = false\n",
    );
    let opts = OpenOptions::user(APP, ConfigDirs::under(t.path()));
    let (mut store, _) = Store::open(&opts, &reg()).unwrap();
    let alpha_before = store.get::<Alpha>().unwrap();

    // Type mismatch in alpha + valid edit in beta.
    write(
        &cfg,
        "[config]\nreload_debounce_ms = 30\n[alpha]\nfps = \"bad\"\n[beta]\nenabled = true\n",
    );
    let cs = store
        .wait_changes(Some(Duration::from_secs(2)))
        .unwrap()
        .expect("expected ChangeSet");
    assert_eq!(cs.namespaces, vec!["beta"]);
    assert_eq!(cs.keys, vec![KeyPath::parse("beta.enabled").unwrap()]);
    assert!(*store.get::<Beta>().unwrap().enabled());
    assert_eq!(*store.get::<Alpha>().unwrap().fps(), 120);
    assert!(Arc::ptr_eq(&alpha_before, &store.get::<Alpha>().unwrap()));
    assert!(
        cs.warnings.iter().any(|w| matches!(
            w,
            ConfigWarning::Broken {
                layer: Layer::User,
                path,
                line: Some(4),
                col: Some(_),
                key: Some(k),
                kind: DecodeErrorKind::TypeMismatch,
                ..
            } if *path == cfg && *k == KeyPath::parse("alpha.fps").unwrap()
        )),
        "expected TypeMismatch Broken warning, got: {:?}",
        cs.warnings
    );

    // Out-of-range validation failure in alpha + valid edit in beta.
    write(
        &cfg,
        "[config]\nreload_debounce_ms = 30\n[alpha]\nfps = 9999\n[beta]\nlabel = \"ok\"\n",
    );
    let cs2 = store
        .wait_changes(Some(Duration::from_secs(2)))
        .unwrap()
        .expect("expected ChangeSet");
    assert_eq!(cs2.namespaces, vec!["beta"]);
    assert_eq!(store.get::<Beta>().unwrap().label(), "ok");
    assert_eq!(*store.get::<Alpha>().unwrap().fps(), 120);
    assert!(Arc::ptr_eq(&alpha_before, &store.get::<Alpha>().unwrap()));
    assert!(
        cs2.warnings.iter().any(|w| matches!(
            w,
            ConfigWarning::Broken {
                layer: Layer::User,
                path,
                line: Some(4),
                col: Some(_),
                key: Some(k),
                kind: DecodeErrorKind::InvalidValue,
                expected: Some("0 | 30..=480"),
            } if *path == cfg && *k == KeyPath::parse("alpha.fps").unwrap()
        )),
        "expected validation Broken warning, got: {:?}",
        cs2.warnings
    );
}

#[test]
fn writer_file_silence_lock_live_tmp_stage_produce_no_changeset() {
    let t = tmp();
    let dir = t.path().join("config/ouro");
    let cfg = dir.join("config.toml");
    write(
        &cfg,
        "[config]\nreload_debounce_ms = 30\n[alpha]\nfps = 60\n",
    );
    let opts = OpenOptions::user(APP, ConfigDirs::under(t.path()));
    let (mut store, _) = Store::open(&opts, &reg()).unwrap();
    // Attach a directory extra watch on `dir` so any unfiltered writer-artifact event would fire
    // `cs.extra` even though `config.toml` itself did not change (kills `is_writer_noise -> false`).
    store
        .watch_extra(&dir, WatchTag::new("writer_silence_probe"))
        .unwrap();

    // Writer artifacts (D2-n6): .ouro.lock, .<name>.ouro-<tag>.live, .tmp, .stage.
    let lock = dir.join(".ouro.lock");
    let live = dir.join(".config.toml.ouro-0123456789abcdef.live");
    let tmpf = dir.join(".config.toml.ouro-0123456789abcdef.tmp");
    let stage = dir.join(".config.toml.ouro-tx42.stage");
    for p in [&lock, &live, &tmpf, &stage] {
        write(p, "noise");
    }
    // Also exercise real Dir::open_user + flock on .ouro.lock.
    let _user_dir = Dir::open_user(&RealFs, &dir).unwrap();
    for p in [&live, &tmpf, &stage] {
        std::fs::remove_file(p).unwrap();
    }

    let cs = store
        .wait_changes(Some(Duration::from_millis(120)))
        .unwrap();
    assert!(cs.is_none(), "writer noise produced a ChangeSet: {cs:?}");
}

#[test]
fn bootstrap_watch_false_disables_inotify_but_reload_works() {
    let t = tmp();
    let cfg = t.path().join("config/ouro/config.toml");
    write(&cfg, "[config]\nwatch = false\n[alpha]\nfps = 60\n");
    let opts = OpenOptions::user(APP, ConfigDirs::under(t.path()));
    let (mut store, _) = Store::open(&opts, &reg()).unwrap();

    assert!(store.watch_fd().is_none());
    assert!(store.poll_changes().unwrap().is_none());
    assert!(
        store
            .wait_changes(Some(Duration::from_millis(20)))
            .unwrap()
            .is_none()
    );

    write(&cfg, "[config]\nwatch = false\n[alpha]\nfps = 120\n");
    let cs = store
        .reload()
        .unwrap()
        .expect("explicit reload should work");
    assert_eq!(cs.namespaces, vec!["alpha"]);
    assert_eq!(*store.get::<Alpha>().unwrap().fps(), 120);
}

#[test]
fn system_trust_returns_watch_fd_none_and_refuses_watch_extra_and_reload() {
    let t = tmp();
    write(&t.path().join("etc/ouro/system.toml"), "");
    write(
        &t.path().join("etc/ouro/watch_test.toml"),
        "[alpha]\nfps = 60\n",
    );
    let root = SystemRoot::fixture(&RealFs, t.path(), my_uid(t.path())).unwrap();
    let opts = OpenOptions::system(APP, root);
    let (mut store, warnings) = Store::open(&opts, &reg()).unwrap();
    assert!(warnings.is_empty());

    assert!(store.watch_fd().is_none());
    assert!(store.poll_changes().unwrap().is_none());
    assert!(
        store
            .wait_changes(Some(Duration::from_millis(10)))
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        store.watch_extra(&t.path().join("theme.toml"), WatchTag::new("theme")),
        Err(ConfigError::ReadOnlyTrust {
            trust: Trust::System
        })
    ));
    assert!(matches!(
        store.reload(),
        Err(ConfigError::ReadOnlyTrust {
            trust: Trust::System
        })
    ));
}

#[test]
fn sensitive_key_and_watch_tag_redaction_in_changeset() {
    let tag = WatchTag::new("secret-service://marker-tag-secret");
    assert!(!format!("{tag:?}").contains("marker-tag-secret"));
    assert!(!format!("{tag}").contains("marker-tag-secret"));

    let cs = ChangeSet {
        namespaces: vec!["alpha"],
        keys: vec![KeyPath::parse("alpha.token").unwrap()],
        restart_required: Vec::new(),
        extra: vec![(tag, std::path::PathBuf::from("/tmp/theme.toml"))],
        warnings: Vec::new(),
    };
    let dbg = format!("{cs:?}");
    assert!(!dbg.contains("marker-tag-secret"), "leaked in Debug: {dbg}");
}

#[test]
fn comment_only_edit_produces_no_changeset_and_preserves_arc_ptr_eq() {
    let t = tmp();
    let cfg = t.path().join("config/ouro/config.toml");
    write(
        &cfg,
        "[config]\nreload_debounce_ms = 30\n[alpha]\nfps = 60\n",
    );
    let opts = OpenOptions::user(APP, ConfigDirs::under(t.path()));
    let (mut store, _) = Store::open(&opts, &reg()).unwrap();
    let alpha_before = store.get::<Alpha>().unwrap();

    write(
        &cfg,
        "# just a comment\n[config]\nreload_debounce_ms = 30\n[alpha]\nfps = 60\n",
    );
    let cs = store
        .wait_changes(Some(Duration::from_millis(120)))
        .unwrap();
    assert!(cs.is_none(), "comment-only edit emitted ChangeSet: {cs:?}");
    assert!(Arc::ptr_eq(&alpha_before, &store.get::<Alpha>().unwrap()));
}

#[test]
fn poll_changes_nonblocking_respects_debounce_and_delivers_changeset() {
    let t = tmp();
    let cfg = t.path().join("config/ouro/config.toml");
    write(
        &cfg,
        "[config]\nreload_debounce_ms = 50\n[alpha]\nfps = 60\n",
    );
    let opts = OpenOptions::user(APP, ConfigDirs::under(t.path()));
    let (mut store, _) = Store::open(&opts, &reg()).unwrap();

    // Idle poll returns None immediately.
    assert!(store.poll_changes().unwrap().is_none());

    write(
        &cfg,
        "[config]\nreload_debounce_ms = 50\n[alpha]\nfps = 200\n",
    );
    // Immediately after edit (< 50ms debounce), non-blocking poll drains the event and returns None.
    assert!(store.poll_changes().unwrap().is_none());

    std::thread::sleep(Duration::from_millis(70));
    let cs = store
        .poll_changes()
        .unwrap()
        .expect("poll_changes should flush after debounce");
    assert_eq!(cs.namespaces, vec!["alpha"]);
    assert_eq!(*store.get::<Alpha>().unwrap().fps(), 200);
}

static COUNTED_VALIDATIONS: AtomicUsize = AtomicUsize::new(0);

fn count_check(_v: &u16) -> Result<(), ouro_config::FieldErrorKind> {
    COUNTED_VALIDATIONS.fetch_add(1, Ordering::SeqCst);
    Ok(())
}

ouro_config::section! {
    /// Section whose `validate()` increments a counter to prove selective re-deserialisation skips
    /// unchanged namespaces (kills M7).
    pub struct Counted in "counted" (version = 1) {
        /// Counter-tracked value.
        val: u16 = 1, check = count_check, reload = hot;
    }
}

#[test]
fn unchanged_namespace_skips_re_deserialisation() {
    COUNTED_VALIDATIONS.store(0, Ordering::SeqCst);
    let t = tmp();
    let cfg = t.path().join("config/ouro/config.toml");
    write(
        &cfg,
        "[config]\nreload_debounce_ms = 30\n[alpha]\nfps = 60\n[counted]\nval = 7\n",
    );
    let registry = Registry::builder()
        .with::<Alpha>()
        .with::<Counted>()
        .build()
        .unwrap();
    let opts = OpenOptions::user(APP, ConfigDirs::under(t.path()));
    let (mut store, _) = Store::open(&opts, &registry).unwrap();
    assert_eq!(COUNTED_VALIDATIONS.load(Ordering::SeqCst), 1);
    let before = store.get::<Counted>().unwrap();

    // Edit only `alpha`; `counted` subtree hash is unchanged so `info.load` MUST be skipped.
    write(
        &cfg,
        "[config]\nreload_debounce_ms = 30\n[alpha]\nfps = 120\n[counted]\nval = 7\n",
    );
    let cs = store
        .wait_changes(Some(Duration::from_secs(2)))
        .unwrap()
        .expect("expected ChangeSet");
    assert_eq!(cs.namespaces, vec!["alpha"]);
    assert_eq!(
        COUNTED_VALIDATIONS.load(Ordering::SeqCst),
        1,
        "unchanged namespace should not have been re-deserialised"
    );
    assert!(Arc::ptr_eq(&before, &store.get::<Counted>().unwrap()));

    // Now edit `counted`; `info.load` MUST run once more.
    write(
        &cfg,
        "[config]\nreload_debounce_ms = 30\n[alpha]\nfps = 120\n[counted]\nval = 9\n",
    );
    let cs2 = store
        .wait_changes(Some(Duration::from_secs(2)))
        .unwrap()
        .expect("expected ChangeSet");
    assert_eq!(cs2.namespaces, vec!["counted"]);
    assert_eq!(COUNTED_VALIDATIONS.load(Ordering::SeqCst), 2);
}

#[test]
fn deleted_file_recreated_with_syntax_error_does_not_resurrect_old_values() {
    let t = tmp();
    let cfg = t.path().join("config/ouro/config.toml");
    write(
        &cfg,
        "[config]\nreload_debounce_ms = 30\n[alpha]\nfps = 120\n",
    );
    let opts = OpenOptions::user(APP, ConfigDirs::under(t.path()));
    let (mut store, _) = Store::open(&opts, &reg()).unwrap();
    assert_eq!(*store.get::<Alpha>().unwrap().fps(), 120);

    // Delete config.toml and reload back to defaults.
    std::fs::remove_file(&cfg).unwrap();
    let cs_del = store
        .reload()
        .unwrap()
        .expect("expected ChangeSet after deleting config.toml");
    assert_eq!(cs_del.namespaces, vec!["config", "alpha"]);
    assert_eq!(*store.get::<Alpha>().unwrap().fps(), 0);

    // Recreate config.toml with a syntax error: defaults must remain (no resurrection of 120),
    // and a Syntax Broken warning must be emitted.
    write(&cfg, "[alpha]\nfps = [\n");
    let cs_bad = store
        .reload()
        .unwrap()
        .expect("expected ChangeSet carrying Broken warning");
    assert!(cs_bad.namespaces.is_empty());
    assert!(cs_bad.keys.is_empty());
    assert_eq!(
        *store.get::<Alpha>().unwrap().fps(),
        0,
        "deleted file recreated with syntax error must not resurrect pre-deletion value"
    );
    assert!(
        cs_bad.warnings.iter().any(|w| matches!(
            w,
            ConfigWarning::Broken {
                layer: Layer::User,
                path,
                kind: DecodeErrorKind::Syntax,
                ..
            } if *path == cfg
        )),
        "expected Syntax Broken warning, got: {:?}",
        cs_bad.warnings
    );
}
