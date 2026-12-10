//! Slice 3 concurrency & CAS tests: disjoint keys survive, same-key `Report` fails without writing,
//! `Reapply` honours `config.write_retries` (0, 1, 2) and logs `config.write.overwrote`, then
//! falls back to `Report` once exhausted.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use std::sync::{Arc, Mutex, OnceLock};

use common::{RecFs, chmod, tmp, write};
use ouro_config::{
    ConfigDirs, ConfigError, ConflictPolicy, Edit, EditOp, KeyPath, OpenOptions, Registry, Store,
    WritableLayer, WriteMode,
};
use tracing::Subscriber;
use tracing::field::{Field, Visit};

ouro_config::section! {
    /// Concurrency test section.
    pub struct ConcCfg in "conc" (version = 1) {
        /// Key A.
        a: u16 = 1, reload = hot;
        /// Key B.
        b: u16 = 2, reload = hot;
    }
}

fn registry() -> Registry {
    Registry::builder().with::<ConcCfg>().build().unwrap()
}

fn open_store(base: &std::path::Path) -> Store {
    let opts = OpenOptions::user(ouro_config::app_name!("conc"), ConfigDirs::under(base));
    Store::open(&opts, &registry()).unwrap().0
}

static GLOBAL_CAP: OnceLock<EventCapture> = OnceLock::new();

fn global_capture() -> &'static EventCapture {
    GLOBAL_CAP.get_or_init(|| {
        let cap = EventCapture::default();
        let _ = tracing::subscriber::set_global_default(cap.clone());
        cap
    })
}

#[derive(Default, Clone)]
struct EventCapture {
    messages: Arc<Mutex<Vec<String>>>,
}

struct MsgVisitor(String);
impl Visit for MsgVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.0 = value.to_owned();
        }
    }
}

impl Subscriber for EventCapture {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut v = MsgVisitor(String::new());
        event.record(&mut v);
        self.messages.lock().unwrap().push(v.0);
    }
    fn enter(&self, _span: &tracing::span::Id) {}
    fn exit(&self, _span: &tracing::span::Id) {}
}

#[test]
fn different_keys_always_both_survive() {
    let dir = tmp();
    let cfg_dir = dir.path().join("config/ouro");
    let cfg_path = cfg_dir.join("config.toml");
    write(&cfg_path, "[conc]\na = 1\nb = 2\n");
    chmod(&cfg_dir, 0o700);

    let mut store1 = open_store(dir.path());
    let mut store2 = open_store(dir.path());
    let ka = KeyPath::parse("conc.a").unwrap();
    let kb = KeyPath::parse("conc.b").unwrap();

    store1
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &ka,
                op: EditOp::Set("10"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();

    // store2 has stale fingerprint, writes disjoint key `b` under Report -> MUST succeed!
    store2
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &kb,
                op: EditOp::Set("20"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();

    let fresh = open_store(dir.path());
    assert_eq!(*fresh.get::<ConcCfg>().unwrap().a(), 10);
    assert_eq!(*fresh.get::<ConcCfg>().unwrap().b(), 20);
}

#[test]
fn same_key_report_fails_without_writing() {
    let dir = tmp();
    let cfg_dir = dir.path().join("config/ouro");
    let cfg_path = cfg_dir.join("config.toml");
    write(
        &cfg_path,
        "[config]\nwrite_backups = false\n[conc]\na = 1\n",
    );
    chmod(&cfg_dir, 0o700);

    let mut store1 = open_store(dir.path());
    let mut store2 = open_store(dir.path());
    let ka = KeyPath::parse("conc.a").unwrap();

    store1
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &ka,
                op: EditOp::Set("10"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();
    let after1 = std::fs::read_to_string(&cfg_path).unwrap();

    let err = store2
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &ka,
                op: EditOp::Set("99"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap_err();
    assert!(matches!(err, ConfigError::Conflict { .. }), "got {err:?}");
    assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), after1);
}

#[test]
fn same_key_reapply_budget_0_fails_immediately() {
    let dir = tmp();
    let cfg_dir = dir.path().join("config/ouro");
    let cfg_path = cfg_dir.join("config.toml");
    write(
        &cfg_path,
        "[config]\nwrite_retries = 0\nwrite_backups = false\n[conc]\na = 1\n",
    );
    chmod(&cfg_dir, 0o700);

    let mut store1 = open_store(dir.path());
    let mut store2 = open_store(dir.path());
    let ka = KeyPath::parse("conc.a").unwrap();

    store1
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &ka,
                op: EditOp::Set("10"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();

    let err = store2
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &ka,
                op: EditOp::Set("99"),
            }],
            WriteMode::Write,
            ConflictPolicy::Reapply,
        )
        .unwrap_err();
    assert!(matches!(err, ConfigError::Conflict { .. }), "got {err:?}");
    assert_eq!(*open_store(dir.path()).get::<ConcCfg>().unwrap().a(), 10);
}

#[test]
fn same_key_reapply_budget_1_succeeds_and_logs_overwrote() {
    let dir = tmp();
    let cfg_dir = dir.path().join("config/ouro");
    let cfg_path = cfg_dir.join("config.toml");
    write(
        &cfg_path,
        "[config]\nwrite_retries = 1\nwrite_backups = false\n[conc]\na = 1\n",
    );
    chmod(&cfg_dir, 0o700);

    let mut store1 = open_store(dir.path());
    let mut store2 = open_store(dir.path());
    let ka = KeyPath::parse("conc.a").unwrap();

    store1
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &ka,
                op: EditOp::Set("10"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();

    let cap = global_capture();
    let start_len = cap.messages.lock().unwrap().len();
    let outcome = store2
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &ka,
                op: EditOp::Set("99"),
            }],
            WriteMode::Write,
            ConflictPolicy::Reapply,
        )
        .unwrap();
    assert!(outcome.reapplied);
    assert_eq!(*store2.get::<ConcCfg>().unwrap().a(), 99);
    assert_eq!(*open_store(dir.path()).get::<ConcCfg>().unwrap().a(), 99);
    let recorded = cap.messages.lock().unwrap();
    assert!(
        recorded[start_len..]
            .iter()
            .any(|m| m.contains("config.write.overwrote")),
        "expected config.write.overwrote in {:?}",
        &recorded[start_len..]
    );
}

#[test]
fn same_key_reapply_budget_2_survives_two_races_and_fails_on_third() {
    let dir = tmp();
    let cfg_dir = dir.path().join("config/ouro");
    let cfg_path = cfg_dir.join("config.toml");
    write(
        &cfg_path,
        "[config]\nwrite_retries = 2\nwrite_backups = false\n[conc]\na = 1\n",
    );
    chmod(&cfg_dir, 0o700);

    // Case A: 2 concurrent overwrites injected via RecFs -> succeeds on retry #2!
    {
        let mut store = open_store(dir.path());
        let ka = KeyPath::parse("conc.a").unwrap();
        let rec = RecFs::default();
        let path_clone = cfg_path.clone();
        let remaining = Arc::new(Mutex::new(2usize));
        let rem_c = Arc::clone(&remaining);
        rec.after_lock_ex(move |_| {
            let mut r = rem_c.lock().unwrap();
            if *r > 0 {
                let val = 50 + *r;
                *r -= 1;
                std::fs::write(
                    &path_clone,
                    format!(
                        "[config]\nwrite_retries = 2\nwrite_backups = false\n[conc]\na = {val}\n"
                    ),
                )
                .unwrap();
            }
        });
        let outcome = store
            .apply_with(
                &rec,
                WritableLayer::User,
                &[Edit {
                    key: &ka,
                    op: EditOp::Set("77"),
                }],
                WriteMode::Write,
                ConflictPolicy::Reapply,
            )
            .unwrap();
        assert!(outcome.reapplied);
        assert_eq!(*remaining.lock().unwrap(), 0, "expected both races to fire");
        assert_eq!(*open_store(dir.path()).get::<ConcCfg>().unwrap().a(), 77);
    }

    // Case B: 3 concurrent overwrites with budget 2 -> falls back to Report (Conflict)!
    {
        let mut store = open_store(dir.path());
        let ka = KeyPath::parse("conc.a").unwrap();
        let rec = RecFs::default();
        let path_clone = cfg_path.clone();
        let counter = Arc::new(Mutex::new(80usize));
        let cnt_c = Arc::clone(&counter);
        rec.after_lock_ex(move |_| {
            let mut n = cnt_c.lock().unwrap();
            *n += 1;
            let val = *n;
            let next =
                format!("[config]\nwrite_retries = 2\nwrite_backups = false\n[conc]\na = {val}\n");
            std::fs::write(&path_clone, &next).unwrap();
        });
        let err = store
            .apply_with(
                &rec,
                WritableLayer::User,
                &[Edit {
                    key: &ka,
                    op: EditOp::Set("99"),
                }],
                WriteMode::Write,
                ConflictPolicy::Reapply,
            )
            .unwrap_err();
        assert!(matches!(err, ConfigError::Conflict { .. }), "got {err:?}");
    }
}

ouro_config::section! {
    /// Section used to verify convergent `Reapply` refreshes in-memory `Store`.
    pub struct AdvApp in "app" (version = 1) {
        /// Target frame rate.
        fps: u16 = 60, range = 30..=480, reload = hot;
    }
}

#[test]
fn convergent_reapply_noop_refreshes_in_memory_store() {
    let dir = tmp();
    let cfg_dir = dir.path().join("config/ouro");
    let cfg_path = cfg_dir.join("config.toml");
    write(
        &cfg_path,
        "[config]\nwrite_retries = 2\nwrite_backups = false\n[app]\nfps = 60\n",
    );
    chmod(&cfg_dir, 0o700);

    let reg = Registry::builder().with::<AdvApp>().build().unwrap();
    let open = || {
        let opts = OpenOptions::user(
            ouro_config::app_name!("conc"),
            ConfigDirs::under(dir.path()),
        );
        Store::open(&opts, &reg).unwrap().0
    };

    let mut s1 = open();
    let mut s2 = open();
    let k_fps = KeyPath::parse("app.fps").unwrap();

    // s1 writes 120; s2 still holds 60 in memory.
    s1.apply(
        WritableLayer::User,
        &[Edit {
            key: &k_fps,
            op: EditOp::Set("120"),
        }],
        WriteMode::Write,
        ConflictPolicy::Report,
    )
    .unwrap();

    // s2 applies the same value (120) under Reapply -> convergent no-op must still refresh s2!
    let outcome = s2
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &k_fps,
                op: EditOp::Set("120"),
            }],
            WriteMode::Write,
            ConflictPolicy::Reapply,
        )
        .unwrap();
    assert!(outcome.reapplied);
    assert!(outcome.diff.is_empty());
    assert_eq!(*s2.get::<AdvApp>().unwrap().fps(), 120);

    // Subsequent write from s2 under Report must succeed (fingerprint was refreshed too).
    s2.apply(
        WritableLayer::User,
        &[Edit {
            key: &k_fps,
            op: EditOp::Set("144"),
        }],
        WriteMode::Write,
        ConflictPolicy::Report,
    )
    .unwrap();
    assert_eq!(*s2.get::<AdvApp>().unwrap().fps(), 144);
}

#[test]
fn cas_retry_rejects_oversized_file_instead_of_truncating() {
    let dir = tmp();
    let cfg_dir = dir.path().join("config/ouro");
    let cfg_path = cfg_dir.join("config.toml");
    write(
        &cfg_path,
        "[config]\nmax_file_bytes = 4096\nwrite_retries = 1\nwrite_backups = false\n[conc]\na = 1\n",
    );
    chmod(&cfg_dir, 0o700);

    let mut store = open_store(dir.path());
    // External writer replaces config.toml with a file larger than max_file_bytes (4096).
    let oversized = format!(
        "[config]\nmax_file_bytes = 4096\n[conc]\na = 1\n# {}\n",
        "x".repeat(5000)
    );
    write(&cfg_path, &oversized);

    let ka = KeyPath::parse("conc.a").unwrap();
    let err = store
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &ka,
                op: EditOp::Set("2"),
            }],
            WriteMode::Write,
            ConflictPolicy::Reapply,
        )
        .unwrap_err();
    assert!(
        matches!(err, ConfigError::Io { op: "read", .. }),
        "expected ConfigError::Io on oversized CAS retry, got {err:?}"
    );
}
