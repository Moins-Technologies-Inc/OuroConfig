//! User trust: layer order, provenance, broken files (D5/E16), overrides and repair
//! (CORE-003 acceptance 2, 5, 15). Hermetic: every path is under a temp dir (D5).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use std::collections::BTreeMap;
use std::path::PathBuf;

use common::{names, tmp, write};
use ouro_config::{
    ConfigDirs, ConfigError, ConfigWarning, KeyPath, Layer, OpenOptions, Registry, RepairOutcome,
    Source, Store, WritableLayer,
};

ouro_config::section! {
    /// Layer-test settings.
    pub struct Lt in "lt" (version = 1) {
        /// p.
        p: String = String::from("default"), reload = hot;
        /// q.
        q: String = String::from("default"), reload = hot;
        /// r.
        r: String = String::from("default"), reload = hot;
        /// s.
        s: String = String::from("default"), reload = hot;
        /// t.
        t: String = String::from("default"), reload = hot;
        /// A bounded number.
        n: u16 = 5, range = 1..=10, reload = hot;
        /// A list (replaced whole by a higher layer).
        list: Vec<u32> = vec![1, 2, 3], reload = hot;
        /// A table (merged key by key).
        weights: BTreeMap<String, u32> = BTreeMap::new(), reload = hot;
    }
}

ouro_config::section! {
    /// Never registered.
    pub struct Unregistered in "unregistered" (version = 1) {
        /// x.
        x: u8 = 0, reload = hot;
    }
}

struct Fx {
    t: tempfile::TempDir,
    dirs: ConfigDirs,
}

impl Fx {
    fn new() -> Self {
        let t = tmp();
        let mut dirs = ConfigDirs::under(t.path());
        dirs.hostname = Some("box1".to_owned());
        Self { t, dirs }
    }
    fn path(&self, rel: &str) -> PathBuf {
        self.t.path().join(rel)
    }
    fn put(&self, rel: &str, content: &str) -> PathBuf {
        let path = self.path(rel);
        write(&path, content);
        path
    }
    fn open(&self) -> (Store, Vec<ConfigWarning>) {
        self.try_open().unwrap()
    }
    fn try_open(&self) -> Result<(Store, Vec<ConfigWarning>), ConfigError> {
        let registry = Registry::builder().with::<Lt>().build().unwrap();
        let opts = OpenOptions::user(ouro_config::app_name!("test"), self.dirs.clone());
        Store::open(&opts, &registry)
    }
    /// All six layers, each overriding one more key.
    fn full_stack(&self) {
        self.put(
            "share/ouro/presets/moinstech.toml",
            "[lt]\np = \"preset\"\nq = \"preset\"\nr = \"preset\"\ns = \"preset\"\nt = \"preset\"\n[lt.weights]\na = 1\nb = 2\n",
        );
        self.put(
            "config/ouro/profiles/dev.toml",
            "[lt]\nq = \"profile\"\nr = \"profile\"\ns = \"profile\"\nt = \"profile\"\n",
        );
        self.put(
            "config/ouro/hosts/box1.toml",
            "[lt]\nr = \"host\"\ns = \"host\"\nt = \"host\"\n",
        );
        self.put(
            "config/ouro/config.toml",
            "[layers]\nprofile = \"dev\"\n[lt]\ns = \"user\"\nt = \"user\"\nlist = [9]\n[lt.weights]\nb = 3\n",
        );
        self.put("run/ouro/runtime.toml", "[lt]\nt = \"runtime\"\n");
    }
}

fn key(raw: &str) -> KeyPath {
    KeyPath::parse(raw).unwrap()
}

fn broken(warnings: &[ConfigWarning]) -> Vec<&ConfigWarning> {
    warnings
        .iter()
        .filter(|w| matches!(w, ConfigWarning::Broken { .. }))
        .collect()
}

#[test]
fn layers_merge_defaults_preset_profile_host_user_runtime() {
    let fx = Fx::new();
    fx.full_stack();
    let (store, warnings) = fx.open();
    assert!(broken(&warnings).is_empty(), "{warnings:?}");
    let lt = store.get::<Lt>().unwrap();
    assert_eq!(
        [lt.p(), lt.q(), lt.r(), lt.s(), lt.t()],
        ["preset", "profile", "host", "user", "runtime"]
    );
}

#[test]
fn arrays_are_replaced_and_tables_merged_key_by_key() {
    let fx = Fx::new();
    fx.full_stack();
    let lt = fx.open().0.get::<Lt>().unwrap();
    assert_eq!(lt.list(), &vec![9]);
    let expected: BTreeMap<String, u32> = [("a".to_owned(), 1), ("b".to_owned(), 3)].into();
    assert_eq!(lt.weights(), &expected);
}

#[test]
fn explain_names_winner_file_line_col_and_every_shadowed_layer() {
    let fx = Fx::new();
    fx.full_stack();
    let (store, _) = fx.open();
    let why = store.explain(&key("lt.t")).unwrap();
    assert_eq!(why.value.as_deref(), Some("\"runtime\""));
    let winner = why.winner.unwrap();
    assert_eq!(winner.layer, Layer::Runtime);
    assert_eq!(
        winner.source,
        Source::File(fx.path("run/ouro/runtime.toml"))
    );
    assert_eq!((winner.line, winner.col), (Some(2), Some(1)));
    let shadowed: Vec<Layer> = why.shadowed.iter().map(|c| c.layer).collect();
    assert_eq!(
        shadowed,
        [
            Layer::User,
            Layer::Host,
            Layer::Profile,
            Layer::Preset,
            Layer::Defaults
        ]
    );
    assert_eq!(why.shadowed[0].value, "\"user\"");
    assert_eq!(
        (why.shadowed[0].line, why.shadowed[0].col),
        (Some(5), Some(1))
    );
    let meta = why.meta.unwrap();
    assert_eq!(meta.name, "t");
    assert!(why.rejected.is_empty());
}

#[test]
fn explain_of_a_default_only_key_names_the_defaults_layer() {
    let fx = Fx::new();
    let (store, _) = fx.open();
    let why = store.explain(&key("lt.n")).unwrap();
    assert_eq!(why.value.as_deref(), Some("5"));
    assert_eq!(
        why.winner.map(|w| (w.layer, w.source)),
        Some((Layer::Defaults, Source::Defaults))
    );
}

#[test]
fn explain_of_an_unknown_key_is_an_error() {
    let fx = Fx::new();
    let (store, _) = fx.open();
    let err = store.explain(&key("lt.nope")).unwrap_err();
    assert!(matches!(err, ConfigError::UnknownKey { .. }), "{err:?}");
}

#[test]
fn the_user_preset_directory_wins_over_the_packaged_one() {
    let fx = Fx::new();
    fx.put(
        "share/ouro/presets/moinstech.toml",
        "[lt]\np = \"packaged\"\n",
    );
    fx.put("config/ouro/presets/moinstech.toml", "[lt]\np = \"mine\"\n");
    assert_eq!(fx.open().0.get::<Lt>().unwrap().p(), "mine");
}

#[test]
fn the_etc_host_file_is_the_host_fallback() {
    let fx = Fx::new();
    fx.put("etc/ouro/hosts/box1.toml", "[lt]\nr = \"etc-host\"\n");
    assert_eq!(fx.open().0.get::<Lt>().unwrap().r(), "etc-host");
}

#[test]
fn a_syntax_error_warns_and_lower_layers_still_apply() {
    let fx = Fx::new();
    fx.put("config/ouro/hosts/box1.toml", "[lt]\ns = \"host\"\n");
    let user = fx.put("config/ouro/config.toml", "[lt]\ns = \n");
    let (store, warnings) = fx.open();
    let found = broken(&warnings);
    assert_eq!(found.len(), 1, "{warnings:?}");
    match found[0] {
        ConfigWarning::Broken {
            layer,
            path,
            line,
            key,
            ..
        } => {
            assert_eq!(*layer, Layer::User);
            assert_eq!(path, &user);
            assert_eq!(*line, Some(2));
            assert_eq!(*key, None);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(store.get::<Lt>().unwrap().s(), "host");
}

#[test]
fn a_wrong_type_warns_names_the_key_and_keeps_the_valid_keys_of_that_file() {
    let fx = Fx::new();
    fx.put("config/ouro/hosts/box1.toml", "[lt]\ns = \"host\"\n");
    fx.put("config/ouro/config.toml", "[lt]\ns = 5\nt = \"user\"\n");
    let (store, warnings) = fx.open();
    let found = broken(&warnings);
    assert_eq!(found.len(), 1, "{warnings:?}");
    match found[0] {
        ConfigWarning::Broken {
            layer,
            key,
            line,
            col,
            ..
        } => {
            assert_eq!(*layer, Layer::User);
            assert_eq!(
                key.as_ref().map(ToString::to_string).as_deref(),
                Some("lt.s")
            );
            assert_eq!((*line, *col), (Some(2), Some(1)));
        }
        other => panic!("{other:?}"),
    }
    let lt = store.get::<Lt>().unwrap();
    assert_eq!(lt.s(), "host");
    assert_eq!(lt.t(), "user");
    let why = store.explain(&key("lt.s")).unwrap();
    assert_eq!(why.rejected.len(), 1);
    assert_eq!(why.rejected[0].contribution.layer, Layer::User);
}

#[test]
fn an_out_of_range_value_warns_and_falls_back() {
    let fx = Fx::new();
    fx.put("config/ouro/config.toml", "[lt]\nn = 99\n");
    let (store, warnings) = fx.open();
    assert_eq!(broken(&warnings).len(), 1, "{warnings:?}");
    assert_eq!(*store.get::<Lt>().unwrap().n(), 5);
}

#[test]
fn an_unknown_key_warns_with_a_suggestion() {
    let fx = Fx::new();
    fx.put("config/ouro/config.toml", "[lt]\nss = \"x\"\n");
    let (_, warnings) = fx.open();
    let unknown: Vec<_> = warnings
        .iter()
        .filter_map(|w| match w {
            ConfigWarning::UnknownKey {
                key, suggestion, ..
            } => Some((key.to_string(), suggestion.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(unknown, [("lt.ss".to_owned(), Some("lt.s".to_owned()))]);
}

#[test]
fn strict_mode_turns_an_unknown_key_into_a_broken_value() {
    let fx = Fx::new();
    fx.put(
        "config/ouro/config.toml",
        "[config]\nstrict = true\n[lt]\nzz = 1\np = \"kept\"\n",
    );
    let (store, warnings) = fx.open();
    let found = broken(&warnings);
    assert_eq!(found.len(), 1, "{warnings:?}");
    assert!(
        matches!(found[0], ConfigWarning::Broken { key: Some(k), .. } if k.to_string() == "lt.zz")
    );
    assert_eq!(store.get::<Lt>().unwrap().p(), "kept");
}

#[test]
fn a_missing_preset_warns() {
    let fx = Fx::new();
    let (_, warnings) = fx.open();
    assert!(warnings.contains(&ConfigWarning::MissingLayerTarget {
        layer: Layer::Preset,
        name: "moinstech".to_owned()
    }));
}

#[test]
fn an_unsafe_hostname_skips_the_host_layer() {
    for bad in ["../x", "a/b", "-x", "Box"] {
        let mut fx = Fx::new();
        fx.dirs.hostname = Some(bad.to_owned());
        fx.put("config/ouro/hosts/box1.toml", "[lt]\nr = \"host\"\n");
        let (store, warnings) = fx.open();
        assert!(
            warnings.contains(&ConfigWarning::UnsafeHostname {
                raw: bad.to_owned()
            }),
            "{bad}"
        );
        assert_eq!(store.get::<Lt>().unwrap().r(), "default");
    }
}

#[test]
fn env_overrides_apply_in_the_runtime_layer() {
    let mut fx = Fx::new();
    fx.put("run/ouro/runtime.toml", "[lt]\nt = \"runtime\"\n");
    fx.dirs.env = vec![("OURO_CONFIG__LT__T".to_owned(), "\"env\"".to_owned())];
    let (store, _) = fx.open();
    assert_eq!(store.get::<Lt>().unwrap().t(), "env");
    let winner = store.explain(&key("lt.t")).unwrap().winner.unwrap();
    assert_eq!(winner.layer, Layer::Runtime);
    assert_eq!(winner.source, Source::Env("OURO_CONFIG__LT__T".to_owned()));
}

#[test]
fn an_env_override_with_a_bare_string_is_taken_as_a_string() {
    let mut fx = Fx::new();
    fx.dirs.env = vec![("OURO_CONFIG__LT__P".to_owned(), "bare words".to_owned())];
    assert_eq!(fx.open().0.get::<Lt>().unwrap().p(), "bare words");
}

#[test]
fn env_overrides_can_be_disabled_by_the_bootstrap_key() {
    let mut fx = Fx::new();
    fx.put(
        "config/ouro/config.toml",
        "[config]\nenv_overrides = false\n",
    );
    fx.dirs.env = vec![("OURO_CONFIG__LT__T".to_owned(), "\"env\"".to_owned())];
    assert_eq!(fx.open().0.get::<Lt>().unwrap().t(), "default");
}

#[test]
fn an_invalid_env_override_is_ignored_with_a_warning() {
    let mut fx = Fx::new();
    fx.dirs.env = vec![("OURO_CONFIG__LT__N".to_owned(), "\"many\"".to_owned())];
    let (store, warnings) = fx.open();
    assert!(
        warnings.iter().any(|w| matches!(w, ConfigWarning::IgnoredOverride { name, .. } if name == "OURO_CONFIG__LT__N")),
        "{warnings:?}"
    );
    assert_eq!(*store.get::<Lt>().unwrap().n(), 5);
}

#[test]
fn programmatic_overrides_win_over_everything() {
    let mut fx = Fx::new();
    fx.full_stack();
    fx.dirs.env = vec![("OURO_CONFIG__LT__T".to_owned(), "\"env\"".to_owned())];
    fx.dirs.overrides = vec![(key("lt.t"), "\"override\"".to_owned())];
    let (store, _) = fx.open();
    assert_eq!(store.get::<Lt>().unwrap().t(), "override");
    assert_eq!(
        store.explain(&key("lt.t")).unwrap().winner.unwrap().source,
        Source::Override
    );
}

#[test]
fn a_file_over_max_file_bytes_is_skipped_with_a_warning() {
    let fx = Fx::new();
    fx.put(
        "config/ouro/config.toml",
        "[config]\nmax_file_bytes = 4096\n",
    );
    let mut big = String::from("[lt]\nr = \"host\"\n");
    big.push_str(&"# padding\n".repeat(500));
    fx.put("config/ouro/hosts/box1.toml", &big);
    let (store, warnings) = fx.open();
    assert!(
        warnings.iter().any(|w| matches!(
            w,
            ConfigWarning::OversizedLayer {
                layer: Layer::Host,
                ..
            }
        )),
        "{warnings:?}"
    );
    assert_eq!(store.get::<Lt>().unwrap().r(), "default");
}

#[test]
fn get_of_an_unregistered_section_is_an_error() {
    let fx = Fx::new();
    let err = fx.open().0.get::<Unregistered>().unwrap_err();
    assert!(
        matches!(err, ConfigError::UnknownNamespace { .. }),
        "{err:?}"
    );
}

#[test]
fn repair_declined_changes_nothing() {
    let fx = Fx::new();
    let user = fx.put("config/ouro/config.toml", "[lt]\ns = \n");
    let (store, _) = fx.open();
    let mut shown = None;
    let outcome = store
        .repair(WritableLayer::User, |plan| {
            shown = Some(plan.clone());
            false
        })
        .unwrap();
    assert_eq!(outcome, RepairOutcome::Declined);
    assert_eq!(shown.unwrap().path, user);
    assert_eq!(std::fs::read_to_string(&user).unwrap(), "[lt]\ns = \n");
    assert_eq!(names(&fx.path("config/ouro")), ["config.toml"]);
}

#[test]
fn repair_of_a_syntax_error_backs_up_byte_identically_then_regenerates() {
    let fx = Fx::new();
    let original = "[lt]\ns = \n# my comment\n";
    let user = fx.put("config/ouro/config.toml", original);
    let (store, _) = fx.open();
    let outcome = store.repair(WritableLayer::User, |_| true).unwrap();
    let RepairOutcome::Repaired { path, backup } = outcome else {
        panic!("{outcome:?}")
    };
    assert_eq!(path, user);
    let backup_name = backup.file_name().unwrap().to_str().unwrap().to_owned();
    assert!(backup_name.starts_with("config.toml.bak-"), "{backup_name}");
    assert_eq!(std::fs::read_to_string(&backup).unwrap(), original);
    assert_eq!(common::mode_of(&backup), 0o600);
    let regenerated = std::fs::read_to_string(&user).unwrap();
    assert!(regenerated.starts_with("# ouro:"), "{regenerated}");
    let (_, warnings) = fx.open();
    assert!(broken(&warnings).is_empty(), "{warnings:?}");
}

#[test]
fn repair_comments_out_only_the_invalid_key() {
    let fx = Fx::new();
    let user = fx.put(
        "config/ouro/config.toml",
        "[lt]\ns = 5\nt = \"user\" # keep me\n",
    );
    let (store, _) = fx.open();
    let mut plan_text = String::new();
    let outcome = store
        .repair(WritableLayer::User, |plan| {
            plan_text = plan.contents.clone();
            true
        })
        .unwrap();
    assert!(
        matches!(outcome, RepairOutcome::Repaired { .. }),
        "{outcome:?}"
    );
    let regenerated = std::fs::read_to_string(&user).unwrap();
    assert_eq!(regenerated, plan_text);
    let lines: Vec<&str> = regenerated.lines().collect();
    assert_eq!(lines[0], "[lt]");
    assert!(
        lines[1].starts_with("# ouro: invalid (") && lines[1].ends_with("): s = 5"),
        "{}",
        lines[1]
    );
    assert_eq!(lines[2], "t = \"user\" # keep me");
    let (store, warnings) = fx.open();
    assert!(broken(&warnings).is_empty(), "{warnings:?}");
    assert_eq!(store.get::<Lt>().unwrap().t(), "user");
}

#[test]
fn repair_of_a_healthy_file_does_nothing() {
    let fx = Fx::new();
    fx.put("config/ouro/config.toml", "[lt]\ns = \"ok\"\n");
    let (store, _) = fx.open();
    let outcome = store
        .repair(WritableLayer::User, |_| panic!("must not ask"))
        .unwrap();
    assert_eq!(outcome, RepairOutcome::NothingToRepair);
}

#[test]
fn repair_refuses_when_the_file_changed_since_open() {
    let fx = Fx::new();
    let user = fx.put("config/ouro/config.toml", "[lt]\ns = \n");
    let (store, _) = fx.open();
    write(&user, "[lt]\ns = \"edited meanwhile\"\n");
    let err = store.repair(WritableLayer::User, |_| true).unwrap_err();
    assert!(matches!(err, ConfigError::Changed { .. }), "{err:?}");
    assert_eq!(
        std::fs::read_to_string(&user).unwrap(),
        "[lt]\ns = \"edited meanwhile\"\n"
    );
    assert_eq!(names(&fx.path("config/ouro")), ["config.toml"]);
}

#[test]
fn repair_of_a_refused_key_in_an_inline_table_keeps_its_valid_siblings() {
    let fx = Fx::new();
    let user = fx.put(
        "config/ouro/config.toml",
        "[lt]\nweights = { a = 1, b = \"bad\" } # keep me\nt = \"user\"\n",
    );
    let (store, warnings) = fx.open();
    assert_eq!(broken(&warnings).len(), 1, "{warnings:?}");
    assert_eq!(store.get::<Lt>().unwrap().weights().get("a"), Some(&1));
    let outcome = store.repair(WritableLayer::User, |_| true).unwrap();
    assert!(
        matches!(outcome, RepairOutcome::Repaired { .. }),
        "{outcome:?}"
    );
    let regenerated = std::fs::read_to_string(&user).unwrap();
    let lines: Vec<&str> = regenerated.lines().collect();
    assert_eq!(lines[0], "[lt]", "{regenerated}");
    assert!(
        lines[1].starts_with("# ouro: invalid (")
            && lines[1].ends_with("): weights = { a = 1, b = \"bad\" } # keep me"),
        "{regenerated}"
    );
    assert!(
        lines[2].starts_with("weights = {")
            && lines[2].contains("a = 1")
            && !lines[2].contains('b')
            && lines[2].ends_with("} # keep me"),
        "{regenerated}"
    );
    assert_eq!(lines[3], "t = \"user\"", "{regenerated}");
    let (store, warnings) = fx.open();
    assert!(broken(&warnings).is_empty(), "{warnings:?}");
    let lt = store.get::<Lt>().unwrap();
    assert_eq!(lt.weights().get("a"), Some(&1), "{regenerated}");
    assert_eq!(lt.t(), "user");
}

#[test]
fn a_fifo_layer_file_is_unreadable_and_does_not_block() {
    let fx = Fx::new();
    let fifo = fx.path("config/ouro/config.toml");
    std::fs::create_dir_all(fifo.parent().unwrap()).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    let dirs = fx.dirs.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let registry = Registry::builder().with::<Lt>().build().unwrap();
        let opts = OpenOptions::user(ouro_config::app_name!("test"), dirs);
        let _ = tx.send(Store::open(&opts, &registry).map(|(_, warnings)| warnings));
    });
    let warnings = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("Store::open blocked on a FIFO")
        .unwrap();
    assert!(
        warnings.iter().any(|w| matches!(
            w,
            ConfigWarning::UnreadableLayer { layer: Layer::User, path, .. } if *path == fifo
        )),
        "{warnings:?}"
    );
}

/// Review N1: a refused key whose quoted name holds a newline cannot break out of the repair
/// comment; after the repair no new key is active and exactly one line is added.
#[test]
fn repair_never_turns_part_of_a_refused_key_into_active_toml() {
    let fx = Fx::new();
    let original = "[lt]\nweights = { a = 1, \"z\\nt = 'injected'\\n#\" = \"bad\" }\n";
    let user = fx.put("config/ouro/config.toml", original);
    let (store, warnings) = fx.open();
    assert_eq!(broken(&warnings).len(), 1, "{warnings:?}");
    assert_eq!(store.get::<Lt>().unwrap().t(), "default");
    let outcome = store.repair(WritableLayer::User, |_| true).unwrap();
    assert!(
        matches!(outcome, RepairOutcome::Repaired { .. }),
        "{outcome:?}"
    );
    let regenerated = std::fs::read_to_string(&user).unwrap();
    assert_eq!(
        regenerated.lines().count(),
        original.lines().count() + 1,
        "{regenerated}"
    );
    assert!(
        regenerated
            .lines()
            .all(|l| !l.trim_start().starts_with("t =")),
        "{regenerated}"
    );
    let (store, warnings) = fx.open();
    assert!(broken(&warnings).is_empty(), "{warnings:?}\n{regenerated}");
    let lt = store.get::<Lt>().unwrap();
    assert_eq!(lt.t(), "default", "{regenerated}");
    assert_eq!(lt.weights().get("a"), Some(&1), "{regenerated}");
    assert_eq!(lt.weights().len(), 1, "{regenerated}");
}
