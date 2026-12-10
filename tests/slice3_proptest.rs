//! Slice 3 property tests (`proptest`, 256 cases default; respects `PROPTEST_CASES`):
//! merge precedence, unset fallback, key-order independence, and error relocation.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use common::{chmod, tmp, write};
use ouro_config::{
    ConfigDirs, ConfigWarning, ConflictPolicy, Edit, EditOp, KeyPath, Layer, OpenOptions, Registry,
    Store, WritableLayer, WriteMode,
};
use proptest::prelude::*;

ouro_config::section! {
    /// Section for property-based merge tests.
    pub struct PropSec in "prop" (version = 1) {
        /// Integer key.
        x: u16 = 1, range = 1..=1000, reload = hot;
        /// Boolean key.
        flag: bool = false, reload = hot;
        /// String key.
        name: String = String::from("def"), reload = hot;
    }
}

fn registry() -> Registry {
    Registry::builder().with::<PropSec>().build().unwrap()
}

fn layer_path(base: &std::path::Path, layer: Layer) -> std::path::PathBuf {
    match layer {
        Layer::Preset => base.join("config/ouro/presets/moinstech.toml"),
        Layer::Profile => base.join("config/ouro/profiles/work.toml"),
        Layer::Host => base.join("config/ouro/hosts/box1.toml"),
        Layer::User => base.join("config/ouro/config.toml"),
        Layer::Runtime => base.join("run/ouro/runtime.toml"),
        Layer::Defaults | Layer::System => unreachable!(),
    }
}

const LAYERS: [Layer; 5] = [
    Layer::Preset,
    Layer::Profile,
    Layer::Host,
    Layer::User,
    Layer::Runtime,
];

fn write_stack(
    base: &std::path::Path,
    x_vals: [Option<u16>; 5],
    flag_vals: [Option<bool>; 5],
    name_vals: [Option<&str>; 5],
    reverse_keys: bool,
) -> ConfigDirs {
    let mut dirs = ConfigDirs::under(base);
    dirs.hostname = Some("box1".to_owned());
    for (idx, &layer) in LAYERS.iter().enumerate() {
        let mut lines = Vec::new();
        if let Some(v) = x_vals[idx] {
            lines.push(format!("x = {v}"));
        }
        if let Some(v) = flag_vals[idx] {
            lines.push(format!("flag = {v}"));
        }
        if let Some(v) = name_vals[idx] {
            lines.push(format!("name = \"{v}\""));
        }
        if reverse_keys {
            lines.reverse();
        }
        let mut body = String::new();
        if layer == Layer::User {
            body.push_str("[layers]\nprofile = \"work\"\n[config]\nwrite_backups = false\n");
        }
        if !lines.is_empty() {
            body.push_str("[prop]\n");
            for l in lines {
                body.push_str(&l);
                body.push('\n');
            }
        }
        if !body.is_empty() {
            let p = layer_path(base, layer);
            write(&p, &body);
            chmod(p.parent().unwrap(), 0o700);
        }
    }
    dirs
}

fn opt_u16() -> impl Strategy<Value = Option<u16>> {
    prop::option::of(1u16..=1000u16)
}

fn opt_bool() -> impl Strategy<Value = Option<bool>> {
    prop::option::of(any::<bool>())
}

fn opt_name() -> impl Strategy<Value = Option<&'static str>> {
    prop::option::of(prop_oneof![
        Just("alpha"),
        Just("beta"),
        Just("gamma"),
        Just("delta"),
    ])
}

fn prop_config() -> ProptestConfig {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(256);
    ProptestConfig::with_cases(cases)
}

proptest! {
    #![proptest_config(prop_config())]

    #[test]
    fn prop_merged_value_equals_highest_defining_layer(
        x_vals in prop::array::uniform5(opt_u16()),
        flag_vals in prop::array::uniform5(opt_bool()),
        name_vals in prop::array::uniform5(opt_name()),
    ) {
        let dir = tmp();
        let dirs = write_stack(dir.path(), x_vals, flag_vals, name_vals, false);
        let opts = OpenOptions::user(ouro_config::app_name!("prop"), dirs);
        let (store, _) = Store::open(&opts, &registry()).unwrap();
        let sec = store.get::<PropSec>().unwrap();

        let expected_x = x_vals.iter().enumerate().rev().find_map(|(i, v)| v.map(|val| (LAYERS[i], val)));
        let (exp_x_layer, exp_x_val) = expected_x.unwrap_or((Layer::Defaults, 1));
        prop_assert_eq!(*sec.x(), exp_x_val);
        let explain_x = store.explain(&KeyPath::parse("prop.x").unwrap()).unwrap();
        prop_assert_eq!(explain_x.winner.unwrap().layer, exp_x_layer);

        let expected_flag = flag_vals.iter().rev().flatten().next().copied().unwrap_or(false);
        prop_assert_eq!(*sec.flag(), expected_flag);

        let expected_name = name_vals.iter().rev().flatten().next().copied().unwrap_or("def");
        prop_assert_eq!(sec.name(), expected_name);
    }

    #[test]
    fn prop_unset_restores_next_lower_layer(
        x_vals in prop::array::uniform5(opt_u16()),
    ) {
        let dir = tmp();
        let dirs = write_stack(dir.path(), x_vals, [None; 5], [None; 5], false);
        let opts = OpenOptions::user(ouro_config::app_name!("prop"), dirs);
        let (mut store, _) = Store::open(&opts, &registry()).unwrap();

        // Pick highest writable defining layer among Host(2), User(3), Runtime(4)
        let target = [
            (4usize, WritableLayer::Runtime),
            (3usize, WritableLayer::User),
            (2usize, WritableLayer::Host),
        ]
        .into_iter()
        .find(|(idx, _)| x_vals[*idx].is_some());

        if let Some((idx, wlayer)) = target {
            let key = KeyPath::parse("prop.x").unwrap();
            store
                .apply(
                    wlayer,
                    &[Edit { key: &key, op: EditOp::Unset }],
                    WriteMode::Write,
                    ConflictPolicy::Report,
                )
                .unwrap();
            let mut expected_vals = x_vals;
            expected_vals[idx] = None;
            let expected = expected_vals.iter().rev().flatten().next().copied().unwrap_or(1);
            prop_assert_eq!(*store.get::<PropSec>().unwrap().x(), expected);
        }
    }

    #[test]
    fn prop_merge_independent_of_key_order(
        x_vals in prop::array::uniform5(opt_u16()),
        flag_vals in prop::array::uniform5(opt_bool()),
        name_vals in prop::array::uniform5(opt_name()),
    ) {
        let dir1 = tmp();
        let dirs1 = write_stack(dir1.path(), x_vals, flag_vals, name_vals, false);
        let (s1, _) = Store::open(&OpenOptions::user(ouro_config::app_name!("prop"), dirs1), &registry()).unwrap();

        let dir2 = tmp();
        let dirs2 = write_stack(dir2.path(), x_vals, flag_vals, name_vals, true);
        let (s2, _) = Store::open(&OpenOptions::user(ouro_config::app_name!("prop"), dirs2), &registry()).unwrap();

        let sec1 = s1.get::<PropSec>().unwrap();
        let sec2 = s2.get::<PropSec>().unwrap();
        prop_assert_eq!(*sec1.x(), *sec2.x());
        prop_assert_eq!(*sec1.flag(), *sec2.flag());
        prop_assert_eq!(sec1.name(), sec2.name());
    }

    #[test]
    fn prop_error_relocation_names_culprit_layer(
        mut x_vals in prop::array::uniform5(opt_u16()),
        culprit_idx in 0usize..5usize,
        bad_kind in any::<bool>(),
    ) {
        // Ensure no higher layer shadows the culprit so the bad value actually triggers relocation
        for slot in x_vals.iter_mut().skip(culprit_idx) {
            *slot = None;
        }
        let dir = tmp();
        let dirs = write_stack(dir.path(), x_vals, [None; 5], [None; 5], false);
        let culprit_layer = LAYERS[culprit_idx];
        let p = layer_path(dir.path(), culprit_layer);
        let mut body = std::fs::read_to_string(&p).unwrap_or_default();
        if bad_kind {
            body.push_str("\n[prop]\nx = \"not_a_u16\"\n");
        } else {
            body.push_str("\n[prop]\nx = 9999\n");
        }
        write(&p, &body);
        chmod(p.parent().unwrap(), 0o700);

        let opts = OpenOptions::user(ouro_config::app_name!("prop"), dirs);
        let (_store, warnings) = Store::open(&opts, &registry()).unwrap();
        let found = warnings.iter().any(|w| {
            matches!(w, ConfigWarning::Broken { layer, .. } if *layer == culprit_layer)
        });
        prop_assert!(found, "expected Broken warning for {culprit_layer:?}, got {warnings:?}");
    }
}
