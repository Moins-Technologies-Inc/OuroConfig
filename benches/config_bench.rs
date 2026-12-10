//! Criterion performance benchmarks for `ouro-config` (CORE-003 Slice 6, acceptance 8).
//!
//! Covers:
//! 1. Full load of 300 keys across all User-trust layers (`< 2 ms` release warm-cache target).
//! 2. `poll_changes` with one changed file (`watch` feature).
//! 3. Error relocation cost (step-4 `FileView` culprit isolation on a type mismatch).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    missing_docs,
    reason = "criterion benchmarks"
)]

use std::fmt::Write as _;
use std::fs;
use std::hint::black_box;
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use criterion::{Criterion, criterion_group, criterion_main};
use ouro_config::{ConfigDirs, OpenOptions, Registry, Store, app_name};

macro_rules! bench_section {
    ($name:ident, $ns:literal) => {
        ouro_config::section! {
            /// Benchmark section with 30 typed keys.
            pub struct $name in $ns (version = 1) {
                /// Key 01.
                k01: u32 = 1, range = 0..=10000, reload = hot;
                /// Key 02.
                k02: u32 = 2, range = 0..=10000, reload = hot;
                /// Key 03.
                k03: u32 = 3, range = 0..=10000, reload = hot;
                /// Key 04.
                k04: u32 = 4, range = 0..=10000, reload = hot;
                /// Key 05.
                k05: u32 = 5, range = 0..=10000, reload = hot;
                /// Key 06.
                k06: u32 = 6, range = 0..=10000, reload = hot;
                /// Key 07.
                k07: u32 = 7, range = 0..=10000, reload = hot;
                /// Key 08.
                k08: u32 = 8, range = 0..=10000, reload = hot;
                /// Key 09.
                k09: u32 = 9, range = 0..=10000, reload = hot;
                /// Key 10.
                k10: u32 = 10, range = 0..=10000, reload = hot;
                /// Key 11.
                k11: bool = false, reload = hot;
                /// Key 12.
                k12: bool = true, reload = hot;
                /// Key 13.
                k13: bool = false, reload = hot;
                /// Key 14.
                k14: bool = true, reload = hot;
                /// Key 15.
                k15: bool = false, reload = hot;
                /// Key 16.
                k16: bool = true, reload = hot;
                /// Key 17.
                k17: bool = false, reload = hot;
                /// Key 18.
                k18: bool = true, reload = hot;
                /// Key 19.
                k19: bool = false, reload = hot;
                /// Key 20.
                k20: bool = true, reload = hot;
                /// Key 21.
                k21: String = String::from("alpha"), reload = hot;
                /// Key 22.
                k22: String = String::from("beta"), reload = hot;
                /// Key 23.
                k23: String = String::from("gamma"), reload = hot;
                /// Key 24.
                k24: String = String::from("delta"), reload = hot;
                /// Key 25.
                k25: String = String::from("epsilon"), reload = hot;
                /// Key 26.
                k26: String = String::from("zeta"), reload = hot;
                /// Key 27.
                k27: String = String::from("eta"), reload = hot;
                /// Key 28.
                k28: String = String::from("theta"), reload = hot;
                /// Key 29.
                k29: String = String::from("iota"), reload = hot;
                /// Key 30.
                k30: String = String::from("kappa"), reload = hot;
            }
        }
    };
}

bench_section!(Sec0, "sec0");
bench_section!(Sec1, "sec1");
bench_section!(Sec2, "sec2");
bench_section!(Sec3, "sec3");
bench_section!(Sec4, "sec4");
bench_section!(Sec5, "sec5");
bench_section!(Sec6, "sec6");
bench_section!(Sec7, "sec7");
bench_section!(Sec8, "sec8");
bench_section!(Sec9, "sec9");

fn bench_registry() -> Registry {
    Registry::builder()
        .with::<Sec0>()
        .with::<Sec1>()
        .with::<Sec2>()
        .with::<Sec3>()
        .with::<Sec4>()
        .with::<Sec5>()
        .with::<Sec6>()
        .with::<Sec7>()
        .with::<Sec8>()
        .with::<Sec9>()
        .build()
        .expect("bench registry")
}

fn layer_toml(offset: u32, sections: &[usize]) -> String {
    let mut s = String::with_capacity(4096);
    for &idx in sections {
        let _ = writeln!(s, "[sec{idx}]");
        for k in 1..=10 {
            let _ = writeln!(s, "k{k:02} = {}", offset + k);
        }
        for k in 11..=20 {
            let _ = writeln!(s, "k{k:02} = {}", (k + offset).is_multiple_of(2));
        }
        for k in 21..=30 {
            let _ = writeln!(s, "k{k:02} = \"val-{offset}-{k}\"");
        }
    }
    s
}

fn setup_all_layers(watch: bool, inject_error: bool) -> (tempfile::TempDir, ConfigDirs) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base = tmp.path();
    for rel in [
        "config/ouro/presets",
        "config/ouro/profiles",
        "config/ouro/hosts",
        "run/ouro",
    ] {
        fs::create_dir_all(base.join(rel)).unwrap();
    }
    for rel in ["config/ouro", "config/ouro/hosts", "run/ouro"] {
        fs::set_permissions(base.join(rel), fs::Permissions::from_mode(0o700)).unwrap();
    }

    // Preset sets all 10 sections (300 keys).
    let all: Vec<usize> = (0..10).collect();
    fs::write(
        base.join("config/ouro/presets/moinstech.toml"),
        layer_toml(10, &all),
    )
    .unwrap();
    // Profile overrides half the sections.
    fs::write(
        base.join("config/ouro/profiles/workstation.toml"),
        layer_toml(20, &[0, 2, 4, 6, 8]),
    )
    .unwrap();
    // Host overrides 3 sections.
    fs::write(
        base.join("config/ouro/hosts/benchhost.toml"),
        layer_toml(30, &[1, 5, 9]),
    )
    .unwrap();

    // User layer selects profile + watch flag + overrides 3 sections.
    let mut user_toml = format!(
        "[layers]\npreset = \"moinstech\"\nprofile = \"workstation\"\n[config]\nwatch = {watch}\nreload_debounce_ms = 20\n"
    );
    user_toml.push_str(&layer_toml(40, &[0, 3, 7]));
    if inject_error {
        user_toml.push_str("\n[sec9]\nk01 = \"wrong-type\"\n");
    }
    fs::write(base.join("config/ouro/config.toml"), user_toml).unwrap();

    // Runtime layer overrides 1 section.
    fs::write(base.join("run/ouro/runtime.toml"), layer_toml(50, &[0])).unwrap();

    let mut dirs = ConfigDirs::under(base);
    dirs.hostname = Some("benchhost".into());
    (tmp, dirs)
}

fn bench_full_load_300_keys(c: &mut Criterion) {
    let (_tmp, dirs) = setup_all_layers(false, false);
    let reg = bench_registry();
    let opts = OpenOptions::user(app_name!("bench"), dirs);

    c.bench_function("full_load_300_keys_all_layers", |b| {
        b.iter(|| {
            let (store, warnings) = Store::open(black_box(&opts), black_box(&reg)).unwrap();
            assert!(warnings.is_empty());
            black_box(store.get::<Sec0>().unwrap());
        });
    });
}

fn bench_poll_changes_single_file(c: &mut Criterion) {
    let (_tmp, dirs) = setup_all_layers(true, false);
    let reg = bench_registry();
    let runtime_path = dirs.runtime_dir.as_ref().unwrap().join("runtime.toml");
    let opts = OpenOptions::user(app_name!("bench"), dirs);
    let (mut store, _) = Store::open(&opts, &reg).unwrap();
    let mut tick = 100_u32;

    c.bench_function("poll_changes_single_file", |b| {
        b.iter_custom(|iters| {
            let mut total = Duration::ZERO;
            for _ in 0..iters {
                tick = tick.wrapping_add(1);
                let content = format!("[sec0]\nk01 = {}\n", 100 + (tick % 9000));
                fs::write(&runtime_path, content).unwrap();
                let _ = store.poll_changes().unwrap();
                std::thread::sleep(Duration::from_millis(25));
                let start = Instant::now();
                let changed = store.poll_changes().unwrap();
                total += start.elapsed();
                assert!(changed.is_some());
                black_box(changed);
            }
            total
        });
    });
}

fn bench_error_relocation(c: &mut Criterion) {
    let (_tmp, dirs) = setup_all_layers(false, true);
    let reg = bench_registry();
    let opts = OpenOptions::user(app_name!("bench"), dirs);

    c.bench_function("error_relocation_300_keys", |b| {
        b.iter(|| {
            let (store, warnings) = Store::open(black_box(&opts), black_box(&reg)).unwrap();
            assert!(!warnings.is_empty());
            black_box((store, warnings));
        });
    });
}

fn configure_criterion() -> Criterion {
    Criterion::default()
        .warm_up_time(Duration::from_secs(1))
        .measurement_time(Duration::from_secs(3))
        .sample_size(20)
}

criterion_group! {
    name = benches;
    config = configure_criterion();
    targets = bench_full_load_300_keys, bench_poll_changes_single_file, bench_error_relocation
}
criterion_main!(benches);
