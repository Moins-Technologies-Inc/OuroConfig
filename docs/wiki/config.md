# `ouro-config` CLI Surface and Benchmarks

## Clap-Free CLI Library (`ouro_config::cli`)

`ouro_config::cli` exposes the command dispatch surface consumed by `ouro-cli` (`ouro config ...`)
without pulling `clap` into `ouro-config`.

- **Feature gating:** `Command::Get { json: true, .. }` and `Command::Schema` use `serde_json`
  and `schemars` only when the `schema` feature is enabled. Without `schema`, both fail closed
  with `CliError::FeatureDisabled { feature: "schema" }` (`ExitCode::USAGE`, exit 2), keeping
  `--no-default-features -F fs,store` free of `serde_json`, `schemars`, `clap`, and `criterion`.
- **Shared exit codes (`ExitCode`):**
  - `0` (`OK`): success
  - `1` (`VALIDATION`): parse, decode, validation, strict unknown-key, or migration failure
  - `2` (`USAGE`): invalid key syntax, missing editor, or disabled optional feature
  - `3` (`IO`): I/O, permission, symlink refusal, read-only trust, or editor failure
  - `4` (`CONFLICT`): concurrent write conflict detected by fingerprint CAS
  - `5` (`NEWER_VERSION`): file contains a namespace with `version > S::VERSION`
  - `6` (`UNTRUSTED`): untrusted or missing required System-trust configuration
  - `75` (`TEMPFAIL`): backing service not responding (`EX_TEMPFAIL`)
- **Editing and repair safety:**
  - `Edit` copies the target layer into a private `0600` temp file (named `.ouro-edit-*.tmp` so
    active watchers ignore it), invokes `$VISUAL` / `$EDITOR`, validates syntax, schema versions,
    typed deserialisation, and `validate()` before writing a `<file>.bak-<unix>` backup and
    atomically replacing the target under a fingerprint CAS.
  - `Repair` prints the planned repair reasons, prompts for confirmation unless `--yes` is set,
    writes `<file>.bak-<unix>` (`0600`, `Expect::Absent`) byte-identical to the broken file, and
    atomically writes the regenerated file.
  - `Migrate` previews upgrades by default; `--write` backs up and atomically replaces each
    upgraded writable layer file.

## Criterion Benchmarks (`benches/config_bench.rs`)

Measured on the build workstation (Linux x86_64, warm filesystem cache, 10 registered sections ×
30 typed keys = 300 registered keys, 660 layer entries across `preset`, `profile`, `host`, `user`,
and `runtime`, `opt-level = 3`, `nice -n 10`).

Because `[dev-dependencies]` enables `fixture-root` for hermetic `fs` tests and `src/lib.rs`
refuses `fixture-root` in release-profile builds (`compile_error!`), the benchmark runs under a
custom `bench-opt` profile (`inherits = "dev"`, `opt-level = 3`, retaining `debug-assertions = true`):

```sh
cargo bench --locked --bench config_bench --features watch \
  --config 'profile.bench-opt.inherits="dev"' \
  --config 'profile.bench-opt.opt-level=3' \
  --profile bench-opt
```

| Benchmark | Workload | Median (`opt-level = 3`, `bench-opt`) | 95% CI |
|---|---|---|---|
| `full_load_300_keys_all_layers` | 300 registered keys across all 5 User-trust layers (660 leaf entries) | 5.11 ms | [4.97 ms, 5.34 ms] |
| `poll_changes_single_file` | Single-file edit in `runtime.toml` drained via inotify + selective reload | 7.36 ms | [6.84 ms, 7.88 ms] |
| `error_relocation_300_keys` | Type mismatch in `user` layer triggering step-4 `FileView` relocation | 6.54 ms | [6.34 ms, 6.86 ms] |

**Observation on the `< 2 ms` full-load target:** The `bench-opt` median (5.11 ms) exceeds the
2 ms target under this 660-entry 5-layer workload with `debug-assertions = true` active; the
primary cost is serialising and re-parsing compiled defaults on every `Store::open` and full
re-parse during reload. Caching compiled default tables per `Registry` is a straightforward
follow-up optimization.
