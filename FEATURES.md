# ouro-config feature matrix

Status values: Planned, In progress, Review, Done. Every row links its plan in the OuroHub repository (`plans/ouro-core/`); the plan holds the acceptance criteria and the target tests.

| ID | Feature | Plan | Status |
|---|---|---|---|
| CORE-003 | Layered typed configuration (`ouro-config`: `Trust::User`/`Trust::System`, `section!`, `ConfigError`, merge/provenance, `schema`) | [CORE-003-ouro-config.md](https://github.com/Moins-Technologies-Inc/OuroHub/blob/main/plans/ouro-core/CORE-003-ouro-config.md) | In progress (slice 1 merged in PR #5; later slices pending) |
| CORE-003c | Shared atomic filesystem writer (`ouro_config::fs`: `FsOps`, `RealFs`, `Root`, `Dir`, `stage`/`commit`, `discard_staged`, `remove`, `read_back`, `fsync_dir`) | [CORE-003-ouro-config.md](https://github.com/Moins-Technologies-Inc/OuroHub/blob/main/plans/ouro-core/CORE-003-ouro-config.md) | In progress (slice 1 merged in PR #5; post-unlink `CommittedUnverified` tracked in #3) |

## Slice 1 (issues #1, #2)

| Part | Acceptance (CORE-003) | Tests |
|---|---|---|
| `ouro_config::fs`: `FsOps` seam, `RealFs` (rustix, no `unsafe`), `Root`, `Dir::{open_beneath, open_trusted, open_user, create_user}`, `DirTrust`, `LockDir`, `LockPolicy`, `stage`/`Staged::{commit, abort}`, `StageTag::{Random, Tx}`, `staged_files`, `discard_staged`, `remove`, `read_back`, `fsync_dir`, `atomic_replace`, `fingerprint` | 3 (atomicity, symlinked target), 4 (commits serialised per directory, bounded lock), 12 | `tests/fs_dir.rs`, `tests/fs_write.rs`, `tests/fs_faults.rs`, `tests/fs_owner.rs`, `tests/fs_lock.rs`, `tests/fs_lock_scope.rs`, `tests/fs_trusted.rs`, `tests/fs_commit.rs`, `tests/fs_user_dir.rs`, `tests/fs_sweep.rs`, `tests/fs_lock_race.rs` |
| `section!`, `Registry`, `AppName`/`app_name!`, built-in `layers.*`/`config.*` keys | 1 (keys, docs, defaults; schema part pending) | `tests/section.rs` (sealed `Section`, reserved app names: doc tests in `src/section.rs`, `src/macros.rs`) |
| `Trust::User`: `defaults < preset < profile < host < user < runtime`, env and programmatic overrides, bootstrap keys, `explain`, broken files and values warned and skipped, unknown keys, confirmed `repair` with `<file>.bak-<unix>` | 2 (without proptest), 15 (without the CLI) | `tests/user_trust.rs`, `tests/table_checks.rs`, `tests/config_dirs.rs`, `tests/redaction.rs`, unit test in `src/store/repair.rs` |
| `Trust::System`: `/etc/ouro/system.toml` then `/etc/ouro/<app>.toml`, every trust rule, fail closed (E16, a named but missing preset or profile included), env/`$HOME`/XDG ignored | 10, 13 | `tests/system_trust.rs`, `tests/table_checks.rs`, unit test in `src/trust.rs` |
| Platform boundary (source check; hint only) | 16 | `tests/platform_boundary.rs` |

Test runs: the store's test targets declare `required-features = ["store"]`, so `cargo test --no-default-features` runs the `fs` targets against the bare writer (`fs` + `fixture-root`). `tests/fs_owner.rs::preserve_keeps_a_supplementary_group_on_rewrite` needs an account with a supplementary group and fails without one. `tests/fs_owner.rs::preserve_gives_a_target_that_vanished_before_the_commit_to_the_writer` and `preserve_gives_a_vanished_target_the_group_of_a_setgid_directory` need one too. `fixture-root` does not compile in release-profile builds (debug assertions forced on included), so `cargo test --release` is not supported. `cargo vet --locked` checks the `supply-chain/` store (exemptions only).

Not in slice 1 (later slices): `watch` (inotify reload), `schema` (schemars, JSON Schema, form model), migrations, `EnumMap`/`DynamicTable`, `Store::apply` writes with CAS policies and backups, `cli`, proptest merge properties, benches.
