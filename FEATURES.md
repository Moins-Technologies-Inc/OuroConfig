# ouro-config feature matrix

Status values: Planned, In progress, Review, Done. Every row links its plan in the OuroHub repository (`plans/ouro-core/`); the plan holds the acceptance criteria and the target tests.

| ID | Feature | Plan | Status |
|---|---|---|---|
| CORE-003 | Layered typed configuration (`ouro-config`: `Trust::User`/`Trust::System`, `section!`, `ConfigError`, merge/provenance, `Store::apply`, `watch`, `schema`, `cli`) | [CORE-003-ouro-config.md](https://github.com/Moins-Technologies-Inc/OuroHub/blob/main/plans/ouro-core/CORE-003-ouro-config.md) | Done (slices 1-6 merged on `main`: PR #5, #21, #23, #25, #26, #24, #27) |
| CORE-003c | Shared atomic filesystem writer (`ouro_config::fs`: `FsOps`, `RealFs`, `Root`, `Dir`, `stage`/`commit`, `discard_staged`, `remove`, `read_back`, `fsync_dir`) | [CORE-003-ouro-config.md](https://github.com/Moins-Technologies-Inc/OuroHub/blob/main/plans/ouro-core/CORE-003-ouro-config.md) | Done (PR #5; post-unlink `CommittedUnverified` in PR #6; follow-ups in PR #7 / #4) |

## Delivered slices

| Slice | Issues / PRs | Part | Acceptance (CORE-003) | Tests |
|---|---|---|---|---|
| 1 | `#1`, `#2`, `#3`, `#4` (PR #5, #6, #7) | `ouro_config::fs`: `FsOps` seam, `RealFs` (rustix, no `unsafe`), `Root`, `Dir::{open_beneath, open_trusted, open_user, create_user}`, `DirTrust`, `LockDir`, `LockPolicy`, `stage`/`Staged::{commit, abort}`, `StageTag::{Random, Tx}`, `staged_files`, `discard_staged`, `remove`, `read_back`, `fsync_dir`, `atomic_replace`, `fingerprint` | 3, 4, 12 | `tests/fs_dir.rs`, `tests/fs_write.rs`, `tests/fs_faults.rs`, `tests/fs_owner.rs`, `tests/fs_lock.rs`, `tests/fs_lock_scope.rs`, `tests/fs_trusted.rs`, `tests/fs_commit.rs`, `tests/fs_remove_guards.rs`, `tests/fs_user_dir.rs`, `tests/fs_sweep.rs`, `tests/fs_lock_race.rs` |
| 1 | `#1` (PR #5) | `section!`, `Registry`, `AppName`/`app_name!`, built-in `layers.*`/`config.*` keys, `Trust::User` layering (`defaults < preset < profile < host < user < runtime`) with `explain` and confirmed `repair`, fail-closed `Trust::System` (E16), platform boundary | 1, 2, 10, 13, 15, 16 | `tests/section.rs`, `tests/user_trust.rs`, `tests/system_trust.rs`, `tests/table_checks.rs`, `tests/config_dirs.rs`, `tests/redaction.rs`, `tests/platform_boundary.rs` |
| 2a | `#20` (PR #21) | `KeyEnum`, `EnumMap`, `DynamicTable`, `section!` metadata, `section_type!`, `registry!`, `Store::list`, E14 rev-4 `forbid(unsafe_code)` doctests | 1, 5, 14 | `tests/slice2a.rs` |
| 2b | `#22` (PR #23) | `SecretRef`, `NonSecret`, `DecodeErrorKind`, redacting `Debug`, migrations, `ouro_config::toml` spanned helpers, `Section::FileView` | 6, 8, 9 | `tests/slice2b_secrets.rs`, `tests/slice2b_toml_fileview.rs`, `tests/slice2b_migrations.rs`, `tests/slice2b_versions.rs` |
| 3 | `#9` (PR #25) | Format-preserving `Store::apply` writes, CAS `Report`/`Reapply`, write backups, proptest merge properties | 2, 7 | `tests/slice3_golden.rs`, `tests/slice3_apply.rs`, `tests/slice3_concurrency.rs`, `tests/slice3_proptest.rs` |
| 4 | `#10` (PR #26) | Inotify hot reload (`watch` feature), `ChangeSet`, `watch_extra`, selective re-deserialisation | 11, 14 | `tests/watch.rs`, `tests/watch_lifecycle.rs` |
| 5 | `#11` (PR #24) | JSON Schema draft-07 (`schema_json`) and toolkit-neutral `FormModel` (`schema` feature, excluded from `default`) | 1, 11 | `tests/slice5_schema.rs`, `tests/slice5_form_model.rs` |
| 6 | `#12` (PR #27) | `ouro_config::cli` library surface and criterion performance benchmarks | 15, 17 | `tests/slice6_cli.rs`, `tests/slice6_cli_extra.rs`, `benches/config_bench.rs` |

Test runs: the store test targets declare `required-features = ["store"]`, watch targets require `watch`, and schema targets require `schema`. `cargo test --no-default-features` runs the `fs` targets against the bare writer (`fs` + `fixture-root`); `cargo test --all-features` runs every feature target. `tests/fs_owner.rs::preserve_keeps_a_supplementary_group_on_rewrite`, `preserve_gives_a_target_that_vanished_before_the_commit_to_the_writer`, and `preserve_gives_a_vanished_target_the_group_of_a_setgid_directory` need an account with a supplementary group and fail without one. `fixture-root` does not compile in release-profile builds (debug assertions forced on included), so `cargo test --release` is not supported. `cargo vet --locked` checks the `supply-chain/` store (exemptions only).
