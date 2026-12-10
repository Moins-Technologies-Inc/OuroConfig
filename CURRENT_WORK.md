# OuroConfig: current work

State: `CORE-003` (all 6 slices: `#1`, `#20`, `#22`, `#9`, `#10`, `#11`, `#12`) and `CORE-003c` (`#2`, `#3`, `#4`) are **Done** on `main`. Matrix: [FEATURES.md](FEATURES.md).

## Completed on `main`

- **Slice 1 (`#1`, `#2`, PR #5):** `ouro_config::fs` (shared atomic writer, R2), `section!`, `Registry`, `Trust::User` layering with `explain` and confirmed `repair`, fail-closed `Trust::System` (E16).
- **Slice 1 follow-ups (`#3` PR #6, `#4` PR #7 + lock-retry bound):** post-unlink `fsync_dir` failure reported as `CommittedUnverified`; lock and repair retry bounds pinned (`tests/fs_lock_race.rs`), FIFO `.ouro.lock` refusal pinned (`tests/fs_user_dir.rs`), repair/grpid doc wording and 100-col wrap (`src/fs/lock.rs`, `src/fs/ops.rs`, `src/fs/writer.rs`), status docs synced.
- **Slice 2a (`#20`, PR #21):** `KeyEnum`, `EnumMap`, `DynamicTable`, `section!` metadata, `section_type!`, `registry!`, `Store::list`, E14 rev-4 `#![doc(test(attr(forbid(unsafe_code))))]`.
- **Slice 2b (`#22`, PR #23):** `SecretRef`, `NonSecret`, `DecodeErrorKind`, redacting `Debug`, migrations, `ouro_config::toml` spanned helpers, `Section::FileView`.
- **Slice 3 (`#9`, PR #25):** format-preserving `Store::apply` writes, CAS `Report`/`Reapply`, write backups, proptest merge properties.
- **Slice 4 (`#10`, PR #26):** inotify hot reload (`watch` feature), `ChangeSet`, `watch_extra`, selective re-deserialisation.
- **Slice 5 (`#11`, PR #24):** JSON Schema draft-07 and toolkit-neutral `FormModel` (`schema` feature, excluded from `default`).
- **Slice 6 (`#12`, PR #27):** `ouro_config::cli` library surface and criterion performance benchmarks (`benches/config_bench.rs`).

## Open follow-ups

- `#14`: `fs` follow-up test gaps from the review of PR #6 (FIFO time bound, durable-true Display, socket target, split `tests/fs_commit.rs`).
- `#18`: fix broken/ambiguous private intra-doc links and add runnable doctests (PR #19 open).

## Known limits

- Root cannot use `Trust::User` for writes; the trusted owner, and in User trust the user own processes, can still hold a lock or a bad lock file (bounded by `LockPolicy`, then `FsError::Lock` or `FsError::Unsafe` naming the file).
- A debug build of a consumer can still enable `fixture-root` (release builds fail to compile via `build.rs` / `src/lib.rs`; CORE-009 adds the `cargo tree -e features -i ouro-config` gate check on helper and PAM builds).
- Build host: every cargo run happens on the workstation (hub AGENTS.md section 4).
