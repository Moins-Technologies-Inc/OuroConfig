# OuroConfig: current work

State: slice 1 of CORE-003 / CORE-003c on `feature/1-ouro-config-slice1` (issues #1, #2). Review round 0 (`REVIEW-slice1.md`, PASS WITH CHANGES: 4 major, 8 minor) is fixed in round 1 and waits for a delta review. CORE-003c (`ouro_config::fs`) is the root helper's writer, so it also needs a second independent reviewer before merge (hub AGENTS.md section 3.7). Not merged, not pushed.

- Done in slice 1: `ouro_config::fs` (the shared atomic writer, R2), `section!`, the registry, `Trust::User` layering with `explain` and confirmed repair, fail-closed `Trust::System` (E16). Matrix: [FEATURES.md](FEATURES.md).
- Round 1 fixes (RED kept in a separate commit, then GREEN):
  - M1: `fchown` before `fchmod`; the final mode is checked with `fstat` (`FsError::ModeMismatch`).
  - M2: directory lock is `LOCK_EX | LOCK_NB` with a bounded, configurable retry (`fs::LockPolicy` on `Dir`, default 50 x 20 ms), then `FsError::Lock`.
  - M3: a `check =` failure on a table-typed field is blamed on the highest layer contributing its entries; User trust warns and falls back, System trust fails with `Validation` naming the file.
  - M4: System trust lowercases the host name (from `uname` and from fixtures), like User trust.
  - m1: repair keeps the valid siblings of a refused key inside a one-line inline table.
  - m2: User trust refuses a FIFO, socket or device before opening it, and opens non-blocking.
  - m3: `OwnerSpec::Preserve` keeps the existing target's owner and group.
  - m4: rustix, `uname` and the `/etc/ouro`, `/usr/share/ouro` literals moved into `trust`; a source check (`tests/platform_boundary.rs`) covers acceptance 16 (hint only).
  - m5: tests for M1-M4, m2, `ConfigDirs::from_env`, and a meaningful `OURO_HOST` check in System trust.
  - m6: the lock is taken on a fresh descriptor, so two commits through one `Dir` exclude each other.
  - m7: `system` and `hosts` are reserved app names.
  - m8: `Section` is sealed.
- Plan delta for the orchestrator (accepted deviations, new interfaces): [docs/plan-delta-slice1.md](docs/plan-delta-slice1.md).
- Known limit: `cargo test --no-default-features` still builds the library with default features, because the self dev-dependency (`fixture-root`) does not set `default-features = false`; the feature-less library is covered by `cargo check` and `cargo clippy --lib --no-default-features`.
- Next slices: `watch`, `schema`, migrations, `Store::apply` writes, `cli`, proptest properties, benches.
- Build host: every cargo run happens on the workstation (hub AGENTS.md section 4).
