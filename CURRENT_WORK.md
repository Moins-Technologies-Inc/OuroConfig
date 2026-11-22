# OuroConfig: current work

State: slice 1 of CORE-003 / CORE-003c on `feature/1-ouro-config-slice1` (issues #1, #2). Review round 0 (`REVIEW-slice1.md`) was fixed in round 1. Round 2 fixes the delta review 1 (Track A: N1-N4) and the security review (Track B: B-M1-B-M4, B-m1-B-m9); both reviews now need a re-review of round 2 before merge (hub AGENTS.md section 3.7). Not merged, not pushed.

- Done in slice 1: `ouro_config::fs` (the shared atomic writer, R2), `section!`, the registry, `Trust::User` layering with `explain` and confirmed repair, fail-closed `Trust::System` (E16). Matrix: [FEATURES.md](FEATURES.md).
- Round 2 fixes (RED kept in its own commit, then GREEN; the per-finding table is in [docs/plan-delta-slice1.md](docs/plan-delta-slice1.md)):
  - N1: repair comments escape every control character, and a final check refuses a regenerated file that would activate a key or change a value (`ConfigError::RepairRefused`).
  - B-M1: commits lock a dedicated lock file, never the directory: `.ouro.lock` (user-owned, `0600`) in User trust, `<dev>-<ino>.lock` in a `LockDir` (`run/ouro/fs-locks`, `0700`, owned by the trusted owner) for privileged writes.
  - B-M2: a failure after the rename is `FsError::CommittedUnverified` (`FsError::is_committed`); the fingerprint comes from the descriptor read back.
  - B-M3: `Dir::open_trusted` checks every component (owner root or trusted, no group or world write without sticky, none at all on the directory written into); writes through `Dir::open_beneath` are refused; a replaced temp is refused before the rename.
  - B-M4: in System trust a named but missing preset or profile fails closed (`ConfigError::MissingLayerTarget`).
  - Minors: live temps are never swept (shared `flock`), the sweep runs under the lock; `Preserve` drops setuid/setgid (`ModeSpec::PreserveIncludingSetId` keeps them) and is re-read under the lock; `Tx` stages are durable; error texts and paths name the temp; `LockPolicy::new` is bounded; `O_NOCTTY` on every file open; refused values are not logged; `fixture-root` fails to compile in release builds.
  - N2: the self dev-dependency has `default-features = false` and the store's test targets require `store`; N3: host-independent host-name tests; N4: the supplementary-group test fails loudly.
- Known limits: the trusted owner, and in User trust the user's own processes, can still hold a lock (bounded by `LockPolicy`, then `FsError::Lock`); `ConfigWarning::Broken.reason` still quotes the refused value (redaction of `sensitive` keys is acceptance 9, a later slice); a debug build of a consumer can still enable `fixture-root` (CORE-009 adds the `cargo tree -e features -i ouro-config` gate check on the helper and PAM builds).
- Next slices: `watch`, `schema`, migrations, `Store::apply` writes, `cli`, proptest properties, benches.
- Build host: every cargo run happens on the workstation (hub AGENTS.md section 4).
