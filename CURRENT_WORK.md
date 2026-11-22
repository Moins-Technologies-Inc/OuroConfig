# OuroConfig: current work

State: slice 1 of CORE-003 / CORE-003c on `feature/1-ouro-config-slice1` (issues #1, #2). Review round 0 (`REVIEW-slice1.md`) was fixed in round 1, the round-1 reviews in round 2, the round-2 reviews in round 3. Round 4 fixes delta review 3 (Track A, PASS WITH CHANGES: R3-1-R3-6) and the nits of security review 3 (Track B, PASS: B3-n1-B3-n3); both tracks re-review round 4 before merge (hub AGENTS.md section 3.7). Not merged, not pushed.

- Done in slice 1: `ouro_config::fs` (the shared atomic writer, R2), `section!`, the registry, `Trust::User` layering with `explain` and confirmed repair, fail-closed `Trust::System` (E16). Matrix: [FEATURES.md](FEATURES.md).
- Round 4 fixes (RED `a09a624`, then GREEN; table in [docs/plan-delta-slice1.md](docs/plan-delta-slice1.md)):
  - R3-1: only an empty or hard-linked `.ouro.lock` is repaired (re-checked under the repair's lock); a non-empty one is refused and keeps its bytes.
  - R3-3 / B3-n1: the User directory is checked again while the lock is held. R3-6 / B3-n2: a writer that finds the bad lock file busy retries within its `LockPolicy`, then fails closed.
  - R3-2: deterministic race tests through a `flock` hook of the test fake (`tests/fs_lock_race.rs`), plus tests for another uid's lock file, odd markers, `abort` and the setgid group; the reviewer's mutants are caught (table in the plan delta).
  - R3-4: the effective gid comes through `FsOps::getegid`; `grpid` mounts and B3-n3 are documented. R3-5: the `open_trusted` example uses the shipped API.
- Round 3 fixes (RED `cc74edc`, then GREEN):
  - B2-m1: no User-trust handle for root; writes through a User handle need a directory of the effective uid that nobody else can write.
  - R2-1: `open_user` / `create_user` document the permanent `.ouro.lock`; a readable or hard-linked one is repaired safely; examples never use `/tmp`.
  - B2-m2: live temps are marked by a private `.live` marker, so a reader cannot keep a stray alive.
  - B2-m3: one handle kind, one `LockDir::system` (documented; `LockDir::open` is test-only). n1: private lock directory leaf. n2: a directory `.ouro.lock` is `NotRegularFile`. n3: a vanished target's temp goes back to the writer.
  - R2-2: the test fake follows the inode; the `atomic_replace` test is restored. R2-3: `build.rs` refuses `fixture-root` in release-profile builds with debug assertions. VET-1: `cargo vet --locked` passes on an exemptions-only store.
- Round 2 fixes (RED kept in its own commit, then GREEN):
  - N1: repair comments escape every control character, and a final check refuses a regenerated file that would activate a key or change a value (`ConfigError::RepairRefused`).
  - B-M1: commits lock a dedicated lock file, never the directory: `.ouro.lock` (user-owned, `0600`) in User trust, `<dev>-<ino>.lock` in a `LockDir` (`run/ouro/fs-locks`, `0700`, owned by the trusted owner) for privileged writes.
  - B-M2: a failure after the rename is `FsError::CommittedUnverified` (`FsError::is_committed`); the fingerprint comes from the descriptor read back.
  - B-M3: `Dir::open_trusted` checks every component (owner root or trusted, no group or world write without sticky, none at all on the directory written into); writes through `Dir::open_beneath` are refused; a replaced temp is refused before the rename.
  - B-M4: in System trust a named but missing preset or profile fails closed (`ConfigError::MissingLayerTarget`).
  - Minors: live temps are never swept (shared `flock`), the sweep runs under the lock; `Preserve` drops setuid/setgid (`ModeSpec::PreserveIncludingSetId` keeps them) and is re-read under the lock; `Tx` stages are durable; error texts and paths name the temp; `LockPolicy::new` is bounded; `O_NOCTTY` on every file open; refused values are not logged; `fixture-root` fails to compile in release builds.
  - N2: the self dev-dependency has `default-features = false` and the store's test targets require `store`; N3: host-independent host-name tests; N4: the supplementary-group test fails loudly.
- Known limits: root cannot use User trust for writes; the trusted owner, and in User trust the user's own processes, can still hold a lock or a bad lock file (bounded by `LockPolicy`, then `FsError::Lock` or `FsError::Unsafe` naming the file); `ConfigWarning::Broken.reason` still quotes the refused value (redaction of `sensitive` keys is acceptance 9, a later slice); a debug build of a consumer can still enable `fixture-root` (CORE-009 adds the `cargo tree -e features -i ouro-config` gate check on the helper and PAM builds).
- Next slices: `watch`, `schema`, migrations, `Store::apply` writes, `cli`, proptest properties, benches.
- Build host: every cargo run happens on the workstation (hub AGENTS.md section 4).
