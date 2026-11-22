# CORE-003 slice 1: plan delta (for the hub orchestrator)

The hub plan (`plans/ouro-core/CORE-003-ouro-config.md`, revision 5) and `plans/ouro-core/INTERFACES.md` describe a few interfaces differently from what slice 1 ships. The slice 1 review (round 0, verdict PASS WITH CHANGES) accepted the deviations below. This repository does not edit the hub: the orchestrator carries these items into CORE-003 and INTERFACES.md.

## Accepted deviations (review round 0)

| # | Plan text | Slice 1 | Why |
|---|---|---|---|
| 1 | `OpenOptions` with public `trust` and `dirs` fields | `OpenOptions::user(app, ConfigDirs)` and `OpenOptions::system(app, SystemRoot)`; read-only `app()` and `trust()` | System trust can never be handed XDG directories; the type makes the R9 rule structural. |
| 2 | `Store::get::<S>() -> Arc<S>` | `Store::get::<S>() -> Result<Arc<S>, ConfigError>` (`UnknownNamespace` for an unregistered section) | No panics (owner Q2/Q3), the PAM FFI included. |
| 3 | "Layer file missing -> layer empty" | In System trust a missing `/etc/ouro/system.toml` or `/etc/ouro/<app>.toml` fails closed (`TrustRule::Missing`); preset, profile and host files stay optional | INTERFACES.md: System trust fails closed on any missing file (E16). Packaging (CORE-009, OuroPamSelector) must ship both files. |
| 4 | Repair keeps every valid key byte for byte | Whole-line commenting of a refused key; since round 1 a refused key inside a one-line inline table keeps its valid siblings (the line is commented out and re-emitted without the refused entries) | Round 1 closes the sibling loss (review m1). The re-emitted inline table keeps each valid entry's bytes; only the removed entries and their separators change. |
| 5 | Portable candidate, Linux modules behind `cfg(target_os = "linux")` | `compile_error!` on non-Linux; since round 1 a source check (`tests/platform_boundary.rs`) keeps rustix, `uname`, inotify and the `/etc/ouro` and `/usr/share/ouro` literals inside `fs` and `trust` | Linux-only rule (owner, 2026-11-17). The check is a hint only, as acceptance 16 says. |
| 6 | Directory opens with `O_NOFOLLOW` | `RESOLVE_NO_SYMLINKS` (covers the final component); file opens keep `O_NOFOLLOW` | `O_NOFOLLOW` on a directory turns the refusal into a misleading `ENOTDIR`. |

## Interface changes in review round 1 (to synchronise)

| Item | Change | Consumer note |
|---|---|---|
| `fs::LockPolicy { attempts, backoff }`, `Dir::with_lock_policy`, `Dir::lock_policy` | New (review M2). The directory lock is a non-blocking `flock(LOCK_EX)` on a fresh descriptor (`openat2(dir, ".")`), retried per the policy (default 50 x 20 ms, about 1 s), then `FsError::Lock` (`WouldBlock`). | CORE-009 fills the policy from its own TOML (for example `privileged.lock_attempts`); a held lock fails the D-Bus job instead of hanging it. The plan's failure-table row "flock fails -> FsError::Lock; nothing written" now also covers contention. No `config.*` key was added: the plan's key table is unchanged, and whether the store gets `config.lock_*` keys is an orchestrator decision. |
| Lock scope | Two commits through one `Dir` (two threads) now exclude each other (review m6). | Acceptance 4's "commits serialised per directory" holds per directory, not per open file description. |
| `OwnerSpec::Preserve` | Now keeps the existing target's uid and gid (`fchown` only when they differ from the temp's); a new file belongs to the writer (review m3). Fails with `FsError::Permission` when the writer may not give the file that owner. For `discard_staged`, `Preserve` still means "the effective uid". | Matches `ModeSpec::Preserve`. A root rewrite of a `root:<group> 0640` file keeps its group. |
| `fchown` before `fchmod`, then an `fstat` mode check | Setuid and setgid bits of `ModeSpec::Exact` survive an `OwnerSpec::Exact` (review M1). A mode the kernel did not apply fails with the new `FsError::ModeMismatch { path, expected, actual }` before the commit. | Add the variant to the CORE-009 error mapping. |
| `AppName` | `system` and `hosts` are reserved (review m7). | Compile-time error through `app_name!`. |
| `Section` | Sealed by a hidden supertrait; only `section!` implements it (review m8). | The plan already says "implemented only by `section!`". |
| System-trust host name | Lowercased before validation, from `uname` and from `SystemRoot::with_hostname` (review M4); new fixture helper `SystemRoot::with_uname_hostname`. | Both trusts now read the same `/etc/ouro/hosts/<host>.toml`. |
