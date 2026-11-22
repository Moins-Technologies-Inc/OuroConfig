# OuroConfig: current work

State: slice 1 of CORE-003 / CORE-003c implemented on `feature/1-ouro-config-slice1` (issues #1, #2), waiting for review. Not merged, not pushed.

- Done in slice 1: `ouro_config::fs` (the shared atomic writer, R2), `section!`, the registry, `Trust::User` layering with `explain` and confirmed repair, fail-closed `Trust::System` (E16). Matrix: [FEATURES.md](FEATURES.md).
- Next slices: `watch`, `schema`, migrations, `Store::apply` writes, `cli`, proptest properties, benches.
- Open points for the reviewer:
  - System trust treats a missing `/etc/ouro/system.toml` or `/etc/ouro/<app>.toml` as `Untrusted { rule: Missing }` (INTERFACES.md: fail closed on any missing file); missing preset, profile and host files are optional there.
  - `OpenOptions` takes the User layout or the System root by constructor instead of public `trust`/`dirs` fields, so System trust cannot be handed XDG paths.
  - `Store::get` returns `Result` (unknown section) instead of a bare `Arc`.
  - Repair comments out the whole line range of a refused key; a refused key inside a one-line inline table comments out its siblings on that line too.
- Build host: every cargo run happens on the workstation (hub AGENTS.md section 4).
