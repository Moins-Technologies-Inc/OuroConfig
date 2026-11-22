//! The crate's own namespaces `layers` and `config` (CORE-003 key table; bootstrap keys).

use crate::error::FieldErrorKind;

/// Largest allowed `config.max_file_bytes` (also the read cap of the bootstrap pass).
pub(crate) const MAX_FILE_BYTES_LIMIT: u32 = 4_194_304;

crate::section! {
    /// Layer selection (bootstrap keys: read from runtime > user > host files before the merge).
    pub struct LayersConfig in "layers" (version = 1) {
        /// Preset applied above the compiled defaults (`presets/<name>.toml`).
        preset: String = String::from("moinstech"), check = check_preset, reload = hot, ui = choice;
        /// Profile applied above the preset (`profiles/<name>.toml`); empty = none.
        profile: String = String::new(), check = check_profile, reload = hot, ui = choice;
    }
}

crate::section! {
    /// Behaviour of the configuration system itself.
    pub struct ConfigSection in "config" (version = 1) {
        /// Unknown keys are errors instead of warnings (bootstrap key).
        strict: bool = false, reload = hot, ui = toggle;
        /// Honour `OURO_CONFIG__<NS>__<KEY>` variables (User trust; bootstrap key, files only).
        env_overrides: bool = true, reload = restart, ui = toggle;
        /// Watch layer directories for changes (bootstrap key, files only).
        watch: bool = true, reload = restart, ui = toggle;
        /// Largest layer file read, in bytes (System trust: fixed 1 MiB; bootstrap key).
        max_file_bytes: u32 = 1_048_576, range = 4096..=4_194_304, reload = hot;
        /// Debounce of reloads after a change, in milliseconds.
        reload_debounce_ms: u32 = 150, range = 20..=2000, reload = hot;
        /// Keep `<file>.bak-<unix>` on every write.
        write_backups: bool = true, reload = hot, ui = toggle;
        /// Backups kept per file; the oldest are removed.
        backup_keep: u16 = 5, range = 1..=100, reload = hot;
        /// Re-applications after a write conflict with `ConflictPolicy::Reapply`.
        write_retries: u8 = 1, range = 0..=5, reload = hot;
        /// Mode of newly created files: `"0600"` or `"0644"`.
        new_file_mode: String = String::from("0600"), check = check_new_file_mode, reload = hot, ui = choice;
    }
}

/// `[a-z][a-z0-9_-]{0,47}`.
pub(crate) fn valid_layer_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 48
        && bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// `layers.preset` rule.
fn check_preset(name: &str) -> Result<(), FieldErrorKind> {
    if valid_layer_name(name) {
        Ok(())
    } else {
        Err(FieldErrorKind::InvalidFormat {
            expected: "[a-z][a-z0-9_-]{0,47}",
        })
    }
}

/// `layers.profile` rule: empty or a layer name.
fn check_profile(name: &str) -> Result<(), FieldErrorKind> {
    if name.is_empty() {
        Ok(())
    } else {
        check_preset(name)
    }
}

/// `config.new_file_mode` rule.
fn check_new_file_mode(mode: &str) -> Result<(), FieldErrorKind> {
    if mode == "0600" || mode == "0644" {
        Ok(())
    } else {
        Err(FieldErrorKind::InvalidFormat {
            expected: "\"0600\" or \"0644\"",
        })
    }
}
