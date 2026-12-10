//! User-trust layer discovery and reading (XDG layout, first existing file wins).

use std::collections::BTreeSet;
use std::io::Read;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use super::dirs::{ConfigDirs, ENV_PREFIX, safe_hostname};
use super::layers::{Bootstrap, LayerFile, LayerInput, parse_leaves, single_value};
use crate::builtin::MAX_FILE_BYTES_LIMIT;
use crate::error::ConfigWarning;
use crate::key::{KeyPath, Layer, Source};
use crate::secret::{redact_env_name, redact_key_path, redact_segment};
use crate::section::Registry;

/// Everything User trust read, in precedence order (defaults excluded).
pub(crate) struct UserLayers {
    pub(crate) inputs: Vec<LayerInput>,
    pub(crate) files: Vec<LayerFile>,
    pub(crate) bootstrap: Bootstrap,
}

/// A candidate file: path and whether `repair` may rewrite it.
struct Candidate {
    path: PathBuf,
    writable: bool,
}

/// Read every User-trust layer from `dirs`.
pub(crate) fn collect(
    dirs: &ConfigDirs,
    registry: &Registry,
    sensitive_ns: &BTreeSet<&'static str>,
    sensitive_keys: &BTreeSet<KeyPath>,
    known_keys: &BTreeSet<KeyPath>,
    warnings: &mut Vec<ConfigWarning>,
) -> UserLayers {
    let mut files = Vec::new();
    let config = dirs.config_dir.as_deref();
    let bootstrap_cap = u64::from(MAX_FILE_BYTES_LIMIT);

    let host = match dirs.hostname.as_deref() {
        Some(name) if safe_hostname(name) => {
            let file = format!("{name}.toml");
            let candidates = [
                config.map(|c| user_candidate(c.join("hosts").join(&file))),
                Some(system_candidate(dirs.etc_dir.join("hosts").join(&file))),
            ];
            read_first(Layer::Host, candidates, bootstrap_cap, warnings, &mut files)
        }
        Some(name) => {
            let shown = redact_segment(name);
            tracing::warn!(raw = %shown, "config.unsafe_hostname");
            warnings.push(ConfigWarning::UnsafeHostname { raw: shown });
            None
        }
        None => None,
    };
    let user = read_first(
        Layer::User,
        [config.map(|c| user_candidate(c.join("config.toml")))],
        bootstrap_cap,
        warnings,
        &mut files,
    );
    let runtime = read_first(
        Layer::Runtime,
        [dirs
            .runtime_dir
            .as_deref()
            .map(|r| user_candidate(r.join("runtime.toml")))],
        bootstrap_cap,
        warnings,
        &mut files,
    );

    let mut early: Vec<LayerInput> = [host, user, runtime].into_iter().flatten().collect();
    let first = Bootstrap::from_inputs(&early.iter().rev().collect::<Vec<_>>());
    early.retain(|input| within_cap(input, &files, first.max_file_bytes, warnings));
    let bootstrap = Bootstrap::from_inputs(&early.iter().rev().collect::<Vec<_>>());

    let mut inputs = Vec::new();
    let mut named = |layer: Layer, sub: &str, name: &str, files: &mut Vec<LayerFile>| {
        let file = format!("{name}.toml");
        let candidates = [
            config.map(|c| user_candidate(c.join(sub).join(&file))),
            Some(system_candidate(dirs.share_dir.join(sub).join(&file))),
        ];
        let found = read_first(layer, candidates, bootstrap.max_file_bytes, warnings, files);
        if found.is_none() {
            tracing::warn!(layer = %layer, name = %name, "config.layer_target_missing");
            warnings.push(ConfigWarning::MissingLayerTarget {
                layer,
                name: name.to_owned(),
            });
        }
        found
    };
    inputs.extend(named(
        Layer::Preset,
        "presets",
        &bootstrap.preset,
        &mut files,
    ));
    if let Some(profile) = &bootstrap.profile {
        inputs.extend(named(Layer::Profile, "profiles", profile, &mut files));
    }
    inputs.extend(early);
    if bootstrap.env_overrides {
        for (name, value) in &dirs.env {
            match env_key(name) {
                Some(key) => {
                    if is_namespace_version_key(&key, registry) {
                        let shown = redact_env_name(name, sensitive_ns, sensitive_keys);
                        tracing::warn!(name = %shown, "config.version_override_ignored");
                        warnings.push(ConfigWarning::IgnoredOverride {
                            name: shown,
                            reason: "schema version cannot be overridden via env".to_owned(),
                        });
                    } else {
                        inputs.push(single_value(Source::Env(name.clone()), key, value));
                    }
                }
                None => {
                    let shown = redact_env_name(name, sensitive_ns, sensitive_keys);
                    warnings.push(ConfigWarning::IgnoredOverride {
                        name: shown,
                        reason: "not OURO_CONFIG__<NS>__<KEY>".to_owned(),
                    });
                }
            }
        }
    } else if !dirs.env.is_empty() {
        tracing::debug!(count = dirs.env.len(), "config.env_overrides_disabled");
    }
    for (key, value) in &dirs.overrides {
        if is_namespace_version_key(key, registry) {
            let shown = redact_key_path(key, sensitive_ns, sensitive_keys, known_keys).to_string();
            tracing::warn!(name = %shown, "config.version_override_ignored");
            warnings.push(ConfigWarning::IgnoredOverride {
                name: shown,
                reason: "schema version cannot be overridden programmatically".to_owned(),
            });
        } else {
            inputs.push(single_value(Source::Override, key.clone(), value));
        }
    }
    UserLayers {
        inputs,
        files,
        bootstrap,
    }
}

fn user_candidate(path: PathBuf) -> Candidate {
    Candidate {
        path,
        writable: true,
    }
}

fn system_candidate(path: PathBuf) -> Candidate {
    Candidate {
        path,
        writable: false,
    }
}

/// Whether `key` is `<registered_namespace>.version` (and not a nested key named `version`).
fn is_namespace_version_key(key: &KeyPath, registry: &Registry) -> bool {
    let Some((last, prefix)) = key.segments().split_last() else {
        return false;
    };
    if last != "version" || prefix.is_empty() {
        return false;
    }
    registry
        .namespaces()
        .any(|ns| ns.split('.').eq(prefix.iter().map(String::as_str)))
}

/// `OURO_CONFIG__RENDER__MAX_FPS` -> `render.max_fps`.
fn env_key(name: &str) -> Option<KeyPath> {
    let rest = name.strip_prefix(ENV_PREFIX)?;
    let segments: Vec<String> = rest.split("__").map(str::to_ascii_lowercase).collect();
    if segments.len() < 2 || segments.iter().any(String::is_empty) {
        return None;
    }
    Some(KeyPath::from_segments(segments))
}

/// Whether the file behind `input` fits `cap`; warns and drops it otherwise.
fn within_cap(
    input: &LayerInput,
    files: &[LayerFile],
    cap: u64,
    warnings: &mut Vec<ConfigWarning>,
) -> bool {
    let Some(file) = input.file.and_then(|i| files.get(i)) else {
        return true;
    };
    let size = u64::try_from(file.bytes.len()).unwrap_or(u64::MAX);
    if size <= cap {
        return true;
    }
    tracing::warn!(path = %file.path.display(), size, cap, "config.layer_oversized");
    warnings.push(ConfigWarning::OversizedLayer {
        layer: file.layer,
        path: file.path.clone(),
        size,
        cap,
    });
    false
}

/// Read the first existing candidate of `layer`; `None` if none exists or it is unusable.
fn read_first<const N: usize>(
    layer: Layer,
    candidates: [Option<Candidate>; N],
    cap: u64,
    warnings: &mut Vec<ConfigWarning>,
    files: &mut Vec<LayerFile>,
) -> Option<LayerInput> {
    let candidate = candidates
        .into_iter()
        .flatten()
        .find(|c| std::fs::metadata(&c.path).is_ok())?;
    let (bytes, fingerprint) = read_capped(layer, &candidate.path, cap, warnings)?;
    let index = files.len();
    let mut file = LayerFile {
        layer,
        path: candidate.path.clone(),
        bytes,
        writable: candidate.writable,
        syntax: None,
        invalid: Vec::new(),
        newer_versions: Vec::new(),
        fingerprint,
    };
    let parsed = parse_leaves(&file.bytes);
    let input = match parsed {
        Ok((leaves, doc)) => Some(LayerInput {
            layer,
            source: Source::File(candidate.path.clone()),
            leaves,
            file: Some(index),
            doc: Some(doc),
        }),
        Err(error) => {
            tracing::warn!(
                layer = %layer,
                path = %candidate.path.display(),
                line = ?error.line,
                col = ?error.col,
                kind = %error.kind,
                "config.file_broken"
            );
            warnings.push(ConfigWarning::Broken {
                layer,
                path: candidate.path.clone(),
                line: error.line,
                col: error.col,
                key: None,
                kind: error.kind,
                expected: None,
            });
            file.syntax = Some(error.kind);
            None
        }
    };
    tracing::debug!(layer = %layer, path = %candidate.path.display(), "config.read_layer");
    files.push(file);
    input
}

/// Read a regular file of at most `cap` bytes (symlinks are followed: dot-files deploys them);
/// anything else is refused before it is opened.
fn read_capped(
    layer: Layer,
    path: &Path,
    cap: u64,
    warnings: &mut Vec<ConfigWarning>,
) -> Option<(Vec<u8>, Option<crate::fs::Fingerprint>)> {
    let mut unreadable = |reason: String| {
        tracing::warn!(layer = %layer, path = %path.display(), reason = %reason, "config.layer_unreadable");
        warnings.push(ConfigWarning::UnreadableLayer {
            layer,
            path: path.to_path_buf(),
            reason,
        });
        None
    };
    match std::fs::metadata(path) {
        Ok(meta) if !meta.is_file() => return unreadable("not a regular file".to_owned()),
        Ok(_) => {}
        Err(error) => return unreadable(error.to_string()),
    }
    let file = match crate::fs::open_nonblocking(path) {
        Ok(file) => file,
        Err(error) => return unreadable(error.to_string()),
    };
    match file.metadata() {
        Ok(meta) if !meta.is_file() => return unreadable("not a regular file".to_owned()),
        Ok(meta) if meta.len() > cap => {
            tracing::warn!(path = %path.display(), size = meta.len(), cap, "config.layer_oversized");
            warnings.push(ConfigWarning::OversizedLayer {
                layer,
                path: path.to_path_buf(),
                size: meta.len(),
                cap,
            });
            return None;
        }
        Ok(_) => {}
        Err(error) => return unreadable(error.to_string()),
    }
    let stat = crate::fs::FsOps::fstat(&crate::fs::RealFs, file.as_fd()).ok();
    let mut bytes = Vec::new();
    if let Err(error) = file.take(cap.saturating_add(1)).read_to_end(&mut bytes) {
        return unreadable(error.to_string());
    }
    let fp = stat.map(|st| crate::fs::fingerprint(&st, &bytes));
    Some((bytes, fp))
}
