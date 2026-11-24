//! Per-layer schema version detection and in-memory declarative migrations (CORE-003).

use std::collections::BTreeSet;
use std::path::PathBuf;

use toml_edit::Table;

use super::Trust;
use super::layers::{LayerFile, LayerInput, Leaf, NewerVersionRecord, walk};
use super::merge::{insert, relative_to};
use crate::DevBacktrace;
use crate::error::{ConfigError, ConfigWarning};
use crate::key::{KeyPath, Source};
use crate::migration::apply_migrations_with_moves;
use crate::section::Registry;

/// Extract a file path (or source label) for version warnings.
fn source_path(source: &Source) -> PathBuf {
    match source {
        Source::File(path) => path.clone(),
        other => PathBuf::from(other.to_string()),
    }
}

/// Apply per-layer declarative migrations (`version < S::VERSION`) and detect newer-than-binary
/// namespaces (`version > S::VERSION`) in memory without touching disk.
pub(crate) fn prepare_versions(
    registry: &Registry,
    inputs: &mut [LayerInput],
    trust: Trust,
    warnings: &mut Vec<ConfigWarning>,
    files: &mut [LayerFile],
    read_only_namespaces: &mut BTreeSet<&'static str>,
    migrated: &mut BTreeSet<(usize, &'static str)>,
) -> Result<(), ConfigError> {
    for (index, input) in inputs.iter_mut().enumerate().skip(1) {
        for info in registry.sections() {
            let version_key = KeyPath::field(info.namespace, "version");
            let Some(pos) = input.leaves.iter().position(|l| l.key == version_key) else {
                continue;
            };
            let version_leaf = input.leaves.remove(pos);
            let parsed_version = version_leaf
                .item
                .as_integer()
                .and_then(|n| u32::try_from(n).ok())
                .filter(|&n| n >= 1);
            let Some(found) = parsed_version else {
                let message = "expected positive integer schema version".to_owned();
                if trust == Trust::System {
                    return Err(ConfigError::Deserialize {
                        key: version_key,
                        location: input.location(Some(&version_leaf)),
                        message,
                        backtrace: DevBacktrace::capture(),
                    });
                }
                tracing::warn!(
                    layer = %input.layer,
                    source = %input.source,
                    key = %version_key,
                    kind = "invalid_version",
                    "config.value_refused"
                );
                warnings.push(ConfigWarning::Broken {
                    layer: input.layer,
                    path: source_path(&input.source),
                    line: version_leaf.line,
                    col: version_leaf.col,
                    key: Some(version_key),
                    reason: message,
                });
                continue;
            };

            if found == info.version {
                continue;
            }
            if found > info.version {
                read_only_namespaces.insert(info.namespace);
                if let Some(file) = input.file.and_then(|idx| files.get_mut(idx)) {
                    file.newer_versions.push(NewerVersionRecord {
                        namespace: info.namespace,
                        found,
                        supported: info.version,
                    });
                }
                tracing::warn!(
                    layer = %input.layer,
                    namespace = info.namespace,
                    found,
                    supported = info.version,
                    "config.newer_version"
                );
                warnings.push(ConfigWarning::NewerVersion {
                    layer: input.layer,
                    path: source_path(&input.source),
                    namespace: info.namespace,
                    found,
                    supported: info.version,
                });
                continue;
            }

            // `found < info.version`: migrate this layer's namespace table in memory.
            let mut ns_table = Table::new();
            for leaf in &input.leaves {
                if let Some(rel) = relative_to(&leaf.key, info.namespace) {
                    insert(&mut ns_table, &rel, leaf.item.clone());
                }
            }
            match apply_migrations_with_moves(
                &mut ns_table,
                found,
                info.version,
                (info.migrations)(),
            ) {
                Ok(moved) => {
                    tracing::info!(
                        layer = %input.layer,
                        namespace = info.namespace,
                        from = found,
                        to = info.version,
                        "config.migrated"
                    );
                    input
                        .leaves
                        .retain(|l| relative_to(&l.key, info.namespace).is_none());
                    let ns_prefix = KeyPath::from_segments(info.namespace.split('.'));
                    walk(&ns_table, &ns_prefix, None, &mut input.leaves);
                    for entry in moved {
                        let mut segs: Vec<String> = Vec::new();
                        if !entry.to_namespace.is_empty() {
                            segs.extend(entry.to_namespace.split('.').map(str::to_owned));
                        }
                        segs.extend(entry.to.split('.').map(str::to_owned));
                        let target_key = KeyPath::from_segments(segs);
                        if let Some(sub) = entry.item.as_table_like() {
                            walk(sub, &target_key, None, &mut input.leaves);
                        } else {
                            input.leaves.push(Leaf {
                                key: target_key,
                                item: entry.item,
                                line: version_leaf.line,
                                col: version_leaf.col,
                                lines: None,
                            });
                        }
                    }
                    migrated.insert((index, info.namespace));
                }
                Err(err) => {
                    let err = crate::secret::redact_migration_error(err, registry, info.namespace);
                    tracing::error!(
                        layer = %input.layer,
                        namespace = info.namespace,
                        from = found,
                        to = info.version,
                        kind = err.kind_name(),
                        "config.migration_failed"
                    );
                    if trust == Trust::System {
                        return Err(ConfigError::Migration {
                            namespace: info.namespace,
                            from: found,
                            to: info.version,
                            location: input.location(Some(&version_leaf)),
                            source: Box::new(err),
                            backtrace: DevBacktrace::capture(),
                        });
                    }
                    // User trust: drop this namespace from this layer so lower layers apply.
                    input
                        .leaves
                        .retain(|l| relative_to(&l.key, info.namespace).is_none());
                    warnings.push(ConfigWarning::MigrationFailed {
                        layer: input.layer,
                        path: source_path(&input.source),
                        namespace: info.namespace,
                        from: found,
                        to: info.version,
                        reason: err.to_string(),
                    });
                }
            }
        }
    }
    Ok(())
}
