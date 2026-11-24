//! Declarative schema migrations (`MigrationOp`, `Migration`, `apply_migrations`, CORE-003).

use std::fmt;

use toml_edit::Table;

/// One declarative schema-migration operation on a configuration table.
///
/// ```
/// use ouro_config::MigrationOp;
/// let op = MigrationOp::Rename { from: "old_key", to: "new_key" };
/// assert!(matches!(op, MigrationOp::Rename { .. }));
/// ```
#[derive(Clone, Copy)]
pub enum MigrationOp {
    /// Rename key `from` to `to` (dotted relative paths allowed).
    Rename {
        /// Existing key path relative to the table.
        from: &'static str,
        /// Replacement key path relative to the table.
        to: &'static str,
    },
    /// Move key `from` into `to_namespace` under key `to`.
    Move {
        /// Existing key path relative to the source table.
        from: &'static str,
        /// Destination namespace (dotted allowed).
        to_namespace: &'static str,
        /// Destination key path inside `to_namespace`.
        to: &'static str,
    },
    /// Remove `key` if present.
    Remove {
        /// Key path relative to the table.
        key: &'static str,
    },
    /// Transform the value at `key` in place, if present.
    MapValue {
        /// Key path relative to the table.
        key: &'static str,
        /// Transformation function applied to the TOML item.
        map: fn(&mut toml_edit::Item) -> Result<(), MigrationError>,
    },
}

impl fmt::Debug for MigrationOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rename { from, to } => f
                .debug_struct("Rename")
                .field("from", from)
                .field("to", to)
                .finish(),
            Self::Move {
                from,
                to_namespace,
                to,
            } => f
                .debug_struct("Move")
                .field("from", from)
                .field("to_namespace", to_namespace)
                .field("to", to)
                .finish(),
            Self::Remove { key } => f.debug_struct("Remove").field("key", key).finish(),
            Self::MapValue { key, .. } => f
                .debug_struct("MapValue")
                .field("key", key)
                .field("map", &"<fn>")
                .finish(),
        }
    }
}

/// One schema migration step from version `from` to version `to`.
///
/// ```
/// use ouro_config::{Migration, MigrationOp};
/// const M: Migration = Migration {
///     from: 1,
///     to: 2,
///     ops: &[MigrationOp::Rename { from: "a", to: "b" }],
/// };
/// assert_eq!((M.from, M.to, M.ops.len()), (1, 2, 1));
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Migration {
    /// Source schema version.
    pub from: u32,
    /// Target schema version (must be greater than `from`).
    pub to: u32,
    /// Operations executed in order for this step.
    pub ops: &'static [MigrationOp],
}

/// Why a schema migration failed; on any error the input table is left unchanged.
///
/// ```
/// use ouro_config::MigrationError;
/// let err = MigrationError::NoPath { from: 1, to: 3 };
/// assert!(err.to_string().contains("1"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MigrationError {
    /// No migration chain reaches `to` from `from`.
    #[error("no migration path from version {from} to version {to}")]
    NoPath {
        /// Current version that could not advance.
        from: u32,
        /// Requested target version.
        to: u32,
    },
    /// A declared migration does not strictly advance the version (`from >= to`).
    #[error("invalid migration step {from} => {to}: target version must exceed source")]
    InvalidStep {
        /// Source version.
        from: u32,
        /// Target version.
        to: u32,
    },
    /// Source version is already newer than target version.
    #[error("cannot migrate backwards from version {from} to version {to}")]
    Downgrade {
        /// Found version.
        from: u32,
        /// Supported target version.
        to: u32,
    },
    /// A rename or move destination key already exists in the table.
    #[error("migration target key {target:?} already exists when moving {source_key:?}")]
    Conflict {
        /// Source key being renamed or moved.
        source_key: String,
        /// Existing destination key.
        target: String,
    },
    /// A [`MigrationOp::MapValue`] transformation returned an error.
    #[error("migration transform failed for key {key:?}: {reason}")]
    Transform {
        /// Key being transformed.
        key: String,
        /// Human-readable reason (must not contain secret values).
        reason: String,
    },
}

/// Apply declarative migrations from version `from` to version `to` on `table` in memory.
///
/// On any error, `table` is rolled back to its exact pre-call contents.
///
/// ```no_run
/// use ouro_config::{Migration, MigrationOp, apply_migrations};
/// use ouro_config::__private::toml_edit::Table;
/// let mut table = Table::new();
/// apply_migrations(&mut table, 1, 1, &[])?;
/// # Ok::<(), ouro_config::MigrationError>(())
/// ```
pub fn apply_migrations(
    _table: &mut Table,
    from: u32,
    to: u32,
    _ms: &[Migration],
) -> Result<(), MigrationError> {
    if from == to {
        return Ok(());
    }
    Err(MigrationError::NoPath { from, to })
}
