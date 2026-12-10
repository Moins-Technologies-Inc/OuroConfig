//! Layered typed configuration (CORE-003) and the shared atomic filesystem writer (CORE-003c).
//!
//! `ouro-config` is the bottom of the OuroCore graph (it depends on no OuroCore crate):
//!
//! - [`fs`] (feature `fs`): the one atomic writer of OuroHub and its symlink-free traversal
//!   (ruling R2), behind the injectable [`fs::FsOps`] seam.
//! - [`section!`] (feature `store`): the only place a key, its default, doc and rules exist (R6).
//! - [`Store`] (feature `store`): `defaults < preset < profile < host < user < runtime` with
//!   [`Store::explain`] provenance in [`Trust::User`], and the fail-closed [`Trust::System`]
//!   mode for root and PAM consumers (R9, E16).
#![cfg_attr(
    feature = "store",
    doc = r#"
```
use ouro_config::{ConfigDirs, OpenOptions, Registry, Store};
ouro_config::section! {
    /// Demo settings.
    pub struct Demo in "demo" (version = 1) {
        /// Frame-rate cap; 0 = display rate.
        max_fps: u16 = 0, range = 0 | 30..=480, reload = hot;
    }
}
let tmp = tempfile::tempdir()?; // a private directory of the caller
let base = tmp.path();
std::fs::create_dir_all(base.join("config/ouro"))?;
std::fs::write(base.join("config/ouro/config.toml"), "[demo]\nmax_fps = 60\n")?;
let registry = Registry::builder().with::<Demo>().build()?;
let opts = OpenOptions::user(ouro_config::app_name!("doc"), ConfigDirs::under(base));
let (store, _warnings) = Store::open(&opts, &registry)?;
assert_eq!(*store.get::<Demo>()?.max_fps(), 60);
let why = store.explain(&ouro_config::KeyPath::parse("demo.max_fps")?)?;
assert_eq!(why.winner.map(|w| (w.layer, w.line)), Some((ouro_config::Layer::User, Some(2))));
# Ok::<(), Box<dyn std::error::Error>>(())
```
"#
)]
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

#[cfg(not(target_os = "linux"))]
compile_error!("ouro-config supports Linux only (owner rule Q6)");

#[cfg(all(
    feature = "fixture-root",
    any(not(debug_assertions), ouro_config_release_profile)
))]
compile_error!(
    "ouro-config: the `fixture-root` feature is for tests only and is refused in release builds"
);

// Lets `section!` name `ouro_config::...` paths when it expands inside this crate.
extern crate self as ouro_config;

mod backtrace;

pub use backtrace::DevBacktrace;

#[cfg(feature = "fs")]
pub mod fs;

#[cfg(feature = "store")]
mod builtin;
#[cfg(feature = "store")]
pub mod cli;
#[cfg(feature = "store")]
mod error;
#[cfg(feature = "store")]
mod key;
#[cfg(feature = "store")]
mod macros;
#[cfg(feature = "store")]
mod macros_type;
#[cfg(feature = "store")]
mod migration;
#[cfg(feature = "schema")]
mod schema;
#[cfg(feature = "store")]
mod secret;
#[cfg(feature = "store")]
mod section;
#[cfg(feature = "store")]
mod store;
#[cfg(feature = "store")]
#[path = "toml_util.rs"]
pub mod toml;
#[cfg(feature = "store")]
mod trust;
#[cfg(feature = "store")]
mod types;
#[cfg(feature = "store")]
mod warning;
#[cfg(feature = "watch")]
mod watch;

#[cfg(feature = "store")]
pub use builtin::{ConfigSection, LayersConfig};
#[cfg(feature = "store")]
pub use error::{
    ConfigError, ConfigWarning, DecodeErrorKind, FieldError, FieldErrorKind, Location, TrustRule,
};
#[cfg(feature = "store")]
pub use key::{
    Contribution, Entry, Explanation, KeyMeta, KeyPath, Layer, Rejected, Reload, Source, UiHint,
};
#[cfg(feature = "store")]
pub use migration::{Migration, MigrationError, MigrationOp, apply_migrations};
#[cfg(feature = "schema")]
pub use schema::{FormConstraints, FormField, FormModel, form_model, schema_json};
#[cfg(feature = "store")]
pub use secret::{NonSecret, SecretRef};
#[cfg(feature = "store")]
pub use section::{AppName, Registry, RegistryBuilder, Section};
#[cfg(feature = "store")]
pub use store::{
    ConfigDirs, ConflictPolicy, Edit, EditOp, OpenOptions, RepairOutcome, RepairPlan, Store, Trust,
    WritableLayer, WriteMode, WriteOutcome,
};
#[cfg(feature = "store")]
pub use toml::{Located, TomlFileError};
#[cfg(feature = "store")]
pub use trust::SystemRoot;
#[cfg(feature = "store")]
pub use types::{DynamicTable, EnumMap, KeyEnum};
#[cfg(all(feature = "watch", feature = "fixture-root"))]
pub use watch::WatchFault;
#[cfg(feature = "watch")]
pub use watch::{ChangeSet, WatchTag};

/// Re-exports for macro expansions. Not part of the semver contract.
#[cfg(feature = "store")]
#[doc(hidden)]
pub mod __private {
    #[cfg(feature = "schema")]
    pub use schemars;
    pub use serde;
    pub use toml_edit;

    #[cfg(feature = "schema")]
    pub use crate::schema::{SectionSchemaTransform, SectionTypeSchemaTransform};

    pub use crate::section::{__section_info as section_info, NamespaceFileView, SectionInfo};

    /// Seal of [`crate::Section`]: implemented by [`crate::section!`] only (R6).
    pub trait Sealed {}

    /// Compile-time check invoked by [`crate::section!`] and [`crate::section_type!`] on every
    /// field not marked `, sensitive` (E228).
    pub const fn assert_non_secret<T: crate::NonSecret>() {}

    /// Redact a [`crate::FieldError`] produced by `validate()` (E228).
    #[must_use]
    pub fn redact_field_error(err: crate::FieldError, is_sensitive: bool) -> crate::FieldError {
        crate::error::redact_field_error(err, is_sensitive)
    }

    /// Compile-time invariant check invoked by [`crate::section!`].
    pub const fn check_section_invariants(version: u32, keys: &[crate::KeyMeta]) {
        assert!(version >= 1, "ouro-config: section version must be >= 1");
        let mut rest = keys;
        while let [key, tail @ ..] = rest {
            assert!(
                !is_blank(key.doc),
                "ouro-config: every section key must have a non-empty doc comment"
            );
            assert!(
                !is_blank(key.default),
                "ouro-config: every section key must have a non-empty default"
            );
            assert!(
                !bytes_eq(key.name.as_bytes(), b"version"),
                "ouro-config: section field name `version` is reserved"
            );
            if let Some(crate::UiHint::Slider { step: Some(step) }) = key.ui {
                assert!(step > 0, "ouro-config: slider step must be > 0");
            }
            rest = tail;
        }
    }

    /// Compile-time namespace validation invoked by [`crate::registry!`].
    pub const fn check_registry_namespaces(namespaces: &[&str]) {
        let mut outer = namespaces;
        while let [ns, tail @ ..] = outer {
            assert!(
                crate::section::is_valid_namespace(ns),
                "ouro-config: invalid namespace in registry!"
            );
            let mut inner = tail;
            while let [other, inner_tail @ ..] = inner {
                assert!(
                    !crate::section::namespaces_overlap(ns, other),
                    "ouro-config: duplicate or overlapping namespace in registry!"
                );
                inner = inner_tail;
            }
            outer = tail;
        }
    }

    const fn is_blank(text: &str) -> bool {
        let mut rest = text.as_bytes();
        while let [b, tail @ ..] = rest {
            if !b.is_ascii_whitespace() {
                return false;
            }
            rest = tail;
        }
        true
    }

    const fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut ra = a;
        let mut rb = b;
        while let ([ba, ta @ ..], [bb, tb @ ..]) = (ra, rb) {
            if *ba != *bb {
                return false;
            }
            ra = ta;
            rb = tb;
        }
        true
    }
}
