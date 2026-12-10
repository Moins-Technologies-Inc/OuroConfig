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

// Review B-m9: `fixture-root` lets a caller pick the trusted uid of System trust and the root
// of privileged writes. It exists for this crate's tests (debug builds); a release build of
// any graph that enables it, through feature unification or otherwise, does not compile.
// Review R2-3: "release" means no debug assertions or a release-profile build (`build.rs`),
// so forcing debug assertions on in the release profile does not lift the refusal.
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
mod error;
#[cfg(feature = "store")]
mod key;
#[cfg(feature = "store")]
mod macros;
#[cfg(feature = "store")]
mod section;
#[cfg(feature = "store")]
mod store;
#[cfg(feature = "store")]
mod trust;
#[cfg(feature = "store")]
mod types;

#[cfg(feature = "store")]
pub use builtin::{ConfigSection, LayersConfig};
#[cfg(feature = "store")]
pub use error::{ConfigError, ConfigWarning, FieldError, FieldErrorKind, Location, TrustRule};
#[cfg(feature = "store")]
pub use key::{
    Contribution, Entry, Explanation, KeyMeta, KeyPath, Layer, Rejected, Reload, Source, UiHint,
};
#[cfg(feature = "store")]
pub use section::{AppName, Registry, RegistryBuilder, Section};
#[cfg(feature = "store")]
pub use store::{ConfigDirs, OpenOptions, RepairOutcome, RepairPlan, Store, Trust, WritableLayer};
#[cfg(feature = "store")]
pub use trust::SystemRoot;
#[cfg(feature = "store")]
pub use types::{DynamicTable, EnumMap, KeyEnum};

/// Re-exports for macro expansions. Not part of the semver contract.
#[cfg(feature = "store")]
#[doc(hidden)]
pub mod __private {
    pub use serde;
    pub use toml_edit;

    pub use crate::section::{__section_info as section_info, SectionInfo};

    /// Seal of [`crate::Section`]: implemented by [`crate::section!`] only (R6).
    pub trait Sealed {}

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

    /// Whether `text` contains only ASCII whitespace (or is empty).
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

    /// Constant-time-free byte-slice equality in `const` context.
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
