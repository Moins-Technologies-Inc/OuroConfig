//! Slice 2b RED/GREEN tests: `ouro_config::toml` helpers and `Section::FileView` error relocation.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use common::{tmp, write};
use ouro_config::{
    ConfigDirs, ConfigWarning, DecodeErrorKind, KeyPath, Layer, OpenOptions, Registry, Store, toml,
};

ouro_config::section! {
    /// FileView test section.
    pub struct ViewSec in "view_sec" (version = 1) {
        /// Port number.
        port: u16 = 8080, reload = hot;
        /// Host string.
        host: String = String::from("localhost"), reload = hot;
    }
}

#[test]
fn line_col_handles_lf_crlf_utf8_and_mid_char() {
    assert_eq!(toml::line_col("a\nb\nc", 0), (1, 1));
    assert_eq!(toml::line_col("a\nb\nc", 2), (2, 1));
    assert_eq!(toml::line_col("a\r\nb\r\nc", 3), (2, 1));
    // Multi-byte UTF-8: 'é' is 2 bytes (0..2), 'x' is at byte 2 (col 2).
    let s = "éx\ny";
    assert_eq!(toml::line_col(s, 2), (1, 2));
    // Mid-UTF-8 byte offset (1) must not panic or jump to end-of-string.
    assert_eq!(toml::line_col(s, 1), (1, 1));
    assert_eq!(toml::line_col(s, 999), (2, 2));
}

#[test]
fn key_path_at_walks_nested_inline_and_dotted() {
    let raw = "[a.b]\nc = { d = 42 }\n[[items]]\nname = \"hi\"\n";
    let doc = toml_edit::Document::parse(raw.to_owned()).unwrap();
    let idx_42 = raw.find("42").unwrap();
    let kp = toml::key_path_at(&doc, idx_42..idx_42 + 2).unwrap();
    assert_eq!(kp.to_string(), "a.b.c.d");

    let idx_hi = raw.find("\"hi\"").unwrap();
    let kp2 = toml::key_path_at(&doc, idx_hi..idx_hi + 4).unwrap();
    assert_eq!(kp2.to_string(), "items.name");

    // Inverted span returns None safely.
    let inv = std::ops::Range { start: 10, end: 5 };
    assert!(toml::key_path_at(&doc, inv).is_none());
}

#[test]
fn parse_file_and_from_document_use_closed_decode_error_kind() {
    let t = tmp();
    let p = t.path().join("bad.toml");
    let canary = String::from("CANARY_TOML_PARSE_5501");
    write(&p, &format!("a = \"{canary}\n"));
    let mut buf = Vec::new();
    let err = toml::parse_file(&p, 4096, &mut buf).unwrap_err();
    let disp = err.to_string();
    let s = format!("{disp} {err:?}");
    assert!(!s.contains(&canary), "{s}");
    assert!(
        disp.contains(&DecodeErrorKind::Syntax.to_string()),
        "Display must use closed DecodeErrorKind: {disp}"
    );
    for hint in ["expected", "invalid string", "newline", "unterminated"] {
        assert!(
            !disp.to_ascii_lowercase().contains(hint),
            "Display leaked parser hint {hint:?}: {disp}"
        );
    }
    assert!(matches!(
        err,
        ouro_config::TomlFileError::Parse {
            kind: DecodeErrorKind::Syntax,
            ..
        }
    ));

    let raw_bad_type = format!("port = \"{canary}\"\n");
    let doc = toml_edit::Document::parse(raw_bad_type).unwrap();
    let loc = toml::from_document::<ViewSec>(doc).unwrap_err();
    assert_eq!(loc.kind, DecodeErrorKind::TypeMismatch);
    assert_eq!(loc.line, Some(1));
    assert_eq!(
        loc.key.as_ref().map(ToString::to_string).as_deref(),
        Some("port")
    );
    assert!(!format!("{loc} {loc:?}").contains(&canary));
}

#[test]
fn file_view_relocates_type_mismatch_to_exact_layer_and_line() {
    let t = tmp();
    write(
        &t.path().join("config/ouro/presets/moinstech.toml"),
        "[view_sec]\nport = 9000\n",
    );
    write(
        &t.path().join("config/ouro/config.toml"),
        "# header\n[view_sec]\nhost = \"ok\"\nport = \"bad-port\"\n",
    );
    let registry = Registry::builder().with::<ViewSec>().build().unwrap();
    let opts = OpenOptions::user(ouro_config::app_name!("fv"), ConfigDirs::under(t.path()));
    let (store, warnings) = Store::open(&opts, &registry).unwrap();

    // Lower preset value survives.
    assert_eq!(*store.get::<ViewSec>().unwrap().port(), 9000);
    assert_eq!(store.get::<ViewSec>().unwrap().host(), "ok");

    // Broken warning pinpoints layer=User, line=4, key=view_sec.port, kind=TypeMismatch.
    let broken = warnings
        .iter()
        .find_map(|w| match w {
            ConfigWarning::Broken {
                layer,
                line,
                key,
                kind,
                ..
            } => Some((*layer, *line, key.clone(), *kind)),
            _ => None,
        })
        .unwrap();
    assert_eq!(broken.0, Layer::User);
    assert_eq!(broken.1, Some(4));
    assert_eq!(broken.2, Some(KeyPath::parse("view_sec.port").unwrap()));
    assert_eq!(broken.3, DecodeErrorKind::TypeMismatch);
}

#[test]
fn file_view_does_not_blame_shadowed_lower_layer_key() {
    ouro_config::section! {
        /// Two-field section for shadowed-layer FileView test (B2).
        pub struct TwoFieldSec in "two_field" (version = 1) {
            /// Port number.
            port: u16 = 8080, reload = hot;
            /// Item count.
            count: u32 = 1, reload = hot;
        }
    }
    let t = tmp();
    write(
        &t.path().join("config/ouro/presets/moinstech.toml"),
        "[two_field]\nport = \"bad-port\"\ncount = \"bad-count\"\n",
    );
    write(
        &t.path().join("config/ouro/config.toml"),
        "[two_field]\nport = 80\n",
    );
    let registry = Registry::builder().with::<TwoFieldSec>().build().unwrap();
    let opts = OpenOptions::user(ouro_config::app_name!("fv"), ConfigDirs::under(t.path()));
    let (store, warnings) = Store::open(&opts, &registry).unwrap();

    assert_eq!(*store.get::<TwoFieldSec>().unwrap().port(), 80);
    assert_eq!(*store.get::<TwoFieldSec>().unwrap().count(), 1);
    assert!(
        warnings.iter().any(|w| matches!(
            w,
            ConfigWarning::Broken {
                layer: Layer::Preset,
                line: Some(3),
                key: Some(k),
                kind: DecodeErrorKind::TypeMismatch,
                ..
            } if k.to_string() == "two_field.count"
        )),
        "expected Broken on two_field.count at line 3: {warnings:?}"
    );
    assert!(
        !warnings.iter().any(|w| matches!(
            w,
            ConfigWarning::Broken {
                key: Some(k),
                ..
            } if k.to_string() == "two_field.port"
        )),
        "shadowed lower-layer two_field.port must not be blamed: {warnings:?}"
    );
}

#[test]
fn file_view_relocation_precedes_culprits_and_handles_namespace_level_error() {
    // Part 1: Kill `relocate_via_file_view` bypass mutant.
    // `system.toml` (lower) has `host = 123` (alphabetically first); `app.toml` (higher) has
    // `port = "bad"` (alphabetically second). `relocate_via_file_view` checks highest layer first
    // and blames `view_sec.port` in `app.toml`; `culprits()` would iterate `BTreeMap` alphabetically
    // and blame `view_sec.host` in `system.toml` first.
    let t = tmp();
    write(
        &t.path().join("etc/ouro/system.toml"),
        "[view_sec]\nhost = 123\n",
    );
    write(
        &t.path().join("etc/ouro/app.toml"),
        "[view_sec]\nport = \"bad\"\n",
    );
    let uid = rustix::process::getuid().as_raw();
    let root = ouro_config::SystemRoot::fixture(&ouro_config::fs::RealFs, t.path(), uid).unwrap();
    let reg = Registry::builder().with::<ViewSec>().build().unwrap();
    let err = Store::open(
        &OpenOptions::system(ouro_config::app_name!("app"), root),
        &reg,
    )
    .err()
    .unwrap();
    match err {
        ouro_config::ConfigError::Deserialize {
            key,
            location,
            kind,
            ..
        } => {
            assert_eq!(key.to_string(), "view_sec.port");
            assert!(
                location.source.ends_with("app.toml"),
                "expected app.toml, got {location:?}"
            );
            assert_eq!(kind, DecodeErrorKind::TypeMismatch);
        }
        other => panic!("expected Deserialize on view_sec.port, got {other:?}"),
    }

    // Part 2: Namespace-level `located.key == None` via `from_document` (missing required field
    // with no key span) and dotted-namespace `Store::open` error relocation.
    #[derive(Debug, serde::Deserialize)]
    struct NeedsKey {
        #[expect(dead_code, reason = "deserialisation shape test")]
        required_key: u32,
    }
    let empty_doc = toml_edit::Document::parse(String::new()).unwrap();
    let loc_none = toml::from_document::<NeedsKey>(empty_doc).unwrap_err();
    assert_eq!(loc_none.key, None);
    assert_eq!(loc_none.kind, DecodeErrorKind::MissingField);
}
