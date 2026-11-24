//! Spanned TOML helpers (`ouro_config::toml`) and `Section::FileView` error relocation
//! (CORE-003 slice 2, issue #8).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

use ouro_config::__private::serde;
use ouro_config::toml::{Located, TomlFileError, from_document, key_path_at, line_col, parse_file};
use ouro_config::{
    ConfigDirs, ConfigError, ConfigWarning, EnumMap, KeyEnum, Layer, OpenOptions, Registry,
    Section, Store, SystemRoot, fs::RealFs,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Bar,
    Panel,
}

impl KeyEnum for Role {
    const ALL: &'static [Self] = &[Self::Bar, Self::Panel];
    fn name(self) -> &'static str {
        match self {
            Self::Bar => "bar",
            Self::Panel => "panel",
        }
    }
}

ouro_config::section_type! {
    /// Nested surface settings.
    pub struct SurfaceCfg {
        /// Optional look name.
        look: Option<String> = None;
        /// Opacity percentage.
        opacity: u8 = 90;
    }
}

ouro_config::section! {
    /// Section exercising `FileView` error relocation on nested structs and `EnumMap`.
    pub struct ViewSection in "view" (version = 1) {
        /// Per-role surface config.
        surfaces: EnumMap<Role, SurfaceCfg> = EnumMap::EMPTY, reload = hot, ui = group;
        /// Plain number.
        count: u16 = 1, reload = hot;
    }
}

#[derive(Debug, serde::Deserialize, PartialEq, Eq)]
#[serde(crate = "ouro_config::__private::serde")]
struct ManifestDoc {
    name: String,
    nested: NestedDoc,
}

#[derive(Debug, serde::Deserialize, PartialEq, Eq)]
#[serde(crate = "ouro_config::__private::serde")]
struct NestedDoc {
    port: u16,
}

#[test]
fn parse_file_reads_reuses_buffer_and_enforces_size_cap() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("ok.toml");
    std::fs::write(&path, "a = 1\n[b]\nc = \"hi\"\n").unwrap();

    let mut buf = Vec::with_capacity(64);
    let doc = parse_file(&path, 1024, &mut buf).unwrap();
    assert_eq!(
        doc.as_table().get("a").and_then(|v| v.as_integer()),
        Some(1)
    );

    // Reuse buffer with a smaller cap that must reject the file.
    let err = parse_file(&path, 4, &mut buf).unwrap_err();
    assert!(
        matches!(err, TomlFileError::TooLarge { cap: 4, .. }),
        "{err:?}"
    );

    // Syntax error carries line and column.
    let bad = tmp.path().join("bad.toml");
    std::fs::write(&bad, "a = 1\nb = \n").unwrap();
    let err = parse_file(&bad, 1024, &mut buf).unwrap_err();
    assert!(
        matches!(err, TomlFileError::Syntax { line: Some(2), .. }),
        "{err:?}"
    );

    // Non-regular file (directory) is refused.
    let err = parse_file(tmp.path(), 1024, &mut buf).unwrap_err();
    assert!(
        matches!(err, TomlFileError::NotRegularFile { .. }),
        "{err:?}"
    );
}

#[test]
fn line_col_handles_lf_crlf_and_utf8() {
    let lf = "alpha = 1\nbeta = 2\n";
    assert_eq!(line_col(lf, 0), (1, 1));
    assert_eq!(line_col(lf, 8), (1, 9));
    assert_eq!(line_col(lf, 10), (2, 1));
    assert_eq!(line_col(lf, 17), (2, 8));

    let crlf = "alpha = 1\r\nbeta = 2\r\n";
    assert_eq!(line_col(crlf, 0), (1, 1));
    assert_eq!(line_col(crlf, 8), (1, 9));
    // Landing on `\r` or `\n` at the end of line 1 stays on line 1, col 10.
    assert_eq!(line_col(crlf, 9), (1, 10));
    assert_eq!(line_col(crlf, 10), (1, 10));
    // First byte of line 2 after `\r\n`.
    assert_eq!(line_col(crlf, 11), (2, 1));
    assert_eq!(line_col(crlf, 18), (2, 8));

    // Multi-byte UTF-8 counts characters (not raw bytes) for column.
    let utf8 = "a = \"é\"\nb = 1\n";
    // "a = \"é\"" has 7 chars before '\n' (8 bytes: 'é' is 2 bytes).
    let b_pos = utf8.find("b = 1").unwrap();
    assert_eq!(line_col(utf8, b_pos), (2, 1));
    let quote_end = utf8.find("é").unwrap() + "é".len();
    assert_eq!(line_col(utf8, quote_end), (1, 7));
}

#[test]
fn key_path_at_walks_nested_dotted_inline_and_array_of_tables() {
    let raw = r#"
dotted.x.y = "hello"

[a.b]
c = 10

[inline_host]
pair = { left = 1, right = { deep = true } }

[[items]]
name = "first"

[[items]]
name = "second"
"#;
    let doc = ouro_config::__private::toml_edit::Document::parse(raw.to_owned()).unwrap();

    let span_of = |needle: &str| {
        let start = raw.find(needle).unwrap();
        start..start + needle.len()
    };

    assert_eq!(
        key_path_at(&doc, span_of("10")).map(|k| k.to_string()),
        Some("a.b.c".to_owned())
    );
    assert_eq!(
        key_path_at(&doc, span_of("\"hello\"")).map(|k| k.to_string()),
        Some("dotted.x.y".to_owned())
    );
    assert_eq!(
        key_path_at(&doc, span_of("true")).map(|k| k.to_string()),
        Some("inline_host.pair.right.deep".to_owned())
    );
    assert_eq!(
        key_path_at(&doc, span_of("\"first\"")).map(|k| k.to_string()),
        Some("items.0.name".to_owned())
    );
    assert_eq!(
        key_path_at(&doc, span_of("\"second\"")).map(|k| k.to_string()),
        Some("items.1.name".to_owned())
    );
}

#[test]
fn from_document_returns_located_key_and_line_col() {
    let raw = "name = \"demo\"\n\n[nested]\nport = \"not_a_u16\"\n";
    let doc = ouro_config::__private::toml_edit::Document::parse(raw.to_owned()).unwrap();
    let err: Located = from_document::<ManifestDoc>(doc).unwrap_err();
    assert_eq!(
        err.key.as_ref().map(ToString::to_string).as_deref(),
        Some("nested.port")
    );
    assert_eq!(err.line, Some(4));
    assert_eq!(err.col, Some(8));
    assert!(err.to_string().contains("nested.port"), "{err}");
    assert!(err.to_string().contains("4:8"), "{err}");
}

#[test]
fn file_view_relocates_nested_and_enum_map_errors_in_store() {
    // 1. Direct `Section::FileView` deserialisation locates nested field error.
    let raw = "[view.surfaces.panel]\nopacity = \"oops\"\n";
    let doc = ouro_config::__private::toml_edit::Document::parse(raw.to_owned()).unwrap();
    let err = from_document::<<ViewSection as Section>::FileView>(doc).unwrap_err();
    assert_eq!(
        err.key.as_ref().map(ToString::to_string).as_deref(),
        Some("view.surfaces.panel.opacity")
    );
    assert_eq!(err.line, Some(2));

    // 2. Store (User trust) locates nested EnumMap unknown variant via `Section::FileView`
    //    (one warning naming the table header on line 5, even with multiple child keys) and keeps
    //    valid siblings.
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    std::fs::create_dir_all(base.join("config/ouro")).unwrap();
    std::fs::write(
        base.join("config/ouro/config.toml"),
        "[view]\ncount = 7\n[view.surfaces.bar]\nopacity = 80\n[view.surfaces.bogus]\nlook = \"glass\"\nopacity = 50\n",
    )
    .unwrap();
    let registry = Registry::builder().with::<ViewSection>().build().unwrap();
    let opts = OpenOptions::user(ouro_config::app_name!("fv"), ConfigDirs::under(base));
    let (store, warnings) = Store::open(&opts, &registry).unwrap();
    let broken: Vec<_> = warnings
        .iter()
        .filter(|w| matches!(w, ConfigWarning::Broken { .. }))
        .collect();
    assert_eq!(broken.len(), 1, "{warnings:?}");
    match broken[0] {
        ConfigWarning::Broken {
            layer, key, line, ..
        } => {
            assert_eq!(*layer, Layer::User);
            assert_eq!(
                key.as_ref().map(ToString::to_string).as_deref(),
                Some("view.surfaces.bogus")
            );
            assert_eq!(*line, Some(5));
        }
        other => panic!("{other:?}"),
    }
    let view = store.get::<ViewSection>().unwrap();
    assert_eq!(*view.count(), 7);
    assert_eq!(view.surfaces().get(Role::Bar).map(|s| s.opacity), Some(80));

    // 3. System trust fails closed with exact nested key and line/col.
    let sys_tmp = tempfile::tempdir().unwrap();
    let root = sys_tmp.path();
    std::fs::create_dir_all(root.join("etc/ouro")).unwrap();
    std::fs::write(root.join("etc/ouro/system.toml"), "").unwrap();
    std::fs::write(
        root.join("etc/ouro/fvapp.toml"),
        "[view.surfaces.panel]\nopacity = \"bad\"\n",
    )
    .unwrap();
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let uid = std::fs::metadata(root).unwrap().uid();
    for dir in ["", "etc", "etc/ouro"] {
        std::fs::set_permissions(root.join(dir), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    for file in ["etc/ouro/system.toml", "etc/ouro/fvapp.toml"] {
        std::fs::set_permissions(root.join(file), std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let sys = SystemRoot::fixture(&RealFs, root, uid).unwrap();
    let err = Store::open(
        &OpenOptions::system(ouro_config::app_name!("fvapp"), sys),
        &registry,
    )
    .err()
    .unwrap();
    match err {
        ConfigError::Deserialize { key, location, .. } => {
            assert_eq!(key.to_string(), "view.surfaces.panel.opacity");
            assert_eq!(location.layer, Layer::System);
            assert_eq!(location.line, Some(2));
        }
        other => panic!("expected Deserialize, got {other:?}"),
    }
}
