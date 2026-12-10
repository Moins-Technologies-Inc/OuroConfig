//! Slice 3 golden tests: 10 format- and comment-preserving `set`/`unset` fixtures
//! (inline tables, arrays of tables, CRLF, trailing comments), `DryRun`, and sensitive diff redaction.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code"
)]

mod common;

use common::{tmp, write};
use ouro_config::{
    ConfigDirs, ConflictPolicy, DynamicTable, Edit, EditOp, KeyPath, OpenOptions, Registry,
    SecretRef, Store, WritableLayer, WriteMode,
};

ouro_config::section_type! {
    /// Inline box settings.
    pub struct BoxSpec {
        /// Width.
        w: u16 = 10;
        /// Height.
        h: u16 = 20;
    }
}

ouro_config::section_type! {
    /// One item in an array of tables.
    pub struct ItemEntry {
        /// Item label.
        name: String = String::from("a");
        /// Item weight.
        weight: u16 = 1;
    }
}

ouro_config::section! {
    /// Golden test section.
    pub struct Golden in "golden" (version = 1) {
        /// Frame rate.
        fps: u16 = 60, range = 0 | 30..=480, reload = hot;
        /// Theme name.
        theme: String = String::from("dark"), reload = hot;
        /// Inline box.
        geom: BoxSpec = BoxSpec::default(), reload = hot;
        /// Array of tables.
        items: Vec<ItemEntry> = Vec::new(), reload = hot;
    }
}

ouro_config::section! {
    /// Dotted namespace section.
    pub struct NetMod in "modules.net" (version = 1) {
        /// Whether enabled.
        enabled: bool = false, reload = hot;
    }
}

ouro_config::section! {
    /// Section with a sensitive field for diff redaction tests.
    pub struct AuthSec in "auth" (version = 1) {
        /// Credential reference.
        cred: Option<SecretRef> = None, reload = hot, sensitive;
        /// Sensitive plain string (non-URI) to test field-level diff redaction.
        note: String = String::new(), reload = hot, sensitive;
        /// Sensitive dynamic table for nested subkey and header redaction tests.
        vault: DynamicTable = DynamicTable::new(), reload = hot, sensitive;
        /// Plain label.
        label: String = String::from("default"), reload = hot;
    }
}

fn registry() -> Registry {
    Registry::builder()
        .with::<Golden>()
        .with::<NetMod>()
        .with::<AuthSec>()
        .build()
        .unwrap()
}

fn run_golden(initial: &str, edits: &[(&str, EditOp<'_>)], expected: &str) {
    let dir = tmp();
    let cfg_path = dir.path().join("config/ouro/config.toml");
    write(&cfg_path, initial);
    let dirs = ConfigDirs::under(dir.path());
    let opts = OpenOptions::user(ouro_config::app_name!("golden"), dirs);
    let (mut store, _) = Store::open(&opts, &registry()).unwrap();
    let parsed_keys: Vec<KeyPath> = edits
        .iter()
        .map(|(k, _)| KeyPath::parse(k).unwrap())
        .collect();
    let edit_slice: Vec<Edit<'_>> = parsed_keys
        .iter()
        .zip(edits.iter().map(|(_, op)| *op))
        .map(|(key, op)| Edit { key, op })
        .collect();
    let outcome = store
        .apply(
            WritableLayer::User,
            &edit_slice,
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();
    assert_eq!(outcome.file, cfg_path);
    let actual = std::fs::read_to_string(&cfg_path).unwrap();
    assert_eq!(actual, expected, "golden mismatch");
}

#[test]
fn golden_01_set_scalar_preserves_comments_and_siblings() {
    let initial = "\
# top banner
[golden] # section comment
# before fps
fps = 60 # trailing fps comment
theme = \"nord\" # trailing theme comment
";
    let expected = "\
# top banner
[golden] # section comment
# before fps
fps = 144 # trailing fps comment
theme = \"nord\" # trailing theme comment
";
    run_golden(initial, &[("golden.fps", EditOp::Set("144"))], expected);
}

#[test]
fn golden_02_set_inside_inline_table_preserves_siblings_and_comment() {
    let initial = "\
[golden]
geom = { w = 10, h = 20 } # keep inline comment
theme = \"nord\"
";
    let expected = "\
[golden]
geom = { w = 99, h = 20 } # keep inline comment
theme = \"nord\"
";
    run_golden(initial, &[("golden.geom.w", EditOp::Set("99"))], expected);
}

#[test]
fn golden_03_unset_inside_inline_table_preserves_siblings_and_comment() {
    let initial = "\
[golden]
geom = { w = 10, h = 20 } # inline tail
theme = \"nord\"
";
    let expected = "\
[golden]
geom = { w = 10 } # inline tail
theme = \"nord\"
";
    run_golden(initial, &[("golden.geom.h", EditOp::Unset)], expected);
}

#[test]
fn golden_04_set_preserves_arrays_of_tables_byte_identical() {
    let initial = "\
[golden]
fps = 60 # fps note

[[golden.items]] # first item
name = \"alpha\"
weight = 2

[[golden.items]] # second item
name = \"beta\"
weight = 5
";
    let expected = "\
[golden]
fps = 120 # fps note

[[golden.items]] # first item
name = \"alpha\"
weight = 2

[[golden.items]] # second item
name = \"beta\"
weight = 5
";
    run_golden(initial, &[("golden.fps", EditOp::Set("120"))], expected);
}

#[test]
fn golden_05_unset_preserves_arrays_of_tables_byte_identical() {
    let initial = "\
[golden]
fps = 60
theme = \"nord\" # keep

[[golden.items]]
name = \"alpha\" # keep aot
weight = 2
";
    let expected = "\
[golden]
theme = \"nord\" # keep

[[golden.items]]
name = \"alpha\" # keep aot
weight = 2
";
    run_golden(initial, &[("golden.fps", EditOp::Unset)], expected);
}

#[test]
fn golden_06_set_preserves_crlf_line_endings() {
    let initial = "# header\r\n[golden]\r\nfps = 60 # cap\r\ntheme = \"nord\"\r\n";
    let expected = "# header\r\n[golden]\r\nfps = 240 # cap\r\ntheme = \"nord\"\r\n";
    run_golden(initial, &[("golden.fps", EditOp::Set("240"))], expected);
}

#[test]
fn golden_07_unset_preserves_crlf_line_endings() {
    let initial = "# header\r\n[golden]\r\nfps = 60 # cap\r\ntheme = \"nord\"\r\n";
    let expected = "# header\r\n[golden]\r\ntheme = \"nord\"\r\n";
    run_golden(initial, &[("golden.fps", EditOp::Unset)], expected);
}

#[test]
fn golden_08_set_new_key_in_existing_table_preserves_sibling_comments() {
    let initial = "\
[golden]
theme = \"nord\" # sibling comment
";
    let expected = "\
[golden]
theme = \"nord\" # sibling comment
fps = 120
";
    run_golden(initial, &[("golden.fps", EditOp::Set("120"))], expected);
}

#[test]
fn golden_09_set_creates_dotted_namespace_preserving_existing_content() {
    let initial = "\
# existing config
[golden]
fps = 60 # keep
";
    let dir = tmp();
    let cfg_path = dir.path().join("config/ouro/config.toml");
    write(&cfg_path, initial);
    let dirs = ConfigDirs::under(dir.path());
    let opts = OpenOptions::user(ouro_config::app_name!("golden"), dirs);
    let (mut store, _) = Store::open(&opts, &registry()).unwrap();
    let key = KeyPath::parse("modules.net.enabled").unwrap();
    store
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &key,
                op: EditOp::Set("true"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();
    let actual = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(actual.starts_with(initial), "prefix altered: {actual:?}");
    assert!(
        actual.contains("[modules.net]"),
        "missing dotted table: {actual:?}"
    );
    assert!(actual.contains("enabled = true"), "missing key: {actual:?}");
    assert!(*store.get::<NetMod>().unwrap().enabled());
}

#[test]
fn golden_10_multi_edit_set_and_unset_leaves_untouched_structures_identical() {
    let initial = "\
# banner
[golden]
fps = 60 # fps
theme = \"nord\" # will unset
geom = { w = 10, h = 20 } # untouched inline

[[golden.items]] # untouched aot
name = \"x\"
weight = 3
";
    let expected = "\
# banner
[golden]
fps = 90 # fps
geom = { w = 10, h = 20 } # untouched inline

[[golden.items]] # untouched aot
name = \"x\"
weight = 3
";
    run_golden(
        initial,
        &[
            ("golden.fps", EditOp::Set("90")),
            ("golden.theme", EditOp::Unset),
        ],
        expected,
    );
}

#[test]
fn dry_run_returns_diff_and_writes_nothing() {
    let dir = tmp();
    let cfg_path = dir.path().join("config/ouro/config.toml");
    let initial = "[golden]\nfps = 60\n";
    write(&cfg_path, initial);
    let dirs = ConfigDirs::under(dir.path());
    let opts = OpenOptions::user(ouro_config::app_name!("golden"), dirs);
    let (mut store, _) = Store::open(&opts, &registry()).unwrap();
    let key = KeyPath::parse("golden.fps").unwrap();
    let outcome = store
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &key,
                op: EditOp::Set("144"),
            }],
            WriteMode::DryRun,
            ConflictPolicy::Report,
        )
        .unwrap();
    assert_eq!(outcome.file, cfg_path);
    assert!(outcome.effective_changed);
    assert_eq!(outcome.shadowed_by, None);
    assert!(!outcome.reapplied);
    assert!(outcome.diff.contains("60") && outcome.diff.contains("144"));
    let dry_dbg = format!("{outcome:?}");
    assert!(
        dry_dbg.contains("<redacted "),
        "WriteOutcome Debug must summarise diff as <redacted N bytes>: {dry_dbg}"
    );
    assert!(
        !dry_dbg.contains("fps = 144") && !dry_dbg.contains("fps = 60"),
        "WriteOutcome Debug must not leak non-sensitive diff lines: {dry_dbg}"
    );
    // Disk and in-memory store untouched; no backups created.
    assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), initial);
    assert_eq!(*store.get::<Golden>().unwrap().fps(), 60);
    let entries: Vec<_> = std::fs::read_dir(cfg_path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(entries, vec!["config.toml"]);
}

#[test]
fn sensitive_diff_and_debug_never_leak_secret_values() {
    let dir = tmp();
    let cfg_path = dir.path().join("config/ouro/config.toml");
    let old_uri = ["secret-service://", "vault/", "old-mk-1"].concat();
    let new_uri = ["bitwarden://", "vault/", "new-mk-2"].concat();
    let initial = format!("[auth]\ncred = \"{old_uri}\"\nlabel = \"ok\"\n");
    write(&cfg_path, &initial);
    let dirs = ConfigDirs::under(dir.path());
    let opts = OpenOptions::user(ouro_config::app_name!("golden"), dirs);
    let (mut store, _) = Store::open(&opts, &registry()).unwrap();
    let key = KeyPath::parse("auth.cred").unwrap();
    let edit = Edit {
        key: &key,
        op: EditOp::Set(&new_uri),
    };
    let edit_dbg = format!("{edit:?}");
    assert!(
        !edit_dbg.contains(&new_uri),
        "Edit Debug leaked secret: {edit_dbg}"
    );

    let outcome = store
        .apply(
            WritableLayer::User,
            &[edit],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();
    assert!(
        !outcome.diff.contains(&old_uri),
        "diff leaked old secret: {}",
        outcome.diff
    );
    assert!(
        !outcome.diff.contains(&new_uri),
        "diff leaked new secret: {}",
        outcome.diff
    );
    assert!(
        outcome.diff.contains("<redacted>"),
        "diff missing <redacted>: {}",
        outcome.diff
    );
    let out_dbg = format!("{outcome:?}");
    assert!(!out_dbg.contains(&old_uri) && !out_dbg.contains(&new_uri));
    assert!(
        out_dbg.contains("<redacted "),
        "WriteOutcome Debug must summarise diff as <redacted N bytes>: {out_dbg}"
    );
    assert!(
        !out_dbg.contains("cred ="),
        "WriteOutcome Debug must not leak diff lines: {out_dbg}"
    );

    // Non-URI sensitive String must also be redacted in diff!
    let k_note = KeyPath::parse("auth.note").unwrap();
    let plain_sens = ["priv", "-", "marker", "-", "9911"].concat();
    let out2 = store
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &k_note,
                op: EditOp::Set(&plain_sens),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();
    assert!(
        !out2.diff.contains(&plain_sens),
        "diff leaked sensitive plain string: {}",
        out2.diff
    );
    assert!(
        out2.diff.contains("<redacted>"),
        "diff missing <redacted>: {}",
        out2.diff
    );
}

#[test]
fn sensitive_subkey_and_uri_key_and_table_header_redacted_in_diff() {
    let dir = tmp();
    let cfg_path = dir.path().join("config/ouro/config.toml");
    write(&cfg_path, "[auth]\nlabel = \"ok\"\n");
    let dirs = ConfigDirs::under(dir.path());
    let opts = OpenOptions::user(ouro_config::app_name!("golden"), dirs);
    let (mut store, _) = Store::open(&opts, &registry()).unwrap();

    // (a) Sensitive nested subkey name under auth.vault must never appear in WriteOutcome.diff.
    let subkey_name = "TOP_SECRET_SUBKEY_NAME";
    let k_sub = KeyPath::parse(&format!("auth.vault.{subkey_name}")).unwrap();
    let out_sub = store
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &k_sub,
                op: EditOp::Set("\"secret-val-1\""),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();
    assert!(
        !out_sub.diff.contains(subkey_name),
        "diff leaked sensitive nested subkey name: {}",
        out_sub.diff
    );
    assert!(
        !out_sub.diff.contains("secret-val-1"),
        "diff leaked sensitive nested value: {}",
        out_sub.diff
    );
    assert!(
        out_sub.diff.contains("<redacted>"),
        "diff missing <redacted>: {}",
        out_sub.diff
    );

    // (b) URI-bearing key segment under auth.vault must never leak into WriteOutcome.diff.
    let uri_seg = ["secret-service://", "vault/", "key-uri-leak"].concat();
    let k_uri = KeyPath::parse(&format!("auth.vault.\"{uri_seg}\"")).unwrap();
    let out_uri = store
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &k_uri,
                op: EditOp::Set("\"secret-val-2\""),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();
    assert!(
        !out_uri.diff.contains(&uri_seg) && !out_uri.diff.contains("key-uri-leak"),
        "diff leaked URI-bearing key segment: {}",
        out_uri.diff
    );
    assert!(
        out_uri.diff.contains("<redacted>"),
        "diff missing <redacted>: {}",
        out_uri.diff
    );

    // (c) Nested table header beneath sensitive parent [auth.vault.<subkey>] must be clamped.
    let tbl_sub = "TOP_SECRET_TABLE_SUBKEY";
    let k_tbl = KeyPath::parse(&format!("auth.vault.{tbl_sub}.inner")).unwrap();
    let out_tbl = store
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &k_tbl,
                op: EditOp::Set("\"secret-val-3\""),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();
    assert!(
        !out_tbl.diff.contains(tbl_sub),
        "diff leaked sensitive table header subkey: {}",
        out_tbl.diff
    );
    assert!(
        out_tbl.diff.contains("[auth.vault.<redacted>]"),
        "diff missing clamped sensitive table header: {}",
        out_tbl.diff
    );
}

#[test]
fn crlf_new_key_and_table_insert_does_not_double_newlines() {
    let initial = "[golden]\r\ntheme = \"nord\"\r\n";
    let expected = "[golden]\r\ntheme = \"nord\"\r\nfps = 120\r\n";
    run_golden(initial, &[("golden.fps", EditOp::Set("120"))], expected);

    // Also inserting a new table into a CRLF file must not produce doubled CRLF inside the table.
    let dir = tmp();
    let cfg_path = dir.path().join("config/ouro/config.toml");
    write(&cfg_path, initial);
    let dirs = ConfigDirs::under(dir.path());
    let opts = OpenOptions::user(ouro_config::app_name!("golden"), dirs);
    let (mut store, _) = Store::open(&opts, &registry()).unwrap();
    let key = KeyPath::parse("modules.net.enabled").unwrap();
    store
        .apply(
            WritableLayer::User,
            &[Edit {
                key: &key,
                op: EditOp::Set("true"),
            }],
            WriteMode::Write,
            ConflictPolicy::Report,
        )
        .unwrap();
    let actual = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(
        actual.contains("[modules.net]\r\nenabled = true\r\n"),
        "expected single CRLF after new table header and key, got: {actual:?}"
    );
    assert!(
        !actual.contains("[modules.net]\r\n\r\n"),
        "doubled CRLF after new table header: {actual:?}"
    );
    assert!(
        !actual.ends_with("\r\n\r\n"),
        "doubled trailing CRLF after new key: {actual:?}"
    );
}
