//! Golden JSON Schema draft-07 and schema-completeness tests for CORE-003 Slice 5 (OuroConfig#11).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test code"
)]

use ouro_config::{DynamicTable, EnumMap, KeyEnum, Registry, SecretRef, Section, schema_json};
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SurfaceRole {
    Panel,
    Popup,
    Overlay,
}

impl KeyEnum for SurfaceRole {
    const ALL: &'static [Self] = &[Self::Panel, Self::Popup, Self::Overlay];

    fn name(self) -> &'static str {
        match self {
            Self::Panel => "panel",
            Self::Popup => "popup",
            Self::Overlay => "overlay",
        }
    }
}

#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    ouro_config::__private::serde::Serialize,
    ouro_config::__private::serde::Deserialize,
    ouro_config::__private::schemars::JsonSchema,
)]
#[serde(crate = "ouro_config::__private::serde", rename_all = "snake_case")]
#[schemars(crate = "ouro_config::__private::schemars")]
enum AdapterChoice {
    Discrete,
    Integrated,
    Auto,
}

ouro_config::non_secret_type!(AdapterChoice);

ouro_config::section_type! {
    /// Per-surface render overrides.
    pub struct SurfaceRender {
        /// Optional look override for this surface.
        look: Option<String> = None;
        /// Blur radius in pixels.
        blur: u8 = 12, range = 0..=100;
    }
}

ouro_config::section_type! {
    /// Nested struct holding a sensitive default that must never leak into JSON Schema.
    pub struct NestedSecretHolder {
        /// Plain label.
        label: String = String::from("default-label");
        /// Sensitive nested token.
        nested_secret: String = String::from("MARKER_NESTED_SECRET_DEFAULT_991"), sensitive;
    }
}

ouro_config::section! {
    /// Render fixture section exercising all Slice 5 schema features.
    pub struct RenderFixture in "render" (version = 2) {
        /// GPU adapter choice.
        adapter: AdapterChoice = AdapterChoice::Discrete, reload = restart, ui = choice;
        /// Frame-rate cap; 0 means display refresh rate.
        max_fps: u16 = 0, range = 0 | 30..=480, reload = hot, ui = slider(step = 10), advanced;
        /// Plain slider without explicit step.
        opacity: u8 = 90, range = 10..=100, reload = hot, ui = slider;
        /// Automatic GPU switching on battery.
        auto_switch: bool = true, reload = hot, ui = toggle;
        /// Free-form display note.
        note: String = String::from("default-note"), reload = hot, ui = text;
        /// Per-surface overrides keyed by `SurfaceRole`.
        surfaces: EnumMap<SurfaceRole, SurfaceRender> = EnumMap::EMPTY, reload = hot, ui = group;
        /// Single nested `section_type!` field.
        default_surface: SurfaceRender = SurfaceRender::default(), reload = hot, ui = group;
        /// Opaque plugin table validated at runtime.
        extra: DynamicTable = DynamicTable::new(), reload = restart, sensitive;
        /// Optional secret reference.
        api_key: Option<SecretRef> = None, reload = restart, sensitive;
        /// Required secret reference with a default URI that must be redacted in schema.
        fallback_secret: SecretRef = SecretRef::parse("secret-service://ouro/MARKER_SECRET_REF_DEFAULT_772").unwrap(), reload = restart, sensitive;
        /// Sensitive plain string with a secret default that must be redacted in schema.
        token_hint: String = String::from("MARKER_PLAIN_SECRET_DEFAULT_883"), reload = restart, advanced, sensitive;
        /// Nested sensitive struct.
        nested_sec: NestedSecretHolder = NestedSecretHolder::default(), reload = restart, sensitive;
    }
}

ouro_config::section! {
    /// Dotted namespace fixture (`modules.wifi`).
    pub struct WifiFixture in "modules.wifi" (version = 1) {
        /// Enable Wi-Fi module.
        enabled: bool = true, reload = hot, ui = toggle;
    }
}

/// Walk a dotted namespace path (`a.b`) inside `root["properties"]`.
fn lookup_namespace<'a>(root: &'a Value, namespace: &str) -> Option<&'a Value> {
    let mut cur = root;
    for seg in namespace.split('.') {
        cur = cur.get("properties")?.get(seg)?;
    }
    Some(cur)
}

/// Resolve a property schema if wrapped in draft-07 `allOf` (`RemoveRefSiblings`) or direct `$ref`.
fn resolve_ref<'a>(root: &'a Value, prop: &'a Value) -> &'a Value {
    if let Some(r) = prop.get("$ref").and_then(Value::as_str)
        && let Some(name) = r.strip_prefix("#/definitions/")
        && let Some(def) = root.get("definitions").and_then(|d| d.get(name))
    {
        return def;
    }
    if let Some(all_of) = prop.get("allOf").and_then(Value::as_array) {
        for item in all_of {
            if let Some(r) = item.get("$ref").and_then(Value::as_str)
                && let Some(name) = r.strip_prefix("#/definitions/")
                && let Some(def) = root.get("definitions").and_then(|d| d.get(name))
            {
                return def;
            }
        }
    }
    prop
}

/// Assert schema-completeness invariant (CORE-003 acceptance 1): every registered key has
/// non-empty `description`, `x-ouro` metadata (incl. `reload`, `advanced`, `sensitive`, non-empty
/// `default`), and either a JSON Schema `type`, `anyOf`, `oneOf`, `allOf`, `enum`, or `$ref`.
fn check_schema_completeness(registry: &Registry, root: &Value) -> Result<(), String> {
    for ns in registry.namespaces() {
        let ns_schema = lookup_namespace(root, ns)
            .ok_or_else(|| format!("missing namespace `{ns}` in schema"))?;
        let props = ns_schema
            .get("properties")
            .and_then(Value::as_object)
            .ok_or_else(|| format!("namespace `{ns}` has no `properties` object"))?;
        let keys = registry
            .keys(ns)
            .ok_or_else(|| format!("missing keys for `{ns}`"))?;
        for meta in keys {
            let prop = props
                .get(meta.name)
                .ok_or_else(|| format!("missing key `{ns}.{}` in schema", meta.name))?;
            let desc = prop
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("");
            if desc.trim().is_empty() {
                return Err(format!(
                    "key `{ns}.{}` lacks non-empty description",
                    meta.name
                ));
            }
            let x_ouro = prop
                .get("x-ouro")
                .and_then(Value::as_object)
                .ok_or_else(|| format!("key `{ns}.{}` lacks `x-ouro` metadata", meta.name))?;
            let def_str = x_ouro.get("default").and_then(Value::as_str).unwrap_or("");
            if def_str.trim().is_empty() {
                return Err(format!("key `{ns}.{}` lacks `x-ouro.default`", meta.name));
            }
            if !meta.sensitive && prop.get("default").is_none() {
                return Err(format!(
                    "non-sensitive key `{ns}.{}` lacks top-level `default`",
                    meta.name
                ));
            }
            if x_ouro.get("reload").and_then(Value::as_str).is_none() {
                return Err(format!("key `{ns}.{}` lacks `x-ouro.reload`", meta.name));
            }
            if x_ouro.get("advanced").and_then(Value::as_bool).is_none() {
                return Err(format!("key `{ns}.{}` lacks `x-ouro.advanced`", meta.name));
            }
            if x_ouro.get("sensitive").and_then(Value::as_bool).is_none() {
                return Err(format!("key `{ns}.{}` lacks `x-ouro.sensitive`", meta.name));
            }
            let has_type = prop.get("type").is_some()
                || prop.get("$ref").is_some()
                || prop.get("allOf").is_some()
                || prop.get("anyOf").is_some()
                || prop.get("oneOf").is_some()
                || prop.get("enum").is_some();
            if !has_type {
                return Err(format!(
                    "key `{ns}.{}` lacks JSON Schema type/ref",
                    meta.name
                ));
            }
        }
    }
    Ok(())
}

#[test]
fn golden_builtin_draft07_schema() {
    let registry = Registry::builder().build().unwrap();
    let schema = schema_json(&registry, None);

    assert_eq!(
        schema["$schema"],
        Value::String("http://json-schema.org/draft-07/schema#".to_owned())
    );
    assert_eq!(schema["type"], Value::String("object".to_owned()));
    assert_eq!(schema["title"], Value::String("OuroConfig".to_owned()));

    let layers = lookup_namespace(&schema, "layers").expect("layers namespace");
    assert_eq!(layers["x-ouro"]["namespace"], "layers");
    assert_eq!(layers["x-ouro"]["version"], 1);
    assert_eq!(layers["properties"]["preset"]["type"], "string");
    assert_eq!(layers["properties"]["preset"]["default"], "moinstech");
    assert_eq!(layers["properties"]["preset"]["x-ouro"]["reload"], "hot");
    assert_eq!(layers["properties"]["preset"]["x-ouro"]["ui"], "choice");
    assert_eq!(layers["properties"]["profile"]["default"], "");

    let config = lookup_namespace(&schema, "config").expect("config namespace");
    assert_eq!(config["x-ouro"]["namespace"], "config");
    assert_eq!(config["x-ouro"]["version"], 1);
    assert_eq!(config["properties"]["strict"]["type"], "boolean");
    assert_eq!(config["properties"]["strict"]["default"], false);
    assert_eq!(config["properties"]["strict"]["x-ouro"]["ui"], "toggle");
    assert_eq!(
        config["properties"]["env_overrides"]["x-ouro"]["reload"],
        "restart"
    );
    assert_eq!(config["properties"]["max_file_bytes"]["minimum"], 4096);
    assert_eq!(config["properties"]["max_file_bytes"]["maximum"], 4_194_304);
    assert_eq!(config["properties"]["max_file_bytes"]["default"], 1_048_576);
    assert_eq!(config["properties"]["backup_keep"]["minimum"], 1);
    assert_eq!(config["properties"]["backup_keep"]["maximum"], 100);
    assert_eq!(config["properties"]["write_retries"]["minimum"], 0);
    assert_eq!(config["properties"]["write_retries"]["maximum"], 5);

    check_schema_completeness(&registry, &schema).expect("built-in schema completeness");
}

#[test]
fn fixture_section_enummap_section_type_dynamictable_secretref_ranges_and_x_ouro() {
    let registry = Registry::builder()
        .with::<RenderFixture>()
        .with::<WifiFixture>()
        .build()
        .unwrap();
    let schema = schema_json(&registry, None);

    check_schema_completeness(&registry, &schema).expect("fixture schema completeness");

    let wifi = lookup_namespace(&schema, "modules.wifi").expect("modules.wifi");
    assert_eq!(wifi["x-ouro"]["namespace"], "modules.wifi");
    assert_eq!(wifi["properties"]["enabled"]["type"], "boolean");

    let render = lookup_namespace(&schema, "render").expect("render namespace");
    assert_eq!(render["x-ouro"]["version"], 2);

    // EnumMap<SurfaceRole, SurfaceRender>: properties per K::ALL variant + additionalProperties: false.
    let surfaces_prop = &render["properties"]["surfaces"];
    assert_eq!(surfaces_prop["x-ouro"]["ui"], "group");
    let surfaces_def = resolve_ref(&schema, surfaces_prop);
    assert_eq!(surfaces_def["type"], "object");
    assert_eq!(surfaces_def["additionalProperties"], Value::Bool(false));
    let role_props = surfaces_def["properties"]
        .as_object()
        .expect("role properties");
    assert_eq!(role_props.len(), 3);
    assert!(role_props.contains_key("panel"));
    assert!(role_props.contains_key("popup"));
    assert!(role_props.contains_key("overlay"));

    // section_type! SurfaceRender has doc comments and range on blur.
    let default_surface_prop = &render["properties"]["default_surface"];
    let surface_def = resolve_ref(&schema, default_surface_prop);
    assert_eq!(surface_def["type"], "object");
    assert_eq!(surface_def["properties"]["blur"]["minimum"], 0);
    assert_eq!(surface_def["properties"]["blur"]["maximum"], 100);
    assert!(
        surface_def["properties"]["blur"]["description"]
            .as_str()
            .is_some_and(|d| d.contains("Blur radius"))
    );

    // DynamicTable: object with additionalProperties: true.
    let extra_prop = &render["properties"]["extra"];
    let extra_def = resolve_ref(&schema, extra_prop);
    assert_eq!(extra_def["type"], "object");
    assert_eq!(extra_def["additionalProperties"], Value::Bool(true));

    // SecretRef: string with pattern and x-ouro.secret_ref == true.
    let secret_prop = &render["properties"]["fallback_secret"];
    let secret_def = resolve_ref(&schema, secret_prop);
    assert_eq!(secret_def["type"], "string");
    assert!(
        secret_def["pattern"]
            .as_str()
            .is_some_and(|p| p.contains("secret-service") && p.contains("bitwarden"))
    );
    assert_eq!(secret_def["x-ouro"]["secret_ref"], Value::Bool(true));

    // Disjoint range `0 | 30..=480` emits `anyOf` + `x-ouro.range`.
    let max_fps = &render["properties"]["max_fps"];
    assert_eq!(max_fps["x-ouro"]["advanced"], Value::Bool(true));
    assert_eq!(max_fps["x-ouro"]["reload"], "hot");
    assert_eq!(max_fps["x-ouro"]["ui"]["slider"]["step"], 10);
    assert!(max_fps["x-ouro"]["range"].as_str().is_some());
    let any_of = max_fps["anyOf"].as_array().expect("disjoint range anyOf");
    assert_eq!(any_of.len(), 2);
    assert_eq!(any_of[0]["const"], 0);
    assert_eq!(any_of[1]["minimum"], 30);
    assert_eq!(any_of[1]["maximum"], 480);

    // Bare slider without step.
    let opacity = &render["properties"]["opacity"];
    assert_eq!(opacity["x-ouro"]["ui"], "slider");
    assert_eq!(opacity["minimum"], 10);
    assert_eq!(opacity["maximum"], 100);

    // Free-form text hint.
    assert_eq!(render["properties"]["note"]["x-ouro"]["ui"], "text");

    // Sensitive fields: top-level `default` stripped, `x-ouro.default == "<redacted>"`,
    // `x-ouro.sensitive == true`, and ZERO secret markers anywhere in serialized JSON.
    for sens_key in [
        "extra",
        "api_key",
        "fallback_secret",
        "token_hint",
        "nested_sec",
    ] {
        let prop = &render["properties"][sens_key];
        assert_eq!(prop["x-ouro"]["sensitive"], Value::Bool(true), "{sens_key}");
        assert_eq!(prop["x-ouro"]["default"], "<redacted>", "{sens_key}");
        assert!(
            prop.get("default").is_none(),
            "sensitive field `{sens_key}` must not emit top-level default"
        );
    }
    let rendered = serde_json::to_string_pretty(&schema).unwrap();
    assert!(!rendered.contains("MARKER_SECRET_REF_DEFAULT_772"));
    assert!(!rendered.contains("MARKER_PLAIN_SECRET_DEFAULT_883"));
    assert!(!rendered.contains("MARKER_NESTED_SECRET_DEFAULT_991"));
}

#[test]
fn namespace_filter_selects_only_requested_namespaces() {
    let registry = Registry::builder()
        .with::<RenderFixture>()
        .with::<WifiFixture>()
        .build()
        .unwrap();
    let filtered = schema_json(&registry, Some(&["layers", "modules.wifi"]));
    let top_props = filtered["properties"].as_object().unwrap();
    assert!(top_props.contains_key("layers"));
    assert!(top_props.contains_key("modules"));
    assert!(!top_props.contains_key("config"));
    assert!(!top_props.contains_key("render"));
}

#[test]
fn completeness_checker_fails_when_doc_or_default_is_missing() {
    let registry = Registry::builder().build().unwrap();
    let mut missing_doc = schema_json(&registry, None);
    missing_doc["properties"]["config"]["properties"]["strict"]
        .as_object_mut()
        .unwrap()
        .remove("description");
    assert!(check_schema_completeness(&registry, &missing_doc).is_err());

    let mut missing_default = schema_json(&registry, None);
    missing_default["properties"]["config"]["properties"]["strict"]
        .as_object_mut()
        .unwrap()
        .remove("default");
    assert!(check_schema_completeness(&registry, &missing_default).is_err());
}

#[test]
fn section_trait_schema_method_generates_enriched_schema() {
    let mut generator = ouro_config::__private::schemars::SchemaGenerator::new(
        ouro_config::__private::schemars::generate::SchemaSettings::draft07(),
    );
    let raw = RenderFixture::schema(&mut generator);
    let val: Value = raw.into();
    assert_eq!(val["x-ouro"]["namespace"], "render");
    assert_eq!(val["x-ouro"]["version"], 2);
    assert_eq!(
        val["properties"]["max_fps"]["x-ouro"]["advanced"],
        Value::Bool(true)
    );
}

ouro_config::section! {
    /// Range edge cases (exclusive, half-open, negative, exact list).
    pub struct RangeEdges in "range_edges" (version = 1) {
        /// Exclusive upper bound.
        excl: u8 = 1, range = 1..10, reload = hot;
        /// Lower bound only.
        min_only: i32 = 10, range = 10.., reload = hot;
        /// Negative bounds.
        signed: i16 = 0, range = -10..=10, reload = hot;
        /// Exact list.
        exact: u8 = 1, range = 1 | 2 | 4, reload = hot;
    }
}

#[test]
fn range_edge_cases_emit_valid_draft07_constraints() {
    let registry = Registry::builder().with::<RangeEdges>().build().unwrap();
    let schema = schema_json(&registry, Some(&["range_edges"]));
    let props = &schema["properties"]["range_edges"]["properties"];

    assert_eq!(props["excl"]["minimum"], 1);
    assert_eq!(props["excl"]["exclusiveMaximum"], 10);
    assert!(props["excl"].get("maximum").is_none());

    assert_eq!(props["min_only"]["minimum"], 10);
    assert!(props["min_only"].get("maximum").is_none());

    assert_eq!(props["signed"]["minimum"], -10);
    assert_eq!(props["signed"]["maximum"], 10);

    let exact_any = props["exact"]["anyOf"].as_array().expect("exact anyOf");
    assert_eq!(exact_any.len(), 3);
    assert_eq!(exact_any[0]["const"], 1);
    assert_eq!(exact_any[1]["const"], 2);
    assert_eq!(exact_any[2]["const"], 4);
}
