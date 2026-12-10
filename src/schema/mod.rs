//! JSON Schema draft-07 generation ([`schema_json`]) and toolkit-neutral [`FormModel`]
//! ([`form_model`]) for CORE-003 Slice 5 (feature `schema`).

mod form;

use schemars::consts::meta_schemas;
use schemars::generate::SchemaSettings;
use schemars::transform::{
    RemoveRefSiblings, ReplacePrefixItems, ReplaceUnevaluatedProperties, Transform,
};
use schemars::{Schema, SchemaGenerator};
use serde_json::{Map, Number, Value, json};

use crate::key::{KeyMeta, Reload, UiHint};
use crate::secret::REDACTED;
use crate::section::Registry;

pub use form::{FormConstraints, FormField, FormModel, form_model};

/// Generate a JSON Schema (draft-07) document for the registered sections in `registry`.
///
/// When `namespaces` is `None`, every registered section (including the built-in `layers` and
/// `config` namespaces) is emitted in registration order. When `namespaces` is `Some(filter)`,
/// only sections whose namespace appears in `filter` are emitted.
///
/// Sensitive keys never emit raw default values: their top-level `"default"` is omitted and
/// `"x-ouro"."default"` is unconditionally `"<redacted>"`.
///
/// ```
/// use ouro_config::{Registry, schema_json};
///
/// let registry = Registry::builder().build()?;
/// let doc = schema_json(&registry, None);
/// assert_eq!(doc["$schema"], "http://json-schema.org/draft-07/schema#");
/// assert_eq!(doc["properties"]["config"]["properties"]["strict"]["type"], "boolean");
/// assert_eq!(doc["properties"]["layers"]["properties"]["preset"]["default"], "moinstech");
/// # Ok::<(), ouro_config::ConfigError>(())
/// ```
#[must_use]
pub fn schema_json(registry: &Registry, namespaces: Option<&[&str]>) -> Value {
    let _span = tracing::debug_span!("config.schema").entered();

    let mut generator = SchemaGenerator::new(SchemaSettings::draft07());
    let mut root_properties = Map::new();

    for section in registry.sections() {
        if let Some(filter) = namespaces
            && !filter.contains(&section.namespace)
        {
            continue;
        }
        let section_schema = (section.schema)(&mut generator);
        insert_namespace_schema(
            &mut root_properties,
            section.namespace,
            section_schema.into(),
        );
    }

    let mut root = Map::new();
    root.insert(
        "$schema".to_owned(),
        Value::String(meta_schemas::DRAFT07.to_owned()),
    );
    root.insert("title".to_owned(), Value::String("OuroConfig".to_owned()));
    root.insert("type".to_owned(), Value::String("object".to_owned()));
    root.insert("properties".to_owned(), Value::Object(root_properties));

    let definitions = generator.take_definitions(true);
    if !definitions.is_empty() {
        root.insert("definitions".to_owned(), Value::Object(definitions));
    }

    let mut schema = Schema::from(root);
    apply_draft07_transforms(&mut schema);
    schema.into()
}

/// Apply the standard draft-07 transforms to an assembled root schema so `$ref` siblings and
/// 2020-12-only keywords are normalized across all embedded sections.
pub(crate) fn apply_draft07_transforms(schema: &mut Schema) {
    ReplaceUnevaluatedProperties::default().transform(schema);
    RemoveRefSiblings::default().transform(schema);
    ReplacePrefixItems::default().transform(schema);
}

/// Insert `section_schema` into `properties` along a possibly dotted namespace path (`a.b`).
fn insert_namespace_schema(
    properties: &mut Map<String, Value>,
    namespace: &str,
    section_schema: Value,
) {
    let mut segments = namespace.split('.');
    let Some(first) = segments.next() else {
        return;
    };
    let rest: Vec<&str> = segments.collect();
    if rest.is_empty() {
        properties.insert(first.to_owned(), section_schema);
        return;
    }

    let mut current = properties
        .entry(first.to_owned())
        .or_insert_with(|| json!({ "type": "object", "properties": {} }));
    for (idx, seg) in rest.iter().enumerate() {
        let Some(obj) = current.as_object_mut() else {
            return;
        };
        let props = obj
            .entry("properties".to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        let Some(props_map) = props.as_object_mut() else {
            return;
        };
        if idx + 1 == rest.len() {
            props_map.insert((*seg).to_owned(), section_schema);
            return;
        }
        current = props_map
            .entry((*seg).to_owned())
            .or_insert_with(|| json!({ "type": "object", "properties": {} }));
    }
}

/// `schemars` transform attached by [`crate::section!`] to enrich a section schema with `x-ouro`
/// metadata, numeric range constraints, and sensitive-default redaction.
#[doc(hidden)]
pub struct SectionSchemaTransform {
    namespace: &'static str,
    version: u32,
    keys: fn() -> &'static [KeyMeta],
}

impl SectionSchemaTransform {
    /// Construct a transform for a `section!` struct.
    #[must_use]
    pub const fn new(
        namespace: &'static str,
        version: u32,
        keys: fn() -> &'static [KeyMeta],
    ) -> Self {
        Self {
            namespace,
            version,
            keys,
        }
    }
}

impl Transform for SectionSchemaTransform {
    fn transform(&mut self, schema: &mut Schema) {
        let Some(obj) = schema.as_object_mut() else {
            return;
        };
        obj.insert(
            "x-ouro".to_owned(),
            json!({
                "namespace": self.namespace,
                "version": self.version,
            }),
        );
        let Some(props) = obj.get_mut("properties").and_then(Value::as_object_mut) else {
            return;
        };
        for meta in (self.keys)() {
            let Some(prop_val) = props.get_mut(meta.name) else {
                continue;
            };
            enrich_property_schema(prop_val, meta);
        }
    }
}

/// `schemars` transform attached by [`crate::section_type!`] to apply field `range` constraints
/// and redact defaults of `, sensitive` fields.
#[doc(hidden)]
pub struct SectionTypeSchemaTransform {
    fields: &'static [(&'static str, bool, Option<&'static str>)],
}

impl SectionTypeSchemaTransform {
    /// Construct a transform for a `section_type!` struct.
    #[must_use]
    pub const fn new(fields: &'static [(&'static str, bool, Option<&'static str>)]) -> Self {
        Self { fields }
    }
}

impl Transform for SectionTypeSchemaTransform {
    fn transform(&mut self, schema: &mut Schema) {
        let Some(props) = schema
            .as_object_mut()
            .and_then(|o| o.get_mut("properties"))
            .and_then(Value::as_object_mut)
        else {
            return;
        };
        for &(name, sensitive, range) in self.fields {
            let Some(prop_val) = props.get_mut(name) else {
                continue;
            };
            let Some(prop_obj) = prop_val.as_object_mut() else {
                continue;
            };
            if let Some(range_str) = range {
                apply_range_to_object(prop_obj, range_str);
            }
            if sensitive {
                prop_obj.remove("default");
                let x_ouro = prop_obj
                    .entry("x-ouro".to_owned())
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Some(x_map) = x_ouro.as_object_mut() {
                    x_map.insert("sensitive".to_owned(), Value::Bool(true));
                    x_map.insert("default".to_owned(), Value::String(REDACTED.to_owned()));
                }
            }
        }
    }
}

/// Enrich one `section!` property schema with `x-ouro` metadata, range constraints, and
/// sensitive-default redaction.
fn enrich_property_schema(prop_val: &mut Value, meta: &KeyMeta) {
    let Some(prop_obj) = prop_val.as_object_mut() else {
        return;
    };

    if prop_obj
        .get("description")
        .and_then(Value::as_str)
        .is_none_or(|d| d.trim().is_empty())
    {
        prop_obj.insert("description".to_owned(), Value::String(meta.doc_text()));
    }

    if let Some(range_str) = meta.range {
        apply_range_to_object(prop_obj, range_str);
    }

    if meta.sensitive {
        prop_obj.remove("default");
    }

    let mut x_ouro = Map::new();
    x_ouro.insert(
        "reload".to_owned(),
        Value::String(reload_str(meta.reload).to_owned()),
    );
    if let Some(ui) = meta.ui {
        x_ouro.insert("ui".to_owned(), ui_hint_json(ui));
    }
    x_ouro.insert("advanced".to_owned(), Value::Bool(meta.advanced));
    x_ouro.insert("sensitive".to_owned(), Value::Bool(meta.sensitive));
    let shown_default = if meta.sensitive {
        REDACTED
    } else {
        meta.default
    };
    x_ouro.insert(
        "default".to_owned(),
        Value::String(shown_default.to_owned()),
    );
    if let Some(range_str) = meta.range {
        x_ouro.insert("range".to_owned(), Value::String(range_str.to_owned()));
    }
    prop_obj.insert("x-ouro".to_owned(), Value::Object(x_ouro));
}

fn reload_str(reload: Reload) -> &'static str {
    match reload {
        Reload::Hot => "hot",
        Reload::Restart => "restart",
    }
}

fn ui_hint_json(ui: UiHint) -> Value {
    match ui {
        UiHint::Toggle => Value::String("toggle".to_owned()),
        UiHint::Choice => Value::String("choice".to_owned()),
        UiHint::Slider { step: None } => Value::String("slider".to_owned()),
        UiHint::Slider { step: Some(step) } => json!({ "slider": { "step": step } }),
        UiHint::Text => Value::String("text".to_owned()),
        UiHint::Group => Value::String("group".to_owned()),
    }
}

/// Parsed numeric range arm from a `section!` / `section_type!` `range = ...` pattern.
#[derive(Debug, Clone, PartialEq)]
enum RangeArm {
    Exact(Number),
    Bounds {
        min: Option<Number>,
        max: Option<Number>,
        exclusive_max: Option<Number>,
    },
}

/// Parse `range_str` (e.g. `4096..=4_194_304` or `0 | 30..=480`) and attach JSON Schema draft-07
/// numeric constraints to `prop_obj`. Non-numeric patterns are ignored safely (still recorded in
/// `x-ouro.range`).
fn apply_range_to_object(prop_obj: &mut Map<String, Value>, range_str: &str) {
    let Some(arms) = parse_range_arms(range_str) else {
        return;
    };
    if let [single] = arms.as_slice() {
        apply_arm(prop_obj, single);
        return;
    }
    let any_of: Vec<Value> = arms
        .iter()
        .map(|arm| {
            let mut m = Map::new();
            apply_arm(&mut m, arm);
            Value::Object(m)
        })
        .collect();
    prop_obj.insert("anyOf".to_owned(), Value::Array(any_of));
}

fn apply_arm(obj: &mut Map<String, Value>, arm: &RangeArm) {
    match arm {
        RangeArm::Exact(n) => {
            obj.insert("const".to_owned(), Value::Number(n.clone()));
        }
        RangeArm::Bounds {
            min,
            max,
            exclusive_max,
        } => {
            if let Some(n) = min {
                obj.insert("minimum".to_owned(), Value::Number(n.clone()));
            }
            if let Some(n) = max {
                obj.remove("exclusiveMaximum");
                obj.insert("maximum".to_owned(), Value::Number(n.clone()));
            }
            if let Some(n) = exclusive_max {
                obj.remove("maximum");
                obj.insert("exclusiveMaximum".to_owned(), Value::Number(n.clone()));
            }
        }
    }
}

fn parse_range_arms(raw: &str) -> Option<Vec<RangeArm>> {
    let mut arms = Vec::new();
    for part in raw.split('|') {
        let part = part.trim();
        if part.is_empty() {
            return None;
        }
        if let Some((lhs, rhs)) = part.split_once("..=") {
            let min = parse_opt_num(lhs)?;
            let max = parse_opt_num(rhs)?;
            if min.is_none() && max.is_none() {
                return None;
            }
            arms.push(RangeArm::Bounds {
                min,
                max,
                exclusive_max: None,
            });
        } else if let Some((lhs, rhs)) = part.split_once("..") {
            let min = parse_opt_num(lhs)?;
            let exclusive_max = parse_opt_num(rhs)?;
            if min.is_none() && exclusive_max.is_none() {
                return None;
            }
            arms.push(RangeArm::Bounds {
                min,
                max: None,
                exclusive_max,
            });
        } else {
            arms.push(RangeArm::Exact(parse_num(part)?));
        }
    }
    if arms.is_empty() { None } else { Some(arms) }
}

fn parse_opt_num(raw: &str) -> Option<Option<Number>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Some(None)
    } else {
        parse_num(trimmed).map(Some)
    }
}

fn parse_num(raw: &str) -> Option<Number> {
    let cleaned: String = raw
        .chars()
        .filter(|&c| c != '_' && !c.is_whitespace())
        .collect();
    if let Ok(u) = cleaned.parse::<u64>() {
        return Some(Number::from(u));
    }
    if let Ok(i) = cleaned.parse::<i64>() {
        return Some(Number::from(i));
    }
    if let Ok(f) = cleaned.parse::<f64>() {
        return Number::from_f64(f);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrich_property_redacts_manual_sensitive_key_meta_default() {
        let meta = KeyMeta {
            name: "tok",
            doc: "Sensitive token.\n",
            type_name: "String",
            default: "RAW_SECRET_DEFAULT_VALUE",
            range: None,
            reload: Reload::Restart,
            ui: None,
            advanced: false,
            sensitive: true,
        };
        let mut prop = json!({ "type": "string", "default": "RAW_SECRET_DEFAULT_VALUE" });
        enrich_property_schema(&mut prop, &meta);
        assert!(prop.get("default").is_none());
        assert_eq!(prop["x-ouro"]["default"], REDACTED);
        assert_eq!(prop["x-ouro"]["sensitive"], Value::Bool(true));
    }
}
