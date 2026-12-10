//! Toolkit-neutral [`FormModel`] generated from a live [`Store`] and its section schema.

use std::fmt;

use schemars::SchemaGenerator;
use schemars::generate::SchemaSettings;
use serde_json::Value;

use crate::error::ConfigError;
use crate::key::{Contribution, KeyPath, Layer, Rejected, Reload, UiHint};
use crate::schema::apply_draft07_transforms;
use crate::secret::{REDACTED, redact_key_uris};
use crate::store::Store;

/// Validation and type metadata for one [`FormField`], derived from the section's JSON Schema
/// and declared `range` rule.
#[derive(Debug, Clone, PartialEq)]
pub struct FormConstraints {
    /// Declared `range` expression (e.g. `"0 | 30..=480"`), if any.
    pub range: Option<&'static str>,
    /// Primary JSON Schema `"type"` (`"boolean"`, `"integer"`, `"number"`, `"string"`, `"array"`,
    /// `"object"`), if resolved.
    pub schema_type: Option<String>,
    /// Numeric lower bound (`minimum`), if declared or inferred by the schema.
    pub minimum: Option<f64>,
    /// Numeric upper bound (`maximum`), if declared or inferred by the schema.
    pub maximum: Option<f64>,
    /// Allowed string choices from JSON Schema `"enum"` (for string enums), in schema order.
    pub choices: Vec<String>,
    /// Regular-expression `"pattern"` constraint (e.g. `SecretRef`), if present.
    pub pattern: Option<String>,
    /// Resolved draft-07 JSON Schema object for this field (sensitive defaults already omitted).
    pub schema: Value,
}

/// One key inside a [`FormModel`], combining effective layered state, provenance, UI hints,
/// reload policy, sensitivity flags, and validation constraints.
///
/// Hand-written [`fmt::Debug`] always redacts `value` and `default` when `sensitive` is `true`.
#[derive(Clone, PartialEq)]
pub struct FormField {
    /// Full key path (`render.max_fps`).
    pub key: KeyPath,
    /// Field name inside the namespace (`max_fps`).
    pub name: &'static str,
    /// Trimmed documentation paragraph from the `section!` declaration.
    pub doc: String,
    /// Rust type name as declared.
    pub type_name: &'static str,
    /// Effective value as TOML text (`None` if unset; `"<redacted>"` when `sensitive`).
    pub value: Option<String>,
    /// Compiled default value (`"<redacted>"` when `sensitive`).
    pub default: String,
    /// Whether the effective value differs semantically from the compiled default.
    pub changed: bool,
    /// Winning layer (`Layer::Defaults` when only the compiled default applies).
    pub layer: Layer,
    /// Winning contribution (redacted when `sensitive`).
    pub origin: Option<Contribution>,
    /// Lower contributions shadowed by `origin`, highest first (redacted when `sensitive`).
    pub shadowed: Vec<Contribution>,
    /// Refused contributions for this key (redacted).
    pub rejected: Vec<Rejected>,
    /// When changes to this key take effect.
    pub reload: Reload,
    /// Optional UI widget hint.
    pub ui: Option<UiHint>,
    /// Whether this field is marked `, advanced`.
    pub advanced: bool,
    /// Whether this field is marked `, sensitive`.
    pub sensitive: bool,
    /// Validation and JSON Schema metadata for this field.
    pub constraints: FormConstraints,
}

impl fmt::Debug for FormField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let shown_value = if self.sensitive {
            self.value.as_ref().map(|_| REDACTED)
        } else {
            self.value.as_deref()
        };
        let shown_default = if self.sensitive {
            REDACTED
        } else {
            self.default.as_str()
        };
        f.debug_struct("FormField")
            .field("key", &redact_key_uris(&self.key))
            .field("name", &self.name)
            .field("doc", &self.doc)
            .field("type_name", &self.type_name)
            .field("value", &shown_value)
            .field("default", &shown_default)
            .field("changed", &self.changed)
            .field("layer", &self.layer)
            .field("origin", &self.origin)
            .field("shadowed", &self.shadowed)
            .field("rejected", &self.rejected)
            .field("reload", &self.reload)
            .field("ui", &self.ui)
            .field("advanced", &self.advanced)
            .field("sensitive", &self.sensitive)
            .field("constraints", &self.constraints)
            .finish()
    }
}

/// Toolkit-neutral settings form model for one configuration namespace.
///
/// Drives both `ouro-ui`'s `SchemaForm` (CORE-006) and `OuroManagement`'s TUI form without
/// per-key UI code.
///
/// ```
/// use ouro_config::{ConfigDirs, OpenOptions, Registry, Store, form_model};
///
/// let dirs = ConfigDirs::under(std::path::Path::new("/nonexistent/ouro-doc-form"));
/// let registry = Registry::builder().build()?;
/// let (store, _) = Store::open(&OpenOptions::user(ouro_config::app_name!("doc"), dirs), &registry)?;
/// let model = form_model(&store, "config")?;
/// assert_eq!(model.namespace, "config");
/// assert!(model.fields.iter().any(|f| f.name == "strict" && !f.changed));
/// # Ok::<(), ouro_config::ConfigError>(())
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct FormModel {
    /// Namespace (`render`, `config`, `modules.wifi`).
    pub namespace: String,
    /// Schema version of the namespace.
    pub version: u32,
    /// Fields in `section!` declaration order.
    pub fields: Vec<FormField>,
}

/// Build a toolkit-neutral [`FormModel`] for `namespace` from `store`.
///
/// Returns [`ConfigError::UnknownNamespace`] if `namespace` is not registered in `store`.
/// Sensitive fields are always redacted (`"<redacted>"`) across effective values, defaults,
/// provenance contributions, and schema metadata.
///
/// ```
/// use ouro_config::{ConfigDirs, ConfigError, OpenOptions, Registry, Store, form_model};
///
/// let dirs = ConfigDirs::under(std::path::Path::new("/nonexistent/ouro-doc-form2"));
/// let registry = Registry::builder().build()?;
/// let (store, _) = Store::open(&OpenOptions::user(ouro_config::app_name!("doc"), dirs), &registry)?;
/// assert!(matches!(
///     form_model(&store, "missing"),
///     Err(ConfigError::UnknownNamespace { .. })
/// ));
/// # Ok::<(), ouro_config::ConfigError>(())
/// ```
pub fn form_model(store: &Store, namespace: &str) -> Result<FormModel, ConfigError> {
    let info = store
        .section_info(namespace)
        .ok_or_else(|| ConfigError::UnknownNamespace {
            namespace: namespace.to_owned(),
        })?;

    let mut generator = SchemaGenerator::new(SchemaSettings::draft07());
    let mut section_schema = (info.schema)(&mut generator);
    apply_draft07_transforms(&mut section_schema);
    let definitions = generator.take_definitions(true);
    let section_val: Value = section_schema.into();
    let props = section_val.get("properties").and_then(Value::as_object);

    let mut fields = Vec::new();
    for meta in (info.keys)() {
        let key = KeyPath::field(info.namespace, meta.name);
        let explanation = store.explain(&key)?;
        let changed = store.is_key_changed(&key);
        let default = store.default_display_value(&key, meta);
        let layer = explanation
            .winner
            .as_ref()
            .map_or(Layer::Defaults, |c| c.layer);

        let raw_prop = props
            .and_then(|p| p.get(meta.name))
            .cloned()
            .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
        let constraints = extract_constraints(meta.range, &raw_prop, &definitions);

        fields.push(FormField {
            key,
            name: meta.name,
            doc: meta.doc_text(),
            type_name: meta.type_name,
            value: explanation.value,
            default,
            changed,
            layer,
            origin: explanation.winner,
            shadowed: explanation.shadowed,
            rejected: explanation.rejected,
            reload: meta.reload,
            ui: meta.ui,
            advanced: meta.advanced,
            sensitive: meta.sensitive,
            constraints,
        });
    }

    Ok(FormModel {
        namespace: info.namespace.to_owned(),
        version: info.version,
        fields,
    })
}

/// Extract [`FormConstraints`] from a property's draft-07 schema and optional `$ref` target.
fn extract_constraints(
    range: Option<&'static str>,
    prop: &Value,
    definitions: &serde_json::Map<String, Value>,
) -> FormConstraints {
    let target = resolve_definition(prop, definitions);
    let schema_type = extract_primary_type(prop).or_else(|| extract_primary_type(target));
    let minimum = prop
        .get("minimum")
        .and_then(Value::as_f64)
        .or_else(|| target.get("minimum").and_then(Value::as_f64));
    let maximum = prop
        .get("maximum")
        .and_then(Value::as_f64)
        .or_else(|| target.get("maximum").and_then(Value::as_f64));
    let choices =
        extract_choices(prop).unwrap_or_else(|| extract_choices(target).unwrap_or_default());
    let pattern = prop
        .get("pattern")
        .and_then(Value::as_str)
        .or_else(|| target.get("pattern").and_then(Value::as_str))
        .map(str::to_owned);

    FormConstraints {
        range,
        schema_type,
        minimum,
        maximum,
        choices,
        pattern,
        schema: prop.clone(),
    }
}

fn resolve_definition<'a>(
    prop: &'a Value,
    definitions: &'a serde_json::Map<String, Value>,
) -> &'a Value {
    if let Some(r) = prop.get("$ref").and_then(Value::as_str)
        && let Some(name) = r.strip_prefix("#/definitions/")
        && let Some(def) = definitions.get(name)
    {
        return def;
    }
    if let Some(all_of) = prop.get("allOf").and_then(Value::as_array) {
        for item in all_of {
            if let Some(r) = item.get("$ref").and_then(Value::as_str)
                && let Some(name) = r.strip_prefix("#/definitions/")
                && let Some(def) = definitions.get(name)
            {
                return def;
            }
        }
    }
    prop
}

fn extract_primary_type(val: &Value) -> Option<String> {
    match val.get("type") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .find(|&t| t != "null")
            .map(str::to_owned),
        _ => None,
    }
}

fn extract_choices(val: &Value) -> Option<Vec<String>> {
    let arr = val.get("enum")?.as_array()?;
    let strings: Vec<String> = arr
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    if strings.is_empty() {
        None
    } else {
        Some(strings)
    }
}
