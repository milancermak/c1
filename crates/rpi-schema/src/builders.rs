use serde_json::{Map, Value, json};

use crate::JsonSchema;

#[derive(Debug, Clone, Default)]
pub struct StringOptions {
    pub description: Option<String>,
    pub min_length: Option<usize>,
    pub max_length: Option<usize>,
    pub pattern: Option<String>,
    pub format: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct NumberOptions {
    pub description: Option<String>,
    pub minimum: Option<f64>,
    pub maximum: Option<f64>,
    pub exclusive_minimum: Option<f64>,
    pub exclusive_maximum: Option<f64>,
    pub multiple_of: Option<f64>,
}

#[derive(Debug, Clone, Default)]
pub struct ArrayOptions {
    pub description: Option<String>,
    pub min_items: Option<usize>,
    pub max_items: Option<usize>,
    pub unique_items: Option<bool>,
}

#[derive(Debug, Clone, Default)]
pub struct ObjectOptions {
    pub description: Option<String>,
    pub open: bool,
    pub min_properties: Option<usize>,
    pub max_properties: Option<usize>,
}

#[derive(Debug, Clone)]
pub enum Prop {
    Required(JsonSchema),
    Optional(JsonSchema),
}

pub fn req(schema: JsonSchema) -> Prop {
    Prop::Required(schema)
}

pub fn opt(schema: JsonSchema) -> Prop {
    Prop::Optional(schema)
}

pub fn str_schema() -> JsonSchema {
    json!({ "type": "string" })
}

pub fn str_desc(description: impl Into<String>) -> JsonSchema {
    json!({ "type": "string", "description": description.into() })
}

pub fn str_with(options: StringOptions) -> JsonSchema {
    let mut map = Map::new();
    map.insert("type".to_owned(), Value::String("string".to_owned()));
    if let Some(desc) = options.description {
        map.insert("description".to_owned(), Value::String(desc));
    }
    if let Some(min) = options.min_length {
        map.insert("minLength".to_owned(), json!(min));
    }
    if let Some(max) = options.max_length {
        map.insert("maxLength".to_owned(), json!(max));
    }
    if let Some(pat) = options.pattern {
        map.insert("pattern".to_owned(), Value::String(pat));
    }
    if let Some(fmt) = options.format {
        map.insert("format".to_owned(), Value::String(fmt));
    }
    Value::Object(map)
}

fn build_number_schema(type_name: &str, options: NumberOptions) -> JsonSchema {
    let mut map = Map::new();
    map.insert("type".to_owned(), Value::String(type_name.to_owned()));
    if let Some(desc) = options.description {
        map.insert("description".to_owned(), Value::String(desc));
    }
    if let Some(v) = options.minimum {
        map.insert("minimum".to_owned(), json!(v));
    }
    if let Some(v) = options.maximum {
        map.insert("maximum".to_owned(), json!(v));
    }
    if let Some(v) = options.exclusive_minimum {
        map.insert("exclusiveMinimum".to_owned(), json!(v));
    }
    if let Some(v) = options.exclusive_maximum {
        map.insert("exclusiveMaximum".to_owned(), json!(v));
    }
    if let Some(v) = options.multiple_of {
        map.insert("multipleOf".to_owned(), json!(v));
    }
    Value::Object(map)
}

pub fn num_schema() -> JsonSchema {
    json!({ "type": "number" })
}

pub fn num_with(options: NumberOptions) -> JsonSchema {
    build_number_schema("number", options)
}

pub fn int_schema() -> JsonSchema {
    json!({ "type": "integer" })
}

pub fn int_with(options: NumberOptions) -> JsonSchema {
    build_number_schema("integer", options)
}

pub fn bool_schema() -> JsonSchema {
    json!({ "type": "boolean" })
}

pub fn bool_desc(description: impl Into<String>) -> JsonSchema {
    json!({ "type": "boolean", "description": description.into() })
}

pub fn nul_schema() -> JsonSchema {
    json!({ "type": "null" })
}

pub fn unknown_schema() -> JsonSchema {
    Value::Object(Map::new())
}

pub fn lit(value: impl Into<Value>) -> JsonSchema {
    json!({ "const": value.into() })
}

pub fn one_of(values: Vec<Value>) -> JsonSchema {
    json!({ "enum": values })
}

pub fn union_of(schemas: Vec<JsonSchema>) -> JsonSchema {
    json!({ "anyOf": schemas })
}

pub fn nullable(schema: JsonSchema) -> JsonSchema {
    json!({ "anyOf": [schema, { "type": "null" }] })
}

pub fn arr(items: JsonSchema) -> JsonSchema {
    json!({ "type": "array", "items": items })
}

pub fn arr_with(items: JsonSchema, options: ArrayOptions) -> JsonSchema {
    let mut map = Map::new();
    map.insert("type".to_owned(), Value::String("array".to_owned()));
    map.insert("items".to_owned(), items);
    if let Some(desc) = options.description {
        map.insert("description".to_owned(), Value::String(desc));
    }
    if let Some(min) = options.min_items {
        map.insert("minItems".to_owned(), json!(min));
    }
    if let Some(max) = options.max_items {
        map.insert("maxItems".to_owned(), json!(max));
    }
    if let Some(uniq) = options.unique_items {
        map.insert("uniqueItems".to_owned(), Value::Bool(uniq));
    }
    Value::Object(map)
}

pub fn tuple_schema(items: Vec<JsonSchema>) -> JsonSchema {
    let len = items.len();
    json!({
        "type": "array",
        "prefixItems": items,
        "items": false,
        "minItems": len,
    })
}

pub fn map_schema(value: JsonSchema) -> JsonSchema {
    json!({
        "type": "object",
        "additionalProperties": value,
    })
}

pub fn recursive<F>(id: &str, build: F) -> JsonSchema
where
    F: FnOnce(JsonSchema) -> JsonSchema,
{
    let mut built = build(json!({ "$ref": id }));
    if let Value::Object(ref mut map) = built {
        map.insert("$id".to_owned(), Value::String(id.to_owned()));
    }
    built
}

pub fn obj<I, K>(properties: I) -> JsonSchema
where
    I: IntoIterator<Item = (K, Prop)>,
    K: Into<String>,
{
    obj_with(properties, ObjectOptions::default())
}

pub fn obj_open<I, K>(properties: I) -> JsonSchema
where
    I: IntoIterator<Item = (K, Prop)>,
    K: Into<String>,
{
    obj_with(
        properties,
        ObjectOptions {
            open: true,
            ..ObjectOptions::default()
        },
    )
}

pub fn obj_with<I, K>(properties: I, options: ObjectOptions) -> JsonSchema
where
    I: IntoIterator<Item = (K, Prop)>,
    K: Into<String>,
{
    let mut props = Map::new();
    let mut required = Vec::new();
    for (name, prop) in properties {
        let key = name.into();
        match prop {
            Prop::Required(schema) => {
                required.push(Value::String(key.clone()));
                props.insert(key, schema);
            }
            Prop::Optional(schema) => {
                props.insert(key, schema);
            }
        }
    }

    let mut out = Map::new();
    out.insert("type".to_owned(), Value::String("object".to_owned()));
    out.insert("properties".to_owned(), Value::Object(props));
    if !required.is_empty() {
        out.insert("required".to_owned(), Value::Array(required));
    }
    if !options.open {
        out.insert("additionalProperties".to_owned(), Value::Bool(false));
    }
    if let Some(desc) = options.description {
        out.insert("description".to_owned(), Value::String(desc));
    }
    if let Some(min) = options.min_properties {
        out.insert("minProperties".to_owned(), json!(min));
    }
    if let Some(max) = options.max_properties {
        out.insert("maxProperties".to_owned(), json!(max));
    }
    Value::Object(out)
}
