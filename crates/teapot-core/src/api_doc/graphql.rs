//! Saved GraphQL introspection results (`{"data": {"__schema": ...}}` or
//! `{"__schema": ...}`): each field of the query, mutation and subscription
//! types is one operation, `POST` to the endpoint, with its arguments as
//! `argument` parameters.
//!
//! The endpoint is `--server` (its whole URL; `/graphql` when it has no
//! path); with none the operations are unplaced, at `/graphql`. Argument
//! types: `Int` is `integer`, `Float` `number`, `Boolean` `boolean`,
//! `String` and `ID` `string`, a list `array`, an input object `object`, an
//! enum `string` with its first value as the example; `NON_NULL` makes it
//! required. A `defaultValue` is the example when there is one.
//!
//! Each field is counted as an operation before it is read and each of its
//! arguments as a parameter (a repeated name too), against the document's
//! budget.

use std::collections::BTreeMap;

use serde_json::Value;

use super::budget::Budget;
use super::normal::{self, Keep, Params, label, made_example};
use super::{ApiDoc, DocError, ExampleSource, Format, Location, Operation, Options, ParamType};

/// Deepest `ofType` chain followed for an argument's type.
const MAX_TYPE_WRAPPING: usize = 16;

/// The path used when the endpoint is not known or has none.
const DEFAULT_PATH: &str = "/graphql";

/// A response with `errors` next to `data` is a partial result: the schema
/// it carries may miss types or fields, so it is no complete description to
/// replace a stored one with.
fn refuse_execution_errors(root: &Value) -> Result<(), DocError> {
    if let Some(errors) = root
        .get("errors")
        .filter(|e| !e.is_null() && e.as_array().is_none_or(|list| !list.is_empty()))
    {
        let first = errors
            .as_array()
            .and_then(|list| list.first())
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .map(|m| crate::redact::cut_for_message(m, 120));
        return Err(DocError::Malformed(first.map_or_else(
            || {
                "the introspection result carries GraphQL errors, so its schema may be partial"
                    .to_owned()
            },
            |message| {
                format!(
                    "the introspection result carries GraphQL errors (\"{message}\"), so its schema may be partial"
                )
            },
        )));
    }
    Ok(())
}

/// Reads an introspection result, charging `budget` as it goes.
pub(super) fn read(root: &Value, options: &Options, budget: &Budget) -> Result<ApiDoc, DocError> {
    refuse_execution_errors(root)?;
    let schema = root
        .get("__schema")
        .or_else(|| root.get("data").and_then(|d| d.get("__schema")))
        .and_then(Value::as_object)
        .ok_or_else(|| DocError::Malformed("`__schema` is not an object".to_owned()))?;
    // Each type is a step, charged before it is kept in the map.
    let mut types: BTreeMap<&str, &Value> = BTreeMap::new();
    for t in schema
        .get("types")
        .and_then(Value::as_array)
        .ok_or_else(|| DocError::Malformed("`__schema.types` is not a list".to_owned()))?
    {
        budget.steps(1)?;
        if let Some(name) = t.get("name").and_then(Value::as_str) {
            types.insert(name, t);
        }
    }
    let origin = options.server.as_ref().and_then(|s| s.origin.clone());
    let path = options
        .server
        .as_ref()
        .map(|s| s.base_path.as_str())
        .filter(|p| !p.is_empty())
        .unwrap_or(DEFAULT_PATH);
    let Some(template) = normal::template("", path) else {
        return Err(DocError::BadServer("path is too long".to_owned()));
    };
    let pattern = normal::pattern(&template);
    let mut doc = ApiDoc {
        format: Format::GraphQl,
        spec_version: None,
        title: None,
        version: None,
        operations: Vec::new(),
        external_refs: 0,
        skipped: 0,
    };
    for (kind, key) in [
        ("query", "queryType"),
        ("mutation", "mutationType"),
        ("subscription", "subscriptionType"),
    ] {
        let Some(type_name) = schema
            .get(key)
            .and_then(|t| t.get("name"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        let Some(fields) = types
            .get(type_name)
            .and_then(|t| t.get("fields"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        for field in fields {
            budget.operation()?;
            let Some(name) = field.get("name").and_then(Value::as_str) else {
                doc.skipped += 1;
                continue;
            };
            if name.is_empty() || name.len() > super::MAX_NAME || name.chars().any(char::is_control)
            {
                doc.skipped += 1;
                continue;
            }
            let params = arguments(field, &types, budget, &mut doc.skipped)?;
            let op = Operation {
                method: "POST".to_owned(),
                origin: origin.clone(),
                template: template.clone(),
                pattern: pattern.clone(),
                graphql: Some(format!("{kind} {name}")),
                operation_id: None,
                summary: label(field.get("description")),
                content_type: Some("application/json".to_owned()),
                params: params.into_vec(),
            };
            normal::emit(&mut doc, op, budget)?;
        }
    }
    Ok(doc)
}

/// A field's arguments, each counted before it is read; a repeated name
/// keeps the first, one with no usable name is counted in `skipped`.
fn arguments<'b>(
    field: &Value,
    types: &BTreeMap<&str, &Value>,
    budget: &'b Budget,
    skipped: &mut u64,
) -> Result<Params<'b>, DocError> {
    let mut params = Params::new(budget);
    for arg in field
        .get("args")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        params.entry()?;
        let Some(arg_name) = arg.get("name").and_then(Value::as_str) else {
            *skipped += 1;
            continue;
        };
        let (ty, required, first_enum) = arg_type(arg.get("type"), types);
        let example = arg
            .get("defaultValue")
            .and_then(Value::as_str)
            .filter(|d| d.len() <= super::MAX_EXAMPLE)
            .map(|d| (d.to_owned(), ExampleSource::Default))
            .or_else(|| first_enum.map(|e| (e, ExampleSource::Enum)))
            .or_else(|| made_example(ty, None).map(|e| (e, ExampleSource::Schema)));
        if !params.add(
            Location::Argument,
            arg_name,
            ty,
            required,
            example,
            Keep::First,
        )? {
            *skipped += 1;
        }
    }
    Ok(params)
}

/// An argument's type, whether it is required (`NON_NULL` outermost), and
/// an enum's first value.
fn arg_type(
    mut ty: Option<&Value>,
    types: &BTreeMap<&str, &Value>,
) -> (ParamType, bool, Option<String>) {
    let mut required = false;
    for depth in 0..MAX_TYPE_WRAPPING {
        let Some(t) = ty else {
            break;
        };
        match t.get("kind").and_then(Value::as_str) {
            Some("NON_NULL") => {
                if depth == 0 {
                    required = true;
                }
                ty = t.get("ofType");
            }
            Some("LIST") => return (ParamType::Array, required, None),
            Some("INPUT_OBJECT") => return (ParamType::Object, required, None),
            Some("ENUM") => {
                let first = t
                    .get("name")
                    .and_then(Value::as_str)
                    .and_then(|n| types.get(n))
                    .and_then(|e| e.get("enumValues"))
                    .and_then(Value::as_array)
                    .and_then(|v| v.first())
                    .and_then(|v| v.get("name"))
                    .and_then(Value::as_str)
                    .map(|n| normal::clip(n, super::MAX_EXAMPLE));
                return (ParamType::String, required, first);
            }
            Some("SCALAR") => {
                let scalar = match t.get("name").and_then(Value::as_str) {
                    Some("Int") => ParamType::Integer,
                    Some("Float") => ParamType::Number,
                    Some("Boolean") => ParamType::Boolean,
                    Some("String" | "ID") => ParamType::String,
                    _ => ParamType::Unknown,
                };
                return (scalar, required, None);
            }
            _ => break,
        }
    }
    (ParamType::Unknown, required, None)
}
