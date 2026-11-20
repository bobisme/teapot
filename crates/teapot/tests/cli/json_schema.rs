//! A small JSON Schema checker for the schemas `teapot schema` prints (bn-2nv).
//!
//! No validator crate is a dependency of the workspace, and the schemas come
//! from one generator (`schemars`, draft 2020-12), so this covers the
//! keywords it emits: `$ref` into `$defs`, `type` (a name or a list),
//! `properties`, `required`, `additionalProperties`, `items`, `prefixItems`,
//! `enum`, `const`, `anyOf`, `oneOf`, `allOf`, `minimum`, `maximum`,
//! `minItems` and `maxItems`. Any other keyword that constrains a value
//! (`not`, `if`, `pattern`, `uniqueItems`, ...) makes [`check`] report it, so
//! a schema that starts using one is not silently treated as permissive.
//! `format`, `description`, `title`, `default`, `writeOnly`, `deprecated`,
//! `$schema`, `$defs`, `$id` and `x-` keys are annotations and are ignored.

use serde_json::Value;

const ANNOTATIONS: &[&str] = &[
    "format",
    "description",
    "title",
    "default",
    "writeOnly",
    "readOnly",
    "deprecated",
    "examples",
    "$schema",
    "$defs",
    "$id",
    "$comment",
];

const HANDLED: &[&str] = &[
    "$ref",
    "type",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "prefixItems",
    "enum",
    "const",
    "anyOf",
    "oneOf",
    "allOf",
    "minimum",
    "maximum",
    "minItems",
    "maxItems",
];

/// Every way `instance` fails `schema`, each with the path to the value;
/// empty when it validates. `schema` is also the root `$ref`s resolve in.
pub fn check(schema: &Value, instance: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    walk(schema, schema, instance, "$", &mut errors);
    errors
}

fn type_matches(name: &str, v: &Value) -> bool {
    match name {
        "null" => v.is_null(),
        "boolean" => v.is_boolean(),
        "string" => v.is_string(),
        "array" => v.is_array(),
        "object" => v.is_object(),
        "number" => v.is_number(),
        "integer" => {
            v.is_i64()
                || v.is_u64()
                || v.as_f64()
                    .is_some_and(|f| f.fract() == 0.0 && f.is_finite())
        }
        _ => false,
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "one match per JSON Schema keyword, read top to bottom"
)]
fn walk(root: &Value, schema: &Value, v: &Value, at: &str, errors: &mut Vec<String>) {
    let map = match schema {
        Value::Bool(true) => return,
        Value::Bool(false) => {
            errors.push(format!("{at}: the schema allows nothing"));
            return;
        }
        Value::Object(map) => map,
        other => {
            errors.push(format!("{at}: the schema is not a schema: {other}"));
            return;
        }
    };
    for key in map.keys() {
        if !HANDLED.contains(&key.as_str())
            && !ANNOTATIONS.contains(&key.as_str())
            && !key.starts_with("x-")
        {
            errors.push(format!(
                "{at}: schema keyword {key} is not supported by the checker"
            ));
        }
    }
    if let Some(Value::String(r)) = map.get("$ref") {
        match r.strip_prefix('#').and_then(|p| root.pointer(p)) {
            Some(target) => walk(root, target, v, at, errors),
            None => errors.push(format!("{at}: $ref {r} does not resolve")),
        }
    }
    if let Some(t) = map.get("type") {
        let names: Vec<&str> = match t {
            Value::String(s) => vec![s.as_str()],
            Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        if !names.iter().any(|n| type_matches(n, v)) {
            errors.push(format!("{at}: expected {names:?}, got {v}"));
            return;
        }
    }
    if let Some(Value::Array(options)) = map.get("enum")
        && !options.contains(v)
    {
        errors.push(format!("{at}: {v} is not one of {options:?}"));
    }
    if let Some(c) = map.get("const")
        && c != v
    {
        errors.push(format!("{at}: expected {c}, got {v}"));
    }
    if let Some(n) = v.as_f64() {
        if let Some(min) = map.get("minimum").and_then(Value::as_f64)
            && n < min
        {
            errors.push(format!("{at}: {n} is below {min}"));
        }
        if let Some(max) = map.get("maximum").and_then(Value::as_f64)
            && n > max
        {
            errors.push(format!("{at}: {n} is above {max}"));
        }
    }
    if let Some(Value::Array(all)) = map.get("allOf") {
        for s in all {
            walk(root, s, v, at, errors);
        }
    }
    for (key, exactly_one) in [("anyOf", false), ("oneOf", true)] {
        if let Some(Value::Array(options)) = map.get(key) {
            let matching = options
                .iter()
                .filter(|s| {
                    let mut e = Vec::new();
                    walk(root, s, v, at, &mut e);
                    e.is_empty()
                })
                .count();
            if matching == 0 || (exactly_one && matching != 1) {
                errors.push(format!("{at}: {matching} of the {key} options match {v}"));
            }
        }
    }
    match v {
        Value::Object(object) => {
            if let Some(Value::Array(required)) = map.get("required") {
                for name in required.iter().filter_map(Value::as_str) {
                    if !object.contains_key(name) {
                        errors.push(format!("{at}: {name} is required"));
                    }
                }
            }
            let properties = map.get("properties").and_then(Value::as_object);
            for (name, value) in object {
                let here = format!("{at}.{name}");
                match properties.and_then(|p| p.get(name)) {
                    Some(s) => walk(root, s, value, &here, errors),
                    None => match map.get("additionalProperties") {
                        Some(Value::Bool(false)) => {
                            errors.push(format!("{here}: not a declared property"));
                        }
                        Some(s @ Value::Object(_)) => walk(root, s, value, &here, errors),
                        _ => {}
                    },
                }
            }
        }
        Value::Array(items) => {
            if let Some(min) = map.get("minItems").and_then(Value::as_u64)
                && (items.len() as u64) < min
            {
                errors.push(format!("{at}: fewer than {min} items"));
            }
            if let Some(max) = map.get("maxItems").and_then(Value::as_u64)
                && (items.len() as u64) > max
            {
                errors.push(format!("{at}: more than {max} items"));
            }
            let prefix = map.get("prefixItems").and_then(Value::as_array);
            for (i, item) in items.iter().enumerate() {
                let here = format!("{at}[{i}]");
                match prefix.and_then(|p| p.get(i)) {
                    Some(s) => walk(root, s, item, &here, errors),
                    None => {
                        if let Some(s) = map.get("items") {
                            walk(root, s, item, &here, errors);
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

#[test]
fn the_checker_accepts_and_rejects() {
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "n": {"type": "integer", "minimum": 1},
            "s": {"anyOf": [{"type": "string"}, {"type": "null"}]},
            "l": {"type": "array", "items": {"$ref": "#/$defs/D"}}
        },
        "required": ["n"],
        "$defs": {"D": {"type": "string", "enum": ["a", "b"]}}
    });
    let ok = serde_json::json!({"n": 2, "s": null, "l": ["a"], "extra": 1});
    assert_eq!(check(&schema, &ok), Vec::<String>::new());
    for bad in [
        serde_json::json!({}),
        serde_json::json!({"n": 0}),
        serde_json::json!({"n": 1.5}),
        serde_json::json!({"n": 1, "s": 3}),
        serde_json::json!({"n": 1, "l": ["c"]}),
        serde_json::json!([]),
    ] {
        assert!(!check(&schema, &bad).is_empty(), "{bad}");
    }
    let odd = serde_json::json!({"not": {"type": "null"}});
    assert_eq!(check(&odd, &serde_json::json!(1)).len(), 1);
}
