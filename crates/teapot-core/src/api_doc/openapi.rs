//! `OpenAPI` 3 (3.0, 3.1) and Swagger 2: `paths`, their methods, parameters
//! and request bodies.
//!
//! - **Origin.** `--server`, else `OpenAPI`'s first usable `servers` entry
//!   (an operation's or path's own `servers` first), else Swagger's
//!   `schemes` (`https` when listed or when none is), `host` and
//!   `basePath`. A relative server URL (`/v1`) gives a base path and no
//!   origin.
//! - **Parameters.** A path's parameters, then the operation's, which
//!   replace a path parameter of the same location and name. `in: body` and
//!   `in: formData` (Swagger) and a request body (`OpenAPI` 3) give `body`
//!   parameters: the top-level properties of the body's schema (`allOf`
//!   members merged; the first member of `oneOf` and `anyOf`), required as
//!   its `required` says. A body that is not an object gives none.
//! - **Body media type.** JSON when offered, then form, then multipart,
//!   then the first listed.
//! - **Examples**, first found: the parameter's (`example`, the first of
//!   `examples`, Swagger's `x-example`), the schema's (`example`, the first
//!   of `examples`), for a body field the body's own example; then the
//!   default, then the first `enum` value; then one made from the type.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use super::budget::Budget;
use super::normal::{self, Keep, Params, example_text, label, made_example};
use super::refs::Resolver;
use super::{
    ApiDoc, DocError, ExampleSource, Format, Location, Operation, Options, ParamType, Server,
    UNNAMED_MEDIA,
};

/// The methods a path item may hold.
const METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

/// Deepest `allOf`, `oneOf` or `anyOf` nesting followed for a type or
/// properties; deeper members are not read.
const MAX_COMPOSITION: usize = 8;

/// Reads an `OpenAPI` 3 or Swagger 2 document, charging `budget` for each
/// operation, parameter and reference step as it goes.
pub(super) fn read(
    root: &Value,
    format: Format,
    options: &Options,
    budget: &Budget,
) -> Result<ApiDoc, DocError> {
    let swagger = format == Format::Swagger2;
    let resolver = Resolver::new(root, budget);
    let info = root.get("info");
    let mut doc = ApiDoc {
        format,
        spec_version: label(root.get(if swagger { "swagger" } else { "openapi" })),
        title: label(info.and_then(|i| i.get("title"))),
        version: label(info.and_then(|i| i.get("version"))),
        operations: Vec::new(),
        external_refs: 0,
        skipped: 0,
    };
    let paths = match root.get("paths") {
        None | Some(Value::Null) => return Ok(doc),
        Some(Value::Object(paths)) => paths,
        Some(_) => return Err(DocError::Malformed("`paths` is not an object".to_owned())),
    };
    let base = match &options.server {
        Some(server) => server.clone(),
        None if swagger => swagger_base(root, budget)?,
        None => first_server(root.get("servers"), budget)?.unwrap_or(Server {
            origin: None,
            base_path: String::new(),
        }),
    };
    let read = Reader {
        resolver: &resolver,
        budget,
        swagger,
        root,
        fixed: options.server.is_some(),
    };
    for (path, item) in paths {
        if !path.starts_with('/') {
            // `x-...` extensions.
            continue;
        }
        let Some(item) = resolver.local(item)? else {
            doc.skipped += 1;
            continue;
        };
        let Some(item) = item.as_object() else {
            return Err(DocError::Malformed(format!(
                "the path item {} is not an object",
                normal::clip(path, 64)
            )));
        };
        let item_base = read.override_base(item, &base)?;
        for method in METHODS {
            let Some(op) = item.get(method) else {
                continue;
            };
            budget.operation()?;
            let Some(op) = op.as_object() else {
                return Err(DocError::Malformed(format!(
                    "{method} of {} is not an object",
                    normal::clip(path, 64)
                )));
            };
            let op_base = read.override_base(op, &item_base)?;
            let Some(template) = normal::template(&op_base.base_path, path) else {
                doc.skipped += 1;
                continue;
            };
            let mut params = Params::new(budget);
            let mut content_type = None;
            read.parameters(
                item.get("parameters"),
                &mut params,
                &mut content_type,
                op,
                &mut doc.skipped,
            )?;
            read.parameters(
                op.get("parameters"),
                &mut params,
                &mut content_type,
                op,
                &mut doc.skipped,
            )?;
            // A `requestBody` that is present and not null declares a body
            // (the same rule as a Postman `body`, review cr-nxbzl8).
            if !swagger && let Some(body) = op.get("requestBody").filter(|b| !b.is_null()) {
                read.request_body(body, &mut params, &mut content_type)?;
            }
            let op = Operation {
                method: method.to_ascii_uppercase(),
                origin: op_base.origin,
                pattern: normal::pattern(&template),
                template,
                graphql: None,
                operation_id: label(op.get("operationId")),
                summary: label(op.get("summary")),
                content_type,
                params: params.into_vec(),
            };
            normal::emit(&mut doc, op, budget)?;
        }
    }
    doc.external_refs = resolver.external();
    Ok(doc)
}

/// The first usable entry of an `OpenAPI` `servers` list.
fn first_server(servers: Option<&Value>, budget: &Budget) -> Result<Option<Server>, DocError> {
    let Some(servers) = servers.and_then(Value::as_array) else {
        return Ok(None);
    };
    for server in servers {
        // A shared path item's servers are read again for each path that
        // refers to it: each entry is a step.
        budget.steps(1)?;
        let Some(url) = server.get("url").and_then(Value::as_str) else {
            continue;
        };
        let variables = server.get("variables").and_then(Value::as_object);
        if let Some(usable) = normal::server_of(url, variables, budget)? {
            return Ok(Some(usable));
        }
    }
    Ok(None)
}

/// No origin and no base path.
const fn no_server() -> Server {
    Server {
        origin: None,
        base_path: String::new(),
    }
}

/// Swagger 2's base: `schemes` (`https` when listed or when none is),
/// `host`, `basePath`.
fn swagger_base(root: &Value, budget: &Budget) -> Result<Server, DocError> {
    let base_path = root.get("basePath").and_then(Value::as_str).unwrap_or("");
    let Some(host) = root.get("host").and_then(Value::as_str) else {
        let path = if base_path.is_empty() { "/" } else { base_path };
        return Ok(normal::server_of(path, None, budget)?.unwrap_or_else(no_server));
    };
    // Each listed scheme looked at is a step; no list is made.
    let (mut listed, mut https, mut http) = (false, false, false);
    for scheme in root
        .get("schemes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        budget.steps(1)?;
        let Some(scheme) = scheme.as_str() else {
            continue;
        };
        listed = true;
        https |= scheme == "https";
        http |= scheme == "http";
    }
    let scheme = if !listed || https {
        "https"
    } else if http {
        "http"
    } else {
        return Ok(no_server());
    };
    let base_path = if base_path.starts_with('/') || base_path.is_empty() {
        base_path.to_owned()
    } else {
        format!("/{base_path}")
    };
    Ok(
        normal::server_of(&format!("{scheme}://{host}{base_path}"), None, budget)?
            .unwrap_or_else(no_server),
    )
}

/// One document's reading state.
struct Reader<'a> {
    resolver: &'a Resolver<'a>,
    budget: &'a Budget,
    swagger: bool,
    root: &'a Value,
    /// `--server` was given: an operation's or path's own servers do not
    /// replace it.
    fixed: bool,
}

/// What a schema says about a value.
#[derive(Debug, Clone, Copy)]
struct SchemaInfo<'a> {
    ty: ParamType,
    format: Option<&'a str>,
    /// The schema itself, references followed; `None` for an external one.
    schema: Option<&'a Value>,
}

const UNKNOWN: SchemaInfo<'static> = SchemaInfo {
    ty: ParamType::Unknown,
    format: None,
    schema: None,
};

/// A type name as stored.
fn type_of(name: &str) -> Option<ParamType> {
    Some(match name {
        "string" => ParamType::String,
        "integer" => ParamType::Integer,
        "number" => ParamType::Number,
        "boolean" => ParamType::Boolean,
        "array" => ParamType::Array,
        "object" => ParamType::Object,
        "file" => ParamType::File,
        "null" => return None,
        _ => ParamType::Unknown,
    })
}

/// The schema's own example, default or first `enum` value (each value of
/// `enum` looked at is a step).
fn schema_example(
    schema: &Value,
    budget: &Budget,
) -> Result<Option<(String, ExampleSource)>, DocError> {
    if let Some(text) = schema.get("example").and_then(example_text) {
        return Ok(Some((text, ExampleSource::Example)));
    }
    if let Some(text) = schema
        .get("examples")
        .and_then(Value::as_array)
        .and_then(|e| e.first())
        .and_then(example_text)
    {
        return Ok(Some((text, ExampleSource::Example)));
    }
    if let Some(text) = schema.get("default").and_then(example_text) {
        return Ok(Some((text, ExampleSource::Default)));
    }
    for value in schema
        .get("enum")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        budget.steps(1)?;
        if let Some(text) = example_text(value) {
            return Ok(Some((text, ExampleSource::Enum)));
        }
    }
    Ok(None)
}

impl<'a> Reader<'a> {
    /// The base under an object's own `servers` (`OpenAPI` 3, no `--server`).
    fn override_base(
        &self,
        object: &Map<String, Value>,
        base: &Server,
    ) -> Result<Server, DocError> {
        if self.swagger || self.fixed {
            return Ok(base.clone());
        }
        Ok(first_server(object.get("servers"), self.budget)?.unwrap_or_else(|| base.clone()))
    }

    /// What `schema` says, references and compositions followed.
    fn schema_info(&self, schema: &'a Value) -> Result<SchemaInfo<'a>, DocError> {
        self.schema_info_at(schema, 0, &mut Vec::new())
    }

    fn schema_info_at(
        &self,
        schema: &'a Value,
        depth: usize,
        stack: &mut Vec<*const Value>,
    ) -> Result<SchemaInfo<'a>, DocError> {
        let Some(schema) = self.resolver.local(schema)? else {
            return Ok(UNKNOWN);
        };
        if !schema.is_object() {
            return Ok(UNKNOWN);
        }
        let format = schema.get("format").and_then(Value::as_str);
        let named = match schema.get("type") {
            Some(Value::String(name)) => type_of(name),
            Some(Value::Array(names)) => {
                let mut found = None;
                for name in names {
                    self.budget.steps(1)?;
                    found = name.as_str().and_then(type_of);
                    if found.is_some() {
                        break;
                    }
                }
                found
            }
            _ => None,
        };
        let ty = match named {
            Some(ParamType::String) if format == Some("binary") => ParamType::File,
            Some(ty) => ty,
            None if schema.get("properties").is_some() => ParamType::Object,
            None if schema.get("items").is_some() => ParamType::Array,
            None => {
                let member = ["allOf", "oneOf", "anyOf"].iter().find_map(|k| {
                    schema
                        .get(*k)
                        .and_then(Value::as_array)
                        .and_then(|m| m.first())
                });
                match member {
                    Some(member) if depth < MAX_COMPOSITION => {
                        let at: *const Value = schema;
                        if stack.contains(&at) {
                            return Err(cycle(schema));
                        }
                        stack.push(at);
                        let inner = self.schema_info_at(member, depth + 1, stack)?;
                        stack.pop();
                        return Ok(SchemaInfo {
                            schema: Some(schema),
                            format: inner.format.or(format),
                            ty: inner.ty,
                        });
                    }
                    _ => ParamType::Unknown,
                }
            }
        };
        Ok(SchemaInfo {
            ty,
            format,
            schema: Some(schema),
        })
    }

    /// The top-level properties of an object schema, `allOf` members merged
    /// and the first `oneOf` or `anyOf` member read, with the names it
    /// requires. Each property once, the first met; each one met is counted
    /// as an entry of `params` before it is read.
    fn properties(
        &self,
        schema: &'a Value,
        depth: usize,
        stack: &mut Vec<*const Value>,
        out: &mut BTreeMap<&'a str, &'a Value>,
        required: &mut BTreeSet<&'a str>,
        params: &mut Params<'_>,
    ) -> Result<(), DocError> {
        let Some(schema) = self.resolver.local(schema)? else {
            return Ok(());
        };
        let at: *const Value = schema;
        if stack.contains(&at) {
            return Err(cycle(schema));
        }
        stack.push(at);
        if let Some(props) = schema.get("properties").and_then(Value::as_object) {
            for (name, prop) in props {
                params.entry()?;
                out.entry(name.as_str()).or_insert(prop);
            }
        }
        for name in schema
            .get("required")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            self.budget.steps(1)?;
            required.extend(name.as_str());
        }
        if depth < MAX_COMPOSITION {
            if let Some(members) = schema.get("allOf").and_then(Value::as_array) {
                for member in members {
                    self.properties(member, depth + 1, stack, out, required, params)?;
                }
            }
            for key in ["oneOf", "anyOf"] {
                if let Some(member) = schema
                    .get(key)
                    .and_then(Value::as_array)
                    .and_then(|m| m.first())
                {
                    self.properties(member, depth + 1, stack, out, required, params)?;
                }
            }
        }
        stack.pop();
        Ok(())
    }

    /// The parameters of one `parameters` list, added to `params` (a later
    /// one replaces an earlier one of the same location and name). Each
    /// entry is counted before it is read.
    fn parameters(
        &self,
        list: Option<&'a Value>,
        params: &mut Params<'_>,
        content_type: &mut Option<String>,
        op: &'a Map<String, Value>,
        skipped: &mut u64,
    ) -> Result<(), DocError> {
        let Some(list) = list else {
            return Ok(());
        };
        let Some(list) = list.as_array() else {
            return Err(DocError::Malformed("`parameters` is not a list".to_owned()));
        };
        for item in list {
            params.entry()?;
            let Some(p) = self.resolver.local(item)? else {
                *skipped += 1;
                continue;
            };
            let (Some(name), Some(place)) = (
                p.get("name").and_then(Value::as_str),
                p.get("in").and_then(Value::as_str),
            ) else {
                *skipped += 1;
                continue;
            };
            let required = p.get("required").and_then(Value::as_bool).unwrap_or(false);
            let location = match place {
                "path" => Location::Path,
                "query" => Location::Query,
                "header" => Location::Header,
                "cookie" if !self.swagger => Location::Cookie,
                "body" if self.swagger => {
                    // A body parameter declares a body, with a schema or not.
                    *content_type = Some(self.consumes(op, &["application/json"])?);
                    if let Some(schema) = p.get("schema") {
                        self.body_fields(schema, required, None, params)?;
                    }
                    continue;
                }
                "formData" if self.swagger => {
                    let file = p.get("type").and_then(Value::as_str) == Some("file");
                    *content_type = Some(self.consumes(
                        op,
                        if file {
                            &["multipart/form-data"]
                        } else {
                            &["application/x-www-form-urlencoded", "multipart/form-data"]
                        },
                    )?);
                    Location::Body
                }
                _ => {
                    *skipped += 1;
                    continue;
                }
            };
            let info = if self.swagger && p.get("schema").is_none() {
                // A Swagger 2 parameter carries its type itself.
                let format = p.get("format").and_then(Value::as_str);
                SchemaInfo {
                    ty: p
                        .get("type")
                        .and_then(Value::as_str)
                        .and_then(type_of)
                        .unwrap_or(ParamType::Unknown),
                    format,
                    schema: Some(p),
                }
            } else {
                match p.get("schema") {
                    Some(schema) => self.schema_info(schema)?,
                    None => UNKNOWN,
                }
            };
            let example = match param_example(p, self.swagger) {
                Some(example) => Some(example),
                None => self.schema_or_made(info)?,
            };
            if !params.add(location, name, info.ty, required, example, Keep::Last)? {
                *skipped += 1;
            }
        }
        Ok(())
    }

    /// The example from the schema (its own, default or `enum`), else one
    /// made from the type.
    fn schema_or_made(
        &self,
        info: SchemaInfo<'_>,
    ) -> Result<Option<(String, ExampleSource)>, DocError> {
        if let Some(schema) = info.schema
            && let Some(example) = schema_example(schema, self.budget)?
        {
            return Ok(Some(example));
        }
        Ok(made_example(info.ty, info.format).map(|t| (t, ExampleSource::Schema)))
    }

    /// The body media type of a Swagger operation: the first of `preferred`
    /// that it (or the document) consumes, else the first it consumes, else
    /// the first preferred. Each listed type looked at is a step.
    fn consumes(&self, op: &Map<String, Value>, preferred: &[&str]) -> Result<String, DocError> {
        let mut first = None;
        let mut best: Option<usize> = None;
        for listed in op
            .get("consumes")
            .or_else(|| self.root.get("consumes"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            self.budget.steps(1)?;
            let Some(listed) = listed.as_str() else {
                continue;
            };
            first = first.or(Some(listed));
            if let Some(rank) = preferred.iter().position(|p| *p == listed) {
                best = Some(best.map_or(rank, |b| b.min(rank)));
            }
        }
        Ok(best
            .and_then(|rank| preferred.get(rank).copied())
            .or(first)
            .or_else(|| preferred.first().copied())
            .map_or_else(String::new, |t| normal::clip(t, 128)))
    }

    /// An `OpenAPI` 3 request body.
    fn request_body(
        &self,
        body: &'a Value,
        params: &mut Params<'_>,
        content_type: &mut Option<String>,
    ) -> Result<(), DocError> {
        // A `requestBody` declares a body, whatever it holds (bn-35go,
        // review cr-nxbzl8): one behind an external reference, with no
        // `content` or an empty one, is stored as [`UNNAMED_MEDIA`].
        *content_type = Some(UNNAMED_MEDIA.to_owned());
        let Some(body) = self.resolver.local(body)? else {
            return Ok(());
        };
        let required = body
            .get("required")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let Some(content) = body.get("content").and_then(Value::as_object) else {
            return Ok(());
        };
        let preferred = [
            "application/json",
            "application/x-www-form-urlencoded",
            "multipart/form-data",
        ];
        let chosen = preferred
            .iter()
            .find_map(|p| content.get_key_value(*p))
            .or_else(|| {
                content
                    .iter()
                    .find(|(k, _)| k.starts_with("application/") && k.ends_with("+json"))
            })
            .or_else(|| content.iter().next());
        let Some((media_type, media)) = chosen else {
            return Ok(());
        };
        *content_type = Some(normal::clip(media_type, 128));
        let example = match media.get("example") {
            Some(example) => Some(example),
            None => match media
                .get("examples")
                .and_then(Value::as_object)
                .and_then(|e| e.values().next())
            {
                // A broken reference here refuses the document, as anywhere.
                Some(named) => self.resolver.local(named)?.and_then(|e| e.get("value")),
                None => None,
            },
        };
        if let Some(schema) = media.get("schema") {
            self.body_fields(schema, required, example, params)?;
        }
        Ok(())
    }

    /// The top-level fields of a body schema as `body` parameters. A field
    /// is required when the body is and the schema lists it.
    fn body_fields(
        &self,
        schema: &'a Value,
        body_required: bool,
        body_example: Option<&'a Value>,
        params: &mut Params<'_>,
    ) -> Result<(), DocError> {
        let mut fields = BTreeMap::new();
        let mut required = BTreeSet::new();
        self.properties(
            schema,
            0,
            &mut Vec::new(),
            &mut fields,
            &mut required,
            params,
        )?;
        for (name, prop) in fields {
            let info = self.schema_info(prop)?;
            let example = match body_example
                .and_then(|e| e.get(name))
                .and_then(example_text)
            {
                Some(text) => Some((text, ExampleSource::Example)),
                None => self.schema_or_made(info)?,
            };
            let needed = body_required && required.contains(name);
            params.add(Location::Body, name, info.ty, needed, example, Keep::Last)?;
        }
        Ok(())
    }
}

/// A parameter's own example: `example`, the first of `examples` (its
/// `value`), Swagger's `x-example`.
fn param_example(p: &Value, swagger: bool) -> Option<(String, ExampleSource)> {
    if let Some(text) = p.get("example").and_then(example_text) {
        return Some((text, ExampleSource::Example));
    }
    if let Some(text) = p
        .get("examples")
        .and_then(Value::as_object)
        .and_then(|e| e.values().next())
        .and_then(|e| e.get("value"))
        .and_then(example_text)
    {
        return Some((text, ExampleSource::Example));
    }
    if swagger && let Some(text) = p.get("x-example").and_then(example_text) {
        return Some((text, ExampleSource::Example));
    }
    None
}

/// The error for a composition that contains itself.
fn cycle(schema: &Value) -> DocError {
    let named = ["title", "$id"]
        .iter()
        .find_map(|k| schema.get(*k).and_then(Value::as_str))
        .unwrap_or("a schema");
    DocError::RefCycle {
        pointer: format!("(allOf/oneOf/anyOf of {})", normal::clip(named, 64)),
    }
}
