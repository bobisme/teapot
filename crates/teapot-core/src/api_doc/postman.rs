//! Postman collections, v2.0 and v2.1: every request in the `item` tree
//! (folders followed), with its query, headers, path variables and body
//! fields as parameters, each example `recorded`.
//!
//! - **URL.** A leading `{{variable}}` is the base URL: `--server` when
//!   given, else the collection's `variable` of that name, else none (the
//!   request is unplaced). With `--server`, a request with a full URL keeps
//!   its path under the server's. A URL with no scheme is `http`, as
//!   Postman sends it.
//! - **Placeholders.** A path segment `:id` or `{{id}}` is `{id}`.
//! - **Values.** `{{variable}}` in a value is replaced by the collection's
//!   variable; a value still holding one has no example. Disabled query
//!   pairs, headers and body fields are left out. Scripts (`event`) and
//!   `auth` blocks are never read.
//! - **Body.** `urlencoded` and `formdata` fields; a `raw` JSON object's
//!   top-level keys (read under the document's own budget: a body that is
//!   not JSON gives no fields, a body over a limit refuses the document).
//!   A `body` member that is present and not null always declares a body
//!   and stores its media type, whatever it holds: the `Content-Type`
//!   header, else the raw language (none: `text/plain`), else the mode's
//!   own, else [`UNNAMED_MEDIA`] (`file`, no mode, an unknown mode).
//! - **Budget.** Each request is counted before it is read, each query pair,
//!   header, field and path placeholder before it is read, and each
//!   variable's value before it is copied into a value or a URL. The raw
//!   URL's query is read in place, pair by pair, and only when the request
//!   has no structured `query`; no list of a request's wire entries is made
//!   before each entry is charged.

use std::borrow::Cow;
use std::collections::BTreeMap;

use serde_json::Value;

use super::budget::Budget;
use super::normal::{self, Keep, Params, label};
use super::tree;
use super::{
    ApiDoc, DocError, ExampleSource, Format, Location, Operation, Options, Origin, ParamType,
    Server, UNNAMED_MEDIA,
};

/// Reads a Postman collection, charging `budget` as it goes.
pub(super) fn read(root: &Value, options: &Options, budget: &Budget) -> Result<ApiDoc, DocError> {
    let info = root.get("info");
    let spec_version = info
        .and_then(|i| i.get("schema"))
        .and_then(Value::as_str)
        .and_then(|s| s.split('/').find(|p| p.starts_with("v2")))
        .map(|v| normal::clip(v, 32));
    let mut doc = ApiDoc {
        format: Format::Postman,
        spec_version,
        title: label(info.and_then(|i| i.get("name"))),
        version: label(info.and_then(|i| i.get("version"))),
        operations: Vec::new(),
        external_refs: 0,
        skipped: 0,
    };
    let reader = Reader {
        variables: variables(root.get("variable"), budget)?,
        options,
        budget,
    };
    let Some(items) = root.get("item").and_then(Value::as_array) else {
        return Err(DocError::Malformed(
            "a Postman collection's `item` is not a list".to_owned(),
        ));
    };
    // Folders nest; walked with a stack, not recursion. Each item put on
    // the stack is a step, charged before it is put there.
    budget.steps(items.len())?;
    let mut stack: Vec<&Value> = items.iter().rev().collect();
    while let Some(item) = stack.pop() {
        if let Some(children) = item.get("item").and_then(Value::as_array) {
            budget.steps(children.len())?;
            stack.extend(children.iter().rev());
            continue;
        }
        let Some(request) = item.get("request") else {
            continue;
        };
        budget.operation()?;
        match reader.request(request, label(item.get("name")))? {
            Some((op, skipped)) => {
                normal::emit(&mut doc, op, budget)?;
                doc.skipped += skipped;
            }
            None => doc.skipped += 1,
        }
    }
    Ok(doc)
}

/// The collection's variables: name to text value. Each entry is a step
/// and each one kept is charged its bytes before it is copied.
fn variables(list: Option<&Value>, budget: &Budget) -> Result<BTreeMap<String, String>, DocError> {
    let mut variables = BTreeMap::new();
    for entry in list.and_then(Value::as_array).into_iter().flatten() {
        budget.steps(1)?;
        let Some(key) = entry.get("key").and_then(Value::as_str) else {
            continue;
        };
        let value = match entry.get("value") {
            Some(Value::String(s)) => {
                budget.spend(s.len() as u64)?;
                s.clone()
            }
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::Bool(b)) => b.to_string(),
            _ => continue,
        };
        budget.spend(key.len() as u64)?;
        variables.insert(key.to_owned(), value);
    }
    Ok(variables)
}

struct Reader<'a> {
    variables: BTreeMap<String, String>,
    options: &'a Options,
    budget: &'a Budget,
}

/// A request's URL, split. The raw query is not part of it: it is read
/// in place, pair by pair, and only when the request has no structured
/// query ([`raw_query`]).
struct Url {
    origin: Option<Origin>,
    /// The path as written, before placeholders are renamed.
    path: String,
}

impl Reader<'_> {
    /// `text` with the collection's `{{variables}}` replaced, in one pass;
    /// `Ok(None)` when one is not defined or not closed, or when the result
    /// would be longer than `max` (nothing past `max` is copied). Each
    /// variable's value is charged before it is copied in, so the result can
    /// grow no longer than one string's limit either.
    fn value(&self, text: &str, max: usize) -> Result<Option<String>, DocError> {
        let mut out = String::new();
        let mut rest = text;
        while let Some(at) = rest.find("{{") {
            if out.len() + at > max {
                return Ok(None);
            }
            out.push_str(&rest[..at]);
            let after = &rest[at + 2..];
            let Some(end) = after.find("}}") else {
                return Ok(None);
            };
            let Some(value) = self.variables.get(&after[..end]) else {
                return Ok(None);
            };
            if out.len() + value.len() > max {
                return Ok(None);
            }
            self.budget.grow(out.len(), value.len())?;
            out.push_str(value);
            rest = &after[end + 2..];
        }
        if out.len() + rest.len() > max {
            return Ok(None);
        }
        out.push_str(rest);
        Ok(Some(out))
    }

    /// A recorded example: the value with variables replaced, within the
    /// example limit (nothing longer is copied).
    fn recorded(&self, value: Option<&Value>) -> Result<Option<(String, ExampleSource)>, DocError> {
        let text = match value {
            None => return Ok(None),
            Some(Value::String(s)) => self.value(s, super::MAX_EXAMPLE)?,
            Some(other) => normal::example_text(other),
        };
        Ok(text.map(|t| (t, ExampleSource::Recorded)))
    }

    #[allow(
        clippy::too_many_lines,
        reason = "one request: URL, path, query, headers and body, in the order a reader checks them"
    )]
    /// One request and how many of its parameters were left out; `None`
    /// when it cannot be an operation (no URL, a method that is not one, a
    /// path over its limit).
    fn request(
        &self,
        request: &Value,
        name: Option<String>,
    ) -> Result<Option<(Operation, u64)>, DocError> {
        let (method, url) = match request {
            Value::String(_) => ("GET", request),
            Value::Object(r) => (
                r.get("method").and_then(Value::as_str).unwrap_or("GET"),
                match r.get("url") {
                    Some(url) => url,
                    None => return Ok(None),
                },
            ),
            _ => return Ok(None),
        };
        let Some(method) = normal::method(method) else {
            return Ok(None);
        };
        let Some(raw) = raw_url(url, self.budget)? else {
            return Ok(None);
        };
        let split = self.split(&raw)?;
        let Some(template) = placeholders(&split.path).and_then(|path| normal::template("", &path))
        else {
            return Ok(None);
        };
        let mut params = Params::new(self.budget);
        let mut skipped = 0u64;
        // One entry (counted by the caller before it is read); the first of a
        // location and name is kept, a path placeholder is required.
        let mut push = |params: &mut Params<'_>,
                        location: Location,
                        name: &str,
                        ty: ParamType,
                        example: Option<(String, ExampleSource)>|
         -> Result<(), DocError> {
            if !params.add(location, name, ty, false, example, Keep::First)? {
                skipped += 1;
            }
            Ok(())
        };
        // Path placeholders, with the structured form's values (each entry
        // a step, charged before it is kept).
        let mut path_values: BTreeMap<&str, &Value> = BTreeMap::new();
        for v in url
            .get("variable")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            self.budget.steps(1)?;
            if let (Some(key), Some(value)) = (v.get("key").and_then(Value::as_str), v.get("value"))
            {
                path_values.insert(key, value);
            }
        }
        for segment in template.split('/') {
            if let Some(name) = segment.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                params.entry()?;
                let example = self.recorded(path_values.get(name).copied())?;
                let ty = infer(example.as_ref());
                push(&mut params, Location::Path, name, ty, example)?;
            }
        }
        // Query.
        let structured = url.get("query").and_then(Value::as_array);
        if let Some(pairs) = structured {
            for pair in pairs {
                params.entry()?;
                if disabled(pair) {
                    continue;
                }
                let Some(key) = pair.get("key").and_then(Value::as_str) else {
                    continue;
                };
                let example = self.recorded(pair.get("value"))?;
                let ty = infer(example.as_ref());
                push(&mut params, Location::Query, key, ty, example)?;
            }
        } else {
            // The raw URL's query, only when there is no structured one: read
            // in place, each pair counted before anything of it is copied.
            for pair in raw_query(&raw).split('&').filter(|p| !p.is_empty()) {
                params.entry()?;
                let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
                let example = self
                    .value(value, super::MAX_EXAMPLE)?
                    .map(|v| (v, ExampleSource::Recorded));
                let ty = infer(example.as_ref());
                push(&mut params, Location::Query, key, ty, example)?;
            }
        }
        // Headers.
        let mut content_type = None;
        if let Some(headers) = request.get("header").and_then(Value::as_array) {
            for header in headers {
                params.entry()?;
                if disabled(header) {
                    continue;
                }
                let Some(key) = header.get("key").and_then(Value::as_str) else {
                    continue;
                };
                if key.eq_ignore_ascii_case("content-type") {
                    content_type = header
                        .get("value")
                        .and_then(Value::as_str)
                        .map(|v| normal::clip(v.trim(), 128));
                    continue;
                }
                let example = self.recorded(header.get("value"))?;
                push(
                    &mut params,
                    Location::Header,
                    key,
                    ParamType::String,
                    example,
                )?;
            }
        }
        // Body. A `body` member that is present and not null declares a
        // body, whatever it holds (bn-35go, review cr-nxbzl8): `{}`, no
        // mode, an unknown mode, `disabled`, empty or unreadable text. Its
        // media type is always stored, so a crawl that cannot build it
        // skips the request instead of sending none.
        if let Some(body) = request.get("body").filter(|b| !b.is_null()) {
            let mode = body.get("mode").and_then(Value::as_str).unwrap_or_default();
            let language = body
                .get("options")
                .and_then(|o| o.get("raw"))
                .and_then(|r| r.get("language"))
                .and_then(Value::as_str);
            // The Content-Type header, else the language, else the mode's.
            content_type.get_or_insert_with(|| body_media(mode, language).to_owned());
            match mode {
                "urlencoded" | "formdata" => {
                    for field in body
                        .get(mode)
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                    {
                        params.entry()?;
                        if disabled(field) {
                            continue;
                        }
                        let Some(key) = field.get("key").and_then(Value::as_str) else {
                            continue;
                        };
                        if field.get("type").and_then(Value::as_str) == Some("file") {
                            push(&mut params, Location::Body, key, ParamType::File, None)?;
                        } else {
                            let example = self.recorded(field.get("value"))?;
                            let ty = infer(example.as_ref());
                            push(&mut params, Location::Body, key, ty, example)?;
                        }
                    }
                }
                "raw" if content_type.as_deref().is_some_and(|t| t.contains("json")) => {
                    let raw = body.get("raw").and_then(Value::as_str).unwrap_or("");
                    // Read under the document's budget. A body that is not
                    // JSON, or not an object, gives no fields; one over a
                    // limit refuses the document.
                    let fields = match tree::json(raw, self.budget) {
                        Ok(Value::Object(fields)) => fields,
                        Ok(_) | Err(DocError::Syntax { .. }) => serde_json::Map::new(),
                        Err(refused) => return Err(refused),
                    };
                    for (key, value) in &fields {
                        params.entry()?;
                        let example =
                            normal::example_text(value).map(|t| (t, ExampleSource::Recorded));
                        push(&mut params, Location::Body, key, json_type(value), example)?;
                    }
                }
                _ => {}
            }
        }
        let pattern = normal::pattern(&template);
        Ok(Some((
            Operation {
                method,
                origin: split.origin,
                template,
                pattern,
                graphql: None,
                operation_id: None,
                summary: name,
                content_type,
                params: params.into_vec(),
            },
            skipped,
        )))
    }

    /// The origin and path of a raw URL (module docs, "URL"); its query is
    /// left where it is ([`raw_query`]). A base variable's value is charged
    /// before it is copied in.
    fn split(&self, raw: &str) -> Result<Url, DocError> {
        let raw = raw.trim();
        let before = raw.split(['?', '#']).next().unwrap_or("");
        let server = self.options.server.as_ref();
        // A leading `{{variable}}`: the base URL.
        if let Some(after) = before.strip_prefix("{{")
            && let Some(end) = after.find("}}")
        {
            let name = &after[..end];
            let rest = &after[end + 2..];
            if let Some(server) = server {
                return Ok(Url {
                    origin: server.origin.clone(),
                    path: format!("{}/{rest}", server.base_path),
                });
            }
            // A value that is itself a variable is not expanded again.
            if let Some(value) = self.variables.get(name).filter(|v| !v.contains("{{")) {
                self.budget.grow(rest.len(), value.len())?;
                return self.split(&format!("{value}{rest}"));
            }
            return Ok(Url {
                origin: None,
                path: rest.to_owned(),
            });
        }
        let (scheme, rest) = match before.split_once("://") {
            Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest),
            None => ("http".to_owned(), before),
        };
        let (authority, path) = rest
            .find('/')
            .map_or((rest, ""), |at| (&rest[..at], &rest[at..]));
        if let Some(Server { origin, base_path }) = server {
            return Ok(Url {
                origin: origin.clone(),
                path: format!("{base_path}{path}"),
            });
        }
        let max = self.budget.limits().max_scalar;
        let origin = match self.value(authority, max)?.filter(|a| !a.is_empty()) {
            Some(authority) => {
                normal::server_of(&format!("{scheme}://{authority}"), None, self.budget)?
                    .and_then(|s| s.origin)
            }
            None => None,
        };
        Ok(Url {
            origin,
            path: path.to_owned(),
        })
    }
}

/// The query of a raw URL, in place: after the first `?`, before a `#`.
fn raw_query(raw: &str) -> &str {
    let raw = raw.trim();
    let raw = raw.split('#').next().unwrap_or("");
    raw.split_once('?').map_or("", |(_, query)| query)
}

/// The raw URL of a request: the string or the object's `raw`, in place;
/// or one made from the object's parts, each part a step and charged
/// before it is copied.
fn raw_url<'v>(url: &'v Value, budget: &Budget) -> Result<Option<Cow<'v, str>>, DocError> {
    let u = match url {
        Value::String(s) => return Ok(Some(Cow::Borrowed(s))),
        Value::Object(u) => u,
        _ => return Ok(None),
    };
    if let Some(raw) = u.get("raw").and_then(Value::as_str) {
        return Ok(Some(Cow::Borrowed(raw)));
    }
    let mut raw = String::new();
    let mut add = |text: &str| -> Result<(), DocError> {
        budget.grow(raw.len(), text.len())?;
        raw.push_str(text);
        Ok(())
    };
    if let Some(protocol) = u.get("protocol").and_then(Value::as_str) {
        add(protocol)?;
        add("://")?;
    }
    join(u.get("host"), ".", budget, &mut add)?;
    if let Some(port) = u.get("port").and_then(Value::as_str) {
        add(":")?;
        add(port)?;
    }
    add("/")?;
    join(u.get("path"), "/", budget, &mut add)?;
    Ok(Some(Cow::Owned(raw)))
}

/// A URL part given as text or as a list of parts, joined with `sep`.
fn join(
    part: Option<&Value>,
    sep: &str,
    budget: &Budget,
    add: &mut impl FnMut(&str) -> Result<(), DocError>,
) -> Result<(), DocError> {
    match part {
        Some(Value::String(s)) => add(s),
        Some(Value::Array(parts)) => {
            let mut first = true;
            for part in parts {
                budget.steps(1)?;
                let Some(part) = part.as_str() else {
                    continue;
                };
                if !first {
                    add(sep)?;
                }
                first = false;
                add(part)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// `:id` and `{{id}}` segments as `{id}`, empty segments left out (the
/// template drops them). `None` when the result would be longer than
/// [`super::MAX_TEMPLATE`]: it stops there, so no more than that is made.
fn placeholders(path: &str) -> Option<String> {
    let mut out = String::new();
    for segment in path.split('/').filter(|s| !s.is_empty()) {
        let renamed = segment
            .strip_prefix(':')
            .filter(|n| !n.is_empty())
            .map_or_else(
                || segment.replace("{{", "{").replace("}}", "}"),
                |name| format!("{{{name}}}"),
            );
        if out.len() + 1 + renamed.len() > super::MAX_TEMPLATE {
            return None;
        }
        out.push('/');
        out.push_str(&renamed);
    }
    Some(out)
}

/// A pair, header or field marked `disabled`.
/// The media type of a body of `mode` with no `Content-Type` header: a raw
/// body's language (none is `text/plain`, as Postman sends it), a form's
/// encoding, JSON for GraphQL, and [`UNNAMED_MEDIA`] for a file, no mode
/// (`""`) or a mode this reader does not know.
fn body_media(mode: &str, language: Option<&str>) -> &'static str {
    match (mode, language) {
        ("raw", Some("json")) | ("graphql", _) => "application/json",
        ("raw", Some("xml")) => "application/xml",
        ("raw", Some("html")) => "text/html",
        ("raw", Some("javascript")) => "application/javascript",
        ("raw", _) => "text/plain",
        ("urlencoded", _) => "application/x-www-form-urlencoded",
        ("formdata", _) => "multipart/form-data",
        _ => UNNAMED_MEDIA,
    }
}

fn disabled(value: &Value) -> bool {
    value
        .get("disabled")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// The type a recorded value suggests.
fn infer(example: Option<&(String, ExampleSource)>) -> ParamType {
    let Some((text, _)) = example else {
        return ParamType::String;
    };
    if !text.is_empty() && text.parse::<i64>().is_ok() {
        ParamType::Integer
    } else if text == "true" || text == "false" {
        ParamType::Boolean
    } else {
        ParamType::String
    }
}

/// The type of a JSON value.
fn json_type(value: &Value) -> ParamType {
    match value {
        Value::String(_) => ParamType::String,
        Value::Number(n) if n.is_i64() || n.is_u64() => ParamType::Integer,
        Value::Number(_) => ParamType::Number,
        Value::Bool(_) => ParamType::Boolean,
        Value::Array(_) => ParamType::Array,
        Value::Object(_) => ParamType::Object,
        Value::Null => ParamType::Unknown,
    }
}
