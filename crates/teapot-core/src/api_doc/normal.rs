//! Normalization shared by the readers (module docs of [`super`],
//! "Normalization"): servers, templates and their site-map patterns,
//! methods, examples, the parameters and operations a reader emits (each
//! charged to the document's [`Budget`] as it is emitted), and the last
//! pass over a document.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::io;

use serde_json::{Map, Value};

use super::budget::Budget;
use super::{
    ApiDoc, DocError, ExampleSource, Limits, Location, MAX_EXAMPLE, MAX_LABEL, MAX_NAME,
    MAX_TEMPLATE, Operation, Origin, Param, ParamType, Server,
};
use crate::shape::{canonical_host, path_template};

/// `text` cut to at most `max` bytes on a character boundary.
pub(super) fn clip(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// A label from the document (title, summary, id): text without control
/// characters (each one a space), trimmed, cut to [`MAX_LABEL`]; `None`
/// when empty. At most [`MAX_LABEL`] bytes are copied, however long the
/// text is.
pub(super) fn label(value: Option<&Value>) -> Option<String> {
    let number;
    let text = match value? {
        Value::String(s) => s.as_str(),
        Value::Number(n) => {
            number = n.to_string();
            number.as_str()
        }
        _ => return None,
    };
    let blank = |c: char| c.is_control() || c.is_whitespace();
    let mut out = String::new();
    for c in text.trim_start_matches(blank).chars() {
        let c = if c.is_control() { ' ' } else { c };
        if out.len() + c.len_utf8() > MAX_LABEL {
            break;
        }
        out.push(c);
    }
    out.truncate(out.trim_end().len());
    (!out.is_empty()).then_some(out)
}

/// A version written as text or as a number (`swagger: 2.0` in YAML).
pub(super) fn version_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

/// The origin of an absolute `http` or `https` URL.
fn origin_of(url: &url::Url) -> Option<Origin> {
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = match url.host()? {
        url::Host::Domain(name) => canonical_host(name),
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => ip.to_string(),
    };
    if host.is_empty() {
        return None;
    }
    Some(Origin {
        scheme: scheme.to_owned(),
        host,
        port: url.port_or_known_default()?,
    })
}

/// `--server`: an absolute `http` or `https` URL with a host and no user
/// information, query or fragment.
///
/// # Errors
///
/// [`DocError::BadServer`] saying what is wrong (the URL itself is not
/// repeated: it may hold credentials).
pub fn parse_server(text: &str) -> Result<Server, DocError> {
    let url = url::Url::parse(text.trim())
        .map_err(|_| DocError::BadServer("is not an absolute URL".to_owned()))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(DocError::BadServer(
            "holds user information; give the URL without it".to_owned(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(DocError::BadServer(
            "has a query or a fragment; give the base URL only".to_owned(),
        ));
    }
    let origin = origin_of(&url)
        .ok_or_else(|| DocError::BadServer("is not an http or https URL with a host".to_owned()))?;
    Ok(Server {
        origin: Some(origin),
        base_path: base_path(url.path()),
    })
}

/// A server URL from a document. `OpenAPI`'s `{variable}`s are replaced by
/// their defaults in one pass (a default is not itself expanded); a URL
/// still holding a `{`, or not http(s), is not usable (`Ok(None)`). A
/// relative URL (`/v1`) gives a base path and no origin. User information is
/// dropped, never kept.
///
/// Each default is charged to `budget` before it is copied in, so the URL
/// can grow no longer than one string's limit.
pub(super) fn server_of(
    text: &str,
    variables: Option<&Map<String, Value>>,
    budget: &Budget,
) -> Result<Option<Server>, DocError> {
    let Some(url) = substitute(text.trim(), variables, budget)? else {
        return Ok(None);
    };
    if url.contains('{') {
        return Ok(None);
    }
    if url.starts_with('/') || url.is_empty() {
        let path = url.split(['?', '#']).next().unwrap_or("");
        return Ok(Some(Server {
            origin: None,
            base_path: base_path(path),
        }));
    }
    let Ok(parsed) = url::Url::parse(&url) else {
        return Ok(None);
    };
    Ok(origin_of(&parsed).map(|origin| Server {
        origin: Some(origin),
        base_path: base_path(parsed.path()),
    }))
}

/// `text` with each `{name}` replaced by its variable's default, in one
/// pass; `None` when a `{` is not closed or names no variable with a
/// default. Each default is charged before it is copied.
fn substitute(
    text: &str,
    variables: Option<&Map<String, Value>>,
    budget: &Budget,
) -> Result<Option<String>, DocError> {
    let Some(variables) = variables else {
        return Ok(Some(text.to_owned()));
    };
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            return Ok(None);
        };
        let Some(default) = variables
            .get(&after[..close])
            .and_then(|v| v.get("default"))
            .and_then(Value::as_str)
        else {
            return Ok(None);
        };
        budget.grow(out.len(), default.len())?;
        out.push_str(default);
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    Ok(Some(out))
}

/// A base path: segments joined by one `/`, no trailing `/`; `""` for none.
/// Written segment by segment, no list of segments made; no longer than
/// `path`.
fn base_path(path: &str) -> String {
    let mut out = String::new();
    for segment in path.split('/').filter(|s| !s.is_empty()) {
        out.push('/');
        out.push_str(segment);
    }
    out
}

/// The template of `path` under `base`: one `/` between segments, no
/// trailing `/`, `/` for none. `None` when it is longer than
/// [`MAX_TEMPLATE`] or holds a control character: written segment by
/// segment, it stops at the limit, so no more than it is ever made.
pub(super) fn template(base: &str, path: &str) -> Option<String> {
    let path = path.split(['?', '#']).next().unwrap_or("");
    let mut out = String::new();
    for segment in base
        .split('/')
        .chain(path.split('/'))
        .filter(|s| !s.is_empty())
    {
        if out.len() + 1 + segment.len() > MAX_TEMPLATE || segment.chars().any(char::is_control) {
            return None;
        }
        out.push('/');
        out.push_str(segment);
    }
    if out.is_empty() {
        out.push('/');
    }
    Some(out)
}

/// How the site map spells `template`: a segment with a placeholder is
/// `{*}`; a literal segment is what `crate::shape::path_template` makes of
/// it (`42` is `{id}`, `a b` is `a%20b`). The pattern never holds `{*}`
/// otherwise: the site map writes `{` of a literal as `%7B`.
pub(super) fn pattern(template: &str) -> String {
    let mut out = String::new();
    for segment in template.split('/').filter(|s| !s.is_empty()) {
        if segment.contains('{') {
            out.push_str("/{*}");
            continue;
        }
        let mut probe = String::with_capacity(segment.len() + 1);
        probe.push('/');
        probe.push_str(segment);
        let templated = path_template(probe.as_bytes());
        if templated != "/" {
            out.push_str(&templated);
        }
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

/// An HTTP method as stored: upper case letters (and `-`), at most 32.
pub(super) fn method(text: &str) -> Option<String> {
    let upper = text.trim().to_ascii_uppercase();
    (!upper.is_empty()
        && upper.len() <= 32
        && upper.bytes().all(|b| b.is_ascii_uppercase() || b == b'-'))
    .then_some(upper)
}

/// An example value as text: a string as it is, a number or boolean
/// written out, an object or array as compact JSON. `None` for null, and for
/// text over [`MAX_EXAMPLE`]: a longer one is never copied, and writing an
/// object or array stops at the limit.
pub(super) fn example_text(value: &Value) -> Option<String> {
    match value {
        Value::Null => None,
        Value::String(s) => (s.len() <= MAX_EXAMPLE).then(|| s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::Array(_) | Value::Object(_) => {
            let mut out = Capped(Vec::new());
            serde_json::to_writer(&mut out, value).ok()?;
            String::from_utf8(out.0).ok()
        }
    }
}

/// A writer that fails once more than [`MAX_EXAMPLE`] bytes are written.
struct Capped(Vec<u8>);

impl io::Write for Capped {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.0.len().saturating_add(buf.len()) > MAX_EXAMPLE {
            return Err(io::Error::other("the example is too long"));
        }
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// An example made from the type alone (`format` refines a string).
pub(super) fn made_example(ty: ParamType, format: Option<&str>) -> Option<String> {
    let text = match ty {
        ParamType::String => match format {
            Some("date") => "1970-01-01",
            Some("date-time") => "1970-01-01T00:00:00Z",
            Some("uuid") => "00000000-0000-0000-0000-000000000000",
            Some("email") => "user@example.com",
            Some("uri" | "url") => "https://example.com/",
            Some("ipv4") => "192.0.2.1",
            Some("binary" | "byte") => return None,
            _ => "string",
        },
        ParamType::Integer => "1",
        ParamType::Number => "1.5",
        ParamType::Boolean => "true",
        ParamType::Array | ParamType::Object | ParamType::File | ParamType::Unknown => {
            return None;
        }
    };
    Some(text.to_owned())
}

/// Which of two parameters of the same location and name is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Keep {
    /// The first met (Postman, GraphQL).
    First,
    /// The last met: an operation's parameter replaces its path's
    /// (`OpenAPI`, Swagger).
    Last,
}

/// What one parameter costs besides its text (charged with it).
const PARAM_COST: usize = std::mem::size_of::<Param>();
/// What one operation costs besides its text (charged with it).
const OPERATION_COST: usize = std::mem::size_of::<Operation>();

/// The parameters of one operation as a reader emits them. Every entry the
/// reader reads is counted before it is read ([`Params::entry`]), a
/// repeated or left-out one too, against
/// [`super::Limits::max_parameters`]; every parameter kept is charged its
/// bytes before it is made. Kept by location and name, so a repeat is found
/// in one lookup.
pub(super) struct Params<'b> {
    budget: &'b Budget,
    read: usize,
    kept: BTreeMap<(Location, String), Param>,
}

impl<'b> Params<'b> {
    pub(super) const fn new(budget: &'b Budget) -> Self {
        Self {
            budget,
            read: 0,
            kept: BTreeMap::new(),
        }
    }

    /// One more entry read: a parameter, a body property, a query pair, a
    /// header, a field or an argument.
    pub(super) const fn entry(&mut self) -> Result<(), DocError> {
        self.budget.parameter(&mut self.read)
    }

    /// Adds a parameter. `Ok(false)` (counted by the caller) when its name
    /// is empty, over [`MAX_NAME`] or holds a control character. Path
    /// parameters are always required.
    pub(super) fn add(
        &mut self,
        location: Location,
        name: &str,
        ty: ParamType,
        required: bool,
        example: Option<(String, ExampleSource)>,
        keep: Keep,
    ) -> Result<bool, DocError> {
        if name.is_empty() || name.len() > MAX_NAME || name.chars().any(char::is_control) {
            return Ok(false);
        }
        let example_len = example.as_ref().map_or(0, |(text, _)| text.len());
        self.budget
            .spend((PARAM_COST + 2 * name.len() + example_len) as u64)?;
        let key = (location, name.to_owned());
        if keep == Keep::First && self.kept.contains_key(&key) {
            return Ok(true);
        }
        let (example, example_source) = match example {
            Some((text, source)) => (Some(text), Some(source)),
            None => (None, None),
        };
        self.kept.insert(
            key,
            Param {
                location,
                name: name.to_owned(),
                ty,
                required: required || location == Location::Path,
                example,
                example_source,
            },
        );
        Ok(true)
    }

    /// The parameters, ordered by location and name.
    pub(super) fn into_vec(self) -> Vec<Param> {
        self.kept.into_values().collect()
    }
}

/// Adds `op` to `doc`, charging its bytes first. The reader counted it
/// with [`Budget::operation`] before it read it.
pub(super) fn emit(doc: &mut ApiDoc, op: Operation, budget: &Budget) -> Result<(), DocError> {
    let text = |s: &Option<String>| s.as_ref().map_or(0, String::len);
    // The template is held three times: as itself, in the key `finish`
    // makes, and (about) as the pattern.
    let cost = OPERATION_COST
        + op.method.len()
        + 3 * op.template.len()
        + op.pattern.len()
        + text(&op.graphql)
        + text(&op.operation_id)
        + text(&op.summary)
        + text(&op.content_type);
    budget.spend(cost as u64)?;
    doc.operations.push(op);
    Ok(())
}

/// The last pass over a read document: operations ordered by key, a
/// repeated key merged into the first (parameters it lacks added, in one
/// ordered merge), and the parameter limit on what a merge makes.
pub(super) fn finish(doc: &mut ApiDoc, limits: &Limits) -> Result<(), DocError> {
    let mut by_key: BTreeMap<String, Operation> = BTreeMap::new();
    for op in std::mem::take(&mut doc.operations) {
        match by_key.entry(op.key()) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert(op);
            }
            std::collections::btree_map::Entry::Occupied(mut slot) => {
                let kept = slot.get_mut();
                merge(&mut kept.params, op.params);
                if kept.params.len() > limits.max_parameters {
                    return Err(DocError::TooManyParameters {
                        limit: limits.max_parameters,
                    });
                }
            }
        }
    }
    doc.operations = by_key.into_values().collect();
    Ok(())
}

/// Merges `more` into `kept`, both ordered by location and name with no
/// repeat ([`Params::into_vec`]); on a repeat the one in `kept` stays.
fn merge(kept: &mut Vec<Param>, more: Vec<Param>) {
    let mut old = std::mem::take(kept).into_iter().peekable();
    let mut new = more.into_iter().peekable();
    loop {
        let order = match (old.peek(), new.peek()) {
            (Some(a), Some(b)) => (a.location, &a.name).cmp(&(b.location, &b.name)),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => break,
        };
        match order {
            Ordering::Less => kept.extend(old.next()),
            Ordering::Greater => kept.extend(new.next()),
            Ordering::Equal => {
                kept.extend(old.next());
                new.next();
            }
        }
    }
}
