//! HAR 1.2 export (<http://www.softwareishard.com/blog/har-12-spec/>).
//!
//! One entry per flow, in the order given. Field by field:
//!
//! - `request` and `response` follow [`View`](super::msg::View): by default
//!   the captured sent request and captured upstream response. For an alternate
//!   transport the request is logical and `_teapot.requestRepresentation`
//!   says that its physical upstream representation is unavailable. Likewise
//!   `_teapot.responseRepresentation` distinguishes physical origin capture
//!   from a parsed/rebuilt response.
//! - Header names and values are strings: bytes that are not UTF-8 are shown
//!   with U+FFFD, and the entry says so in `_teapot.notes`.
//! - `headersSize` is the length of the captured head; `bodySize` the stored
//!   body length (after the content coding); `content.size` the decoded
//!   length and `content.compression` the bytes the coding saved. A size that
//!   is not known is `-1`, as the spec says.
//! - A body that is not UTF-8 text is `content.text` in base64 with
//!   `content.encoding: "base64"`. A request body that is not UTF-8 is
//!   `postData.text` in base64 with the custom field `postData._encoding`,
//!   because the 1.2 `postData` has no encoding field.
//! - `timings` come from the flow's own timestamps: `send` is the request's
//!   first byte to its last, `wait` its last byte to the response's first
//!   byte, `receive` the response's first byte to its last. A timestamp the
//!   flow lacks makes the phase 0 (the spec wants a number for these three).
//!   `blocked`, `dns`, `connect` and `ssl` are `-1`: not measured.
//! - A flow with no response has `status: 0`, as browsers record a failed
//!   request, and `_teapot.error` carries the reason.
//! - A body that is not in the store though there was one, or may be, has
//!   the sizes `-1`, a note, and `_teapot.requestBodyCapture` or
//!   `responseBodyCapture`: `partial` (the message had not ended),
//!   `interrupted` (the flow broke off) or `missing` (the head announces it).
//! - Fields the spec does not have are prefixed `_`; they are `_teapot` on an
//!   entry. WebSocket messages and tunnels are not exported.
//!
//! The HAR is built as a [`serde_json::Value`] after redaction, so a redacted
//! document is the same structure with different strings.
//!
//! Owner: bn-148.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::{Map, Value, json};
use teapot_core::flow::{Flow, FlowHttpVersion, Headers};
use time::OffsetDateTime;
use time::format_description::well_known::{Rfc2822, Rfc3339};

use super::msg::{Line, Msg, View, exchange, request_representation, response_representation};
use super::redact::RedactMessage as _;
use super::url::{self, locate, percent_decode, query_pairs};
use super::{BodyPolicy, ExportError, ExportItem, ExportOptions, Rendered};

/// The HAR version written.
pub const VERSION: &str = "1.2";

fn lossy(bytes: &[u8], lossy_seen: &mut bool) -> String {
    std::str::from_utf8(bytes).map_or_else(
        |_| {
            *lossy_seen = true;
            String::from_utf8_lossy(bytes).into_owned()
        },
        str::to_owned,
    )
}

fn header_list(headers: &Headers, lossy_seen: &mut bool) -> Value {
    Value::Array(
        headers
            .iter()
            .map(|h| {
                json!({
                    "name": lossy(h.name(), lossy_seen),
                    "value": lossy(h.value(), lossy_seen),
                })
            })
            .collect(),
    )
}

fn pairs_list(raw: &[(&[u8], Option<&[u8]>)], lossy_seen: &mut bool) -> Value {
    Value::Array(
        raw.iter()
            .map(|(name, value)| {
                json!({
                    "name": lossy(&percent_decode(name, true), lossy_seen),
                    "value": lossy(&percent_decode(value.unwrap_or(b""), true), lossy_seen),
                })
            })
            .collect(),
    )
}

fn request_cookies(headers: &Headers, lossy_seen: &mut bool) -> Value {
    let mut out = Vec::new();
    for value in headers.get_all(b"cookie") {
        for piece in value.split(|&b| b == b';') {
            let piece = piece.trim_ascii();
            if piece.is_empty() {
                continue;
            }
            let (name, val) = piece
                .iter()
                .position(|&b| b == b'=')
                .map_or((piece, &b""[..]), |i| (&piece[..i], &piece[i + 1..]));
            out.push(json!({"name": lossy(name, lossy_seen), "value": lossy(val, lossy_seen)}));
        }
    }
    Value::Array(out)
}

fn response_cookies(headers: &Headers, lossy_seen: &mut bool) -> Value {
    let mut out = Vec::new();
    for value in headers.get_all(b"set-cookie") {
        let mut parts = value.split(|&b| b == b';');
        let first = parts.next().unwrap_or(b"").trim_ascii();
        let (name, val) = first
            .iter()
            .position(|&b| b == b'=')
            .map_or((first, &b""[..]), |i| (&first[..i], &first[i + 1..]));
        let mut cookie = Map::new();
        cookie.insert("name".into(), lossy(name, lossy_seen).into());
        cookie.insert("value".into(), lossy(val, lossy_seen).into());
        for attribute in parts {
            let attribute = attribute.trim_ascii();
            let (key, val) = attribute
                .iter()
                .position(|&b| b == b'=')
                .map_or((attribute, &b""[..]), |i| {
                    (&attribute[..i], &attribute[i + 1..])
                });
            let text = lossy(val, lossy_seen);
            match String::from_utf8_lossy(key).to_ascii_lowercase().as_str() {
                "path" => {
                    cookie.insert("path".into(), text.into());
                }
                "domain" => {
                    cookie.insert("domain".into(), text.into());
                }
                "expires" => {
                    if let Some(iso) = OffsetDateTime::parse(&text, &Rfc2822)
                        .ok()
                        .and_then(|t| t.format(&Rfc3339).ok())
                    {
                        cookie.insert("expires".into(), iso.into());
                    }
                }
                "httponly" => {
                    cookie.insert("httpOnly".into(), true.into());
                }
                "secure" => {
                    cookie.insert("secure".into(), true.into());
                }
                _ => {}
            }
        }
        out.push(Value::Object(cookie));
    }
    Value::Array(out)
}

fn millis(from: OffsetDateTime, to: Option<OffsetDateTime>) -> f64 {
    to.map_or(0.0, |to| (to - from).as_seconds_f64() * 1000.0)
        .max(0.0)
}

/// The text of a body and how it is encoded.
fn body_text(bytes: &[u8]) -> (String, bool) {
    std::str::from_utf8(bytes)
        .map_or_else(|_| (BASE64.encode(bytes), true), |t| (t.to_owned(), false))
}

fn size_of(len: usize) -> i64 {
    i64::try_from(len).unwrap_or(i64::MAX)
}

/// What the entry says about one body, besides the bytes.
struct Sizes {
    head: i64,
    body: i64,
}

fn sizes(msg: &Msg) -> Sizes {
    Sizes {
        head: if msg.raw_head.is_empty() {
            -1
        } else {
            size_of(msg.raw_head.len())
        },
        body: match (&msg.body, msg.gap) {
            (Some(body), _) => i64::try_from(body.captured_len).unwrap_or(i64::MAX),
            (None, Some(_)) => -1,
            (None, None) => 0,
        },
    }
}

fn mime(headers: &Headers, lossy_seen: &mut bool) -> String {
    headers
        .get(b"content-type")
        .map_or_else(String::new, |v| lossy(v.trim_ascii(), lossy_seen))
}

fn request_json(
    req: &Msg,
    flow: &Flow,
    recorded_version: Option<FlowHttpVersion>,
    original: &Sizes,
    policy: BodyPolicy,
    notes: &mut Vec<String>,
    lossy_seen: &mut bool,
) -> Value {
    let (method, version) = match &req.line {
        Line::Request {
            method, version, ..
        } => (lossy(method, lossy_seen), version.as_slice()),
        _ => (String::new(), &[][..]),
    };
    let version = recorded_version.map_or_else(
        || lossy(version, lossy_seen),
        |version| version.as_str().to_owned(),
    );
    let located = locate(req, flow.destination.as_ref());
    let url_text = match &located {
        Ok(w) => {
            let full = match &w.request_target {
                None => w.url.clone(),
                Some(target) if url::is_absolute(target) => target.clone(),
                Some(target) => [&w.url[..], &target[..]].concat(),
            };
            lossy(&full, lossy_seen)
        }
        Err(why) => {
            notes.push(format!("no URL: {why}"));
            match &req.line {
                Line::Request { target, .. } => lossy(target, lossy_seen),
                _ => String::new(),
            }
        }
    };
    let url_bytes = url_text.as_bytes();
    let mut object = Map::new();
    object.insert("method".into(), method.into());
    object.insert("url".into(), url_text.clone().into());
    object.insert("httpVersion".into(), version.into());
    object.insert("cookies".into(), request_cookies(&req.headers, lossy_seen));
    object.insert("headers".into(), header_list(&req.headers, lossy_seen));
    object.insert(
        "queryString".into(),
        pairs_list(&query_pairs(url_bytes), lossy_seen),
    );
    if let Some(body) = &req.body {
        let mime_type = mime(&req.headers, lossy_seen);
        let mut post = Map::new();
        post.insert("mimeType".into(), mime_type.clone().into());
        match (&body.bytes, policy) {
            (_, BodyPolicy::Omit) => {
                post.insert("text".into(), "".into());
                post.insert("comment".into(), "body omitted".into());
            }
            (None, _) => {
                post.insert("text".into(), "".into());
                post.insert("comment".into(), "body not loaded".into());
                notes.push("the request body was not loaded".to_owned());
            }
            (Some(bytes), BodyPolicy::Include) => {
                let plain = match body.plain(&req.headers) {
                    Ok(Some(plain)) => plain.into_owned(),
                    Ok(None) => Vec::new(),
                    Err(why) => {
                        notes.push(format!("request body shown as stored: {why}"));
                        bytes.clone()
                    }
                };
                // The media type alone, never a parameter's text.
                let form = mime_type.split(';').next().is_some_and(|t| {
                    t.trim()
                        .eq_ignore_ascii_case("application/x-www-form-urlencoded")
                });
                let params: Option<Vec<Value>> = form.then(|| form_params(&plain)).flatten();
                if let Some(params) = params {
                    post.insert("params".into(), Value::Array(params));
                } else {
                    let (text, base64) = body_text(&plain);
                    post.insert("text".into(), text.into());
                    if base64 {
                        post.insert("_encoding".into(), "base64".into());
                    }
                }
                if let Some(why) = body.shortfall() {
                    post.insert("comment".into(), why.clone().into());
                    notes.push(format!("request body: {why}"));
                }
            }
        }
        object.insert("postData".into(), Value::Object(post));
    }
    object.insert("headersSize".into(), original.head.into());
    object.insert("bodySize".into(), original.body.into());
    Value::Object(object)
}

/// Form fields, when every name and value is UTF-8 once decoded.
fn form_params(body: &[u8]) -> Option<Vec<Value>> {
    let mut out = Vec::new();
    for piece in body.split(|&b| b == b'&').filter(|p| !p.is_empty()) {
        let (name, value) = piece
            .iter()
            .position(|&b| b == b'=')
            .map_or((piece, &b""[..]), |i| (&piece[..i], &piece[i + 1..]));
        let name = String::from_utf8(percent_decode(name, true)).ok()?;
        let value = String::from_utf8(percent_decode(value, true)).ok()?;
        out.push(json!({"name": name, "value": value}));
    }
    Some(out)
}

fn response_json(
    resp: Option<&Msg>,
    original: Option<&Sizes>,
    policy: BodyPolicy,
    notes: &mut Vec<String>,
    lossy_seen: &mut bool,
) -> Value {
    let Some(resp) = resp else {
        return json!({
            "status": 0,
            "statusText": "",
            "httpVersion": "",
            "cookies": [],
            "headers": [],
            "content": {"size": 0, "mimeType": ""},
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": -1,
        });
    };
    let (version, status, reason) = match &resp.line {
        Line::Response {
            version,
            status,
            reason,
        } => (
            lossy(version, lossy_seen),
            i64::from(*status),
            lossy(reason, lossy_seen),
        ),
        _ => (String::new(), 0, String::new()),
    };
    let mime_type = mime(&resp.headers, lossy_seen);
    let mut content = Map::new();
    content.insert("mimeType".into(), mime_type.into());
    match &resp.body {
        None => {
            let size = if resp.gap.is_some() { -1 } else { 0 };
            content.insert("size".into(), size.into());
            if let Some(gap) = resp.gap {
                content.insert("comment".into(), gap.note("response").into());
            }
        }
        Some(body) => {
            let stored = size_of(usize::try_from(body.captured_len).unwrap_or(usize::MAX));
            match (&body.bytes, policy) {
                (_, BodyPolicy::Omit) => {
                    content.insert("size".into(), stored.into());
                    content.insert("comment".into(), "body omitted".into());
                }
                (None, _) => {
                    content.insert("size".into(), stored.into());
                    content.insert("comment".into(), "body not loaded".into());
                    notes.push("the response body was not loaded".to_owned());
                }
                (Some(stored_bytes), BodyPolicy::Include) => {
                    let coded = resp.headers.contains(b"content-encoding");
                    let (plain, comment) = match body.plain(&resp.headers) {
                        Ok(Some(p)) => (p.into_owned(), None),
                        Ok(None) => (Vec::new(), None),
                        Err(why) => (
                            stored_bytes.clone(),
                            Some(format!("shown as stored: {why}")),
                        ),
                    };
                    let (text, base64) = body_text(&plain);
                    content.insert("size".into(), size_of(plain.len()).into());
                    if coded && comment.is_none() && body.is_whole() {
                        content
                            .insert("compression".into(), (size_of(plain.len()) - stored).into());
                    }
                    content.insert("text".into(), text.into());
                    if base64 {
                        content.insert("encoding".into(), "base64".into());
                    }
                    let mut why = comment.into_iter().collect::<Vec<_>>();
                    why.extend(body.shortfall());
                    if !why.is_empty() {
                        notes.push(format!("response body: {}", why.join("; ")));
                        content.insert("comment".into(), why.join("; ").into());
                    }
                }
            }
        }
    }
    let redirect = resp
        .headers
        .get(b"location")
        .map_or_else(String::new, |v| lossy(v.trim_ascii(), lossy_seen));
    let head = original.map_or(-1, |s| s.head);
    let body = original.map_or(-1, |s| s.body);
    json!({
        "status": status,
        "statusText": reason,
        "httpVersion": version,
        "cookies": response_cookies(&resp.headers, lossy_seen),
        "headers": header_list(&resp.headers, lossy_seen),
        "content": Value::Object(content),
        "redirectURL": redirect,
        "headersSize": head,
        "bodySize": body,
    })
}

fn add_representations(teapot: &mut Map<String, Value>, flow: &Flow, view: View) {
    teapot.insert(
        "requestRepresentation".into(),
        request_representation(flow, view).as_str().into(),
    );
    teapot.insert(
        "responseRepresentation".into(),
        response_representation(flow, view).as_str().into(),
    );
}

/// The note of a flow whose response is not there yet.
fn still_to_come(flow: &Flow, resp: Option<&Msg>) -> Option<String> {
    (resp.is_none() && !flow.state.is_final())
        .then(|| "the flow had not ended: its response may still come".to_owned())
}

/// Why a body is not there, for a reader that knows teapot's own fields.
fn add_captures(teapot: &mut Map<String, Value>, req: &Msg, resp: Option<&Msg>) {
    for (field, gap) in [
        ("requestBodyCapture", req.gap),
        ("responseBodyCapture", resp.and_then(|r| r.gap)),
    ] {
        if let Some(gap) = gap {
            teapot.insert(field.into(), gap.as_str().into());
        }
    }
}

fn entry(item: &ExportItem<'_>, options: &ExportOptions) -> Result<Value, ExportError> {
    let flow = item.flow;
    let (mut req, mut resp) = exchange(flow, item.bodies, options.view);
    let req_sizes = sizes(&req);
    let resp_sizes = resp.as_ref().map(sizes);
    let mut notes = Vec::new();
    let mut error = flow.error.clone();
    if let Some(redactor) = options.request_redactor(flow) {
        redactor.message(&mut req);
    }
    if let Some(redactor) = options.redactor_for_flow(flow) {
        if let Some(resp) = &mut resp {
            redactor.message(resp);
        }
        error = error.map(|e| redactor.text(&e));
    }
    for msg in std::iter::once(&req).chain(resp.as_ref()) {
        notes.extend(msg.notes.iter().cloned());
    }
    notes.extend(still_to_come(flow, resp.as_ref()));
    let mut lossy_seen = false;
    // The flow metadata belongs to the recorded request. An upstream
    // message may have crossed a protocol translation, so use its own line.
    let own_line = options.view == View::Upstream && flow.request_sent.is_some();
    let recorded_version = flow.http_version.filter(|_| !own_line);
    let request = request_json(
        &req,
        flow,
        recorded_version,
        &req_sizes,
        options.har_bodies,
        &mut notes,
        &mut lossy_seen,
    );
    let response = response_json(
        resp.as_ref(),
        resp_sizes.as_ref(),
        options.har_bodies,
        &mut notes,
        &mut lossy_seen,
    );
    let send = millis(
        req.timing.start,
        req.timing.body_done.or(req.timing.headers_done),
    );
    let wait = resp.as_ref().map_or(0.0, |r| {
        req.timing
            .body_done
            .or(req.timing.headers_done)
            .map_or(0.0, |sent| {
                ((r.timing.start - sent).as_seconds_f64() * 1000.0).max(0.0)
            })
    });
    let receive = resp.as_ref().map_or(0.0, |r| {
        millis(r.timing.start, r.timing.body_done.or(r.timing.headers_done))
    });
    if lossy_seen {
        notes.push("bytes that are not UTF-8 are shown with U+FFFD".to_owned());
    }
    let started = req
        .timing
        .start
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());
    let mut teapot = Map::new();
    teapot.insert("flow".into(), flow.id.0.into());
    teapot.insert("state".into(), flow.state.as_str().into());
    teapot.insert("origin".into(), flow.origin.as_str().into());
    teapot.insert("redacted".into(), options.redacts(flow).into());
    add_representations(&mut teapot, flow, options.view);
    add_captures(&mut teapot, &req, resp.as_ref());
    teapot.insert("error".into(), error.into());
    teapot.insert(
        "anomalies".into(),
        Value::Array(flow.anomalies().map(|a| a.kind.as_str().into()).collect()),
    );
    teapot.insert(
        "notes".into(),
        Value::Array(notes.into_iter().map(Value::from).collect()),
    );
    let mut entry = Map::new();
    entry.insert("startedDateTime".into(), started.into());
    entry.insert("time".into(), (send + wait + receive).into());
    entry.insert("request".into(), request);
    entry.insert("response".into(), response);
    entry.insert("cache".into(), json!({}));
    entry.insert(
        "timings".into(),
        json!({
            "blocked": -1, "dns": -1, "connect": -1, "ssl": -1,
            "send": send, "wait": wait, "receive": receive,
        }),
    );
    if let Some(addr) = flow.connection.server_addr {
        entry.insert("serverIPAddress".into(), addr.ip().to_string().into());
    }
    if let Some(id) = flow.connection.id {
        entry.insert("connection".into(), id.to_string().into());
    }
    entry.insert("_teapot".into(), Value::Object(teapot));
    Ok(Value::Object(entry))
}

/// Writes `items` as one HAR document.
///
/// # Errors
///
/// [`ExportError::Json`] when the document cannot be written.
pub fn render(items: &[ExportItem<'_>], options: &ExportOptions) -> Result<Rendered, ExportError> {
    let entries = items
        .iter()
        .map(|item| entry(item, options))
        .collect::<Result<Vec<_>, _>>()?;
    let mut notes = Vec::new();
    for entry in &entries {
        let flow = entry["_teapot"]["flow"].as_u64().unwrap_or(0);
        if let Some(list) = entry["_teapot"]["notes"].as_array() {
            notes.extend(
                list.iter()
                    .filter_map(Value::as_str)
                    .map(|n| format!("flow {flow}: {n}")),
            );
        }
    }
    let comment = if items.iter().any(|item| options.redacts(item.flow)) {
        "redacted: cookies, authorization, sensitive fields and parameters, and secret formats are masked as [REDACTED]"
    } else {
        "complete: not redacted"
    };
    let document = json!({
        "log": {
            "version": VERSION,
            "creator": {"name": "teapot", "version": env!("CARGO_PKG_VERSION")},
            "comment": comment,
            "entries": entries,
        }
    });
    let mut bytes = serde_json::to_vec_pretty(&document)?;
    bytes.push(b'\n');
    Ok(Rendered { bytes, notes })
}
