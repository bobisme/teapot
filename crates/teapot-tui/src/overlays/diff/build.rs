//! Lays a `flows.diff` reply out as rows: what the diff view draws.
//!
//! The reply is the structured diff of `teapot_core::diff` (the `flows diff
//! --json` shape). [`build`] reads it as JSON, never trusting its shape: a
//! missing or odd field costs a line, not a panic. It runs on a worker thread
//! and is linear in the reply, which the engine bounds (at most 1000 JSON
//! changes and 400 text lines per body).
//!
//! # What is shown
//!
//! A summary (status, similarity, time, the bodies that could not be judged
//! whole), then per message the start-line fields, header and trailer changes
//! and the body difference. A body that was cut, interrupted, not stored or
//! only partly decoded is *labelled*: its verdict line says "not compared
//! whole" and never "same", even when the bytes that are there agree.
//!
//! # Hostile bytes
//!
//! Header values, JSON paths and previews and body lines are captured data.
//! Every line passes through [`body::escape_line`] here, so a row never holds
//! a control character, and every captured value is cut at [`CLIP`]
//! characters.

use serde_json::Value;

use crate::render_backend::highlight::{self, Class, Lang, Piece, Pieces};
use crate::views::flows::body;

/// Longest captured value kept, in characters (the engine cuts at 200 too).
pub const CLIP: usize = 300;

/// One row of the report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Row {
    /// A line across the whole width: a heading, a verdict, a note.
    Full(Pieces),
    /// What only flow A has (left) and what only flow B has (right); both
    /// when a value changed.
    Split(Option<Pieces>, Option<Pieces>),
}

/// A diff laid out, ready to draw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    /// Flow A's ID (the left side).
    pub a: u64,
    /// Flow B's ID (the right side).
    pub b: u64,
    /// The summary lines above the report.
    pub summary: Vec<Pieces>,
    /// The report.
    pub rows: Vec<Row>,
    /// Whether the diff found nothing known to differ and nothing it could
    /// not judge.
    pub identical: bool,
    /// Whether any body could not be judged whole.
    pub incomplete: bool,
}

fn plain(text: impl Into<String>) -> Piece {
    Piece::new(text, Class::Plain)
}

fn muted(text: impl Into<String>) -> Piece {
    Piece::new(text, Class::Muted)
}

fn removed(mut p: Pieces) -> Pieces {
    p.insert(0, Piece::new("- ", Class::StatusServer));
    p
}

fn added(mut p: Pieces) -> Pieces {
    p.insert(0, Piece::new("+ ", Class::StatusOk));
    p
}

fn clip(text: &str) -> String {
    let mut out: String = text.chars().take(CLIP).collect();
    if text.chars().nth(CLIP).is_some() {
        out.push('…');
    }
    out
}

/// A `WireBytes` value: a string, or `{"base64": ...}`.
fn wire(v: &Value) -> String {
    match v {
        Value::String(s) => clip(s),
        Value::Object(o) => o.get("base64").and_then(Value::as_str).map_or_else(
            || "(unreadable)".to_owned(),
            |b| format!("base64:{}", clip(b)),
        ),
        Value::Null => String::new(),
        other => clip(&other.to_string()),
    }
}

fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

fn array<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn number(v: &Value, key: &str) -> Option<u64> {
    v.get(key).and_then(Value::as_u64)
}

const fn status_class(code: u64) -> Class {
    match code {
        0..=399 => Class::StatusOk,
        400..=499 => Class::StatusClient,
        _ => Class::StatusServer,
    }
}

fn status_piece(v: Option<&Value>) -> Piece {
    v.and_then(Value::as_u64).map_or_else(
        || muted("-"),
        |c| Piece::new(c.to_string(), status_class(c)),
    )
}

/// `before -> after`, or the one value when equal.
fn pair_text(v: &Value, key: &str, unit: &str) -> String {
    let side = |s: &str| {
        v.get(key)
            .and_then(|p| p.get(s))
            .and_then(Value::as_i64)
            .map_or_else(|| "-".to_owned(), |n| format!("{n}{unit}"))
    };
    let (a, b) = (side("a"), side("b"));
    if a == b { a } else { format!("{a} → {b}") }
}

/// Why a side could not be judged whole.
fn reason(code: &str) -> &'static str {
    match code {
        "truncated" => "cut at the capture limit",
        "interrupted" => "ended early",
        "partial" => "still arriving",
        "decode_truncated" => "decoding stopped at a limit",
        "decode_malformed" => "content coding is corrupt",
        "unavailable" => "bytes are not in the store",
        _ => "could not be read whole",
    }
}

fn side_name(side: &str) -> &'static str {
    if side == "a" { "A" } else { "B" }
}

fn warning(text: String) -> Piece {
    Piece::new(text, Class::StatusClient)
}

/// The summary lines.
fn summary(diff: &Value, a: u64, b: u64) -> Vec<Pieces> {
    let s = diff.get("summary").unwrap_or(&Value::Null);
    let codes = s.get("status_code").unwrap_or(&Value::Null);
    let status = text(s, "status").unwrap_or("?");
    let mut out = vec![vec![
        muted("A "),
        plain(format!("#{a} ")),
        status_piece(codes.get("a")),
        muted("   B "),
        plain(format!("#{b} ")),
        status_piece(codes.get("b")),
        muted(format!("   status {status}")),
    ]];
    let similarity = s
        .get("body_similarity")
        .and_then(Value::as_f64)
        .map_or_else(
            || "?".to_owned(),
            |x| format!("{:.0}%", (x * 100.0).clamp(0.0, 100.0)),
        );
    let verdict = if s.get("identical").and_then(Value::as_bool) == Some(true) {
        Piece::new("identical", Class::StatusOk)
    } else if array(s, "incomplete").is_empty() {
        Piece::new("different", Class::Keyword)
    } else {
        warning("not fully compared".to_owned())
    };
    out.push(vec![
        muted(format!(
            "body {} similar · response time {} · ",
            similarity,
            pair_text(s, "time_ms", " ms")
        )),
        verdict,
    ]);
    // bn-2u5o: which form of the request was compared, when a flow was edited.
    if let Some(note) = text(diff, "request_note") {
        out.push(vec![warning(note.to_owned())]);
    }
    if let Some(note) = text(diff, "response_note") {
        out.push(vec![warning(note.to_owned())]);
    }
    for item in array(s, "incomplete") {
        let message = text(item, "message").unwrap_or("?");
        let side = side_name(text(item, "side").unwrap_or(""));
        let why = reason(text(item, "reason").unwrap_or(""));
        out.push(vec![warning(format!(
            "! {message} body of {side}: {why}; not compared as equal"
        ))]);
    }
    out
}

fn kv(name: &str, value: &str) -> Pieces {
    vec![
        Piece::new(format!("{name}: "), Class::HeaderName),
        Piece::new(value, Class::HeaderValue),
    ]
}

fn headers(label: &str, diff: &Value, rows: &mut Vec<Row>) -> bool {
    let mut any = false;
    let name_of = |v: &Value| v.get("name").map_or_default(wire);
    for h in array(diff, "removed") {
        let value = h.get("value").map_or_default(wire);
        rows.push(Row::Split(Some(removed(kv(&name_of(h), &value))), None));
        any = true;
    }
    for h in array(diff, "added") {
        let value = h.get("value").map_or_default(wire);
        rows.push(Row::Split(None, Some(added(kv(&name_of(h), &value)))));
        any = true;
    }
    for h in array(diff, "changed") {
        let join = |key: &str| {
            let values: Vec<String> = array(h, key).iter().map(wire).collect();
            if values.is_empty() {
                "(none)".to_owned()
            } else {
                clip(&values.join(", "))
            }
        };
        rows.push(Row::Split(
            Some(removed(kv(&name_of(h), &join("before")))),
            Some(added(kv(&name_of(h), &join("after")))),
        ));
        any = true;
    }
    if diff.get("order_changed").and_then(Value::as_bool) == Some(true) {
        rows.push(Row::Full(vec![muted(format!("{label}: order changed"))]));
        any = true;
    }
    any
}

/// A JSON preview as one highlighted line.
fn json_preview(preview: Option<&str>) -> Pieces {
    let Some(preview) = preview else {
        return vec![muted("(none)")];
    };
    let preview = clip(preview);
    let mut out = Vec::new();
    for (n, line) in highlight::highlight(&preview, Lang::Json)
        .into_iter()
        .enumerate()
    {
        if n > 0 {
            out.push(plain(" "));
        }
        out.extend(line);
    }
    out
}

fn json_changes(detail: &Value, rows: &mut Vec<Row>) {
    for change in array(detail, "changes") {
        let path = |p: Pieces| {
            let mut line = vec![Piece::new(
                clip(text(change, "path").unwrap_or("$")),
                Class::Key,
            )];
            line.push(Piece::new(": ", Class::Punct));
            line.extend(p);
            line
        };
        let before = json_preview(text(change, "before"));
        let after = json_preview(text(change, "after"));
        rows.push(match text(change, "kind") {
            Some("added") => Row::Split(None, Some(added(path(after)))),
            Some("removed") => Row::Split(Some(removed(path(before))), None),
            _ => Row::Split(Some(removed(path(before))), Some(added(path(after)))),
        });
    }
    let total = number(detail, "total_changes").unwrap_or(0);
    let shown = array(detail, "changes").len() as u64;
    if detail.get("truncated").and_then(Value::as_bool) == Some(true) || total > shown {
        rows.push(Row::Full(vec![warning(format!(
            "… {} more JSON changes not shown",
            total.saturating_sub(shown)
        ))]));
    }
}

fn text_changes(detail: &Value, rows: &mut Vec<Row>) {
    if detail.get("aligned").and_then(Value::as_bool) == Some(false) {
        rows.push(Row::Full(vec![muted(
            "the bodies are too different to line up: shown as one replaced block",
        )]));
    }
    for hunk in array(detail, "hunks") {
        let n = |k: &str| number(hunk, k).unwrap_or(0);
        rows.push(Row::Full(vec![Piece::new(
            format!(
                "@@ -{},{} +{},{} @@",
                n("a_start"),
                n("a_count"),
                n("b_start"),
                n("b_count")
            ),
            Class::Keyword,
        )]));
        let (gone, new) = (array(hunk, "removed"), array(hunk, "added"));
        let line = |v: Option<&Value>| {
            v.map(|v| vec![Piece::new(clip(v.as_str().unwrap_or("")), Class::Plain)])
        };
        for i in 0..gone.len().max(new.len()) {
            rows.push(Row::Split(
                line(gone.get(i)).map(removed),
                line(new.get(i)).map(added),
            ));
        }
    }
    if detail.get("truncated").and_then(Value::as_bool) == Some(true) {
        rows.push(Row::Full(vec![warning(
            "… more changed lines not shown".to_owned(),
        )]));
    }
}

fn info_line(info: &Value) -> String {
    let len = info
        .get("decoded_len")
        .and_then(Value::as_u64)
        .or_else(|| number(info, "captured_len"));
    let mut parts = vec![len.map_or_else(|| "? bytes".to_owned(), |n| format!("{n} bytes"))];
    if let Some(kind) = text(info, "kind") {
        parts.push(clip(kind));
    }
    if let Some(hash) = text(info, "hash") {
        parts.push(clip(hash));
    }
    parts.join(" · ")
}

fn body_rows(label: &str, body: &Value, rows: &mut Vec<Row>) {
    let equality = text(body, "equality").unwrap_or("?");
    let mode = text(body, "mode").unwrap_or("?");
    let verdict = match equality {
        "equal" => Piece::new(format!("{label} body: same"), Class::StatusOk),
        "different" => Piece::new(format!("{label} body: different ({mode})"), Class::Keyword),
        _ => warning(format!(
            "{label} body: NOT COMPARED WHOLE, may differ ({mode})"
        )),
    };
    rows.push(Row::Full(vec![verdict]));
    for item in array(body, "incomplete") {
        let side = side_name(text(item, "side").unwrap_or(""));
        let why = reason(text(item, "reason").unwrap_or(""));
        rows.push(Row::Full(vec![warning(format!(
            "  ! body of {side} {why}"
        ))]));
    }
    let detail = body.get("detail").unwrap_or(&Value::Null);
    match text(detail, "type") {
        Some("json") => json_changes(detail, rows),
        Some("text") => text_changes(detail, rows),
        _ if matches!(mode, "binary" | "hashed" | "unavailable") && equality != "equal" => {
            let a = body.get("a").unwrap_or(&Value::Null);
            let b = body.get("b").unwrap_or(&Value::Null);
            rows.push(Row::Split(
                Some(removed(vec![plain(info_line(a))])),
                Some(added(vec![plain(info_line(b))])),
            ));
        }
        _ => {}
    }
}

fn message(label: &str, msg: &Value, rows: &mut Vec<Row>) {
    rows.push(Row::Full(vec![Piece::new(
        format!("== {label} =="),
        Class::Tag,
    )]));
    let mut any = false;
    for field in array(msg, "start_line") {
        let name = text(field, "field").unwrap_or("?");
        let value = |k: &str| field.get(k).map_or_default(wire);
        let line = |v: String| vec![Piece::new(format!("{name} "), Class::Key), plain(v)];
        rows.push(Row::Split(
            Some(removed(line(value("before")))),
            Some(added(line(value("after")))),
        ));
        any = true;
    }
    any |= headers("headers", msg.get("headers").unwrap_or(&Value::Null), rows);
    let mut trailers = Vec::new();
    if headers(
        "trailers",
        msg.get("trailers").unwrap_or(&Value::Null),
        &mut trailers,
    ) {
        rows.push(Row::Full(vec![muted("trailers")]));
        rows.append(&mut trailers);
        any = true;
    }
    if !any {
        rows.push(Row::Full(vec![muted("start line and headers: no changes")]));
    }
    body_rows(label, msg.get("body").unwrap_or(&Value::Null), rows);
}

/// Lays `reply` (what `flows.diff` answered) out.
///
/// # Errors
///
/// A message when the reply is not a flow diff.
pub fn build(reply: &Value) -> Result<Built, String> {
    if reply.get("summary").is_none() || reply.get("request").is_none() {
        return Err("flows.diff answered something that is not a diff".to_owned());
    }
    let a = number(reply, "a").unwrap_or(0);
    let b = number(reply, "b").unwrap_or(0);
    let mut rows = Vec::new();
    message("request", &reply["request"], &mut rows);
    let response = reply.get("response").unwrap_or(&Value::Null);
    match (text(response, "presence"), response.get("diff")) {
        (Some("both"), Some(diff)) if !diff.is_null() => message("response", diff, &mut rows),
        (presence, _) => {
            rows.push(Row::Full(vec![Piece::new("== response ==", Class::Tag)]));
            let say = match presence {
                Some("only_a") => "only A has a response",
                Some("only_b") => "only B has a response",
                Some("neither") => "neither flow has a response",
                _ => "the responses were not compared",
            };
            rows.push(Row::Full(vec![warning(say.to_owned())]));
        }
    }
    let sum = reply["summary"].clone();
    let rows = rows.into_iter().map(escape_row).collect();
    Ok(Built {
        a,
        b,
        summary: summary(reply, a, b)
            .iter()
            .map(|l| body::escape_line(l))
            .collect(),
        rows,
        identical: sum.get("identical").and_then(Value::as_bool) == Some(true),
        incomplete: !array(&sum, "incomplete").is_empty(),
    })
}

fn escape_row(row: Row) -> Row {
    match row {
        Row::Full(p) => Row::Full(body::escape_line(&p)),
        Row::Split(l, r) => Row::Split(
            l.map(|p| body::escape_line(&p)),
            r.map(|p| body::escape_line(&p)),
        ),
    }
}
