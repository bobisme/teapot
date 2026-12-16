//! Redaction of an export message ([`Msg`]): the rules themselves live in
//! [`teapot_core::redact`] (bn-37b2) and are re-exported here, so the export
//! formats and the audit log share one list of sensitive names.
//!
//! Owner: bn-148.

use teapot_core::decode::{Limits, decode_body};
use teapot_core::flow::{Completeness, Headers};

pub use teapot_core::redact::{CUT_WINDOW, MASK, Redactor, WITHHELD_NOT_WHOLE};

use super::msg::{Line, Msg};

/// The parts of redaction that need an export message; only this crate's
/// formats call them.
pub(crate) trait RedactMessage {
    /// Redacts `msg` in place: the target, the headers, the trailers, the raw
    /// head and the body. Notes anything that could not be checked.
    fn message(&self, msg: &mut Msg);
}

impl RedactMessage for Redactor {
    /// Redacts `msg` in place: the target, the headers, the trailers, the raw
    /// head and the body. Notes anything that could not be checked.
    fn message(&self, msg: &mut Msg) {
        if let Line::Request { target, .. } = &mut msg.line {
            *target = self.request_target(target);
        }
        self.headers(&mut msg.headers);
        if let Some(trailers) = &mut msg.trailers {
            self.headers(trailers);
        }
        let old_len = msg
            .body
            .as_ref()
            .and_then(|b| b.bytes.as_ref())
            .map(Vec::len);
        let decoded = body(self, msg);
        let new_len = msg
            .body
            .as_ref()
            .and_then(|b| b.bytes.as_ref())
            .map(Vec::len);
        let fix = HeadFix {
            old_len: old_len.filter(|_| old_len != new_len || decoded),
            new_len,
            drop_encoding: decoded,
        };
        if let (Some(old), Some(new)) = (fix.old_len, fix.new_len) {
            fix_content_length(&mut msg.headers, old, new);
        }
        msg.raw_head = head(self, &msg.raw_head, &fix);
    }
}

/// Redacts the body; true when it was decoded on the way.
fn body(r: &Redactor, msg: &mut Msg) -> bool {
    let Some(body) = &mut msg.body else {
        return false;
    };
    // bn-3ds12: bytes that are not the whole body (cut at capture, or by
    // the read bound) end at a cut a secret may straddle; the redactor
    // withholds that tail ([`Redactor::cut_body_bytes`]). Why, for the note
    // (review cr-2teoo3: the capture and the read limit are told apart).
    let why = match body.completeness {
        Completeness::Truncated => Some("it was cut at the capture cap"),
        Completeness::Interrupted => Some("it ended early when captured"),
        Completeness::Partial => Some("it was still arriving when read"),
        Completeness::Complete if body.cut => Some("the export's read limit cut it"),
        Completeness::Complete => None,
    };
    let Some(bytes) = body.bytes.take() else {
        return false;
    };
    let mut decoded = false;
    let mut bytes = bytes;
    if !body.decoded && msg.headers.contains(b"content-encoding") {
        match decode_body(&msg.headers, &bytes, &Limits::default()) {
            Ok(d) if d.is_complete() => {
                bytes = d.data;
                decoded = true;
                body.decoded = true;
            }
            _ => {
                msg.notes.push(
                    "a body in a content coding that could not be decoded completely was replaced by the mask"
                        .to_owned(),
                );
                body.bytes = Some(MASK.to_vec());
                body.decoded = true;
                body.cut = false;
                return true;
            }
        }
    }
    body.bytes = Some(if let Some(why) = why {
        let out = r.cut_body_bytes(&msg.headers, &bytes);
        if out.ends_with(WITHHELD_NOT_WHOLE) {
            let side = if matches!(msg.line, Line::Response { .. }) {
                "response"
            } else {
                "request"
            };
            msg.notes.push(format!(
                "the {side} body is not whole: {why}; its tail before the cut is withheld, for a secret cut there cannot be found ({})",
                String::from_utf8_lossy(WITHHELD_NOT_WHOLE)
            ));
        }
        out
    } else {
        r.body_bytes(&msg.headers, &bytes)
    });
    decoded
}

/// Redacts a raw head line by line, keeping every other byte.
fn head(r: &Redactor, raw: &[u8], fix: &HeadFix) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut lines = raw.split_inclusive(|&b| b == b'\n').peekable();
    if let Some(start) = lines.next() {
        out.extend_from_slice(&start_line(r, start));
    }
    while let Some(line) = lines.next() {
        if line == b"\r\n" || line == b"\n" {
            out.extend_from_slice(line);
            for rest in lines.by_ref() {
                out.extend_from_slice(rest);
            }
            break;
        }
        let mut logical = line.to_vec();
        while let Some(next) = lines.peek() {
            if next.first().is_some_and(|b| matches!(b, b' ' | b'\t')) {
                logical.extend_from_slice(next);
                lines.next();
            } else {
                break;
            }
        }
        out.extend_from_slice(&head_field(r, &logical, fix));
    }
    out
}

fn start_line(r: &Redactor, line: &[u8]) -> Vec<u8> {
    let (body, ending) = split_ending(line);
    let first = body.iter().position(|&b| b == b' ');
    let last = body.iter().rposition(|&b| b == b' ');
    let mut out = Vec::with_capacity(line.len());
    match (first, last) {
        (Some(f), Some(l)) if l > f && !body.starts_with(b"HTTP/") => {
            out.extend_from_slice(&body[..=f]);
            out.extend_from_slice(&r.request_target(&body[f + 1..l]));
            out.extend_from_slice(&body[l..]);
        }
        _ => out.extend_from_slice(&r.scrub(body)),
    }
    out.extend_from_slice(ending);
    out
}

fn head_field(r: &Redactor, logical: &[u8], fix: &HeadFix) -> Vec<u8> {
    let (text, ending) = split_ending(logical);
    let Some(colon) = text.iter().position(|&b| b == b':') else {
        return [&r.scrub(text)[..], ending].concat();
    };
    let raw_name = &text[..colon];
    let name = raw_name.trim_ascii();
    let value = text[colon + 1..].trim_ascii();
    if fix.drop_encoding && name.eq_ignore_ascii_case(b"content-encoding") {
        return Vec::new();
    }
    let replaced = match (fix.old_len, fix.new_len) {
        (Some(old), Some(new))
            if name.eq_ignore_ascii_case(b"content-length")
                && value == old.to_string().as_bytes() =>
        {
            Some(new.to_string().into_bytes())
        }
        _ => r.header_value(name, value),
    };
    replaced.map_or_else(
        || logical.to_vec(),
        |new| {
            let mut out = raw_name.to_vec();
            out.extend_from_slice(b": ");
            out.extend_from_slice(&new);
            out.extend_from_slice(ending);
            out
        },
    )
}

/// How the body edit changes the head.
struct HeadFix {
    old_len: Option<usize>,
    new_len: Option<usize>,
    drop_encoding: bool,
}

fn fix_content_length(headers: &mut Headers, old: usize, new: usize) {
    if headers.count(b"content-length") != 1 {
        return;
    }
    if let Some(i) = headers.position(b"content-length")
        && let Some(h) = headers.get_mut(i)
        && h.value().trim_ascii() == old.to_string().as_bytes()
    {
        h.set_value(new.to_string());
    }
}

fn split_ending(line: &[u8]) -> (&[u8], &[u8]) {
    line.strip_suffix(b"\r\n").map_or_else(
        || {
            line.strip_suffix(b"\n")
                .map_or((line, &b""[..]), |body| (body, &b"\n"[..]))
        },
        |body| (body, &b"\r\n"[..]),
    )
}
