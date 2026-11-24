//! What the command-line formats need from a request, worked out once: the
//! method, the URL, the headers a tool must be told about, and the body.
//!
//! curl and `HTTPie` add headers of their own (a user agent, `Accept`,
//! `Content-Length`). A command line that reproduces a request has to switch
//! each of them off unless the request had it, and has to say where the tool
//! cannot do exactly what the capture did. The notes collected here are
//! written as comments at the head of the command and returned to the caller.

use teapot_core::flow::Flow;

use super::msg::{Line, Msg, exchange};
use super::redact::RedactMessage as _;
use super::url::{NoUrl, Where, locate};
use super::{ExportItem, ExportOptions, shell};

/// The most body bytes a command carries (as a `printf`). A longer body is
/// left out, with a note: a shell line that long is not a usable command.
pub const MAX_BODY: usize = 8 * 1024 * 1024;

/// The body of a command.
#[derive(Debug, PartialEq, Eq)]
pub enum BodyPlan {
    /// The request has no body section.
    None,
    /// The body is not available; the command has none and says so.
    Missing,
    /// These bytes.
    Bytes(Vec<u8>),
}

/// A request, ready for a command-line renderer.
#[derive(Debug)]
pub struct Prepared {
    /// The (possibly redacted) request.
    pub msg: Msg,
    /// The method, when the request line was captured.
    pub method: Option<Vec<u8>>,
    /// The version text.
    pub version: Vec<u8>,
    /// Where it goes, or why that is not known.
    pub target: Result<Where, NoUrl>,
    /// Headers to pass, in order, duplicates kept: all but those the tool
    /// computes itself.
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// The body.
    pub body: BodyPlan,
    /// True when the redactor ran.
    pub redacted: bool,
    /// What the command does not reproduce.
    pub notes: Vec<String>,
}

fn is_token(name: &[u8]) -> bool {
    !name.is_empty()
        && name
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// True when `name` can be the name of a header in a command: an RFC 9110
/// token.
#[must_use]
pub fn is_header_name(name: &[u8]) -> bool {
    is_token(name)
}

/// True when `method` can follow `-X`: a token.
#[must_use]
pub fn is_method(method: &[u8]) -> bool {
    is_token(method)
}

/// Prepares the request of `item` for `options`.
#[must_use]
pub fn prepare(item: &ExportItem<'_>, options: &ExportOptions) -> Prepared {
    let flow: &Flow = item.flow;
    let (mut msg, _) = exchange(flow, item.bodies, options.view);
    let redactor = options.request_redactor(flow);
    let redacted = redactor.is_some();
    if let Some(redactor) = &redactor {
        redactor.message(&mut msg);
    }
    let mut notes: Vec<String> = msg.notes.clone();
    let (method, version) = match &msg.line {
        Line::Request {
            method, version, ..
        } => (Some(method.clone()), version.clone()),
        _ => (None, Vec::new()),
    };
    let target = locate(&msg, flow.destination.as_ref());
    if target.as_ref().is_ok_and(|w| w.guessed) {
        notes.push("no destination was recorded: the scheme is assumed to be http and the host comes from the Host header".to_owned());
    }
    let body = msg.body.as_ref().map_or(BodyPlan::None, |b| match &b.bytes {
        None => {
            notes.push("the body was not loaded and is not in the command".to_owned());
            BodyPlan::Missing
        }
        Some(bytes) if bytes.len() > MAX_BODY => {
            notes.push(format!(
                "the body is {} bytes, more than a command carries ({MAX_BODY}); it is not in the command",
                bytes.len()
            ));
            BodyPlan::Missing
        }
        Some(bytes) => {
            if let Some(why) = b.shortfall() {
                notes.push(format!("the body is incomplete: {why}"));
            }
            BodyPlan::Bytes(bytes.clone())
        }
    });
    let body_len = match &body {
        BodyPlan::Bytes(b) => Some(b.len()),
        _ => None,
    };
    let decoded = msg.body.as_ref().is_some_and(|b| b.decoded);
    let mut headers = Vec::with_capacity(msg.headers.len());
    for h in &msg.headers {
        if h.is(b"content-length") {
            let declared = std::str::from_utf8(h.value())
                .ok()
                .and_then(|v| v.trim().parse::<usize>().ok());
            if body_len.is_some() && declared == body_len {
                continue;
            }
            if body_len.is_some() {
                notes.push(format!(
                    "Content-Length is {} and the body is {} bytes; it is passed through as captured",
                    shell::show(h.value()),
                    body_len.unwrap_or(0)
                ));
            }
        }
        if decoded && h.is(b"content-encoding") {
            notes.push("the body is shown decoded (redaction needed to read it), so Content-Encoding is left out".to_owned());
            continue;
        }
        headers.push((h.name().to_vec(), h.value().to_vec()));
    }
    if msg.trailers.as_ref().is_some_and(|t| !t.is_empty()) {
        notes.push("trailers were captured and are not sent".to_owned());
    }
    if msg
        .headers
        .get(b"transfer-encoding")
        .is_some_and(|v| v.eq_ignore_ascii_case(b"chunked"))
    {
        notes.push("the request was chunked; the tool chooses its own chunk boundaries".to_owned());
    }
    if !msg.anomalies.is_empty() {
        let kinds: Vec<&str> = msg.anomalies.iter().map(|k| k.as_str()).collect();
        notes.push(format!(
            "the captured request had anomalies ({}); the command sends a well-formed request",
            kinds.join(", ")
        ));
    }
    if redacted {
        notes.push("redacted: masked values will not authenticate".to_owned());
    }
    Prepared {
        msg,
        method,
        version,
        target,
        headers,
        body,
        redacted,
        notes,
    }
}

/// The comment block at the head of a command.
#[must_use]
pub fn preamble(flow: &Flow, tool: &str, redacted: bool, notes: &[String]) -> Vec<u8> {
    let mut out = shell::comment(&format!(
        "teapot flow {}: {tool}, {}",
        flow.id,
        if redacted {
            "redacted"
        } else {
            "complete (not redacted), contains the credentials that were sent"
        }
    ));
    for note in notes {
        out.extend_from_slice(&shell::comment(&format!("note: {note}")));
    }
    out
}
