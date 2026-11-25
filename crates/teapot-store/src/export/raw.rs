//! Raw export: the captured bytes of one message, head then body, exactly as
//! received or as sent.
//!
//! The head is the message's `raw_head`, untouched: odd casing, bare LF, a
//! folded line and a malformed request line all come back as captured. The
//! body is the stored body, with its content coding kept. The flow model keeps
//! a chunked body de-chunked, so a message that arrived chunked comes back
//! with its `Transfer-Encoding` head and the plain body; [`exact_request`] and
//! [`exact_response`] say when the bytes are therefore not the wire bytes, and
//! the reason is returned as a note. One flow at a time: two messages in one
//! file would not be told apart.
//!
//! With redaction on, the head is redacted line by line, a coded body is
//! decoded, and `Content-Length` and `Content-Encoding` are corrected, so the
//! output is still a well-formed message. It is no longer the captured bytes
//! and says so.
//!
//! Owner: bn-148.

use teapot_core::codec::raw::{exact_request, exact_response};
use teapot_core::flow::{Flow, FlowId, ResponseRepresentation};

use super::msg::Msg;
use super::redact::RedactMessage as _;
use super::{ExportBody, ExportError, ExportItem, ExportOptions, RawPart, Rendered};

struct Chosen {
    name: &'static str,
    msg: Msg,
    exact: Result<Vec<u8>, String>,
}

fn choose<'a>(item: &'a ExportItem<'_>, part: RawPart) -> Result<Chosen, ExportError> {
    let flow: &Flow = item.flow;
    let b = item.bodies;
    let missing = |name: &'static str| ExportError::NoSuchPart {
        flow: flow.id,
        part: name,
    };
    let request =
        |name, req: &teapot_core::flow::Request, supplied: Option<&'a ExportBody>| Chosen {
            name,
            msg: Msg::of_request(req, supplied),
            exact: exact_request(
                req,
                supplied.map(|s| &s.bytes[..]).or_else(|| inline_req(req)),
            )
            .map_err(|e| e.to_string()),
        };
    let response =
        |name, resp: &teapot_core::flow::Response, supplied: Option<&'a ExportBody>| Chosen {
            name,
            msg: Msg::of_response(resp, supplied),
            exact: exact_response(
                resp,
                supplied.map(|s| &s.bytes[..]).or_else(|| inline_resp(resp)),
            )
            .map_err(|e| e.to_string()),
        };
    if flow.connection.upstream_request_rebuilt
        && matches!(part, RawPart::RequestSent | RawPart::Best)
    {
        return Err(missing("physical upstream request"));
    }
    if flow.response.is_some()
        && matches!(part, RawPart::Response)
        && flow.connection.response_representation() != ResponseRepresentation::PhysicalUpstream
    {
        return Err(missing("physical origin response"));
    }
    match part {
        RawPart::Request => Ok(request("request", &flow.request, b.request.as_ref())),
        RawPart::RequestSent => flow
            .request_sent
            .as_ref()
            .map(|r| request("request as sent", r, b.request_sent.as_ref()))
            .ok_or_else(|| missing("request as sent")),
        RawPart::Response => flow
            .response
            .as_ref()
            .map(|r| response("response", r, b.response.as_ref()))
            .ok_or_else(|| missing("response")),
        RawPart::ResponseSent => flow
            .response_sent
            .as_ref()
            .map(|r| response("response as sent", r, b.response_sent.as_ref()))
            .ok_or_else(|| missing("response as sent")),
        RawPart::Best => Ok(flow.request_sent.as_ref().map_or_else(
            || request("request", &flow.request, b.request.as_ref()),
            |r| request("request as sent", r, b.request_sent.as_ref()),
        )),
    }
}

fn inline_req(req: &teapot_core::flow::Request) -> Option<&[u8]> {
    match req.body.as_ref().map(|b| &b.content) {
        Some(teapot_core::flow::BodyRef::Bytes(w)) => Some(w.as_bytes()),
        _ => None,
    }
}

fn inline_resp(resp: &teapot_core::flow::Response) -> Option<&[u8]> {
    match resp.body.as_ref().map(|b| &b.content) {
        Some(teapot_core::flow::BodyRef::Bytes(w)) => Some(w.as_bytes()),
        _ => None,
    }
}

/// Writes the message `options.raw_part` of the one flow in `items`.
///
/// # Errors
///
/// [`ExportError::OneFlowOnly`] for several flows, [`ExportError::NoSuchPart`]
/// when the flow lacks the message or its captured head, and
/// [`ExportError::BodyNotLoaded`] when the body is in the store and was not
/// supplied.
pub fn render(items: &[ExportItem<'_>], options: &ExportOptions) -> Result<Rendered, ExportError> {
    let [item] = items else {
        return Err(ExportError::OneFlowOnly(super::Format::Raw));
    };
    let id: FlowId = item.flow.id;
    let chosen = choose(item, options.raw_part)?;
    let mut msg = chosen.msg;
    if msg.raw_head.is_empty() {
        return Err(ExportError::NoSuchPart {
            flow: id,
            part: "captured head",
        });
    }
    if msg.body.as_ref().is_some_and(|b| b.bytes.is_none()) {
        return Err(ExportError::BodyNotLoaded {
            flow: id,
            part: chosen.name,
        });
    }
    let mut notes = Vec::new();
    if let Some(redactor) = options.raw_redactor(item.flow) {
        redactor.message(&mut msg);
        notes.extend(msg.notes.iter().cloned());
        notes.push("redacted: this is not the captured bytes".to_owned());
    } else if let Err(why) = &chosen.exact {
        notes.push(format!("not the exact wire bytes: {why}"));
    }
    if let Some(body) = &msg.body {
        notes.extend(
            body.shortfall()
                .map(|why| format!("the body is incomplete: {why}")),
        );
    }
    let mut bytes = msg.raw_head;
    if let Some(body) = msg.body.and_then(|b| b.bytes) {
        bytes.extend_from_slice(&body);
    }
    Ok(Rendered {
        bytes,
        notes: notes
            .into_iter()
            .map(|n| format!("flow {id}: {n}"))
            .collect(),
    })
}
