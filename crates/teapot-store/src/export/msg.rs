//! The working copy of one message that the exporters and the redactor share.
//!
//! Redaction edits this copy; the stored flow is never touched. Every format
//! reads the same copy, which is why redaction is the same in all of them.

use teapot_core::decode::{Limits, decode_body};
use teapot_core::flow::{
    AnomalyKind, Body, BodyGap, BodyRef, Completeness, Flow, Headers, Request, Response, Timing,
};

use super::{Bodies, ExportBody};
use teapot_core::flow::ResponseRepresentation;

/// The first line of a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    /// No usable start line was captured (a head too malformed to parse).
    Missing,
    /// `method target version`, as bytes.
    Request {
        /// The method.
        method: Vec<u8>,
        /// The request target, in whatever form it arrived.
        target: Vec<u8>,
        /// The version text.
        version: Vec<u8>,
    },
    /// `version status reason`.
    Response {
        /// The version text.
        version: Vec<u8>,
        /// The status code.
        status: u16,
        /// The reason phrase.
        reason: Vec<u8>,
    },
}

/// A message body as the exporters see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodyData {
    /// The bytes; `None` when the body is in the store and was not supplied.
    pub bytes: Option<Vec<u8>>,
    /// True when `bytes` is already decoded (the redactor decodes to look
    /// inside a coded body); false when they are the stored bytes.
    pub decoded: bool,
    /// Length of the stored (captured) body.
    pub captured_len: u64,
    /// Whether the capture itself is whole.
    pub completeness: Completeness,
    /// True when `bytes` is less than the whole captured body (a read bound).
    pub cut: bool,
}

impl BodyData {
    /// True when the bytes are everything that crossed the wire.
    #[must_use]
    pub fn is_whole(&self) -> bool {
        self.bytes.is_some() && !self.cut && self.completeness == Completeness::Complete
    }

    /// Why the bytes are not the whole body, for a note; `None` when whole.
    #[must_use]
    pub fn shortfall(&self) -> Option<String> {
        if self.bytes.is_none() {
            Some("the body was not loaded".to_owned())
        } else if self.completeness != Completeness::Complete {
            Some(format!(
                "the captured body is {} ({} bytes kept)",
                self.completeness, self.captured_len
            ))
        } else if self.cut {
            Some("the body was cut at the read limit".to_owned())
        } else {
            None
        }
    }

    /// The body with its content coding undone: borrowed when it is already
    /// plain, decoded when it is coded. `Err` carries the reason it cannot be
    /// shown decoded; the stored bytes are then the only form.
    ///
    /// # Errors
    ///
    /// A text saying why: an unknown coding, a fault, or a limit.
    pub fn plain(&self, headers: &Headers) -> Result<Option<std::borrow::Cow<'_, [u8]>>, String> {
        let Some(bytes) = &self.bytes else {
            return Ok(None);
        };
        if self.decoded || !headers.contains(b"content-encoding") {
            return Ok(Some(std::borrow::Cow::Borrowed(bytes)));
        }
        match decode_body(headers, bytes, &Limits::default()) {
            Ok(d) if d.is_complete() => Ok(Some(std::borrow::Cow::Owned(d.data))),
            Ok(d) => Err(format!(
                "the content coding did not decode fully ({:?})",
                d.status
            )),
            Err(e) => Err(format!("the content coding cannot be undone: {e}")),
        }
    }
}

/// One message, as a working copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Msg {
    /// The start line.
    pub line: Line,
    /// Header fields in order, duplicates kept.
    pub headers: Headers,
    /// Trailer fields.
    pub trailers: Option<Headers>,
    /// The head as received or sent, exact.
    pub raw_head: Vec<u8>,
    /// The body, when the message has one.
    pub body: Option<BodyData>,
    /// Why there is none though there was one, or may be (bn-92d4e).
    pub gap: Option<BodyGap>,
    /// Timestamps.
    pub timing: Timing,
    /// The anomalies the codec recorded on this message.
    pub anomalies: Vec<AnomalyKind>,
    /// Things the exporter wants the person to know about this copy.
    pub notes: Vec<String>,
}

fn body_data(body: Option<&Body>, supplied: Option<&ExportBody>) -> Option<BodyData> {
    let body = body?;
    let bytes = match (supplied, &body.content) {
        (Some(s), _) => Some(s.bytes.clone()),
        (None, BodyRef::Bytes(inline)) => Some(inline.as_bytes().to_vec()),
        (None, _) => None,
    };
    Some(BodyData {
        bytes,
        decoded: false,
        captured_len: body.captured_len,
        completeness: body.completeness,
        cut: supplied.is_some_and(|s| s.cut),
    })
}

impl Msg {
    /// A working copy of `request`, with its body from `supplied` or, for an
    /// inline body, from the flow.
    #[must_use]
    pub fn of_request(request: &Request, supplied: Option<&ExportBody>) -> Self {
        Self {
            line: request
                .line
                .as_ref()
                .map_or(Line::Missing, |l| Line::Request {
                    method: l.method.as_bytes().to_vec(),
                    target: l.target.as_bytes().to_vec(),
                    version: l.version.as_bytes().to_vec(),
                }),
            headers: request.headers.clone(),
            trailers: request.trailers.clone(),
            raw_head: request.raw_head.as_bytes().to_vec(),
            body: body_data(request.body.as_ref(), supplied),
            gap: None,
            timing: request.timing.clone(),
            anomalies: request.anomalies.iter().map(|a| a.kind).collect(),
            notes: Vec::new(),
        }
    }

    /// A working copy of `response`.
    #[must_use]
    pub fn of_response(response: &Response, supplied: Option<&ExportBody>) -> Self {
        Self {
            line: response
                .line
                .as_ref()
                .map_or(Line::Missing, |l| Line::Response {
                    version: l.version.as_bytes().to_vec(),
                    status: l.status,
                    reason: l.reason.as_bytes().to_vec(),
                }),
            headers: response.headers.clone(),
            trailers: response.trailers.clone(),
            raw_head: response.raw_head.as_bytes().to_vec(),
            body: body_data(response.body.as_ref(), supplied),
            gap: None,
            timing: response.timing.clone(),
            anomalies: response.anomalies.iter().map(|a| a.kind).collect(),
            notes: Vec::new(),
        }
    }
}

/// Which message of a flow an export reads, for formats that show one request
/// and one response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum View {
    /// The captured sent request (after the next-hop rewrite and edits, else
    /// as received) and the captured upstream response. For an alternate
    /// transport either can be a logical/parsed form rather than a claim
    /// about physical bytes. The default: it is what a replay repeats.
    #[default]
    Upstream,
    /// What the client saw: the request as the client sent it and the response
    /// as written to the client (after edits).
    Client,
}

/// What relationship an exported request has to an HTTP connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestRepresentation {
    /// A request captured from the physical upstream connection.
    PhysicalUpstream,
    /// The checked request given to an alternate transport; its physical
    /// representation is unavailable.
    LogicalChecked,
    /// The request received from the downstream client.
    ClientReceived,
}

impl RequestRepresentation {
    /// Stable spelling for structured exports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PhysicalUpstream => "physical_upstream",
            Self::LogicalChecked => "logical_checked",
            Self::ClientReceived => "client_received",
        }
    }
}

/// The representation selected by `view`.
#[must_use]
pub const fn request_representation(flow: &Flow, view: View) -> RequestRepresentation {
    match view {
        View::Client => RequestRepresentation::ClientReceived,
        View::Upstream if flow.request_sent.is_none() => RequestRepresentation::ClientReceived,
        View::Upstream if flow.connection.upstream_request_rebuilt => {
            RequestRepresentation::LogicalChecked
        }
        View::Upstream => RequestRepresentation::PhysicalUpstream,
    }
}

/// The representation selected for the exported response by `view`.
#[must_use]
pub fn response_representation(flow: &Flow, view: View) -> ResponseRepresentation {
    match view {
        View::Client if flow.response_sent.is_some() => ResponseRepresentation::ClientSent,
        View::Upstream | View::Client if flow.response.is_none() => ResponseRepresentation::Unknown,
        View::Client if flow.connection.id.is_some() => ResponseRepresentation::ClientSent,
        View::Client | View::Upstream => flow.connection.response_representation(),
    }
}

fn qualify_response(response: &mut Option<Msg>, representation: ResponseRepresentation) {
    let Some(response) = response else {
        return;
    };
    match representation {
        ResponseRepresentation::PhysicalUpstream | ResponseRepresentation::ClientSent => {}
        ResponseRepresentation::ParsedRebuilt => response.notes.push(
            "this is a parsed/rebuilt logical response; the physical origin response is unavailable"
                .to_owned(),
        ),
        ResponseRepresentation::Unknown => response.notes.push(
            "this response's relationship to physical origin bytes is unknown".to_owned(),
        ),
    }
}

impl Msg {
    /// With the reason its body is not there, and a note of it.
    fn with_gap(mut self, gap: Option<BodyGap>, side: &str) -> Self {
        self.notes.extend(gap.map(|gap| gap.note(side)));
        self.gap = gap;
        self
    }
}

/// The request and response of `flow` as working copies, for `view`.
#[must_use]
pub fn exchange(flow: &Flow, bodies: &Bodies, view: View) -> (Msg, Option<Msg>) {
    let received = || {
        Msg::of_request(&flow.request, bodies.request.as_ref())
            .with_gap(flow.request_gap(&flow.request), "request")
    };
    let captured = || {
        let body = bodies.response.as_ref();
        (flow.response.as_ref())
            .map(|r| Msg::of_response(r, body).with_gap(flow.response_gap(), "response"))
    };
    let sent_on = || {
        let body = bodies.response_sent.as_ref();
        (flow.response_sent.as_ref())
            .map(|r| Msg::of_response(r, body).with_gap(flow.response_sent_gap(), "response"))
    };
    match view {
        View::Upstream => {
            let mut request = flow.request_sent.as_ref().map_or_else(&received, |r| {
                Msg::of_request(r, bodies.request_sent.as_ref())
                    .with_gap(flow.request_gap(r), "request")
            });
            if flow.connection.upstream_request_rebuilt {
                request.notes.push(if flow.request_sent.is_some() {
                    "this is the logical checked request; the alternate transport's physical upstream representation is unavailable"
                        .to_owned()
                } else {
                    "the alternate transport's physical upstream representation is unavailable; this export fell back to the client-received request"
                        .to_owned()
                });
            }
            let mut response = captured().or_else(sent_on);
            qualify_response(&mut response, response_representation(flow, View::Upstream));
            (request, response)
        }
        View::Client => {
            let request = received();
            let mut response = sent_on().or_else(captured);
            qualify_response(&mut response, response_representation(flow, View::Client));
            (request, response)
        }
    }
}
