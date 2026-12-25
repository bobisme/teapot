//! Flow diff (plan 3.2 Comparer, 5.2, 7.3).
//!
//! A structured diff of two flows' requests and responses with a stable
//! summary. Sans-io: it takes flows (and a way to fetch bodies the store
//! holds), and returns plain data.
//!
//! ```
//! use teapot_core::diff::{diff_flows, DiffOptions, NoStore};
//! # use teapot_core::flow::Flow;
//! # fn demo(a: &Flow, b: &Flow) {
//! let diff = diff_flows(a, b, &NoStore, &DiffOptions::default());
//! // The 7.3 summary: {"status": "same", "body_similarity": 0.97, ...}
//! let json = serde_json::to_string(&diff.summary).unwrap_or_default();
//! # let _ = json;
//! if diff.is_empty() { /* nothing differs */ }
//! # }
//! ```
//!
//! # What is compared
//!
//! The client-received request and captured upstream response (not the
//! `_sent` copies): start line, headers (by name, as a multiset,
//! case-insensitive: [`headers`]),
//! trailers, and the body on *decoded* content ([`body`]): JSON structurally
//! ([`json`]), text by line ([`text`]), anything else by length and hash.
//! `body_similarity` is defined in [`similarity`].
//!
//! # Completeness
//!
//! Bodies are never called equal on a prefix. When either body is `truncated`
//! or `interrupted`, or its content coding decoded only in part, the verdict
//! is [`Equality::Undetermined`] unless the bytes already disagree where both
//! have bytes ([`Equality::Different`]); the summary names which side and why
//! ([`Incomplete`]). `identical` is true only when everything compared equal
//! and nothing is undetermined.
//!
//! # Bounds (hostile input)
//!
//! Every limit is in [`DiffLimits`] and applies per body. In short: nothing
//! larger than the 20 MiB decode cap is decoded (it is compared by length and
//! hash); structured JSON parsing stops at `max_structured_bytes`; the line
//! alignment is cut off at `max_lines`, `max_edit_distance` and `max_steps`
//! and then reports an unaligned result; the similarity counts at most
//! `max_tokens` tokens per side; the report holds at most `max_changes` JSON
//! changes and `max_output_lines` lines. Work is measured in **steps** (one
//! per JSON node visited, line interned, token counted, or diagonal or match
//! step of the line search); [`BodyDiff::steps`] reports them and
//! [`DiffLimits::step_bound`] is the most a body pair can cost, which the
//! tests check on adversarial inputs. Nothing here panics on any input.
//!
//! Owner: bn-xdq. Consumers: bn-1w9 (`flows diff`), bn-21q (the replay
//! summary), bn-3lf (the TUI diff view).

pub mod body;
pub mod headers;
pub mod json;
pub mod similarity;
pub mod text;

#[cfg(test)]
mod tests;

use schemars::JsonSchema;
use serde::Serialize;
use time::OffsetDateTime;

use crate::decode::Limits;
use crate::flow::{
    Body, BodyHash, Flow, Headers, Request, RequestLine, Response, StatusLine, Timing, WireBytes,
};

pub use body::{
    BodyDetail, BodyDiff, BodyInfo, CompareMode, Equality, Incomplete, IncompleteReason,
    SimilarityBasis, diff_bodies,
};
pub use headers::{HeaderChange, HeaderDiff, HeaderLine, diff_headers};
pub use json::{JsonChange, JsonChangeKind, JsonDiff};
pub use text::{Hunk, TextDiff};

/// Which flow of the pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
pub enum Side {
    /// The first flow (`flows diff <a> <b>`).
    #[serde(rename = "a")]
    A,
    /// The second flow.
    #[serde(rename = "b")]
    B,
}

/// A value for each side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Pair<T> {
    /// First flow.
    pub a: T,
    /// Second flow.
    pub b: T,
}

/// Counts steps of work and stops the line search when it has used them up.
#[derive(Debug, Clone, Copy)]
pub struct Budget {
    /// Steps taken so far.
    pub steps: u64,
    /// The line search gives up when `steps` passes this.
    pub max: u64,
}

impl Budget {
    /// A budget of `max` steps for the line search.
    #[must_use]
    pub const fn new(max: u64) -> Self {
        Self { steps: 0, max }
    }

    /// Count `n` steps that are bounded by the input size already.
    pub const fn count(&mut self, n: u64) {
        self.steps = self.steps.saturating_add(n);
    }

    /// Count one step; false once the budget is spent.
    pub const fn tick(&mut self) -> bool {
        self.steps = self.steps.saturating_add(1);
        self.steps <= self.max
    }

    /// Count `n` steps when the budget covers them all; false, and nothing
    /// counted, when it does not (the caller then does not do the work).
    pub const fn spend(&mut self, n: u64) -> bool {
        let after = self.steps.saturating_add(n);
        if after > self.max {
            return false;
        }
        self.steps = after;
        true
    }
}

/// Limits on one body comparison. The defaults are the product's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiffLimits {
    /// Decode limits. `decode.max_input` is also the size above which a body
    /// is compared by length and hash only (default 20 MiB).
    pub decode: Limits,
    /// Largest decoded JSON document parsed for the structural diff. Parsing
    /// can cost up to about 32 bytes of memory per input byte (`[0,0,...`),
    /// so 2 MiB is at most about 64 MiB per side.
    pub max_structured_bytes: usize,
    /// Most JSON changes kept in the report.
    pub max_changes: usize,
    /// Most lines per side the line search aligns (after the common ends are
    /// cut).
    pub max_lines: usize,
    /// Largest edit distance the line search looks for. Memory is its square
    /// times four bytes.
    pub max_edit_distance: usize,
    /// Most steps the line search takes.
    pub max_steps: u64,
    /// Most text lines kept in a report.
    pub max_output_lines: usize,
    /// Most characters of one reported line.
    pub max_line_chars: usize,
    /// Most tokens counted per side for the similarity.
    pub max_tokens: usize,
}

impl Default for DiffLimits {
    fn default() -> Self {
        Self {
            decode: Limits::default(),
            max_structured_bytes: 2 * 1024 * 1024,
            max_changes: 1000,
            max_lines: 200_000,
            max_edit_distance: 1024,
            max_steps: 20_000_000,
            max_output_lines: 400,
            max_line_chars: 200,
            max_tokens: 500_000,
        }
    }
}

impl DiffLimits {
    /// The most [`BodyDiff::steps`] a comparison of two bodies of `total_bytes`
    /// decoded bytes together can report. Every step the diff counts is one of:
    /// a JSON node (at least one byte each), a line interned (one byte
    /// each), a token (`2 * max_tokens` at most), or a line-search step
    /// (`max_steps`, plus the one that trips the limit).
    #[must_use]
    pub const fn step_bound(&self, total_bytes: u64) -> u64 {
        total_bytes
            .saturating_add(self.max_steps)
            .saturating_add(1)
            .saturating_add(2 * self.max_tokens as u64)
    }
}

/// What to compare and how far to go.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiffOptions {
    /// Also report whether headers common to both appear in a different order.
    pub header_order: bool,
    /// Resource limits.
    pub limits: DiffLimits,
}

/// Fetches the bytes of a body the flow holds by hash.
///
/// A flow read from the store has [`crate::flow::BodyRef::Hash`] bodies; the
/// engine implements this over the store. Any `Fn(&BodyHash) -> Option<Vec<u8>>`
/// closure works, and [`NoStore`] resolves nothing (flows built in memory).
pub trait BodyResolver {
    /// The captured bytes for `hash`, or `None` when not available.
    fn resolve(&self, hash: &BodyHash) -> Option<Vec<u8>>;
}

impl<F: Fn(&BodyHash) -> Option<Vec<u8>>> BodyResolver for F {
    fn resolve(&self, hash: &BodyHash) -> Option<Vec<u8>> {
        self(hash)
    }
}

/// A resolver that has nothing: every hashed body is unavailable.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoStore;

impl BodyResolver for NoStore {
    fn resolve(&self, _: &BodyHash) -> Option<Vec<u8>> {
        None
    }
}

/// `same` or `changed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    /// Equal.
    Same,
    /// Different.
    Changed,
}

/// A start-line field that differs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct FieldChange {
    /// `method`, `target`, `version`, `status` or `reason`.
    pub field: String,
    /// Value in `a` (empty when that side has no parsed start line).
    pub before: WireBytes,
    /// Value in `b`.
    pub after: WireBytes,
}

/// The difference between two requests or two responses.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
pub struct MessageDiff {
    /// Start-line fields that differ.
    pub start_line: Vec<FieldChange>,
    /// Header differences.
    pub headers: HeaderDiff,
    /// Trailer differences (an absent trailer section counts as empty).
    pub trailers: HeaderDiff,
    /// Body difference.
    pub body: BodyDiff,
}

impl MessageDiff {
    /// True when nothing is known to differ. A body that could not be judged
    /// ([`Equality::Undetermined`]) does not count as a difference; see
    /// [`MessageDiff::is_identical`].
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.start_line.is_empty()
            && self.headers.is_empty()
            && self.trailers.is_empty()
            && self.body.equality != Equality::Different
    }

    /// Empty, and the body is positively equal.
    #[must_use]
    pub fn is_identical(&self) -> bool {
        self.is_empty() && self.body.equality == Equality::Equal
    }
}

/// Whether each flow has a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Presence {
    /// Neither flow has a response.
    Neither,
    /// Only `a` has one.
    OnlyA,
    /// Only `b` has one.
    OnlyB,
    /// Both do; `diff` holds the comparison.
    Both,
}

/// The response comparison.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
pub struct ResponseDiff {
    /// Which flows have a response.
    pub presence: Presence,
    /// The comparison, when both have one.
    pub diff: Option<MessageDiff>,
}

/// Which message an incomplete body belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MessageKind {
    /// The request.
    Request,
    /// The response.
    Response,
}

/// A body that could not be judged whole, in the summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct IncompleteBody {
    /// Request or response.
    pub message: MessageKind,
    /// Which flow.
    pub side: Side,
    /// Why.
    pub reason: IncompleteReason,
}

/// The stable summary of a flow diff (plan 7.3).
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
pub struct DiffSummary {
    /// Whether the response status code is the same. Absent on both sides is
    /// `same`; absent on one is `changed`.
    pub status: Change,
    /// The status codes compared.
    pub status_code: Pair<Option<u16>>,
    /// Similarity of the response bodies, 0 to 1, defined in [`similarity`].
    /// 1.0 only for identical decoded content. Without responses: 1.0 when
    /// neither flow has one, else 0.0. Null when a body, or an answer still to
    /// come, is not there to compare.
    pub body_similarity: Option<f64>,
    /// The response bodies' verdict.
    pub body: Equality,
    /// Everything compared equal and nothing is undetermined.
    pub identical: bool,
    /// Captured request body length in bytes (as stored, so still encoded).
    pub request_length: Pair<Option<u64>>,
    /// Captured response body length in bytes (as stored).
    pub response_length: Pair<Option<u64>>,
    /// Request start to response end, in milliseconds.
    pub time_ms: Pair<Option<i64>>,
    /// Bodies that could not be judged whole.
    pub incomplete: Vec<IncompleteBody>,
}

/// The diff of two flows.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
pub struct FlowDiff {
    /// The stable summary.
    pub summary: DiffSummary,
    /// Request comparison.
    pub request: MessageDiff,
    /// Response comparison.
    pub response: ResponseDiff,
}

impl FlowDiff {
    /// True when nothing is known to differ.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.request.is_empty()
            && self.response.diff.as_ref().map_or_else(
                || self.response.presence == Presence::Neither,
                MessageDiff::is_empty,
            )
    }
}

/// Compare two flows' requests and responses.
///
/// `resolver` fetches bodies held by hash. Never panics; see the module docs
/// for the bounds.
#[must_use]
pub fn diff_flows(
    a: &Flow,
    b: &Flow,
    resolver: &dyn BodyResolver,
    options: &DiffOptions,
) -> FlowDiff {
    let mut request = diff_request(&a.request, &b.request, resolver, options);
    request.body = body::with_gaps(request.body, [a, b].map(|f| f.request_gap(&f.request)));
    let (presence, mut response) = match (&a.response, &b.response) {
        (Some(ra), Some(rb)) => (
            Presence::Both,
            Some(diff_response(ra, rb, resolver, options)),
        ),
        (Some(_), None) => (Presence::OnlyA, None),
        (None, Some(_)) => (Presence::OnlyB, None),
        (None, None) => (Presence::Neither, None),
    };
    let status_code = Pair {
        a: a.response.as_ref().and_then(Response::status),
        b: b.response.as_ref().and_then(Response::status),
    };
    if let Some(diff) = &mut response {
        let gaps = [a, b].map(Flow::response_gap);
        diff.body = body::with_gaps(diff.body.clone(), gaps);
    }
    // An answer still to come is no answer that is empty.
    let mut incomplete: Vec<IncompleteBody> = [(Side::A, a), (Side::B, b)]
        .into_iter()
        .filter(|(_, f)| f.response.is_none() && !f.state.is_final())
        .map(|(side, _)| IncompleteBody {
            message: MessageKind::Response,
            side,
            reason: IncompleteReason::Partial,
        })
        .collect();
    let (body_similarity, body) = match (&response, presence) {
        (Some(diff), _) => (diff.body.known_similarity(), diff.body.equality),
        (None, _) if !incomplete.is_empty() => (None, Equality::Undetermined),
        (None, Presence::Neither) => (Some(1.0), Equality::Equal),
        (None, _) => (Some(0.0), Equality::Different),
    };
    for (message, diff) in [
        (MessageKind::Request, Some(&request)),
        (MessageKind::Response, response.as_ref()),
    ] {
        for item in diff.iter().flat_map(|d| &d.body.incomplete) {
            incomplete.push(IncompleteBody {
                message,
                side: item.side,
                reason: item.reason,
            });
        }
    }
    let diff = FlowDiff {
        summary: DiffSummary {
            status: if status_code.a == status_code.b {
                Change::Same
            } else {
                Change::Changed
            },
            status_code,
            body_similarity,
            body,
            identical: false,
            request_length: Pair {
                a: a.request.body.as_ref().map(|x| x.captured_len),
                b: b.request.body.as_ref().map(|x| x.captured_len),
            },
            response_length: Pair {
                a: a.response
                    .as_ref()
                    .and_then(|r| r.body.as_ref())
                    .map(|x| x.captured_len),
                b: b.response
                    .as_ref()
                    .and_then(|r| r.body.as_ref())
                    .map(|x| x.captured_len),
            },
            time_ms: Pair {
                a: elapsed_ms(&a.request.timing, a.response.as_ref()),
                b: elapsed_ms(&b.request.timing, b.response.as_ref()),
            },
            incomplete,
        },
        request,
        response: ResponseDiff {
            presence,
            diff: response,
        },
    };
    let identical = diff.is_empty()
        && diff.summary.status == Change::Same
        && diff.summary.incomplete.is_empty()
        && diff.request.body.equality == Equality::Equal
        && diff
            .response
            .diff
            .as_ref()
            .is_none_or(|d| d.body.equality == Equality::Equal);
    let mut diff = diff;
    diff.summary.identical = identical;
    diff
}

fn elapsed_ms(request: &Timing, response: Option<&Response>) -> Option<i64> {
    let end: OffsetDateTime =
        response.and_then(|r| r.timing.body_done.or(r.timing.headers_done))?;
    i64::try_from((end - request.start).whole_milliseconds()).ok()
}

/// Compare two requests (the pieces of [`diff_flows`]).
#[must_use]
pub fn diff_request(
    a: &Request,
    b: &Request,
    resolver: &dyn BodyResolver,
    options: &DiffOptions,
) -> MessageDiff {
    let fields = |line: Option<&RequestLine>| -> Vec<(&'static str, Vec<u8>)> {
        vec![
            ("method", line.map_or_else(Vec::new, |l| l.method.0.clone())),
            ("target", line.map_or_else(Vec::new, |l| l.target.0.clone())),
            (
                "version",
                line.map_or_default(|l| l.version.as_bytes().to_vec()),
            ),
        ]
    };
    message_diff(
        &fields(a.line.as_ref()),
        &fields(b.line.as_ref()),
        (&a.headers, a.trailers.as_ref(), a.body.as_ref()),
        (&b.headers, b.trailers.as_ref(), b.body.as_ref()),
        resolver,
        options,
    )
}

/// Compare two responses (the pieces of [`diff_flows`]).
#[must_use]
pub fn diff_response(
    a: &Response,
    b: &Response,
    resolver: &dyn BodyResolver,
    options: &DiffOptions,
) -> MessageDiff {
    let fields = |line: Option<&StatusLine>| -> Vec<(&'static str, Vec<u8>)> {
        vec![
            (
                "version",
                line.map_or_default(|l| l.version.as_bytes().to_vec()),
            ),
            (
                "status",
                line.map_or_default(|l| l.status.to_string().into_bytes()),
            ),
            ("reason", line.map_or_else(Vec::new, |l| l.reason.0.clone())),
        ]
    };
    message_diff(
        &fields(a.line.as_ref()),
        &fields(b.line.as_ref()),
        (&a.headers, a.trailers.as_ref(), a.body.as_ref()),
        (&b.headers, b.trailers.as_ref(), b.body.as_ref()),
        resolver,
        options,
    )
}

type Parts<'a> = (&'a Headers, Option<&'a Headers>, Option<&'a Body>);

fn message_diff(
    fields_a: &[(&'static str, Vec<u8>)],
    fields_b: &[(&'static str, Vec<u8>)],
    a: Parts<'_>,
    b: Parts<'_>,
    resolver: &dyn BodyResolver,
    options: &DiffOptions,
) -> MessageDiff {
    let start_line = fields_a
        .iter()
        .zip(fields_b)
        .filter(|(x, y)| x.1 != y.1)
        .map(|(x, y)| FieldChange {
            field: x.0.to_owned(),
            before: WireBytes::from(x.1.as_slice()),
            after: WireBytes::from(y.1.as_slice()),
        })
        .collect();
    let empty = Headers::new();
    MessageDiff {
        start_line,
        headers: diff_headers(a.0, b.0, options.header_order),
        trailers: diff_headers(a.1.unwrap_or(&empty), b.1.unwrap_or(&empty), false),
        body: diff_bodies((a.0, a.2), (b.0, b.2), resolver, &options.limits),
    }
}
