//! The stage interface: edit, answer locally, abort, or tag (plan 6.5).
//!
//! A [`Stage`] is one hook the pipeline calls at fixed points of a flow. Every
//! method has a default that does nothing, so a stage implements only the
//! phases it cares about. M1 registers no stage; the slots are for M2 (session
//! application, rules, intercept) and M3 (Lua hooks). Built-in features and Lua
//! hooks are both just stages.
//!
//! # What a stage may do
//!
//! - **Continue**, possibly after editing the message through the
//!   [`RequestEdit`] or [`ResponseEdit`] it is handed. The handle is the only
//!   way to reach the message, and the pipeline compares the message before
//!   and after every stage, so an edit is always recorded (both the received
//!   and the sent bytes go to the store, and the request's provenance changes,
//!   see `provenance`).
//! - **Answer locally** ([`StageOutcome::Reply`]): the client gets the
//!   [`LocalReply`]; a request answered before the gate is never sent.
//! - **Abort** ([`StageOutcome::Abort`]): the exchange stops, the client gets
//!   nothing, both connections close (plan 6.5 calls this "drop").
//! - **Tag** the flow ([`RequestEdit::tag`], [`ResponseEdit::tag`]).
//! - In a headers phase, ask for the body to be **streamed** rather than
//!   buffered ([`RequestEdit::stream_body`]).
//!
//! # Order
//!
//! Stages run in the order of their [`StageSlot`], which is the order plan 6.5
//! gives, and within one slot in registration order. Request: session
//! application, rules, Lua, intercept, then the gate. Response:
//! classification (challenge tags, M4), rules, Lua, intercept, session
//! learning.
//!
//! Stages are synchronous. The intercept stage waits for a person, so it
//! answers [`StageOutcome::Hold`] in a body phase (bn-1he): the driver keeps
//! the working message, yields `driver::Action::Hold` and waits for
//! `driver::Input::Decision`, then runs the stages after the one that held.
//!
//! The Lua stage waits for its hook thread (bn-39op), at most the hook
//! deadline: it answers [`StageOutcome::Call`] in a body phase or a headers
//! phase (bn-s57n), the driver
//! yields `driver::Action::CallHook`, the proxy loop awaits the call and
//! answers `driver::Input::HookReply`, and the driver applies the reply on
//! the same edit handle (`crate::lua::stage::HookResume`), then runs the
//! stages after the Lua stage.
//!
//! A body streamed although some stage wanted it whole skips the body
//! stages; each stage is told ([`Stage::request_streamed`],
//! [`Stage::response_streamed`]) and may name a tag for the flow (bn-1he:
//! the intercept stage says it skipped the flow).
//!
//! Owner: bn-3ad.

use std::fmt;
use std::sync::Arc;

use teapot_core::flow::{
    ConnectionFacts, Destination, Headers, Request, RequestLine, Response, StatusLine,
};

/// Where a stage sits in the pipeline (plan 6.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum StageSlot {
    /// Session application (cookies, headers, token refresh) on requests,
    /// session learning (new cookies, logged-out detection) on responses. M2.
    Session,
    /// Rules: block, map, modify. M2.
    Rules,
    /// Lua `request_headers`, `request`, `response_headers`, `response`
    /// hooks. M3.
    Lua,
    /// The intercept editor. M2.
    Intercept,
    /// Response classification: challenge tags (bn-175c). First on the
    /// response side, so rules, Lua hooks, intercept and session learning
    /// all see the tag; it has no request phase (last there, a no-op). M4.
    Classify,
}

impl StageSlot {
    /// Position in the request direction.
    const fn request_rank(self) -> u8 {
        match self {
            Self::Session => 0,
            Self::Rules => 1,
            Self::Lua => 2,
            Self::Intercept => 3,
            Self::Classify => 4,
        }
    }

    /// Position in the response direction: classification comes first,
    /// session learning last.
    const fn response_rank(self) -> u8 {
        match self {
            Self::Classify => 0,
            Self::Rules => 1,
            Self::Lua => 2,
            Self::Intercept => 3,
            Self::Session => 4,
        }
    }
}

/// What a stage decided.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StageOutcome {
    /// Go on to the next stage (edits, if any, are kept).
    Continue,
    /// Answer the client from teapot. A request answered this way is not
    /// sent; a response answered this way replaces the server's.
    Reply(LocalReply),
    /// Refuse the request: the client gets the [`LocalReply`] and the flow is
    /// kept in state `error` with the text (`refused (<reason>)`), the same
    /// shape as a gate refusal (bn-1vub).
    Refuse(LocalReply, String),
    /// Stop the exchange: no answer, both connections closed. The text is the
    /// flow's error.
    Abort(String),
    /// Hold the message until a decision comes (the intercept queue,
    /// bn-1he). Only in a body phase; in a headers phase it is `Continue`.
    Hold(crate::intercept::queue::Hold),
    /// Call Lua hooks and wait for their reply, at most the hook deadline
    /// (bn-39op), in a body phase or a headers phase (bn-s57n).
    Call(Box<crate::lua::stage::HookWait>),
}

/// A hook point in the pipeline. Every method has a no-op default.
pub trait Stage: Send + Sync {
    /// Name for logs and the flow's error text.
    fn name(&self) -> &str;

    /// bn-347dj: the header names this stage takes out of, or sets in, a
    /// request because of who sends it. A trailer with one of them is refused.
    fn credential_fields(&self, _: &ConnectionFacts) -> Vec<String> {
        Vec::new()
    }

    /// True when this stage needs the whole request body; then the request
    /// is buffered (within the buffer limit) instead of streamed.
    fn wants_request_body(&self) -> bool {
        false
    }

    /// bn-2476: [`Stage::wants_request_body`] for the request in hand, once
    /// every headers stage ran: `request` going to `destination`, the head
    /// this stage's body phase will see. A stage may answer false here only
    /// when its body phase would do nothing on that head. The default is
    /// [`Stage::wants_request_body`].
    ///
    /// A stage's body phase acts only when the stage wants the body (every
    /// stage here keeps to that), so a body stage that runs before another
    /// and could change the head first also wants the body, and the body is
    /// buffered anyway; the head a stage is asked about is the one it gets.
    fn wants_request_body_for(&self, request: &Request, destination: &Destination) -> bool {
        let _ = (request, destination);
        self.wants_request_body()
    }

    /// True when this stage needs the whole response body.
    fn wants_response_body(&self) -> bool {
        false
    }

    /// Request headers phase: runs as soon as the request head is parsed.
    fn request_headers(&self, edit: &mut RequestEdit<'_>) -> StageOutcome {
        let _ = edit;
        StageOutcome::Continue
    }

    /// Request body phase: runs on a buffered request, body included. Not run
    /// for a streamed request.
    fn request_body(&self, edit: &mut RequestEdit<'_>) -> StageOutcome {
        let _ = edit;
        StageOutcome::Continue
    }

    /// Final request hook, after every headers/body edit and immediately
    /// before the final gate and dial.
    ///
    /// This is deliberately separate from the ordered request phases: it is
    /// for identity material whose authorization depends on the finalized
    /// destination. A finalizer must not move the destination. The driver
    /// records its header edits before evaluating the gate.
    fn finalize_request(&self, edit: &mut RequestEdit<'_>) -> StageOutcome {
        let _ = edit;
        StageOutcome::Continue
    }

    /// The response prefix phase (bn-175c): asked once, on the response as
    /// received, before the response headers phase, when the response has a
    /// body. `Some` holds the response back until its first
    /// [`PrefixWant::bytes`] body bytes (chunk framing removed,
    /// content-coding kept; at most [`MAX_PREFIX_HOLD`]) have arrived, the
    /// body ended, or [`PrefixWant::wait`] passed on the engine's clock,
    /// whichever is first, and hands those bytes to every stage's headers
    /// phase ([`ResponseEdit::body_prefix`]). Only the pieces already read
    /// are held, never the whole body. The body then goes on exactly as it
    /// would have: the held pieces are forwarded (or buffered) in order,
    /// byte for byte. `None`, the default, holds nothing and costs nothing.
    fn response_prefix(&self, response: &Response) -> Option<PrefixWant> {
        let _ = response;
        None
    }

    /// Response headers phase.
    fn response_headers(&self, edit: &mut ResponseEdit<'_>) -> StageOutcome {
        let _ = edit;
        StageOutcome::Continue
    }

    /// Response body phase, on a buffered response.
    fn response_body(&self, edit: &mut ResponseEdit<'_>) -> StageOutcome {
        let _ = edit;
        StageOutcome::Continue
    }

    /// The request body is streamed although some stage wanted it whole, so
    /// the body stages will not run (bn-1he). A tag for the flow, if any.
    fn request_streamed(&self, edit: &RequestEdit<'_>) -> Option<String> {
        let _ = edit;
        None
    }

    /// The response body is streamed although some stage wanted it whole.
    /// As [`Stage::request_streamed`].
    fn response_streamed(&self, edit: &ResponseEdit<'_>) -> Option<String> {
        let _ = edit;
        None
    }
}

#[derive(Clone)]
struct Registered {
    slot: StageSlot,
    stage: Arc<dyn Stage>,
}

/// The stages a listener runs, in order. Cheap to clone. The default is the
/// empty list, which forwards every message unchanged.
#[derive(Clone, Default)]
pub struct Stages {
    request: Arc<[Registered]>,
    response: Arc<[Registered]>,
}

impl fmt::Debug for Stages {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.request.iter().map(|r| (r.slot, r.stage.name())))
            .finish()
    }
}

impl Stages {
    /// The stages, ordered by slot (stable within a slot).
    #[must_use]
    pub fn new(stages: Vec<(StageSlot, Arc<dyn Stage>)>) -> Self {
        let all: Vec<Registered> = stages
            .into_iter()
            .map(|(slot, stage)| Registered { slot, stage })
            .collect();
        let mut request = all.clone();
        request.sort_by_key(|r| r.slot.request_rank());
        let mut response = all;
        response.sort_by_key(|r| r.slot.response_rank());
        Self {
            request: request.into(),
            response: response.into(),
        }
    }

    /// These stages with one more, in `slot`.
    #[must_use]
    pub fn with(&self, slot: StageSlot, stage: Arc<dyn Stage>) -> Self {
        let mut all: Vec<(StageSlot, Arc<dyn Stage>)> = self
            .request
            .iter()
            .map(|r| (r.slot, Arc::clone(&r.stage)))
            .collect();
        all.push((slot, stage));
        Self::new(all)
    }

    /// True when no stage is registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.request.is_empty()
    }

    /// Every stage's [`Stage::credential_fields`].
    pub(crate) fn credential_fields(&self, facts: &ConnectionFacts) -> Vec<String> {
        (self.request.iter())
            .flat_map(|r| r.stage.credential_fields(facts))
            .collect()
    }

    /// True when some stage needs the whole request body.
    #[must_use]
    pub fn wants_request_body(&self) -> bool {
        self.request.iter().any(|r| r.stage.wants_request_body())
    }

    /// True when some stage needs the whole body of `request` going to
    /// `destination` ([`Stage::wants_request_body_for`], bn-2476).
    #[must_use]
    pub fn wants_request_body_for(&self, request: &Request, destination: &Destination) -> bool {
        self.request
            .iter()
            .any(|r| r.stage.wants_request_body_for(request, destination))
    }

    /// True when some stage needs the whole response body.
    #[must_use]
    pub fn wants_response_body(&self) -> bool {
        self.response.iter().any(|r| r.stage.wants_response_body())
    }

    /// What the stages ask of the response body before the headers phase
    /// (bn-175c, [`Stage::response_prefix`]): the most bytes and the longest
    /// wait any stage asked for, `None` when none asked.
    #[must_use]
    pub fn response_prefix(&self, response: &Response) -> Option<PrefixWant> {
        self.response
            .iter()
            .filter_map(|r| r.stage.response_prefix(response))
            .filter(|want| want.bytes > 0)
            .reduce(|a, b| PrefixWant {
                bytes: a.bytes.max(b.bytes),
                wait: a.wait.max(b.wait),
            })
            .map(|want| PrefixWant {
                bytes: want.bytes.min(MAX_PREFIX_HOLD),
                wait: want.wait,
            })
    }

    /// The stages in request order.
    pub(crate) fn request_order(&self) -> impl Iterator<Item = &dyn Stage> {
        self.request.iter().map(|r| &*r.stage)
    }

    /// Final request hooks, in reverse request order so the session stage's
    /// credential binding is the last possible header edit before the gate.
    pub(crate) fn finalizer_order(&self) -> impl Iterator<Item = &dyn Stage> {
        self.request.iter().rev().map(|r| &*r.stage)
    }

    /// The stages in response order.
    pub(crate) fn response_order(&self) -> impl Iterator<Item = &dyn Stage> {
        self.response.iter().map(|r| &*r.stage)
    }
}

/// Most response body bytes the prefix phase holds back for the stages
/// (bn-175c): the challenge classifier's 16 KiB of decoded body plus room
/// for a content-coding's framing.
pub const MAX_PREFIX_HOLD: usize = 20 * 1024;

/// What a stage asks of a response body before the headers phase
/// ([`Stage::response_prefix`], bn-175c).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrefixWant {
    /// Body bytes to hold (framing removed, content-coding kept); at most
    /// [`MAX_PREFIX_HOLD`] are held whatever is asked.
    pub bytes: usize,
    /// The longest the response is held for them, on the engine's clock.
    pub wait: std::time::Duration,
}

/// A reply teapot writes itself: a refusal, an error page, or a stage's
/// answer. Always a complete, buffered message with `Content-Length`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalReply {
    /// Status code, three digits.
    pub status: u16,
    /// Reason phrase.
    pub reason: String,
    /// Header fields besides `Content-Length` and `Connection`, which the
    /// pipeline writes.
    pub headers: Headers,
    /// The body.
    pub body: Vec<u8>,
}

impl LocalReply {
    /// A plain-text reply: `text` and a newline as the body.
    #[must_use]
    pub fn text(status: u16, reason: &str, text: &str) -> Self {
        let mut headers = Headers::default();
        headers.push("Content-Type", "text/plain; charset=utf-8");
        headers.push("Cache-Control", "no-store");
        let mut body = text.as_bytes().to_vec();
        body.push(b'\n');
        Self {
            status,
            reason: reason.to_owned(),
            headers,
            body,
        }
    }
}

/// A stage's access to the request: the working copy that will be sent.
///
/// Reading is free; every way to change the request goes through this handle,
/// and the pipeline compares the result with the request as received.
#[derive(Debug)]
pub struct RequestEdit<'a> {
    pub(crate) request: &'a mut Request,
    pub(crate) body: Option<&'a mut Option<Vec<u8>>>,
    pub(crate) destination: &'a mut Destination,
    /// Where the request was going when it arrived, before any stage.
    pub(crate) original: &'a Destination,
    pub(crate) tags: &'a mut Vec<String>,
    pub(crate) stream: Option<&'a mut bool>,
    pub(crate) facts: &'a ConnectionFacts,
    /// Set only by the built-in clearance stage. It is deliberately separate
    /// from ordinary tags, which callers can add and remove.
    pub(crate) clearance: Option<&'a mut Option<crate::clearance::EmissionAuthorization>>,
}

impl RequestEdit<'_> {
    /// bn-gg6g: the clearance fact of the request as it stands: provenance
    /// `clearance-sent` once the clearance stage supplied its identity (a
    /// finalizer, so never before the request hooks), else `relayed`. What a
    /// hook's view of the request is withheld by
    /// (`crate::replay::script_snapshot`).
    #[must_use]
    pub(crate) fn clearance_provenance(&self) -> teapot_core::flow::Provenance {
        if self.clearance.as_deref().is_some_and(Option::is_some) {
            teapot_core::flow::Provenance::ClearanceSent
        } else {
            teapot_core::flow::Provenance::Relayed
        }
    }

    /// True when a stage (this one or an earlier one) has sent the request
    /// somewhere other than where it arrived going: what the pipeline records
    /// as `EditScope::Destination`. A scope check of the edited request
    /// judges it as it will be sent (`gate::pipeline::judged_facts`, bn-etr1).
    #[must_use]
    pub fn destination_moved(&self) -> bool {
        *self.destination != *self.original
    }

    /// The client connection's facts (`CONNECT` authority, client TLS):
    /// what a scope check of the request reads besides the request (bn-g4f).
    #[must_use]
    pub const fn facts(&self) -> &ConnectionFacts {
        self.facts
    }

    /// The request as it stands (its `body` field is not filled: see
    /// [`RequestEdit::body`]).
    #[must_use]
    pub const fn request(&self) -> &Request {
        self.request
    }

    /// The request line, to change the method, target or version.
    pub const fn line_mut(&mut self) -> Option<&mut RequestLine> {
        self.request.line.as_mut()
    }

    /// The header list, to change.
    pub const fn headers_mut(&mut self) -> &mut Headers {
        &mut self.request.headers
    }

    /// Where the request goes.
    #[must_use]
    pub const fn destination(&self) -> &Destination {
        self.destination
    }

    /// Where the request was going before any stage edited it.
    #[must_use]
    pub const fn original_destination(&self) -> &Destination {
        self.original
    }

    /// Sends the request somewhere else (`map-remote`). A change makes it a
    /// new request: originated, one pass unit (plan 6.5). The `Host` header
    /// is the stage's to change too, if it wants.
    pub fn set_destination(&mut self, destination: Destination) {
        *self.destination = destination;
    }

    /// The body, in the body phase; `None` in the headers phase. The inner
    /// `None` is a request with no body section.
    #[must_use]
    pub fn body(&self) -> Option<Option<&[u8]>> {
        self.body.as_deref().map(Option::as_deref)
    }

    /// The body to change, in the body phase. `Content-Length` is corrected
    /// when the request is written.
    pub fn body_mut(&mut self) -> Option<&mut Option<Vec<u8>>> {
        self.body.as_deref_mut()
    }

    /// Tags the flow.
    pub fn tag(&mut self, tag: &str) {
        if !self.tags.iter().any(|t| t == tag) {
            self.tags.push(tag.to_owned());
        }
    }

    /// Records that the clearance store supplied outgoing identity values.
    /// The driver persists this as immutable flow provenance after the stage
    /// returns; it is not an annotation and cannot be removed by `flows tag`.
    pub(crate) fn mark_clearance(
        &mut self,
        manager: crate::clearance::Clearances,
        destination: Destination,
        applied: crate::clearance::Applied,
    ) {
        if let Some(clearance) = self.clearance.as_deref_mut() {
            *clearance = Some(crate::clearance::EmissionAuthorization::new(
                manager,
                destination,
                applied,
            ));
        }
    }

    /// In the headers phase, asks for the body to be streamed: body stages
    /// will not run. Returns false (and does nothing) in the body phase.
    pub fn stream_body(&mut self) -> bool {
        self.stream.as_deref_mut().map(|s| *s = true).is_some()
    }

    /// True when a headers stage (this one or an earlier one) asked for the
    /// body to be streamed (bn-s57n).
    #[must_use]
    pub fn stream_asked(&self) -> bool {
        self.stream.as_deref().copied().unwrap_or(false)
    }
}

/// The request body as sent, as a response stage sees it (bn-39op).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SentBody<'a> {
    /// The request had no body section.
    Absent,
    /// The whole body, buffered.
    Buffered(&'a [u8]),
    /// The body was streamed (or this is a headers phase): not held.
    NotHeld,
}

/// A stage's access to the response: the working copy that will be written
/// to the client. As [`RequestEdit`].
#[derive(Debug)]
pub struct ResponseEdit<'a> {
    pub(crate) request: &'a Request,
    /// The request body as sent (bn-39op).
    pub(crate) request_body: SentBody<'a>,
    pub(crate) response: &'a mut Response,
    pub(crate) body: Option<&'a mut Option<Vec<u8>>>,
    pub(crate) tags: &'a mut Vec<String>,
    pub(crate) stream: Option<&'a mut bool>,
    pub(crate) facts: &'a ConnectionFacts,
    pub(crate) destination: Option<&'a Destination>,
    /// bn-175c: the body prefix held for the headers phase, when one was.
    pub(crate) prefix: Option<&'a [u8]>,
    /// bn-2iph: where the classify stage leaves its verdict, in the
    /// headers phase (`None` elsewhere).
    pub(crate) challenge: Option<&'a mut Option<teapot_core::challenge::Challenge>>,
    /// bn-gg6g: the provenance the store records for the exchange
    /// (`FlowProvenance::policy`): `clearance-sent` when the finalizer
    /// applied a clearance to `request`. A hook's view of `request` is
    /// withheld by it (`crate::replay::script_snapshot`).
    pub(crate) provenance: teapot_core::flow::Provenance,
}

impl ResponseEdit<'_> {
    /// In the response headers phase, the first body bytes held back for the
    /// stages (chunk framing removed, content-coding kept) when some stage
    /// asked for them ([`Stage::response_prefix`], bn-175c). Shorter than
    /// asked when the body ended or the wait ran out first. `None` when no
    /// prefix was held, and in the body phase.
    #[must_use]
    pub const fn body_prefix(&self) -> Option<&[u8]> {
        self.prefix
    }

    /// The client connection's facts (bn-g4f).
    #[must_use]
    pub const fn facts(&self) -> &ConnectionFacts {
        self.facts
    }

    /// Where the request was sent, when it was (bn-g4f: a rule's filter
    /// and the implicit `in:scope` read it).
    #[must_use]
    pub const fn destination(&self) -> Option<&Destination> {
        self.destination
    }

    /// The request as it was sent upstream.
    #[must_use]
    pub const fn request(&self) -> &Request {
        self.request
    }

    /// The request body as it was sent (bn-39op: a response hook reads it).
    #[must_use]
    pub const fn request_body(&self) -> SentBody<'_> {
        self.request_body
    }

    /// The response as it stands (its `body` field is not filled).
    #[must_use]
    pub const fn response(&self) -> &Response {
        self.response
    }

    /// The status line.
    pub const fn line_mut(&mut self) -> Option<&mut StatusLine> {
        self.response.line.as_mut()
    }

    /// The header list.
    pub const fn headers_mut(&mut self) -> &mut Headers {
        &mut self.response.headers
    }

    /// The body, in the body phase.
    #[must_use]
    pub fn body(&self) -> Option<Option<&[u8]>> {
        self.body.as_deref().map(Option::as_deref)
    }

    /// The body to change, in the body phase.
    pub fn body_mut(&mut self) -> Option<&mut Option<Vec<u8>>> {
        self.body.as_deref_mut()
    }

    /// Tags the flow.
    pub fn tag(&mut self, tag: &str) {
        if !self.tags.iter().any(|t| t == tag) {
            self.tags.push(tag.to_owned());
        }
    }

    /// In the headers phase, the classify stage's verdict on this response
    /// (bn-2iph): the exchange keeps it (`Exchange::challenge`) so a job's
    /// listener reports it to its job. False outside the headers phase.
    pub fn classified(&mut self, challenge: teapot_core::challenge::Challenge) -> bool {
        self.challenge
            .as_deref_mut()
            .map(|slot| *slot = Some(challenge))
            .is_some()
    }

    /// In the headers phase, asks for the body to be streamed.
    pub fn stream_body(&mut self) -> bool {
        self.stream.as_deref_mut().map(|s| *s = true).is_some()
    }

    /// As [`RequestEdit::stream_asked`].
    #[must_use]
    pub fn stream_asked(&self) -> bool {
        self.stream.as_deref().copied().unwrap_or(false)
    }
}
