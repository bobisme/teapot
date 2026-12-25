//! The replay client (plan 5.2, 6.2, 6.5): the one originated-send path every
//! M2 sender uses.
//!
//! `flows replay` (bn-21q) and `requests send` (bn-2tc) hand a [`Send`] to
//! [`ReplayClient::send`] (or [`ReplayClient::send_times`] for `--times N`);
//! the engine's client is `EngineCtx::replay`. One call sends one request
//! and records it as a new flow with origin, parent, provenance
//! `originated`, the request as given and as written, and the response.
//!
//! # Order of checks
//!
//! Each request, and each redirect hop, goes through these in order; a
//! refusal at any step reaches no peer (nothing resolved past the step,
//! nothing dialled, nothing written):
//!
//! 1. **Completeness** (plan 6.6): a source request body that is
//!    `truncated` or `interrupted` is refused ([`SendError::BodyIncomplete`]).
//!    For `--times N` the window is then checked once for all N
//!    (`Window::check_many`).
//! 2. **Stop and window** (bn-1ih, bn-33l): `Window::admit` with the
//!    request's total timeout as `needed`: refused while a pass stop is
//!    latched (exit 4, fix `teapot resume`), from the window's self-stop on,
//!    or when the window would not cover the request.
//! 3. **Pass and scope** (bn-3e1, bn-1xl): `Gate::permit_for` on the request
//!    as given, with an originated provenance (the pass state and every wire
//!    name, then scope: every name, the destination and the path), or
//!    `Gate::permit_raw` for raw bytes.
//! 4. **Units** (bn-ppz): one per request teapot generates, reserved before
//!    any dial (`--times N`: all N at once, all or none), used immediately
//!    before the request head is written. bn-6e58: a send whose
//!    [`Send::units`] is dedicated (`requests send --ref`) takes each unit
//!    as its own hallpass debit here instead (`Allocator::dedicated`), in
//!    the same place, after the same checks.
//! 5. **Address** (bn-3as): the connector resolves the destination and asks
//!    the gate about every address with the permit (every wire name), then
//!    dials only an address it allowed.
//! 6. **Stop, again**: `Ticket::check` immediately before each native write;
//!    alternate dispatch binds authoritative ticket/pass cancellation before
//!    it may emit. Every wait on the peer (connect, write, response) runs
//!    inside `Ticket::cut`.
//!
//! The ordering of 2 before 3 follows the stop path's rule (admit before
//! anything is resolved or dialled), so a latched pass stop is reported as
//! the stop, with `teapot resume` as its fix.
//!
//! # Connections
//!
//! Every request gets a fresh connection (`Connector::connect_fresh_for`)
//! that is closed after its response: a replay never takes a pooled
//! connection and never gives one back, so a connection only ever carries
//! the request checked for its address and name (bn-3as's pool rule holds
//! trivially, and a pass edit has nothing of the replay's to flush).
//!
//! # Redirects
//!
//! Not followed by default. With [`Send::follow`] set to `n`, up to `n`
//! redirects (`301`, `302`, `303`, `307`, `308` with a `Location`) are
//! followed, each a new request through every check above, with its own
//! unit and its own flow whose parent is the previous hop's flow. A hop a
//! check refuses is not sent; the redirect response stays in its flow and
//! the refusal is in [`Replayed::follow_refused`]. See `send` for how the
//! next request is built. A client made with
//! [`ReplayClient::with_no_downgrade`] (bn-1r35, `api import URL`) refuses a
//! hop from `https` to `http` the same way, before it is resolved.
//!
//! # Sessions (bn-wef0)
//!
//! A send that carries a [`SessionHook`] (`crate::sessions::SessionSend`
//! sets it) has the session applied to each request it writes, the first
//! and every redirect hop, each for that hop's own destination,
//! immediately before the request's bytes are built and before step 2, so
//! steps 2 to 6 judge the request as it will be written. Every response
//! head that arrives is handed to the hook to learn from. Each flow gets
//! the session's name (`flows.session`) and, for a job's send, the job
//! (`flows.job`). [`ReplayClient::ready`] and [`ReplayClient::send_ready`]
//! are [`ReplayClient::send`] in two halves: admitted, then written.
//!
//! # Unknown outcomes
//!
//! Once a byte was written, or an alternate transport may have emitted the
//! rebuilt request without exposing its physical byte count, a timeout or a
//! lost connection makes the outcome unknown ([`Outcome::Unknown`]): the
//! flow is kept with the tag `outcome-unknown` and nothing is sent again
//! (plan 16.1 change 5).
//!
//! Owner: bn-2gv.

pub mod hold;
pub mod outcome;
pub mod raw;
pub mod send;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use teapot_api::registry::{Advice, AdviceLevel, Reply};
use teapot_core::codec::limits::Limits;
use teapot_core::codec::serialize::{
    BodyWriter, Forwarding, Message as WireMessage, NextHop, OutFraming, Persistence, write_head,
};
use teapot_core::flow::{
    BodyGap, BodyPresence, Completeness, ConnectionFacts, Destination, FlowId, Origin, Request,
    RequestLine,
};
use teapot_store::budget::CaptureHandle;

pub use outcome::{
    Answered, Batch, Hop, OUTCOME_UNKNOWN_TAG, Outcome, Replayed, SendError, WIRE_UNKNOWN_TAG,
    physical_emission_description, physical_sent_description,
};
pub use raw::HOST_NONCANONICAL_TAG;

/// Withholds the identity a clearance supplied from `request`, the request
/// as it was finalized with `provenance` (bn-gg6g).
///
/// The one rule for the clearance identity a request may still carry: for
/// a request whose provenance says a clearance supplied its outgoing
/// identity ([`teapot_core::flow::Provenance::is_clearance`], the fact the
/// store records), the whole `Cookie` field, `User-Agent`, `Sec-CH-UA` and
/// every `Sec-CH-UA-*` are removed
/// ([`teapot_core::session::strip_clearance_identity`]); any other request
/// is left as it is. A new send from a stored flow starts from it
/// ([`replay_source`]), and so does everything a Lua script sees of a
/// request ([`script_snapshot`]): stored, or live after the finalizer.
pub fn withhold_clearance_identity(
    request: &mut Request,
    provenance: teapot_core::flow::Provenance,
) {
    if provenance.is_clearance() {
        teapot_core::session::strip_clearance_identity(&mut request.headers);
    }
}

/// The parsed request a new send from a stored flow starts from.
///
/// It is the flow's request, with the identity a clearance supplied
/// withheld ([`withhold_clearance_identity`]). Those were a previous send's
/// credentials, not input for a new one: a revoked or expired record must
/// not travel again, and the live session and clearance managers rebuild
/// them for each send. Every send built from a stored flow starts here
/// (bn-2phr): `flows replay` (and through it `authz compare` and `findings
/// repro --verify`), `params discover`, `flows race`, `flows minimise`,
/// `fuzz start`, the scanner's targets (`ActiveTarget::from_snapshot`, also
/// the scan-end reproductions) and the steps `macros record` writes.
/// `source_guard_tests` refuses a by-value use of a stored flow's request
/// anywhere else in the engine.
///
/// # Errors
///
/// [`SendError::BodyNotKnown`] when the request has, or may still get, a
/// body the store does not hold ([`check_body`]).
pub fn replay_source(flow: &teapot_core::flow::Flow) -> Result<Request, SendError> {
    check_body(flow, &flow.request)?;
    Ok(replay_head(flow))
}

/// Whether the store can say what body `request` had (bn-16iwi).
///
/// `request` is `flow`'s request as received or as sent. "No body recorded" is
/// not "no body": a new send without it would be another request. That holds
/// however the flow ended: an import is complete and may lack the body
/// (th-azo36g). A recorded body, an empty one too, is not looked at here; one
/// that is not whole is refused where it is read.
///
/// # Errors
///
/// [`SendError::BodyNotKnown`]: the request has not ended, or no body is
/// recorded and its head announces one.
pub fn check_body(flow: &teapot_core::flow::Flow, request: &Request) -> Result<(), SendError> {
    if flow.presence_in(request) == BodyPresence::Open {
        return Err(SendError::BodyNotKnown(BodyGap::Open));
    }
    match flow.request_gap(request) {
        Some(gap) if request.announces_body() => Err(SendError::BodyNotKnown(gap)),
        _ => Ok(()),
    }
}

/// What to say of a send from `flow` when it broke off, no body was kept and
/// its head announces none: an HTTP/2 flow recorded before bn-3k31k has no
/// end of its request. It is sent without a body.
#[must_use]
pub fn body_note(flow: &teapot_core::flow::Flow) -> Option<Advice> {
    let unsure = flow.request.body.is_none()
        && !flow.request.announces_body()
        && flow.request_body_presence() == BodyPresence::Lost;
    unsure.then(|| {
        Advice::new(
            AdviceLevel::Info,
            "body-not-known",
            format!(
                "flow {} broke off and does not say whether its request had a body; it is sent without one",
                flow.id
            ),
        )
    })
}

/// `reply` with `notes`.
#[must_use]
pub fn noted<T>(reply: Reply<T>, notes: &[Advice]) -> Reply<T> {
    notes.iter().cloned().fold(reply, Reply::advise)
}

/// [`replay_source`] for a send that does not take the stored body: it has
/// one of its own, or none.
#[must_use]
pub fn replay_head(flow: &teapot_core::flow::Flow) -> Request {
    let mut source = flow.request.clone();
    withhold_clearance_identity(&mut source, flow.provenance);
    source
}

/// A flow as a Lua script sees it (bn-gg6g): every `FlowSnapshot` the
/// engine hands to Lua is built here.
///
/// The invariant: no request a script can see carries the identity a
/// clearance supplied. `flow.provenance` must be the clearance fact of the
/// request in `flow.request`: for a stored flow its stored provenance, for
/// a live one the provenance the store records for the exchange
/// (`FlowProvenance::policy`, which is `clearance-sent` once the finalizer
/// applied a clearance). The request is withheld with
/// [`withhold_clearance_identity`], so a stored flow's request is exactly
/// its [`replay_source`]; the snapshot keeps no `request_sent` (no script
/// API reads it, and it would be a second copy of the request). The
/// response is left as it is. `source_guard_tests` refuses a
/// `FlowSnapshot` built anywhere else in the engine.
#[must_use]
pub fn script_snapshot(
    mut flow: teapot_core::flow::Flow,
    request_body: teapot_lua::handoff::BodyState,
    response_body: teapot_lua::handoff::BodyState,
    in_scope: bool,
) -> teapot_lua::handoff::FlowSnapshot {
    withhold_clearance_identity(&mut flow.request, flow.provenance);
    // Of trailers a script only reads; a send from the flow refuses these.
    if flow.provenance.is_clearance()
        && let Some(trailers) = &mut flow.request.trailers
    {
        teapot_core::session::strip_clearance_identity(trailers);
    }
    flow.request_sent = None;
    teapot_lua::handoff::FlowSnapshot {
        flow,
        request_body,
        response_body,
        in_scope,
    }
}

use crate::allocator::{AllocError, Allocator, Draw, UnitSource, Units};
use crate::capture::bus::EventBus;
use crate::clock::SharedClock;
use crate::gate::Gate;
use crate::gate::decide::Permit;
use crate::gate::window::{RequestTime, Window};
use crate::pipeline::capture::CaptureCounters;
use crate::pipeline::gate::GateQuery;
use crate::pipeline::headers_phase::DEFAULT_CAPTURE_CAP;
use crate::pipeline::provenance::FlowProvenance;
use crate::stop::{JobId, Ticket, Work, WorkKind};
use crate::upstream::connector::Connector;
use crate::upstream::dial::Dial;
use crate::upstream::dial::TcpDialer;
use crate::upstream::resolve::Resolve;
use crate::upstream::system_resolver::ProductionResolver;

/// The engine's replay client: the production resolver and TCP.
pub type EngineReplay = ReplayClient<ProductionResolver, TcpDialer>;

/// Most redirects one send follows, whatever `--follow` asks.
pub const MAX_FOLLOW: u8 = 20;

/// What to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// A request written for the next hop by the serializer: origin-form
    /// target, `Host` from the target's authority where the target is
    /// absolute, `Content-Length` corrected for the body (plan 6.2). The
    /// request's `body` field says how complete the source body was (its
    /// `completeness` is checked); the bytes to send are `body`.
    Request {
        /// The request: a stored flow's request with edits applied
        /// (bn-29j), or a new one.
        request: Box<Request>,
        /// The body bytes to send; `None` for no body section.
        body: Option<Vec<u8>>,
    },
    /// Raw bytes, written exactly ([`raw`]).
    Raw(Vec<u8>),
}

/// Durable grouping identity of a standalone referenced send.
///
/// It is carried only so an automatic relogin can create its own referenced
/// job member in the same run. It never changes how the request itself is
/// admitted or charged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunAttribution {
    /// Stable project id that namespaces the internal job reference.
    pub project: String,
    /// The caller's run grouping key.
    pub run: String,
    /// The caller's referenced-send key.
    pub reference: String,
}

/// One send, as a command describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Send {
    /// What to write.
    pub message: Message,
    /// Where: from the stored flow, an edit, or the command (raw sends
    /// always name it).
    pub destination: Destination,
    /// The flow's origin: `replay` for `flows replay`; `requests send`
    /// picks its own (bn-2tc).
    pub origin: Origin,
    /// The flow it derives from.
    pub parent: Option<FlowId>,
    /// The completeness of the source flow's request body when the bytes
    /// come from one (`flows replay --raw`); `None` otherwise. A
    /// [`Message::Request`] also has its own `body` checked.
    pub source_body: Option<Completeness>,
    /// The stop path's kind of work (`Replay`, `Send`).
    pub kind: WorkKind,
    /// A short label for `teapot stop --json` (`replay of flow 412`). Never
    /// captured bytes.
    pub label: String,
    /// Redirects to follow (0: none; at most [`MAX_FOLLOW`]).
    pub follow: u8,
    /// Offer native HTTP/2 on eligible TLS connections.
    pub http2: bool,
    /// Require this exact backend for a bounded diagnostic send. Ordinary
    /// senders leave it unset and use the configured per-host choice.
    pub backend: Option<teapot_core::flow::connection::UpstreamBackend>,
    /// Exact address selected after a diagnostic proved every resolved
    /// candidate loopback. The connector retains the destination hostname
    /// for Host and TLS/SNI and never resolves it again. Ordinary senders
    /// leave this unset.
    pub pinned_addr: Option<SocketAddr>,
    /// Tags put on every flow the send records (`script:<name>` for
    /// `t.http.send`, bn-33ca). Empty for the commands.
    pub tags: Vec<String>,
    /// Keep each hop's request and response in [`Hop::answer`], for a
    /// caller that hands them on (`t.http.send` returns the response to
    /// the script without reading the store, bn-33ca). Off for the
    /// commands, which read the store.
    pub keep_answer: bool,
    /// The job it belongs to on the stop path (bn-pba0: `t.http.send` gives
    /// its Lua job's id), so a job-scoped stop (`ceiling-reached`) cuts
    /// just that job's sends. `None` for the commands. bn-wef0: every flow
    /// the send records gets it as `flows.job`.
    pub job: Option<JobId>,
    /// bn-wef0: the session applied to each request this send writes, the
    /// first and every redirect hop ([`SessionHook`]); set by
    /// `crate::sessions::SessionSend`, never by a caller directly. `None`:
    /// the request goes as given. Not applied to [`Message::Raw`].
    pub session: Option<SessionHook>,
    /// bn-jo96: the sender may send it once more if its outcome is
    /// unknown (a job's `GET` or `HEAD`); set by
    /// `crate::sessions::SessionSend`, never by a caller directly. Only the
    /// stored error's words depend on it ([`Outcome::stored_error`]).
    pub resend_if_unknown: bool,
    /// bn-3bhm (review cr-1338pw): with [`WireCheck::PlainGet`], only a
    /// plain `GET` may be written: each
    /// request, the first and every redirect hop, is checked exactly as it
    /// would be written, after the session and every hook
    /// ([`crate::scan::readback::is_plain_get`]), and refused before any
    /// gate or byte when it is not. Set only by a scan's read-back.
    pub wire_check: WireCheck,
    /// bn-6e58: where its request units come from: the shared block, or
    /// (a referenced `requests send`) a hallpass debit of its own for each
    /// request it writes, the first and every redirect hop. A clone (a
    /// retry after a login) shares it.
    pub units: UnitSource,
    /// Grouping identity for a standalone `requests send --ref --run`.
    /// Job sends leave this unset because their login runs nested in the
    /// existing job member.
    pub run: Option<RunAttribution>,
    /// bn-bpe4: where the sender reports when it wrote the request
    /// ([`WriteClock`]); `None`: nobody asks. Only the request
    /// itself reports, never a redirect hop. A clone (a retry after a
    /// login, a challenge or an unknown outcome) shares it, so every write
    /// of the request reports to the same clock.
    pub written: Option<WriteClock>,
}

/// bn-bpe4: when the write of a send's request that first went out whole
/// ran, on the engine's clock, as the sender reports it
/// ([`Send::written`]).
///
/// bn-2xo4j: two times, [`WriteSpan`]. `began` is read just before the
/// write's first byte (HTTP/1) or the frame that opened its stream
/// (HTTP/2): a peer can read the request, act on it and call back before
/// the writing task runs again, so only a time read before the write is a
/// lower bound of what the peer did with it (a loaded machine judged such
/// callbacks `before-send`). `finished` is read after the last byte (and on
/// HTTP/1 the flush) or the frame that ended the stream: the request was
/// whole at the peer by then, so a blind check's window opens there and a
/// slow write does not use it up. One time cannot serve both.
///
/// Each attempt to write the request reports once, in order: written whole
/// (the last byte left, and on HTTP/1 the flush returned), nothing written,
/// or written in part (some bytes, or an unknown count: a write that failed
/// midway, or a transport that does not count what it wrote). The first
/// attempt that wrote anything decides: whole gives its time, in part gives
/// no time, and later attempts change nothing (they came after it).
#[derive(Debug, Clone, Default)]
pub struct WriteClock(Arc<std::sync::Mutex<Written>>);

/// Two clocks are equal when they are the same clock (a send and its
/// clones), as [`Send`]'s equality needs.
impl PartialEq for WriteClock {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for WriteClock {}

/// What a [`WriteClock`] holds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Written {
    /// No attempt wrote anything yet.
    #[default]
    Nothing,
    /// The first attempt that wrote anything wrote the whole request,
    /// over this interval (engine clock).
    Whole(WriteSpan),
    /// The first attempt that wrote anything wrote only part of it, or an
    /// unknown count: when the request was whole at the target is unknown.
    Part,
}

/// bn-2xo4j: when a write of a request ran, on the engine's clock
/// ([`WriteClock`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteSpan {
    /// Read just before its first byte (HTTP/2: the frame that opened the
    /// stream) was written.
    pub began: time::OffsetDateTime,
    /// Read just after its last byte (HTTP/1: and the flush; HTTP/2: the
    /// frame that ended the stream) was written.
    pub finished: time::OffsetDateTime,
}

impl WriteClock {
    /// What the clock holds now.
    #[must_use]
    pub fn get(&self) -> Written {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// When the write that first sent the request whole ran; `None` when
    /// none did or that is not known.
    #[must_use]
    pub fn whole(&self) -> Option<WriteSpan> {
        match self.get() {
            Written::Whole(span) => Some(span),
            Written::Nothing | Written::Part => None,
        }
    }

    /// One attempt's report (type docs).
    pub(crate) fn report(&self, attempt: Written) {
        let mut held = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *held == Written::Nothing {
            *held = attempt;
        }
    }
}

/// What a session does to each request a send writes (bn-wef0,
/// `crate::sessions`).
///
/// The replay client calls [`HopSession::apply`] on the request of every
/// hop (the first and each redirect, with that hop's own destination)
/// immediately before its bytes are built, so the scope and pass checks
/// judge the request as the session left it, and [`HopSession::learn`] on
/// every response head that arrives. Both are synchronous and short: they
/// never wait on I/O.
/// A request hook refused before bytes were built or gate checks ran.
/// Code and message must be safe to expose: they may be captured by a command
/// error, while request headers can contain credentials.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct HookRefusal {
    /// Stable machine-readable refusal code.
    pub code: &'static str,
    /// Value-free explanation.
    pub message: String,
}

/// Non-secret facts produced while a per-hop session/clearance hook edits a
/// request. Clearance provenance is separate from ordinary mutable flow tags.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HopEdits {
    /// Ordinary evidence tags produced by the hook (for example CSRF names).
    pub tags: Vec<String>,
    /// Exact non-secret application whose credential bytes this hop carries.
    pub clearance: Option<crate::clearance::Applied>,
    /// Live exact-record authorization retained to the wire owner.
    pub(crate) emission: Option<crate::clearance::EmissionAuthorization>,
}

impl HookRefusal {
    /// A value-free hook refusal.
    #[must_use]
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

pub trait HopSession: std::marker::Send + Sync {
    /// Edits `request` for `destination`: its cookies and extra headers.
    ///
    /// # Errors
    ///
    /// [`HookRefusal`] when an identity-bound edit cannot safely be applied.
    fn apply(&self, request: &mut Request, destination: &Destination) -> Result<(), HookRefusal>;
    /// bn-1143: what the replay client calls for each hop: [`Self::apply`],
    /// and an edit of the body too (a CSRF token in a form or JSON body).
    /// Returns non-secret facts for the hop's flow. The default is
    /// [`Self::apply`] with no tags or clearance provenance.
    ///
    /// # Errors
    ///
    /// [`HookRefusal`] when an identity-bound edit cannot safely be applied.
    fn apply_hop(
        &self,
        request: &mut Request,
        body: &mut Option<Vec<u8>>,
        destination: &Destination,
    ) -> Result<HopEdits, HookRefusal> {
        let _ = body;
        self.apply(request, destination)?;
        Ok(HopEdits::default())
    }
    /// bn-347dj: the header names [`Self::apply_hop`] takes out of a request
    /// or sets in it. A trailer with one of them is refused.
    fn credential_fields(&self) -> Vec<String> {
        Vec::new()
    }
    /// Revalidates identity-bound edits immediately before connector
    /// dispatch. The default refuses because it has no independently
    /// checkable binding.
    ///
    /// # Errors
    ///
    /// [`HookRefusal`] when a credential already present on the prepared hop
    /// is no longer authorized for its final destination/transport.
    fn validate_hop(
        &self,
        destination: &Destination,
        expected: &crate::clearance::Applied,
    ) -> Result<Option<teapot_core::session::EgressIdentity>, HookRefusal> {
        let _ = (destination, expected);
        Err(HookRefusal::new(
            "clearance-validation-unavailable",
            "the prepared clearance has no live validation source",
        ))
    }
    /// Reads the response head to `request` (as given) at `destination`.
    fn learn(
        &self,
        request: &Request,
        response: &teapot_core::flow::Response,
        destination: &Destination,
    );
    /// bn-1143: after [`Self::learn`], the response body as it was read
    /// (content-coded as on the wire, at most the capture cap; empty when
    /// there was none). The default reads nothing.
    fn learn_body(
        &self,
        request: &Request,
        response: &teapot_core::flow::Response,
        body: &[u8],
        destination: &Destination,
    ) {
        let _ = (request, response, body, destination);
    }
    /// The session's name, for the flow's `session` column (`anon` for
    /// the pseudo-session).
    fn name(&self) -> Option<&str>;
    /// bn-2pcb: judges a hop's answer once it is read and classified (the
    /// logged-out rule, `crate::sessions::logged_out`). Synchronous and
    /// short, like the others. Returns true when the answer was judged
    /// logged out (bn-20g8: no CSRF token is learned from it). Does nothing
    /// and returns false by default.
    fn judge(&self, answer: &HopAnswer<'_>) -> bool {
        let _ = answer;
        false
    }
}

/// bn-2pcb: one hop's answer as [`HopSession::judge`] sees it.
#[derive(Debug, Clone, Copy)]
pub struct HopAnswer<'a> {
    /// The request as given.
    pub request: &'a Request,
    /// The response head.
    pub response: &'a teapot_core::flow::Response,
    /// The body as read (chunk framing removed, content-coding kept).
    pub body: &'a [u8],
    /// False when the response has no body section.
    pub has_body: bool,
    /// Where it was sent.
    pub destination: &'a Destination,
    /// The hop's flow, when capture recorded one.
    pub flow: Option<FlowId>,
    /// True when the challenge classifier classed it as blocked: never
    /// logged-out.
    pub blocked: bool,
}

/// bn-3bhm: what [`Send::wire_check`] checks of each request exactly as it
/// would be written, after the session and every hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WireCheck {
    /// Nothing more: every sender but a scan's read-back.
    #[default]
    Any,
    /// A plain `GET` only ([`crate::scan::readback::is_plain_get`]): a
    /// scan's read-back.
    PlainGet,
}

/// A shared [`HopSession`] on a [`Send`]. Equal only to itself (the same
/// allocation); `Debug` shows the session's name and nothing else.
#[derive(Clone)]
pub struct SessionHook(pub Arc<dyn HopSession>);

impl std::fmt::Debug for SessionHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SessionHook").field(&self.0.name()).finish()
    }
}

impl PartialEq for SessionHook {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::addr_eq(Arc::as_ptr(&self.0), Arc::as_ptr(&other.0))
    }
}

impl Eq for SessionHook {}

impl Send {
    /// bn-3bhm (review cr-1338pw): whether a helper may send anything on
    /// this send's behalf: a CSRF source fetch or token refresh, a login
    /// or relogin, a retry, a challenge switch or solve. Not for a read-back
    /// ([`WireCheck::PlainGet`]): a read-back sends exactly one request,
    /// plus its own redirect hops, and never causes any other. Every helper
    /// asks through `crate::sessions::SessionRequest::helpers_allowed`.
    #[must_use]
    pub const fn helpers_allowed(&self) -> bool {
        matches!(self.wire_check, WireCheck::Any)
    }

    /// A replay of `parent`'s request: origin `replay`, work `replay`, no
    /// redirects followed.
    #[must_use]
    pub fn replay(message: Message, destination: Destination, parent: Option<FlowId>) -> Self {
        let label = parent.map_or_else(|| "replay".to_owned(), |id| format!("replay of flow {id}"));
        Self {
            message,
            destination,
            origin: Origin::Replay,
            parent,
            source_body: None,
            kind: WorkKind::Replay,
            label,
            follow: 0,
            http2: false,
            backend: None,
            pinned_addr: None,
            tags: Vec::new(),
            keep_answer: false,
            job: None,
            session: None,
            resend_if_unknown: false,
            wire_check: WireCheck::Any,
            units: UnitSource::Shared,
            run: None,
            written: None,
        }
    }
}

/// bn-3nsj: one `--times N` batch sent a copy at a time
/// ([`ReplayClient::batch_gate`]).
#[derive(Debug, Clone)]
pub struct BatchGate {
    window: Window,
    generation: u64,
}

impl BatchGate {
    /// The stop that came since the batch began, as [`Batch::ended_by`]
    /// holds it; `None` when there was none.
    #[must_use]
    pub fn stopped(&self) -> Option<SendError> {
        self.window
            .stopped_since(self.generation)
            .map(|stopped| SendError::Stopped(Box::new(stopped)))
    }
}

/// Timeouts and bounds of a send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplaySettings {
    /// One request's time: connect (the connector's own bound), the
    /// response head after the last write, and the idle time between body
    /// reads. Its sum is the window check's `needed`.
    pub time: RequestTime,
    /// Most response body bytes captured; the rest is read, counted and
    /// recorded as truncated.
    pub capture_cap: u64,
    /// Optional hard response-body ceiling. Unlike `capture_cap`, crossing
    /// this stops the read and closes the exchange instead of draining it.
    pub hard_response_cap: Option<u64>,
    /// bn-1r35: a redirect from `https` to `http` is not followed: the hop
    /// is refused before anything is resolved or sent
    /// ([`ReplayClient::with_no_downgrade`]). Off by default, where such a
    /// hop is followed with its credentials removed.
    pub refuse_downgrade: bool,
    /// Head limits for reading the response.
    pub limits: Limits,
    /// How long one capture record may wait for room in the writer's queue.
    pub capture_give_up: Duration,
    /// Bytes read from the peer at once.
    pub piece: usize,
}

impl ReplaySettings {
    /// Settings with `time` as one request's time and the proxy loop's
    /// defaults for the rest.
    #[must_use]
    pub fn new(time: RequestTime) -> Self {
        Self {
            time,
            capture_cap: DEFAULT_CAPTURE_CAP,
            hard_response_cap: None,
            refuse_downgrade: false,
            limits: Limits::default(),
            capture_give_up: Duration::from_secs(30),
            piece: 64 * 1024,
        }
    }
}

/// What a [`ReplayClient`] is made of.
pub struct ReplayParts<R, D: Dial> {
    /// The connector: admits through the loop guard and the gate.
    pub connector: Arc<Connector<R, D>>,
    /// The gate (pass and scope).
    pub gate: Gate,
    /// The window and the stop path.
    pub window: Window,
    /// The request allocator.
    pub allocator: Allocator,
    /// The store; `None` sends uncaptured (counted).
    pub capture: Option<CaptureHandle>,
    /// The event bus every flow is published on.
    pub bus: EventBus,
    /// The engine's clock.
    pub clock: SharedClock,
    /// Timeouts and bounds.
    pub settings: ReplaySettings,
}

/// The replay client (module docs). Clone it freely; clones share the
/// connector, the gate and the allocator.
pub struct ReplayClient<R, D: Dial> {
    connector: Arc<Connector<R, D>>,
    gate: Gate,
    window: Window,
    allocator: Allocator,
    capture: Option<CaptureHandle>,
    counters: Arc<CaptureCounters>,
    bus: EventBus,
    clock: SharedClock,
    settings: ReplaySettings,
    /// bn-175c: the challenge matcher every response is classified with.
    challenges: crate::challenge::Challenges,
    /// bn-1968: the absolute time (runtime clock) every send's ticket is
    /// cut at, and the message the cut carries ([`Self::send_by`]).
    deadline: Option<(asupersync::types::Time, String)>,
}

impl<R, D: Dial> Clone for ReplayClient<R, D> {
    fn clone(&self) -> Self {
        Self {
            connector: Arc::clone(&self.connector),
            gate: self.gate.clone(),
            window: self.window.clone(),
            allocator: self.allocator.clone(),
            capture: self.capture.clone(),
            counters: Arc::clone(&self.counters),
            bus: self.bus.clone(),
            clock: self.clock.clone(),
            settings: self.settings,
            challenges: self.challenges.clone(),
            deadline: self.deadline.clone(),
        }
    }
}

impl<R, D: Dial> std::fmt::Debug for ReplayClient<R, D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReplayClient")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

/// One request to admit and send: what, where, and under which provenance.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Leg<'a> {
    pub(crate) prepared: &'a Prepared,
    pub(crate) destination: &'a Destination,
    pub(crate) provenance: &'a FlowProvenance,
    /// Immutable capture provenance for this already-applied hop.
    pub(crate) clearance: Option<&'a crate::clearance::Applied>,
    /// Live manager and exact application used only at wire emission.
    pub(crate) emission: Option<&'a crate::clearance::EmissionAuthorization>,
    /// [`Send::tags`].
    pub(crate) tags: &'a [String],
    /// [`Send::keep_answer`].
    pub(crate) keep: bool,
    /// [`Send::job`] (bn-wef0: `flows.job`).
    pub(crate) job: Option<JobId>,
    /// [`Send::session`] (bn-wef0).
    pub(crate) session: Option<&'a SessionHook>,
    /// [`Send::resend_if_unknown`] (bn-jo96).
    pub(crate) resend: bool,
    /// bn-ubh3: the race's place for this request: its last byte is held
    /// until every request of the race is staged ([`hold`]).
    pub(crate) hold: Option<&'a hold::HoldSlot>,
    /// bn-sp8v: this request's stream in one exclusive HTTP/2 race.
    pub(crate) h2_race: Option<&'a send::H2RaceSlot>,
    pub(crate) offer: UpstreamOffer,
    /// [`Send::backend`].
    pub(crate) backend: Option<teapot_core::flow::connection::UpstreamBackend>,
    /// [`Send::pinned_addr`].
    pub(crate) pinned_addr: Option<SocketAddr>,
    /// bn-bpe4: [`Send::written`], on the request's own leg only.
    pub(crate) written: Option<&'a WriteClock>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum UpstreamOffer {
    Http1,
    Http2OrHttp1,
}

impl UpstreamOffer {
    const fn allows_http2(self) -> bool {
        matches!(self, Self::Http2OrHttp1)
    }
}

impl From<bool> for UpstreamOffer {
    fn from(http2: bool) -> Self {
        if http2 {
            Self::Http2OrHttp1
        } else {
            Self::Http1
        }
    }
}

impl UpstreamOffer {
    /// bn-inr9: the offer a hop makes. A hop that carries a clearance makes
    /// the ALPN offer the clearance was earned with, whatever the send asked
    /// for: a site that binds the clearance to the `ClientHello` rejects any
    /// other. `exchange` refuses the hop when its send path cannot make it.
    pub(crate) fn for_hop(self, clearance: Option<&crate::clearance::Applied>) -> Self {
        clearance.map_or(self, |applied| Self::from(applied.alpn().offers_h2()))
    }
}

/// A send ready to go: its bytes, and the request records. `Debug` shows
/// lengths only: the bytes may carry a session's cookies and headers.
#[derive(Clone)]
pub(crate) struct Prepared {
    /// The request as given (the flow's `request`).
    given: Request,
    /// The given body, when there is one.
    given_body: Option<Vec<u8>>,
    /// The request as written (the flow's `request_sent`), head only.
    sent: Request,
    /// Every byte to write.
    bytes: Vec<u8>,
    /// Where the body starts in `bytes`.
    head_len: usize,
    /// The method, for reading the response.
    method: Vec<u8>,
    /// Raw bytes (checked with `permit_raw`, never followed).
    raw: bool,
    /// Where the body's own bytes are in `bytes`: not a chunk's framing.
    body: std::ops::Range<usize>,
    /// bn-347dj: the trailers as they are sent, whatever the protocol.
    trailers: teapot_core::flow::Headers,
    /// bn-347dj: the same request as HTTP/1 writes it, chunked, when it has
    /// trailers; HTTP/2 needs no other framing for them.
    chunked: Option<Box<Self>>,
}

impl Prepared {
    /// The request as an HTTP/1 connection writes it.
    pub(crate) fn http1(&self) -> &Self {
        self.chunked.as_deref().unwrap_or(self)
    }

    /// The bytes an HTTP/1 connection writes.
    pub(crate) fn http1_bytes(&self) -> &[u8] {
        &self.http1().bytes
    }

    /// bn-1x3zm: the head an alternate backend checks. A given request's
    /// non-empty trailers are on it: the impersonate backend cannot carry
    /// them, and refuses the request before it dials instead of sending it
    /// without them.
    pub(crate) fn alternate_head(&self) -> std::borrow::Cow<'_, Request> {
        self.given
            .trailers
            .as_ref()
            .filter(|t| !t.is_empty())
            .map_or(std::borrow::Cow::Borrowed(&self.sent), |trailers| {
                let mut head = self.sent.clone();
                head.trailers = Some(trailers.clone());
                std::borrow::Cow::Owned(head)
            })
    }
}

impl std::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prepared")
            .field("bytes", &self.bytes.len())
            .field("head_len", &self.head_len)
            .field("raw", &self.raw)
            .finish_non_exhaustive()
    }
}

/// A send admitted and ready to write ([`ReplayClient::ready`]).
///
/// The session is applied to its first request, the window, the scope and
/// the pass checked, its unit reserved. [`ReplayClient::send_ready`] writes it;
/// dropping it sends nothing and gives the unit back. A caller that must
/// hold several requests until all are ready (M5's race) prepares them all
/// first. Redirect hops are checked when they are reached.
pub struct Ready {
    send: Send,
    /// The request as the caller gave it (redirect hops start from it).
    base: Prepared,
    /// The first request as it will be written.
    prepared: Prepared,
    /// [`Send::tags`] and the session's tags for the first request
    /// (bn-1143: the CSRF edit record).
    tags: Vec<String>,
    clearance: Option<crate::clearance::Applied>,
    emission: Option<crate::clearance::EmissionAuthorization>,
    ticket: Ticket,
    permit: Permit,
    units: Option<Units>,
    /// bn-ubh3: the race's place for this request ([`hold`]).
    hold: Option<hold::HoldSlot>,
    /// bn-sp8v: the race's one-connection HTTP/2 coordinator slot.
    h2_race: Option<send::H2RaceSlot>,
}

impl std::fmt::Debug for Ready {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ready")
            .field("label", &self.send.label)
            .field("destination", &self.send.destination)
            .finish_non_exhaustive()
    }
}

impl Ready {
    /// The send it was admitted for.
    #[must_use]
    pub const fn send(&self) -> &Send {
        &self.send
    }
}

/// bn-ubh3: a send that passed every check except the units.
///
/// ([`ReplayClient::checked`]): the session applied, the stop and the
/// window, the scope and the pass. A race checks all its requests first,
/// then reserves all their units in one draw, then gives each its own.
pub struct Checked {
    send: Send,
    base: Prepared,
    prepared: Prepared,
    tags: Vec<String>,
    clearance: Option<crate::clearance::Applied>,
    emission: Option<crate::clearance::EmissionAuthorization>,
    ticket: Ticket,
    permit: Permit,
}

impl std::fmt::Debug for Checked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Checked")
            .field("label", &self.send.label)
            .field("destination", &self.send.destination)
            .finish_non_exhaustive()
    }
}

impl Checked {
    /// The send it was checked for.
    #[must_use]
    pub const fn send(&self) -> &Send {
        &self.send
    }

    /// Whether the live clearance manager supplied this checked hop's
    /// outgoing identity.
    #[must_use]
    pub const fn clearance_applied(&self) -> bool {
        self.clearance.is_some()
    }

    /// With its one unit (`units` holds at least one) and, for a race, its
    /// place in the rendezvous ([`hold`]).
    #[must_use]
    pub fn ready(self, units: Units, hold: Option<hold::HoldSlot>) -> Ready {
        Ready {
            send: self.send,
            base: self.base,
            prepared: self.prepared,
            tags: self.tags,
            clearance: self.clearance,
            emission: self.emission,
            ticket: self.ticket,
            permit: self.permit,
            units: Some(units),
            hold,
            h2_race: None,
        }
    }

    /// With its unit and one stream slot in an HTTP/2 single-write race.
    #[must_use]
    pub(crate) fn ready_h2(self, units: Units, slot: send::H2RaceSlot) -> Ready {
        Ready {
            send: self.send,
            base: self.base,
            prepared: self.prepared,
            tags: self.tags,
            clearance: self.clearance,
            emission: self.emission,
            ticket: self.ticket,
            permit: self.permit,
            units: Some(units),
            hold: None,
            h2_race: Some(slot),
        }
    }
}

impl<R: Resolve + 'static, D: Dial> ReplayClient<R, D> {
    /// A client from `parts`.
    #[must_use]
    pub fn new(parts: ReplayParts<R, D>) -> Self {
        Self {
            connector: parts.connector,
            gate: parts.gate,
            window: parts.window,
            allocator: parts.allocator,
            capture: parts.capture,
            counters: Arc::default(),
            bus: parts.bus,
            clock: parts.clock,
            settings: parts.settings,
            challenges: crate::challenge::Challenges::bundled(
                teapot_store::config::challenge::ChallengeConfig::default(),
            ),
            deadline: None,
        }
    }

    /// This client classifying with `challenges` (bn-175c: the engine's
    /// shared matcher, so a signature change reaches sends too). A new
    /// client classifies with the bundled signatures.
    #[must_use]
    pub fn with_challenges(mut self, challenges: crate::challenge::Challenges) -> Self {
        self.challenges = challenges;
        self
    }

    /// A copy of this client that waits `wait` for a response head and
    /// between body reads (`requests send --timeout`, bn-2tc). The window
    /// check's `needed` follows, since it is the sum of the times.
    #[must_use]
    pub fn with_response_timeout(&self, wait: Duration) -> Self {
        let mut client = self.clone();
        client.settings.time.head = wait;
        client.settings.time.body_idle = wait;
        client
    }

    /// A copy that stops an exchange as soon as its response body exceeds
    /// `limit`; Doctor uses this instead of merely truncating then draining.
    #[must_use]
    pub fn with_hard_response_cap(&self, limit: u64) -> Self {
        let mut client = self.clone();
        client.settings.capture_cap = client.settings.capture_cap.min(limit);
        client.settings.hard_response_cap = Some(limit);
        client
    }

    /// bn-1r35: a copy that never follows a redirect from `https` to
    /// `http`: such a hop ends the send with
    /// [`Replayed::follow_refused`], and nothing is resolved or sent for it
    /// (`api import URL`).
    #[must_use]
    pub fn with_no_downgrade(&self) -> Self {
        let mut client = self.clone();
        client.settings.refuse_downgrade = true;
        client
    }

    /// The settings.
    #[must_use]
    pub const fn settings(&self) -> &ReplaySettings {
        &self.settings
    }

    /// bn-ubh3: the engine's clock (a race times its release on it).
    #[must_use]
    pub const fn clock(&self) -> &SharedClock {
        &self.clock
    }

    /// Resolves one canonical name with the connector's production resolver
    /// without dialing it. Target diagnostics use this to prove every answer
    /// loopback before pinning one exact address into a send.
    pub(crate) async fn resolve_name(
        &self,
        cx: &Cx,
        name: &str,
    ) -> Result<crate::upstream::resolve::Resolved, crate::upstream::resolve::ResolveError> {
        self.connector.resolve_name(cx, name).await
    }

    /// Whether this client would route an originated request through an
    /// upstream proxy rather than dialing the proved target address itself.
    #[must_use]
    pub(crate) fn has_upstream_proxy(&self) -> bool {
        self.connector.has_upstream_proxy()
    }

    /// The window and stop path it sends under: a caller that sends many
    /// requests as one piece of work reads [`Window::generation`] first and
    /// ends when [`Window::stopped_since`] says a stop came (bn-3adi's
    /// `t.http.send_all`, as [`ReplayClient::send_times`] does).
    #[must_use]
    pub const fn window(&self) -> &Window {
        &self.window
    }

    /// Sends `send` once (module docs), following redirects when asked.
    ///
    /// # Errors
    ///
    /// [`SendError`] when nothing was written: a check refused, or the
    /// connection could not be made. Once a byte is written the result is
    /// a [`Replayed`] whatever happened, with the outcome in its hops.
    pub async fn send(&self, cx: &Cx, send: &Send) -> Result<Replayed, SendError> {
        let prepared = self.prepare(send)?;
        let mut units = None;
        self.one(cx, send, &prepared, &mut units, 1).await
    }

    /// [`Self::send`], cut at the absolute runtime time `deadline` (`doctor
    /// --target`, bn-1968). The head and body-idle times of
    /// [`Self::with_response_timeout`] start again with every byte read, so
    /// a peer that drips a byte at a time never trips them; this is the
    /// bound for such a peer.
    ///
    /// The cut is in band: the send's ticket is interrupted at `deadline`
    /// ([`crate::stop::Ticket::cut_at`]), so whatever waits then (the dial,
    /// the TLS handshake, a write, a read) ends as a stop would end it. The
    /// connection is closed and, once the flow has started, it ends
    /// `interrupted`, tagged `deadline` and `outcome-unknown`, with what was
    /// written. `message` says which deadline it was.
    ///
    /// # Errors
    ///
    /// As [`Self::send`]: before the first byte, a deadline is
    /// [`SendError::Stopped`] with the reason `deadline`; after it, the hop's
    /// outcome is [`Outcome::Unknown`].
    pub async fn send_by(
        &self,
        cx: &Cx,
        deadline: asupersync::types::Time,
        message: &str,
        send: &Send,
    ) -> Result<Replayed, SendError> {
        self.with_deadline(deadline, message).send(cx, send).await
    }

    /// A copy of this client whose every send is cut at the absolute
    /// runtime time `deadline`, in band, as [`Self::send_by`] cuts one
    /// (bn-tte3: a check's timing probe, through
    /// `crate::sessions::SessionSend::with_deadline`). Each ticket it admits
    /// from now on is armed ([`crate::stop::Ticket::cut_at`]); `message`
    /// says which deadline it was.
    #[must_use]
    pub fn with_deadline(&self, deadline: asupersync::types::Time, message: &str) -> Self {
        let mut client = self.clone();
        client.deadline = Some((deadline, message.to_owned()));
        client
    }

    /// bn-tte3: the deadline [`Self::with_deadline`] set, if any.
    #[must_use]
    pub fn deadline(&self) -> Option<asupersync::types::Time> {
        self.deadline.as_ref().map(|(at, _)| *at)
    }

    /// Arms the client's deadline, if any, on a newly admitted ticket.
    fn arm(&self, ticket: &Ticket) {
        if let Some((deadline, message)) = &self.deadline {
            ticket.cut_at(*deadline, message.clone());
        }
    }

    /// The first half of [`Self::send`] (bn-wef0): completeness, the
    /// session applied to the first request, the stop and the window, the
    /// scope and the pass, one unit reserved. Nothing is resolved, dialled
    /// or written; [`Self::send_ready`] does that.
    ///
    /// # Errors
    ///
    /// [`SendError`] when a check refused (nothing spent).
    pub async fn ready(&self, cx: &Cx, send: Send) -> Result<Ready, SendError> {
        let checked = self.checked(send)?;
        let draw = Draw::one();
        // bn-1woy: a job's send draws in the job, so an exhausted ceiling
        // stops that job.
        let draw = checked.send.job.map_or(draw, |job| draw.in_job(job));
        let wanted = self.units_for(cx, &checked.send, &checked.send.destination, draw);
        // bn-tte3: a client with a deadline ([`Self::with_deadline`]) cuts
        // the wait for units at it too, as [`Self::send_by`] does (bn-1968;
        // the allocator's cancellation path). Without one the wait is as
        // it was.
        let units = if self.deadline.is_some() {
            checked
                .ticket
                .cut(cx, wanted)
                .await
                .map_err(|interruption| SendError::Stopped(Box::new(interruption)))??
        } else {
            wanted.await?
        };
        Ok(checked.ready(units, None))
    }

    /// [`Self::ready`] without its last step (bn-ubh3): completeness, the
    /// session applied to the first request, the stop and the window, the
    /// scope and the pass. No unit is reserved; [`Checked::ready`] takes
    /// one the caller reserved. Nothing is resolved, dialled or written.
    ///
    /// # Errors
    ///
    /// [`SendError`] when a check refused (nothing spent).
    pub fn checked(&self, send: Send) -> Result<Checked, SendError> {
        let base = self.prepare(&send)?;
        let (prepared, hop_edits) = self.applied(
            send.session.as_ref(),
            &base,
            &send.destination,
            send.wire_check,
        )?;
        let tags: Vec<String> = send.tags.iter().cloned().chain(hop_edits.tags).collect();
        let provenance = FlowProvenance::originated(send.origin, send.parent);
        let work = Work::new(send.kind, send.label.clone());
        let work = match send.job {
            Some(job) => work.in_job(job),
            None => work,
        };
        let ticket = self.window.admit(work, self.settings.time.needed())?;
        self.arm(&ticket);
        let offer = UpstreamOffer::from(send.http2).for_hop(hop_edits.clearance.as_ref());
        let permit = self.permit(&prepared, &send.destination, &provenance, offer)?;
        Ok(Checked {
            send,
            base,
            prepared,
            tags,
            clearance: hop_edits.clearance,
            emission: hop_edits.emission,
            ticket,
            permit,
        })
    }

    /// The second half of [`Self::send`]: writes a [`Ready`] send and
    /// follows its redirects (each hop checked again, the session applied
    /// again for the hop's own destination).
    ///
    /// # Errors
    ///
    /// As [`Self::send`].
    pub async fn send_ready(&self, cx: &Cx, ready: Ready) -> Result<Replayed, SendError> {
        let Ready {
            send,
            base,
            prepared,
            tags,
            clearance,
            emission,
            ticket,
            permit,
            mut units,
            hold,
            h2_race,
        } = ready;
        let provenance = FlowProvenance::originated(send.origin, send.parent);
        let leg = Leg {
            prepared: &prepared,
            destination: &send.destination,
            provenance: &provenance,
            clearance: clearance.as_ref(),
            emission: emission.as_ref(),
            tags: &tags,
            keep: send.keep_answer,
            job: send.job,
            session: send.session.as_ref(),
            resend: send.resend_if_unknown,
            hold: hold.as_ref(),
            h2_race: h2_race.as_ref(),
            offer: UpstreamOffer::from(send.http2 && hold.is_none() || h2_race.is_some())
                .for_hop(clearance.as_ref()),
            backend: send.backend,
            pinned_addr: send.pinned_addr,
            written: send.written.as_ref(),
        };
        let ticket = Arc::new(ticket);
        let hop = Box::pin(self.exchange(cx, &leg, &ticket, &mut units, &permit)).await?;
        drop(ticket);
        if hold.is_some() || h2_race.is_some() {
            // bn-ubh3: a raced request is never followed: every request of
            // a race is one of the N, and a redirect hop would be one more.
            return Ok(Replayed {
                hops: vec![hop],
                follow_refused: None,
            });
        }
        Ok(self.follow(cx, &send, &base, hop).await)
    }

    /// `prepared` with the session applied for `destination` (bn-wef0):
    /// the bytes are built again from the edited request. Raw bytes and a
    /// send with no session are returned as they are.
    ///
    /// bn-3bhm: with [`WireCheck::PlainGet`] (a read-back), the result, exactly as
    /// it will be written, must be a plain `GET`
    /// ([`crate::scan::readback::is_plain_get`]); this is the one place it
    /// is checked.
    fn applied(
        &self,
        session: Option<&SessionHook>,
        prepared: &Prepared,
        destination: &Destination,
        wire_check: WireCheck,
    ) -> Result<(Prepared, HopEdits), SendError> {
        let applied = self.with_session(session, prepared, destination)?;
        if wire_check == WireCheck::PlainGet {
            let (wire, _) = &applied;
            if wire.raw {
                return Err(SendError::Hook(HookRefusal::new(
                    crate::scan::readback::NOT_PLAIN,
                    "raw bytes are never a read-back; nothing was sent",
                )));
            }
            crate::scan::readback::is_plain_get(&wire.http1().sent, wire.given_body.as_deref())
                .map_err(SendError::Hook)?;
        }
        Ok(applied)
    }

    /// [`Self::applied`] before its read-back check.
    fn with_session(
        &self,
        session: Option<&SessionHook>,
        prepared: &Prepared,
        destination: &Destination,
    ) -> Result<(Prepared, HopEdits), SendError> {
        match session {
            Some(hook) if !prepared.raw => {
                let mut request = prepared.given.clone();
                // bn-1143: the body too (CSRF tokens), and the tags that
                // record the edit on this hop's flow.
                let mut body = prepared.given_body.clone();
                let edits = hook
                    .0
                    .apply_hop(&mut request, &mut body, destination)
                    .map_err(SendError::Hook)?;
                let names = hook.0.credential_fields();
                let now = self.clock.now_utc();
                let prepared = prepare_for(&request, body.as_deref(), &names, now)?;
                Ok((prepared, edits))
            }
            _ => Ok((prepared.clone(), HopEdits::default())),
        }
    }

    /// Waits until every record the store writer has accepted so far is
    /// committed (at most one batch window), so a command that returns the
    /// new flow's ID can be followed at once by `flows show` (bn-2tc). Does
    /// nothing when capture is off. A command calls it after `send` or
    /// `send_times`; `send` does not, because the writer commits on a real
    /// thread and a virtual-time lab scenario would deadlock waiting for it.
    pub async fn committed(&self) {
        for writer in self
            .capture
            .as_ref()
            .map_or_default(CaptureHandle::commit_senders)
        {
            crate::commands::flows::committed_so_far(&writer).await;
        }
    }

    /// bn-3nsj: the batch checks of [`Self::send_times`] for a caller that
    /// sends `times` copies one at a time, each built again (a CSRF refresh
    /// before each, `sessions::history_refresh`): the window checked once for
    /// all of them, and the stop path's generation read now, so a stop that
    /// comes between two copies ends the batch ([`BatchGate::stopped`]).
    ///
    /// # Errors
    ///
    /// [`SendError::Admission`] when the window cannot hold `times` requests.
    pub fn batch_gate(&self, times: u32) -> Result<BatchGate, SendError> {
        if times > 1 {
            self.window
                .check_many(self.settings.time.needed(), times)
                .map_err(|e| SendError::Admission(e.into()))?;
        }
        Ok(BatchGate {
            generation: self.window.generation(),
            window: self.window.clone(),
        })
    }

    /// Sends `send` `times` times, one after another (`--times N`): the
    /// window is checked once for all of them, then each send is checked
    /// alone; all `times` units are reserved before the first dial. A stop
    /// ends the run: one that cuts a request is that request's outcome, one
    /// that comes between two requests is in [`Batch::ended_by`].
    ///
    /// # Errors
    ///
    /// [`SendError`] when the first send wrote nothing. A refusal of a
    /// later one ends the run and is in [`Batch::ended_by`].
    pub async fn send_times(&self, cx: &Cx, send: &Send, times: u32) -> Result<Batch, SendError> {
        let times = times.max(1);
        let prepared = self.prepare(send)?;
        if times > 1 {
            self.window
                .check_many(self.settings.time.needed(), times)
                .map_err(|e| SendError::Admission(e.into()))?;
        }
        let mut units = None;
        let mut batch = Batch::default();
        // bn-3e5: the batch is one piece of work. An operator stop latches
        // nothing, so without this the requests after one it cut (or after
        // a stop between two of them) would be admitted and sent.
        let generation = self.window.generation();
        for i in 0..times {
            if i > 0
                && let Some(stopped) = self.window.stopped_since(generation)
            {
                batch.ended_by = Some(SendError::Stopped(Box::new(stopped)));
                break;
            }
            match self.one(cx, send, &prepared, &mut units, times).await {
                Ok(replayed) => {
                    let cut = replayed
                        .hops
                        .iter()
                        .any(|h| matches!(h.outcome, Outcome::Stopped { .. }));
                    batch.sent.push(replayed);
                    if cut {
                        break;
                    }
                }
                Err(error) if i == 0 => return Err(error),
                Err(error) => {
                    batch.ended_by = Some(error);
                    break;
                }
            }
        }
        Ok(batch)
    }

    /// Completeness, then the bytes to write (module docs, step 1).
    fn prepare(&self, send: &Send) -> Result<Prepared, SendError> {
        if let Some(completeness) = send.source_body
            && completeness != Completeness::Complete
        {
            return Err(SendError::BodyIncomplete(completeness));
        }
        let now = self.clock.now_utc();
        match &send.message {
            Message::Raw(bytes) => {
                let record = raw::record_of(bytes, now);
                Ok(Prepared {
                    method: raw::method_of(&record),
                    given: record.request.clone(),
                    given_body: (bytes.len() > record.head_len)
                        .then(|| bytes[record.head_len..].to_vec()),
                    sent: record.request,
                    bytes: bytes.clone(),
                    head_len: record.head_len,
                    raw: true,
                    body: record.head_len.min(bytes.len())..bytes.len(),
                    trailers: teapot_core::flow::Headers::new(),
                    chunked: None,
                })
            }
            Message::Request { request, body } => {
                if let Some(source) = &request.body {
                    source
                        .require_complete()
                        .map_err(|e| SendError::BodyIncomplete(e.completeness))?;
                }
                prepare_request(request, body.as_deref(), now)
            }
        }
    }

    /// The request-level check (module docs, step 3).
    fn permit(
        &self,
        prepared: &Prepared,
        destination: &Destination,
        provenance: &FlowProvenance,
        offer: UpstreamOffer,
    ) -> Result<Permit, SendError> {
        let facts = ConnectionFacts::default();
        let permit = if prepared.raw {
            self.gate.permit_raw(&prepared.bytes, destination, &facts)
        } else {
            let query = GateQuery {
                request: &prepared.given,
                destination,
                provenance,
                facts: &facts,
            };
            if offer.allows_http2() && destination.scheme == teapot_core::flow::Scheme::Https {
                let headers =
                    crate::h2::upstream::request_headers(&prepared.sent, destination.scheme)
                        .map_err(|reason| SendError::Unsendable(reason.to_owned()))?;
                self.gate
                    .permit_checked_for_wire(&query, Some(headers.authority().as_bytes()))
            } else if destination.scheme == teapot_core::flow::Scheme::Https {
                self.gate.permit_checked(&query)
            } else {
                self.gate.permit_for(&query)
            }
        };
        permit.map_err(SendError::gate)
    }

    /// Admits one request (module docs, steps 2 to 4): the ticket, the
    /// permit, and `units` reserved (`reserve` of them) when none are left.
    async fn admit(
        &self,
        cx: &Cx,
        send: &Send,
        leg: &Leg<'_>,
        units: &mut Option<Units>,
        reserve: u32,
    ) -> Result<(Arc<Ticket>, Permit), SendError> {
        let work = Work::new(send.kind, send.label.clone());
        let work = match send.job {
            Some(job) => work.in_job(job),
            None => work,
        };
        let ticket = self.window.admit(work, self.settings.time.needed())?;
        self.arm(&ticket);
        let permit = self.permit(leg.prepared, leg.destination, leg.provenance, leg.offer)?;
        if units.as_ref().is_none_or(|u| u.left() == 0) {
            let draw = Draw::units(u64::from(reserve));
            // bn-1woy: a job's send draws in the job, so an exhausted
            // ceiling stops that job.
            let draw = send.job.map_or(draw, |job| draw.in_job(job));
            // bn-1968: the wait for units (a block spend, a dedicated debit
            // and its charge log) is cut by the ticket like every later
            // wait, so a send's deadline bounds it too. Dropping it there is
            // the allocator's cancellation path: a block granted later goes
            // back in hand, and a dedicated ordinal is never reused. Nothing
            // was resolved, dialled or written.
            let wanted = self.units_for(cx, send, leg.destination, draw);
            *units = Some(
                ticket
                    .cut(cx, wanted)
                    .await
                    .map_err(|interruption| SendError::Stopped(Box::new(interruption)))??,
            );
        }
        Ok((Arc::new(ticket), permit))
    }

    /// Step 4's units for one request of `send` to `destination`: `draw`
    /// from the shared block, or one dedicated debit (bn-6e58).
    async fn units_for(
        &self,
        cx: &Cx,
        send: &Send,
        destination: &Destination,
        draw: Draw,
    ) -> Result<Units, AllocError> {
        match &send.units {
            UnitSource::Shared => self.allocator.reserve(cx, draw).await,
            UnitSource::Dedicated(units) => self.allocator.dedicated(cx, units, destination).await,
            UnitSource::Reserved(units) => match units.take(draw.units) {
                Err(_) if units.falls_back_to_shared() => self.allocator.reserve(cx, draw).await,
                taken => taken,
            },
        }
    }

    /// Admits and sends one request.
    async fn leg(
        &self,
        cx: &Cx,
        send: &Send,
        leg: &Leg<'_>,
        units: &mut Option<Units>,
        reserve: u32,
    ) -> Result<Hop, SendError> {
        // bn-wef0: the session goes on before any check, so the scope and
        // the pass judge the request as it will be written.
        let (applied, hop_edits) =
            self.applied(leg.session, leg.prepared, leg.destination, send.wire_check)?;
        let tags: Vec<String> = leg.tags.iter().cloned().chain(hop_edits.tags).collect();
        let leg = Leg {
            prepared: &applied,
            tags: &tags,
            clearance: hop_edits.clearance.as_ref(),
            emission: hop_edits.emission.as_ref(),
            offer: leg.offer.for_hop(hop_edits.clearance.as_ref()),
            ..*leg
        };
        let (ticket, permit) = self.admit(cx, send, &leg, units, reserve).await?;
        // Boxed: the exchange holds its buffers and the codec state across
        // awaits, too large to inline into every caller's future.
        Box::pin(self.exchange(cx, &leg, &ticket, units, &permit)).await
    }

    /// One send and the redirects it follows.
    async fn one(
        &self,
        cx: &Cx,
        send: &Send,
        prepared: &Prepared,
        units: &mut Option<Units>,
        reserve: u32,
    ) -> Result<Replayed, SendError> {
        let provenance = FlowProvenance::originated(send.origin, send.parent);
        let first = Leg {
            prepared,
            destination: &send.destination,
            provenance: &provenance,
            clearance: None,
            emission: None,
            tags: &send.tags,
            keep: send.keep_answer,
            job: send.job,
            session: send.session.as_ref(),
            resend: send.resend_if_unknown,
            hold: None,
            h2_race: None,
            offer: UpstreamOffer::from(send.http2),
            backend: send.backend,
            pinned_addr: send.pinned_addr,
            written: send.written.as_ref(),
        };
        let hop = self.leg(cx, send, &first, units, reserve).await?;
        Ok(self.follow(cx, send, prepared, hop).await)
    }

    /// The redirects `hop` leads to, followed as [`Send::follow`] asks
    /// (module docs, "Redirects"); `prepared` is the request as given.
    async fn follow(&self, cx: &Cx, send: &Send, prepared: &Prepared, hop: Hop) -> Replayed {
        let mut replayed = Replayed {
            hops: vec![hop],
            follow_refused: None,
        };
        if prepared.raw {
            return replayed;
        }
        let mut current = prepared.clone();
        let mut destination = send.destination.clone();
        for _ in 0..send.follow.min(MAX_FOLLOW) {
            let Some(last) = replayed.hops.last() else {
                break;
            };
            let Some(next) = send::redirect(last, &current, &destination, self.clock.now_utc())
            else {
                break;
            };
            let next = match next {
                Ok(next) => next,
                Err(error) => {
                    replayed.follow_refused = Some(error);
                    break;
                }
            };
            if self.settings.refuse_downgrade
                && destination.scheme == teapot_core::flow::Scheme::Https
                && next.destination.scheme == teapot_core::flow::Scheme::Http
            {
                replayed.follow_refused = Some(SendError::Unsendable(
                    "the redirect goes from https to http, which this send does not follow"
                        .to_owned(),
                ));
                break;
            }
            let parent = last.flow.or(send.parent);
            let provenance = FlowProvenance::originated(send.origin, parent);
            let leg = Leg {
                prepared: &next.prepared,
                destination: &next.destination,
                provenance: &provenance,
                clearance: None,
                emission: None,
                tags: &send.tags,
                keep: send.keep_answer,
                job: send.job,
                session: send.session.as_ref(),
                resend: send.resend_if_unknown,
                hold: None,
                h2_race: None,
                offer: UpstreamOffer::from(send.http2),
                backend: send.backend,
                // A diagnostic never follows redirects; do not let a future
                // caller carry an address pin to another destination.
                pinned_addr: None,
                // bn-bpe4: a redirect hop is another request.
                written: None,
            };
            let hop = self.leg(cx, send, &leg, &mut None, 1).await;
            match hop {
                Ok(hop) => replayed.hops.push(hop),
                Err(error) => {
                    replayed.follow_refused = Some(error);
                    break;
                }
            }
            current = next.prepared;
            destination = next.destination;
        }
        replayed
    }
}

/// What the engine's start-up step hands [`start`].
pub struct EngineStart<'a> {
    /// The gate.
    pub gate: &'a Gate,
    /// The window and the stop path.
    pub window: &'a Window,
    /// The request allocator.
    pub allocator: &'a Allocator,
    /// The store.
    pub capture: &'a CaptureHandle,
    /// The event bus.
    pub bus: &'a EventBus,
    /// The engine's clock.
    pub clock: &'a SharedClock,
    /// The engine's resolver (`[hosts]` pins first).
    pub resolver: &'a Arc<ProductionResolver>,
    /// teapot's own listening addresses, live and shared with the proxy's
    /// connector (bn-3uzz): the loop guard refuses sends to any of them,
    /// including one that joins after start-up (the browser's).
    pub listeners: &'a crate::relay::loop_guard::OwnListeners,
    /// Section `proxy`.
    pub proxy: &'a teapot_store::config::proxy::ProxySettings,
    /// Under playpen or `--enforce`: sandbox refusals are `egress-blocked`.
    pub enforced: bool,
    /// `proxy start --insecure`.
    pub insecure: bool,
    /// bn-24i0: the upstream proxy (upstream mode), the same hop as the
    /// relay's, so every request teapot originates goes through it.
    pub upstream: Option<&'a crate::upstream::proxy::UpstreamProxy>,
    /// Per-host transport choices shared with the relay.
    pub backends: &'a Arc<crate::upstream::backend::BackendChoice>,
    /// Engine-lifetime browser-profile backend, when compiled in.
    #[cfg(feature = "impersonate")]
    pub impersonate: &'a Arc<crate::upstream::impersonate::ImpersonateBackend>,
    /// Immutable demo-only egress boundary copied into this connector.
    pub demo_egress: crate::demo_containment::DemoEgressPolicy,
}

/// The engine's start-up step (`engine.rs`): the engine's replay client.
///
/// It checks with the engine's gate, window and allocator, records to its
/// store, and connects through its own connector (the loop guard and the
/// gate in front, upstream TLS with the system roots, the `[proxy]` connect
/// timeout). Opt-in HTTP/2 streams share a native connection pool, with
/// fresh pass and scope checks immediately before each stream opens.
#[must_use]
pub fn start(parts: &EngineStart<'_>) -> EngineReplay {
    use crate::dispatch::ConnSettings;
    use crate::relay::http1::RelayParts;
    use crate::tls::client_config::{TrustSettings, UpstreamTls};
    use crate::upstream::connector::ConnectorSettings;

    let tls = match UpstreamTls::new(parts.clock.clone(), &TrustSettings::system()) {
        Ok(tls) => Some(tls),
        Err(e) => {
            tracing::warn!(error = %e, "no upstream TLS for replays: https targets are refused");
            None
        }
    };
    let proxy = parts.proxy;
    let connector = RelayParts {
        tls,
        connector: ConnectorSettings {
            enforced: parts.enforced,
            demo_egress: parts.demo_egress,
            ..ConnectorSettings::default()
        },
        insecure: if parts.insecure {
            crate::tls::verify::InsecurePolicy::everywhere()
        } else {
            crate::tls::verify::InsecurePolicy::strict()
        },
        shared: Some(parts.listeners.clone()),
        upstream: parts.upstream.cloned(),
        backends: Arc::clone(parts.backends),
        #[cfg(feature = "impersonate")]
        impersonate: Some(Arc::clone(parts.impersonate)),
        ..RelayParts::new(Arc::new(parts.gate.clone()), Vec::new())
    }
    .connector(
        parts.clock,
        parts.resolver,
        &Arc::new(TcpDialer),
        &ConnSettings {
            upstream_timeout: proxy.upstream_connect_timeout,
            ..ConnSettings::new(proxy.header_timeout, proxy.idle_timeout)
        },
    )
    .with_h2_limits(crate::h2::driver::Limits::from_proxy(proxy));
    ReplayClient::new(ReplayParts {
        connector: Arc::new(connector),
        gate: parts.gate.clone(),
        window: parts.window.clone(),
        allocator: parts.allocator.clone(),
        capture: Some(parts.capture.clone()),
        bus: parts.bus.clone(),
        clock: parts.clock.clone(),
        settings: ReplaySettings {
            piece: proxy.stream_piece.max(1),
            ..ReplaySettings::new(parts.window.per_request())
        },
    })
}

/// The bytes of a request written by the serializer, and its records.
pub(crate) fn prepare_request(
    request: &Request,
    body: Option<&[u8]>,
    now: time::OffsetDateTime,
) -> Result<Prepared, SendError> {
    prepare_for(request, body, &[], now)
}

/// [`prepare_request`], where sessions send the header names `session`.
fn prepare_for(
    request: &Request,
    body: Option<&[u8]>,
    session: &[String],
    now: time::OffsetDateTime,
) -> Result<Prepared, SendError> {
    let mut prepared = prepare_framed(request, body, None, now)?;
    if let Some(trailers) = &request.trailers {
        prepared.trailers =
            teapot_core::http2_translate::request_trailers(&[&request.headers], trailers, session)
                .map_err(|reason| SendError::Unsendable(reason.to_owned()))?;
    }
    if !prepared.trailers.is_empty() {
        let chunked = prepare_framed(request, body, Some(&prepared.trailers), now)?;
        prepared.chunked = Some(Box::new(chunked));
    }
    Ok(prepared)
}

/// [`prepare_request`] with `Content-Length` framing, or chunked with
/// `trailers`.
fn prepare_framed(
    request: &Request,
    body: Option<&[u8]>,
    trailers: Option<&teapot_core::flow::Headers>,
    now: time::OffsetDateTime,
) -> Result<Prepared, SendError> {
    let message = WireMessage::of_request(request).map_err(|e| SendError::unsendable(&e))?;
    let mut bytes = Vec::new();
    let data = body.unwrap_or_default();
    let framing = match (body, trailers) {
        (_, Some(_)) => OutFraming::Chunked,
        (Some(data), None) => OutFraming::Length(data.len() as u64),
        (None, None) => OutFraming::NoBody {
            advertised_length: None,
        },
    };
    let forwarding = Forwarding {
        next_hop: NextHop::Origin,
        persistence: Persistence::KeepAlive,
        framing,
    };
    let written =
        write_head(&message, &forwarding, &mut bytes).map_err(|e| SendError::unsendable(&e))?;
    let head_len = bytes.len();
    let mut writer = BodyWriter::new(framing);
    writer
        .write(data, &mut bytes)
        .map_err(|e| SendError::Unsendable(e.to_string()))?;
    // A chunk's data ends before its CRLF.
    let crlf = if trailers.is_some() && !data.is_empty() {
        2
    } else {
        0
    };
    let body_end = bytes.len() - crlf;
    writer
        .finish(trailers, &mut bytes)
        .map_err(|e| SendError::Unsendable(e.to_string()))?;
    let line = request.line.as_ref().map(|line| RequestLine {
        method: line.method.clone(),
        target: written
            .target
            .clone()
            .map_or_else(|| line.target.clone(), teapot_core::flow::WireBytes),
        version: line.version.clone(),
    });
    let method = line
        .as_ref()
        .map_or_else(|| b"GET".to_vec(), |l| l.method.0.clone());
    let sent = Request {
        line,
        headers: written.headers,
        body: None,
        trailers: trailers.cloned(),
        raw_head: teapot_core::flow::WireBytes(bytes[..head_len].to_vec()),
        anomalies: Vec::new(),
        timing: teapot_core::flow::Timing {
            start: now,
            headers_done: Some(now),
            body_done: Some(now),
        },
    };
    let mut given = request.clone();
    given.body = None;
    Ok(Prepared {
        given,
        given_body: body.map(<[u8]>::to_vec),
        sent,
        bytes,
        head_len,
        method,
        raw: false,
        body: body_end - data.len()..body_end,
        trailers: teapot_core::flow::Headers::new(),
        chunked: None,
    })
}

#[cfg(test)]
mod source_guard_tests;
