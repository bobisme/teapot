//! Native HTTP/2 transport. One task owns the protocol state and the socket.
//! Stream consumers exchange bounded messages with that owner.

use std::collections::{BTreeMap, VecDeque};
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use asupersync::bytes::{Bytes, BytesMut};
use asupersync::channel::{mpsc, oneshot};
use asupersync::http::h2::{ErrorCode, Header};
use asupersync::io::{AsyncRead, AsyncWrite};
use asupersync::runtime::yield_now;
use asupersync::sync::Notify;
use asupersync::types::Time;
use teapot_core::codec::{body::End, event::Event as CodecEvent, framing::Framing, head::Head};
use teapot_core::flow::Headers;

use super::driver::{
    AllowAll, ConnectionEnd, DeadlineKind, Driver, DriverError, Event, Evidence, FRAME, Limits,
    RecordError, Recorder, StreamEnd,
};
use super::raw::{Direction, RawFrame};
use super::upstream_response::Validator;
use crate::allocator::{AllocError, Units};
use crate::clock::SharedClock;
use crate::gate::decide::Permit;
use crate::gate::lease::{Lease, Revoked};
use crate::stop::{Interruption, Ticket};
use crate::stream::ClientGone;
use crate::upstream::gate_hook::{Admission, Admit, Candidate, CandidateSource};
use crate::upstream::pool::PoolKey;

const QUEUE_CAPACITY: usize = 128;
const MAX_QUEUED_EVENTS: usize = 16;
const SEND_CHUNK: usize = 16 * 1024;
/// The most DATA one [`ResponseEvent::Data`] carries.
const RECEIVE_PIECE: usize = 64 * 1024;
/// How long a response waits for DATA that the connection's memory bound keeps
/// from it, before the largest unread response gives way ([`Owner::relieve`]).
/// Well below the 60 s after which readers and writers give up by default.
const STARVED: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const RACE_READY_MAX_FRAMES: u64 = 4_096;
const RACE_READY_MAX_BYTES: u64 = 16 * 1024 * 1024;
const RACE_READY_TIMEOUT: Duration = Duration::from_secs(1);
/// Why a staged race ends when its early responses fill the bound (bn-2f35r).
const RACE_FILLED: &str = "the responses that came before the race was released filled the \
     memory teapot gives one connection, and the server did not go on; a smaller \
     proxy.h2-initial-window-bytes avoids that";
/// Added to the reason when the PING had no answer while the bound was full.
const RACE_FILLED_THEN: &str = "; at that time the responses that came before the release \
     filled the memory teapot gives one connection, which a smaller \
     proxy.h2-initial-window-bytes avoids";

#[derive(Debug, thiserror::Error)]
pub(crate) enum Failure {
    #[error("HTTP/2 connection closed before the stream opened")]
    Unopened,
    #[error("HTTP/2 stream open timed out")]
    OpenTimeout,
    #[error("HTTP/2 stream open was cancelled")]
    OpenCancelled,
    #[error("{}", .0.message())]
    Revoked(Box<Revoked>),
    #[error("the client disconnected during HTTP/2 stream open ({0:?})")]
    ClientGone(ClientGone),
    #[error("HTTP/2 stream admission refused ({code}); {message}")]
    Refused { code: String, message: String },
    /// bn-1wv04: the gate's request-level check, made again when the stream
    /// opens, refused it.
    #[error("{}", .0.line())]
    Gate(Box<crate::gate::Refusal>),
    #[error(transparent)]
    Budget(#[from] AllocError),
    #[error("HTTP/2 stream stopped ({0:?})")]
    Stopped(Box<Interruption>),
    #[error(
        "HTTP/2 peer did not process stream {stream_id} (GOAWAY last stream {last_stream_id}, {code})"
    )]
    Unprocessed {
        stream_id: u32,
        last_stream_id: u32,
        code: ErrorCode,
    },
    #[error("HTTP/2 outcome unknown: {0}")]
    Unknown(String),
    #[error("HTTP/2 race owner ended before returning its terminal disposition")]
    OwnerResultLost,
    #[error("HTTP/2 race withheld before release: {0}")]
    Withheld(String),
    #[error("{0}")]
    Invalid(&'static str),
    /// bn-2f35r: this response gave way to others of its connection
    /// ([`Owner::relieve`]). Not the server's doing.
    #[error(
        "teapot ended this response: its client read too slowly, and its unread bytes kept other requests on the same connection to the server waiting for {} s",
        STARVED.as_secs()
    )]
    SlowClient,
    /// bn-1j3ob: teapot's limit, not an error of the server.
    #[error(
        "the response had more header bytes than teapot takes over HTTP/2: {bytes}, and the limit is {limit} (each field counts 32 more than its name and value)"
    )]
    HeadersTooLarge { bytes: usize, limit: u32 },
    /// bn-23vf: the browser's sandbox gate refused the connection's I/O
    /// (`crate::browser::gate`; the driver's [`Driver::gate_cut`]).
    #[error(
        "the browser's sandbox gate closed the HTTP/2 connection ({})",
        crate::browser::gate::SANDBOX_UNVERIFIED
    )]
    SandboxGate,
}

fn invalid_output(error: &DriverError) -> Failure {
    Failure::Refused {
        code: "invalid-http2-head".to_owned(),
        message: error.to_string(),
    }
}

pub(crate) struct Request {
    pub headers: RequestFields,
    pub body: Bytes,
    pub trailers: Headers,
    pub streaming: bool,
}

pub(crate) struct RequestFields {
    pseudo: Vec<Header>,
    regular: Headers,
}

impl RequestFields {
    pub fn authority(&self) -> &str {
        &self.pseudo[2].value
    }

    pub(crate) fn path(&self) -> &str {
        &self.pseudo[3].value
    }

    pub fn new(
        fields: teapot_core::http2_translate::RequestFields,
        scheme: teapot_core::flow::Scheme,
    ) -> Self {
        Self {
            pseudo: vec![
                Header::new(":method", fields.method),
                Header::new(":scheme", scheme.as_str()),
                Header::new(":authority", fields.authority),
                Header::new(":path", fields.path),
            ],
            regular: fields.regular,
        }
    }

    // The flow's semantic request headers include the authority as Host.
    pub fn capture_headers(&self) -> Headers {
        let mut headers = Headers::with_capacity(self.regular.len() + 1);
        headers.push("host", self.authority());
        for field in &self.regular {
            headers.push(field.name(), field.value());
        }
        headers
    }
}

/// Converts a prepared origin-form request into the exact outgoing H2 fields.
pub(crate) fn request_headers(
    request: &teapot_core::flow::Request,
    scheme: teapot_core::flow::Scheme,
) -> Result<RequestFields, &'static str> {
    let line = request.line.as_ref().ok_or("missing request line")?;
    let fields = teapot_core::http2_translate::prepared_request(line, &request.headers)?;
    Ok(RequestFields::new(fields, scheme))
}

pub(crate) fn request_trailers(headers: &Headers) -> Result<Headers, &'static str> {
    teapot_core::http2_translate::http1_fields(headers, true)
}

type GateRecheck = Box<dyn FnOnce(&str) -> Result<Permit, crate::gate::Refusal> + Send>;

pub(crate) struct StreamAdmission {
    pub permit: Permit,
    pub ticket: Option<Arc<Ticket>>,
    pub unit: Option<Units>,
    pub charge_required: bool,
    pub recheck: Option<GateRecheck>,
    /// Exact clearance authorization, revalidated by the wire owner before
    /// credential-bearing frames and held through their final write.
    pub clearance: Option<crate::clearance::EmissionAuthorization>,
}

impl StreamAdmission {
    /// Consume the live request-level gate check without consuming the held
    /// unit. Exclusive races run this for every member before their sole
    /// dial; ordinary streams run it immediately before connection-level
    /// authorization.
    pub(crate) fn preflight(&mut self, request: &Request) -> Result<(), Failure> {
        check_stop(self.ticket.as_deref())?;
        let authority = request.headers.authority();
        if !self.permit.covers_h2_authority(authority.as_bytes()) {
            return Err(Failure::Refused {
                code: "authority-not-checked".to_owned(),
                message: "the emitted :authority must be included in the stream permit".to_owned(),
            });
        }
        if let Some(recheck) = self.recheck.take() {
            let permit = recheck(authority).map_err(|r| Failure::Gate(Box::new(r)))?;
            if !permit.covers_h2_authority(authority.as_bytes()) {
                return Err(Failure::Refused {
                    code: "authority-not-checked".to_owned(),
                    message: "the refreshed stream permit does not cover the emitted :authority"
                        .to_owned(),
                });
            }
            self.permit = permit;
        }
        if self.charge_required && self.unit.as_ref().is_none_or(|unit| unit.left() != 1) {
            return Err(AllocError::Exhausted.into());
        }
        Ok(())
    }
}

/// Everything needed to check the actual outgoing stream against the current
/// pass and its stop generation. Constructed by the checked connector.
pub(crate) enum ConnectionAdmission {
    /// Ordinary multiplexed streams re-admit the selected live connection.
    Live {
        admit: Arc<dyn Admit>,
        source: CandidateSource,
        proxy_source: Option<CandidateSource>,
    },
    /// An exclusive race admitted every member against every candidate and
    /// proxy hop before its sole dial. Its selected key is one of that exact
    /// pre-dial set, so no later gate decision may introduce a dial-first
    /// refusal.
    Prepared,
}

pub(crate) struct Authorization {
    pub key: PoolKey,
    pub connection: ConnectionAdmission,
    pub stream: StreamAdmission,
}

impl Authorization {
    fn prepare(mut self, request: &Request) -> Result<PreparedAuthorization, Failure> {
        self.stream.preflight(request)?;
        let StreamAdmission {
            permit,
            ticket,
            unit,
            charge_required,
            recheck: _,
            clearance,
        } = self.stream;
        check_stop(ticket.as_deref())?;
        let authority = request.headers.authority();
        if self.key.h2_authority.as_deref() != Some(authority)
            || !permit.covers_h2_authority(authority.as_bytes())
        {
            return Err(Failure::Refused {
                code: "authority-not-checked".to_owned(),
                message: "the emitted :authority must be included in the stream permit".to_owned(),
            });
        }
        if let ConnectionAdmission::Live {
            admit,
            source,
            proxy_source,
        } = self.connection
        {
            let name = match &self.key.host {
                teapot_core::names::canonical::WireHost::Name(name) => Some(name),
                _ => None,
            };
            match admit.admit(&Candidate {
                addr: self.key.addr,
                name,
                source,
                request: Some(&permit),
            }) {
                Admission::Allow { destination } if destination == self.key.destination => {}
                Admission::Allow { .. } => {
                    return Err(Failure::Refused {
                        code: "destination-changed".to_owned(),
                        message: "the connection was admitted under a different pass destination"
                            .to_owned(),
                    });
                }
                Admission::Refuse { code, message } => {
                    return Err(Failure::Refused { code, message });
                }
            }
            if let (Some(hop), Some(source)) = (&self.key.proxy, proxy_source)
                && let Admission::Refuse { code, message } = admit.admit(&Candidate {
                    addr: hop.addr,
                    name: hop.name.as_ref(),
                    source,
                    request: None,
                })
            {
                return Err(Failure::Refused { code, message });
            }
        }
        // bn-inr9: the offer of this connection's hello, from its key.
        let wire = self
            .key
            .alpn_offer(teapot_core::flow::connection::UpstreamBackend::Native);
        let clearance = clearance
            .map(|authorization| authorization.acquire(wire))
            .transpose()
            .map_err(|error| Failure::Refused {
                code: error.code().to_owned(),
                message: error.to_string(),
            })?;
        debug_assert!(!charge_required || unit.as_ref().is_some_and(|unit| unit.left() == 1));
        Ok(PreparedAuthorization {
            permit,
            ticket,
            unit,
            clearance,
        })
    }
}

struct PreparedAuthorization {
    permit: Permit,
    ticket: Option<Arc<Ticket>>,
    unit: Option<Units>,
    clearance: Option<crate::clearance::EmissionLease>,
}

impl PreparedAuthorization {
    fn recheck_scope(&self) -> Result<(), Failure> {
        self.permit
            .recheck_scope()
            .map_err(|refusal| Failure::Gate(Box::new(refusal)))
    }
}

fn check_stop(ticket: Option<&Ticket>) -> Result<(), Failure> {
    if let Some(ticket) = ticket {
        ticket
            .check()
            .map_err(|stop| Failure::Stopped(Box::new(stop)))?;
    }
    Ok(())
}

fn owner_terminated(reason: &str) -> DriverError {
    DriverError::Terminated {
        outcome: ConnectionEnd::Interrupted {
            reason: reason.to_owned(),
        },
    }
}

#[derive(Debug)]
pub(crate) enum ResponseEvent {
    Interim(Box<Head>),
    Head(Box<Head>, Framing),
    Data(BytesMut),
    End(Result<Box<End>, Failure>),
}

impl ResponseEvent {
    /// The memory that its header section takes.
    fn section(&self) -> usize {
        match self {
            Self::Interim(head) | Self::Head(head, _) => head_size(head),
            Self::End(Ok(end)) => {
                let trailers = end.trailers.as_ref();
                trailers.map_or(0, |trailers| fields_size(&trailers.headers))
            }
            Self::Data(_) | Self::End(Err(_)) => 0,
        }
    }

    pub fn enqueue(self, events: &mut VecDeque<CodecEvent>) -> Result<(), Failure> {
        match self {
            Self::Interim(head) => events.extend([
                CodecEvent::Head(head),
                CodecEvent::Framing(Framing::Empty),
                CodecEvent::End(Box::default()),
            ]),
            Self::Head(head, framing) => {
                events.extend([CodecEvent::Head(head), CodecEvent::Framing(framing)]);
            }
            Self::Data(data) => events.push_back(CodecEvent::BodyChunk(data.to_vec())),
            Self::End(end) => events.push_back(CodecEvent::End(end?)),
        }
        Ok(())
    }
}

/// Most memory for the informational responses of one connection that wait for
/// their consumers (bn-2fg17). They have no flow control, so past it a new one
/// is dropped, as a proxy may (RFC 9110 section 15.2).
const INTERIM_BOUND: usize = 1024 * 1024;
/// Most memory for all header sections of one connection that wait, final heads
/// and trailers with them. Those cannot be dropped: past it the response ends.
const SECTION_BOUND: usize = 16 * 1024 * 1024;
/// What a header field takes beside its bytes: two vectors, with what the
/// allocator adds, in a list that grows by doubling.
const FIELD: usize = 128;

fn fields_size(fields: &Headers) -> usize {
    fields
        .into_iter()
        .map(|field| field.name().len() + field.value().len() + FIELD)
        .sum()
}

/// The memory that a response head takes: its fields, and its frames as they came.
pub(crate) fn head_size(head: &Head) -> usize {
    head.raw.len() + fields_size(&head.headers)
}

/// One response on its way from the owner to its consumer.
#[derive(Default)]
struct Inbox {
    events: Mutex<VecDeque<ResponseEvent>>,
    closed: AtomicBool,
    /// Bytes the consumer took and the owner has not credited to the stream
    /// yet. Not only when it is done with them: with a window of one piece the
    /// server would wait for the client at each piece. The connection's bound
    /// counts them until then (`held`).
    credit: AtomicUsize,
    /// Bytes in `events` and in the piece the consumer works on. Changed only
    /// with `events` locked.
    held: AtomicUsize,
    /// The DATA of the last event, which the consumer still works on.
    taken: AtomicUsize,
    memory: Memory,
    /// The consumer asked for an event and there was none; true only while it
    /// waits for one ([`Waits`]).
    waiting: AtomicBool,
    /// An informational response was dropped.
    interim_dropped: AtomicBool,
    /// Whether the bound keeps, or kept, DATA from the waiting consumer; until
    /// DATA comes. [`NOT_STARVED`], [`STARVED_NOW`], or when it ended. Only the
    /// owner writes it.
    starved: AtomicU64,
    /// When the consumer last finished a piece, or the stream was asked for.
    read_at: AtomicU64,
    /// The owner ended it early ([`Owner::relieve`]).
    cut: AtomicBool,
    cut_signal: Notify,
}

/// Values of [`Inbox::starved`]; any other is a time in nanoseconds.
const NOT_STARVED: u64 = 0;
const STARVED_NOW: u64 = u64::MAX;

/// A consumer that waits. If its read is given up it no longer does: nothing is let
/// past the bounds for it, and it is not starved.
struct Waits<'a>(&'a AtomicBool);

impl Drop for Waits<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// The memory state that one connection's streams share (bn-2f35r).
#[derive(Clone, Default)]
struct Memory {
    /// Received bytes that the consumers have not finished with: the sum of
    /// `held` over the inboxes. The driver's bound reads it.
    stored: Arc<AtomicUsize>,
    /// The header sections in `events` of the inboxes ([`ResponseEvent::section`]).
    /// Changed only with those locked.
    sections: Arc<AtomicUsize>,
    /// The bound holds back credit that the peer needs. A consumer that begins
    /// to wait then wakes the owner, which times the wait.
    short: Arc<AtomicBool>,
}

impl Inbox {
    fn new(memory: &Memory, now: Time) -> Arc<Self> {
        Arc::new(Self {
            memory: memory.clone(),
            read_at: AtomicU64::new(now.as_nanos()),
            ..Self::default()
        })
    }

    /// Bytes that wait in `events`: what ending this response frees at once.
    fn unread(&self) -> usize {
        Self::unread_in(&self.lock())
    }

    fn unread_in(events: &VecDeque<ResponseEvent>) -> usize {
        events
            .iter()
            .map(|event| match event {
                ResponseEvent::Data(data) => data.len(),
                _ => 0,
            })
            .sum()
    }

    /// Drops what the consumer has not read; it gets `failure` instead.
    fn cut(&self, failure: Failure) {
        let mut events = self.lock();
        let unread = Self::unread_in(&events);
        self.drop_all(&mut events);
        events.push_back(ResponseEvent::End(Err(failure)));
        self.held.fetch_sub(unread, Ordering::AcqRel);
        self.memory.stored.fetch_sub(unread, Ordering::AcqRel);
        drop(events);
        self.cut.store(true, Ordering::Release);
        self.cut_signal.notify_waiters();
    }

    fn drop_all(&self, events: &mut VecDeque<ResponseEvent>) {
        let sections = events.iter().map(ResponseEvent::section).sum();
        self.memory.sections.fetch_sub(sections, Ordering::AcqRel);
        events.clear();
    }

    fn pop(&self) -> Option<ResponseEvent> {
        let mut events = self.lock();
        let event = events.pop_front()?;
        let section = event.section();
        self.memory.sections.fetch_sub(section, Ordering::AcqRel);
        drop(events);
        Some(event)
    }

    /// Whether there is room for a header section, and what comes with it. One
    /// that the consumer waits for takes none: it is gone at once.
    fn has_room(&self, event: &ResponseEvent, queued: usize) -> bool {
        let interim = matches!(event, ResponseEvent::Interim(_));
        let section = event.section();
        // It waits for this one; for the next when it asks again.
        if section > 0 && queued == 0 && self.waiting.swap(false, Ordering::SeqCst) {
            return true;
        }
        let bound = if interim {
            INTERIM_BOUND
        } else {
            SECTION_BOUND
        };
        section == 0
            || self.memory.sections.load(Ordering::Acquire) + section <= bound
                && (!interim || queued < MAX_QUEUED_EVENTS)
    }

    /// The consumer is gone: nothing is kept for it any more.
    fn close(&self) {
        let mut events = self.lock();
        self.closed.store(true, Ordering::Release);
        self.drop_all(&mut events);
        let held = self.held.swap(0, Ordering::AcqRel);
        self.memory.stored.fetch_sub(held, Ordering::AcqRel);
        drop(events);
    }

    /// The consumer is done with `bytes` that it took before.
    fn consumed(&self, bytes: usize, now: Time) {
        let _events = self.lock();
        self.read_at.store(now.as_nanos(), Ordering::Release);
        self.held.fetch_sub(bytes, Ordering::AcqRel);
        self.memory.stored.fetch_sub(bytes, Ordering::SeqCst);
    }

    /// The server can send again. What it could not send before is still not
    /// its fault, so the time is kept.
    fn not_starved_since(&self, now: Time) {
        if self.starved.load(Ordering::Acquire) == STARVED_NOW {
            let now = now.as_nanos().clamp(NOT_STARVED + 1, STARVED_NOW - 1);
            self.starved.store(now, Ordering::Release);
        }
    }

    fn lock(&self) -> MutexGuard<'_, VecDeque<ResponseEvent>> {
        locked(&self.events)
    }

    /// False if there is no room for a final head: the response has to end.
    fn push(&self, mut event: ResponseEvent) -> bool {
        let mut events = self.lock();
        if self.closed.load(Ordering::Acquire) {
            return true;
        }
        if let ResponseEvent::Data(data) = &event {
            // Bounded by the stream's window and the connection's budget.
            self.held.fetch_add(data.len(), Ordering::AcqRel);
            self.memory.stored.fetch_add(data.len(), Ordering::AcqRel);
            if !data.is_empty() {
                self.waiting.store(false, Ordering::SeqCst);
                self.starved.store(NOT_STARVED, Ordering::Release);
            }
            if let Some(ResponseEvent::Data(last)) = events.back_mut()
                && last.len() + data.len() <= RECEIVE_PIECE
            {
                last.extend_from_slice(data);
                return true;
            }
        } else if !self.has_room(&event, events.len()) {
            match event {
                ResponseEvent::Interim(_) => {
                    self.interim_dropped.store(true, Ordering::Release);
                    return true;
                }
                // Its trailers are too much.
                ResponseEvent::End(_) => event = ResponseEvent::End(Err(Failure::SlowClient)),
                _ => return false,
            }
        }
        let section = event.section();
        self.memory.sections.fetch_add(section, Ordering::AcqRel);
        events.push_back(event);
        drop(events);
        true
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum OpenEvidence {
    #[default]
    Counted,
    PossibleEmission,
}

#[derive(Clone, Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts about one stream's writes, each set in one place"
)]
pub(crate) struct Sent {
    pub id: u32,
    /// bn-1wv04: the connection has taken a byte of its `HEADERS`.
    begun: bool,
    pub raw_head: Vec<u8>,
    pub wire_bytes: u64,
    pub body_bytes: usize,
    pub body_done: bool,
    /// bn-bpe4, bn-2xo4j: when the request began to be written (the
    /// engine's clock, just before the frame that opened its stream was
    /// written): no byte of it was at the peer's side before then. Read
    /// before the write, never after it, so a peer that acts on the request
    /// at once cannot come before it.
    pub began_at: Option<time::OffsetDateTime>,
    /// bn-bpe4: when the frame that ended the request was written (the
    /// engine's clock): the request is whole at the peer's side then.
    /// bn-2xo4j: a blind check's window opens here; `began_at` is its
    /// lower bound.
    pub body_done_at: Option<time::OffsetDateTime>,
    pub head_done: bool,
    pub open_evidence: OpenEvidence,
    pub trailers: Option<Headers>,
    closing_headers: bool,
}

impl Sent {
    const fn uncertain_open(&mut self) -> u32 {
        if self.id != 0 {
            self.open_evidence = OpenEvidence::PossibleEmission;
        }
        self.id
    }
}

type SentState = Arc<Mutex<Sent>>;

struct WireRequest {
    sent: SentState,
    ticket: Option<Arc<Ticket>>,
}

#[derive(Default)]
struct WireRecorder {
    opening: Option<WireRequest>,
    by_id: BTreeMap<u32, WireRequest>,
    /// bn-bpe4: the engine's clock, for [`Sent::began_at`] and
    /// [`Sent::body_done_at`].
    clock: Option<SharedClock>,
}

impl Recorder for WireRecorder {
    fn record(&mut self, evidence: Evidence<'_>) -> Result<(), RecordError> {
        match evidence {
            Evidence::FrameAttempt(frame) if frame.frame_type() == 1 => {
                if let Some(sent) = self.opening.take() {
                    {
                        let mut opened = locked(&sent.sent);
                        opened.id = frame.stream_id();
                        opened.began_at = self.clock.as_ref().map(|c| c.now_utc());
                    }
                    self.by_id.insert(frame.stream_id(), sent);
                }
            }
            Evidence::Frame(frame) if frame.direction() == Direction::Sent => {
                self.written(frame, frame.bytes().len(), true);
            }
            Evidence::FramePartial { frame, written, .. } => self.written(frame, written, false),
            _ => {}
        }
        Ok(())
    }

    fn frame_begun(&mut self, frame: &RawFrame) {
        if let Some(sent) = self.by_id.get(&frame.stream_id()) {
            locked(&sent.sent).begun = true;
        }
    }
}

impl WireRecorder {
    fn written(&self, frame: &RawFrame, written: usize, complete: bool) {
        let Some(sent) = self.by_id.get(&frame.stream_id()) else {
            return;
        };
        if let Some(ticket) = &sent.ticket
            && matches!(frame.frame_type(), 0 | 1 | 9)
        {
            ticket.sent(written as u64);
        }
        let mut sent = locked(&sent.sent);
        if matches!(frame.frame_type(), 0 | 1 | 9) {
            sent.wire_bytes += written as u64;
        }
        if !sent.head_done && matches!(frame.frame_type(), 1 | 9) {
            sent.raw_head.extend_from_slice(&frame.bytes()[..written]);
            sent.head_done = complete && frame.flags() & 4 != 0;
        }
        if frame.frame_type() == 0 {
            sent.body_bytes += written.saturating_sub(9);
        }
        if complete {
            let was_done = sent.body_done;
            match frame.frame_type() {
                0 if frame.flags() & 1 != 0 => sent.body_done = true,
                1 if frame.flags() & 1 != 0 => {
                    sent.closing_headers = frame.flags() & 4 == 0;
                    sent.body_done = !sent.closing_headers;
                }
                9 if sent.closing_headers && frame.flags() & 4 != 0 => sent.body_done = true,
                _ => {}
            }
            if sent.body_done && !was_done {
                sent.body_done_at = self.clock.as_ref().map(|c| c.now_utc());
            }
        }
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Opening {
    request: Request,
    auth: Authorization,
    inbox: Arc<Inbox>,
    ready: oneshot::Sender<Result<OpenReady, Failure>>,
    sent: SentState,
    signal: mpsc::Sender<()>,
    deadline: Time,
    relay: Option<RelayOpen>,
    claim: Arc<OpenClaim>,
}

#[derive(Default)]
struct OpenClaim {
    /// One winner between caller cancellation and the owner's first write.
    held: AtomicBool,
    /// The caller may hold the ticket's single waker while the owner writes.
    owner_stop: Notify,
}

struct OpenReady {
    id: u32,
    interrupted: Option<Failure>,
}

/// The relay watches its lease and client while retaining the opener. The
/// owner checks the same live lease before each write poll and is woken when
/// the relay sees either interruption. The lease has only one watcher.
#[derive(Clone)]
pub(crate) struct RelayOpen {
    lease: Arc<Lease>,
    signal: Arc<RelayOpenSignal>,
}

#[derive(Default)]
struct RelayOpenSignal {
    client_gone: Mutex<Option<ClientGone>>,
    notify: Notify,
}

impl RelayOpen {
    pub(crate) fn new(lease: Arc<Lease>) -> Self {
        Self {
            lease,
            signal: Arc::new(RelayOpenSignal::default()),
        }
    }

    pub(crate) fn revoked(&self) {
        self.signal.notify.notify_waiters();
    }

    pub(crate) fn client_gone(&self, gone: ClientGone) {
        *locked(&self.signal.client_gone) = Some(gone);
        self.signal.notify.notify_waiters();
    }

    fn cancellation(&self) -> Option<Failure> {
        if let Some(revoked) = self.lease.revocation() {
            return Some(Failure::Revoked(Box::new(revoked)));
        }
        locked(&self.signal.client_gone).map(Failure::ClientGone)
    }

    async fn interrupted(&self) -> Failure {
        loop {
            let mut notified = pin!(self.signal.notify.notified());
            notified.as_mut().enable();
            if let Some(failure) = self.cancellation() {
                return failure;
            }
            notified.await;
        }
    }
}

async fn within_open<F: Future>(
    cx: &Cx,
    ticket: Option<&Ticket>,
    relay: Option<&RelayOpen>,
    deadline: Time,
    operation: F,
) -> Result<F::Output, Failure> {
    let guarded = async {
        let Some(relay) = relay else {
            return Ok(operation.await);
        };
        let mut operation = pin!(operation);
        let mut interrupted = pin!(relay.interrupted());
        poll_fn(|task| {
            if let Some(reason) = relay.cancellation() {
                return Poll::Ready(Err(reason));
            }
            if let Poll::Ready(reason) = interrupted.as_mut().poll(task) {
                return Poll::Ready(Err(reason));
            }
            operation.as_mut().poll(task).map(Ok)
        })
        .await
    };
    let bounded = asupersync::time::timeout_at(deadline, guarded);
    let result = if let Some(ticket) = ticket {
        ticket
            .cut(cx, bounded)
            .await
            .map_err(|stop| Failure::Stopped(Box::new(stop)))?
    } else {
        bounded.await
    };
    result.map_err(|_| Failure::OpenTimeout)?
}

struct RaceStream {
    request: Request,
    auth: Authorization,
    inbox: Arc<Inbox>,
    sent: SentState,
    signal: mpsc::Sender<()>,
}

struct RaceOpening {
    streams: Vec<RaceStream>,
    ready: oneshot::Sender<Result<RaceReady, Failure>>,
    ticket: Arc<Ticket>,
    deadline: Time,
}

struct RaceReady {
    ids: Vec<u32>,
    final_frames: usize,
    released_streams: usize,
    ambiguous_streams: usize,
    written: Option<usize>,
    attempted: usize,
    reason: Option<String>,
    dispositions: Vec<RaceDisposition>,
    released_at: Option<Duration>,
}

enum RacePhase {
    BeforeRelease,
    Releasing {
        ids: Vec<u32>,
        attempted: usize,
        released_at: Duration,
    },
    Settled,
}

struct RaceSettlement {
    ready: Option<oneshot::Sender<Result<RaceReady, Failure>>>,
    streams: usize,
    /// Requests may have gone out.
    staged: bool,
    phase: RacePhase,
}

impl RaceSettlement {
    const fn new(ready: oneshot::Sender<Result<RaceReady, Failure>>, streams: usize) -> Self {
        Self {
            ready: Some(ready),
            streams,
            staged: false,
            phase: RacePhase::BeforeRelease,
        }
    }

    fn send(&mut self, cx: &Cx, result: Result<RaceReady, Failure>) {
        self.phase = RacePhase::Settled;
        if let Some(ready) = self.ready.take() {
            let _ = ready.send(cx, result);
        }
    }

    fn begin_release(&mut self, ids: &[u32], attempted: usize, released_at: Duration) {
        self.phase = RacePhase::Releasing {
            ids: ids.to_vec(),
            attempted,
            released_at,
        };
    }

    /// Settle cancellation at the irreversible owner boundary. Before the
    /// release future is polled, zero is definite. Once it may have been
    /// polled, a dropped future has no byte count, so every terminal stream
    /// is conservatively ambiguous and the owner must terminate the socket.
    fn cancel(&mut self, cx: &Cx, failure: Failure) -> bool {
        let phase = std::mem::replace(&mut self.phase, RacePhase::Settled);
        match phase {
            RacePhase::BeforeRelease => {
                if let Some(ready) = self.ready.take() {
                    let _ = ready.send(cx, Err(failure));
                }
                false
            }
            RacePhase::Releasing {
                ids,
                attempted,
                released_at,
            } => {
                let reason = failure.to_string();
                if let Some(ready) = self.ready.take() {
                    let _ = ready.send(
                        cx,
                        Ok(RaceReady {
                            ids,
                            final_frames: 0,
                            released_streams: 0,
                            ambiguous_streams: self.streams,
                            written: None,
                            attempted,
                            reason: Some(reason),
                            dispositions: vec![RaceDisposition::Ambiguous; self.streams],
                            released_at: Some(released_at),
                        }),
                    );
                }
                true
            }
            RacePhase::Settled => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RaceDisposition {
    Released,
    Ambiguous,
    Withheld,
}

fn record_race_trailers(sent: &SentState, trailers: &Headers, disposition: RaceDisposition) {
    if disposition == RaceDisposition::Released && !trailers.is_empty() {
        locked(sent).trailers = Some(trailers.clone());
    }
}

enum Command {
    Open(Box<Opening>),
    Race(Box<RaceOpening>),
    Upload { stream_id: u32, piece: Upload },
    Wake,
}

/// Streams opened and released as one HTTP/2 race.
pub(crate) struct RaceRelease {
    pub streams: Vec<ResponseStream>,
    pub final_frames: usize,
    pub released_streams: usize,
    pub ambiguous_streams: usize,
    pub written: Option<usize>,
    pub attempted: usize,
    pub reason: Option<String>,
    pub dispositions: Vec<RaceDisposition>,
    pub released_at: Option<Duration>,
}

/// Tests (bn-23vf): the next [`Connection::open`] pauses at a phase, so a
/// test can close the sandbox gate in a window no I/O marks.
#[cfg(any(test, feature = "test-hooks"))]
pub mod open_pause {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Duration;

    use asupersync::Cx;

    /// Where an open pauses.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Phase {
        /// Before the connection's admission check.
        Admission,
        /// After the admission check, before the open is sent to the owner.
        Send,
    }

    /// A test's handle on the paused open.
    #[derive(Debug, Clone, Default)]
    pub struct Pause {
        reached: Arc<AtomicBool>,
        released: Arc<AtomicBool>,
    }

    impl Pause {
        /// Whether the open has reached the pause.
        #[must_use]
        pub fn reached(&self) -> bool {
            self.reached.load(Ordering::SeqCst)
        }

        /// Lets the open go on.
        pub fn release(&self) {
            self.released.store(true, Ordering::SeqCst);
        }
    }

    static NEXT: Mutex<Option<(Phase, Pause)>> = Mutex::new(None);

    /// The next open in this process pauses at `phase`.
    #[must_use]
    pub fn next(phase: Phase) -> Pause {
        let pause = Pause::default();
        *NEXT.lock().unwrap_or_else(PoisonError::into_inner) = Some((phase, pause.clone()));
        pause
    }

    fn take(phase: Phase) -> Option<Pause> {
        let mut slot = NEXT.lock().unwrap_or_else(PoisonError::into_inner);
        match slot.take() {
            Some((at, pause)) if at == phase => Some(pause),
            other => {
                *slot = other;
                None
            }
        }
    }

    pub(super) async fn at(cx: &Cx, phase: Phase) {
        let Some(pause) = take(phase) else {
            return;
        };
        pause.reached.store(true, Ordering::SeqCst);
        while !pause.released.load(Ordering::SeqCst) {
            asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
        }
    }
}

/// A cloneable handle only. The connection driver runs in its own task.
#[derive(Clone)]
pub(crate) struct Connection {
    commands: mpsc::Sender<Command>,
    retired: Arc<Retired>,
}

/// Shared by a [`Connection`] and its owner: whether the owner stopped
/// admitting streams, and why.
struct Retired {
    draining: AtomicBool,
    memory: Memory,
    /// The sandbox-gate ticket the owner runs under (bn-3a3c): an owner
    /// that ended without retiring was dropped, and with its ticket revoked
    /// that was the gate's drain (bn-23vf).
    ticket: Option<crate::browser::gate::Ticket>,
    /// bn-23vf: the browser's sandbox gate cut the connection (set by the
    /// owner before it stops admitting streams): an open it no longer takes
    /// fails as the gate's cut ([`Failure::SandboxGate`]), not
    /// [`Failure::Unopened`].
    gate_cut: AtomicBool,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H2Connection")
            .field("accepts_streams", &self.accepts_streams())
            .finish_non_exhaustive()
    }
}

impl Connection {
    pub fn spawn<S>(
        cx: &Cx,
        io: S,
        limits: Limits,
        clock: SharedClock,
        idle: Duration,
    ) -> Result<Self, asupersync::runtime::state::SpawnError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (commands, receiver) = mpsc::channel(QUEUE_CAPACITY);
        // bn-3a3c: a connection started by a browser listener's gated task
        // stops with that task's sandbox-gate ticket.
        let ticket = crate::browser::gate::current_ticket();
        let memory = Memory::default();
        let retired = Arc::new(Retired {
            draining: AtomicBool::new(false),
            memory: memory.clone(),
            ticket: ticket.clone(),
            gate_cut: AtomicBool::new(false),
        });
        let owner_retired = retired.clone();
        cx.spawn(move |cx| {
            crate::browser::gate::gated(ticket, async move {
                let recorder = WireRecorder {
                    clock: Some(clock.clone()),
                    ..WireRecorder::default()
                };
                let mut driver = Driver::client(io, limits, clock, recorder, AllowAll);
                driver.enable_bounded_streaming();
                driver.bound_received_data(memory.stored.clone());
                driver.preserve_field_bytes();
                driver.set_bounded_write_timeout(WRITE_TIMEOUT);
                Box::pin(
                    Owner {
                        driver,
                        receiver,
                        waiting: VecDeque::new(),
                        streams: BTreeMap::new(),
                        finished: Vec::new(),
                        memory,
                        uploads: VecDeque::new(),
                        retired: owner_retired,
                        idle,
                    }
                    .run(&cx),
                )
                .await;
            })
        })?;
        Ok(Self { commands, retired })
    }

    pub fn accepts_streams(&self) -> bool {
        !self.retired.draining.load(Ordering::Acquire) && !self.commands.is_closed()
    }

    /// Why an open this connection did not take failed (bn-23vf): the
    /// gate's cut when the owner saw one, or when the owner was dropped
    /// without retiring under a revoked ticket (the gate's drain ran out);
    /// else [`Failure::Unopened`] (GOAWAY, draining, an ordinary end).
    fn unopened(&self) -> Failure {
        let retired = &self.retired;
        let dropped_by_the_gate = !retired.draining.load(Ordering::Acquire)
            && retired.ticket.as_ref().is_some_and(|t| !t.valid());
        if retired.gate_cut.load(Ordering::Acquire) || dropped_by_the_gate {
            Failure::SandboxGate
        } else {
            Failure::Unopened
        }
    }

    pub async fn open(
        &self,
        cx: &Cx,
        request: Request,
        auth: Authorization,
        timeout: Duration,
        relay: Option<RelayOpen>,
    ) -> Result<ResponseStream, Failure> {
        #[cfg(any(test, feature = "test-hooks"))]
        open_pause::at(cx, open_pause::Phase::Admission).await;
        if !self.accepts_streams() {
            return Err(self.unopened());
        }
        #[cfg(any(test, feature = "test-hooks"))]
        open_pause::at(cx, open_pause::Phase::Send).await;
        let inbox = Inbox::new(&self.retired.memory, cx.now());
        let sent = SentState::default();
        let (ready, mut stream_id) = oneshot::channel();
        let (signal, events) = mpsc::channel(1);
        let ticket = auth.stream.ticket.clone();
        let deadline = cx.now() + timeout;
        let claim = Arc::new(OpenClaim::default());
        let mut stream = ResponseStream {
            id: 0,
            conn: self.clone(),
            inbox: inbox.clone(),
            events,
            sent: sent.clone(),
            open_failure: None,
        };
        let open = Command::Open(Box::new(Opening {
            request,
            auth,
            inbox,
            ready,
            sent,
            signal,
            deadline,
            relay: relay.clone(),
            claim: claim.clone(),
        }));
        within_open(
            cx,
            ticket.as_deref(),
            relay.as_ref(),
            deadline,
            self.commands.send(cx, open),
        )
        .await?
        .map_err(|_| self.unopened())?;
        let cancelled = match within_open(
            cx,
            ticket.as_deref(),
            relay.as_ref(),
            deadline,
            stream_id.recv(cx),
        )
        .await
        {
            Ok(Ok(result)) => {
                let ready = result?;
                stream.id = ready.id;
                stream.open_failure = ready.interrupted;
                return Ok(stream);
            }
            Ok(Err(oneshot::RecvError::Cancelled)) => Failure::OpenCancelled,
            Ok(Err(_)) => self.unopened(),
            Err(cancelled) => cancelled,
        };
        if !claim.held.swap(true, Ordering::AcqRel) {
            return Err(cancelled);
        }
        // The owner won. Stop queued uploads and keep the receiver alive
        // until the owner settles its bounded HEADERS write.
        stream.inbox.closed.store(true, Ordering::Release);
        if matches!(&cancelled, Failure::Stopped(_)) {
            claim.owner_stop.notify_one();
        }
        let _ = self.commands.try_send(Command::Wake);
        let mut settle = pin!(stream_id.recv(cx));
        let ready =
            if let Ok(result) = poll_fn(|task| cx.masked(|| settle.as_mut().poll(task))).await {
                result?
            } else {
                // The owner ended without acknowledging. Its frame-attempt
                // evidence still distinguishes this from an unopened stream.
                let sent = locked(&stream.sent);
                if sent.id == 0 {
                    return Err(cancelled);
                }
                OpenReady {
                    id: sent.id,
                    interrupted: None,
                }
            };
        locked(&stream.sent).open_evidence = OpenEvidence::PossibleEmission;
        stream.id = ready.id;
        stream.open_failure = ready.interrupted.or(Some(cancelled));
        Ok(stream)
    }

    /// Authorize, stage and release a whole race on this one connection.
    /// No ordinary stream may share the connection.
    pub async fn race(
        &self,
        cx: &Cx,
        requests: Vec<(Request, Authorization)>,
        ticket: Arc<Ticket>,
        timeout: Duration,
    ) -> Result<RaceRelease, Failure> {
        if !self.accepts_streams() {
            return Err(self.unopened());
        }
        let mut streams = Vec::with_capacity(requests.len());
        let mut pending = Vec::with_capacity(requests.len());
        for (request, auth) in requests {
            let inbox = Inbox::new(&self.retired.memory, cx.now());
            let sent = SentState::default();
            let (signal, events) = mpsc::channel(1);
            streams.push(ResponseStream {
                id: 0,
                conn: self.clone(),
                inbox: inbox.clone(),
                events,
                sent: sent.clone(),
                open_failure: None,
            });
            pending.push(RaceStream {
                request,
                auth,
                inbox,
                sent,
                signal,
            });
        }
        let (ready, mut result) = oneshot::channel();
        self.commands
            .send(
                cx,
                Command::Race(Box::new(RaceOpening {
                    streams: pending,
                    ready,
                    ticket,
                    deadline: cx.now() + timeout,
                })),
            )
            .await
            .map_err(|_| self.unopened())?;
        let ready = recv_race_ready(cx, &mut result).await?;
        for (stream, id) in streams.iter_mut().zip(ready.ids) {
            stream.id = id;
        }
        Ok(RaceRelease {
            streams,
            final_frames: ready.final_frames,
            released_streams: ready.released_streams,
            ambiguous_streams: ready.ambiguous_streams,
            written: ready.written,
            attempted: ready.attempted,
            reason: ready.reason,
            dispositions: ready.dispositions,
            released_at: ready.released_at,
        })
    }
}

async fn recv_race_ready(
    cx: &Cx,
    result: &mut oneshot::Receiver<Result<RaceReady, Failure>>,
) -> Result<RaceReady, Failure> {
    result
        .recv(cx)
        .await
        .map_err(|_| Failure::OwnerResultLost)?
}

#[derive(Clone)]
pub(crate) struct UploadHandle {
    conn: Connection,
    id: u32,
}

struct Upload {
    body: Bytes,
    end: Option<Headers>,
    done: Option<oneshot::Sender<()>>,
}

impl UploadHandle {
    pub async fn write(&self, cx: &Cx, body: Bytes, end: Option<Headers>) -> Result<(), Failure> {
        let (done, mut ack) = oneshot::channel();
        let piece = Upload {
            body,
            end,
            done: Some(done),
        };
        self.conn
            .commands
            .send(
                cx,
                Command::Upload {
                    stream_id: self.id,
                    piece,
                },
            )
            .await
            .map_err(|_| Failure::Unknown("connection closed during upload".to_owned()))?;
        ack.recv(cx)
            .await
            .map_err(|_| Failure::Unknown("HTTP/2 request upload ended".to_owned()))
    }
}

pub(crate) struct ResponseStream {
    id: u32,
    conn: Connection,
    inbox: Arc<Inbox>,
    events: mpsc::Receiver<()>,
    sent: SentState,
    open_failure: Option<Failure>,
}

impl ResponseStream {
    pub const fn id(&self) -> u32 {
        self.id
    }

    pub fn upload(&self) -> UploadHandle {
        UploadHandle {
            conn: self.conn.clone(),
            id: self.id,
        }
    }

    pub fn sent(&self) -> Sent {
        locked(&self.sent).clone()
    }

    pub(crate) const fn take_open_failure(&mut self) -> Option<Failure> {
        self.open_failure.take()
    }

    /// The next event. Asking for it says that the consumer is done with the
    /// one before, for example that the client took its bytes, so they no
    /// longer count towards the connection's bound.
    pub async fn next(&mut self, cx: &Cx) -> ResponseEvent {
        let taken = self.inbox.taken.swap(0, Ordering::AcqRel);
        if taken > 0 {
            self.inbox.consumed(taken, cx.now());
            if self.inbox.memory.short.load(Ordering::SeqCst) {
                let _ = self.conn.commands.try_send(Command::Wake);
            }
        }
        if let Some(failure) = self.take_open_failure() {
            return ResponseEvent::End(Err(failure));
        }
        loop {
            let event = self.inbox.pop();
            if let Some(event) = event {
                if let ResponseEvent::Data(data) = &event {
                    self.inbox.taken.store(data.len(), Ordering::Release);
                    self.inbox.credit.fetch_add(data.len(), Ordering::AcqRel);
                    let _ = self.conn.commands.try_send(Command::Wake);
                }
                return event;
            }
            // Both sides write, then read the other's flag, so either the
            // owner sees this wait or this sees that it has to say so.
            let new = !self.inbox.waiting.swap(true, Ordering::SeqCst);
            let _waits = Waits(&self.inbox.waiting);
            if new && self.inbox.memory.short.load(Ordering::SeqCst) {
                let _ = self.conn.commands.try_send(Command::Wake);
            }
            if self.events.recv(cx).await.is_err() {
                return ResponseEvent::End(Err(Failure::Unknown("connection closed".to_owned())));
            }
        }
    }
}

impl ResponseStream {
    /// Whether an informational response was dropped because this one's consumer
    /// did not take those before it. Says so once.
    pub fn take_interim_dropped(&self) -> bool {
        self.inbox.interim_dropped.swap(false, Ordering::AcqRel)
    }

    /// The consumer itself dropped one.
    pub fn drop_interim(&self) {
        self.inbox.interim_dropped.store(true, Ordering::Release);
    }

    /// Why no DATA has come, if unread responses of the same connection held
    /// all the memory it may use since the last of it: for an error that would
    /// else say that the server sent nothing. If that is over, it says since
    /// when, so the server answers for that time and no more, be it 50 s or 1.
    pub fn starved(&self, now: Time) -> Option<String> {
        let held = "other responses on the same connection to the server, which were read \
                    too slowly, held all the memory teapot gives that connection";
        match self.inbox.starved.load(Ordering::Acquire) {
            NOT_STARVED => None,
            STARVED_NOW => Some(held.to_owned()),
            ended => {
                let since = now.as_nanos().saturating_sub(ended) / 1_000_000_000;
                Some(format!(
                    "{held} until {since} s ago, and the server sent nothing since then"
                ))
            }
        }
    }

    /// Ends when this response had to give way to others
    /// ([`Failure::SlowClient`]), for a consumer that is busy with a piece.
    pub async fn gave_way(&self) {
        loop {
            let mut signal = pin!(self.inbox.cut_signal.notified());
            signal.as_mut().enable();
            if self.inbox.cut.load(Ordering::Acquire) {
                return;
            }
            signal.await;
        }
    }
}

impl Drop for ResponseStream {
    fn drop(&mut self) {
        self.inbox.close();
        let _ = self.conn.commands.try_send(Command::Wake);
    }
}

struct Active {
    ticket: Option<Arc<Ticket>>,
    inbox: Arc<Inbox>,
    signal: mpsc::Sender<()>,
    sent: SentState,
    upload: Option<Upload>,
    local_ended: bool,
    response: Validator,
    /// Since when the bound has kept DATA from its waiting consumer.
    starved_since: Option<Time>,
}

impl Active {
    fn push(&self, event: ResponseEvent) -> bool {
        let retained = self.inbox.push(event);
        let _ = self.signal.try_send(());
        retained
    }
}

struct Owner<S> {
    driver: Driver<S, WireRecorder>,
    receiver: mpsc::Receiver<Command>,
    waiting: VecDeque<Box<Opening>>,
    streams: BTreeMap<u32, Active>,
    /// Responses the server is done with, whole or cut short, that are not
    /// read to the end yet.
    finished: Vec<Arc<Inbox>>,
    memory: Memory,
    uploads: VecDeque<u32>,
    /// Shared with [`Connection`].
    retired: Arc<Retired>,
    idle: Duration,
}

enum Input {
    Command(Option<Command>),
    Peer(Option<Event>),
}

impl<S: AsyncRead + AsyncWrite + Unpin> Owner<S> {
    /// Stops admitting streams; first notes for every open still to be
    /// answered whether the driver's end was the gate's cut (bn-23vf).
    fn retire(&self) {
        if self.driver.gate_cut() {
            self.retired.gate_cut.store(true, Ordering::Release);
        }
        self.retired.draining.store(true, Ordering::Release);
    }

    /// [`Connection::unopened`], for the owner's own answers.
    fn unopened(&self) -> Failure {
        if self.retired.gate_cut.load(Ordering::Acquire) || self.driver.gate_cut() {
            Failure::SandboxGate
        } else {
            Failure::Unopened
        }
    }

    async fn run(mut self, cx: &Cx) {
        let result = self.serve(cx).await;
        self.retire();
        // bn-23vf: what the gate cut says so.
        let gate_cut = self.retired.gate_cut.load(Ordering::Acquire);
        if let Err(error) = result {
            for stream in self.streams.values() {
                stream.push(ResponseEvent::End(Err(if gate_cut {
                    Failure::SandboxGate
                } else {
                    Failure::Unknown(error.to_string())
                })));
            }
        }
        for open in std::mem::take(&mut self.waiting) {
            let _ = open.ready.send(cx, Err(self.unopened()));
        }
        while let Ok(cmd) = self.receiver.try_recv() {
            match cmd {
                Command::Open(open) => {
                    let _ = open.ready.send(cx, Err(self.unopened()));
                }
                Command::Race(race) => {
                    let _ = race.ready.send(cx, Err(self.unopened()));
                }
                Command::Upload { .. } | Command::Wake => {}
            }
        }
    }

    async fn serve(&mut self, cx: &Cx) -> Result<(), DriverError> {
        match asupersync::time::timeout(cx.now(), Duration::from_secs(30), self.driver.handshake())
            .await
        {
            Ok(result) => result?,
            Err(_) => return Ok(()),
        }
        loop {
            self.discard_cancelled().await?;
            self.release_consumed().await?;
            let relief = self.relieve(cx.now()).await?;
            let opened = self.open_pending(cx).await?;
            let upload_progress = self.upload_one(cx).await?;
            if self.retired.draining.load(Ordering::Acquire) && self.streams.is_empty() {
                return Ok(());
            }
            let input = self.input(cx, opened || upload_progress, relief).await?;
            match input {
                Some(Input::Command(Some(Command::Open(open)))) => {
                    if self.waiting.len() == QUEUE_CAPACITY
                        || self.retired.draining.load(Ordering::Acquire)
                    {
                        let _ = open.ready.send(cx, Err(self.unopened()));
                    } else {
                        self.waiting.push_back(open);
                    }
                }
                Some(Input::Command(Some(Command::Race(race)))) => {
                    self.open_race(cx, *race).await?;
                }
                Some(Input::Command(Some(Command::Upload { stream_id, piece }))) => {
                    if let Some(stream) = self.streams.get_mut(&stream_id)
                        && !stream.local_ended
                        && stream.upload.is_none()
                    {
                        stream.upload = Some(piece);
                        self.uploads.push_back(stream_id);
                    }
                }
                Some(Input::Command(Some(Command::Wake))) | None => {}
                Some(Input::Command(None) | Input::Peer(None)) => return Ok(()),
                Some(Input::Peer(event)) => self.on_peer(event).await?,
            }
        }
    }

    async fn input(
        &mut self,
        cx: &Cx,
        upload_progress: bool,
        relief: Option<Time>,
    ) -> Result<Option<Input>, DriverError> {
        let deadline = self
            .streams
            .is_empty()
            .then_some((self.idle, DeadlineKind::Idle));
        let mut relief = relief.map(|at| Box::pin(asupersync::time::sleep_until(at)));
        let mut work = pin!(poll_fn(|task| {
            if let Poll::Ready(cmd) = self.receiver.poll_recv(cx, task) {
                Poll::Ready(Some(Input::Command(cmd.ok())))
            } else if upload_progress
                || relief
                    .as_mut()
                    .is_some_and(|relief| relief.as_mut().poll(task).is_ready())
            {
                Poll::Ready(None)
            } else {
                Poll::Pending
            }
        }));
        match self.driver.next_event_or(deadline, work.as_mut()).await? {
            Ok(event) => Ok(Some(Input::Peer(event))),
            Err(work) => Ok(work),
        }
    }

    async fn discard_cancelled(&mut self) -> Result<(), DriverError> {
        self.waiting
            .retain(|open| !open.inbox.closed.load(Ordering::Acquire));
        let cancelled: Vec<_> = self
            .streams
            .iter()
            .filter_map(|(&id, stream)| stream.inbox.closed.load(Ordering::Acquire).then_some(id))
            .collect();
        for id in cancelled {
            self.driver.reset_stream(id, ErrorCode::Cancel).await?;
            self.remove(id);
        }
        Ok(())
    }

    /// Gives credit back for what consumers took: to the connection as far as
    /// its bound allows, and to each stream.
    ///
    /// While the bound holds connection credit back, a stream gets credit only
    /// up to its share of the bound: its unread bytes and its open window stay
    /// within it. Without that, a server that prefers the streams of slow
    /// clients would give them every byte that comes free, and a response that
    /// waits would get nothing for as long as they read a little. As it is,
    /// they use up what is left of their windows, and then the rest is for the
    /// others.
    ///
    /// Credit kept back stays in the inbox, and no stream is stuck without it.
    /// With unread bytes, the consumer's next read wakes this task. With none,
    /// the window is open by a share, which is at least one frame.
    async fn release_consumed(&mut self) -> Result<(), DriverError> {
        self.finished
            .retain(|inbox| inbox.held.load(Ordering::Acquire) > 0);
        self.driver.return_connection_credit().await?;
        let share = self.driver.holding_bound().map(|bound| {
            // The server is done with these; what they hold is nobody's share.
            let finished: usize = self
                .finished
                .iter()
                .map(|inbox| inbox.held.load(Ordering::Acquire))
                .sum();
            (bound.saturating_sub(finished as u64) / self.streams.len().max(1) as u64).max(FRAME)
        });
        for (&id, stream) in &self.streams {
            let mut credit = stream.inbox.credit.load(Ordering::Acquire);
            if let Some(share) = share
                && credit != 0
            {
                let used = stream.inbox.unread() as u64 + self.driver.receive_window(id);
                let room = share.saturating_sub(used);
                credit = credit.min(usize::try_from(room).unwrap_or(usize::MAX));
            }
            if let Ok(amount) = u32::try_from(credit)
                && amount != 0
            {
                stream.inbox.credit.fetch_sub(credit, Ordering::AcqRel);
                self.driver.release_receive_capacity(id, amount).await?;
            }
        }
        Ok(())
    }

    /// The way out when unread responses use up the memory bound (bn-2f35r):
    /// once a response was starved for [`STARVED`], the one with the most
    /// unread bytes ends. Returns when to look again.
    ///
    /// A response is starved while its consumer waits, its own window is open,
    /// and the bound holds back credit with less than one frame of it out, all
    /// without a break. With more out, the server could have sent, so nothing
    /// here keeps the response waiting. A response whose server has nothing to
    /// say yet (an event stream, a long poll) looks the same as a starved one,
    /// and is one: with no credit the server could not send it an event either.
    async fn relieve(&mut self, now: Time) -> Result<Option<Time>, DriverError> {
        let mut short = self.driver.withholds_credit();
        let was_short = self.memory.short.swap(short, Ordering::SeqCst);
        if short && !was_short {
            // A consumer that finished a piece before it saw the flag did not
            // wake this task.
            self.driver.return_connection_credit().await?;
            short = self.driver.withholds_credit();
            self.memory.short.store(short, Ordering::SeqCst);
        }
        let mut first: Option<Time> = None;
        for (&id, stream) in &mut self.streams {
            if short
                && stream.response.head_seen()
                && stream.inbox.waiting.load(Ordering::SeqCst)
                && self.driver.receive_window(id) > 0
            {
                stream.inbox.starved.store(STARVED_NOW, Ordering::Release);
                let since = *stream.starved_since.get_or_insert(now);
                first = Some(first.map_or(since, |first| first.min(since)));
            } else {
                stream.starved_since = None;
                stream.inbox.not_starved_since(now);
            }
        }
        let Some(due) = first.map(|first| first + STARVED) else {
            return Ok(None);
        };
        if now < due {
            return Ok(Some(due));
        }
        self.end_largest_unread().await?;
        self.driver.return_connection_credit().await?;
        // Everyone waits anew: what this freed may be enough.
        let short = self.driver.withholds_credit();
        self.memory.short.store(short, Ordering::SeqCst);
        for stream in self.streams.values_mut() {
            stream.starved_since = stream.starved_since.filter(|_| short).map(|_| now);
            if !short {
                stream.inbox.not_starved_since(now);
            }
        }
        Ok(short.then(|| now + STARVED))
    }

    /// Ends the response with the most unread bytes, at a tie the one that was
    /// read longest ago. One the server is done with only if no other frees a
    /// frame: its client can still have all of it.
    async fn end_largest_unread(&mut self) -> Result<(), DriverError> {
        let rank = |inbox: &Inbox| {
            let read_at = inbox.read_at.load(Ordering::Acquire);
            (inbox.unread(), std::cmp::Reverse(read_at))
        };
        let running = self
            .streams
            .iter()
            .map(|(&id, stream)| (rank(&stream.inbox), id))
            .filter(|((unread, _), _)| *unread >= SEND_CHUNK)
            .max();
        if let Some(((unread, _), id)) = running {
            tracing::info!(stream_id = id, unread, "ended a response read too slowly");
            self.driver.reset_stream(id, ErrorCode::Cancel).await?;
            if let Some(stream) = self.remove(id) {
                stream.inbox.cut(Failure::SlowClient);
                let _ = stream.signal.try_send(());
            }
        } else if let Some(inbox) = self
            .finished
            .iter()
            .filter(|inbox| inbox.unread() > 0)
            .max_by_key(|inbox| rank(inbox))
        {
            tracing::info!(
                unread = inbox.unread(),
                "ended a received response read too slowly"
            );
            inbox.cut(Failure::SlowClient);
        }
        Ok(())
    }

    #[allow(
        clippy::too_many_lines,
        reason = "one wire owner validates and opens one exact admitted HTTP/2 stream"
    )]
    async fn open_pending(&mut self, cx: &Cx) -> Result<bool, DriverError> {
        if self.retired.draining.load(Ordering::Acquire) || !self.driver.has_request_capacity() {
            return Ok(false);
        }
        let Some(open) = self.waiting.pop_front() else {
            return Ok(false);
        };
        if open.ready.is_closed() || open.inbox.closed.load(Ordering::Acquire) {
            return Ok(true);
        }
        let validated = self
            .driver
            .check_fields(&open.request.headers.pseudo, &open.request.headers.regular)
            .and_then(|()| self.driver.check_fields(&[], &open.request.trailers));
        if let Err(error) = validated {
            let _ = open.ready.send(cx, Err(invalid_output(&error)));
            return Ok(true);
        }
        let mut authorization = match open.auth.prepare(&open.request) {
            Ok(authorization) => authorization,
            Err(error) => {
                let _ = open.ready.send(cx, Err(error));
                return Ok(true);
            }
        };
        let ticket = authorization.ticket.take();
        let clearance_lease = authorization.clearance.take();
        let Request {
            headers,
            body,
            trailers,
            streaming,
        } = open.request;
        let end = !streaming && body.is_empty() && trailers.is_empty();
        let upload = (!end && !streaming).then(|| Upload {
            body,
            end: Some(trailers),
            done: None,
        });
        if let Some(lease) = &clearance_lease
            && let Err(error) = lease.revalidate()
        {
            let _ = open.ready.send(
                cx,
                Err(Failure::Refused {
                    code: error.code().to_owned(),
                    message: error.to_string(),
                }),
            );
            return Ok(true);
        }
        self.driver.recorder_mut().opening = Some(WireRequest {
            sent: open.sent.clone(),
            ticket: ticket.clone(),
        });
        let method = headers.pseudo[0].value.as_bytes().to_vec();
        let write = async {
            if open.ready.is_closed()
                || open.inbox.closed.load(Ordering::Acquire)
                || open.claim.held.swap(true, Ordering::AcqRel)
            {
                return Ok(None);
            }
            self.open_stream(&mut authorization, &open.sent, headers, end)
                .await
                .map(Some)
        };
        let result = {
            let mut owner_stop = pin!(open.claim.owner_stop.notified());
            let mut write = pin!(within_open(
                cx,
                ticket.as_deref(),
                open.relay.as_ref(),
                open.deadline,
                write,
            ));
            poll_fn(|task| {
                // Register before polling the guarded write, which checks the
                // ticket first, including when the caller woke us for a stop.
                let _ = owner_stop.as_mut().poll(task);
                write.as_mut().poll(task)
            })
            .await
        };
        // Credential-bearing HEADERS have either crossed or failed. DATA and
        // the response lifetime do not retain a clearance mutation lease.
        drop(clearance_lease);
        self.driver.recorder_mut().opening = None;
        let result = match result {
            Ok(Ok(None)) => return Ok(true),
            Ok(Ok(Some(Ok(id)))) => Ok(id),
            Ok(Ok(Some(Err(refused)))) => {
                let ended = self.end_if_queued(&open.sent);
                let _ = open.ready.send(cx, Err(refused));
                return ended.map(|()| true);
            }
            Ok(Err(error)) => Err(error),
            Err(cancelled) => {
                let id = locked(&open.sent).uncertain_open();
                if id == 0 {
                    let _ = open.ready.send(cx, Err(cancelled));
                    return Ok(true);
                }
                let reason = cancelled.to_string();
                let _ = open.ready.send(
                    cx,
                    Ok(OpenReady {
                        id,
                        interrupted: Some(cancelled),
                    }),
                );
                // A dropped frame write can leave the connection mid-frame.
                // Retire it rather than risk appending another stream.
                return Err(DriverError::Terminated {
                    outcome: ConnectionEnd::Interrupted { reason },
                });
            }
        };
        match result {
            Ok(id) => {
                self.streams.insert(
                    id,
                    Active {
                        ticket,
                        inbox: open.inbox,
                        signal: open.signal,
                        sent: open.sent,
                        upload,
                        local_ended: end,
                        response: Validator::new(method),
                        starved_since: None,
                    },
                );
                if self
                    .streams
                    .get(&id)
                    .is_some_and(|stream| stream.upload.is_some())
                {
                    self.uploads.push_back(id);
                }
                let _ = open.ready.send(
                    cx,
                    Ok(OpenReady {
                        id,
                        interrupted: None,
                    }),
                );
                Ok(true)
            }
            Err(error) => {
                let id = locked(&open.sent).uncertain_open();
                if id == 0 {
                    if matches!(error, DriverError::LocalProtocol { .. }) {
                        let _ = open.ready.send(cx, Err(invalid_output(&error)));
                        return Ok(true);
                    }
                    let _ = open.ready.send(cx, Err(self.write_failure(&error)));
                } else {
                    let _ = open.ready.send(
                        cx,
                        Ok(OpenReady {
                            id,
                            interrupted: Some(self.write_failure(&error)),
                        }),
                    );
                }
                Err(error)
            }
        }
    }

    /// bn-1wv04: the one place a request stream opens. What is queued goes
    /// out first; then the last scope decision, the use of its unit and the
    /// first write of its `HEADERS` are one poll under the scope's guard
    /// ([`Permit::poll_start`]), and so is every poll after it until the
    /// connection has taken a byte of them. The inner `Err` is the refusal:
    /// nothing was written; the caller asks [`Self::end_if_queued`].
    async fn open_stream(
        &mut self,
        authorization: &mut PreparedAuthorization,
        sent: &SentState,
        headers: RequestFields,
        end: bool,
    ) -> Result<Result<u32, Failure>, DriverError> {
        self.driver.handshake().await?;
        self.driver.flush_queued().await?;
        let PreparedAuthorization { permit, unit, .. } = authorization;
        let mut open = pin!(
            self.driver
                .open_fields(headers.pseudo, &headers.regular, end)
        );
        poll_fn(|task| {
            if locked(sent).begun {
                return open.as_mut().poll(task).map_ok(Ok);
            }
            let polled = permit.poll_start(|| {
                if let Some(mut unit) = unit.take() {
                    unit.use_one()
                        .expect("race authorization validated one reserved unit");
                }
                open.as_mut().poll(task)
            });
            match polled {
                Ok(polled) => polled.map_ok(Ok),
                Err(refusal) => Poll::Ready(Ok(Err(Failure::Gate(Box::new(refusal))))),
            }
        })
        .await
    }

    /// bn-1wv04: a refused stream whose `HEADERS` the driver has queued, none
    /// of them taken, ends the connection, so that they never leave; its
    /// other streams end as with a lost connection.
    fn end_if_queued(&self, sent: &SentState) -> Result<(), DriverError> {
        if locked(sent).id == 0 {
            return Ok(());
        }
        self.retire();
        Err(owner_terminated(
            "a request left the scope while its HEADERS waited to be written",
        ))
    }

    /// One exclusive race: all local validation and every stream's live
    /// authority/pass/stop authorization happen before the first `HEADERS`.
    /// The body of each request is then written without `END_STREAM`, every
    /// terminal frame is encoded into one held buffer, and that buffer is
    /// released through the driver's sole writer.
    #[allow(
        clippy::too_many_lines,
        reason = "the containment proof reads in wire order: authorize, stage, stop/refusal gate, release"
    )]
    async fn open_race(&mut self, cx: &Cx, race: RaceOpening) -> Result<(), DriverError> {
        let RaceOpening {
            streams,
            ready,
            ticket,
            deadline,
        } = race;
        let n = streams.len();
        let mut settlement = RaceSettlement::new(ready, n);
        let operation = ticket.cut(
            cx,
            asupersync::time::timeout_at(
                deadline,
                self.open_race_inner(cx, streams, &mut settlement),
            ),
        );
        let result = operation.await;
        if settlement.staged {
            // However it ended: the connection was this race's alone.
            self.retire();
        }
        match result {
            Err(stop) => {
                let release_started = settlement.cancel(cx, Failure::Stopped(Box::new(stop)));
                if release_started {
                    return Err(owner_terminated(
                        "stop interrupted the HTTP/2 terminal-frame release owner",
                    ));
                }
                Ok(())
            }
            Ok(Err(_)) => {
                let release_started = settlement.cancel(
                    cx,
                    Failure::Withheld(
                        "HTTP/2 race staging deadline elapsed before a terminal disposition"
                            .to_owned(),
                    ),
                );
                if release_started {
                    return Err(owner_terminated(
                        "deadline interrupted the HTTP/2 terminal-frame release owner",
                    ));
                }
                Ok(())
            }
            Ok(Ok(Err(error))) => {
                let release_started = settlement.cancel(
                    cx,
                    Failure::Unknown(format!("HTTP/2 race owner failed: {error}")),
                );
                if release_started {
                    Err(owner_terminated(
                        "driver failure interrupted the HTTP/2 terminal-frame release owner",
                    ))
                } else {
                    Err(error)
                }
            }
            Ok(Ok(Ok(()))) => Ok(()),
        }
    }

    /// Ends a staged race before its release: no request was complete.
    async fn withdraw_race(
        &mut self,
        cx: &Cx,
        ids: &[u32],
        settlement: &mut RaceSettlement,
        reason: String,
    ) -> Result<(), DriverError> {
        for id in ids {
            if self.streams.contains_key(id) {
                self.driver.reset_stream(*id, ErrorCode::Cancel).await?;
                self.remove(*id);
            }
        }
        self.retire();
        settlement.send(cx, Err(Failure::Withheld(reason)));
        Ok(())
    }

    #[allow(
        clippy::too_many_lines,
        reason = "the containment proof reads in wire order: authorize, stage, stop/refusal gate, release"
    )]
    async fn open_race_inner(
        &mut self,
        cx: &Cx,
        streams: Vec<RaceStream>,
        settlement: &mut RaceSettlement,
    ) -> Result<(), DriverError> {
        let n = streams.len();
        if self.retired.draining.load(Ordering::Acquire)
            || !self.streams.is_empty()
            || !self.waiting.is_empty()
        {
            settlement.send(cx, Err(self.unopened()));
            return Ok(());
        }
        let most = usize::try_from(self.driver.max_request_streams()).unwrap_or(usize::MAX);
        if n > most {
            settlement.send(
                cx,
                Err(Failure::Refused {
                    code: "race-over-concurrent-streams".to_owned(),
                    message: format!(
                        "the HTTP/2 peer permits {most} concurrent streams; the race needs {n} and is not split"
                    ),
                }),
            );
            return Ok(());
        }
        for stream in &streams {
            if stream.request.streaming {
                settlement.send(
                    cx,
                    Err(Failure::Refused {
                        code: "race-streaming-body".to_owned(),
                        message: "an HTTP/2 race requires a complete bounded request body"
                            .to_owned(),
                    }),
                );
                return Ok(());
            }
            let valid = self
                .driver
                .check_fields(
                    &stream.request.headers.pseudo,
                    &stream.request.headers.regular,
                )
                .and_then(|()| self.driver.check_fields(&[], &stream.request.trailers));
            if let Err(error) = valid {
                settlement.send(cx, Err(invalid_output(&error)));
                return Ok(());
            }
        }

        // Prepare every one-shot authorization before consuming any unit.
        // Only after every member passes do we atomically enter the commit
        // phase; no peer-visible request frame has been produced yet.
        let mut authorized = Vec::with_capacity(n);
        for stream in streams {
            let RaceStream {
                request,
                auth,
                inbox,
                sent,
                signal,
            } = stream;
            let authorization = match auth.prepare(&request) {
                Ok(authorization) => authorization,
                Err(error) => {
                    settlement.send(cx, Err(error));
                    return Ok(());
                }
            };
            authorized.push((request, inbox, sent, signal, authorization));
        }
        // bn-1wv04: together first, so that a scope change since the dial
        // refuses the race before any member's `HEADERS`.
        for (_, _, _, _, authorization) in &authorized {
            if let Err(refused) = authorization.recheck_scope() {
                settlement.send(cx, Err(refused));
                return Ok(());
            }
        }

        settlement.staged = true;
        self.driver.make_room_for_race(n);
        let mut staged = Vec::with_capacity(n);
        let mut ids = Vec::with_capacity(n);
        let mut clearance_leases = Vec::with_capacity(n);
        for (request, inbox, sent, signal, mut authorization) in authorized {
            let ticket = authorization.ticket.take();
            let clearance_lease = authorization.clearance.take();
            if let Some(lease) = &clearance_lease
                && let Err(error) = lease.revalidate()
            {
                settlement.send(
                    cx,
                    Err(Failure::Refused {
                        code: error.code().to_owned(),
                        message: error.to_string(),
                    }),
                );
                return Ok(());
            }
            let Request {
                headers,
                body,
                trailers,
                streaming,
            } = request;
            debug_assert!(!streaming, "validated before unit commit");
            self.driver.recorder_mut().opening = Some(WireRequest {
                sent: sent.clone(),
                ticket: ticket.clone(),
            });
            let method = headers.pseudo[0].value.as_bytes().to_vec();
            let opened = self
                .open_stream(&mut authorization, &sent, headers, false)
                .await;
            self.driver.recorder_mut().opening = None;
            let id = match opened {
                Ok(Ok(id)) => id,
                Ok(Err(refused)) => {
                    let ended = self.end_if_queued(&sent);
                    settlement.send(cx, Err(refused));
                    return ended;
                }
                Err(error @ DriverError::LocalProtocol { .. }) => {
                    settlement.send(cx, Err(invalid_output(&error)));
                    return Ok(());
                }
                Err(error) => return Err(error),
            };
            self.streams.insert(
                id,
                Active {
                    ticket,
                    inbox,
                    signal,
                    sent,
                    upload: None,
                    local_ended: false,
                    response: Validator::new(method),
                    starved_since: None,
                },
            );
            ids.push(id);
            staged.push((id, body, trailers));
            clearance_leases.push(clearance_lease);
        }

        // Bodies are complete input here. Drive peer flow-control frames if
        // a body exhausts its stream window, but never emit END_STREAM.
        //
        // bn-2f35r: nobody reads the responses before the release, so early
        // ones of a large race can fill even its own bound. That alone ends nothing: flow control does
        // not hold up WINDOW_UPDATE and PING, and a server that cannot send
        // DATA may turn to the uploads just then. One that waits until its
        // response is out never does, so it gets as long as for the PING.
        for (id, body, _) in &mut staged {
            let mut filled_since = None;
            while !body.is_empty() {
                let n = self
                    .driver
                    .available_send_capacity(*id)
                    .min(SEND_CHUNK)
                    .min(body.len());
                if n == 0 {
                    let event = if self.driver.withholds_credit() {
                        let since = *filled_since.get_or_insert_with(|| cx.now());
                        let next = self.driver.next_event();
                        let limit = since + RACE_READY_TIMEOUT;
                        let Ok(event) = asupersync::time::timeout_at(limit, next).await else {
                            let reason = RACE_FILLED.to_owned();
                            return self.withdraw_race(cx, &ids, settlement, reason).await;
                        };
                        event?
                    } else {
                        self.driver.next_event().await?
                    };
                    self.on_peer(event).await?;
                    if !self.streams.contains_key(id) {
                        settlement.send(
                            cx,
                            Err(Failure::Withheld(
                                "the peer ended a stream before the race release".to_owned(),
                            )),
                        );
                        return Ok(());
                    }
                    continue;
                }
                let bytes = body.split_to(n);
                self.driver.send_data(*id, bytes, false).await?;
                filled_since = None;
            }
        }

        let mut held = crate::replay::hold::HeldFrames::default();
        for (id, _, trailers) in &staged {
            if trailers.is_empty() {
                self.driver.stage_end_data(*id, &mut held)?;
            } else {
                self.driver.stage_end_fields(*id, trailers, &mut held)?;
            }
        }
        if held.end_streams() != n {
            settlement.send(
                cx,
                Err(Failure::Withheld(format!(
                    "staged {} terminal frames for {n} streams",
                    held.end_streams()
                ))),
            );
            return Ok(());
        }

        // This explicit scheduler boundary is what the deterministic lab
        // uses to deliver a stop after observing every partial stream and
        // before the one release write.
        yield_now().await;

        // The matching PING ACK is the protocol/state readiness barrier. TCP
        // and HTTP/2 ordering prove that the peer consumed every staged byte
        // before sending it, and that every earlier queued refusal/control
        // frame is read first. Raw frame/byte/time bounds fail closed, so
        // SETTINGS, WINDOW_UPDATE, padding and CONTINUATION overhead can
        // delay the barrier but can never hide a later RST_STREAM or GOAWAY.
        let peer_before = self.driver.peer_input();
        let ready_deadline = cx.now() + RACE_READY_TIMEOUT;
        let readiness_ping = self.driver.send_readiness_ping().await?;
        let readiness_failure = loop {
            let next = self.driver.next_event();
            let Ok(event) = asupersync::time::timeout_at(ready_deadline, next).await else {
                // Flow control does not hold up a PING, but a server may not
                // get to it while it cannot send: name both.
                let filled = if self.driver.withholds_credit() {
                    RACE_FILLED_THEN
                } else {
                    ""
                };
                break Some(format!(
                    "peer did not acknowledge the race readiness barrier within {} ms{filled}",
                    RACE_READY_TIMEOUT.as_millis()
                ));
            };
            let event = event?;
            if event.is_none() {
                break Some("the peer closed before the race readiness barrier".to_owned());
            }
            self.on_peer(event).await?;
            if ids.iter().any(|id| !self.streams.contains_key(id))
                || self.retired.draining.load(Ordering::Acquire)
            {
                break Some("the peer refused or ended the HTTP/2 race before release".to_owned());
            }
            let peer_now = self.driver.peer_input();
            let frames = peer_now.frames.saturating_sub(peer_before.frames);
            let bytes = peer_now.bytes.saturating_sub(peer_before.bytes);
            if frames > RACE_READY_MAX_FRAMES || bytes > RACE_READY_MAX_BYTES {
                break Some(format!(
                    "peer readiness exceeded {frames} frames/{bytes} bytes (limits {RACE_READY_MAX_FRAMES}/{RACE_READY_MAX_BYTES})"
                ));
            }
            if self.driver.take_readiness_ping_ack(readiness_ping) {
                break None;
            }
        };
        if let Some(reason) = readiness_failure {
            return self.withdraw_race(cx, &ids, settlement, reason).await;
        }
        let stopped = ids.iter().find_map(|id| {
            self.streams
                .get(id)
                .and_then(|stream| stream.ticket.as_deref())
                .and_then(|ticket| ticket.check().err())
        });
        if let Some(stop) = stopped {
            for id in &ids {
                if let Some(stream) = self.streams.get(id) {
                    stream.push(ResponseEvent::End(Err(Failure::Stopped(Box::new(
                        stop.clone(),
                    )))));
                }
            }
            for id in ids.iter().copied() {
                self.driver.reset_stream(id, ErrorCode::Cancel).await?;
                self.remove(id);
            }
            self.retire();
            settlement.send(
                cx,
                Ok(RaceReady {
                    ids,
                    final_frames: 0,
                    released_streams: 0,
                    ambiguous_streams: 0,
                    written: Some(0),
                    attempted: 0,
                    reason: Some("the HTTP/2 race stopped before release".to_owned()),
                    dispositions: vec![RaceDisposition::Withheld; n],
                    released_at: None,
                }),
            );
            return Ok(());
        }

        // Staging and peer readiness may cross a clearance deadline. Keep
        // every exact-record lease alive and revalidate the entire group at
        // the final all-or-none boundary before any END_STREAM is released.
        if let Some(error) = clearance_leases
            .iter()
            .flatten()
            .find_map(|lease| lease.revalidate().err())
        {
            let reason = format!("{}: {}", error.code(), error);
            for id in ids.iter().copied() {
                if self.streams.contains_key(&id) {
                    self.driver.reset_stream(id, ErrorCode::Cancel).await?;
                    self.remove(id);
                }
            }
            self.retire();
            settlement.send(
                cx,
                Ok(RaceReady {
                    ids,
                    final_frames: 0,
                    released_streams: 0,
                    ambiguous_streams: 0,
                    written: Some(0),
                    attempted: 0,
                    reason: Some(reason),
                    dispositions: vec![RaceDisposition::Withheld; n],
                    released_at: None,
                }),
            );
            return Ok(());
        }

        let released_at = self.driver.clock().monotonic();
        settlement.begin_release(&ids, held.byte_len(), released_at);
        let outcome = self.driver.release_held(&held).await?;
        let dispositions = match outcome.state {
            super::driver::ReleaseState::Complete | super::driver::ReleaseState::FlushError => {
                vec![RaceDisposition::Released; n]
            }
            super::driver::ReleaseState::ShortWrite => (0..n)
                .map(|index| {
                    if index < outcome.complete_streams {
                        RaceDisposition::Released
                    } else {
                        RaceDisposition::Withheld
                    }
                })
                .collect(),
            super::driver::ReleaseState::WriteError => {
                vec![RaceDisposition::Ambiguous; n]
            }
        };
        if outcome.state != super::driver::ReleaseState::Complete {
            let reason = outcome.reason.clone().unwrap_or_else(|| {
                "the HTTP/2 terminal-frame release ended without a confirmed result".to_owned()
            });
            for (id, disposition) in ids.iter().zip(&dispositions) {
                if let Some(stream) = self.streams.get(id) {
                    let failure = match disposition {
                        RaceDisposition::Released | RaceDisposition::Ambiguous => {
                            Failure::Unknown(format!("terminal-frame release outcome: {reason}"))
                        }
                        RaceDisposition::Withheld => Failure::Withheld(format!(
                            "the terminal frame was not accepted after a short release write: {reason}"
                        )),
                    };
                    stream.push(ResponseEvent::End(Err(failure)));
                }
            }
        }
        for ((id, _, trailers), disposition) in staged.iter().zip(&dispositions) {
            if *disposition != RaceDisposition::Withheld
                && let Some(stream) = self.streams.get_mut(id)
            {
                stream.local_ended = true;
                // Only a completely accepted terminal frame proves that its
                // trailer fields were sent. A write error is ambiguous.
                record_race_trailers(&stream.sent, trailers, *disposition);
            }
        }
        self.retire();
        settlement.send(
            cx,
            Ok(RaceReady {
                ids,
                final_frames: outcome.terminal_frames,
                released_streams: outcome.complete_streams,
                ambiguous_streams: outcome.ambiguous_streams,
                written: outcome.written,
                attempted: outcome.attempted,
                reason: outcome.reason,
                dispositions,
                released_at: Some(released_at),
            }),
        );
        Ok(())
    }

    async fn upload_one(&mut self, cx: &Cx) -> Result<bool, DriverError> {
        for _ in 0..self.uploads.len() {
            let Some(id) = self.uploads.pop_front() else {
                break;
            };
            let Some(stream) = self.streams.get_mut(&id) else {
                continue;
            };
            let Some(piece) = &mut stream.upload else {
                continue;
            };
            if stream.inbox.closed.load(Ordering::Acquire) {
                continue;
            }
            if piece.done.as_ref().is_some_and(oneshot::Sender::is_closed) {
                stream.upload = None;
                continue;
            }
            if let Err(error) = check_stop(stream.ticket.as_deref()) {
                stream.push(ResponseEvent::End(Err(error)));
                self.driver.reset_stream(id, ErrorCode::Cancel).await?;
                self.remove(id);
                return Ok(true);
            }
            if !piece.body.is_empty() {
                let n = self
                    .driver
                    .available_send_capacity(id)
                    .min(SEND_CHUNK)
                    .min(piece.body.len());
                if n == 0 {
                    self.uploads.push_back(id);
                    continue;
                }
                let bytes = piece.body.split_to(n);
                let end =
                    piece.body.is_empty() && piece.end.as_ref().is_some_and(Headers::is_empty);
                self.driver.send_data(id, bytes, end).await?;
                if end {
                    piece.end = None;
                    stream.local_ended = true;
                }
                self.uploads.push_back(id);
                return Ok(true);
            }
            if let Some(trailers) = piece.end.take() {
                if trailers.is_empty() {
                    self.driver.send_data(id, Bytes::new(), true).await?;
                } else {
                    match self.driver.send_fields(id, None, &trailers, true).await {
                        Err(
                            error @ (DriverError::OutputTooLarge { .. }
                            | DriverError::LocalProtocol { .. }),
                        ) => {
                            stream
                                .push(ResponseEvent::End(Err(Failure::Unknown(error.to_string()))));
                            self.driver
                                .reset_stream(id, ErrorCode::InternalError)
                                .await?;
                            self.remove(id);
                            return Ok(true);
                        }
                        result => result?,
                    }
                    locked(&stream.sent).trailers = Some(trailers);
                }
                stream.local_ended = true;
            }
            if let Some(done) = piece.done.take() {
                let _ = done.send(cx, ());
            }
            stream.upload = None;
            return Ok(true);
        }
        Ok(false)
    }

    fn remove(&mut self, id: u32) -> Option<Active> {
        self.uploads.retain(|queued| *queued != id);
        self.driver.recorder_mut().by_id.remove(&id);
        let stream = self.streams.remove(&id)?;
        self.finished.push(stream.inbox.clone());
        Some(stream)
    }

    async fn on_peer(&mut self, event: Option<Event>) -> Result<(), DriverError> {
        let Some(event) = event else { return Ok(()) };
        let (id, result) = match event {
            Event::Head {
                stream_id: id,
                headers,
                raw,
                informational: false,
                ..
            } => {
                let Some(stream) = self.streams.get_mut(&id) else {
                    return Ok(());
                };
                if raw
                    .frames()
                    .first()
                    .is_some_and(|frame| frame.flags() & 1 == 0)
                {
                    self.driver.defer_receive_capacity(id)?;
                }
                (id, stream.response.head(headers, &raw).map(Some))
            }
            Event::Head {
                stream_id: id,
                headers,
                raw,
                informational: true,
                ..
            } => {
                let Some(stream) = self.streams.get(&id) else {
                    return Ok(());
                };
                (id, stream.response.interim(headers, &raw).map(Some))
            }
            Event::BodyChunk {
                stream_id: id,
                bytes,
            } => {
                let Some(stream) = self.streams.get_mut(&id) else {
                    return Ok(());
                };
                if !bytes.is_empty() {
                    stream.starved_since = None;
                }
                (
                    id,
                    stream
                        .response
                        .data(bytes.len())
                        .map(|()| Some(ResponseEvent::Data(BytesMut::from(bytes.as_ref())))),
                )
            }
            Event::Trailers {
                stream_id: id,
                headers,
                raw,
            } => {
                let Some(stream) = self.streams.get_mut(&id) else {
                    return Ok(());
                };
                (id, stream.response.trailers(headers, &raw).map(|()| None))
            }
            Event::End { stream_id, outcome } => {
                return self.finish_response(stream_id, outcome).await;
            }
            Event::GoAway { .. } | Event::ConnectionEnd(_) => {
                self.retire();
                return Ok(());
            }
            _ => return Ok(()),
        };
        match result {
            Err(reason) => self.invalid_response(id, reason).await?,
            Ok(Some(event)) => {
                if !self.streams[&id].push(event) {
                    tracing::info!(stream_id = id, "no room for the head of a response");
                    self.driver.reset_stream(id, ErrorCode::Cancel).await?;
                    if let Some(stream) = self.remove(id) {
                        stream.push(ResponseEvent::End(Err(Failure::SlowClient)));
                    }
                }
            }
            Ok(None) => {}
        }
        Ok(())
    }

    async fn finish_response(&mut self, id: u32, outcome: StreamEnd) -> Result<(), DriverError> {
        let Some(mut stream) = self.remove(id) else {
            return Ok(());
        };
        let result = match outcome {
            StreamEnd::Complete => match stream.response.end() {
                Ok(end) => {
                    stream.push(ResponseEvent::End(Ok(Box::new(end))));
                    if !stream.local_ended {
                        self.driver.reset_stream(id, ErrorCode::NoError).await?;
                    }
                    return Ok(());
                }
                Err(reason) => {
                    stream.push(ResponseEvent::End(Err(Failure::Invalid(reason))));
                    return self
                        .driver
                        .reset_peer_error(id, ErrorCode::ProtocolError)
                        .await;
                }
            },
            StreamEnd::Unprocessed {
                last_stream_id,
                code,
            } => Err(Failure::Unprocessed {
                stream_id: id,
                last_stream_id,
                code,
            }),
            StreamEnd::HeadersTooLarge { bytes, limit } => {
                Err(Failure::HeadersTooLarge { bytes, limit })
            }
            // bn-23vf: the gate's cut of the connection.
            StreamEnd::Interrupted { .. } if self.driver.gate_cut() => Err(Failure::SandboxGate),
            StreamEnd::Interrupted { reason, .. } | StreamEnd::Refused { reason } => {
                Err(Failure::Unknown(reason))
            }
        };
        stream.push(ResponseEvent::End(result));
        Ok(())
    }

    /// A stream's failure from the driver's `error`: the gate's cut when the
    /// gate refused the I/O that ended the connection (bn-23vf).
    fn write_failure(&self, error: &DriverError) -> Failure {
        if self.driver.gate_cut() {
            Failure::SandboxGate
        } else {
            Failure::Unknown(error.to_string())
        }
    }

    async fn invalid_response(&mut self, id: u32, reason: &'static str) -> Result<(), DriverError> {
        if let Some(stream) = self.remove(id) {
            stream.push(ResponseEvent::End(Err(Failure::Invalid(reason))));
        }
        self.driver
            .reset_peer_error(id, ErrorCode::ProtocolError)
            .await
    }
}

#[cfg(test)]
mod memory_tests;
#[cfg(test)]
mod start_tests;

#[cfg(test)]
mod race_result_tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use asupersync::lab::{LabConfig, run_async_under_lab_with_config};

    use super::*;

    #[test]
    fn race_trailer_capture_requires_a_confirmed_terminal_frame() {
        let mut trailers = Headers::default();
        trailers.push("x-proof", "value");
        for disposition in [RaceDisposition::Withheld, RaceDisposition::Ambiguous] {
            let sent = SentState::default();
            record_race_trailers(&sent, &trailers, disposition);
            assert!(locked(&sent).trailers.is_none());
        }
        let sent = SentState::default();
        record_race_trailers(&sent, &trailers, RaceDisposition::Released);
        assert_eq!(locked(&sent).trailers.as_ref(), Some(&trailers));
    }

    struct OwnerSocketDrop(Arc<AtomicBool>);

    impl Drop for OwnerSocketDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    struct OwnerTaskState {
        settlement: RaceSettlement,
        _socket: OwnerSocketDrop,
    }

    #[test]
    fn actual_race_opening_sender_loss_is_distinct_and_drops_owner_resources() {
        let config = LabConfig::new(0x5a84).worker_count(1).max_steps(10_000);
        let ((), report) = run_async_under_lab_with_config(config, |cx| async move {
            let (ready, mut result) = oneshot::channel();
            let socket_dropped = Arc::new(AtomicBool::new(false));
            let mut owner = OwnerTaskState {
                settlement: RaceSettlement::new(ready, 2),
                _socket: OwnerSocketDrop(Arc::clone(&socket_dropped)),
            };
            owner
                .settlement
                .begin_release(&[1, 3], 18, Duration::from_millis(7));

            // This is the exact sender owned by RaceOpening's settlement.
            // Losing the owner future drops it and the socket together.
            drop(owner);
            let Err(error) = recv_race_ready(&cx, &mut result).await else {
                panic!("owner channel closure is not a disposition");
            };
            assert!(matches!(error, Failure::OwnerResultLost));
            assert!(socket_dropped.load(Ordering::SeqCst));
        });
        assert!(report.quiescent, "{report:?}");
    }
}

#[cfg(test)]
mod write_time_tests {
    use std::sync::atomic::AtomicU64;

    use time::OffsetDateTime;

    use super::*;
    use crate::clock::Clock;

    /// A clock that reads one second later at each reading.
    #[derive(Debug, Default)]
    struct Ticking(AtomicU64);

    impl Clock for Ticking {
        fn now_utc(&self) -> OffsetDateTime {
            let n = self.0.fetch_add(1, Ordering::SeqCst);
            OffsetDateTime::from_unix_timestamp(i64::try_from(n).expect("small")).expect("time")
        }

        fn monotonic(&self) -> Duration {
            Duration::from_secs(self.0.load(Ordering::SeqCst))
        }
    }

    fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> RawFrame {
        let len = u32::try_from(payload.len()).expect("small");
        let mut bytes = len.to_be_bytes()[1..].to_vec();
        bytes.extend_from_slice(&[kind, flags]);
        bytes.extend_from_slice(&stream.to_be_bytes());
        bytes.extend_from_slice(payload);
        RawFrame::from_bytes(Direction::Sent, Bytes::from(bytes))
    }

    /// bn-2xo4j: an HTTP/2 request's write interval. It began when the
    /// frame that opens its stream was about to be written, before any byte
    /// of it went (a peer can act on the request before the writer reads
    /// its clock again), and it finished when the frame that ends the
    /// stream had been written (the window opens there). The clock here
    /// moves a second at each reading: the first reading and the last.
    #[test]
    fn a_streams_write_time_is_read_before_its_opening_frame_is_written() {
        let clock = Arc::new(Ticking::default());
        let mut recorder = WireRecorder {
            clock: Some(clock.clone()),
            ..WireRecorder::default()
        };
        let sent = SentState::default();
        recorder.opening = Some(WireRequest {
            sent: sent.clone(),
            ticket: None,
        });
        // HEADERS (END_HEADERS), then DATA (END_STREAM).
        let headers = frame(1, 4, 1, b"h");
        let data = frame(0, 1, 1, b"body");
        recorder
            .record(Evidence::FrameAttempt(&headers))
            .expect("attempt");
        recorder.record(Evidence::Frame(&headers)).expect("headers");
        assert!(!locked(&sent).body_done);
        recorder
            .record(Evidence::FrameAttempt(&data))
            .expect("attempt");
        recorder.record(Evidence::Frame(&data)).expect("data");
        let sent = locked(&sent);
        assert!(sent.body_done && sent.head_done);
        assert_eq!(sent.began_at, OffsetDateTime::from_unix_timestamp(0).ok());
        assert_eq!(
            sent.body_done_at,
            OffsetDateTime::from_unix_timestamp(1).ok()
        );
        assert_eq!(
            clock.0.load(Ordering::SeqCst),
            2,
            "read at the opening and at the end"
        );
    }
}
