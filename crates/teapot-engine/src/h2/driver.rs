//! Supplied-stream HTTP/2 connection driver.
//!
//! A [`Driver`] is the only owner of its transport, sans-I/O connection and
//! writer. Application adapters drive it through `&mut self`; no frame can be
//! written around SETTINGS/PING acknowledgements or future held race frames.
//! Received bytes are recorded before `Connection::process_frame`, and all
//! peer-controlled buffers have explicit bounds.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::future::{Future, pending, poll_fn};
use std::io;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use asupersync::bytes::Bytes;
use asupersync::http::h2::connection::{CLIENT_PREFACE, ReceivedFrame, RstStreamRateLimit};
use asupersync::http::h2::frame::{ContinuationFrame, PingFrame, WindowUpdateFrame};
use asupersync::http::h2::{
    Connection, ConnectionState, ErrorCode, Frame, H2Error, Header, Setting, Settings,
};
use asupersync::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use asupersync::types::Time;
use teapot_store::config::proxy::ProxySettings;

use crate::clock::SharedClock;
use crate::replay::hold::HeldFrames;
use crate::stream::{Position, ReadVerdict, classify_read_error, read_some};

use super::field_bytes::{FieldDecoder, literal_fields};
use super::raw::{self, DecodedFrame, FrameReadError, RawFrame, ReadFailure};
use teapot_core::flow::Headers;

const MAX_GOAWAY_DEBUG: usize = 256;
const MAX_HEADER_BLOCK_BYTES: usize = 256 * 1024;
/// Most bytes of a server's header list that are decoded, also if teapot takes fewer
/// (bn-1j3ob).
///
/// Every block changes the HPACK table of its connection, so one that is too large has
/// to be decoded to its end: only then can its stream end alone. This is four times the
/// most that teapot's limit can be set to and that a browser advertises, so it is past
/// what a server sends in good faith. Beyond it the connection ends: one byte of a block
/// can stand for 4 KiB of the table, so without a bound a block would become 1 GiB.
///
/// `shared_room` (bn-1i0dv) does not count these bytes. They do not wait for a client: a
/// block is decoded, judged and dropped in one step without an `await`, before the reset
/// is written, which can take as long as the server likes to not read. So there are at
/// most as many at a time as worker threads, however many connections a server has. How
/// often is bounded by `Limits::max_resets_per_second`.
const MAX_DECODED_LIST: u32 = 1024 * 1024;
/// Largest plaintext terminal-frame bundle released through one transport
/// write. Larger races are refused before their `END_STREAM` frames move.
pub(crate) const MAX_RACE_RELEASE_BYTES: usize = 256 * 1024;

/// How the connection's single terminal-frame write ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReleaseState {
    Complete,
    ShortWrite,
    WriteError,
    FlushError,
}

/// Honest accounting for the irreversible terminal-frame write.
///
/// `written` is absent when the writer returned an error: even though the
/// `AsyncWrite` contract confirms no prefix, a concrete transport may have
/// accepted bytes before surfacing that error. Such streams are therefore
/// outcome-ambiguous rather than withheld.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReleaseOutcome {
    pub(crate) state: ReleaseState,
    pub(crate) written: Option<usize>,
    pub(crate) attempted: usize,
    pub(crate) terminal_frames: usize,
    pub(crate) complete_streams: usize,
    pub(crate) ambiguous_streams: usize,
    pub(crate) reason: Option<String>,
}

/// Cumulative complete peer frames and their encoded bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PeerInput {
    pub(crate) frames: u64,
    pub(crate) bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReadinessPing {
    opaque: [u8; 8],
    acked: bool,
}

/// The local role of a supplied-stream connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Accept requests from a client.
    Server,
    /// Send requests to an upstream server.
    Client,
}

/// Reviewed resource policy for one connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Simultaneously active peer streams.
    pub max_concurrent_streams: u32,
    /// Decoded HPACK list size, including RFC 7541 per-field overhead.
    pub max_header_list_bytes: u32,
    /// Peer resets and peer-induced stream errors accepted per second.
    pub max_resets_per_second: u32,
    /// CONTINUATION frames accepted after one HEADERS frame.
    pub max_continuation_frames: u32,
    /// Per-stream initial receive window.
    pub initial_window_bytes: u32,
    /// Maximum idle time inside an unfinished header block.
    pub continuation_timeout: Duration,
    /// PING, unsolicited SETTINGS and `WINDOW_UPDATE`, PRIORITY, unknown and
    /// empty DATA frames accepted beyond what the connection's streams, DATA
    /// and time pay for.
    pub max_overhead_frames: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self::from_proxy(&ProxySettings::default())
    }
}

impl Limits {
    /// Extract the native HTTP/2 policy from validated proxy settings.
    #[must_use]
    pub const fn from_proxy(proxy: &ProxySettings) -> Self {
        Self {
            max_concurrent_streams: proxy.h2_max_concurrent_streams,
            max_header_list_bytes: proxy.h2_max_header_list_bytes,
            max_resets_per_second: proxy.h2_max_resets_per_second,
            max_continuation_frames: proxy.h2_max_continuation_frames,
            initial_window_bytes: proxy.h2_initial_window_bytes,
            continuation_timeout: proxy.h2_continuation_timeout,
            max_overhead_frames: proxy.h2_max_overhead_frames,
        }
    }

    fn settings(self, role: Role) -> Settings {
        let mut settings = match role {
            Role::Server => Settings::server(),
            Role::Client => Settings::client(),
        };
        settings.enable_push = false;
        settings.max_concurrent_streams = self.max_concurrent_streams;
        settings.max_header_list_size = self.max_decoded_list(role);
        settings.initial_window_size = self.initial_window_bytes;
        settings.max_frame_size = 16 * 1024;
        settings.continuation_timeout_ms =
            u64::try_from(self.continuation_timeout.as_millis()).unwrap_or(u64::MAX);
        settings
    }

    /// Where decoding a header list stops, which ends the connection.
    fn max_decoded_list(self, role: Role) -> u32 {
        match role {
            Role::Server => self.max_header_list_bytes,
            Role::Client => self.max_header_list_bytes.max(MAX_DECODED_LIST),
        }
    }

    fn max_header_block_bytes(self) -> usize {
        usize::try_from(self.max_header_list_bytes)
            .unwrap_or(MAX_HEADER_BLOCK_BYTES)
            .saturating_mul(4)
            .min(MAX_HEADER_BLOCK_BYTES)
    }
}

/// Raw evidence emitted before the connection state machine advances.
#[derive(Debug)]
pub enum Evidence<'a> {
    /// The server role's exact client preface.
    ClientPreface(&'a [u8]),
    /// The client role is about to write the complete client preface.
    ClientPrefaceAttempt(&'a [u8]),
    /// Exact outbound client-preface prefix confirmed before a failed write.
    ClientPrefacePartial {
        /// Bytes confirmed by successful write calls.
        bytes: &'a [u8],
        /// Stable transport failure detail.
        reason: &'a str,
    },
    /// The complete client preface was accepted by the supplied stream.
    ClientPrefaceSent(&'a [u8]),
    /// One complete received or sent frame.
    Frame(&'a RawFrame),
    /// A complete outbound frame removed from the sans-I/O queue but not yet
    /// confirmed on the supplied stream.
    FrameAttempt(&'a RawFrame),
    /// An outbound frame whose write ended after only a prefix reached the
    /// supplied stream.
    FramePartial {
        /// The complete frame that was attempted.
        frame: &'a RawFrame,
        /// Exact prefix length confirmed by successful write calls.
        written: usize,
        /// Stable transport failure detail.
        reason: &'a str,
    },
    /// Bytes received but not emitted as a complete frame.
    Incomplete {
        /// Exact un-emitted bytes.
        bytes: &'a [u8],
        /// Why framing ended.
        reason: &'a str,
    },
    /// Final classified connection outcome.
    ConnectionEnd(&'a ConnectionEnd),
}

/// A recorder failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("HTTP/2 evidence recorder: {0}")]
pub struct RecordError(pub String);

/// Destination for exact wire evidence and the terminal reason.
pub trait Recorder {
    /// Persist or enqueue one observation.
    ///
    /// # Errors
    ///
    /// The evidence could not be retained.
    fn record(&mut self, evidence: Evidence<'_>) -> Result<(), RecordError>;

    /// The supplied stream took the first bytes of `frame`; the rest may
    /// still wait.
    fn frame_begun(&mut self, _frame: &RawFrame) {}
}

/// Recorder for callers that do not yet persist raw evidence.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopRecorder;

impl Recorder for NoopRecorder {
    fn record(&mut self, _evidence: Evidence<'_>) -> Result<(), RecordError> {
        Ok(())
    }
}

/// Decision at the seam where the client-facing adapter will attach its gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateDecision {
    /// Continue the stream.
    Allow,
    /// Refuse this stream before application work.
    Refuse {
        /// Stable reason recorded on the stream.
        reason: String,
    },
}

/// Per-stream admission seam.
pub trait StreamGate {
    /// Decide one initial received head.
    fn admit(&mut self, stream_id: u32, headers: &[Header]) -> GateDecision;
}

/// Default seam used until a later relay bone supplies the real gate.
#[derive(Debug, Default, Clone, Copy)]
pub struct AllowAll;

impl StreamGate for AllowAll {
    fn admit(&mut self, _stream_id: u32, _headers: &[Header]) -> GateDecision {
        GateDecision::Allow
    }
}

/// Exact frames making one HPACK field block, in receive order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderBlock {
    opaque_values: BTreeMap<usize, Vec<u8>>,
    frames: Vec<RawFrame>,
    bytes: usize,
}

impl HeaderBlock {
    pub(crate) fn field_value<'a>(&'a self, index: usize, header: &'a Header) -> &'a [u8] {
        self.opaque_values
            .get(&index)
            .map_or(header.value.as_bytes(), Vec::as_slice)
    }

    /// HEADERS followed by its zero or more CONTINUATION frames.
    #[must_use]
    pub fn frames(&self) -> &[RawFrame] {
        &self.frames
    }

    /// Exact wire bytes retained for the block.
    #[must_use]
    pub const fn byte_len(&self) -> usize {
        self.bytes
    }
}

/// Why one stream ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamEnd {
    /// `END_STREAM` arrived normally.
    Complete,
    /// The peer reset or the connection ended before `END_STREAM`.
    Interrupted {
        /// HTTP/2 error code when one exists.
        code: Option<ErrorCode>,
        /// Stable detail retained on the flow.
        reason: String,
    },
    /// The peer's GOAWAY guarantees it did not process this stream.
    Unprocessed {
        /// Highest stream the peer may have processed.
        last_stream_id: u32,
        /// GOAWAY error code.
        code: ErrorCode,
    },
    /// The admission seam refused the initial head.
    Refused {
        /// Gate reason.
        reason: String,
    },
    /// The server sent a larger head, informational response or trailers than teapot
    /// takes; teapot reset the stream.
    HeadersTooLarge {
        /// Size of the header list (RFC 9113 section 6.5.2).
        bytes: usize,
        /// [`Limits::max_header_list_bytes`].
        limit: u32,
    },
}

/// Source of a caller-supplied read deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeadlineKind {
    /// No complete frame arrived before a connection idle limit.
    Idle,
    /// A response head did not arrive in time.
    ResponseHead,
    /// A body made no progress in time.
    Body,
    /// Graceful shutdown exceeded its allowance.
    Shutdown,
}

/// Final connection classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionEnd {
    /// EOF at a frame boundary with no active streams.
    Clean,
    /// The local owner deliberately shut the connection down.
    LocalShutdown,
    /// The connection task was cancelled (`io::ErrorKind::Interrupted`).
    Cancelled,
    /// A caller-supplied deadline elapsed.
    Deadline(DeadlineKind),
    /// Transport ended or failed with active streams.
    Interrupted {
        /// Stable I/O detail.
        reason: String,
    },
    /// Peer input violated HTTP/2 or a resource bound.
    Protocol {
        /// GOAWAY error code.
        code: ErrorCode,
        /// Stable detail.
        reason: String,
    },
    /// The peer sent GOAWAY.
    PeerGoAway {
        /// Highest peer-processed stream.
        last_stream_id: u32,
        /// Peer's error code.
        code: ErrorCode,
        /// Bounded peer debug data.
        debug_data: Bytes,
    },
}

/// Semantic events exposed to client/upstream adapters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// One observed PING ACK. Readiness accepts only the current issued
    /// unpredictable challenge; unsolicited and stale ACKs remain events but
    /// cannot settle that barrier.
    ReadinessAck([u8; 8]),
    /// Initial request/response headers, including informational responses.
    Head {
        /// HTTP/2 stream identifier.
        stream_id: u32,
        /// Ordered decoded semantic fields.
        headers: Vec<Header>,
        /// Authoritative received HPACK bytes and fragment boundaries.
        raw: HeaderBlock,
        /// True for a 1xx response head.
        informational: bool,
        /// Result of the admission seam.
        admission: GateDecision,
    },
    /// One bounded DATA payload.
    BodyChunk {
        /// HTTP/2 stream identifier.
        stream_id: u32,
        /// Payload after HTTP/2 padding is removed.
        bytes: Bytes,
    },
    /// Trailing fields.
    Trailers {
        /// HTTP/2 stream identifier.
        stream_id: u32,
        /// Ordered decoded fields.
        headers: Vec<Header>,
        /// Authoritative received HPACK bytes and fragment boundaries.
        raw: HeaderBlock,
    },
    /// One stream ended, normally or otherwise.
    End {
        /// HTTP/2 stream identifier.
        stream_id: u32,
        /// Completion classification.
        outcome: StreamEnd,
    },
    /// Peer flow-control settings changed; retry blocked stream producers.
    /// Emitted only after opting in to bounded streaming.
    SendCapacityChanged,
    /// The peer started connection shutdown.
    GoAway {
        /// Highest stream the peer may have processed.
        last_stream_id: u32,
        /// Peer error code.
        code: ErrorCode,
        /// Bounded peer debug data.
        debug_data: Bytes,
    },
    /// The connection has ended; no later event will be produced.
    ConnectionEnd(ConnectionEnd),
}

/// Driver misuse or a local facility failure.
#[derive(Debug, thiserror::Error)]
pub enum DriverError {
    /// Called outside an asupersync task where deadlines cannot be armed.
    #[error("HTTP/2 driver requires an asupersync task context")]
    MissingContext,
    /// Raw evidence could not be retained.
    #[error(transparent)]
    Record(#[from] RecordError),
    /// The operating system could not supply a fresh readiness challenge.
    #[error("HTTP/2 readiness challenge generation failed: {0}")]
    ReadinessRandom(String),
    /// A locally produced frame or stream transition was invalid.
    #[error("HTTP/2 local operation ({code}); {reason}")]
    LocalProtocol {
        /// Protocol error code.
        code: ErrorCode,
        /// Error detail.
        reason: String,
    },
    /// One outbound chunk was above the bounded writer contract.
    #[error("HTTP/2 outbound chunk is {got} bytes; maximum is {limit}")]
    OutputTooLarge {
        /// Supplied bytes.
        got: usize,
        /// Accepted bytes.
        limit: usize,
    },
    /// A mutating operation was attempted after the connection's one terminal
    /// outcome had been recorded.
    #[error("HTTP/2 connection already ended: {outcome:?}")]
    Terminated {
        /// Stable terminal outcome.
        outcome: ConnectionEnd,
    },
    /// The transport failed while writing local output.
    #[error("HTTP/2 write failed after {written}/{attempted} bytes: {source}")]
    Write {
        /// Underlying transport error.
        #[source]
        source: io::Error,
        /// Bytes confirmed by successful write calls.
        written: usize,
        /// Bytes requested for this frame or transport operation.
        attempted: usize,
    },
}

#[derive(Debug, Clone, Copy)]
struct OperationDeadline {
    at: Time,
    kind: DeadlineKind,
}

#[derive(Debug, Default)]
struct StreamMeta {
    final_head_seen: bool,
}

#[derive(Debug)]
struct HeaderBuilder {
    opaque_values: BTreeMap<usize, Vec<u8>>,
    stream_id: u32,
    continuations: u32,
    bytes: usize,
    frames: Vec<RawFrame>,
}

impl HeaderBuilder {
    fn new(frame: RawFrame) -> Self {
        Self {
            opaque_values: BTreeMap::new(),
            stream_id: frame.stream_id(),
            continuations: 0,
            bytes: frame.bytes().len(),
            frames: vec![frame],
        }
    }

    fn push(&mut self, frame: RawFrame) {
        self.continuations = self.continuations.saturating_add(1);
        self.bytes = self.bytes.saturating_add(frame.bytes().len());
        self.frames.push(frame);
    }

    fn finish(self) -> HeaderBlock {
        HeaderBlock {
            opaque_values: self.opaque_values,
            frames: self.frames,
            bytes: self.bytes,
        }
    }
}

/// Overhead frames each new request stream pays for. Firefox sends one
/// `WINDOW_UPDATE` with every request (bn-1vpuh).
const OVERHEAD_PER_STREAM: u32 = 4;
/// Bytes of DATA, sent or received, that pay for one overhead frame.
const OVERHEAD_DATA_BYTES: u64 = 16 * 1024;
/// Overhead frames each second pays for, as for the pings of a quiet
/// connection.
const OVERHEAD_PER_SECOND: u64 = 4;

/// The overhead frames a connection has not paid for yet. Its work (streams,
/// DATA, time) takes from the count, so a long connection does not add up to
/// the limit, and a flood without work reaches it. Nothing is saved up: the
/// count stops at zero, so a flood after much work ends as early.
///
/// Only work that was done pays, never work that was asked for: a request once
/// the adapter took it on ([`Driver::request_accepted`]) or, for a client, once
/// its HEADERS went out; DATA once it was written, or was read for a stream
/// that is still open.
struct Overhead {
    unpaid: u32,
    /// DATA bytes since the last frame they paid for.
    data: u64,
    /// Up to when time has paid.
    paid_until: Time,
}

impl Overhead {
    const fn new(now: Time) -> Self {
        Self {
            unpaid: 0,
            data: 0,
            paid_until: now,
        }
    }

    const fn pay(&mut self, frames: u32) {
        self.unpaid = self.unpaid.saturating_sub(frames);
    }

    const fn stream(&mut self) {
        self.pay(OVERHEAD_PER_STREAM);
    }

    fn data(&mut self, bytes: usize) {
        self.data = self.data.saturating_add(bytes as u64);
        let frames = self.data / OVERHEAD_DATA_BYTES;
        self.data %= OVERHEAD_DATA_BYTES;
        self.pay(u32::try_from(frames).unwrap_or(u32::MAX));
    }

    /// Counts one overhead frame; `false` when `limit` are unpaid already.
    fn count(&mut self, now: Time, limit: u32) -> bool {
        let seconds = now.duration_since(self.paid_until) / 1_000_000_000;
        if seconds > 0 {
            self.paid_until = self.paid_until + Duration::from_secs(seconds);
            let frames = seconds.saturating_mul(OVERHEAD_PER_SECOND);
            self.pay(u32::try_from(frames).unwrap_or(u32::MAX));
        }
        if self.unpaid >= limit {
            return false;
        }
        self.unpaid += 1;
        true
    }
}

struct BoundedStreaming {
    sent_connection_credit: u64,
    sent_stream_credit: BTreeMap<u32, u64>,
    recently_closed: VecDeque<u32>,
    write_timeout: Option<Duration>,
}

impl BoundedStreaming {
    fn reset(&mut self, id: u32) {
        self.sent_stream_credit.remove(&id);
    }

    fn ended(&mut self, id: u32, limit: u32) {
        if !self.sent_stream_credit.contains_key(&id) {
            return;
        }
        // A peer can update a stream after we have sent its END_STREAM.
        // Keep only a bounded history, separate from the active streams.
        self.recently_closed.push_back(id);
        if self.recently_closed.len() > limit as usize
            && let Some(old) = self.recently_closed.pop_front()
        {
            self.reset(old);
        }
    }
}

/// The least that one connection may store and have promised to its peer.
pub(crate) const RECEIVE_BOUND: u64 = 16 * 1024 * 1024;
/// The most that the early responses of a race may take.
pub(crate) const RACE_BOUND: u64 = 64 * 1024 * 1024;
/// Connection credit goes out in steps of at least this much, unless the peer
/// has less than one frame left.
const CREDIT_STEP: u64 = 32 * 1024;
pub(crate) const FRAME: u64 = 16 * 1024;

/// bn-2f35r: the memory bound of one connection's received DATA.
///
/// What consumers have not taken yet, and the connection credit the peer still
/// has, stay together within `bound`. Below it, credit goes back when DATA
/// arrives, so a slow stream does not stop the others; at it, only when a
/// consumer takes DATA. The protocol core gives credit back on arrival; its
/// connection updates are taken out of the output here and paid out as the
/// bound allows.
struct ReceiveBudget {
    bound: u64,
    /// Bytes that consumers have not taken yet, counted by the adapter.
    stored: Arc<AtomicUsize>,
    /// The DATA frame just read, which the adapter has not counted yet.
    arriving: u64,
    /// Connection credit the peer has.
    out: u64,
    /// Credit the core gave back that has not gone out.
    owed: u64,
}

impl ReceiveBudget {
    /// The credit to send now, if any.
    fn payable(&self) -> Option<u32> {
        let stored = self.stored.load(Ordering::SeqCst) as u64;
        let used = stored
            .saturating_add(self.arriving)
            .saturating_add(self.out);
        let credit = self.owed.min(self.bound.saturating_sub(used));
        (credit > 0 && (credit == self.owed || credit >= CREDIT_STEP || self.out < FRAME))
            .then(|| u32::try_from(credit).unwrap_or(u32::MAX >> 1))
    }

    fn pay(&mut self) -> Option<Frame> {
        let credit = self.payable()?;
        self.owed -= u64::from(credit);
        self.out += u64::from(credit);
        Some(Frame::WindowUpdate(WindowUpdateFrame::new(0, credit)))
    }
}

/// One deterministic owner of an HTTP/2 connection and supplied stream.
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent connection facts, each read on its own (bn-23vf added gate_cut)"
)]
pub struct Driver<S, R = NoopRecorder, G = AllowAll> {
    stream: S,
    role: Role,
    limits: Limits,
    connection: Connection,
    reader: raw::FrameReader,
    recorder: R,
    gate: G,
    clock: SharedClock,
    streams: BTreeMap<u32, StreamMeta>,
    pending: VecDeque<Event>,
    header_block: Option<HeaderBuilder>,
    field_decoder: Option<FieldDecoder>,
    literal_output: Option<(u32, Bytes)>,
    receive_budget: Option<ReceiveBudget>,
    continuations: VecDeque<Frame>,
    overhead: Overhead,
    peer_input: PeerInput,
    readiness_ping: Option<ReadinessPing>,
    last_readiness_ping: Option<[u8; 8]>,
    reset_window: Time,
    peer_resets: u32,
    settings_acked: bool,
    bounded_streaming: Option<BoundedStreaming>,
    started: bool,
    terminated: bool,
    terminal: Option<ConnectionEnd>,
    /// bn-23vf: the browser's sandbox gate refused the I/O that ended the
    /// connection ([`Self::gate_cut`]).
    gate_cut: bool,
}

impl<S: fmt::Debug, R: fmt::Debug, G: fmt::Debug> fmt::Debug for Driver<S, R, G> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Driver")
            .field("stream", &self.stream)
            .field("role", &self.role)
            .field("limits", &self.limits)
            .field("connection", &self.connection)
            .field("reader", &self.reader)
            .field("recorder", &self.recorder)
            .field("gate", &self.gate)
            .field("streams", &self.streams)
            .field("pending", &self.pending)
            .field("overhead_frames", &self.overhead.unpaid)
            .field("started", &self.started)
            .field("terminated", &self.terminated)
            .finish_non_exhaustive()
    }
}

impl<S, R, G> Driver<S, R, G>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: Recorder,
    G: StreamGate,
{
    /// Construct a server-role driver. No bytes move until driven.
    #[must_use]
    pub fn server(stream: S, limits: Limits, clock: SharedClock, recorder: R, gate: G) -> Self {
        Self::new(Role::Server, stream, limits, clock, recorder, gate)
    }

    /// Construct a client-role driver. Client push is always disabled.
    #[must_use]
    pub fn client(stream: S, limits: Limits, clock: SharedClock, recorder: R, gate: G) -> Self {
        Self::new(Role::Client, stream, limits, clock, recorder, gate)
    }

    fn new(
        role: Role,
        stream: S,
        limits: Limits,
        clock: SharedClock,
        recorder: R,
        gate: G,
    ) -> Self {
        let settings = limits.settings(role);
        let mut connection = match role {
            Role::Server => Connection::server_with_time_getter(settings.clone(), runtime_now),
            Role::Client => Connection::client_with_time_getter(settings.clone(), runtime_now),
        }
        .rst_stream_rate_limit(RstStreamRateLimit {
            // The driver charges resets from both the core and the relay.
            max_rst_streams: u32::MAX,
            rst_window_ms: 1_000,
        });
        connection.set_malformed_header_isolation(true);
        let reader = raw::FrameReader::new(settings.max_frame_size);
        Self {
            stream,
            role,
            limits,
            connection,
            reader,
            recorder,
            gate,
            clock,
            streams: BTreeMap::new(),
            pending: VecDeque::new(),
            header_block: None,
            field_decoder: None,
            literal_output: None,
            receive_budget: None,
            continuations: VecDeque::new(),
            overhead: Overhead::new(runtime_now()),
            peer_input: PeerInput::default(),
            readiness_ping: None,
            last_readiness_ping: None,
            reset_window: runtime_now(),
            peer_resets: 0,
            settings_acked: false,
            bounded_streaming: None,
            started: false,
            terminated: false,
            terminal: None,
            gate_cut: false,
        }
    }

    /// bn-23vf: whether the browser's sandbox gate cut this connection: the
    /// read, write or flush that ended it was refused by the gate, as the
    /// refusing site noted for the polling task
    /// (`crate::browser::gate::take_refusal`). An ordinary failure, even
    /// one racing a close, is not.
    #[must_use]
    pub const fn gate_cut(&self) -> bool {
        self.gate_cut
    }

    /// Local role.
    #[must_use]
    pub const fn role(&self) -> Role {
        self.role
    }

    /// Validated limits in force.
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Engine clock associated with this connection. Protocol timers use the
    /// ambient `Cx` timer; adapters use this clock for flow timestamps so lab
    /// and production share one notion of time without consulting wall time.
    #[must_use]
    pub const fn clock(&self) -> &SharedClock {
        &self.clock
    }

    /// Current active stream count known to the event layer.
    #[must_use]
    pub fn active_streams(&self) -> usize {
        self.streams.len()
    }

    /// Cumulative bounded work used to read exact wire frames.
    #[must_use]
    pub const fn frame_read_work(&self) -> raw::FrameReadWork {
        self.reader.work()
    }

    /// Complete peer frames processed so far. Race readiness snapshots this
    /// before its final drain and applies independent frame/byte bounds.
    #[must_use]
    pub(crate) const fn peer_input(&self) -> PeerInput {
        self.peer_input
    }

    /// Send the protocol barrier used by an exclusive race. A matching ACK
    /// proves the peer consumed every earlier request byte; ordered HTTP/2
    /// framing means any refusal it queued before that ACK is read first.
    pub(crate) async fn send_readiness_ping(&mut self) -> Result<[u8; 8], DriverError> {
        self.ensure_stream_io()?;
        // An ACK observed before this write belongs to no current barrier.
        // Generate the challenge immediately before issuing it so a peer
        // cannot pre-seed a matching ACK from a prior race or connection.
        self.readiness_ping = None;
        let mut opaque = [0_u8; 8];
        getrandom::fill(&mut opaque)
            .map_err(|error| DriverError::ReadinessRandom(error.to_string()))?;
        while opaque == *b"tprace01" || self.last_readiness_ping == Some(opaque) {
            opaque = u64::from_be_bytes(opaque).wrapping_add(1).to_be_bytes();
        }
        self.last_readiness_ping = Some(opaque);
        let raw = raw::encode(&Frame::Ping(PingFrame::new(opaque))).map_err(local_protocol)?;
        self.recorder.record(Evidence::FrameAttempt(&raw))?;
        let wrote = match gate_refused() {
            Some(refused) => Err(refused),
            None => self.stream.write_all(raw.bytes()).await,
        };
        if let Err(source) = wrote {
            let outcome = write_failure_outcome(&source, 0, raw.bytes().len());
            let _ = self.terminate(&outcome);
            return Err(DriverError::Write {
                source,
                written: 0,
                attempted: raw.bytes().len(),
            });
        }
        self.recorder.record(Evidence::Frame(&raw))?;
        if let Err(source) = self.stream.flush().await {
            let outcome = write_failure_outcome(&source, raw.bytes().len(), raw.bytes().len());
            let _ = self.terminate(&outcome);
            return Err(DriverError::Write {
                source,
                written: raw.bytes().len(),
                attempted: raw.bytes().len(),
            });
        }
        self.readiness_ping = Some(ReadinessPing {
            opaque,
            acked: false,
        });
        Ok(opaque)
    }

    #[must_use]
    pub(crate) fn take_readiness_ping_ack(&mut self, opaque: [u8; 8]) -> bool {
        if self
            .readiness_ping
            .is_some_and(|ping| ping.opaque == opaque && ping.acked)
        {
            self.readiness_ping = None;
            true
        } else {
            false
        }
    }

    /// Complete the preface and initial SETTINGS exchange.
    ///
    /// # Errors
    ///
    /// A local write/recording failure, or use outside a runtime context.
    pub async fn handshake(&mut self) -> Result<(), DriverError> {
        self.start(None).await?;
        while self.connection.state() == ConnectionState::Handshaking && !self.terminated {
            if let Some(event) = self.read_one(None).await? {
                self.pending.push_back(event);
            }
        }
        self.ensure_open()
    }

    /// Read the next semantic event.
    ///
    /// # Errors
    ///
    /// A local write/recording failure, or use outside a runtime context.
    pub async fn next_event(&mut self) -> Result<Option<Event>, DriverError> {
        self.next_event_before(None).await
    }

    /// Read the next event with an additional caller-supplied `Cx` deadline.
    ///
    /// # Errors
    ///
    /// A local write/recording failure, or use outside a runtime context.
    pub async fn next_event_before(
        &mut self,
        deadline: Option<(Duration, DeadlineKind)>,
    ) -> Result<Option<Event>, DriverError> {
        let deadline = match deadline {
            Some((after, kind)) => {
                let cx = Cx::current().ok_or(DriverError::MissingContext)?;
                Some(OperationDeadline {
                    at: cx.now() + after,
                    kind,
                })
            }
            None => None,
        };
        self.start(deadline).await?;
        loop {
            if let Some(event) = self.pending.pop_front() {
                return Ok(Some(event));
            }
            if self.terminated {
                return Ok(None);
            }
            if let Some(event) = self.read_one(deadline).await? {
                return Ok(Some(event));
            }
        }
    }

    /// Wait for either application work or the next frame event after startup.
    /// Only the raw read can be interrupted by work. The reader retains a
    /// partial frame, and frame processing and its writes always finish.
    pub(crate) async fn next_event_or<T>(
        &mut self,
        deadline: Option<(Duration, DeadlineKind)>,
        mut work: Pin<&mut impl Future<Output = T>>,
    ) -> Result<Result<Option<Event>, T>, DriverError> {
        debug_assert!(self.started);
        let deadline = deadline.map(|(after, kind)| OperationDeadline {
            at: runtime_now() + after,
            kind,
        });
        loop {
            if let Some(event) = self.pending.pop_front() {
                return Ok(Ok(Some(event)));
            }
            if self.terminated {
                return Ok(Ok(None));
            }
            match self.read_one_or(deadline, work.as_mut()).await? {
                Ok(None) => {}
                result => return Ok(result),
            }
        }
    }

    /// The adapter of a server took a request on: its head is valid, no policy
    /// refused it, and the work on it begins. Call once for each such request.
    /// Without it, a connection's requests do not pay for its overhead frames.
    pub const fn request_accepted(&mut self) {
        self.overhead.stream();
    }

    /// Opt in to bounded streaming. The adapter must defer receive credit on
    /// each incoming stream before reading its first DATA frame and release
    /// credit only after consuming those bytes. Capacity-change events allow it
    /// to resume output after peer `WINDOW_UPDATE` or SETTINGS frames.
    pub fn enable_bounded_streaming(&mut self) {
        if self.bounded_streaming.is_none() {
            self.bounded_streaming = Some(BoundedStreaming {
                sent_connection_credit: 0,
                sent_stream_credit: BTreeMap::new(),
                recently_closed: VecDeque::new(),
                write_timeout: None,
            });
        }
    }

    /// Bounds the received DATA of this connection ([`ReceiveBudget`]).
    /// `stored` counts what the adapter keeps. Call before the handshake.
    pub(crate) fn bound_received_data(&mut self, stored: Arc<AtomicUsize>) {
        self.receive_budget = Some(ReceiveBudget {
            bound: RECEIVE_BOUND.max(u64::from(self.limits.initial_window_bytes)),
            stored,
            arriving: 0,
            out: 65_535,
            owed: 0,
        });
    }

    /// Makes room for the early responses of a race of `requests`, which nobody
    /// can read before its release: a whole window for each, up to
    /// [`RACE_BOUND`].
    ///
    /// The bound stays like that for the rest of the connection. It is the
    /// race's own (`Connector::negotiate_h2_race`): never pooled, and no
    /// proxied request uses it.
    pub(crate) fn make_room_for_race(&mut self, requests: usize) {
        if let Some(budget) = &mut self.receive_budget {
            // The connection's first window on top, so that credit is still out
            // when all windows are used up: then nothing holds the peer back.
            let room = u64::from(self.limits.initial_window_bytes)
                .saturating_mul(requests as u64)
                .saturating_add(65_535);
            budget.bound = budget.bound.max(room.min(RACE_BOUND));
        }
    }

    /// Sends connection credit that the bound held back, once consumers have
    /// taken enough. The adapter has counted every DATA event it was given.
    pub(crate) async fn return_connection_credit(&mut self) -> Result<(), DriverError> {
        let Some(budget) = &mut self.receive_budget else {
            return Ok(());
        };
        budget.arriving = 0;
        if self.terminated || !self.started || budget.payable().is_none() {
            return Ok(());
        }
        self.flush_with(None, None).await
    }

    /// Whether the bound holds back credit that the peer needs: it cannot send
    /// one whole frame. With more than that out, the peer could have sent.
    pub(crate) fn withholds_credit(&self) -> bool {
        self.receive_budget
            .as_ref()
            .is_some_and(|budget| budget.owed > 0 && budget.out < FRAME)
    }

    /// The bound, while it holds back any connection credit.
    pub(crate) fn holding_bound(&self) -> Option<u64> {
        self.receive_budget
            .as_ref()
            .filter(|budget| budget.owed > 0)
            .map(|budget| budget.bound)
    }

    /// What the peer may send on this stream, as far as the stream's own
    /// window goes.
    pub(crate) fn receive_window(&self, stream_id: u32) -> u64 {
        self.connection.stream(stream_id).map_or(0, |stream| {
            u64::from(stream.recv_window().max(0).unsigned_abs())
        })
    }

    pub(crate) fn preserve_field_bytes(&mut self) {
        self.field_decoder = Some(FieldDecoder::new(
            self.connection.local_settings().header_table_size,
        ));
    }

    /// Bound writes when a peer stops reading the HTTP/2 transport.
    pub(crate) const fn set_bounded_write_timeout(&mut self, timeout: Duration) {
        if let Some(streaming) = &mut self.bounded_streaming {
            streaming.write_timeout = Some(timeout);
        }
    }

    /// Hold automatic stream receive-window updates until DATA is consumed.
    /// Must be called after the initial head and before reading DATA.
    ///
    /// # Errors
    /// The connection or stream is no longer open, or DATA arrived already.
    pub fn defer_receive_capacity(&mut self, stream_id: u32) -> Result<(), DriverError> {
        self.ensure_stream_io()?;
        self.connection
            .defer_stream_receive_window(stream_id)
            .map_err(local_protocol)
    }

    /// Release consumed application DATA, flushing any resulting `WINDOW_UPDATE`.
    ///
    /// # Errors
    /// Credit was not deferred, the count is invalid, or writing fails.
    pub async fn release_receive_capacity(
        &mut self,
        stream_id: u32,
        bytes: u32,
    ) -> Result<(), DriverError> {
        self.ensure_stream_io()?;
        self.connection
            .release_stream_receive_capacity(stream_id, bytes)
            .map_err(local_protocol)?;
        self.flush_with(None, None).await?;
        self.ensure_stream_io()
    }

    /// DATA bytes that can be sent now without building a flow-controlled queue.
    #[must_use]
    pub fn available_send_capacity(&self, stream_id: u32) -> usize {
        if self.terminated {
            0
        } else {
            self.connection.available_send_capacity(stream_id)
        }
    }

    /// Whether the peer can accept another stream at this moment.
    #[must_use]
    pub fn has_request_capacity(&self) -> bool {
        let limit = self.max_request_streams();
        self.connection.state() == ConnectionState::Open
            && self.connection.active_stream_count() < usize::try_from(limit).unwrap_or(usize::MAX)
    }

    /// Maximum simultaneously active locally initiated request streams,
    /// after both the peer's SETTINGS and teapot's reviewed bound.
    #[must_use]
    pub(crate) fn max_request_streams(&self) -> u32 {
        self.connection
            .remote_settings()
            .max_concurrent_streams
            .min(self.limits.max_concurrent_streams)
    }

    /// Open a locally initiated request stream. Server push is disabled.
    ///
    /// # Errors
    ///
    /// Invalid role, headers or connection state, or a local write failure.
    pub async fn open_stream(
        &mut self,
        headers: Vec<Header>,
        end_stream: bool,
    ) -> Result<u32, DriverError> {
        self.open_text_stream(headers, end_stream, None).await
    }

    /// Writes and flushes the frames that are queued now, if any.
    pub(crate) async fn flush_queued(&mut self) -> Result<(), DriverError> {
        if self.connection.has_pending_frames() {
            self.flush_with(None, None).await?;
        }
        self.ensure_open()
    }

    pub(crate) async fn open_fields(
        &mut self,
        pseudo: Vec<Header>,
        fields: &Headers,
        end: bool,
    ) -> Result<u32, DriverError> {
        let (text, literals) = self.prepare_fields(pseudo, fields)?;
        self.open_text_stream(text, end, literals).await
    }

    async fn open_text_stream(
        &mut self,
        headers: Vec<Header>,
        end_stream: bool,
        literals: Option<Bytes>,
    ) -> Result<u32, DriverError> {
        self.handshake().await?;
        self.ensure_open()?;
        if self.role != Role::Client {
            return Err(DriverError::LocalProtocol {
                code: ErrorCode::ProtocolError,
                reason: "server push is disabled".to_owned(),
            });
        }
        self.check_outbound_headers(&headers)?;
        let stream_id = self
            .connection
            .open_stream(headers, end_stream)
            .map_err(local_protocol)?;
        self.streams.entry(stream_id).or_default();
        self.literal_output = literals.map(|block| (stream_id, block));
        let result = self.flush_with(None, None).await;
        self.literal_output = None;
        result?;
        self.ensure_open()?;
        self.overhead.stream();
        Ok(stream_id)
    }

    /// Send headers on an existing stream.
    ///
    /// # Errors
    ///
    /// Invalid headers/state or a local write failure.
    pub async fn send_headers(
        &mut self,
        stream_id: u32,
        headers: Vec<Header>,
        end_stream: bool,
    ) -> Result<(), DriverError> {
        self.ensure_stream_io()?;
        self.check_outbound_headers(&headers)?;
        self.connection
            .send_headers(stream_id, headers, end_stream)
            .map_err(local_protocol)?;
        if end_stream && let Some(streaming) = &mut self.bounded_streaming {
            streaming.ended(stream_id, self.limits.max_concurrent_streams);
        }
        self.flush_with(None, None).await?;
        self.ensure_stream_io()
    }

    /// Emit translated fields with their original octets. When a value cannot
    /// fit the native text API, let the core emit the status and any pending
    /// table-size update, then append a never-indexed literal section.
    pub(crate) async fn send_fields(
        &mut self,
        id: u32,
        status: Option<u16>,
        fields: &Headers,
        end: bool,
    ) -> Result<(), DriverError> {
        let pseudo = status
            .into_iter()
            .map(|s| Header::new(":status", s.to_string()))
            .collect();
        let (text, literals) = self.prepare_fields(pseudo, fields)?;
        self.literal_output = literals.map(|block| (id, block));
        let result = self.send_headers(id, text, end).await;
        self.literal_output = None;
        result
    }

    pub(crate) fn check_fields(
        &self,
        pseudo: &[Header],
        fields: &Headers,
    ) -> Result<(), DriverError> {
        let initial = pseudo
            .iter()
            .map(Header::size)
            .fold(0usize, usize::saturating_add);
        let size = fields.into_iter().fold(initial, |n, f| {
            n.saturating_add(32 + f.name().len() + f.value().len())
        });
        self.check_outbound_size(size)
    }

    fn prepare_fields(
        &self,
        mut text: Vec<Header>,
        fields: &Headers,
    ) -> Result<(Vec<Header>, Option<Bytes>), DriverError> {
        self.check_fields(&text, fields)?;
        if fields
            .into_iter()
            .any(|f| std::str::from_utf8(f.value()).is_err())
        {
            return Ok((text, Some(literal_fields(fields))));
        }
        for field in fields {
            text.push(Header::new(
                std::str::from_utf8(field.name()).expect("validated ASCII name"),
                std::str::from_utf8(field.value()).expect("validated UTF-8 value"),
            ));
        }
        Ok((text, None))
    }

    /// Send one bounded DATA chunk.
    ///
    /// # Errors
    ///
    /// A chunk above the maximum, invalid stream state or a write failure.
    pub async fn send_data(
        &mut self,
        stream_id: u32,
        bytes: Bytes,
        end_stream: bool,
    ) -> Result<(), DriverError> {
        self.ensure_stream_io()?;
        let limit = usize::try_from(self.connection.local_settings().max_frame_size)
            .unwrap_or(raw::MAX_FRAME_PAYLOAD)
            .min(raw::MAX_FRAME_PAYLOAD);
        if bytes.len() > limit {
            return Err(DriverError::OutputTooLarge {
                got: bytes.len(),
                limit,
            });
        }
        if self.bounded_streaming.is_some() && bytes.len() > self.available_send_capacity(stream_id)
        {
            return Err(DriverError::OutputTooLarge {
                got: bytes.len(),
                limit: self.available_send_capacity(stream_id),
            });
        }
        let len = bytes.len();
        self.connection
            .send_data(stream_id, bytes, end_stream)
            .map_err(local_protocol)?;
        let len = len as u64;
        if let Some(streaming) = &mut self.bounded_streaming {
            if len > 0 {
                streaming.sent_connection_credit =
                    streaming.sent_connection_credit.saturating_add(len);
                let stream = streaming.sent_stream_credit.entry(stream_id).or_default();
                *stream = stream.saturating_add(len);
            }
            if end_stream {
                streaming.ended(stream_id, self.limits.max_concurrent_streams);
            }
        }
        self.flush_with(None, None).await?;
        self.ensure_stream_io()
    }

    /// Send trailing headers and `END_STREAM`.
    ///
    /// # Errors
    ///
    /// Invalid headers/state or a local write failure.
    pub async fn send_trailers(
        &mut self,
        stream_id: u32,
        headers: Vec<Header>,
    ) -> Result<(), DriverError> {
        self.send_headers(stream_id, headers, true).await
    }

    /// Queue one empty terminal DATA frame and retain its exact encoding
    /// instead of writing it. The caller must eventually pass the shared
    /// bundle to [`Self::release_held`] or drop the connection.
    pub(crate) fn stage_end_data(
        &mut self,
        stream_id: u32,
        held: &mut HeldFrames,
    ) -> Result<(), DriverError> {
        self.ensure_stream_io()?;
        self.connection
            .send_data(stream_id, Bytes::new(), true)
            .map_err(local_protocol)?;
        if let Some(streaming) = &mut self.bounded_streaming {
            streaming.ended(stream_id, self.limits.max_concurrent_streams);
        }
        self.hold_pending(held)
    }

    /// Queue terminal trailer fields and retain every encoded
    /// HEADERS/CONTINUATION frame behind the same release boundary.
    pub(crate) fn stage_end_fields(
        &mut self,
        stream_id: u32,
        fields: &Headers,
        held: &mut HeldFrames,
    ) -> Result<(), DriverError> {
        self.ensure_stream_io()?;
        let (headers, literals) = self.prepare_fields(Vec::new(), fields)?;
        self.literal_output = literals.map(|block| (stream_id, block));
        let queued = self
            .connection
            .send_headers(stream_id, headers, true)
            .map_err(local_protocol);
        if let Some(streaming) = &mut self.bounded_streaming {
            streaming.ended(stream_id, self.limits.max_concurrent_streams);
        }
        let held_result = queued.and_then(|()| self.hold_pending(held));
        self.literal_output = None;
        held_result
    }

    fn hold_pending(&mut self, held: &mut HeldFrames) -> Result<(), DriverError> {
        while let Some(frame) = self.next_outbound_frame() {
            let raw = raw::encode(&frame).map_err(local_protocol)?;
            let got = held.byte_len().saturating_add(raw.bytes().len());
            if got > MAX_RACE_RELEASE_BYTES {
                return Err(DriverError::OutputTooLarge {
                    got,
                    limit: MAX_RACE_RELEASE_BYTES,
                });
            }
            held.push(raw);
        }
        self.ensure_stream_io()
    }

    /// bn-3a3c: one write, refused when the polling task's sandbox-gate
    /// ticket was revoked.
    async fn write_gated(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match gate_refused() {
            Some(refused) => Err(refused),
            None => self.stream.write(bytes).await,
        }
    }

    /// Write every retained terminal frame through the supplied stream in
    /// one `write` call. A short write is terminal: retrying the suffix would
    /// manufacture a second release boundary and weaken the protocol claim.
    pub(crate) async fn release_held(
        &mut self,
        held: &HeldFrames,
    ) -> Result<ReleaseOutcome, DriverError> {
        self.ensure_stream_io()?;
        if held.byte_len() > MAX_RACE_RELEASE_BYTES {
            return Err(DriverError::OutputTooLarge {
                got: held.byte_len(),
                limit: MAX_RACE_RELEASE_BYTES,
            });
        }
        for frame in held.frames() {
            self.recorder.record(Evidence::FrameAttempt(frame))?;
        }
        let bytes = held.bytes();
        let attempted = bytes.len();
        let written = match self.write_gated(&bytes).await {
            Ok(written) => written,
            Err(source) => {
                let mut reason = source.to_string();
                if let Err(error) = self.record_release_prefix(held, 0, &reason) {
                    reason = format!("{reason}; release evidence failed: {error}");
                }
                let outcome = write_failure_outcome(&source, 0, attempted);
                let _ = self.terminate(&outcome);
                return Ok(ReleaseOutcome {
                    state: ReleaseState::WriteError,
                    written: None,
                    attempted,
                    terminal_frames: 0,
                    complete_streams: 0,
                    ambiguous_streams: held.end_streams(),
                    reason: Some(reason),
                });
            }
        };
        if written != attempted {
            let source = io::Error::new(
                io::ErrorKind::WriteZero,
                format!("HTTP/2 terminal-frame release accepted {written}/{attempted} bytes"),
            );
            let mut reason = source.to_string();
            if let Err(error) = self.record_release_prefix(held, written, &reason) {
                reason = format!("{reason}; release evidence failed: {error}");
            }
            let outcome = write_failure_outcome(&source, written, attempted);
            let _ = self.terminate(&outcome);
            let accepted = held.accepted_prefix(written);
            return Ok(ReleaseOutcome {
                state: ReleaseState::ShortWrite,
                written: Some(written),
                attempted,
                terminal_frames: accepted.terminal_frames,
                complete_streams: accepted.complete_streams,
                ambiguous_streams: 0,
                reason: Some(reason),
            });
        }
        for frame in held.frames() {
            if let Err(error) = self.recorder.record(Evidence::Frame(frame)) {
                let reason = format!("release completion evidence failed: {error}");
                let outcome = ConnectionEnd::Interrupted {
                    reason: reason.clone(),
                };
                let _ = self.terminate(&outcome);
                return Ok(ReleaseOutcome {
                    state: ReleaseState::FlushError,
                    written: Some(attempted),
                    attempted,
                    terminal_frames: held.end_streams(),
                    complete_streams: held.end_streams(),
                    ambiguous_streams: 0,
                    reason: Some(reason),
                });
            }
        }
        if let Err(source) = self.stream.flush().await {
            let reason = source.to_string();
            let outcome = write_failure_outcome(&source, attempted, attempted);
            let _ = self.terminate(&outcome);
            return Ok(ReleaseOutcome {
                state: ReleaseState::FlushError,
                written: Some(attempted),
                attempted,
                terminal_frames: held.end_streams(),
                complete_streams: held.end_streams(),
                ambiguous_streams: 0,
                reason: Some(reason),
            });
        }
        Ok(ReleaseOutcome {
            state: ReleaseState::Complete,
            written: Some(attempted),
            attempted,
            terminal_frames: held.end_streams(),
            complete_streams: held.end_streams(),
            ambiguous_streams: 0,
            reason: None,
        })
    }

    fn record_release_prefix(
        &mut self,
        held: &HeldFrames,
        written: usize,
        reason: &str,
    ) -> Result<(), DriverError> {
        let mut before = 0;
        for frame in held.frames() {
            let in_frame = written.saturating_sub(before).min(frame.bytes().len());
            if in_frame == frame.bytes().len() {
                self.recorder.record(Evidence::Frame(frame))?;
            } else {
                self.recorder.record(Evidence::FramePartial {
                    frame,
                    written: in_frame,
                    reason,
                })?;
            }
            before = before.saturating_add(frame.bytes().len());
        }
        Ok(())
    }

    async fn allow_peer_reset(
        &mut self,
        deadline: Option<OperationDeadline>,
    ) -> Result<bool, DriverError> {
        let now = runtime_now();
        if now >= self.reset_window + Duration::from_secs(1) {
            self.reset_window = now;
            self.peer_resets = 0;
        }
        if self.peer_resets >= self.limits.max_resets_per_second {
            self.protocol_failure(
                ErrorCode::EnhanceYourCalm,
                "peer reset or stream-error flood detected",
                deadline,
            )
            .await?;
            return Ok(false);
        }
        self.peer_resets += 1;
        Ok(true)
    }

    /// Charge an adapter-detected peer error to the same window as `RST_STREAM`
    /// and stream errors detected during frame processing.
    pub(crate) async fn reset_peer_error(
        &mut self,
        stream_id: u32,
        code: ErrorCode,
    ) -> Result<(), DriverError> {
        if self.allow_peer_reset(None).await? {
            self.reset_stream(stream_id, code).await?;
        }
        Ok(())
    }

    /// Reset one stream without consuming the peer reset-rate budget.
    ///
    /// # Errors
    ///
    /// A local write failure.
    pub async fn reset_stream(
        &mut self,
        stream_id: u32,
        code: ErrorCode,
    ) -> Result<(), DriverError> {
        self.ensure_stream_io()?;
        self.connection.reset_stream(stream_id, code);
        if let Some(streaming) = &mut self.bounded_streaming {
            streaming.reset(stream_id);
        }
        self.streams.remove(&stream_id);
        self.flush_with(None, None).await?;
        self.ensure_stream_io()
    }

    /// Gracefully end the connection and classify it as local shutdown.
    ///
    /// # Errors
    ///
    /// A local write/recording failure.
    pub async fn shutdown(&mut self) -> Result<(), DriverError> {
        if self.terminated {
            return Ok(());
        }
        self.connection
            .begin_graceful_shutdown(Bytes::from_static(b"teapot shutdown"));
        self.connection.finalize_graceful_shutdown(Bytes::new());
        let outcome = ConnectionEnd::LocalShutdown;
        self.flush_with(None, Some(outcome.clone())).await?;
        self.terminate(&outcome)?;
        self.stream
            .shutdown()
            .await
            .map_err(|source| DriverError::Write {
                source,
                written: 0,
                attempted: 0,
            })
    }

    /// Access the recorder, for example to inspect a test trace.
    #[must_use]
    pub const fn recorder(&self) -> &R {
        &self.recorder
    }

    /// Access the outbound recorder while writing a header block.
    pub(crate) const fn recorder_mut(&mut self) -> &mut R {
        &mut self.recorder
    }

    /// Consume the driver and return its stream, recorder and gate.
    #[must_use]
    pub fn into_parts(self) -> (S, R, G) {
        (self.stream, self.recorder, self.gate)
    }

    async fn start(&mut self, deadline: Option<OperationDeadline>) -> Result<(), DriverError> {
        if self.started || self.terminated {
            return Ok(());
        }
        if Cx::current().is_none() {
            return Err(DriverError::MissingContext);
        }
        if self.role == Role::Server {
            let mut preface = [0_u8; CLIENT_PREFACE.len()];
            let mut used = 0;
            while used < preface.len() {
                let read = read_some(&mut self.stream, &mut preface[used..]);
                let result = if let Some(deadline) = deadline {
                    if let Ok(result) = asupersync::time::timeout_at(deadline.at, read).await {
                        result
                    } else {
                        let reason = format!(
                            "{:?} deadline elapsed in HTTP/2 client preface",
                            deadline.kind
                        );
                        self.record_inbound(
                            Evidence::Incomplete {
                                bytes: &preface[..used],
                                reason: &reason,
                            },
                            "client preface",
                        )?;
                        self.terminate(&ConnectionEnd::Deadline(deadline.kind))?;
                        return Ok(());
                    }
                } else {
                    read.await
                };
                match result {
                    Ok(0) => {
                        self.record_inbound(
                            Evidence::Incomplete {
                                bytes: &preface[..used],
                                reason: "EOF in HTTP/2 client preface",
                            },
                            "client preface",
                        )?;
                        self.terminate(&ConnectionEnd::Interrupted {
                            reason: "EOF in HTTP/2 client preface".to_owned(),
                        })?;
                        return Ok(());
                    }
                    Ok(n) => used += n,
                    Err(error) => {
                        let reason = error.to_string();
                        let outcome = match classify_read_error(&error, Position::InsideMessage) {
                            ReadVerdict::Cancelled => ConnectionEnd::Cancelled,
                            _ => ConnectionEnd::Interrupted {
                                reason: reason.clone(),
                            },
                        };
                        self.record_inbound(
                            Evidence::Incomplete {
                                bytes: &preface[..used],
                                reason: &reason,
                            },
                            "client preface",
                        )?;
                        self.terminate(&outcome)?;
                        return Ok(());
                    }
                }
            }
            self.record_inbound(Evidence::ClientPreface(&preface), "client preface")?;
            if preface != CLIENT_PREFACE {
                self.protocol_failure(
                    ErrorCode::ProtocolError,
                    "invalid HTTP/2 client preface",
                    deadline,
                )
                .await?;
                return Ok(());
            }
        } else {
            self.write_client_preface(deadline).await?;
            if self.terminated {
                return Ok(());
            }
        }
        self.connection.queue_initial_settings();
        self.started = true;
        self.raise_connection_window()?;
        self.flush_with(deadline, None).await
    }

    /// Raises the connection's receive window to the configured size.
    ///
    /// This queues a `WINDOW_UPDATE`, so it comes after the initial SETTINGS,
    /// which must be the first frame (RFC 9113 section 3.4, bn-d4zby).
    fn raise_connection_window(&mut self) -> Result<(), DriverError> {
        let window = self.limits.initial_window_bytes.max(65_535);
        if let Err(error) = self.connection.set_initial_connection_recv_window(window) {
            self.terminate(&ConnectionEnd::Interrupted {
                reason: format!("raising the connection receive window: {}", error.message),
            })?;
            return Err(local_protocol(error));
        }
        Ok(())
    }

    async fn write_client_preface(
        &mut self,
        deadline: Option<OperationDeadline>,
    ) -> Result<(), DriverError> {
        if let Err(error) = self
            .recorder
            .record(Evidence::ClientPrefaceAttempt(CLIENT_PREFACE))
        {
            let outcome = ConnectionEnd::Interrupted {
                reason: "outbound client preface attempt evidence failed".to_owned(),
            };
            let _ = self.terminate(&outcome);
            return Err(DriverError::Record(error));
        }

        let mut written = 0;
        while written < CLIENT_PREFACE.len() {
            let write = self.stream.write(&CLIENT_PREFACE[written..]);
            let result = if let Some(deadline) = deadline {
                if let Ok(result) = asupersync::time::timeout_at(deadline.at, write).await {
                    result
                } else {
                    let reason = format!(
                        "{:?} deadline elapsed after {written}/{} client preface bytes",
                        deadline.kind,
                        CLIENT_PREFACE.len()
                    );
                    let record = self.recorder.record(Evidence::ClientPrefacePartial {
                        bytes: &CLIENT_PREFACE[..written],
                        reason: &reason,
                    });
                    let terminate = self.terminate(&ConnectionEnd::Deadline(deadline.kind));
                    if let Err(error) = record {
                        return Err(DriverError::Record(error));
                    }
                    terminate?;
                    return Ok(());
                }
            } else {
                write.await
            };

            match result {
                Ok(0) => {
                    let source = io::Error::new(
                        io::ErrorKind::WriteZero,
                        "HTTP/2 transport accepted zero client preface bytes",
                    );
                    return self.fail_client_preface_write(written, source);
                }
                Ok(count) if count <= CLIENT_PREFACE.len() - written => {
                    written += count;
                }
                Ok(count) => {
                    let source = io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("HTTP/2 transport over-reported {count} client preface bytes"),
                    );
                    return self.fail_client_preface_write(written, source);
                }
                Err(source) => return self.fail_client_preface_write(written, source),
            }
        }

        if let Err(error) = self
            .recorder
            .record(Evidence::ClientPrefaceSent(CLIENT_PREFACE))
        {
            let outcome = ConnectionEnd::Interrupted {
                reason: "outbound client preface completion evidence failed".to_owned(),
            };
            let _ = self.terminate(&outcome);
            return Err(DriverError::Record(error));
        }
        Ok(())
    }

    fn fail_client_preface_write(
        &mut self,
        written: usize,
        source: io::Error,
    ) -> Result<(), DriverError> {
        let reason = source.to_string();
        let record = self.recorder.record(Evidence::ClientPrefacePartial {
            bytes: &CLIENT_PREFACE[..written],
            reason: &reason,
        });
        let outcome = write_failure_outcome(&source, written, CLIENT_PREFACE.len());
        let terminate = self.terminate(&outcome);
        if let Err(error) = record {
            return Err(DriverError::Record(error));
        }
        terminate?;
        Err(DriverError::Write {
            source,
            written,
            attempted: CLIENT_PREFACE.len(),
        })
    }

    async fn read_one(
        &mut self,
        deadline: Option<OperationDeadline>,
    ) -> Result<Option<Event>, DriverError> {
        match self
            .read_one_or(deadline, pin!(pending::<std::convert::Infallible>()))
            .await?
        {
            Ok(event) => Ok(event),
            Err(never) => match never {},
        }
    }

    async fn read_one_or<T>(
        &mut self,
        deadline: Option<OperationDeadline>,
        mut work: Pin<&mut impl Future<Output = T>>,
    ) -> Result<Result<Option<Event>, T>, DriverError> {
        let armed = earlier_deadline(
            runtime_now(),
            self.connection.continuation_timeout_remaining(),
            deadline,
        );

        let result = {
            let mut read = pin!(async {
                let read = self.reader.read_from(&mut self.stream);
                if let Some((at, _)) = armed {
                    asupersync::time::timeout_at(at, read).await.map_err(|_| ())
                } else {
                    Ok(read.await)
                }
            });
            poll_fn(|task| {
                if let Poll::Ready(work) = work.as_mut().poll(task) {
                    return Poll::Ready(Err(work));
                }
                read.as_mut().poll(task).map(Ok)
            })
            .await
        };
        let result = match result {
            Err(work) => return Ok(Err(work)),
            Ok(Ok(result)) => result,
            Ok(Err(())) => {
                if let Some((_, Some(kind))) = armed {
                    self.terminate(&ConnectionEnd::Deadline(kind))?;
                } else {
                    let reason = self
                        .connection
                        .check_continuation_timeout()
                        .err()
                        .map_or_else(
                            || "CONTINUATION deadline elapsed".to_owned(),
                            |error| error.message,
                        );
                    self.protocol_failure(ErrorCode::ProtocolError, &reason, deadline)
                        .await?;
                }
                return Ok(Ok(self.pending.pop_front()));
            }
        };

        self.process_read(result, deadline).await.map(Ok)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "raw evidence, resource limits, protocol state and the readiness ACK stay in wire order"
    )]
    async fn process_read(
        &mut self,
        result: Result<Option<DecodedFrame>, FrameReadError>,
        deadline: Option<OperationDeadline>,
    ) -> Result<Option<Event>, DriverError> {
        let decoded = match result {
            Ok(Some(decoded)) => decoded,
            Ok(None) => {
                let outcome = if self.streams.is_empty() {
                    ConnectionEnd::Clean
                } else {
                    ConnectionEnd::Interrupted {
                        reason: "EOF with active HTTP/2 streams".to_owned(),
                    }
                };
                self.terminate(&outcome)?;
                return Ok(self.pending.pop_front());
            }
            Err(error) => {
                self.record_incomplete(&error)?;
                if let ReadFailure::Io(kind) = error.failure {
                    let outcome = self.classify_io_end(kind, &error);
                    self.terminate(&outcome)?;
                } else {
                    self.protocol_failure(error.code, &error.reason, deadline)
                        .await?;
                }
                return Ok(self.pending.pop_front());
            }
        };

        self.peer_input.frames = self.peer_input.frames.saturating_add(1);
        self.peer_input.bytes = self
            .peer_input
            .bytes
            .saturating_add(u64::try_from(decoded.raw.bytes().len()).unwrap_or(u64::MAX));
        let ping_ack = if let Frame::Ping(ping) = &decoded.frame
            && ping.ack
        {
            if let Some(readiness) = &mut self.readiness_ping
                && readiness.opaque == ping.opaque_data
            {
                readiness.acked = true;
            }
            Some(ping.opaque_data)
        } else {
            None
        };

        self.record_inbound(Evidence::Frame(&decoded.raw), "received frame")?;
        if let Some((code, reason)) = self.pre_process_limits(&decoded) {
            self.protocol_failure(code, &reason, deadline).await?;
            return Ok(self.pending.pop_front());
        }
        self.track_header_raw(&decoded.raw);
        drop(decoded.raw);
        let capacity_changed = self.bounded_streaming.is_some()
            && matches!(&decoded.frame, Frame::WindowUpdate(_) | Frame::Settings(_));
        let block_ends = match &decoded.frame {
            Frame::Headers(head) => head.end_headers,
            Frame::Continuation(more) => more.end_headers,
            _ => false,
        };
        let mut result = self.process_frame(decoded.frame);
        // Judged here, and what is refused dropped, before anything can wait for the
        // peer (cr-32zygt). A client's list never is too large here: decoding it stops
        // at the limit.
        let mut too_large = None;
        if let Ok(Some(ReceivedFrame::Headers {
            stream_id, headers, ..
        })) = &result
        {
            let bytes = headers.iter().map(Header::size).sum::<usize>();
            let limit = self.limits.max_header_list_bytes;
            if bytes > limit as usize {
                too_large = Some(StreamEnd::HeadersTooLarge { bytes, limit });
                let refused = H2Error::stream(*stream_id, ErrorCode::Cancel, "header list");
                result = Err(refused);
            }
        }
        // Not before the block ends: its frames are counted there.
        if block_ends && !matches!(result, Ok(Some(ReceivedFrame::Headers { .. }))) {
            self.header_block = None;
            if let Some(decoder) = &mut self.field_decoder {
                decoder.forget();
            }
        }
        if (matches!(result, Ok(Some(ReceivedFrame::Reset { .. })))
            || result.as_ref().is_err_and(|error| {
                error.stream_id.is_some() && error.code != ErrorCode::FlowControlError
            }))
            && !self.allow_peer_reset(deadline).await?
        {
            return Ok(self.pending.pop_front());
        }
        let received = match result {
            Ok(received) => received,
            // Exceeding the configured receive window is a connection-level
            // resource violation for teapot even when the sans-I/O core can
            // attribute it to one stream. The configured-limit contract is a
            // GOAWAY with FLOW_CONTROL_ERROR, not a stream reset that lets the
            // same peer keep consuming work.
            Err(error) if error.code == ErrorCode::FlowControlError => {
                self.protocol_failure(error.code, &error.message, deadline)
                    .await?;
                return Ok(self.pending.pop_front());
            }
            Err(error) if error.stream_id.is_some() => {
                let stream_id = error.stream_id.unwrap_or_default();
                self.connection.reset_stream(stream_id, error.code);
                if let Some(streaming) = &mut self.bounded_streaming {
                    streaming.reset(stream_id);
                }
                self.flush_with(deadline, None).await?;
                self.streams.remove(&stream_id);
                let malformed = StreamEnd::Interrupted {
                    code: Some(error.code),
                    reason: error.message,
                };
                return Ok(Some(Event::End {
                    stream_id,
                    outcome: too_large.unwrap_or(malformed),
                }));
            }
            Err(error) => {
                self.protocol_failure(error.code, &error.message, deadline)
                    .await?;
                return Ok(self.pending.pop_front());
            }
        };
        self.flush_with(deadline, None).await?;
        if self.terminated {
            return Ok(self.pending.pop_front());
        }
        let event = self.event_of(received, deadline).await?;
        if let Some(opaque) = ping_ack {
            if let Some(event) = event {
                self.pending.push_back(event);
            }
            return Ok(Some(Event::ReadinessAck(opaque)));
        }
        if capacity_changed {
            if event.is_some() {
                self.pending.push_back(Event::SendCapacityChanged);
            } else {
                return Ok(Some(Event::SendCapacityChanged));
            }
        }
        Ok(event)
    }

    fn process_frame(&mut self, frame: Frame) -> Result<Option<ReceivedFrame>, H2Error> {
        let Some(decoder) = &mut self.field_decoder else {
            return self.connection.process_frame(frame);
        };
        let end_fields = decoder.collect(&frame);
        let result = self.connection.process_frame(frame);
        if end_fields
            && result
                .as_ref()
                .err()
                .is_none_or(|error| error.stream_id.is_some())
        {
            let fields = match &result {
                Ok(Some(ReceivedFrame::Headers { headers, .. })) => Some(headers.as_slice()),
                _ => None,
            };
            let opaque = decoder
                .finish(fields, self.limits.max_decoded_list(self.role))
                .map_err(|()| H2Error::compression("could not retain exact field bytes"))?;
            if let Some(block) = &mut self.header_block {
                block.opaque_values = opaque;
            }
        }
        result
    }

    fn classify_io_end(&self, kind: io::ErrorKind, error: &FrameReadError) -> ConnectionEnd {
        let position = if self.streams.is_empty() && error.bytes.is_empty() {
            Position::Boundary
        } else {
            Position::InsideMessage
        };
        let io_error = io::Error::new(kind, error.reason.clone());
        match classify_read_error(&io_error, position) {
            ReadVerdict::Cancelled => ConnectionEnd::Cancelled,
            ReadVerdict::CleanEnd => ConnectionEnd::Clean,
            ReadVerdict::Interrupted | ReadVerdict::Failed => ConnectionEnd::Interrupted {
                reason: error.reason.clone(),
            },
        }
    }

    fn pre_process_limits(&mut self, decoded: &DecodedFrame) -> Option<(ErrorCode, String)> {
        if let Some(budget) = &mut self.receive_budget {
            budget.arriving = 0;
            if let Frame::Data(data) = &decoded.frame {
                // The core does not know which of its credit was held back.
                let len = u64::from(data.flow_controlled_len);
                let Some(left) = budget.out.checked_sub(len) else {
                    return Some((
                        ErrorCode::FlowControlError,
                        "data exceeds connection flow control window".to_owned(),
                    ));
                };
                budget.out = left;
                budget.arriving = data.data.len() as u64;
            }
        }
        if self.is_overhead(&decoded.frame) {
            let limit = self.limits.max_overhead_frames;
            if !self.overhead.count(runtime_now(), limit) {
                return Some((
                    ErrorCode::EnhanceYourCalm,
                    format!("connection frame overhead limit {limit} exceeded"),
                ));
            }
        }

        match &decoded.frame {
            Frame::Headers(headers) => {
                let new_stream = self.connection.stream(headers.stream_id).is_none();
                if new_stream
                    && self.connection.active_stream_count()
                        >= self.limits.max_concurrent_streams as usize
                {
                    return Some((
                        ErrorCode::EnhanceYourCalm,
                        format!(
                            "max concurrent streams {} exceeded",
                            self.limits.max_concurrent_streams
                        ),
                    ));
                }
                if decoded.raw.bytes().len() > self.limits.max_header_block_bytes() {
                    return Some((
                        ErrorCode::EnhanceYourCalm,
                        "header block wire bytes exceed configured bound".to_owned(),
                    ));
                }
            }
            Frame::Continuation(continuation) => {
                let block = self.header_block.as_ref()?;
                if continuation.stream_id == block.stream_id
                    && block.continuations >= self.limits.max_continuation_frames
                {
                    return Some((
                        ErrorCode::EnhanceYourCalm,
                        format!(
                            "CONTINUATION frame limit {} exceeded",
                            self.limits.max_continuation_frames
                        ),
                    ));
                }
                if block.bytes.saturating_add(decoded.raw.bytes().len())
                    > self.limits.max_header_block_bytes()
                {
                    return Some((
                        ErrorCode::EnhanceYourCalm,
                        "header block wire bytes exceed configured bound".to_owned(),
                    ));
                }
            }
            Frame::PushPromise(_) => {
                return Some((
                    ErrorCode::ProtocolError,
                    "server push is disabled".to_owned(),
                ));
            }
            _ => {}
        }
        None
    }

    fn is_overhead(&mut self, frame: &Frame) -> bool {
        match frame {
            Frame::WindowUpdate(update) => {
                let Some(streaming) = &mut self.bounded_streaming else {
                    return true;
                };
                // Valid transfers repay consumed output as they go. Keep
                // the lifetime overhead limit for unsolicited credit.
                let credit = if update.stream_id == 0 {
                    Some(&mut streaming.sent_connection_credit)
                } else {
                    streaming.sent_stream_credit.get_mut(&update.stream_id)
                };
                let increment = u64::from(update.increment);
                credit.is_none_or(|credit| {
                    let excess = increment > *credit;
                    *credit = credit.saturating_sub(increment);
                    excess
                })
            }
            Frame::Ping(_) | Frame::Priority(_) | Frame::Unknown { .. } => true,
            Frame::Settings(settings) if settings.ack => {
                std::mem::replace(&mut self.settings_acked, true)
            }
            Frame::Settings(_) => self.connection.state() != ConnectionState::Handshaking,
            Frame::Data(data) => data.data.is_empty() && !data.end_stream,
            _ => false,
        }
    }

    fn track_header_raw(&mut self, raw: &RawFrame) {
        match raw.frame_type() {
            0x1 => self.header_block = Some(HeaderBuilder::new(raw.clone())),
            0x9 => {
                if let Some(block) = self.header_block.as_mut() {
                    block.push(raw.clone());
                }
            }
            _ => {}
        }
    }

    async fn event_of(
        &mut self,
        received: Option<ReceivedFrame>,
        deadline: Option<OperationDeadline>,
    ) -> Result<Option<Event>, DriverError> {
        let Some(received) = received else {
            return Ok(None);
        };
        match received {
            ReceivedFrame::Headers {
                stream_id,
                headers,
                end_stream,
            } => {
                self.headers_event(stream_id, headers, end_stream, deadline)
                    .await
            }
            ReceivedFrame::Data {
                stream_id,
                data,
                end_stream,
            } => {
                self.overhead.data(data.len());
                if end_stream {
                    self.finish_stream(stream_id, StreamEnd::Complete);
                }
                Ok(Some(Event::BodyChunk {
                    stream_id,
                    bytes: data,
                }))
            }
            ReceivedFrame::Reset {
                stream_id,
                error_code,
            } => {
                if let Some(streaming) = &mut self.bounded_streaming {
                    streaming.reset(stream_id);
                }
                self.streams.remove(&stream_id);
                Ok(Some(Event::End {
                    stream_id,
                    outcome: StreamEnd::Interrupted {
                        code: Some(error_code),
                        reason: format!("peer reset stream with {error_code}"),
                    },
                }))
            }
            ReceivedFrame::GoAway {
                last_stream_id,
                error_code,
                debug_data,
            } => {
                let debug_data = bounded_debug(debug_data);
                let refused: Vec<u32> = self
                    .streams
                    .keys()
                    .copied()
                    .filter(|stream_id| locally_initiated(self.role, *stream_id))
                    .filter(|stream_id| *stream_id > last_stream_id)
                    .collect();
                for stream_id in refused {
                    self.finish_stream(
                        stream_id,
                        StreamEnd::Unprocessed {
                            last_stream_id,
                            code: error_code,
                        },
                    );
                }
                self.pending.push_back(Event::GoAway {
                    last_stream_id,
                    code: error_code,
                    debug_data: debug_data.clone(),
                });
                let active = if self.bounded_streaming.is_some() && self.role == Role::Server {
                    self.connection.active_stream_count() != 0
                } else {
                    !self.streams.is_empty()
                };
                if !active {
                    self.terminate(&ConnectionEnd::PeerGoAway {
                        last_stream_id,
                        code: error_code,
                        debug_data,
                    })?;
                }
                Ok(self.pending.pop_front())
            }
            ReceivedFrame::PushPromise { .. } => {
                self.protocol_failure(
                    ErrorCode::ProtocolError,
                    "server push is disabled",
                    deadline,
                )
                .await?;
                Ok(self.pending.pop_front())
            }
        }
    }

    async fn headers_event(
        &mut self,
        stream_id: u32,
        headers: Vec<Header>,
        end_stream: bool,
        deadline: Option<OperationDeadline>,
    ) -> Result<Option<Event>, DriverError> {
        let raw = self.header_block.take().map_or_else(
            || HeaderBlock {
                opaque_values: BTreeMap::new(),
                frames: Vec::new(),
                bytes: 0,
            },
            HeaderBuilder::finish,
        );
        let informational = self.role == Role::Client && informational(&headers);
        let meta = self.streams.entry(stream_id).or_default();
        let trailers = meta.final_head_seen && !informational;
        if !informational && !trailers {
            meta.final_head_seen = true;
        }
        if trailers {
            if end_stream {
                self.finish_stream(stream_id, StreamEnd::Complete);
            }
            return Ok(Some(Event::Trailers {
                stream_id,
                headers,
                raw,
            }));
        }

        let admission = self.gate.admit(stream_id, &headers);
        if let GateDecision::Refuse { reason } = &admission {
            self.connection
                .reset_stream(stream_id, ErrorCode::RefusedStream);
            self.flush_with(deadline, None).await?;
            self.finish_stream(
                stream_id,
                StreamEnd::Refused {
                    reason: reason.clone(),
                },
            );
        } else if end_stream {
            self.finish_stream(stream_id, StreamEnd::Complete);
        }
        Ok(Some(Event::Head {
            stream_id,
            headers,
            raw,
            informational,
            admission,
        }))
    }

    fn finish_stream(&mut self, stream_id: u32, outcome: StreamEnd) {
        self.streams.remove(&stream_id);
        self.pending.push_back(Event::End { stream_id, outcome });
    }

    async fn protocol_failure(
        &mut self,
        code: ErrorCode,
        reason: &str,
        deadline: Option<OperationDeadline>,
    ) -> Result<(), DriverError> {
        if !self.terminated {
            let outcome = ConnectionEnd::Protocol {
                code,
                reason: reason.to_owned(),
            };
            self.connection
                .goaway(code, Bytes::copy_from_slice(debug_bytes(reason)));
            let flushed = self.flush_with(deadline, Some(outcome.clone())).await;
            if !self.terminated {
                self.terminate(&outcome)?;
            }
            flushed?;
        }
        Ok(())
    }

    fn terminate(&mut self, outcome: &ConnectionEnd) -> Result<(), DriverError> {
        if self.terminated {
            return Ok(());
        }
        self.terminated = true;
        // bn-23vf: every refused effect ends the connection here, at once
        // (synchronously after it failed), and only the first end counts.
        self.gate_cut = crate::browser::gate::take_refusal();
        self.terminal = Some(outcome.clone());
        let reason = connection_reason(outcome);
        let code = connection_code(outcome);
        for stream_id in std::mem::take(&mut self.streams).into_keys() {
            self.pending.push_back(Event::End {
                stream_id,
                outcome: StreamEnd::Interrupted {
                    code,
                    reason: reason.clone(),
                },
            });
        }
        self.pending
            .push_back(Event::ConnectionEnd(outcome.clone()));
        self.recorder
            .record(Evidence::ConnectionEnd(outcome))
            .map_err(DriverError::Record)
    }

    fn record_incomplete(&mut self, error: &FrameReadError) -> Result<(), DriverError> {
        self.record_inbound(
            Evidence::Incomplete {
                bytes: &error.bytes,
                reason: &error.reason,
            },
            "incomplete frame",
        )
    }

    fn record_inbound(
        &mut self,
        evidence: Evidence<'_>,
        location: &str,
    ) -> Result<(), DriverError> {
        if let Err(error) = self.recorder.record(evidence) {
            let outcome = ConnectionEnd::Interrupted {
                reason: format!("HTTP/2 inbound {location} evidence recording failed: {error}"),
            };
            let _ = self.terminate(&outcome);
            return Err(DriverError::Record(error));
        }
        Ok(())
    }

    fn write_deadline(&self, deadline: Option<OperationDeadline>) -> Option<OperationDeadline> {
        self.bounded_streaming
            .as_ref()
            .and_then(|streaming| streaming.write_timeout)
            .map(|timeout| OperationDeadline {
                at: runtime_now() + timeout,
                kind: DeadlineKind::Idle,
            })
            .filter(|write| deadline.is_none_or(|read| write.at < read.at))
            .or(deadline)
    }

    fn next_outbound_frame(&mut self) -> Option<Frame> {
        if let Some(frame) = self.continuations.pop_front() {
            return Some(frame);
        }
        let mut frame = loop {
            let budget = &mut self.receive_budget;
            match (self.connection.next_frame(), budget) {
                (Some(Frame::WindowUpdate(update)), Some(budget)) if update.stream_id == 0 => {
                    budget.owed += u64::from(update.increment);
                    if let Some(credit) = budget.pay() {
                        break credit;
                    }
                }
                (Some(Frame::Settings(mut frame)), _) => {
                    // The core knows where decoding stops; a server is told the limit.
                    for setting in &mut frame.settings {
                        if let Setting::MaxHeaderListSize(size) = setting {
                            *size = self.limits.max_header_list_bytes;
                        }
                    }
                    break Frame::Settings(frame);
                }
                (Some(frame), _) => break frame,
                (None, budget) => return budget.as_mut()?.pay(),
            }
        };
        if let Frame::Headers(head) = &mut frame
            && self
                .literal_output
                .as_ref()
                .is_some_and(|(id, _)| *id == head.stream_id)
        {
            let (_, extra) = self.literal_output.take().expect("pending literal section");
            // The native block contains at most the status and table-size updates.
            debug_assert!(head.end_headers);
            let mut full = head.header_block.to_vec();
            full.extend_from_slice(&extra);
            let mut remaining = Bytes::from(full);
            let max = self.connection.remote_settings().max_frame_size as usize;
            head.header_block = remaining.split_to(max.min(remaining.len()));
            head.end_headers = remaining.is_empty();
            while !remaining.is_empty() {
                let part = remaining.split_to(max.min(remaining.len()));
                self.continuations
                    .push_back(Frame::Continuation(ContinuationFrame {
                        stream_id: head.stream_id,
                        header_block: part,
                        end_headers: remaining.is_empty(),
                    }));
            }
        }
        Some(frame)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "one frame's write, its deadline and its evidence, in wire order"
    )]
    async fn flush_with(
        &mut self,
        deadline: Option<OperationDeadline>,
        failure_outcome: Option<ConnectionEnd>,
    ) -> Result<(), DriverError> {
        let deadline = self.write_deadline(deadline);
        while let Some(frame) = self.next_outbound_frame() {
            let raw = raw::encode(&frame).map_err(local_protocol)?;
            // bn-3a3c: no frame (HEADERS, CONTINUATION, DATA or any other)
            // leaves a task whose sandbox-gate ticket was revoked.
            if let Some(source) = gate_refused() {
                return self.fail_frame_write(&raw, 0, source, failure_outcome.clone());
            }
            if let Err(error) = self.recorder.record(Evidence::FrameAttempt(&raw)) {
                let outcome =
                    failure_outcome
                        .clone()
                        .unwrap_or_else(|| ConnectionEnd::Interrupted {
                            reason: "outbound frame attempt evidence failed".to_owned(),
                        });
                let _ = self.terminate(&outcome);
                return Err(DriverError::Record(error));
            }

            let mut written = 0;
            while written < raw.bytes().len() {
                let write = self.stream.write(&raw.bytes()[written..]);
                let result = if let Some(deadline) = deadline {
                    if let Ok(result) = asupersync::time::timeout_at(deadline.at, write).await {
                        result
                    } else {
                        let reason = format!(
                            "{:?} deadline elapsed after {written}/{} outbound frame bytes",
                            deadline.kind,
                            raw.bytes().len()
                        );
                        if let Err(error) = self.recorder.record(Evidence::FramePartial {
                            frame: &raw,
                            written,
                            reason: &reason,
                        }) {
                            let _ = self.terminate(&ConnectionEnd::Deadline(deadline.kind));
                            return Err(DriverError::Record(error));
                        }
                        self.terminate(&ConnectionEnd::Deadline(deadline.kind))?;
                        return Ok(());
                    }
                } else {
                    write.await
                };
                match result {
                    Ok(0) => {
                        let source = io::Error::new(
                            io::ErrorKind::WriteZero,
                            "HTTP/2 transport accepted zero frame bytes",
                        );
                        return self.fail_frame_write(
                            &raw,
                            written,
                            source,
                            failure_outcome.clone(),
                        );
                    }
                    Ok(count) => {
                        if written == 0 {
                            self.recorder.frame_begun(&raw);
                        }
                        written = written.saturating_add(count);
                    }
                    Err(source) => {
                        return self.fail_frame_write(
                            &raw,
                            written,
                            source,
                            failure_outcome.clone(),
                        );
                    }
                }
            }
            if let Err(error) = self.recorder.record(Evidence::Frame(&raw)) {
                let outcome =
                    failure_outcome
                        .clone()
                        .unwrap_or_else(|| ConnectionEnd::Interrupted {
                            reason: "outbound frame completion evidence failed".to_owned(),
                        });
                let _ = self.terminate(&outcome);
                return Err(DriverError::Record(error));
            }
            if let Frame::Data(data) = &frame {
                self.overhead.data(data.data.len());
            }
        }

        let flush = self.stream.flush();
        let result = if let Some(deadline) = deadline {
            if let Ok(result) = asupersync::time::timeout_at(deadline.at, flush).await {
                result
            } else {
                self.terminate(&ConnectionEnd::Deadline(deadline.kind))?;
                return Ok(());
            }
        } else {
            flush.await
        };
        if let Err(source) = result {
            let outcome = failure_outcome.unwrap_or_else(|| write_failure_outcome(&source, 0, 0));
            let _ = self.terminate(&outcome);
            return Err(DriverError::Write {
                source,
                written: 0,
                attempted: 0,
            });
        }
        Ok(())
    }

    fn fail_frame_write(
        &mut self,
        raw: &RawFrame,
        written: usize,
        source: io::Error,
        failure_outcome: Option<ConnectionEnd>,
    ) -> Result<(), DriverError> {
        let reason = source.to_string();
        let record = self.recorder.record(Evidence::FramePartial {
            frame: raw,
            written,
            reason: &reason,
        });
        let outcome = failure_outcome
            .unwrap_or_else(|| write_failure_outcome(&source, written, raw.bytes().len()));
        let terminate = self.terminate(&outcome);
        if let Err(error) = record {
            return Err(DriverError::Record(error));
        }
        terminate?;
        Err(DriverError::Write {
            source,
            written,
            attempted: raw.bytes().len(),
        })
    }

    fn ensure_open(&self) -> Result<(), DriverError> {
        if let Some(outcome) = &self.terminal {
            return Err(DriverError::Terminated {
                outcome: outcome.clone(),
            });
        }
        if self.connection.state() != ConnectionState::Open {
            return Err(DriverError::LocalProtocol {
                code: ErrorCode::ProtocolError,
                reason: format!("connection is not open ({:?})", self.connection.state()),
            });
        }
        Ok(())
    }

    fn ensure_stream_io(&self) -> Result<(), DriverError> {
        if self.terminal.is_none() && self.connection.state() == ConnectionState::Closing {
            return Ok(());
        }
        self.ensure_open()
    }

    fn check_outbound_headers(&self, headers: &[Header]) -> Result<(), DriverError> {
        let total = headers
            .iter()
            .map(Header::size)
            .try_fold(0_usize, usize::checked_add)
            .unwrap_or(usize::MAX);
        self.check_outbound_size(total)
    }

    fn check_outbound_size(&self, total: usize) -> Result<(), DriverError> {
        let limit =
            self.limits
                .max_header_list_bytes
                .min(self.connection.remote_settings().max_header_list_size) as usize;
        if total > limit {
            return Err(DriverError::OutputTooLarge { got: total, limit });
        }
        Ok(())
    }
}

fn runtime_now() -> Time {
    Cx::current().map_or(Time::ZERO, |cx| cx.now())
}

fn earlier_deadline(
    now: Time,
    continuation: Option<Duration>,
    caller: Option<OperationDeadline>,
) -> Option<(Time, Option<DeadlineKind>)> {
    let continuation = continuation.map(|after| now + after);
    match (continuation, caller) {
        (Some(a), Some(b)) if a <= b.at => Some((a, None)),
        (Some(_) | None, Some(b)) => Some((b.at, Some(b.kind))),
        (Some(a), None) => Some((a, None)),
        (None, None) => None,
    }
}

fn write_failure_outcome(source: &io::Error, written: usize, attempted: usize) -> ConnectionEnd {
    if source.kind() == io::ErrorKind::Interrupted {
        ConnectionEnd::Cancelled
    } else {
        ConnectionEnd::Interrupted {
            reason: format!("HTTP/2 write failed after {written}/{attempted} bytes: {source}"),
        }
    }
}

fn local_protocol(error: H2Error) -> DriverError {
    DriverError::LocalProtocol {
        code: error.code,
        reason: error.message,
    }
}

fn informational(headers: &[Header]) -> bool {
    headers
        .iter()
        .find(|header| header.name == ":status")
        .and_then(|header| header.value.parse::<u16>().ok())
        .is_some_and(|status| (100..200).contains(&status))
}

const fn locally_initiated(role: Role, stream_id: u32) -> bool {
    match role {
        Role::Client => stream_id % 2 == 1,
        Role::Server => stream_id.is_multiple_of(2),
    }
}

fn bounded_debug(debug_data: Bytes) -> Bytes {
    if debug_data.len() <= MAX_GOAWAY_DEBUG {
        debug_data
    } else {
        debug_data.slice(..MAX_GOAWAY_DEBUG)
    }
}

fn debug_bytes(reason: &str) -> &[u8] {
    let bytes = reason.as_bytes();
    &bytes[..bytes.len().min(MAX_GOAWAY_DEBUG)]
}

fn connection_reason(outcome: &ConnectionEnd) -> String {
    match outcome {
        ConnectionEnd::Clean => "connection closed cleanly".to_owned(),
        ConnectionEnd::LocalShutdown => "local shutdown".to_owned(),
        ConnectionEnd::Cancelled => "connection task cancelled".to_owned(),
        ConnectionEnd::Deadline(kind) => format!("{kind:?} deadline elapsed"),
        ConnectionEnd::Interrupted { reason } | ConnectionEnd::Protocol { reason, .. } => {
            reason.clone()
        }
        ConnectionEnd::PeerGoAway {
            last_stream_id,
            code,
            ..
        } => format!("peer GOAWAY {code} after stream {last_stream_id}"),
    }
}

const fn connection_code(outcome: &ConnectionEnd) -> Option<ErrorCode> {
    match outcome {
        ConnectionEnd::Protocol { code, .. } | ConnectionEnd::PeerGoAway { code, .. } => {
            Some(*code)
        }
        ConnectionEnd::Clean
        | ConnectionEnd::LocalShutdown
        | ConnectionEnd::Cancelled
        | ConnectionEnd::Deadline(_)
        | ConnectionEnd::Interrupted { .. } => None,
    }
}

/// bn-3a3c: the error a frame write takes when the polling task's
/// sandbox-gate ticket was revoked (`crate::browser::gate`); `None` when the
/// write may go. bn-23vf: a refusal, noted for the task
/// (`crate::browser::gate::refusal`).
fn gate_refused() -> Option<io::Error> {
    (!crate::browser::gate::write_allowed()).then(crate::browser::gate::refusal)
}

#[cfg(test)]
mod overhead_tests {
    use super::{Duration, OVERHEAD_DATA_BYTES, Overhead, Time};

    const LIMIT: u32 = 100;

    /// How many frames in a row are accepted at `now`.
    fn accepted(overhead: &mut Overhead, now: Time) -> u32 {
        (0..=LIMIT)
            .find(|_| !overhead.count(now, LIMIT))
            .expect("the limit holds")
    }

    #[test]
    fn work_pays_for_overhead_and_nothing_is_saved_up() {
        let now = Time::from_secs(5);
        let mut overhead = Overhead::new(now);
        overhead.stream();
        overhead.data(1 << 30);
        assert_eq!(accepted(&mut overhead, now), LIMIT, "no credit from before");
        overhead.stream();
        assert_eq!(accepted(&mut overhead, now), 4);
        // Small pieces of DATA add up to one frame.
        for _ in 0..OVERHEAD_DATA_BYTES {
            assert_eq!(accepted(&mut overhead, now), 0);
            overhead.data(1);
        }
        assert_eq!(accepted(&mut overhead, now), 1);
    }

    #[test]
    fn time_pays_for_the_pings_of_a_quiet_connection() {
        let mut now = Time::from_secs(5);
        let mut overhead = Overhead::new(now);
        assert_eq!(accepted(&mut overhead, now), LIMIT);
        now = now + Duration::from_millis(999);
        assert_eq!(accepted(&mut overhead, now), 0);
        now = now + Duration::from_millis(1);
        assert_eq!(accepted(&mut overhead, now), 4);
        for _ in 0..10_000 {
            now = now + Duration::from_secs(1);
            assert!(overhead.count(now, LIMIT), "one ping a second");
        }
        // Parts of a second are not lost: four frames at 0.9 s steps.
        let mut overhead = Overhead::new(now);
        assert_eq!(accepted(&mut overhead, now), LIMIT);
        let paid: u32 = (0..10)
            .map(|_| {
                now = now + Duration::from_millis(900);
                accepted(&mut overhead, now)
            })
            .sum();
        assert_eq!(paid, 9 * 4);
    }
}

#[cfg(test)]
mod release_tests {
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};

    use asupersync::bytes::Bytes;
    use asupersync::http::h2::Frame;
    use asupersync::http::h2::frame::{DataFrame, SettingsFrame};
    use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
    use asupersync::lab::{LabConfig, run_async_under_lab_with_config};

    use super::{AllowAll, Driver, Limits, NoopRecorder, ReleaseOutcome, ReleaseState};
    use crate::clock::SystemClock;
    use crate::h2::raw;
    use crate::replay::hold::HeldFrames;

    struct WriteBoundary {
        input: Vec<u8>,
        read: usize,
        writes: Arc<Mutex<Vec<Vec<u8>>>>,
        mode: Arc<Mutex<ReleaseMode>>,
        calls: Arc<AtomicUsize>,
    }

    #[derive(Clone, Copy)]
    enum ReleaseMode {
        Complete,
        Short(usize),
        WriteError,
        FlushError,
    }

    impl AsyncRead for WriteBoundary {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.read == self.input.len() {
                return Poll::Pending;
            }
            let n = buffer.remaining().min(self.input.len() - self.read);
            let end = self.read + n;
            buffer.put_slice(&self.input[self.read..end]);
            self.read = end;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for WriteBoundary {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let mode = *self.mode.lock().expect("mode");
            let n = match mode {
                ReleaseMode::Complete | ReleaseMode::FlushError => bytes.len(),
                ReleaseMode::Short(n) => n.min(bytes.len()),
                ReleaseMode::WriteError => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "planted release write error",
                    )));
                }
            };
            self.writes
                .lock()
                .expect("writes")
                .push(bytes[..n].to_vec());
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if matches!(*self.mode.lock().expect("mode"), ReleaseMode::FlushError) {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "planted release flush error",
                )))
            } else {
                Poll::Ready(Ok(()))
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn peer_handshake() -> Vec<u8> {
        let mut input = raw::encode(&Frame::Settings(SettingsFrame::new(Vec::new())))
            .expect("SETTINGS")
            .bytes()
            .to_vec();
        input.extend_from_slice(
            raw::encode(&Frame::Settings(SettingsFrame::ack()))
                .expect("SETTINGS ACK")
                .bytes(),
        );
        input
    }

    fn twenty_terminals() -> HeldFrames {
        let mut held = HeldFrames::default();
        for index in 0..20_u32 {
            held.push(
                raw::encode(&Frame::Data(DataFrame::new(
                    index * 2 + 1,
                    Bytes::new(),
                    true,
                )))
                .expect("terminal DATA"),
            );
        }
        held
    }

    fn assert_rate_turn(outcome: &ReleaseOutcome, expected: bool) {
        assert_eq!(
            crate::race::release_may_have_left(outcome.complete_streams, outcome.ambiguous_streams),
            expected
        );
    }

    #[test]
    fn release_accounting_covers_short_write_boundaries_and_io_errors_without_retry() {
        let config = LabConfig::new(0x5a81).worker_count(1).max_steps(100_000);
        let ((), report) = run_async_under_lab_with_config(config, |_cx| async move {
            let attempted = 20 * raw::FRAME_HEADER_LEN;
            let modes = [
                ReleaseMode::Complete,
                ReleaseMode::Short(0),
                ReleaseMode::Short(1),
                ReleaseMode::Short(raw::FRAME_HEADER_LEN - 1),
                ReleaseMode::Short(raw::FRAME_HEADER_LEN),
                ReleaseMode::Short(raw::FRAME_HEADER_LEN + 1),
                ReleaseMode::Short(2 * raw::FRAME_HEADER_LEN),
                ReleaseMode::Short(attempted - 1),
                ReleaseMode::WriteError,
                ReleaseMode::FlushError,
            ];
            for mode in modes {
                let writes = Arc::new(Mutex::new(Vec::new()));
                let selected = Arc::new(Mutex::new(ReleaseMode::Complete));
                let calls = Arc::new(AtomicUsize::new(0));
                let stream = WriteBoundary {
                    input: peer_handshake(),
                    read: 0,
                    writes: Arc::clone(&writes),
                    mode: Arc::clone(&selected),
                    calls: Arc::clone(&calls),
                };
                let mut driver = Driver::client(
                    stream,
                    Limits::default(),
                    SystemClock::shared(),
                    NoopRecorder,
                    AllowAll,
                );
                driver.handshake().await.expect("handshake");
                let baseline = writes.lock().expect("writes").len();
                let baseline_calls = calls.load(Ordering::SeqCst);
                *selected.lock().expect("mode") = mode;
                let outcome = driver
                    .release_held(&twenty_terminals())
                    .await
                    .expect("release accounting");
                let write_sizes: Vec<usize> = writes
                    .lock()
                    .expect("writes")
                    .iter()
                    .skip(baseline)
                    .map(Vec::len)
                    .collect();
                assert_eq!(
                    calls.load(Ordering::SeqCst) - baseline_calls,
                    1,
                    "one release write, never a retry"
                );
                match mode {
                    ReleaseMode::Complete => {
                        assert_eq!(outcome.state, ReleaseState::Complete);
                        assert_eq!(outcome.complete_streams, 20);
                        assert_eq!(write_sizes, vec![attempted]);
                        assert_rate_turn(&outcome, true);
                    }
                    ReleaseMode::Short(cut) => {
                        assert_eq!(outcome.state, ReleaseState::ShortWrite);
                        assert_eq!(outcome.written, Some(cut));
                        assert_eq!(outcome.terminal_frames, cut / raw::FRAME_HEADER_LEN);
                        assert_eq!(outcome.complete_streams, cut / raw::FRAME_HEADER_LEN);
                        assert_eq!(outcome.ambiguous_streams, 0);
                        assert_eq!(write_sizes, vec![cut]);
                        assert_rate_turn(&outcome, cut >= raw::FRAME_HEADER_LEN);
                    }
                    ReleaseMode::WriteError => {
                        assert_eq!(outcome.state, ReleaseState::WriteError);
                        assert_eq!(outcome.written, None);
                        assert_eq!(outcome.complete_streams, 0);
                        assert_eq!(outcome.ambiguous_streams, 20);
                        assert_eq!(write_sizes, Vec::<usize>::new());
                        assert_rate_turn(&outcome, true);
                    }
                    ReleaseMode::FlushError => {
                        assert_eq!(outcome.state, ReleaseState::FlushError);
                        assert_eq!(outcome.written, Some(attempted));
                        assert_eq!(outcome.terminal_frames, 20);
                        assert_eq!(outcome.complete_streams, 20);
                        assert_eq!(write_sizes, vec![attempted]);
                        assert_rate_turn(&outcome, true);
                    }
                }
            }
        });
        assert!(report.quiescent, "{report:?}");
    }
}
