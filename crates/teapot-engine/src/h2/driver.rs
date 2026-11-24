//! Supplied-stream HTTP/2 connection driver.
//!
//! A [`Driver`] is the only owner of its transport, sans-I/O connection and
//! writer. Application adapters drive it through `&mut self`; no frame can be
//! written around SETTINGS/PING acknowledgements or future held race frames.
//! Received bytes are recorded before `Connection::process_frame`, and all
//! peer-controlled buffers have explicit bounds.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::io;
use std::time::Duration;

use asupersync::Cx;
use asupersync::bytes::Bytes;
use asupersync::http::h2::connection::{CLIENT_PREFACE, ReceivedFrame, RstStreamRateLimit};
use asupersync::http::h2::{
    Connection, ConnectionState, ErrorCode, Frame, H2Error, Header, Settings,
};
use asupersync::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use asupersync::types::Time;
use teapot_store::config::proxy::ProxySettings;

use crate::clock::SharedClock;
use crate::stream::{Position, ReadVerdict, classify_read_error, read_some};

use super::raw::{self, DecodedFrame, FrameReadError, RawFrame, ReadFailure};

const MAX_GOAWAY_DEBUG: usize = 256;
const MAX_HEADER_BLOCK_BYTES: usize = 256 * 1024;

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
    /// PING, unsolicited SETTINGS, PRIORITY, unknown and empty DATA frames
    /// accepted over the life of one connection.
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
        settings.max_header_list_size = self.max_header_list_bytes;
        settings.initial_window_size = self.initial_window_bytes;
        settings.max_frame_size = 16 * 1024;
        settings.continuation_timeout_ms =
            u64::try_from(self.continuation_timeout.as_millis()).unwrap_or(u64::MAX);
        settings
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
    frames: Vec<RawFrame>,
    bytes: usize,
}

impl HeaderBlock {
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
    /// The admission seam refused the initial head.
    Refused {
        /// Gate reason.
        reason: String,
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
    /// A locally produced frame or stream transition was invalid.
    #[error("HTTP/2 local operation ({code}): {reason}")]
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
    stream_id: u32,
    continuations: u32,
    bytes: usize,
    frames: Vec<RawFrame>,
}

impl HeaderBuilder {
    fn new(frame: RawFrame) -> Self {
        Self {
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
            frames: self.frames,
            bytes: self.bytes,
        }
    }
}

/// One deterministic owner of an HTTP/2 connection and supplied stream.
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
    overhead_frames: u32,
    settings_acked: bool,
    started: bool,
    terminated: bool,
    terminal: Option<ConnectionEnd>,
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
            .field("overhead_frames", &self.overhead_frames)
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
            max_rst_streams: limits.max_resets_per_second,
            rst_window_ms: 1_000,
        });
        connection.set_malformed_header_isolation(true);
        let connection_window = limits.initial_window_bytes.max(65_535);
        let _ = connection.set_initial_connection_recv_window(connection_window);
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
            overhead_frames: 0,
            settings_acked: false,
            started: false,
            terminated: false,
            terminal: None,
        }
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
        self.flush_with(None, None).await?;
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
        self.ensure_open()?;
        self.check_outbound_headers(&headers)?;
        self.connection
            .send_headers(stream_id, headers, end_stream)
            .map_err(local_protocol)?;
        self.flush_with(None, None).await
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
        self.ensure_open()?;
        let limit = usize::try_from(self.connection.local_settings().max_frame_size)
            .unwrap_or(raw::MAX_FRAME_PAYLOAD)
            .min(raw::MAX_FRAME_PAYLOAD);
        if bytes.len() > limit {
            return Err(DriverError::OutputTooLarge {
                got: bytes.len(),
                limit,
            });
        }
        self.connection
            .send_data(stream_id, bytes, end_stream)
            .map_err(local_protocol)?;
        self.flush_with(None, None).await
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
        self.ensure_open()?;
        self.connection.reset_stream(stream_id, code);
        self.streams.remove(&stream_id);
        self.flush_with(None, None).await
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
        self.flush_with(deadline, None).await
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
        let armed = earlier_deadline(
            runtime_now(),
            self.connection.continuation_timeout_remaining(),
            deadline,
        );

        let read = self.reader.read_from(&mut self.stream);
        let result = if let Some((at, deadline_kind)) = armed {
            if let Ok(result) = asupersync::time::timeout_at(at, read).await {
                result
            } else {
                if let Some(kind) = deadline_kind {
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
                return Ok(self.pending.pop_front());
            }
        } else {
            read.await
        };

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

        self.record_inbound(Evidence::Frame(&decoded.raw), "received frame")?;
        if let Some((code, reason)) = self.pre_process_limits(&decoded) {
            self.protocol_failure(code, &reason, deadline).await?;
            return Ok(self.pending.pop_front());
        }
        self.track_header_raw(&decoded.raw);
        let received = match self.connection.process_frame(decoded.frame) {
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
                self.flush_with(deadline, None).await?;
                self.streams.remove(&stream_id);
                return Ok(Some(Event::End {
                    stream_id,
                    outcome: StreamEnd::Interrupted {
                        code: Some(error.code),
                        reason: error.message,
                    },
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
        self.event_of(received, deadline).await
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
        if self.is_overhead(&decoded.frame) {
            if self.overhead_frames >= self.limits.max_overhead_frames {
                return Some((
                    ErrorCode::EnhanceYourCalm,
                    format!(
                        "connection frame overhead limit {} exceeded",
                        self.limits.max_overhead_frames
                    ),
                ));
            }
            self.overhead_frames = self.overhead_frames.saturating_add(1);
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
            Frame::Ping(_)
            | Frame::Priority(_)
            | Frame::WindowUpdate(_)
            | Frame::Unknown { .. } => true,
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
                        StreamEnd::Interrupted {
                            code: Some(error_code),
                            reason: format!(
                                "peer GOAWAY boundary {last_stream_id} excludes stream"
                            ),
                        },
                    );
                }
                self.pending.push_back(Event::GoAway {
                    last_stream_id,
                    code: error_code,
                    debug_data: debug_data.clone(),
                });
                if self.streams.is_empty() {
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

    async fn flush_with(
        &mut self,
        deadline: Option<OperationDeadline>,
        failure_outcome: Option<ConnectionEnd>,
    ) -> Result<(), DriverError> {
        while let Some(frame) = self.connection.next_frame() {
            let raw = raw::encode(&frame).map_err(local_protocol)?;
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
                    Ok(count) => written = written.saturating_add(count),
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

    fn check_outbound_headers(&self, headers: &[Header]) -> Result<(), DriverError> {
        let total = headers
            .iter()
            .map(Header::size)
            .try_fold(0_usize, usize::checked_add)
            .unwrap_or(usize::MAX);
        let limit = usize::try_from(self.limits.max_header_list_bytes).unwrap_or(usize::MAX);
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
