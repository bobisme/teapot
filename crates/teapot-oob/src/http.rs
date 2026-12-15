//! Reading requests off a connection, bounded, with teapot-core's codec.
//!
//! There is no parser here: heads are read with
//! `teapot_core::codec::head::HeadParser`, framing is decided by
//! `codec::framing::decide_request` and bodies are read by
//! `codec::body::BodyReader`. A head that never ends is read by
//! `codec::scan::scan_head`, which reads the complete lines of a cut head.
//! This module only moves bytes and keeps every byte it took, in order, as
//! the request's raw bytes:
//!
//! - The head is at most `head_bytes` long, with at most `header_lines`
//!   header lines and a start line of at most `start_line_bytes`; past any
//!   of them the head is cut (`head_truncated`), the request is answered and
//!   the connection closed.
//! - The body is at most `body_bytes` on the wire; past it the body is cut
//!   (`body_truncated`) and the connection closed. Chunk extensions are at
//!   most `chunk_extension_bytes` a line, and the trailers at most
//!   `trailer_bytes` and `header_lines` lines. Both lie inside the body's
//!   `body_bytes`, so a limit set at or over `body_bytes` could never be
//!   reached: [`ReadLimits::unreachable`] names such a field, and the
//!   defaults are checked against it. A body whose framing is ambiguous is
//!   not read at all and is marked cut.
//! - A request must arrive whole within `read_timeout` of its first byte;
//!   the first byte must arrive within `idle_timeout`. A request cut by the
//!   timeout or by the peer closing is still returned, with what arrived.
//! - [`Request::cut`] says which of these bounds ended a request early, so
//!   each is counted apart (`crate::limits`). A request the peer stopped
//!   sending is cut but reached no bound.
//! - Bytes read past one request (pipelining) start the next one, so each
//!   request's raw bytes are exactly its own.

use std::time::{Duration, Instant};

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use teapot_core::codec::body::{BodyError, BodyReader, Outcome};
use teapot_core::codec::chunked::ChunkError;
use teapot_core::codec::event::Event;
use teapot_core::codec::framing::{Framing, decide_request};
use teapot_core::codec::head::{Feed, HeadParser, MessageKind, StartLine};
use teapot_core::codec::limits::{LimitExceeded, Limits as CodecLimits};
use teapot_core::codec::scan::scan_head;
use teapot_core::flow::{Headers, HttpVersion};
use time::OffsetDateTime;

/// Bytes asked of the socket per read.
const READ_CHUNK: usize = 16 * 1024;

/// How long [`Conn::close`] reads and drops what the peer still sends.
pub const LINGER: Duration = Duration::from_secs(1);

/// Most bytes [`Conn::close`] reads and drops.
pub const LINGER_BYTES: usize = 256 * 1024;

/// The bounds of one listener's requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadLimits {
    /// Most bytes of a head.
    pub head_bytes: usize,
    /// Most header lines of a head.
    pub header_lines: usize,
    /// Most bytes of a start line.
    pub start_line_bytes: usize,
    /// Most bytes of a body, on the wire.
    pub body_bytes: usize,
    /// Most bytes of chunk extensions on one chunk-size line.
    pub chunk_extension_bytes: usize,
    /// Most bytes of trailers.
    pub trailer_bytes: usize,
    /// Time from a request's first byte to its end.
    pub read_timeout: Duration,
    /// Time to wait for a request's first byte.
    pub idle_timeout: Duration,
}

impl ReadLimits {
    /// The codec's limits for the head: its bytes, lines and start line.
    fn head_codec(&self) -> CodecLimits {
        CodecLimits::default()
            .with_max_head_bytes(self.head_bytes)
            .with_max_header_lines(self.header_lines)
            .with_max_start_line_bytes(self.start_line_bytes)
    }

    /// The codec's limits for the body: its chunk extensions, and its
    /// trailers (the codec bounds them by its head limits).
    fn body_codec(&self) -> CodecLimits {
        CodecLimits::default()
            .with_max_head_bytes(self.trailer_bytes)
            .with_max_header_lines(self.header_lines)
            .with_max_chunk_extension_bytes(self.chunk_extension_bytes)
    }

    /// The name of a limit that input can never reach, because the body
    /// limit stops the request first: a chunk extension or the trailers
    /// are inside the body's `body_bytes` on the wire. `None` when every
    /// limit can be reached (bn-20gbn).
    #[must_use]
    pub const fn unreachable(&self) -> Option<&'static str> {
        // A chunk-size line with the least framing: a one-digit size, `;`,
        // then the extension and the byte past the limit.
        if self.chunk_extension_bytes.saturating_add(4) > self.body_bytes {
            return Some("chunk_extension_bytes");
        }
        // One chunk of one byte (`1\r\na\r\n`) and the last chunk's size
        // line (`0\r\n`) come before the trailers, then the byte past the
        // limit.
        if self.trailer_bytes.saturating_add(10) > self.body_bytes {
            return Some("trailer_bytes");
        }
        None
    }
}

/// The bound that ended a request early (module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cut {
    /// The head reached `head_bytes`.
    HeadBytes,
    /// The head had more than `header_lines` lines.
    HeaderLines,
    /// The start line was longer than `start_line_bytes`.
    StartLineBytes,
    /// The body reached `body_bytes`.
    BodyBytes,
    /// A chunk-size line had more than `chunk_extension_bytes` of
    /// extensions.
    ChunkExtensionBytes,
    /// The trailers were over `trailer_bytes` or `header_lines`.
    TrailerBytes,
    /// The request was not whole within `read_timeout`.
    ReadTimeout,
}

impl Cut {
    const fn of_head(limit: LimitExceeded) -> Self {
        match limit {
            LimitExceeded::HeadBytes { .. } => Self::HeadBytes,
            LimitExceeded::HeaderLines { .. } => Self::HeaderLines,
            LimitExceeded::StartLineBytes { .. } => Self::StartLineBytes,
        }
    }
}

/// Why [`Conn::send`] wrote nothing more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsent {
    /// The write time passed.
    TimedOut,
    /// The write failed.
    Failed,
}

/// How [`Conn::close`] ended, when a bound ended it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseBound {
    /// The write side did not close within its time.
    WriteTimeout,
    /// The peer still sent at [`LINGER`].
    LingerTime,
    /// The peer still sent at [`LINGER_BYTES`].
    LingerBytes,
}

/// One request, as far as it arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each flag is one independent fact the record keeps as it is"
)]
pub struct Request {
    /// When its first byte was read.
    pub started: OffsetDateTime,
    /// Every byte read for it, in order.
    pub raw: Vec<u8>,
    /// The head part of `raw` (the whole of it when the head never ended).
    pub head: Vec<u8>,
    /// The method, empty when the start line was not read.
    pub method: Vec<u8>,
    /// The target, empty when the start line was not read.
    pub target: Vec<u8>,
    /// The version, when the start line was read.
    pub version: Option<HttpVersion>,
    /// The header fields that were complete.
    pub headers: Headers,
    /// The head was cut by the limit, or never ended.
    pub head_truncated: bool,
    /// The head ended (it may still be cut by the limit).
    pub head_ended: bool,
    /// The body, chunk framing removed.
    pub body: Vec<u8>,
    /// The body was cut, or its end was not found.
    pub body_truncated: bool,
    /// The read timeout ended it.
    pub timed_out: bool,
    /// The bound that ended it early, if one did.
    pub cut: Option<Cut>,
    /// Another request may follow on the connection.
    pub keep_alive: bool,
}

impl Request {
    /// The first `Host` value.
    #[must_use]
    pub fn host(&self) -> Option<&[u8]> {
        self.headers.get(b"host")
    }
}

/// What the next read gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// A request.
    Request(Box<Request>),
    /// The peer closed between requests.
    Closed,
    /// No request began within the idle timeout.
    Idle,
}

/// One connection's reader.
pub struct Conn<S> {
    io: S,
    pending: Vec<u8>,
    pending_at: Option<OffsetDateTime>,
    buf: Vec<u8>,
}

enum Got {
    Bytes(Vec<u8>, OffsetDateTime),
    End,
    TimedOut,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Conn<S> {
    /// A reader over `io`.
    pub fn new(io: S) -> Self {
        Self {
            io,
            pending: Vec::new(),
            pending_at: None,
            buf: vec![0; READ_CHUNK],
        }
    }

    /// The stream, to answer on.
    pub const fn io(&mut self) -> &mut S {
        &mut self.io
    }

    /// Writes all of `bytes` and flushes, within `limit`.
    ///
    /// # Errors
    ///
    /// [`Unsent`].
    pub async fn send(&mut self, cx: &Cx, bytes: &[u8], limit: Duration) -> Result<(), Unsent> {
        let io = &mut self.io;
        match asupersync::time::timeout(cx.now(), limit, async move {
            io.write_all(bytes).await?;
            io.flush().await
        })
        .await
        {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(Unsent::Failed),
            Err(_) => Err(Unsent::TimedOut),
        }
    }

    /// Closes the write side, within `limit`.
    ///
    /// Then reads and drops what the peer still sends, for at most
    /// [`LINGER`] and [`LINGER_BYTES`]: closing a socket with unread bytes
    /// resets the connection, and a reset can destroy the answer before
    /// the peer reads it (a cut head or body leaves bytes unread).
    ///
    /// Returns the bound that ended it, if one did.
    pub async fn close(&mut self, cx: &Cx, limit: Duration) -> Option<CloseBound> {
        let io = &mut self.io;
        if asupersync::time::timeout(cx.now(), limit, io.shutdown())
            .await
            .is_err()
        {
            return Some(CloseBound::WriteTimeout);
        }
        let until = Instant::now() + LINGER;
        let mut dropped = 0;
        while dropped < LINGER_BYTES {
            let wait = until.saturating_duration_since(Instant::now());
            match asupersync::time::timeout(cx.now(), wait, io.read(&mut self.buf)).await {
                Ok(Ok(n)) if n > 0 => dropped += n,
                Ok(_) => return None,
                Err(_) => return Some(CloseBound::LingerTime),
            }
        }
        Some(CloseBound::LingerBytes)
    }

    /// The pending bytes, else one read within `wait`.
    async fn get(&mut self, cx: &Cx, wait: Duration) -> Got {
        if !self.pending.is_empty() {
            let at = self
                .pending_at
                .take()
                .unwrap_or_else(OffsetDateTime::now_utc);
            return Got::Bytes(std::mem::take(&mut self.pending), at);
        }
        let buf = &mut self.buf;
        let io = &mut self.io;
        match asupersync::time::timeout(cx.now(), wait, io.read(buf)).await {
            Ok(Ok(0) | Err(_)) => Got::End,
            Ok(Ok(n)) => Got::Bytes(buf[..n].to_vec(), OffsetDateTime::now_utc()),
            Err(_) => Got::TimedOut,
        }
    }

    fn keep(&mut self, rest: Vec<u8>, at: OffsetDateTime) {
        if !rest.is_empty() {
            self.pending = rest;
            self.pending_at = Some(at);
        }
    }

    /// Reads the next request (module docs).
    pub async fn next(&mut self, cx: &Cx, limits: &ReadLimits) -> Next {
        let mut parser = HeadParser::new(MessageKind::Request, limits.head_codec());
        let mut raw = Vec::new();
        let mut started = None;
        let mut deadline = None;
        let event = loop {
            let wait = deadline.map_or(limits.idle_timeout, |d: Instant| {
                d.saturating_duration_since(Instant::now())
            });
            let (input, at) = match self.get(cx, wait).await {
                Got::Bytes(input, at) => (input, at),
                end @ (Got::End | Got::TimedOut) => {
                    let timed_out = matches!(end, Got::TimedOut);
                    let Some(started) = started else {
                        return if timed_out { Next::Idle } else { Next::Closed };
                    };
                    return Next::Request(Box::new(cut_head(raw, started, timed_out)));
                }
            };
            if started.is_none() {
                started = Some(at);
                deadline = Some(Instant::now() + limits.read_timeout);
            }
            match parser.feed(&input) {
                Feed::NeedMore => raw.extend_from_slice(&input),
                Feed::Done(done) => {
                    raw.extend_from_slice(&input[..done.consumed]);
                    self.keep(done.leftover, at);
                    break done.event;
                }
            }
        };
        let started = started.unwrap_or_else(OffsetDateTime::now_utc);
        let mut request = match event {
            Event::Head(head) => {
                let framing = decide_request(&head).framing;
                let (method, target, version) = line_of(&head.start);
                let mut request = Request {
                    started,
                    raw,
                    head: head.raw,
                    method,
                    target,
                    version,
                    headers: head.headers,
                    head_truncated: false,
                    head_ended: true,
                    body: Vec::new(),
                    body_truncated: false,
                    timed_out: false,
                    cut: None,
                    keep_alive: true,
                };
                self.body(cx, limits, framing, deadline, &mut request).await;
                request
            }
            Event::HeadOverLimit(over) => {
                let (method, target, version) = line_of(&over.start);
                self.pending.clear();
                Request {
                    started,
                    raw,
                    head: over.raw,
                    method,
                    target,
                    version,
                    headers: over.headers,
                    head_truncated: true,
                    head_ended: true,
                    body: Vec::new(),
                    body_truncated: false,
                    timed_out: false,
                    cut: Some(Cut::of_head(over.limit)),
                    keep_alive: false,
                }
            }
            // The head parser gives only the two above.
            _ => cut_head(raw, started, false),
        };
        request.keep_alive = request.keep_alive
            && !request.head_truncated
            && !request.body_truncated
            && request.version == Some(HttpVersion::Http11)
            && !has_token(&request.headers, b"connection", b"close");
        if !request.keep_alive {
            self.pending.clear();
        }
        Next::Request(Box::new(request))
    }

    /// Reads the body `framing` gives, within the body limit and the
    /// request's deadline.
    async fn body(
        &mut self,
        cx: &Cx,
        limits: &ReadLimits,
        framing: Framing,
        deadline: Option<Instant>,
        request: &mut Request,
    ) {
        let reader = match &framing {
            Framing::Empty => None,
            Framing::FixedLength(_) | Framing::Chunked => {
                BodyReader::for_framing(&framing, limits.body_codec())
            }
            // No single end: nothing after the head is read.
            Framing::Ambiguous(_) | Framing::Tunnel | Framing::UntilClose => {
                request.body_truncated = true;
                return;
            }
        };
        let Some(mut reader) = reader else {
            return;
        };
        // `Content-Length: 0` is whole before any byte is read.
        if reader.read(&[]).outcome.is_some() {
            return;
        }
        if self.pending.is_empty()
            && request
                .headers
                .get(b"expect")
                .is_some_and(|v| v.eq_ignore_ascii_case(b"100-continue"))
        {
            // A fixed interim answer: nothing of the request is in it.
            let _ = self
                .send(cx, b"HTTP/1.1 100 Continue\r\n\r\n", limits.read_timeout)
                .await;
        }
        let mut taken = 0_usize;
        loop {
            let wait = deadline.map_or(limits.read_timeout, |d| {
                d.saturating_duration_since(Instant::now())
            });
            let (input, at) = match self.get(cx, wait).await {
                Got::Bytes(input, at) => (input, at),
                end @ (Got::End | Got::TimedOut) => {
                    request.timed_out = matches!(end, Got::TimedOut);
                    request.cut = request.timed_out.then_some(Cut::ReadTimeout);
                    request.body_truncated = true;
                    return;
                }
            };
            let room = limits.body_bytes.saturating_sub(taken);
            let slice = &input[..input.len().min(room)];
            let read = reader.read(slice);
            request.raw.extend_from_slice(&slice[..read.consumed]);
            request.body.extend_from_slice(&read.data);
            taken += read.consumed;
            match read.outcome {
                Some(Outcome::End(_)) => {
                    self.keep(input[read.consumed..].to_vec(), at);
                    return;
                }
                Some(Outcome::Malformed(malformed)) => {
                    request.cut = match malformed.error {
                        BodyError::Chunk(ChunkError::ExtensionTooLong { .. }) => {
                            Some(Cut::ChunkExtensionBytes)
                        }
                        BodyError::Chunk(ChunkError::TrailersTooLarge) => Some(Cut::TrailerBytes),
                        _ => None,
                    };
                    request.body_truncated = true;
                    return;
                }
                None if taken >= limits.body_bytes => {
                    request.cut = Some(Cut::BodyBytes);
                    request.body_truncated = true;
                    return;
                }
                None => {}
            }
        }
    }
}

/// A request whose head never ended: what the complete lines say.
fn cut_head(raw: Vec<u8>, started: OffsetDateTime, timed_out: bool) -> Request {
    let scan = scan_head(MessageKind::Request, &raw);
    let (method, target, version) = line_of(&scan.start);
    Request {
        started,
        head: raw.clone(),
        raw,
        method,
        target,
        version,
        headers: scan.headers,
        head_truncated: true,
        head_ended: false,
        body: Vec::new(),
        body_truncated: false,
        timed_out,
        cut: timed_out.then_some(Cut::ReadTimeout),
        keep_alive: false,
    }
}

fn line_of(start: &StartLine) -> (Vec<u8>, Vec<u8>, Option<HttpVersion>) {
    start.request_line().map_or_else(
        || (Vec::new(), Vec::new(), None),
        |line| {
            (
                line.method.0.clone(),
                line.target.0.clone(),
                Some(line.version.clone()),
            )
        },
    )
}

/// True when a `name` field lists `token` (comma lists, any case).
fn has_token(headers: &Headers, name: &[u8], token: &[u8]) -> bool {
    headers.get_all(name).any(|value| {
        value
            .split(|&b| b == b',')
            .any(|t| t.trim_ascii().eq_ignore_ascii_case(token))
    })
}
