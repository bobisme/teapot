//! Each intercepted HTTP/2 stream runs the ordinary exchange and upstream
//! connector. One connection owner drives and writes all client frames.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::{Future, poll_fn};
use std::io;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use asupersync::Cx;
use asupersync::bytes::Bytes;
use asupersync::http::h2::{ErrorCode, Header};
use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use teapot_core::codec::body::End;
use teapot_core::codec::chunked::Trailers;
use teapot_core::codec::event::Event as MessageEvent;
use teapot_core::codec::framing::Framing;
use teapot_core::codec::head::{Head, MessageKind, ParsedBy, Refusal, StartLine, TargetForm};
use teapot_core::codec::limits::Limits as CodecLimits;
use teapot_core::codec::reader::{MessageReader, Step};
use teapot_core::flow::{
    Completeness, ConnectionFacts, FlowState, Headers, HttpVersion, Scheme, WireBytes,
};
use teapot_core::http2_translate;
use teapot_store::record::{BodyContent, MessageKind as RecordKind};

use crate::dispatch::{ConnContext, Ended, Failure, TimeoutKind};
use crate::h2::driver::{
    AllowAll, ConnectionEnd, DeadlineKind, Driver, DriverError, Event, Evidence, GateDecision,
    HeaderBlock, Limits, RecordError, Recorder, StreamEnd,
};
use crate::pipeline::capture::CaptureEvent;
use crate::pipeline::headers_phase::authority;
use crate::pipeline::provenance::ListenerRole;
use crate::stream::ConnStream;
use crate::upstream::cut_group::{CutGroup, GroupEnd};
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

const DATA_PIECE: usize = 16 * 1024;

fn version() -> HttpVersion {
    HttpVersion::from_bytes(b"HTTP/2")
}

fn wire(block: &HeaderBlock) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(block.byte_len());
    for frame in block.frames() {
        bytes.extend_from_slice(frame.bytes());
    }
    bytes
}

struct RequestHead {
    head: Head,
    framing: Framing,
    length: Option<u64>,
    ended: bool,
}

fn request_head(
    headers: Vec<Header>,
    raw: &HeaderBlock,
    facts: &ConnectionFacts,
) -> Result<RequestHead, ErrorCode> {
    let invalid = ErrorCode::ProtocolError;
    let mut method = None;
    let mut path = None;
    let mut scheme = None;
    let mut named = None;
    let mut host = None;
    let mut length = None;
    let mut fields = Headers::default();
    for (index, h) in headers.into_iter().enumerate() {
        let value = raw.field_value(index, &h);
        match h.name.as_str() {
            ":method" if method.is_none() => method = Some(h.value),
            ":path" if path.is_none() => path = Some(h.value),
            ":scheme" if scheme.is_none() => scheme = Some(h.value),
            ":authority" if named.is_none() => named = Some(h.value),
            _ if !http2_translate::valid_field(h.name.as_bytes(), value)
                || http2_translate::connection_field(h.name.as_bytes())
                || (h.name == "te" && !value.eq_ignore_ascii_case(b"trailers")) =>
            {
                return Err(invalid);
            }
            "host" if host.is_none() && value.is_ascii() => host = Some(h.value),
            "host" => return Err(invalid),
            "content-length" => {
                if length.is_some() || !h.value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(invalid);
                }
                length = Some(h.value.parse::<u64>().map_err(|_| invalid)?);
                fields.push(h.name, h.value);
            }
            _ => fields.push(h.name.as_bytes(), value),
        }
    }
    let method = method.ok_or(invalid)?;
    let path = path.ok_or(invalid)?;
    let form = TargetForm::of(path.as_bytes());
    if scheme.as_deref() != Some("https") {
        return Err(invalid);
    }
    let named = named.as_deref().or(host.as_deref()).ok_or(invalid)?;
    let (mut line, fields) = http2_translate::request_to_http1(
        method.as_bytes(),
        path.as_bytes(),
        named.as_bytes(),
        &fields,
    )
    .map_err(|_| invalid)?;
    line.version = version();
    let requested = authority(named.as_bytes(), Scheme::Https).map_err(|_| invalid)?;
    let same = |raw: &[u8]| authority(raw, Scheme::Https).is_ok_and(|other| other == requested);
    if host.as_deref().is_some_and(|host| !same(host.as_bytes())) {
        return Err(invalid);
    }
    if facts
        .connect_authority
        .as_ref()
        .is_some_and(|tunnel| !same(tunnel.as_bytes()))
    {
        return Err(ErrorCode::RefusedStream);
    }
    let ended = raw.frames().first().is_some_and(|f| f.flags() & 1 != 0);
    if ended && length.is_some_and(|n| n != 0) {
        return Err(invalid);
    }
    let framing = match length {
        Some(n) => Framing::FixedLength(n),
        None if ended => Framing::Empty,
        None => Framing::Chunked,
    };
    Ok(RequestHead {
        head: Head {
            kind: MessageKind::Request,
            start: StartLine::Request { line, form },
            headers: fields,
            raw: wire(raw),
            anomalies: Vec::new(),
            parsed_by: ParsedBy::Scanner(Refusal::Version),
        },
        framing,
        length,
        ended,
    })
}

fn trailers(headers: Vec<Header>, raw: &HeaderBlock) -> Result<Trailers, ErrorCode> {
    let mut fields = Headers::default();
    for (index, h) in headers.into_iter().enumerate() {
        let value = raw.field_value(index, &h);
        if !http2_translate::valid_trailer(h.name.as_bytes(), value) {
            return Err(ErrorCode::ProtocolError);
        }
        fields.push(h.name.as_bytes(), value);
    }
    Ok(Trailers {
        headers: fields,
        raw: wire(raw),
        anomalies: Vec::new(),
    })
}

#[derive(Default)]
struct StreamState {
    inbound: VecDeque<MessageEvent>,
    input_received: u64,
    input_credit: u32,
    input: InputState,
    input_ready: bool,
    waiter: Option<Waker>,
    outbound: Option<Output>,
    output_head: Option<(Headers, Vec<u8>)>,
    output_done: bool,
    output_failure: Option<String>,
    output_trailers: Option<Headers>,
    output_bytes: u64,
    trailers: Option<Trailers>,
    /// bn-23vf: the browser's sandbox gate cut the connection.
    gate_cut: bool,
}

#[derive(Default, PartialEq, Eq)]
enum InputState {
    #[default]
    Open,
    Ended,
    Reset,
}

impl StreamState {
    fn notify_input(&mut self) {
        self.input_ready = true;
        self.wake();
    }

    fn wake(&mut self) {
        if let Some(waker) = self.waiter.take() {
            waker.wake();
        }
    }

    fn fail(&mut self) {
        self.input = InputState::Reset;
        self.inbound.clear();
        self.outbound = None;
        self.wake();
    }

    /// The error of a read or write of a failed stream. bn-23vf: when the
    /// gate cut the connection, the exchange sees the gate's refusal
    /// (`crate::browser::gate::refusal`, noted for the connection's task).
    fn closed_error(&self) -> io::Error {
        if self.gate_cut {
            crate::browser::gate::refusal()
        } else {
            reset_error()
        }
    }
}

type Shared = Arc<Mutex<StreamState>>;

fn state(shared: &Shared) -> MutexGuard<'_, StreamState> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

enum Output {
    Head {
        status: u16,
        fields: Headers,
        interim: bool,
    },
    Data(Bytes),
    End(Headers),
}

fn reset_error() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, "HTTP/2 stream closed")
}

/// Read readiness for the exchange's existing client watch. The actual
/// message is delivered separately as codec events. The input half can close
/// while the client stays connected and reads the response.
pub(super) struct StreamClient {
    shared: Shared,
}

impl AsyncRead for StreamClient {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut state = state(&self.shared);
        if state.input == InputState::Reset {
            return Poll::Ready(Err(state.closed_error()));
        }
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if std::mem::take(&mut state.input_ready) {
            dst.put_slice(&[0]);
            return Poll::Ready(Ok(()));
        }
        state.waiter = Some(cx.waker().clone());
        Poll::Pending
    }
}

// All HTTP/2 response writes go through StreamExchange::write_response.
impl AsyncWrite for StreamClient {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::ErrorKind::Unsupported.into()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

pub(super) struct StreamExchange {
    id: u32,
    shared: Shared,
    response: MessageReader,
    informational: bool,
    captured_response_head: bool,
    captured_response_bytes: u64,
}

impl StreamExchange {
    pub(super) const fn id(&self) -> u32 {
        self.id
    }

    pub(super) fn request_event(&self) -> Option<MessageEvent> {
        let mut state = state(&self.shared);
        // New arrivals wake the watch. The relay checks this queue before
        // waiting, so a notification can cover any number of messages.
        state.input_ready = false;
        state.inbound.pop_front()
    }

    pub(super) fn release(&self, bytes: usize) {
        if bytes != 0 {
            let mut state = state(&self.shared);
            state.input_credit += u32::try_from(bytes).expect("one HTTP/2 body piece");
        }
    }

    pub(super) async fn write_response(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        loop {
            match self.response.feed(bytes) {
                Step::Event {
                    event, consumed, ..
                } => {
                    bytes = &bytes[consumed..];
                    self.response_event(event).await?;
                }
                Step::NeedMore => return Ok(()),
                Step::Paused { .. } if bytes.is_empty() => return Ok(()),
                Step::Paused { .. } | Step::Stopped { .. } => return Err(reset_error()),
            }
        }
    }

    async fn response_event(&mut self, event: MessageEvent) -> io::Result<()> {
        match event {
            MessageEvent::Head(head) => {
                let status = head.start.status_line().ok_or_else(reset_error)?.status;
                if status == 101 {
                    return Err(reset_error());
                }
                self.informational = status < 200;
                let fields = response_headers(&head.headers)?;
                self.send(Output::Head {
                    fields,
                    status,
                    interim: self.informational,
                })
                .await
            }
            MessageEvent::Framing(_) => Ok(()),
            MessageEvent::BodyChunk(bytes) => self.send(Output::Data(Bytes::from(bytes))).await,
            MessageEvent::End(_) if self.informational => {
                self.response.resume();
                Ok(())
            }
            MessageEvent::End(end) => {
                let fields = match end.trailers {
                    Some(t) => http2_translate::http1_fields(&t.headers, true)
                        .map_err(|_| reset_error())?,
                    None => Headers::default(),
                };
                self.send(Output::End(fields)).await
            }
            _ => Err(reset_error()),
        }
    }

    async fn send(&self, output: Output) -> io::Result<()> {
        {
            let mut state = state(&self.shared);
            if state.input == InputState::Reset {
                return Err(state.closed_error());
            }
            debug_assert!(state.outbound.is_none());
            state.outbound = Some(output);
        }
        poll_fn(|cx| {
            let mut state = state(&self.shared);
            if state.input == InputState::Reset {
                Poll::Ready(Err(state.closed_error()))
            } else if state.outbound.is_none() {
                Poll::Ready(Ok(()))
            } else {
                state.waiter = Some(cx.waker().clone());
                Poll::Pending
            }
        })
        .await
    }

    pub(super) async fn finish(&mut self, flow: FlowState) {
        // An until-close body completes when the exchange sees upstream EOF.
        // An interrupted response is reset by the connection owner.
        if flow == FlowState::Complete
            && let Some(event) = self.response.close()
        {
            let _ = self.response_event(event).await;
        }
    }

    pub(super) fn update_capture(&mut self, event: &mut CaptureEvent) -> bool {
        match event {
            CaptureEvent::ResponseHead(RecordKind::ResponseSent, response) => {
                let Some((fields, raw)) = state(&self.shared).output_head.take() else {
                    return false;
                };
                self.captured_response_head = true;
                response.headers = fields;
                response.raw_head = WireBytes(raw);
                if let Some(line) = &mut response.line {
                    line.version = version();
                    line.reason = WireBytes::default();
                }
            }
            CaptureEvent::Chunk(RecordKind::ResponseSent, bytes) => {
                let sent = state(&self.shared).output_bytes;
                let available = sent.saturating_sub(self.captured_response_bytes);
                bytes.truncate(usize::try_from(available).unwrap_or(usize::MAX));
                self.captured_response_bytes += bytes.len() as u64;
                return self.captured_response_head;
            }
            CaptureEvent::Body(body) if body.kind == RecordKind::ResponseSent => {
                let (sent, failed) = {
                    let mut state = state(&self.shared);
                    body.trailers = state.output_trailers.take();
                    (state.output_bytes, state.output_failure.is_some())
                };
                if let BodyContent::Bytes(bytes) = &mut body.content {
                    bytes.truncate(usize::try_from(sent).unwrap_or(usize::MAX));
                }
                if body.observed_len.is_some_and(|observed| observed > sent) {
                    body.observed_len = Some(sent);
                    body.completeness = Completeness::Interrupted;
                }
                if failed {
                    body.completeness = Completeness::Interrupted;
                }
                return self.captured_response_head;
            }
            CaptureEvent::MessageDone(RecordKind::ResponseSent, _) => {
                return self.captured_response_head;
            }
            CaptureEvent::End(end) => {
                let mut stream = state(&self.shared);
                let failure = stream.output_failure.take().or_else(|| {
                    (end.state == FlowState::Complete && !stream.output_done)
                        .then(|| "HTTP/2 response ended before END_STREAM was sent".to_owned())
                });
                drop(stream);
                if let Some(reason) = failure {
                    end.state = FlowState::Interrupted;
                    end.error = Some(reason);
                }
            }
            _ => {}
        }
        true
    }
}

fn response_headers(headers: &Headers) -> io::Result<Headers> {
    let mut output = http2_translate::http1_fields(headers, false).map_err(|_| reset_error())?;
    output.remove_all(b"te");
    Ok(output)
}

#[derive(Default)]
struct ResponseEvidence {
    stream: Option<u32>,
    raw: Vec<u8>,
}

impl Recorder for ResponseEvidence {
    fn record(&mut self, event: Evidence<'_>) -> Result<(), RecordError> {
        // The connection sets this only around its outbound HEADERS call.
        if let Evidence::Frame(frame) = event
            && self.stream == Some(frame.stream_id())
            && matches!(frame.frame_type(), 0x1 | 0x9)
        {
            self.raw.extend_from_slice(frame.bytes());
        }
        Ok(())
    }
}

type Work<'a> = Pin<Box<dyn Future<Output = Ended> + Send + 'a>>;

struct RequestInput {
    shared: Shared,
    length: Option<u64>,
}

impl RequestInput {
    fn data(&self, bytes: &[u8]) -> Result<(), ErrorCode> {
        if bytes.is_empty() {
            return Ok(());
        }
        let mut state = state(&self.shared);
        state.input_received = state.input_received.saturating_add(bytes.len() as u64);
        if self.length.is_some_and(|n| state.input_received > n) {
            return Err(ErrorCode::ProtocolError);
        }
        // Coalesce short DATA frames. The unreleased stream window bounds
        // the queue even when the exchange is held.
        if let Some(MessageEvent::BodyChunk(chunk)) = state.inbound.back_mut()
            && chunk.len() + bytes.len() <= DATA_PIECE
        {
            chunk.extend_from_slice(bytes);
        } else {
            state
                .inbound
                .push_back(MessageEvent::BodyChunk(bytes.to_vec()));
        }
        state.notify_input();
        drop(state);
        Ok(())
    }

    fn end(&self) -> Result<(), ErrorCode> {
        let mut state = state(&self.shared);
        if state.input == InputState::Reset {
            return Ok(());
        }
        if self.length.is_some_and(|n| state.input_received != n) {
            return Err(ErrorCode::ProtocolError);
        }
        state.input = InputState::Ended;
        let body_len = state.input_received;
        let trailers = state.trailers.take();
        state.inbound.push_back(MessageEvent::End(Box::new(End {
            body_len,
            wire_len: body_len,
            trailers,
            anomalies: Vec::new(),
        })));
        state.notify_input();
        drop(state);
        Ok(())
    }
}

struct PendingRequest {
    input: RequestInput,
    method: WireBytes,
}

impl From<RequestHead> for PendingRequest {
    fn from(request: RequestHead) -> Self {
        let method = request
            .head
            .start
            .request_line()
            .expect("validated HTTP/2 request")
            .method
            .clone();
        let shared = Arc::new(Mutex::new(StreamState {
            inbound: VecDeque::from([
                MessageEvent::Head(Box::new(request.head)),
                MessageEvent::Framing(request.framing),
            ]),
            ..StreamState::default()
        }));
        Self {
            input: RequestInput {
                shared,
                length: request.length,
            },
            method,
        }
    }
}

struct Flight<'a> {
    input: RequestInput,
    work: Work<'a>,
}

enum Ready {
    Output(u32),
    Credit(u32, u32),
    Done(u32),
}

fn work(
    flights: &mut BTreeMap<u32, Flight<'_>>,
    blocked: &BTreeSet<u32>,
    previous: u32,
    task: &mut Context<'_>,
) -> Poll<Ready> {
    use std::ops::Bound::{Excluded, Unbounded};
    for range in [
        (Excluded(previous), Unbounded),
        (Unbounded, std::ops::Bound::Included(previous)),
    ] {
        for (&id, flight) in flights.range_mut(range) {
            if flight.work.as_mut().poll(task).is_ready() {
                return Poll::Ready(Ready::Done(id));
            }
            let mut state = state(&flight.input.shared);
            let credit = std::mem::take(&mut state.input_credit);
            if credit != 0 && state.input != InputState::Reset {
                return Poll::Ready(Ready::Credit(id, credit));
            }
            if state.outbound.is_some() && !blocked.contains(&id) {
                return Poll::Ready(Ready::Output(id));
            }
        }
    }
    Poll::Pending
}

struct Relay<'a, R, D: Dial> {
    cx: &'a Cx,
    ctx: &'a ConnContext<R, D>,
    facts: ConnectionFacts,
    role: ListenerRole,
    tags: Vec<String>,
    limits: Limits,
    flights: BTreeMap<u32, Flight<'a>>,
    pending: BTreeMap<u32, PendingRequest>,
    blocked: BTreeSet<u32>,
    previous: u32,
}

impl<R: Resolve + 'static, D: Dial> Relay<'_, R, D> {
    fn open(&mut self, id: u32, PendingRequest { input, method }: PendingRequest) {
        let shared = &input.shared;
        let work = Box::pin(super::http1::serve_h2_stream(
            self.cx,
            self.ctx,
            self.facts.clone(),
            self.role,
            self.tags.clone(),
            StreamClient {
                shared: Arc::clone(shared),
            },
            StreamExchange {
                id,
                shared: Arc::clone(shared),
                response: MessageReader::responses(method.as_bytes(), CodecLimits::default()),
                informational: false,
                captured_response_head: false,
                captured_response_bytes: 0,
            },
        ));
        self.flights.insert(id, Flight { input, work });
    }

    fn request_input(&self, id: u32) -> Option<&RequestInput> {
        self.flights
            .get(&id)
            .map(|flight| &flight.input)
            .or_else(|| self.pending.get(&id).map(|request| &request.input))
    }

    async fn run<S: ConnStream>(
        &mut self,
        driver: &mut Driver<S, ResponseEvidence>,
    ) -> Result<ConnectionEnd, DriverError> {
        driver.enable_bounded_streaming();
        driver.preserve_field_bytes();
        driver.set_bounded_write_timeout(self.ctx.settings.idle_timeout);
        if let Some(event) = driver
            .next_event_before(Some((
                self.ctx.settings.header_timeout,
                DeadlineKind::ResponseHead,
            )))
            .await?
        {
            if let Event::ConnectionEnd(ended) = event {
                return Ok(ended);
            }
            self.receive(driver, event).await?;
        }
        self.drive(driver).await
    }

    async fn drive<S: ConnStream>(
        &mut self,
        driver: &mut Driver<S, ResponseEvidence>,
    ) -> Result<ConnectionEnd, DriverError> {
        loop {
            let deadline = self
                .flights
                .is_empty()
                .then_some((self.ctx.settings.idle_timeout, DeadlineKind::Idle));
            let ready = {
                let ready = pin!(poll_fn(|task| work(
                    &mut self.flights,
                    &self.blocked,
                    self.previous,
                    task
                )));
                driver.next_event_or(deadline, ready).await?
            };
            match ready {
                Ok(Some(Event::ConnectionEnd(ended))) => return Ok(ended),
                Ok(Some(event)) => self.receive(driver, event).await?,
                Ok(None) => return Ok(ConnectionEnd::Clean),
                Err(ready) => self.perform(driver, ready).await?,
            }
        }
    }

    async fn receive<S: ConnStream>(
        &mut self,
        driver: &mut Driver<S, ResponseEvidence>,
        event: Event,
    ) -> Result<(), DriverError> {
        let failed = match event {
            Event::Head {
                stream_id,
                headers,
                raw,
                admission: GateDecision::Allow,
                ..
            } => match request_head(headers, &raw, &self.facts) {
                Ok(request) if self.pending.len() < self.limits.max_concurrent_streams as usize => {
                    if !request.ended {
                        driver.defer_receive_capacity(stream_id)?;
                    }
                    let request = request.into();
                    if self.flights.len() < self.limits.max_concurrent_streams as usize {
                        self.open(stream_id, request);
                        driver.request_accepted();
                    } else {
                        // A closed stream can still occupy an exchange slot while
                        // its capture settles. Keep processing frames while the
                        // replacement waits. Pending requests still count as wire
                        // streams, and receive credit is released only by a flight.
                        self.pending.insert(stream_id, request);
                    }
                    None
                }
                Ok(_) => Some((stream_id, ErrorCode::RefusedStream)),
                Err(code) => Some((stream_id, code)),
            },
            Event::BodyChunk { stream_id, bytes } => self
                .request_input(stream_id)
                .and_then(|f| f.data(&bytes).err())
                .map(|code| (stream_id, code)),
            Event::Trailers {
                stream_id,
                headers,
                raw,
            } => self
                .request_input(stream_id)
                .and_then(|input| match trailers(headers, &raw) {
                    Ok(trailers) => {
                        state(&input.shared).trailers = Some(trailers);
                        None
                    }
                    Err(code) => Some((stream_id, code)),
                }),
            Event::End {
                stream_id,
                outcome: StreamEnd::Complete,
            } => self
                .request_input(stream_id)
                .and_then(|f| f.end().err())
                .map(|code| (stream_id, code)),
            Event::End { stream_id, .. } => {
                // bn-23vf: a stream the gate's cut of the connection ended.
                if driver.gate_cut()
                    && let Some(flight) = self.flights.get(&stream_id)
                {
                    state(&flight.input.shared).gate_cut = true;
                }
                self.fail_stream(stream_id);
                None
            }
            Event::SendCapacityChanged => {
                self.blocked.clear();
                None
            }
            _ => None,
        };
        if let Some((id, code)) = failed {
            self.fail_stream(id);
            if code == ErrorCode::ProtocolError {
                driver.reset_peer_error(id, code).await?;
            } else {
                driver.reset_stream(id, code).await?;
            }
        }
        Ok(())
    }

    fn fail_stream(&mut self, id: u32) {
        if let Some(flight) = self.flights.get(&id) {
            state(&flight.input.shared).fail();
        } else {
            self.pending.remove(&id);
        }
        self.blocked.remove(&id);
    }

    async fn perform<S: ConnStream>(
        &mut self,
        driver: &mut Driver<S, ResponseEvidence>,
        ready: Ready,
    ) -> Result<(), DriverError> {
        self.previous = match &ready {
            Ready::Credit(id, _) | Ready::Done(id) | Ready::Output(id) => *id,
        };
        match ready {
            Ready::Credit(id, credit) => driver.release_receive_capacity(id, credit).await,
            Ready::Done(id) => {
                let flight = self.flights.remove(&id).expect("stream work exists");
                self.blocked.remove(&id);
                let reset = {
                    let state = state(&flight.input.shared);
                    if state.input == InputState::Reset {
                        None
                    } else if !state.output_done {
                        Some(ErrorCode::Cancel)
                    } else if state.input == InputState::Open {
                        Some(ErrorCode::NoError)
                    } else {
                        None
                    }
                };
                drop(flight);
                if let Some(code) = reset {
                    driver.reset_stream(id, code).await?;
                }
                if let Some((id, request)) = self.pending.pop_first() {
                    self.open(id, request);
                    driver.request_accepted();
                }
                Ok(())
            }
            Ready::Output(id) => match self.write(driver, id).await {
                Err(DriverError::OutputTooLarge { got, limit }) => {
                    state(&self.flights[&id].input.shared).output_failure = Some(format!(
                        "HTTP/2 response field section was {got} bytes, over the {limit}-byte limit"
                    ));
                    tracing::debug!(
                        stream_id = id,
                        got,
                        limit,
                        "HTTP/2 output exceeds stream limit"
                    );
                    self.fail_stream(id);
                    driver.reset_stream(id, ErrorCode::InternalError).await
                }
                result => result,
            },
        }
    }

    async fn write<S: ConnStream>(
        &mut self,
        driver: &mut Driver<S, ResponseEvidence>,
        id: u32,
    ) -> Result<(), DriverError> {
        let shared = &self.flights[&id].input.shared;
        let (output, capacity) = {
            let mut state = state(shared);
            let capacity = driver.available_send_capacity(id).min(DATA_PIECE);
            if capacity == 0 && matches!(state.outbound, Some(Output::Data(_))) {
                self.blocked.insert(id);
                return Ok(());
            }
            (
                state.outbound.take().expect("stream output exists"),
                capacity,
            )
        };
        let (deferred, response_head, ended, written) = match output {
            Output::Head {
                fields,
                status,
                interim,
            } => {
                driver.recorder_mut().stream = Some(id);
                let result = driver.send_fields(id, Some(status), &fields, false).await;
                let recorder = driver.recorder_mut();
                recorder.stream = None;
                let raw = std::mem::take(&mut recorder.raw);
                result?;
                (None, (!interim).then_some((fields, raw)), false, 0)
            }
            Output::Data(mut bytes) => {
                let piece = bytes.split_to(capacity.min(bytes.len()));
                let written = piece.len() as u64;
                driver.send_data(id, piece, false).await?;
                (
                    (!bytes.is_empty()).then_some(Output::Data(bytes)),
                    None,
                    false,
                    written,
                )
            }
            Output::End(trailers) => {
                if trailers.is_empty() {
                    driver.send_data(id, Bytes::new(), true).await?;
                } else {
                    driver.send_fields(id, None, &trailers, true).await?;
                    state(shared).output_trailers = Some(trailers);
                }
                (None, None, true, 0)
            }
        };
        let mut state = state(shared);
        state.outbound = deferred;
        if response_head.is_some() {
            state.output_head = response_head;
        }
        state.output_done |= ended;
        state.output_bytes += written;
        state.wake();
        drop(state);
        Ok(())
    }
}

/// Runs the connection, then lets its interrupted exchanges settle. The
/// streams end with the connection, so none that waits for a turn on its
/// host starts then (bn-20hlw).
async fn serve_streams<S, R, D>(
    relay: &mut Relay<'_, R, D>,
    driver: &mut Driver<S, ResponseEvidence>,
    together: &CutGroup,
) -> Result<ConnectionEnd, DriverError>
where
    S: ConnStream,
    R: Resolve + 'static,
    D: Dial,
{
    let outcome = relay.run(driver).await;
    // bn-23vf: a connection the gate cut ends its exchanges as the gate's
    // cut, not as streams the browser reset.
    let gate_cut = driver.gate_cut();
    together.end(if gate_cut {
        GroupEnd::GateCut
    } else {
        GroupEnd::ClientGone
    });
    relay.pending.clear();
    for flight in relay.flights.values() {
        let mut state = state(&flight.input.shared);
        state.gate_cut = gate_cut;
        state.fail();
    }
    // Give interrupted exchanges the capture queue's usual deadline to
    // settle their flows and drop intercept holds.
    let _ = asupersync::time::timeout(
        relay.cx.now(),
        relay.ctx.relay.capture_give_up,
        poll_fn(|task| {
            relay
                .flights
                .retain(|_, f| f.work.as_mut().poll(task).is_pending());
            if relay.flights.is_empty() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }),
    )
    .await;
    outcome
}

/// Serve an intercepted TLS connection that selected HTTP/2.
pub(crate) async fn serve<S, R, D>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    stream: S,
    facts: ConnectionFacts,
    role: ListenerRole,
    tags: Vec<String>,
    limits: Limits,
) -> Ended
where
    S: ConnStream,
    R: Resolve + 'static,
    D: Dial,
{
    let mut driver = Driver::server(
        stream,
        limits,
        ctx.clock.clone(),
        ResponseEvidence::default(),
        AllowAll,
    );
    let mut relay = Relay {
        cx,
        ctx,
        facts,
        role,
        tags,
        limits,
        flights: BTreeMap::new(),
        pending: BTreeMap::new(),
        blocked: BTreeSet::new(),
        previous: 0,
    };
    // bn-20hlw: the connection's streams end together.
    let together = CutGroup::nested();
    let outcome = together
        .run(cx, serve_streams(&mut relay, &mut driver, &together))
        .await;
    match outcome {
        Ok(ConnectionEnd::Clean | ConnectionEnd::LocalShutdown) => Ended::Clean,
        Ok(ConnectionEnd::Cancelled) => Ended::Cancelled,
        Ok(ConnectionEnd::Deadline(DeadlineKind::Idle)) => Ended::Timeout(TimeoutKind::Idle),
        Ok(ConnectionEnd::Deadline(DeadlineKind::ResponseHead)) => {
            Ended::Timeout(TimeoutKind::Header)
        }
        Ok(ConnectionEnd::Interrupted { .. }) => Ended::ClientGone,
        other => {
            tracing::debug!(connection = ?relay.facts.id, ?other, "HTTP/2 connection ended");
            Ended::Failed(Failure::Unusable("http2"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{pending, ready};
    use std::time::Duration;

    use asupersync::io::{DuplexStream, duplex};
    use asupersync::lab::{LabConfig, run_async_under_lab_with_config};

    use crate::clock::SystemClock;
    use crate::dispatch::ConnSettings;
    use crate::h2::driver::NoopRecorder;
    use crate::upstream::dial::TcpDialer;
    use crate::upstream::system_resolver::SystemResolver;

    fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
        future.poll(&mut Context::from_waker(Waker::noop()))
    }

    async fn request(client: &mut Driver<DuplexStream>, end_stream: bool) -> u32 {
        client
            .open_stream(
                vec![
                    Header::new(":method", "POST"),
                    Header::new(":scheme", "https"),
                    Header::new(":authority", "example.test"),
                    Header::new(":path", "/hello"),
                ],
                end_stream,
            )
            .await
            .expect("transport has a stream slot")
    }

    async fn accept_head(
        relay: &mut Relay<'_, SystemResolver, TcpDialer>,
        server: &mut Driver<DuplexStream, ResponseEvidence>,
        id: u32,
    ) {
        let head = loop {
            let event = server
                .next_event()
                .await
                .expect("read frame")
                .expect("event");
            if matches!(event, Event::Head { stream_id, .. } if stream_id == id) {
                break event;
            }
            assert!(matches!(event, Event::SendCapacityChanged), "{event:?}");
        };
        relay.receive(server, head).await.expect("admit request");
    }

    fn assert_upload(input: &RequestInput, body: &[u8]) {
        let state = state(&input.shared);
        assert!(state.input == InputState::Ended);
        assert!(
            matches!(state.inbound.get(2), Some(MessageEvent::BodyChunk(chunk)) if chunk == body)
        );
        drop(state);
    }

    #[test]
    fn pending_replacement_keeps_h2_frames_moving_while_capture_settles() {
        let ((), report) = run_async_under_lab_with_config(LabConfig::new(77), |cx| async move {
            let clock = SystemClock::shared();
            let wait = Duration::from_secs(5);
            let ctx = ConnContext::new(
                clock.clone(),
                Arc::new(SystemResolver),
                Arc::new(TcpDialer),
                ConnSettings::new(wait, wait),
            );
            let limits = Limits {
                max_concurrent_streams: 2,
                ..Limits::default()
            };
            let (client, server) = duplex(4096);
            let mut client = Driver::client(client, limits, clock.clone(), NoopRecorder, AllowAll);
            let mut server =
                Driver::server(server, limits, clock, ResponseEvidence::default(), AllowAll);
            server.enable_bounded_streaming();
            server.preserve_field_bytes();
            {
                let mut handshake = pin!(client.handshake());
                assert!(poll_once(handshake.as_mut()).is_pending());
                server.handshake().await.expect("server handshake");
                handshake.await.expect("client handshake");
            }
            let mut relay = Relay {
                cx: &cx,
                ctx: &ctx,
                facts: ConnectionFacts::default(),
                role: ListenerRole::Main,
                tags: Vec::new(),
                limits,
                flights: BTreeMap::new(),
                pending: BTreeMap::new(),
                blocked: BTreeSet::new(),
                previous: 0,
            };
            let first = request(&mut client, true).await;
            accept_head(&mut relay, &mut server, first).await;
            let end = server.next_event().await.expect("read end").expect("end");
            relay.receive(&mut server, end).await.expect("request end");
            let flight = relay.flights.get_mut(&first).expect("first exchange");
            flight.work = Box::pin(pending());
            server
                .send_fields(first, Some(200), &Headers::default(), false)
                .await
                .expect("response head");
            state(&flight.input.shared).outbound = Some(Output::End(Headers::default()));
            relay.write(&mut server, first).await.expect("response end");
            while !matches!(
                client.next_event().await.expect("read response").expect("response"),
                Event::End { stream_id, outcome: StreamEnd::Complete } if stream_id == first
            ) {}

            let sibling = request(&mut client, false).await;
            accept_head(&mut relay, &mut server, sibling).await;
            relay
                .flights
                .get_mut(&sibling)
                .expect("sibling exchange")
                .work = Box::pin(pending());

            let replacement = request(&mut client, false).await;
            for (id, body) in [(sibling, b"sibling".as_slice()), (replacement, b"queued")] {
                client
                    .send_data(id, Bytes::from_static(body), true)
                    .await
                    .expect("send upload");
            }
            let ping = client.send_readiness_ping().await.expect("send PING");
            {
                let mut relay = pin!(relay.drive(&mut server));
                let progress = poll_once(relay.as_mut());
                assert!(progress.is_pending(), "relay ended early: {progress:?}");
                let mut ack = pin!(client.next_event());
                let ack = poll_once(ack.as_mut());
                assert!(
                    matches!(ack, Poll::Ready(Ok(Some(Event::ReadinessAck(opaque)))) if opaque == ping),
                    "expected PING ACK while the capture waits, got {ack:?}"
                );
            }
            assert_eq!(relay.flights.len(), 2);
            assert_upload(&relay.flights[&sibling].input, b"sibling");
            assert_upload(&relay.pending[&replacement].input, b"queued");

            relay.flights.get_mut(&first).expect("capture tail").work =
                Box::pin(ready(Ended::Clean));
            let done =
                poll_fn(|task| work(&mut relay.flights, &relay.blocked, relay.previous, task))
                    .await;
            assert!(matches!(done, Ready::Done(id) if id == first));
            relay
                .perform(&mut server, done)
                .await
                .expect("settle capture");
            assert!(relay.pending.is_empty());
            assert_eq!(relay.flights.len(), 2);
            assert_upload(&relay.flights[&replacement].input, b"queued");
        });
        assert!(report.quiescent, "{report:?}");
    }
}
