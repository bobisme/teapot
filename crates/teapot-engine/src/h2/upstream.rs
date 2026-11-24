//! Native HTTP/2 transport. One task owns the protocol state and the socket.
//! Stream consumers exchange bounded messages with that owner.

use std::collections::{BTreeMap, VecDeque};
use std::future::poll_fn;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use asupersync::bytes::{Bytes, BytesMut};
use asupersync::channel::{mpsc, oneshot};
use asupersync::http::h2::{ErrorCode, Header};
use asupersync::io::{AsyncRead, AsyncWrite};
use teapot_core::codec::{
    body::End,
    event::Event as CodecEvent,
    framing::Framing,
    head::{Head, TargetForm},
};
use teapot_core::flow::Headers;

use super::driver::{
    AllowAll, DeadlineKind, Driver, DriverError, Event, Evidence, Limits, RecordError, Recorder,
    StreamEnd,
};
use super::raw::{Direction, RawFrame};
use super::upstream_response::Validator;
use crate::allocator::{AllocError, Units};
use crate::clock::SharedClock;
use crate::gate::decide::Permit;
use crate::stop::{Interruption, Ticket};
use crate::upstream::gate_hook::{Admission, Admit, Candidate, CandidateSource};
use crate::upstream::pool::PoolKey;

const QUEUE_CAPACITY: usize = 128;
const MAX_QUEUED_EVENTS: usize = 16;
const SEND_CHUNK: usize = 16 * 1024;
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub(crate) enum Failure {
    #[error("HTTP/2 connection closed before the stream opened")]
    Unopened,
    #[error("HTTP/2 stream admission refused ({code}): {message}")]
    Refused { code: String, message: String },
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
    #[error("{0}")]
    Invalid(&'static str),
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
}

/// Converts a prepared origin-form request into the exact outgoing H2 fields.
pub(crate) fn request_headers(
    request: &teapot_core::flow::Request,
    scheme: teapot_core::flow::Scheme,
) -> Result<RequestFields, &'static str> {
    let line = request.line.as_ref().ok_or("missing request line")?;
    let method = std::str::from_utf8(line.method.as_bytes()).map_err(|_| "invalid method")?;
    let path = std::str::from_utf8(line.target.as_bytes()).map_err(|_| "invalid path")?;
    let form = TargetForm::of(path.as_bytes());
    if method.eq_ignore_ascii_case("CONNECT")
        || !matches!(form, TargetForm::Origin | TargetForm::Asterisk)
        || !form.suits(method.as_bytes())
        || !path
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'#')
    {
        return Err("HTTP/2 requests need an origin-form path or OPTIONS *");
    }
    let mut host = request.headers.get_all(b"host");
    let authority = host.next().ok_or("HTTP/2 requires an authority")?;
    if host.next().is_some() {
        return Err("HTTP/2 requires a single authority");
    }
    let authority = std::str::from_utf8(authority).map_err(|_| "invalid HTTP/2 authority")?;
    let pseudo = vec![
        Header::new(":method", method),
        Header::new(":scheme", scheme.as_str()),
        Header::new(":authority", authority),
        Header::new(":path", path),
    ];
    Ok(RequestFields {
        pseudo,
        regular: regular_headers(&request.headers, false)?,
    })
}

pub(crate) fn request_trailers(headers: &Headers) -> Result<Headers, &'static str> {
    regular_headers(headers, true)
}

fn regular_headers(headers: &Headers, trailers: bool) -> Result<Headers, &'static str> {
    let mut out = Headers::default();
    for field in headers {
        let name = field.name().to_ascii_lowercase();
        let value = field.value();
        match name.as_slice() {
            b"host" if !trailers => continue,
            b"te" if !trailers && value.eq_ignore_ascii_case(b"trailers") => {}
            b"host" | b"content-length" if trailers => {
                return Err("HTTP/2 trailer contains a framing field");
            }
            b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding"
            | b"upgrade" | b"te" => {
                return Err("HTTP/2 request contains a connection-specific field");
            }
            _ if !super::upstream_response::valid_field(&name, value) => {
                return Err("HTTP/2 request contains an invalid field");
            }
            _ => {}
        }
        out.push(name, value.to_vec());
    }
    Ok(out)
}

type GateRecheck = Box<dyn FnOnce(&str) -> Result<Permit, crate::gate::Refusal> + Send>;

pub(crate) struct StreamAdmission {
    pub permit: Permit,
    pub ticket: Option<Arc<Ticket>>,
    pub unit: Option<Units>,
    pub charge_required: bool,
    pub recheck: GateRecheck,
}

/// Everything needed to check the actual outgoing stream against the current
/// pass and its stop generation. Constructed by the checked connector.
pub(crate) struct Authorization {
    pub admit: Arc<dyn Admit>,
    pub key: PoolKey,
    pub source: CandidateSource,
    pub proxy_source: Option<CandidateSource>,
    pub stream: StreamAdmission,
}

impl Authorization {
    fn authorize(self, request: &Request) -> Result<Option<Arc<Ticket>>, Failure> {
        let StreamAdmission {
            permit,
            ticket,
            mut unit,
            charge_required,
            recheck,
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
        let permit = recheck(authority).map_err(|refusal| Failure::Refused {
            code: refusal.code().to_owned(),
            message: refusal.line(),
        })?;
        if !permit.covers_h2_authority(authority.as_bytes()) {
            return Err(Failure::Refused {
                code: "authority-not-checked".to_owned(),
                message: "the refreshed stream permit does not cover the emitted :authority"
                    .to_owned(),
            });
        }
        let name = match &self.key.host {
            teapot_core::names::canonical::WireHost::Name(name) => Some(name),
            _ => None,
        };
        match self.admit.admit(&Candidate {
            addr: self.key.addr,
            name,
            source: self.source,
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
            Admission::Refuse { code, message } => return Err(Failure::Refused { code, message }),
        }
        if let (Some(hop), Some(source)) = (&self.key.proxy, self.proxy_source)
            && let Admission::Refuse { code, message } = self.admit.admit(&Candidate {
                addr: hop.addr,
                name: hop.name.as_ref(),
                source,
                request: None,
            })
        {
            return Err(Failure::Refused { code, message });
        }
        if let Some(unit) = &mut unit {
            unit.use_one()?;
        } else if charge_required {
            return Err(AllocError::Exhausted.into());
        }
        Ok(ticket)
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

#[derive(Debug)]
pub(crate) enum ResponseEvent {
    Head(Box<Head>, Framing),
    Data(BytesMut),
    End(Result<Box<End>, Failure>),
}

impl ResponseEvent {
    pub fn enqueue(self, events: &mut VecDeque<CodecEvent>) -> Result<(), Failure> {
        match self {
            Self::Head(head, framing) => {
                events.extend([CodecEvent::Head(head), CodecEvent::Framing(framing)]);
            }
            Self::Data(data) => events.push_back(CodecEvent::BodyChunk(data.to_vec())),
            Self::End(end) => events.push_back(CodecEvent::End(end?)),
        }
        Ok(())
    }
}

#[derive(Default)]
struct Inbox {
    events: Mutex<VecDeque<ResponseEvent>>,
    closed: AtomicBool,
    credit: AtomicUsize,
}

impl Inbox {
    fn lock(&self) -> MutexGuard<'_, VecDeque<ResponseEvent>> {
        locked(&self.events)
    }

    fn push(&self, event: ResponseEvent) -> bool {
        let mut events = self.lock();
        if let ResponseEvent::Data(data) = &event
            && let Some(ResponseEvent::Data(last)) = events.back_mut()
        {
            last.extend_from_slice(data);
            return true;
        }
        if events.len() >= MAX_QUEUED_EVENTS && !matches!(event, ResponseEvent::End(_)) {
            return false;
        }
        events.push_back(event);
        true
    }
}

#[derive(Clone, Default)]
pub(crate) struct Sent {
    pub id: u32,
    pub raw_head: Vec<u8>,
    pub wire_bytes: u64,
    pub body_bytes: usize,
    pub body_done: bool,
    pub head_done: bool,
    closing_headers: bool,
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
}

impl Recorder for WireRecorder {
    fn record(&mut self, evidence: Evidence<'_>) -> Result<(), RecordError> {
        match evidence {
            Evidence::FrameAttempt(frame) if frame.frame_type() == 1 => {
                if let Some(sent) = self.opening.take() {
                    locked(&sent.sent).id = frame.stream_id();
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
            match frame.frame_type() {
                0 if frame.flags() & 1 != 0 => sent.body_done = true,
                1 if frame.flags() & 1 != 0 => {
                    sent.closing_headers = frame.flags() & 4 == 0;
                    sent.body_done = !sent.closing_headers;
                }
                9 if sent.closing_headers && frame.flags() & 4 != 0 => sent.body_done = true,
                _ => {}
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
    ready: oneshot::Sender<Result<u32, Failure>>,
    sent: SentState,
    signal: mpsc::Sender<()>,
}

enum Command {
    Open(Box<Opening>),
    Upload { stream_id: u32, piece: Upload },
    Wake,
}

/// A cloneable handle only. The connection driver runs in its own task.
#[derive(Clone)]
pub(crate) struct Connection {
    commands: mpsc::Sender<Command>,
    draining: Arc<AtomicBool>,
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
        let draining = Arc::new(AtomicBool::new(false));
        let owner_draining = draining.clone();
        cx.spawn(move |cx| async move {
            let mut driver = Driver::client(io, limits, clock, WireRecorder::default(), AllowAll);
            driver.enable_bounded_streaming();
            driver.preserve_field_bytes();
            driver.set_bounded_write_timeout(WRITE_TIMEOUT);
            Box::pin(
                Owner {
                    driver,
                    receiver,
                    waiting: VecDeque::new(),
                    streams: BTreeMap::new(),
                    uploads: VecDeque::new(),
                    draining: owner_draining,
                    idle,
                }
                .run(&cx),
            )
            .await;
        })?;
        Ok(Self { commands, draining })
    }

    pub fn accepts_streams(&self) -> bool {
        !self.draining.load(Ordering::Acquire) && !self.commands.is_closed()
    }

    pub async fn open(
        &self,
        cx: &Cx,
        request: Request,
        auth: Authorization,
    ) -> Result<ResponseStream, Failure> {
        if !self.accepts_streams() {
            return Err(Failure::Unopened);
        }
        let inbox = Arc::new(Inbox::default());
        let sent = SentState::default();
        let (ready, mut stream_id) = oneshot::channel();
        let (signal, events) = mpsc::channel(1);
        let mut stream = ResponseStream {
            id: 0,
            conn: self.clone(),
            inbox: inbox.clone(),
            events,
            sent: sent.clone(),
        };
        self.commands
            .send(
                cx,
                Command::Open(Box::new(Opening {
                    request,
                    auth,
                    inbox,
                    ready,
                    sent,
                    signal,
                })),
            )
            .await
            .map_err(|_| Failure::Unopened)?;
        stream.id = stream_id
            .recv(cx)
            .await
            .map_err(|_| Failure::Unknown("stream open interrupted".to_owned()))??;
        Ok(stream)
    }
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

    pub async fn next(&mut self, cx: &Cx) -> ResponseEvent {
        loop {
            let event = self.inbox.lock().pop_front();
            if let Some(event) = event {
                if let ResponseEvent::Data(data) = &event {
                    self.inbox.credit.fetch_add(data.len(), Ordering::AcqRel);
                    let _ = self.conn.commands.try_send(Command::Wake);
                }
                return event;
            }
            if self.events.recv(cx).await.is_err() {
                return ResponseEvent::End(Err(Failure::Unknown("connection closed".to_owned())));
            }
        }
    }
}

impl Drop for ResponseStream {
    fn drop(&mut self) {
        self.inbox.closed.store(true, Ordering::Release);
        let _ = self.conn.commands.try_send(Command::Wake);
    }
}

struct Active {
    ticket: Option<Arc<Ticket>>,
    inbox: Arc<Inbox>,
    signal: mpsc::Sender<()>,
    upload: Option<Upload>,
    local_ended: bool,
    response: Validator,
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
    uploads: VecDeque<u32>,
    draining: Arc<AtomicBool>,
    idle: Duration,
}

enum Input {
    Command(Option<Command>),
    Peer(Option<Event>),
}

impl<S: AsyncRead + AsyncWrite + Unpin> Owner<S> {
    async fn run(mut self, cx: &Cx) {
        let result = self.serve(cx).await;
        self.draining.store(true, Ordering::Release);
        if let Err(error) = result {
            for stream in self.streams.values() {
                stream.push(ResponseEvent::End(Err(Failure::Unknown(error.to_string()))));
            }
        }
        for open in self.waiting {
            let _ = open.ready.send(cx, Err(Failure::Unopened));
        }
        while let Ok(cmd) = self.receiver.try_recv() {
            if let Command::Open(open) = cmd {
                let _ = open.ready.send(cx, Err(Failure::Unopened));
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
            let opened = self.open_pending(cx).await?;
            let upload_progress = self.upload_one(cx).await?;
            if self.draining.load(Ordering::Acquire) && self.streams.is_empty() {
                return Ok(());
            }
            let input = self.input(cx, opened || upload_progress).await?;
            match input {
                Some(Input::Command(Some(Command::Open(open)))) => {
                    if self.waiting.len() == QUEUE_CAPACITY || self.draining.load(Ordering::Acquire)
                    {
                        let _ = open.ready.send(cx, Err(Failure::Unopened));
                    } else {
                        self.waiting.push_back(open);
                    }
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
    ) -> Result<Option<Input>, DriverError> {
        let deadline = self
            .streams
            .is_empty()
            .then_some((self.idle, DeadlineKind::Idle));
        let mut work = pin!(poll_fn(|task| {
            if let Poll::Ready(cmd) = self.receiver.poll_recv(cx, task) {
                Poll::Ready(Some(Input::Command(cmd.ok())))
            } else if upload_progress {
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

    async fn release_consumed(&mut self) -> Result<(), DriverError> {
        for (&id, stream) in &self.streams {
            let consumed = stream.inbox.credit.swap(0, Ordering::AcqRel);
            if let Ok(credit) = u32::try_from(consumed)
                && credit != 0
            {
                self.driver.release_receive_capacity(id, credit).await?;
            }
        }
        Ok(())
    }

    async fn open_pending(&mut self, cx: &Cx) -> Result<bool, DriverError> {
        if self.draining.load(Ordering::Acquire) || !self.driver.has_request_capacity() {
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
        let ticket = match open.auth.authorize(&open.request) {
            Ok(ticket) => ticket,
            Err(error) => {
                let _ = open.ready.send(cx, Err(error));
                return Ok(true);
            }
        };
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
        self.driver.recorder_mut().opening = Some(WireRequest {
            sent: open.sent.clone(),
            ticket: ticket.clone(),
        });
        let method = headers.pseudo[0].value.as_bytes().to_vec();
        let result = self
            .driver
            .open_fields(headers.pseudo, &headers.regular, end)
            .await;
        self.driver.recorder_mut().opening = None;
        match result {
            Ok(id) => {
                self.streams.insert(
                    id,
                    Active {
                        ticket,
                        inbox: open.inbox,
                        signal: open.signal,
                        upload,
                        local_ended: end,
                        response: Validator::new(method),
                    },
                );
                if self
                    .streams
                    .get(&id)
                    .is_some_and(|stream| stream.upload.is_some())
                {
                    self.uploads.push_back(id);
                }
                let _ = open.ready.send(cx, Ok(id));
                Ok(true)
            }
            Err(error @ DriverError::LocalProtocol { .. }) => {
                let _ = open.ready.send(cx, Err(invalid_output(&error)));
                Ok(true)
            }
            Err(error) => {
                let id = locked(&open.sent).id;
                if id == 0 {
                    let _ = open
                        .ready
                        .send(cx, Err(Failure::Unknown(error.to_string())));
                } else {
                    open.inbox
                        .push(ResponseEvent::End(Err(Failure::Unknown(error.to_string()))));
                    let _ = open.signal.try_send(());
                    let _ = open.ready.send(cx, Ok(id));
                }
                Err(error)
            }
        }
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
        self.streams.remove(&id)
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
            Event::BodyChunk {
                stream_id: id,
                bytes,
            } => {
                let Some(stream) = self.streams.get_mut(&id) else {
                    return Ok(());
                };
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
                self.draining.store(true, Ordering::Release);
                return Ok(());
            }
            _ => return Ok(()),
        };
        match result {
            Err(reason) => self.invalid_response(id, reason).await?,
            Ok(Some(event)) => {
                if !self.streams[&id].push(event) {
                    self.invalid_response(id, "response exceeded stream mailbox")
                        .await?;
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
            StreamEnd::Interrupted { reason, .. } | StreamEnd::Refused { reason } => {
                Err(Failure::Unknown(reason))
            }
        };
        stream.push(ResponseEvent::End(result));
        Ok(())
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
