//! Supplied-stream HTTP/2 driver roles, raw evidence and resource bounds.
//!
//! These cases use the production driver. The multiplexing cases put the
//! Ed25519 lab PKI and rustls over virtual streams; hostile-frame cases use a
//! tiny caller-owned stream so every admitted byte is countable. The parser
//! property lives here instead of the isolated fuzz crate because `FrameReader`
//! is a public, direct parser seam and this target runs in the normal check.

use std::error::Error;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use asupersync::bytes::{Bytes, BytesMut};
use asupersync::http::h2::connection::CLIENT_PREFACE;
use asupersync::http::h2::frame::{
    ContinuationFrame, DataFrame, HeadersFrame, PingFrame, PriorityFrame, PrioritySpec,
    RstStreamFrame, SettingsFrame, WindowUpdateFrame,
};
use asupersync::http::h2::{ErrorCode, Frame, Header, HpackEncoder, Setting};
use asupersync::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use asupersync::lab::{LabConfig, LabRunReport, run_async_under_lab_with_config};
use asupersync::net::tcp::VirtualTcpStream;
use asupersync::time::sleep;
use asupersync::tls::{TlsAcceptor, TlsConnector};
use proptest::prelude::*;
use teapot_engine::clock::SharedClock;
use teapot_engine::h2::driver::{
    AllowAll, ConnectionEnd, DeadlineKind, Driver, DriverError, Event, Evidence, Limits,
    RecordError, Recorder, Role, StreamEnd,
};
use teapot_engine::h2::raw::{self, DecodeStatus, Direction, FrameReader, RawFrame};
use teapot_lab::clock::LabClock;
use teapot_lab::fault::{DirPlan, FaultPlan, Faulty, Link};
use teapot_lab::pki::{LabPki, Variant};
use teapot_lab::split::Split;

type BoxError = Box<dyn Error + Send + Sync>;

const HOST: &str = "h2.test";
const CLIENT_ADDR: &str = "10.42.0.1:40000";
const SERVER_ADDR: &str = "10.42.0.2:443";

#[derive(Debug, Clone, PartialEq, Eq)]
struct FrameObservation {
    direction: Direction,
    frame_type: u8,
    stream_id: u32,
    flags: u8,
    bytes: Vec<u8>,
}

impl From<&RawFrame> for FrameObservation {
    fn from(frame: &RawFrame) -> Self {
        Self {
            direction: frame.direction(),
            frame_type: frame.frame_type(),
            stream_id: frame.stream_id(),
            flags: frame.flags(),
            bytes: frame.bytes().to_vec(),
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct TraceRecorder {
    prefaces: Vec<Vec<u8>>,
    preface_attempts: Vec<Vec<u8>>,
    preface_partial: Vec<(Vec<u8>, String)>,
    prefaces_sent: Vec<Vec<u8>>,
    frames: Vec<FrameObservation>,
    attempts: Vec<FrameObservation>,
    partial: Vec<(FrameObservation, usize, String)>,
    incomplete: Vec<(Vec<u8>, String)>,
    end: Option<ConnectionEnd>,
}

impl TraceRecorder {
    fn received_bytes(&self) -> usize {
        self.prefaces
            .iter()
            .map(Vec::len)
            .chain(
                self.frames
                    .iter()
                    .filter(|frame| frame.direction == Direction::Received)
                    .map(|frame| frame.bytes.len()),
            )
            .chain(self.incomplete.iter().map(|(bytes, _)| bytes.len()))
            .sum()
    }

    fn sent_goaway(&self) -> bool {
        self.frames
            .iter()
            .any(|frame| frame.direction == Direction::Sent && frame.frame_type == 0x7)
    }
}

impl Recorder for TraceRecorder {
    fn record(&mut self, evidence: Evidence<'_>) -> Result<(), RecordError> {
        match evidence {
            Evidence::ClientPreface(bytes) => self.prefaces.push(bytes.to_vec()),
            Evidence::ClientPrefaceAttempt(bytes) => {
                self.preface_attempts.push(bytes.to_vec());
            }
            Evidence::ClientPrefacePartial { bytes, reason } => {
                self.preface_partial
                    .push((bytes.to_vec(), reason.to_owned()));
            }
            Evidence::ClientPrefaceSent(bytes) => self.prefaces_sent.push(bytes.to_vec()),
            Evidence::Frame(frame) => self.frames.push(frame.into()),
            Evidence::FrameAttempt(frame) => self.attempts.push(frame.into()),
            Evidence::FramePartial {
                frame,
                written,
                reason,
            } => self
                .partial
                .push((frame.into(), written, reason.to_owned())),
            Evidence::Incomplete { bytes, reason } => {
                self.incomplete.push((bytes.to_vec(), reason.to_owned()));
            }
            Evidence::ConnectionEnd(end) => self.end = Some(end.clone()),
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
enum RecorderFailPoint {
    Attempt,
    Complete,
    ClientPreface,
    Incomplete,
    ReceivedFrame(u8),
}

#[derive(Debug)]
struct FailingRecorder {
    inner: TraceRecorder,
    armed: Arc<AtomicBool>,
    point: RecorderFailPoint,
    failed: bool,
}

impl Recorder for FailingRecorder {
    fn record(&mut self, evidence: Evidence<'_>) -> Result<(), RecordError> {
        let at_point = matches!(
            (&self.point, &evidence),
            (RecorderFailPoint::Attempt, Evidence::FrameAttempt(_))
                | (RecorderFailPoint::Complete, Evidence::Frame(_))
                | (RecorderFailPoint::ClientPreface, Evidence::ClientPreface(_))
                | (RecorderFailPoint::Incomplete, Evidence::Incomplete { .. })
        );
        let at_point = at_point
            || matches!(
                (&self.point, &evidence),
                (RecorderFailPoint::ReceivedFrame(expected), Evidence::Frame(frame))
                    if frame.direction() == Direction::Received && frame.frame_type() == *expected
            );
        if self.armed.load(Ordering::SeqCst) && at_point && !self.failed {
            self.failed = true;
            return Err(RecordError("injected recorder failure".to_owned()));
        }
        self.inner.record(evidence)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RunTrace {
    client_events: Vec<String>,
    server_events: Vec<String>,
    client_wire: TraceRecorder,
    server_wire: TraceRecorder,
}

fn headers(path: impl Into<String>) -> Vec<Header> {
    vec![
        Header::new(":method", "POST"),
        Header::new(":path", path.into()),
        Header::new(":scheme", "https"),
        Header::new(":authority", HOST),
        Header::new("x-first", "one"),
        Header::new("x-second", "two"),
    ]
}

fn response_headers() -> Vec<Header> {
    vec![Header::new(":status", "200"), Header::new("x-h2", "ok")]
}

#[test]
fn bounded_streaming_defers_receive_credit_and_wakes_on_send_credit() {
    let frames = vec![
        Frame::Headers(HeadersFrame::new(
            1,
            hpack(&headers("/bounded")),
            false,
            true,
        )),
        Frame::Data(DataFrame::new(1, Bytes::from_static(b"abcdefgh"), false)),
        Frame::WindowUpdate(WindowUpdateFrame::new(0, 8)),
        Frame::WindowUpdate(WindowUpdateFrame::new(1, 8)),
        Frame::Ping(PingFrame::new([1; 8])),
        Frame::Ping(PingFrame::new([2; 8])),
    ];
    let mut config = LabConfig::new(0xb001).worker_count(1).max_steps(100_000);
    config.auto_advance_time = true;
    let (run, report) = run_async_under_lab_with_config(config, move |_cx| async move {
        let stream = FixedDuplex::new(server_input(frames), false);
        let mut driver = Driver::server(
            stream,
            Limits {
                max_overhead_frames: 1,
                ..Limits::default()
            },
            LabClock::default().shared(),
            TraceRecorder::default(),
            AllowAll,
        );
        driver.enable_bounded_streaming();
        while !matches!(
            driver.next_event().await?,
            Some(Event::Head { stream_id: 1, .. })
        ) {}
        driver.defer_receive_capacity(1)?;
        driver.send_headers(1, response_headers(), false).await?;
        let mut remaining = 65_535usize;
        while remaining != 0 {
            let size = remaining.min(driver.available_send_capacity(1));
            assert!(size > 0);
            driver
                .send_data(1, Bytes::from(vec![0; size]), false)
                .await?;
            remaining -= size;
        }
        assert_eq!(driver.available_send_capacity(1), 0);
        assert!(matches!(
            driver.send_data(1, Bytes::from_static(b"x"), false).await,
            Err(DriverError::OutputTooLarge { limit: 0, .. })
        ));
        assert!(matches!(
            driver.next_event().await?,
            Some(Event::BodyChunk { stream_id: 1, .. })
        ));
        assert!(
            !driver
                .recorder()
                .frames
                .iter()
                .any(|f| f.direction == Direction::Sent && f.frame_type == 8 && f.stream_id == 1)
        );
        assert!(driver.release_receive_capacity(1, 9).await.is_err());
        driver.release_receive_capacity(1, 8).await?;
        assert!(
            driver
                .recorder()
                .frames
                .iter()
                .any(|f| f.direction == Direction::Sent && f.frame_type == 8 && f.stream_id == 1)
        );
        assert!(matches!(
            driver.next_event().await?,
            Some(Event::SendCapacityChanged)
        ));
        assert_eq!(driver.available_send_capacity(1), 0);
        assert!(matches!(
            driver.next_event().await?,
            Some(Event::SendCapacityChanged)
        ));
        assert_eq!(driver.available_send_capacity(1), 8);
        driver
            .send_data(1, Bytes::from_static(b"12345678"), false)
            .await?;
        let mut ended = None;
        while let Some(event) = driver.next_event().await? {
            if let Event::ConnectionEnd(outcome) = event {
                ended = Some(outcome);
            }
        }
        assert!(matches!(
            ended,
            Some(ConnectionEnd::Protocol {
                code: ErrorCode::EnhanceYourCalm,
                ..
            })
        ));
        Ok::<_, BoxError>(())
    });
    assert!(report.quiescent, "{report:?}");
    run.expect("bounded streaming run");
}

fn event_text(event: &Event) -> String {
    match event {
        Event::ReadinessAck(opaque) => format!("readiness-ack:{opaque:?}"),
        Event::Head {
            stream_id,
            headers,
            raw,
            informational,
            admission,
        } => format!(
            "head:{stream_id}:{}:{}:{informational}:{admission:?}",
            headers
                .iter()
                .map(|header| format!("{}={}", header.name, header.value))
                .collect::<Vec<_>>()
                .join("|"),
            raw.frames()
                .iter()
                .map(|frame| frame.bytes().len().to_string())
                .collect::<Vec<_>>()
                .join(","),
        ),
        Event::BodyChunk { stream_id, bytes } => {
            format!("body:{stream_id}:{}", String::from_utf8_lossy(bytes))
        }
        Event::Trailers {
            stream_id,
            headers,
            raw,
        } => format!("trailers:{stream_id}:{}:{}", headers.len(), raw.byte_len()),
        Event::End { stream_id, outcome } => format!("end:{stream_id}:{outcome:?}"),
        Event::GoAway {
            last_stream_id,
            code,
            debug_data,
        } => format!(
            "goaway:{last_stream_id}:{code}:{}",
            String::from_utf8_lossy(debug_data)
        ),
        Event::ConnectionEnd(end) => format!("connection:{end:?}"),
        Event::SendCapacityChanged => "capacity".to_owned(),
    }
}

fn short_plan(chunk: Option<usize>) -> FaultPlan {
    chunk.map_or_else(FaultPlan::new, |chunk| {
        let direction = DirPlan::new().split(Split::Every(chunk));
        FaultPlan::new().read(direction.clone()).write(direction)
    })
}

fn h2_tls(pki: &LabPki) -> Result<(TlsAcceptor, TlsConnector), BoxError> {
    let mut server = pki.server_config(HOST, Variant::Valid)?;
    server.alpn_protocols = vec![b"h2".to_vec()];
    let mut client = pki.client_config()?;
    client.alpn_protocols = vec![b"h2".to_vec()];
    Ok((TlsAcceptor::new(server), TlsConnector::new(client)))
}

async fn serve<S>(
    stream: S,
    requests: usize,
    clock: SharedClock,
) -> Result<(Vec<String>, TraceRecorder), BoxError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut driver = Driver::server(
        stream,
        Limits::default(),
        clock,
        TraceRecorder::default(),
        AllowAll,
    );
    driver.handshake().await?;
    let mut events = Vec::new();
    let mut completed = 0;
    while completed < requests {
        let event = driver
            .next_event()
            .await?
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "server connection"))?;
        events.push(event_text(&event));
        if let Event::End {
            stream_id,
            outcome: StreamEnd::Complete,
        } = event
        {
            driver
                .send_headers(stream_id, response_headers(), true)
                .await?;
            completed += 1;
        }
    }
    let (_, recorder, _) = driver.into_parts();
    Ok((events, recorder))
}

async fn request<S>(
    stream: S,
    requests: usize,
    clock: SharedClock,
) -> Result<(Vec<String>, TraceRecorder), BoxError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut driver = Driver::client(
        stream,
        Limits::default(),
        clock,
        TraceRecorder::default(),
        AllowAll,
    );
    driver.handshake().await?;
    let mut ids = Vec::with_capacity(requests);
    for sequence in 0..requests {
        ids.push(
            driver
                .open_stream(headers(format!("/{sequence}")), false)
                .await?,
        );
    }
    assert_eq!(driver.active_streams(), requests);
    for stream_id in &ids {
        driver
            .send_data(*stream_id, Bytes::from_static(b"x"), true)
            .await?;
    }

    let mut events = Vec::new();
    let mut completed = 0;
    while completed < requests {
        let event = driver
            .next_event()
            .await?
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "client connection"))?;
        events.push(event_text(&event));
        if matches!(
            event,
            Event::End {
                outcome: StreamEnd::Complete,
                ..
            }
        ) {
            completed += 1;
        }
    }
    assert_eq!(driver.active_streams(), 0);
    let (_, recorder, _) = driver.into_parts();
    Ok((events, recorder))
}

fn multiplexed_run(seed: u64, requests: usize, chunk: Option<usize>) -> (RunTrace, LabRunReport) {
    let mut config = LabConfig::new(seed).worker_count(4).max_steps(2_000_000);
    config.auto_advance_time = true;
    let (run, report) = run_async_under_lab_with_config(config, move |cx| async move {
        let lab_clock = LabClock::default();
        let clock = lab_clock.shared();
        let pki = LabPki::new(seed, Arc::clone(&clock))?;
        let (acceptor, connector) = h2_tls(&pki)?;
        let (client_io, server_io) = VirtualTcpStream::pair(
            CLIENT_ADDR.parse().expect("client address"),
            SERVER_ADDR.parse().expect("server address"),
        );
        let link = Link::new();
        let plan = short_plan(chunk);
        let client_io = Faulty::linked(client_io, &plan, Arc::clone(&link), 0);
        let server_io = Faulty::linked(server_io, &plan, link, 1);
        let server_clock = Arc::clone(&clock);
        let mut server_task = cx
            .spawn(move |_cx| async move {
                let tls = acceptor.accept(server_io).await?;
                serve(tls, requests, server_clock).await
            })
            .expect("spawn H2 server");

        let tls = connector.connect(HOST, client_io).await?;
        let (client_events, client_wire) = request(tls, requests, clock).await?;
        let (server_events, server_wire) = server_task.join(&cx).await??;
        Ok::<_, BoxError>(RunTrace {
            client_events,
            server_events,
            client_wire,
            server_wire,
        })
    });
    assert_eq!(report.seed, seed, "lab seed overridden by environment");
    assert!(report.quiescent, "{report:?}");
    (run.expect("multiplexed H2 run"), report)
}

#[test]
fn one_hundred_concurrent_streams_are_deterministic_across_one_hundred_seeds() {
    for seed in 0..100 {
        let (first, first_report) = multiplexed_run(seed, 100, None);
        let (second, second_report) = multiplexed_run(seed, 100, None);
        assert_eq!(first, second, "semantic/raw trace seed {seed}");
        assert_eq!(
            first_report.trace_fingerprint, second_report.trace_fingerprint,
            "scheduler trace seed {seed}"
        );
        assert_eq!(
            first_report.steps_total, second_report.steps_total,
            "scheduler steps seed {seed}"
        );
        assert_eq!(
            first
                .client_events
                .iter()
                .filter(|event| event.contains("Complete"))
                .count(),
            100
        );
        assert!(
            first.server_events[0].contains(
                ":method=POST|:path=/0|:scheme=https|:authority=h2.test|x-first=one|x-second=two"
            ),
            "decoded header order changed: {}",
            first.server_events[0]
        );
        assert!(first.server_wire.frames.iter().any(|frame| {
            frame.direction == Direction::Received
                && frame.frame_type == 0x1
                && frame.stream_id == 1
                && frame.bytes.len() > raw::FRAME_HEADER_LEN
        }));
    }
}

#[test]
fn short_io_from_one_through_seven_bytes_preserves_events_and_raw_frames() {
    let (expected, _) = multiplexed_run(0x1_7, 12, None);
    for chunk in 1..=7 {
        let (actual, _) = multiplexed_run(0x1_7, 12, Some(chunk));
        assert_eq!(actual, expected, "short-I/O chunk {chunk}");
    }
}

#[derive(Debug)]
struct FixedDuplex {
    input: Vec<u8>,
    position: usize,
    output: Vec<u8>,
    pending_at_end: bool,
}

impl FixedDuplex {
    const fn new(input: Vec<u8>, pending_at_end: bool) -> Self {
        Self {
            input,
            position: 0,
            output: Vec::new(),
            pending_at_end,
        }
    }
}

impl AsyncRead for FixedDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.position == self.input.len() {
            return if self.pending_at_end {
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            };
        }
        let count = buffer.remaining().min(self.input.len() - self.position);
        let end = self.position + count;
        buffer.put_slice(&self.input[self.position..end]);
        self.position = end;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for FixedDuplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.output.extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[derive(Debug)]
struct WriteState {
    output: Vec<u8>,
    fail_after: Option<usize>,
    error_kind: io::ErrorKind,
    pending: bool,
}

impl Default for WriteState {
    fn default() -> Self {
        Self {
            output: Vec::new(),
            fail_after: None,
            error_kind: io::ErrorKind::BrokenPipe,
            pending: false,
        }
    }
}

#[derive(Debug)]
struct ControlledDuplex {
    input: Vec<u8>,
    position: usize,
    read_limit: usize,
    read_calls: usize,
    writes: Arc<Mutex<WriteState>>,
}

impl ControlledDuplex {
    const fn new(input: Vec<u8>, writes: Arc<Mutex<WriteState>>) -> Self {
        Self {
            input,
            position: 0,
            read_limit: usize::MAX,
            read_calls: 0,
            writes,
        }
    }

    const fn with_read_limit(mut self, read_limit: usize) -> Self {
        self.read_limit = read_limit;
        self
    }

    const fn read_calls(&self) -> usize {
        self.read_calls
    }
}

impl AsyncRead for ControlledDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.position == self.input.len() {
            return Poll::Ready(Ok(()));
        }
        self.read_calls = self.read_calls.saturating_add(1);
        let count = buffer
            .remaining()
            .min(self.input.len() - self.position)
            .min(self.read_limit);
        let end = self.position + count;
        buffer.put_slice(&self.input[self.position..end]);
        self.position = end;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ControlledDuplex {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.writes.lock().expect("write state");
        if state.pending {
            drop(state);
            return Poll::Pending;
        }
        let allowed = state.fail_after.map_or(bytes.len(), |limit| {
            limit.saturating_sub(state.output.len()).min(bytes.len())
        });
        if allowed == 0 && !bytes.is_empty() {
            return Poll::Ready(Err(io::Error::new(
                state.error_kind,
                "injected HTTP/2 write failure",
            )));
        }
        state.output.extend_from_slice(&bytes[..allowed]);
        drop(state);
        Poll::Ready(Ok(allowed))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn encoded(frame: &Frame) -> Vec<u8> {
    raw::encode(frame).expect("encode frame").bytes().to_vec()
}

fn server_input(frames: impl IntoIterator<Item = Frame>) -> Vec<u8> {
    let mut input = CLIENT_PREFACE.to_vec();
    input.extend(encoded(&Frame::Settings(SettingsFrame::new(Vec::new()))));
    input.extend(encoded(&Frame::Settings(SettingsFrame::ack())));
    for frame in frames {
        input.extend(encoded(&frame));
    }
    input
}

fn hpack(headers: &[Header]) -> Bytes {
    let mut encoder = HpackEncoder::new();
    hpack_with(&mut encoder, headers)
}

fn hpack_with(encoder: &mut HpackEncoder, headers: &[Header]) -> Bytes {
    let mut block = BytesMut::new();
    encoder.encode(headers, &mut block);
    block.freeze()
}

fn client_input(frames: impl IntoIterator<Item = Frame>) -> Vec<u8> {
    let mut input = encoded(&Frame::Settings(SettingsFrame::new(Vec::new())));
    input.extend(encoded(&Frame::Settings(SettingsFrame::ack())));
    for frame in frames {
        input.extend(encoded(&frame));
    }
    input
}

fn one_byte_max_frame_input(role: Role) -> (Vec<u8>, usize) {
    let block = match role {
        Role::Server => hpack(&headers("/one-byte-max-frame")),
        Role::Client => hpack(&response_headers()),
    };
    let split = block.len() / 2;
    assert!(split > 0 && split < block.len(), "HPACK block must split");
    let frames = [
        Frame::Headers(HeadersFrame::new(1, block.slice(..split), false, false)),
        Frame::Continuation(ContinuationFrame {
            stream_id: 1,
            header_block: block.slice(split..),
            end_headers: true,
        }),
        Frame::Data(DataFrame::new(
            1,
            Bytes::from(vec![0x5a; raw::READ_SCRATCH_LEN]),
            true,
        )),
    ];
    let input = match role {
        Role::Server => server_input(frames),
        Role::Client => client_input(frames),
    };
    let framed_bytes = input.len()
        - if role == Role::Server {
            CLIENT_PREFACE.len()
        } else {
            0
        };
    (input, framed_bytes)
}

#[test]
fn one_byte_max_frames_bound_scratch_allocations_and_read_work_in_both_roles() {
    for (index, role) in [Role::Server, Role::Client].into_iter().enumerate() {
        let (input, framed_bytes) = one_byte_max_frame_input(role);
        let input_len = input.len();
        let mut config = LabConfig::new(0xa110 + index as u64)
            .worker_count(1)
            .max_steps(100_000);
        config.auto_advance_time = true;
        let (run, report) = run_async_under_lab_with_config(config, move |_cx| async move {
            let writes = Arc::new(Mutex::new(WriteState::default()));
            let stream = ControlledDuplex::new(input, writes).with_read_limit(1);
            let mut driver = match role {
                Role::Server => Driver::server(
                    stream,
                    Limits::default(),
                    LabClock::default().shared(),
                    TraceRecorder::default(),
                    AllowAll,
                ),
                Role::Client => Driver::client(
                    stream,
                    Limits::default(),
                    LabClock::default().shared(),
                    TraceRecorder::default(),
                    AllowAll,
                ),
            };
            driver.handshake().await?;
            if role == Role::Client {
                let stream_id = driver
                    .open_stream(headers("/one-byte-max-frame"), true)
                    .await?;
                assert_eq!(stream_id, 1);
            }

            let mut saw_head = false;
            let mut body_bytes = 0;
            loop {
                let Some(event) = driver.next_event().await? else {
                    return Err::<_, BoxError>(
                        "one-byte peer ended before stream completion".into(),
                    );
                };
                match event {
                    Event::Head { stream_id: 1, .. } => saw_head = true,
                    Event::BodyChunk {
                        stream_id: 1,
                        bytes,
                    } => body_bytes += bytes.len(),
                    Event::End {
                        stream_id: 1,
                        outcome: StreamEnd::Complete,
                    } => break,
                    _ => {}
                }
            }
            let work = driver.frame_read_work();
            let (stream, recorder, _) = driver.into_parts();
            Ok::<_, BoxError>((work, stream.read_calls(), recorder, saw_head, body_bytes))
        });
        assert!(report.quiescent, "{role:?}: {report:?}");
        let (work, transport_reads, recorder, saw_head, body_bytes) =
            run.expect("one-byte max-frame run");
        let received_frames = recorder
            .frames
            .iter()
            .filter(|frame| frame.direction == Direction::Received)
            .count();
        assert!(saw_head, "{role:?}: split header block was not emitted");
        assert_eq!(body_bytes, raw::READ_SCRATCH_LEN, "{role:?}");
        assert_eq!(received_frames, 5, "{role:?}");
        assert_eq!(work.read_calls, framed_bytes as u64, "{role:?}");
        assert_eq!(work.scratch_allocations, received_frames as u64, "{role:?}");
        assert_eq!(
            work.scratch_zeroed_bytes,
            (received_frames * raw::READ_SCRATCH_LEN) as u64,
            "{role:?}"
        );
        assert_eq!(transport_reads, input_len, "{role:?}");
    }
}

fn drive_hostile(
    seed: u64,
    input: Vec<u8>,
    limits: Limits,
    pending_at_end: bool,
) -> (Vec<Event>, TraceRecorder, usize) {
    let input_len = input.len();
    let mut config = LabConfig::new(seed).worker_count(1).max_steps(100_000);
    config.auto_advance_time = true;
    let (run, report) = run_async_under_lab_with_config(config, move |_cx| async move {
        let clock = LabClock::default().shared();
        let stream = FixedDuplex::new(input, pending_at_end);
        let mut driver = Driver::server(stream, limits, clock, TraceRecorder::default(), AllowAll);
        let mut events = Vec::new();
        while let Some(event) = driver.next_event().await? {
            events.push(event);
            if events.len() > 4096 {
                return Err::<_, BoxError>("hostile driver did not terminate".into());
            }
        }
        let (_, recorder, _) = driver.into_parts();
        Ok::<_, BoxError>((events, recorder))
    });
    assert!(report.quiescent, "{report:?}");
    let (events, recorder) = run.expect("hostile H2 run");
    (events, recorder, input_len)
}

fn assert_goaway(
    name: &str,
    frames: Vec<Frame>,
    limits: Limits,
    expected: ErrorCode,
) -> TraceRecorder {
    let input = server_input(frames);
    let (events, recorder, input_len) = drive_hostile(7, input, limits, false);
    assert!(
        recorder.sent_goaway(),
        "{name}: no sent GOAWAY: {recorder:?}"
    );
    assert!(
        recorder.received_bytes() <= input_len,
        "{name}: recorder counted bytes it never received"
    );
    assert!(
        recorder
            .frames
            .iter()
            .all(|frame| frame.bytes.len() <= raw::MAX_PARTIAL_FRAME),
        "{name}: an individual retained frame exceeded the parser cap"
    );
    assert!(
        matches!(
            recorder.end,
            Some(ConnectionEnd::Protocol { code, .. }) if code == expected
        ),
        "{name}: wrong terminal reason: {:?}",
        recorder.end
    );
    assert!(
        events.iter().any(|event| matches!(
            event,
            Event::ConnectionEnd(ConnectionEnd::Protocol { code, .. }) if *code == expected
        )),
        "{name}: flow-facing terminal event missing"
    );
    recorder
}

#[test]
fn every_configured_limit_refuses_its_flood_with_bounded_evidence() {
    let concurrent = Limits {
        max_concurrent_streams: 2,
        ..Limits::default()
    };
    let frames = [1_u32, 3, 5]
        .into_iter()
        .map(|stream_id| {
            Frame::Headers(HeadersFrame::new(
                stream_id,
                hpack(&headers(format!("/{stream_id}"))),
                false,
                true,
            ))
        })
        .collect();
    assert_goaway(
        "concurrent streams",
        frames,
        concurrent,
        ErrorCode::EnhanceYourCalm,
    );

    let header_list = Limits {
        max_header_list_bytes: 128,
        ..Limits::default()
    };
    let mut large = headers("/large");
    large.push(Header::new("x-large", "z".repeat(512)));
    assert_goaway(
        "header list",
        vec![Frame::Headers(HeadersFrame::new(
            1,
            hpack(&large),
            true,
            true,
        ))],
        header_list,
        ErrorCode::CompressionError,
    );

    let resets = Limits {
        max_resets_per_second: 2,
        ..Limits::default()
    };
    let mut reset_frames = Vec::new();
    for stream_id in [1_u32, 3, 5] {
        reset_frames.push(Frame::Headers(HeadersFrame::new(
            stream_id,
            hpack(&headers(format!("/{stream_id}"))),
            false,
            true,
        )));
        reset_frames.push(Frame::RstStream(RstStreamFrame::new(
            stream_id,
            ErrorCode::Cancel,
        )));
    }
    assert_goaway(
        "rapid reset",
        reset_frames,
        resets,
        ErrorCode::EnhanceYourCalm,
    );
}

#[test]
fn continuation_window_and_overhead_limits_refuse_their_floods() {
    let continuations = Limits {
        max_continuation_frames: 2,
        ..Limits::default()
    };
    assert_goaway(
        "CONTINUATION count",
        vec![
            Frame::Headers(HeadersFrame::new(1, Bytes::new(), false, false)),
            Frame::Continuation(ContinuationFrame {
                stream_id: 1,
                header_block: Bytes::new(),
                end_headers: false,
            }),
            Frame::Continuation(ContinuationFrame {
                stream_id: 1,
                header_block: Bytes::new(),
                end_headers: false,
            }),
            Frame::Continuation(ContinuationFrame {
                stream_id: 1,
                header_block: Bytes::new(),
                end_headers: false,
            }),
        ],
        continuations,
        ErrorCode::EnhanceYourCalm,
    );

    let window = Limits {
        initial_window_bytes: 1024,
        ..Limits::default()
    };
    assert_goaway(
        "initial window",
        vec![
            Frame::Headers(HeadersFrame::new(
                1,
                hpack(&headers("/window")),
                false,
                true,
            )),
            Frame::Data(DataFrame::new(1, Bytes::from(vec![0_u8; 1025]), false)),
        ],
        window,
        ErrorCode::FlowControlError,
    );

    let overhead = Limits {
        max_overhead_frames: 2,
        ..Limits::default()
    };
    assert_goaway(
        "overhead",
        vec![
            Frame::Ping(PingFrame::new([1; 8])),
            Frame::Ping(PingFrame::new([2; 8])),
            Frame::Ping(PingFrame::new([3; 8])),
        ],
        overhead,
        ErrorCode::EnhanceYourCalm,
    );

    assert_goaway(
        "WINDOW_UPDATE overhead",
        vec![
            Frame::WindowUpdate(WindowUpdateFrame::new(0, 1)),
            Frame::WindowUpdate(WindowUpdateFrame::new(0, 1)),
            Frame::WindowUpdate(WindowUpdateFrame::new(0, 1)),
        ],
        overhead,
        ErrorCode::EnhanceYourCalm,
    );
}

/// What `frames` bring a server driver that answers each request at once: the
/// requests it saw and how the connection ended.
fn answered(frames: Vec<Frame>, limits: Limits) -> (usize, ConnectionEnd) {
    served(frames, limits, true)
}

/// [`answered`], or with every request refused by the adapter.
fn served(frames: Vec<Frame>, limits: Limits, accept: bool) -> (usize, ConnectionEnd) {
    let mut config = LabConfig::new(0x1f0f).worker_count(1).max_steps(10_000_000);
    config.auto_advance_time = true;
    let (run, report) = run_async_under_lab_with_config(config, move |_cx| async move {
        let stream = FixedDuplex::new(server_input(frames), false);
        let clock = LabClock::default().shared();
        let mut driver = Driver::server(stream, limits, clock, TraceRecorder::default(), AllowAll);
        driver.enable_bounded_streaming();
        let mut requests = 0;
        while let Some(event) = driver.next_event().await? {
            match event {
                Event::Head { stream_id, .. } if accept => {
                    requests += 1;
                    driver.request_accepted();
                    driver
                        .send_headers(stream_id, response_headers(), true)
                        .await?;
                }
                Event::Head { stream_id, .. } => {
                    requests += 1;
                    driver
                        .reset_stream(stream_id, ErrorCode::RefusedStream)
                        .await?;
                }
                Event::ConnectionEnd(end) => return Ok::<_, BoxError>((requests, end)),
                _ => {}
            }
        }
        Err("no end".into())
    });
    assert!(report.quiescent, "{report:?}");
    run.expect("run")
}

/// A request as Firefox 162 sends it (`spikes/mirror/h2_capture.py`): HEADERS,
/// then more window for its stream.
fn firefox_request(id: u32) -> [Frame; 2] {
    [
        Frame::Headers(HeadersFrame::new(id, hpack(&headers("/")[..4]), true, true)),
        Frame::WindowUpdate(WindowUpdateFrame::new(id, 12_451_840)),
    ]
}

/// bn-1vpuh: the update that comes with each request added up, and the
/// connection ended at request 1025.
#[test]
fn firefoxs_window_updates_do_not_add_up_to_the_overhead_limit() {
    let requests = 5_000;
    let mut frames = vec![Frame::WindowUpdate(WindowUpdateFrame::new(0, 12_517_377))];
    frames.extend((0..requests).flat_map(|n| firefox_request(3 + 2 * n)));
    let (seen, end) = answered(frames, Limits::default());
    assert_eq!(seen, requests as usize);
    assert_eq!(end, ConnectionEnd::Clean);
}

/// bn-1vpuh: frames that belong to no work end the connection at the limit,
/// each kind, also after many requests and when a few requests come between.
#[test]
fn a_flood_of_each_kind_of_overhead_frame_is_ended_also_after_much_work() {
    const LIMIT: u32 = 50;
    let limits = Limits {
        max_overhead_frames: LIMIT,
        ..Limits::default()
    };
    let last = 2_001;
    let kinds: [(&str, Frame); 7] = [
        ("PING", Frame::Ping(PingFrame::new([1; 8]))),
        ("SETTINGS", Frame::Settings(SettingsFrame::new(Vec::new()))),
        ("SETTINGS ACK", Frame::Settings(SettingsFrame::ack())),
        (
            "WINDOW_UPDATE of the connection",
            Frame::WindowUpdate(WindowUpdateFrame::new(0, 1)),
        ),
        (
            "WINDOW_UPDATE of a stream",
            Frame::WindowUpdate(WindowUpdateFrame::new(last, 1)),
        ),
        (
            "PRIORITY",
            Frame::Priority(PriorityFrame {
                stream_id: last,
                priority: PrioritySpec {
                    exclusive: false,
                    dependency: 0,
                    weight: 1,
                },
            }),
        ),
        (
            "empty DATA",
            Frame::Data(DataFrame::new(last + 2, Bytes::new(), false)),
        ),
    ];
    for (kind, frame) in kinds {
        let before = (0..=last / 2).flat_map(|n| firefox_request(1 + 2 * n));
        // An open request, for the empty DATA.
        let open = Frame::Headers(HeadersFrame::new(
            last + 2,
            hpack(&headers("/")[..4]),
            false,
            true,
        ));
        let flood = |count: u32| -> Vec<Frame> {
            before
                .clone()
                .chain([open.clone()])
                .chain((0..count).map(|_| frame.clone()))
                .collect()
        };
        let calm = |end: &ConnectionEnd| {
            matches!(end, ConnectionEnd::Protocol { code: ErrorCode::EnhanceYourCalm, reason }
                if reason.contains("overhead limit 50"))
        };
        let (_, end) = answered(flood(LIMIT), limits);
        assert!(!calm(&end), "{kind}, {LIMIT} frames: {end:?}");
        let (_, end) = answered(flood(LIMIT + 1), limits);
        assert!(calm(&end), "{kind}, one more: {end:?}");

        // Ten for each request is more than a request pays for.
        let mixed = (0..100)
            .flat_map(|n| {
                let request = firefox_request(last + 4 + 2 * n);
                request
                    .into_iter()
                    .chain((0..10).map(|_| frame.clone()))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        let all = before.clone().chain([open.clone()]).chain(mixed).collect();
        let (seen, end) = answered(all, limits);
        assert!(calm(&end), "{kind}, ten a request: {end:?}");
        assert!(seen < 1_050, "{kind}: ended after {seen} requests");
    }
}

/// bn-1vpuh, cr-3b6swf: only a request that was taken on pays.
#[test]
fn refused_requests_do_not_pay_for_overhead_frames() {
    const LIMIT: u32 = 50;
    let limits = Limits {
        max_overhead_frames: LIMIT,
        ..Limits::default()
    };
    let frames: Vec<_> = (0..100)
        .flat_map(|n| {
            let request = hpack(&headers("/")[..4]);
            let ping = || Frame::Ping(PingFrame::new([1; 8]));
            [
                Frame::Headers(HeadersFrame::new(1 + 2 * n, request, true, true)),
                ping(),
                ping(),
                ping(),
                ping(),
            ]
        })
        .collect();
    let (seen, end) = served(frames.clone(), limits, true);
    assert_eq!((seen, end), (100, ConnectionEnd::Clean));
    let (seen, end) = served(frames, limits, false);
    assert_eq!(seen, 13, "4 pings each: the 51st comes after request 13");
    assert!(
        matches!(&end, ConnectionEnd::Protocol { code: ErrorCode::EnhanceYourCalm, reason }
            if reason.contains("overhead limit 50")),
        "{end:?}"
    );
}

/// bn-1vpuh, cr-3b6swf: 16 KiB of DATA pays for one frame when it goes out,
/// not while it waits for the peer's window.
#[test]
fn data_that_waits_for_the_window_does_not_pay_for_overhead_frames() {
    let run = |window: u32, bounded: bool| {
        let frames = vec![
            Frame::WindowUpdate(WindowUpdateFrame::new(0, 1)),
            Frame::Headers(HeadersFrame::new(1, hpack(&headers("/")[..4]), false, true)),
            Frame::Ping(PingFrame::new([1; 8])),
            // The driver's owner sends its DATA at this event.
            Frame::Data(DataFrame::new(1, Bytes::from_static(b"x"), false)),
            Frame::Ping(PingFrame::new([2; 8])),
        ];
        let mut config = LabConfig::new(0x1f10).worker_count(1).max_steps(100_000);
        config.auto_advance_time = true;
        let (run, report) = run_async_under_lab_with_config(config, move |_cx| async move {
            let mut input = CLIENT_PREFACE.to_vec();
            let settings = vec![Setting::InitialWindowSize(window)];
            input.extend(encoded(&Frame::Settings(SettingsFrame::new(settings))));
            input.extend(encoded(&Frame::Settings(SettingsFrame::ack())));
            for frame in frames {
                input.extend(encoded(&frame));
            }
            let stream = FixedDuplex::new(input, false);
            let clock = LabClock::default().shared();
            let limits = Limits {
                max_overhead_frames: 2,
                ..Limits::default()
            };
            let mut driver =
                Driver::server(stream, limits, clock, TraceRecorder::default(), AllowAll);
            if bounded {
                driver.enable_bounded_streaming();
            }
            while let Some(event) = driver.next_event().await? {
                match event {
                    Event::Head { stream_id, .. } => {
                        driver
                            .send_headers(stream_id, response_headers(), false)
                            .await?;
                    }
                    Event::BodyChunk { stream_id, .. } => {
                        let data = Bytes::from(vec![0; 16 * 1024]);
                        let sent = driver.send_data(stream_id, data, false).await;
                        assert_eq!(sent.is_ok(), !bounded || window > 0, "{sent:?}");
                    }
                    Event::ConnectionEnd(end) => return Ok::<_, BoxError>(end),
                    _ => {}
                }
            }
            Err("no end".into())
        });
        assert!(report.quiescent, "{report:?}");
        matches!(
            run.expect("run"),
            ConnectionEnd::Protocol {
                code: ErrorCode::EnhanceYourCalm,
                ..
            }
        )
    };
    for bounded in [false, true] {
        assert!(!run(65_535, bounded), "written DATA pays: {bounded}");
        assert!(run(0, bounded), "waiting DATA does not: {bounded}");
    }
}

/// bn-1vpuh, cr-3b6swf: DATA for a stream that was reset does no work.
#[test]
fn data_for_a_reset_stream_does_not_pay_for_overhead_frames() {
    let limits = Limits {
        max_overhead_frames: 1,
        ..Limits::default()
    };
    let calm = |accept: bool| {
        let frames = vec![
            Frame::Headers(HeadersFrame::new(1, hpack(&headers("/")[..4]), false, true)),
            Frame::Ping(PingFrame::new([1; 8])),
            Frame::Data(DataFrame::new(1, Bytes::from(vec![0; 16 * 1024]), false)),
            Frame::Ping(PingFrame::new([2; 8])),
        ];
        let (_, end) = served(frames, limits, accept);
        matches!(
            end,
            ConnectionEnd::Protocol {
                code: ErrorCode::EnhanceYourCalm,
                ..
            }
        )
    };
    assert!(!calm(true), "DATA of an open request pays");
    assert!(calm(false), "DATA of a refused one does not");
}

/// The complete frames in `wire`, as (type, flags, stream id, payload).
fn wire_frames(mut wire: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
    let mut frames = Vec::new();
    while !wire.is_empty() {
        let len = usize::from(wire[0]) << 16 | usize::from(wire[1]) << 8 | usize::from(wire[2]);
        let stream_id = u32::from_be_bytes([wire[5], wire[6], wire[7], wire[8]]);
        frames.push((wire[3], wire[4], stream_id, wire[9..9 + len].to_vec()));
        wire = &wire[9 + len..];
    }
    frames
}

/// The most a peer sends in [`receive_with_window`].
const MOST_SENT: usize = 80 * 1024;

/// bn-d4zby: drives `role` with a receive window of `window` against a peer
/// that sends as much of it on stream 1 as [`MOST_SENT`] allows, without
/// waiting for more credit, and returns what the driver wrote and how
/// much DATA it took.
async fn receive_with_window(role: Role, window: u32) -> Result<(Vec<u8>, usize), BoxError> {
    let head = match role {
        Role::Server => hpack(&headers("/large-window")),
        Role::Client => hpack(&response_headers()),
    };
    let mut frames = vec![Frame::Headers(HeadersFrame::new(1, head, false, true))];
    let body = vec![0; (window as usize).min(MOST_SENT)];
    let mut chunks = body.chunks(16 * 1024).peekable();
    while let Some(chunk) = chunks.next() {
        let data = Bytes::copy_from_slice(chunk);
        frames.push(Frame::Data(DataFrame::new(
            1,
            data,
            chunks.peek().is_none(),
        )));
    }
    let limits = Limits {
        initial_window_bytes: window,
        ..Limits::default()
    };
    let clock = LabClock::default().shared();
    let recorder = TraceRecorder::default();
    let mut driver = match role {
        Role::Server => {
            let stream = FixedDuplex::new(server_input(frames), false);
            Driver::server(stream, limits, clock, recorder, AllowAll)
        }
        Role::Client => {
            let stream = FixedDuplex::new(client_input(frames), false);
            let mut driver = Driver::client(stream, limits, clock, recorder, AllowAll);
            driver.open_stream(headers("/large-window"), true).await?;
            driver
        }
    };
    let mut taken = 0;
    while let Some(event) = driver.next_event().await? {
        if let Event::BodyChunk { bytes, .. } = event {
            taken += bytes.len();
        }
    }
    Ok((driver.into_parts().0.output, taken))
}

/// Sends DATA on stream 1 while the peer's credit lasts, up to
/// [`MOST_SENT`] bytes in all.
async fn send_while_credit_lasts(
    peer: &mut Driver<FixedDuplex, TraceRecorder, AllowAll>,
    sent: &mut usize,
) -> Result<(), BoxError> {
    loop {
        let size = peer.available_send_capacity(1).min(MOST_SENT - *sent);
        if size == 0 {
            return Ok(());
        }
        peer.send_data(1, Bytes::from(vec![0; size]), false).await?;
        *sent += size;
    }
}

/// The DATA bytes, up to [`MOST_SENT`], that a peer can send on stream 1 when
/// it has read `wire` from a driver of `role` and gets no more credit.
async fn peer_sends(role: Role, wire: Vec<u8>) -> Result<usize, BoxError> {
    let stream = FixedDuplex::new(wire, false);
    let clock = LabClock::default().shared();
    let recorder = TraceRecorder::default();
    let limits = Limits::default();
    let mut sent = 0;
    let mut peer = match role {
        Role::Server => Driver::client(stream, limits, clock, recorder, AllowAll),
        Role::Client => Driver::server(stream, limits, clock, recorder, AllowAll),
    };
    peer.enable_bounded_streaming();
    if role == Role::Server {
        peer.open_stream(headers("/large-window"), false).await?;
        send_while_credit_lasts(&mut peer, &mut sent).await?;
    }
    while let Some(event) = peer.next_event().await? {
        match event {
            Event::ConnectionEnd(_) => break,
            Event::Head { .. } => peer.send_headers(1, response_headers(), false).await?,
            _ => {}
        }
        send_while_credit_lasts(&mut peer, &mut sent).await?;
    }
    Ok(sent)
}

fn assert_settings_then_window(role: Role) {
    for window in [65_535, 65_536, 0x7fff_ffff] {
        let name = format!("{role:?} with {window}");
        let allowed = (window as usize).min(MOST_SENT);
        let mut config = LabConfig::new(0xd42b).worker_count(1).max_steps(100_000);
        config.auto_advance_time = true;
        let (run, report) =
            run_async_under_lab_with_config(config.clone(), move |_cx| async move {
                receive_with_window(role, window).await
            });
        assert!(report.quiescent, "{name}: {report:?}");
        let (wire, taken) = run.unwrap_or_else(|error| panic!("{name}: {error}"));
        let (preface, wire) = wire.split_at(match role {
            Role::Server => 0,
            Role::Client => CLIENT_PREFACE.len(),
        });
        let frames = wire_frames(wire);
        let (kind, flags, stream_id, settings) = &frames[0];
        assert_eq!(
            (*kind, *flags, *stream_id),
            (0x4, 0, 0),
            "{name}: SETTINGS first"
        );
        let mut opening = preface.len() + 9 + settings.len();
        if window > 65_535 {
            let update = (0x8, 0, 0, (window - 65_535).to_be_bytes().to_vec());
            assert_eq!(frames[1], update, "{name}: the window update second");
            opening += 9 + 4;
        } else {
            assert_ne!(frames[1].0, 0x8, "{name}: nothing to raise");
        }
        assert_eq!(taken, allowed, "{name}: the driver took all DATA");

        // The peer reads the opening frames only: a later update adds credit.
        let mut read = [preface, wire].concat();
        read.truncate(opening);
        read.extend(encoded(&Frame::Settings(SettingsFrame::ack())));
        if role == Role::Client {
            let head = hpack(&headers("/large-window"));
            read.extend(encoded(&Frame::Headers(HeadersFrame::new(
                1, head, true, true,
            ))));
        }
        let (run, report) = run_async_under_lab_with_config(config, move |_cx| async move {
            peer_sends(role, read).await
        });
        assert!(report.quiescent, "{name}: {report:?}");
        let sent = run.unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(sent, allowed, "{name}: what the peer can send at once");
    }
}

#[test]
fn a_server_sends_settings_first_and_the_window_update_next() {
    assert_settings_then_window(Role::Server);
}

#[test]
fn a_client_sends_settings_first_and_the_window_update_next() {
    assert_settings_then_window(Role::Client);
}

#[test]
fn a_window_that_cannot_be_raised_ends_the_connection() {
    for role in [Role::Server, Role::Client] {
        let (run, report) =
            run_async_under_lab_with_config(LabConfig::new(0xd42c), move |_cx| async move {
                let limits = Limits {
                    initial_window_bytes: 0x8000_0000,
                    ..Limits::default()
                };
                let clock = LabClock::default().shared();
                let recorder = TraceRecorder::default();
                let mut driver = match role {
                    Role::Server => {
                        let stream = FixedDuplex::new(server_input([]), false);
                        Driver::server(stream, limits, clock, recorder, AllowAll)
                    }
                    Role::Client => {
                        let stream = FixedDuplex::new(client_input([]), false);
                        Driver::client(stream, limits, clock, recorder, AllowAll)
                    }
                };
                let error = driver.handshake().await.expect_err("window above 31 bits");
                let (stream, recorder, _) = driver.into_parts();
                Ok::<_, BoxError>((error, stream.output, recorder))
            });
        assert!(report.quiescent, "{role:?}: {report:?}");
        let (error, output, recorder) = run.expect("run");
        assert!(
            matches!(
                error,
                DriverError::LocalProtocol {
                    code: ErrorCode::FlowControlError,
                    ..
                }
            ),
            "{role:?}: {error}"
        );
        assert!(
            matches!(&recorder.end, Some(ConnectionEnd::Interrupted { reason })
                if reason.contains("receive window")),
            "{role:?}: {:?}",
            recorder.end
        );
        let preface: &[u8] = match role {
            Role::Server => b"",
            Role::Client => CLIENT_PREFACE,
        };
        assert_eq!(output, preface, "{role:?}: no frame was sent");
    }
}

#[test]
fn continuation_silence_uses_the_cx_timer_and_records_the_reason() {
    let limits = Limits {
        continuation_timeout: Duration::from_millis(5),
        ..Limits::default()
    };
    let input = server_input([Frame::Headers(HeadersFrame::new(
        1,
        Bytes::new(),
        false,
        false,
    ))]);
    let (events, recorder, input_len) = drive_hostile(9, input, limits, true);
    assert!(recorder.received_bytes() <= input_len);
    assert!(recorder.sent_goaway());
    assert!(matches!(
        recorder.end,
        Some(ConnectionEnd::Protocol {
            code: ErrorCode::ProtocolError,
            ref reason,
        }) if reason.contains("CONTINUATION")
    ));
    assert!(events.iter().any(|event| matches!(
        event,
        Event::ConnectionEnd(ConnectionEnd::Protocol { reason, .. })
            if reason.contains("CONTINUATION")
    )));
}

#[test]
fn caller_deadline_covers_zero_and_partial_client_prefaces() {
    for prefix_len in [0, 1, CLIENT_PREFACE.len() - 1] {
        let prefix = CLIENT_PREFACE[..prefix_len].to_vec();
        let mut config = LabConfig::new(0xd100 + prefix_len as u64)
            .worker_count(1)
            .max_steps(100_000);
        config.auto_advance_time = true;
        let (run, report) = run_async_under_lab_with_config(config, move |_cx| async move {
            let stream = FixedDuplex::new(prefix.clone(), true);
            let mut driver = Driver::server(
                stream,
                Limits::default(),
                LabClock::default().shared(),
                TraceRecorder::default(),
                AllowAll,
            );
            let event = driver
                .next_event_before(Some((Duration::from_millis(5), DeadlineKind::Idle)))
                .await?;
            let (_, recorder, _) = driver.into_parts();
            Ok::<_, BoxError>((event, recorder, prefix))
        });
        assert!(report.quiescent, "{report:?}");
        let (event, recorder, prefix) = run.expect("preface deadline run");
        assert_eq!(
            event,
            Some(Event::ConnectionEnd(ConnectionEnd::Deadline(
                DeadlineKind::Idle
            )))
        );
        assert_eq!(
            recorder.end,
            Some(ConnectionEnd::Deadline(DeadlineKind::Idle))
        );
        assert_eq!(
            recorder.incomplete,
            vec![(
                prefix,
                "Idle deadline elapsed in HTTP/2 client preface".to_owned()
            )]
        );
    }
}

#[test]
fn client_preface_write_uses_the_absolute_operation_deadline() {
    let mut config = LabConfig::new(0xc11e).worker_count(1).max_steps(100_000);
    config.auto_advance_time = true;
    let (run, report) = run_async_under_lab_with_config(config, move |_cx| async move {
        let writes = Arc::new(Mutex::new(WriteState {
            pending: true,
            ..WriteState::default()
        }));
        let stream = ControlledDuplex::new(Vec::new(), Arc::clone(&writes));
        let mut driver = Driver::client(
            stream,
            Limits::default(),
            LabClock::default().shared(),
            TraceRecorder::default(),
            AllowAll,
        );
        let event = driver
            .next_event_before(Some((Duration::from_millis(5), DeadlineKind::ResponseHead)))
            .await?;
        assert_terminated(driver.handshake().await);
        assert_eq!(driver.next_event().await?, None);
        let output = writes.lock().expect("write state").output.clone();
        let (_, recorder, _) = driver.into_parts();
        Ok::<_, BoxError>((event, output, recorder))
    });
    assert!(report.quiescent, "{report:?}");
    let (event, output, recorder) = run.expect("client preface deadline run");
    assert_eq!(
        event,
        Some(Event::ConnectionEnd(ConnectionEnd::Deadline(
            DeadlineKind::ResponseHead
        )))
    );
    assert_eq!(output, Vec::<u8>::new());
    assert_eq!(recorder.preface_attempts, vec![CLIENT_PREFACE.to_vec()]);
    assert_eq!(
        recorder.preface_partial,
        vec![(
            Vec::new(),
            format!(
                "ResponseHead deadline elapsed after 0/{} client preface bytes",
                CLIENT_PREFACE.len()
            )
        )]
    );
    assert_eq!(recorder.prefaces_sent, Vec::<Vec<u8>>::new());
    assert_eq!(
        recorder.end,
        Some(ConnectionEnd::Deadline(DeadlineKind::ResponseHead))
    );
}

fn partial_client_preface_run(
    cut: usize,
    error_kind: io::ErrorKind,
) -> (DriverError, Vec<Event>, TraceRecorder, Vec<u8>) {
    let mut config = LabConfig::new(0xc200 + cut as u64)
        .worker_count(1)
        .max_steps(100_000);
    config.auto_advance_time = true;
    let (run, report) = run_async_under_lab_with_config(config, move |_cx| async move {
        let writes = Arc::new(Mutex::new(WriteState {
            fail_after: Some(cut),
            error_kind,
            ..WriteState::default()
        }));
        let stream = ControlledDuplex::new(Vec::new(), Arc::clone(&writes));
        let mut driver = Driver::client(
            stream,
            Limits::default(),
            LabClock::default().shared(),
            TraceRecorder::default(),
            AllowAll,
        );
        let error = driver
            .handshake()
            .await
            .expect_err("injected client preface failure");
        assert_terminated(driver.handshake().await);
        assert_terminated(driver.open_stream(headers("/duplicate"), true).await);
        let mut events = Vec::new();
        while let Some(event) = driver.next_event().await? {
            events.push(event);
        }
        let output = writes.lock().expect("write state").output.clone();
        let (_, recorder, _) = driver.into_parts();
        Ok::<_, BoxError>((error, events, recorder, output))
    });
    assert!(report.quiescent, "{report:?}");
    run.expect("partial client preface run")
}

#[test]
fn every_partial_client_preface_write_is_truthful_terminal_and_not_retried() {
    for error_kind in [io::ErrorKind::BrokenPipe, io::ErrorKind::Interrupted] {
        for cut in 1..CLIENT_PREFACE.len() {
            let (error, events, recorder, output) = partial_client_preface_run(cut, error_kind);
            assert_eq!(output, CLIENT_PREFACE[..cut]);
            assert!(matches!(
                error,
                DriverError::Write {
                    written,
                    attempted,
                    ref source,
                } if written == cut
                    && attempted == CLIENT_PREFACE.len()
                    && source.kind() == error_kind
            ));
            assert_eq!(recorder.preface_attempts, vec![CLIENT_PREFACE.to_vec()]);
            assert_eq!(recorder.preface_partial.len(), 1);
            assert_eq!(recorder.preface_partial[0].0, CLIENT_PREFACE[..cut]);
            assert_eq!(recorder.prefaces_sent, Vec::<Vec<u8>>::new());
            let expected_end = if error_kind == io::ErrorKind::Interrupted {
                ConnectionEnd::Cancelled
            } else {
                ConnectionEnd::Interrupted {
                    reason: format!(
                        "HTTP/2 write failed after {cut}/{} bytes: injected HTTP/2 write failure",
                        CLIENT_PREFACE.len()
                    ),
                }
            };
            assert_eq!(recorder.end, Some(expected_end.clone()));
            assert_eq!(
                events
                    .iter()
                    .filter(|event| matches!(event, Event::ConnectionEnd(_)))
                    .count(),
                1
            );
            assert!(events.iter().any(
                |event| matches!(event, Event::ConnectionEnd(actual) if actual == &expected_end)
            ));
        }
    }
}

#[test]
fn caller_deadline_is_absolute_across_window_update_trickle() {
    let mut config = LabConfig::new(0xd1a5).worker_count(1).max_steps(100_000);
    config.auto_advance_time = true;
    let (run, report) = run_async_under_lab_with_config(config, move |cx| async move {
        let (mut peer, driver_io) = VirtualTcpStream::pair(
            CLIENT_ADDR.parse().expect("client address"),
            SERVER_ADDR.parse().expect("server address"),
        );
        let preface = CLIENT_PREFACE.to_vec();
        let settings = encoded(&Frame::Settings(SettingsFrame::new(Vec::new())));
        let update = encoded(&Frame::WindowUpdate(WindowUpdateFrame::new(0, 1)));
        let mut peer_task = cx
            .spawn(move |peer_cx| async move {
                if peer.write_all(&preface).await.is_err()
                    || peer.write_all(&settings).await.is_err()
                {
                    return;
                }
                for _ in 0..16 {
                    sleep(peer_cx.now(), Duration::from_millis(2)).await;
                    if peer.write_all(&update).await.is_err() {
                        break;
                    }
                }
            })
            .expect("spawn window-update peer");

        let mut driver = Driver::server(
            driver_io,
            Limits::default(),
            LabClock::default().shared(),
            TraceRecorder::default(),
            AllowAll,
        );
        let event = driver
            .next_event_before(Some((Duration::from_millis(5), DeadlineKind::ResponseHead)))
            .await?;
        let (_, recorder, _) = driver.into_parts();
        let _ = peer_task.join(&cx).await;
        Ok::<_, BoxError>((event, recorder))
    });
    assert!(report.quiescent, "{report:?}");
    let (event, recorder) = run.expect("window-update deadline run");
    assert_eq!(
        event,
        Some(Event::ConnectionEnd(ConnectionEnd::Deadline(
            DeadlineKind::ResponseHead
        )))
    );
    assert_eq!(
        recorder.end,
        Some(ConnectionEnd::Deadline(DeadlineKind::ResponseHead))
    );
    assert!(
        recorder
            .frames
            .iter()
            .any(|frame| { frame.direction == Direction::Received && frame.frame_type == 0x8 })
    );
}

#[test]
fn reset_mid_body_interrupts_only_that_stream() {
    let frames = vec![
        Frame::Headers(HeadersFrame::new(1, hpack(&headers("/reset")), false, true)),
        Frame::Headers(HeadersFrame::new(
            3,
            hpack(&headers("/finish")),
            false,
            true,
        )),
        Frame::Data(DataFrame::new(1, Bytes::from_static(b"partial"), false)),
        Frame::Data(DataFrame::new(3, Bytes::from_static(b"whole"), false)),
        Frame::RstStream(RstStreamFrame::new(1, ErrorCode::Cancel)),
        Frame::Data(DataFrame::new(3, Bytes::from_static(b"done"), true)),
    ];
    let input = server_input(frames);
    let (events, recorder, _) = drive_hostile(11, input, Limits::default(), false);
    assert!(events.iter().any(|event| matches!(
        event,
        Event::End {
            stream_id: 1,
            outcome: StreamEnd::Interrupted {
                code: Some(ErrorCode::Cancel),
                ..
            }
        }
    )));
    assert!(events.iter().any(|event| matches!(
        event,
        Event::End {
            stream_id: 3,
            outcome: StreamEnd::Complete
        }
    )));
    assert_eq!(recorder.end, Some(ConnectionEnd::Clean));
}

fn malformed_sequence(request_side: bool) -> Vec<Frame> {
    let mut encoder = HpackEncoder::new();
    let initial_one = if request_side {
        headers("/malformed")
    } else {
        response_headers()
    };
    let initial_three = if request_side {
        headers("/sibling")
    } else {
        response_headers()
    };
    let mut indexed_malformed = if request_side {
        headers("/indexed-malformed")
    } else {
        response_headers()
    };
    indexed_malformed.push(Header::new("x-malformed", "line\rbreak"));
    let mut later = if request_side {
        headers("/later")
    } else {
        response_headers()
    };
    later.push(Header::new("x-hpack-sync", "survives-rejected-block"));
    let malformed = vec![
        Header::new("x-hpack-sync", "survives-rejected-block"),
        Header::new("x-malformed", "line\rbreak"),
    ];

    vec![
        Frame::Headers(HeadersFrame::new(
            1,
            hpack_with(&mut encoder, &initial_one),
            false,
            true,
        )),
        Frame::Headers(HeadersFrame::new(
            3,
            hpack_with(&mut encoder, &initial_three),
            false,
            true,
        )),
        Frame::Headers(HeadersFrame::new(
            1,
            hpack_with(&mut encoder, &malformed),
            true,
            true,
        )),
        Frame::Data(DataFrame::new(3, Bytes::from_static(b"done"), true)),
        Frame::Headers(HeadersFrame::new(
            5,
            hpack_with(&mut encoder, &indexed_malformed),
            true,
            true,
        )),
        Frame::Headers(HeadersFrame::new(
            7,
            hpack_with(&mut encoder, &later),
            true,
            true,
        )),
    ]
}

fn assert_isolated_malformed_events(events: &[Event], recorder: &TraceRecorder) {
    for stream_id in [1, 5] {
        assert!(events.iter().any(|event| matches!(
            event,
            Event::End {
                stream_id: actual,
                outcome: StreamEnd::Interrupted {
                    code: Some(ErrorCode::ProtocolError),
                    ..
                }
            } if *actual == stream_id
        )));
    }
    for stream_id in [3, 7] {
        assert!(events.iter().any(|event| matches!(
            event,
            Event::End {
                stream_id: actual,
                outcome: StreamEnd::Complete,
            } if *actual == stream_id
        )));
    }
    assert!(events.iter().any(|event| matches!(
        event,
        Event::Head {
            stream_id: 7,
            headers,
            ..
        } if headers.iter().any(|header| {
            header.name == "x-hpack-sync" && header.value == "survives-rejected-block"
        })
    )));
    assert!(!recorder.sent_goaway(), "malformed field killed connection");
    assert_eq!(recorder.end, Some(ConnectionEnd::Clean));
}

#[test]
fn malformed_field_blocks_are_stream_isolated_in_both_roles() {
    let server_frames = malformed_sequence(true);
    let (server_events, server_recorder, _) = drive_hostile(
        0x5150,
        server_input(server_frames),
        Limits::default(),
        false,
    );
    assert_isolated_malformed_events(&server_events, &server_recorder);

    let client_frames = malformed_sequence(false);
    let mut config = LabConfig::new(0x5151).worker_count(1).max_steps(100_000);
    config.auto_advance_time = true;
    let (run, report) = run_async_under_lab_with_config(config, move |_cx| async move {
        let stream = FixedDuplex::new(client_input(client_frames), false);
        let mut driver = Driver::client(
            stream,
            Limits::default(),
            LabClock::default().shared(),
            TraceRecorder::default(),
            AllowAll,
        );
        driver.handshake().await?;
        for path in ["/one", "/three", "/five", "/seven"] {
            driver.open_stream(headers(path), true).await?;
        }
        let mut events = Vec::new();
        while let Some(event) = driver.next_event().await? {
            events.push(event);
        }
        let (_, recorder, _) = driver.into_parts();
        Ok::<_, BoxError>((events, recorder))
    });
    assert!(report.quiescent, "{report:?}");
    let (client_events, client_recorder) = run.expect("client malformed-isolation run");
    assert_isolated_malformed_events(&client_events, &client_recorder);
}

fn assert_terminated<T>(result: Result<T, DriverError>) {
    assert!(
        matches!(result, Err(DriverError::Terminated { .. })),
        "post-terminal operation was not rejected: {:?}",
        result.err()
    );
}

#[test]
fn failed_handshake_rejects_every_mutating_stream_operation() {
    let mut malformed_settings = wire_header(6, 0x4, 0x1, 0);
    malformed_settings.extend_from_slice(&[0; 6]);
    for (name, input) in [
        ("eof", Vec::new()),
        ("malformed-settings", malformed_settings),
    ] {
        let mut config = LabConfig::new(0x7100 + input.len() as u64)
            .worker_count(1)
            .max_steps(100_000);
        config.auto_advance_time = true;
        let (run, report) = run_async_under_lab_with_config(config, move |_cx| async move {
            let stream = FixedDuplex::new(input, false);
            let mut driver = Driver::client(
                stream,
                Limits::default(),
                LabClock::default().shared(),
                TraceRecorder::default(),
                AllowAll,
            );
            assert_terminated(driver.handshake().await);
            let attempts = driver.recorder().attempts.len();
            assert_terminated(driver.open_stream(headers("/orphan"), true).await);
            assert_terminated(driver.send_headers(1, response_headers(), false).await);
            assert_terminated(
                driver
                    .send_data(1, Bytes::from_static(b"orphan"), true)
                    .await,
            );
            assert_terminated(
                driver
                    .send_trailers(1, vec![Header::new("x-end", "1")])
                    .await,
            );
            assert_terminated(driver.reset_stream(1, ErrorCode::Cancel).await);
            assert_eq!(driver.active_streams(), 0);
            assert_eq!(driver.recorder().attempts.len(), attempts);

            let mut terminal = Vec::new();
            while let Some(event) = driver.next_event().await? {
                terminal.push(event);
            }
            let (stream, recorder, _) = driver.into_parts();
            Ok::<_, BoxError>((terminal, stream.output, recorder))
        });
        assert!(report.quiescent, "{name}: {report:?}");
        let (events, _output, recorder) = run.expect("failed-handshake run");
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event, Event::ConnectionEnd(_)))
                .count(),
            1,
            "{name}: terminal event must be unique"
        );
        assert!(recorder.end.is_some(), "{name}: terminal evidence missing");
    }
}

async fn assert_inbound_failure_is_terminal(
    driver: &mut Driver<FixedDuplex, FailingRecorder, AllowAll>,
) -> Result<Vec<Event>, DriverError> {
    assert_terminated(driver.handshake().await);
    assert_terminated(driver.open_stream(headers("/late"), true).await);
    assert_terminated(driver.send_headers(1, response_headers(), false).await);
    assert_terminated(driver.send_data(1, Bytes::from_static(b"late"), true).await);
    assert_terminated(
        driver
            .send_trailers(1, vec![Header::new("x-late", "1")])
            .await,
    );
    assert_terminated(driver.reset_stream(1, ErrorCode::Cancel).await);

    let mut events = Vec::new();
    while let Some(event) = driver.next_event().await? {
        events.push(event);
    }
    Ok(events)
}

fn server_inbound_record_failure(
    seed: u64,
    input: Vec<u8>,
    point: RecorderFailPoint,
) -> (DriverError, Vec<Event>, TraceRecorder, usize) {
    let mut config = LabConfig::new(seed).worker_count(1).max_steps(100_000);
    config.auto_advance_time = true;
    let (run, report) = run_async_under_lab_with_config(config, move |_cx| async move {
        let recorder = FailingRecorder {
            inner: TraceRecorder::default(),
            armed: Arc::new(AtomicBool::new(true)),
            point,
            failed: false,
        };
        let stream = FixedDuplex::new(input, false);
        let mut driver = Driver::server(
            stream,
            Limits::default(),
            LabClock::default().shared(),
            recorder,
            AllowAll,
        );
        let error = driver
            .next_event()
            .await
            .expect_err("injected inbound recorder failure");
        let events = assert_inbound_failure_is_terminal(&mut driver).await?;
        let (stream, recorder, _) = driver.into_parts();
        Ok::<_, BoxError>((error, events, recorder.inner, stream.position))
    });
    assert!(report.quiescent, "{report:?}");
    run.expect("server inbound recorder failure")
}

fn client_inbound_record_failure(
    seed: u64,
    input: Vec<u8>,
    point: RecorderFailPoint,
    streams: usize,
) -> (DriverError, Vec<Event>, TraceRecorder, usize) {
    let mut config = LabConfig::new(seed).worker_count(1).max_steps(100_000);
    config.auto_advance_time = true;
    let (run, report) = run_async_under_lab_with_config(config, move |_cx| async move {
        let recorder = FailingRecorder {
            inner: TraceRecorder::default(),
            armed: Arc::new(AtomicBool::new(true)),
            point,
            failed: false,
        };
        let stream = FixedDuplex::new(input, false);
        let mut driver = Driver::client(
            stream,
            Limits::default(),
            LabClock::default().shared(),
            recorder,
            AllowAll,
        );
        let error = if let Err(error) = driver.handshake().await {
            error
        } else {
            for sequence in 0..streams {
                driver
                    .open_stream(headers(format!("/{sequence}")), true)
                    .await?;
            }
            driver
                .next_event()
                .await
                .expect_err("injected inbound recorder failure")
        };
        let events = assert_inbound_failure_is_terminal(&mut driver).await?;
        let (stream, recorder, _) = driver.into_parts();
        Ok::<_, BoxError>((error, events, recorder.inner, stream.position))
    });
    assert!(report.quiescent, "{report:?}");
    run.expect("client inbound recorder failure")
}

fn assert_record_failure_terminal(error: &DriverError, events: &[Event], recorder: &TraceRecorder) {
    assert!(matches!(error, DriverError::Record(_)));
    assert!(matches!(
        recorder.end,
        Some(ConnectionEnd::Interrupted { ref reason })
            if reason.contains("inbound") && reason.contains("evidence recording failed")
    ));
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::ConnectionEnd(_)))
            .count(),
        1
    );
    assert!(!events.iter().any(|event| matches!(
        event,
        Event::Head { .. } | Event::BodyChunk { .. } | Event::Trailers { .. }
    )));
}

#[test]
fn inbound_preface_and_settings_recorder_failures_are_terminal_in_both_roles() {
    let settings = encoded(&Frame::Settings(SettingsFrame::new(Vec::new())));
    let ping = encoded(&Frame::Ping(PingFrame::new([9; 8])));

    let mut preface_input = CLIENT_PREFACE.to_vec();
    preface_input.extend_from_slice(&settings);
    let (error, events, recorder, consumed) =
        server_inbound_record_failure(0xe100, preface_input, RecorderFailPoint::ClientPreface);
    assert_record_failure_terminal(&error, &events, &recorder);
    assert_eq!(consumed, CLIENT_PREFACE.len());
    assert_eq!(recorder.prefaces, Vec::<Vec<u8>>::new());

    let mut server_settings_input = CLIENT_PREFACE.to_vec();
    server_settings_input.extend_from_slice(&settings);
    server_settings_input.extend_from_slice(&ping);
    let (error, events, recorder, consumed) = server_inbound_record_failure(
        0xe101,
        server_settings_input,
        RecorderFailPoint::ReceivedFrame(0x4),
    );
    assert_record_failure_terminal(&error, &events, &recorder);
    assert_eq!(consumed, CLIENT_PREFACE.len() + settings.len());
    assert!(
        recorder
            .frames
            .iter()
            .all(|frame| { frame.direction != Direction::Received || frame.frame_type != 0x4 })
    );

    let mut client_settings_input = settings.clone();
    client_settings_input.extend_from_slice(&ping);
    let (error, events, recorder, consumed) = client_inbound_record_failure(
        0xe102,
        client_settings_input,
        RecorderFailPoint::ReceivedFrame(0x4),
        0,
    );
    assert_record_failure_terminal(&error, &events, &recorder);
    assert_eq!(consumed, settings.len());
    assert!(
        recorder
            .frames
            .iter()
            .all(|frame| { frame.direction != Direction::Received || frame.frame_type != 0x4 })
    );
}

#[test]
fn inbound_header_and_incomplete_recorder_failures_never_retry_stale_state() {
    let settings = encoded(&Frame::Settings(SettingsFrame::new(Vec::new())));

    let mut request_encoder = HpackEncoder::new();
    let mut request_one = headers("/one");
    request_one.push(Header::new("x-dynamic", "indexed-later"));
    let mut request_three = headers("/three");
    request_three.push(Header::new("x-dynamic", "indexed-later"));
    let request_one = encoded(&Frame::Headers(HeadersFrame::new(
        1,
        hpack_with(&mut request_encoder, &request_one),
        true,
        true,
    )));
    let request_three = encoded(&Frame::Headers(HeadersFrame::new(
        3,
        hpack_with(&mut request_encoder, &request_three),
        true,
        true,
    )));
    let mut server_headers_input = CLIENT_PREFACE.to_vec();
    server_headers_input.extend_from_slice(&settings);
    server_headers_input.extend_from_slice(&request_one);
    server_headers_input.extend_from_slice(&request_three);
    let (error, events, recorder, consumed) = server_inbound_record_failure(
        0xe200,
        server_headers_input,
        RecorderFailPoint::ReceivedFrame(0x1),
    );
    assert_record_failure_terminal(&error, &events, &recorder);
    assert_eq!(
        consumed,
        CLIENT_PREFACE.len() + settings.len() + request_one.len()
    );
    assert!(
        recorder
            .frames
            .iter()
            .all(|frame| { frame.direction != Direction::Received || frame.frame_type != 0x1 })
    );

    let mut response_encoder = HpackEncoder::new();
    let mut response_one = response_headers();
    response_one.push(Header::new("x-dynamic", "indexed-later"));
    let mut response_three = response_headers();
    response_three.push(Header::new("x-dynamic", "indexed-later"));
    let response_one = encoded(&Frame::Headers(HeadersFrame::new(
        1,
        hpack_with(&mut response_encoder, &response_one),
        true,
        true,
    )));
    let response_three = encoded(&Frame::Headers(HeadersFrame::new(
        3,
        hpack_with(&mut response_encoder, &response_three),
        true,
        true,
    )));
    let mut client_headers_input = settings.clone();
    client_headers_input.extend_from_slice(&response_one);
    client_headers_input.extend_from_slice(&response_three);
    let (error, events, recorder, consumed) = client_inbound_record_failure(
        0xe201,
        client_headers_input,
        RecorderFailPoint::ReceivedFrame(0x1),
        2,
    );
    assert_record_failure_terminal(&error, &events, &recorder);
    assert_eq!(consumed, settings.len() + response_one.len());
    assert!(
        recorder
            .frames
            .iter()
            .all(|frame| { frame.direction != Direction::Received || frame.frame_type != 0x1 })
    );

    let mut partial = wire_header(5, 0x0, 0, 1);
    partial.extend_from_slice(b"xy");
    let mut server_incomplete_input = CLIENT_PREFACE.to_vec();
    server_incomplete_input.extend_from_slice(&settings);
    server_incomplete_input.extend_from_slice(&partial);
    let server_incomplete_len = server_incomplete_input.len();
    let (error, events, recorder, consumed) = server_inbound_record_failure(
        0xe202,
        server_incomplete_input,
        RecorderFailPoint::Incomplete,
    );
    assert_record_failure_terminal(&error, &events, &recorder);
    assert_eq!(consumed, server_incomplete_len);
    assert_eq!(recorder.incomplete, Vec::<(Vec<u8>, String)>::new());

    let mut client_incomplete_input = settings.clone();
    client_incomplete_input.extend_from_slice(&partial);
    let client_incomplete_len = client_incomplete_input.len();
    let (error, events, recorder, consumed) = client_inbound_record_failure(
        0xe203,
        client_incomplete_input,
        RecorderFailPoint::Incomplete,
        1,
    );
    assert_record_failure_terminal(&error, &events, &recorder);
    assert_eq!(consumed, client_incomplete_len);
    assert_eq!(recorder.incomplete, Vec::<(Vec<u8>, String)>::new());
}

fn partial_data_write_run(
    cut: usize,
    error_kind: io::ErrorKind,
) -> (DriverError, Vec<Event>, TraceRecorder, usize, usize) {
    let mut config = LabConfig::new(0xb000 + cut as u64)
        .worker_count(1)
        .max_steps(100_000);
    config.auto_advance_time = true;
    let (run, report) = run_async_under_lab_with_config(config, move |_cx| async move {
        let writes = Arc::new(Mutex::new(WriteState::default()));
        let stream = ControlledDuplex::new(client_input([]), Arc::clone(&writes));
        let mut driver = Driver::client(
            stream,
            Limits::default(),
            LabClock::default().shared(),
            TraceRecorder::default(),
            AllowAll,
        );
        driver.handshake().await?;
        let stream_id = driver.open_stream(headers("/partial"), false).await?;
        let baseline = writes.lock().expect("write state").output.len();
        {
            let mut state = writes.lock().expect("write state");
            state.fail_after = Some(baseline + cut);
            state.error_kind = error_kind;
        }
        let error = driver
            .send_data(stream_id, Bytes::from_static(b"partial-body"), true)
            .await
            .expect_err("injected data-frame failure");
        assert_terminated(
            driver
                .send_data(stream_id, Bytes::from_static(b"late"), true)
                .await,
        );
        let mut events = Vec::new();
        while let Some(event) = driver.next_event().await? {
            events.push(event);
        }
        let recorder = driver.recorder().clone();
        let output_len = writes.lock().expect("write state").output.len();
        Ok::<_, BoxError>((error, events, recorder, baseline, output_len))
    });
    assert!(report.quiescent, "{report:?}");
    run.expect("partial DATA write run")
}

#[test]
fn every_partial_data_write_records_only_the_confirmed_prefix_and_terminalizes() {
    let attempted = raw::FRAME_HEADER_LEN + b"partial-body".len();
    for cut in 1..attempted {
        let (error, events, recorder, baseline, output_len) =
            partial_data_write_run(cut, io::ErrorKind::BrokenPipe);
        assert_eq!(output_len, baseline + cut);
        assert!(matches!(
            error,
            DriverError::Write {
                written,
                attempted: actual,
                ..
            } if written == cut && actual == attempted
        ));
        let (partial, written, reason) = recorder.partial.last().expect("partial evidence");
        assert_eq!(*written, cut);
        assert_eq!(partial.frame_type, 0x0);
        assert!(reason.contains("injected HTTP/2 write failure"));
        assert!(
            !recorder.frames.iter().any(|frame| {
                frame.direction == Direction::Sent && frame.bytes == partial.bytes
            })
        );
        assert!(matches!(
            recorder.end,
            Some(ConnectionEnd::Interrupted { ref reason })
                if reason.contains(&format!("after {cut}/{attempted} bytes"))
        ));
        assert!(events.iter().any(|event| matches!(
            event,
            Event::End {
                outcome: StreamEnd::Interrupted { .. },
                ..
            }
        )));
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event, Event::ConnectionEnd(_)))
                .count(),
            1
        );
    }
}

#[test]
fn interrupted_partial_write_is_cancellation_with_truthful_evidence() {
    let attempted = raw::FRAME_HEADER_LEN + b"partial-body".len();
    let cut = attempted / 2;
    let (error, events, recorder, baseline, output_len) =
        partial_data_write_run(cut, io::ErrorKind::Interrupted);
    assert_eq!(output_len, baseline + cut);
    assert!(matches!(
        error,
        DriverError::Write {
            written,
            attempted: actual,
            ref source,
        } if written == cut
            && actual == attempted
            && source.kind() == io::ErrorKind::Interrupted
    ));
    assert_eq!(recorder.end, Some(ConnectionEnd::Cancelled));
    assert!(
        events
            .iter()
            .any(|event| matches!(event, Event::ConnectionEnd(ConnectionEnd::Cancelled)))
    );
}

#[test]
fn broken_pipe_during_goaway_preserves_protocol_terminal_reason() {
    let mut invalid_preface = CLIENT_PREFACE.to_vec();
    invalid_preface[0] ^= 0x20;
    let mut config = LabConfig::new(0x60a7).worker_count(1).max_steps(100_000);
    config.auto_advance_time = true;
    let (run, report) = run_async_under_lab_with_config(config, move |_cx| async move {
        let writes = Arc::new(Mutex::new(WriteState {
            output: Vec::new(),
            fail_after: Some(5),
            error_kind: io::ErrorKind::BrokenPipe,
            pending: false,
        }));
        let stream = ControlledDuplex::new(invalid_preface, Arc::clone(&writes));
        let mut driver = Driver::server(
            stream,
            Limits::default(),
            LabClock::default().shared(),
            TraceRecorder::default(),
            AllowAll,
        );
        let error = driver
            .next_event()
            .await
            .expect_err("partial GOAWAY must report transport failure");
        let terminal = driver.next_event().await?;
        let recorder = driver.recorder().clone();
        Ok::<_, BoxError>((error, terminal, recorder))
    });
    assert!(report.quiescent, "{report:?}");
    let (error, terminal, recorder) = run.expect("partial GOAWAY run");
    assert!(matches!(
        error,
        DriverError::Write {
            written: 5,
            ref source,
            ..
        } if source.kind() == io::ErrorKind::BrokenPipe
    ));
    assert!(matches!(
        recorder.end,
        Some(ConnectionEnd::Protocol {
            code: ErrorCode::ProtocolError,
            ref reason,
        }) if reason == "invalid HTTP/2 client preface"
    ));
    assert!(matches!(
        terminal,
        Some(Event::ConnectionEnd(ConnectionEnd::Protocol {
            code: ErrorCode::ProtocolError,
            ..
        }))
    ));
    assert_eq!(
        recorder
            .partial
            .last()
            .expect("partial GOAWAY")
            .0
            .frame_type,
        0x7
    );
    assert!(!recorder.sent_goaway());
}

#[test]
fn recorder_failure_never_sends_unattempted_bytes_or_hides_terminal_state() {
    for point in [RecorderFailPoint::Attempt, RecorderFailPoint::Complete] {
        let mut config = LabConfig::new(match point {
            RecorderFailPoint::Attempt => 0xec01,
            RecorderFailPoint::Complete => 0xec02,
            _ => unreachable!("loop contains only outbound fail points"),
        })
        .worker_count(1)
        .max_steps(100_000);
        config.auto_advance_time = true;
        let (run, report) = run_async_under_lab_with_config(config, move |_cx| async move {
            let writes = Arc::new(Mutex::new(WriteState::default()));
            let armed = Arc::new(AtomicBool::new(false));
            let recorder = FailingRecorder {
                inner: TraceRecorder::default(),
                armed: Arc::clone(&armed),
                point,
                failed: false,
            };
            let stream = ControlledDuplex::new(client_input([]), Arc::clone(&writes));
            let mut driver = Driver::client(
                stream,
                Limits::default(),
                LabClock::default().shared(),
                recorder,
                AllowAll,
            );
            driver.handshake().await?;
            let stream_id = driver.open_stream(headers("/recording"), false).await?;
            let baseline = writes.lock().expect("write state").output.len();
            armed.store(true, Ordering::SeqCst);
            let error = driver
                .send_data(stream_id, Bytes::from_static(b"evidence"), true)
                .await
                .expect_err("recorder failure");
            let mut events = Vec::new();
            while let Some(event) = driver.next_event().await? {
                events.push(event);
            }
            let output_len = writes.lock().expect("write state").output.len();
            let (_, recorder, _) = driver.into_parts();
            Ok::<_, BoxError>((error, events, output_len - baseline, recorder.inner))
        });
        assert!(report.quiescent, "{report:?}");
        let (error, events, written, recorder) = run.expect("recorder failure run");
        assert!(matches!(error, DriverError::Record(_)));
        match point {
            RecorderFailPoint::Attempt => assert_eq!(written, 0),
            RecorderFailPoint::Complete => {
                assert_eq!(written, raw::FRAME_HEADER_LEN + b"evidence".len());
            }
            _ => unreachable!("loop contains only outbound fail points"),
        }
        assert!(recorder.end.is_some(), "terminal evidence was skipped");
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event, Event::ConnectionEnd(_)))
                .count(),
            1
        );
    }
}

fn wire_header(payload_len: usize, frame_type: u8, flags: u8, stream_id: u32) -> Vec<u8> {
    let length = u32::try_from(payload_len)
        .expect("test frame length fits in u32")
        .to_be_bytes();
    let stream = (stream_id & 0x7fff_ffff).to_be_bytes();
    vec![
        length[1], length[2], length[3], frame_type, flags, stream[0], stream[1], stream[2],
        stream[3],
    ]
}

#[test]
fn raw_reader_keeps_unknown_boundaries_and_terminal_tail_exact() {
    let mut unknown = wire_header(1, 0xfe, 0, 0);
    unknown.push(0xaa);
    let mut data = wire_header(1, 0x0, 0x1, 1);
    data.push(0xbb);
    let mut coalesced = unknown.clone();
    coalesced.extend_from_slice(&data);

    let mut reader = FrameReader::new(16 * 1024);
    reader.push(&coalesced).expect("bounded input");
    let DecodeStatus::Frame(first) = reader.decode().expect("unknown extension") else {
        panic!("unknown extension did not produce one frame");
    };
    assert!(matches!(first.frame, Frame::Unknown { .. }));
    assert_eq!(first.raw.bytes(), unknown);
    let DecodeStatus::Frame(second) = reader.decode().expect("following DATA") else {
        panic!("following DATA did not produce one frame");
    };
    assert!(matches!(second.frame, Frame::Data(_)));
    assert_eq!(second.raw.bytes(), data);

    let mut malformed = wire_header(1, 0x4, 0, 0);
    malformed.push(0xaa);
    malformed.extend_from_slice(&data);
    let mut reader = FrameReader::new(16 * 1024);
    reader.push(&malformed).expect("bounded malformed input");
    let error = reader.decode().expect_err("malformed SETTINGS");
    assert_eq!(error.bytes, malformed);

    let oversized = wire_header(16 * 1024 + 1, 0, 0, 1);
    let mut reader = FrameReader::new(16 * 1024);
    reader.push(&oversized).expect("nine-byte declaration");
    let error = reader.decode().expect_err("oversized declaration");
    assert_eq!(error.bytes, oversized);
}

proptest! {
    #[test]
    fn arbitrary_frame_bytes_never_panic_or_exceed_the_partial_frame_cap(
        bytes in prop::collection::vec(any::<u8>(), 0..(raw::MAX_PARTIAL_FRAME * 2))
    ) {
        let mut reader = FrameReader::new(16 * 1024);
        let _ = reader.push(&bytes);
        prop_assert!(reader.buffered_len() <= reader.buffer_limit());
        for _ in 0..2048 {
            match reader.decode() {
                Ok(DecodeStatus::Frame(frame)) => {
                    prop_assert!(frame.raw.bytes().len() <= reader.buffer_limit());
                }
                Ok(DecodeStatus::NeedMore(_)) => break,
                Err(error) => {
                    prop_assert!(error.bytes.len() <= reader.buffer_limit());
                    break;
                }
            }
        }
        prop_assert!(reader.buffered_len() <= reader.buffer_limit());
    }
}
