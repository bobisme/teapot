//! M6 throwaway spike: drive asupersync 0.6.2's sans-I/O HTTP/2 connection
//! over streams supplied by teapot. No listener or client in asupersync owns
//! the transport in this crate.

use std::error::Error;
use std::fmt::Write as _;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use asupersync::bytes::{Bytes, BytesMut};
use asupersync::codec::Decoder;
use asupersync::http::h2::connection::{CLIENT_PREFACE, ReceivedFrame, RstStreamRateLimit};
use asupersync::http::h2::frame::{ContinuationFrame, HeadersFrame, RstStreamFrame};
use asupersync::http::h2::{Connection, ErrorCode, Frame, FrameCodec, Header, Settings};
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use asupersync::lab::{LabConfig, LabRunReport, run_async_under_lab_with_config};
use asupersync::net::tcp::VirtualTcpStream;
use asupersync::net::{TcpListener, TcpStream};
use asupersync::runtime::RuntimeBuilder;
use asupersync::tls::{TlsAcceptor, TlsConnector};
use asupersync::types::Time;
use rustls::crypto::{CryptoProvider, ring};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use teapot_spike_s1::ca::SpikeCa;

pub type BoxError = Box<dyn Error + Send + Sync>;

const HOST: &str = "h2.test";
const CLIENT_ADDR: &str = "10.42.0.1:40000";
const SERVER_ADDR: &str = "10.42.0.2:443";
const FRAME_HEADER: usize = 9;
const INPUT_FRAME_PAYLOAD_LIMIT: usize = 256 * 1024;
static RESPONSE_BODY: [u8; 1024] = [b'x'; 1024];

/// One exact HTTP/2 frame as observed before `Connection::process_frame`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawFrame {
    pub direction: &'static str,
    pub frame_type: u8,
    pub flags: u8,
    pub stream_id: u32,
    pub payload_len: usize,
    pub bytes: Vec<u8>,
}

impl RawFrame {
    fn from_bytes(direction: &'static str, bytes: Vec<u8>) -> Self {
        let payload_len =
            (usize::from(bytes[0]) << 16) | (usize::from(bytes[1]) << 8) | usize::from(bytes[2]);
        let stream_id = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]) & 0x7fff_ffff;
        Self {
            direction,
            frame_type: bytes[3],
            flags: bytes[4],
            stream_id,
            payload_len,
            bytes,
        }
    }

    pub fn payload_hex(&self) -> String {
        let mut out = String::new();
        for byte in &self.bytes[FRAME_HEADER..] {
            let _ = write!(out, "{byte:02x}");
        }
        out
    }
}

/// A rejected or truncated frame still carries every byte read from the peer.
/// The production flow recorder can persist `bytes` before closing the
/// connection, so malformed input is not the one class of wire evidence lost.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameReadError {
    pub direction: &'static str,
    pub bytes: Vec<u8>,
    pub reason: String,
}

impl std::fmt::Display for FrameReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} after {} captured bytes: {}",
            self.direction,
            self.bytes.len(),
            self.reason
        )
    }
}

impl Error for FrameReadError {}

/// Evidence emitted by one supplied-stream run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Trace {
    pub raw_frames: Vec<RawFrame>,
    pub received_header_orders: Vec<(u32, Vec<String>)>,
    pub response_streams: Vec<u32>,
    pub batch_frames: usize,
    pub batch_bytes: usize,
    pub batch_poll_writes: usize,
}

#[derive(Default)]
struct TapStats {
    poll_writes: AtomicUsize,
    bytes_written: AtomicUsize,
}

/// Count outer-stream writes. Wrapping the completed rustls stream proves
/// whether the release buffer reaches `TlsStream::poll_write` in one call.
struct Tap<S> {
    inner: S,
    stats: Arc<TapStats>,
}

impl<S> Tap<S> {
    fn new(inner: S) -> (Self, Arc<TapStats>) {
        let stats = Arc::new(TapStats::default());
        (
            Self {
                inner,
                stats: Arc::clone(&stats),
            },
            stats,
        )
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Tap<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tap<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.stats.poll_writes.fetch_add(1, Ordering::Relaxed);
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                this.stats.bytes_written.fetch_add(n, Ordering::Relaxed);
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

struct Reader {
    buffer: BytesMut,
    codec: FrameCodec,
    frame_payload_limit: usize,
    buffer_limit: usize,
}

impl Reader {
    fn new(max_frame_size: u32) -> Self {
        let frame_payload_limit = (max_frame_size as usize).min(INPUT_FRAME_PAYLOAD_LIMIT);
        let mut codec = FrameCodec::new();
        codec.set_max_frame_size(frame_payload_limit as u32);
        Self {
            buffer: BytesMut::new(),
            codec,
            frame_payload_limit,
            buffer_limit: frame_payload_limit + FRAME_HEADER,
        }
    }

    async fn item<S: AsyncRead + Unpin>(
        &mut self,
        stream: &mut S,
        direction: &'static str,
    ) -> Result<(RawFrame, Frame), FrameReadError> {
        loop {
            if self.buffer.len() >= FRAME_HEADER {
                let payload_len = (usize::from(self.buffer[0]) << 16)
                    | (usize::from(self.buffer[1]) << 8)
                    | usize::from(self.buffer[2]);
                if payload_len > self.frame_payload_limit {
                    return Err(FrameReadError {
                        direction,
                        bytes: self.buffer.to_vec(),
                        reason: format!(
                            "declared frame payload {payload_len} exceeds {}",
                            self.frame_payload_limit
                        ),
                    });
                }
                let frame_len = FRAME_HEADER + payload_len;
                if self.buffer.len() >= frame_len {
                    // FrameCodec intentionally skips unknown extension frames
                    // and keeps decoding. Give it exactly one wire frame so a
                    // following frame can never be paired with this raw copy.
                    let mut encoded = self.buffer.split_to(frame_len);
                    let raw = encoded.to_vec();
                    let mut unconsumed = raw.clone();
                    unconsumed.extend_from_slice(&self.buffer);
                    return match self.codec.decode(&mut encoded) {
                        Ok(Some(frame)) => Ok((RawFrame::from_bytes(direction, raw), frame)),
                        Ok(None) if encoded.is_empty() => {
                            let raw = RawFrame::from_bytes(direction, raw);
                            let frame = Frame::Unknown {
                                frame_type: raw.frame_type,
                                stream_id: raw.stream_id,
                                payload: Bytes::copy_from_slice(&raw.bytes[FRAME_HEADER..]),
                            };
                            Ok((raw, frame))
                        }
                        Ok(None) => Err(FrameReadError {
                            direction,
                            bytes: unconsumed,
                            reason: "complete frame was not fully consumed".to_string(),
                        }),
                        Err(error) => Err(FrameReadError {
                            direction,
                            bytes: unconsumed,
                            reason: error.to_string(),
                        }),
                    };
                }
            }

            // The public codec is sans-I/O. The caller owns this bounded read
            // buffer and chooses the stream from which bytes arrive. Cap the
            // read itself, rather than checking after an oversized extension.
            let remaining = self.buffer_limit.saturating_sub(self.buffer.len());
            if remaining == 0 {
                return Err(FrameReadError {
                    direction,
                    bytes: self.buffer.to_vec(),
                    reason: format!(
                        "partial frame reached {}-byte buffer cap",
                        self.buffer_limit
                    ),
                });
            }
            let mut chunk = [0_u8; 16 * 1024];
            let read_len = remaining.min(chunk.len());
            let n = match stream.read(&mut chunk[..read_len]).await {
                Ok(n) => n,
                Err(error) => {
                    return Err(FrameReadError {
                        direction,
                        bytes: self.buffer.to_vec(),
                        reason: error.to_string(),
                    });
                }
            };
            if n == 0 {
                return Err(FrameReadError {
                    direction,
                    bytes: self.buffer.to_vec(),
                    reason: "EOF in h2 frame".to_string(),
                });
            }
            self.buffer.extend_from_slice(&chunk[..n]);
        }
    }
}

async fn next_frame<S: AsyncRead + Unpin>(
    reader: &mut Reader,
    stream: &mut S,
    direction: &'static str,
    trace: &mut Trace,
) -> Result<Frame, FrameReadError> {
    let (raw, frame) = reader.item(stream, direction).await?;
    trace.raw_frames.push(raw);
    Ok(frame)
}

fn request_headers(sequence: usize) -> Vec<Header> {
    vec![
        Header::new(":method", "POST"),
        Header::new(":path", format!("/race/{sequence}")),
        Header::new(":scheme", "https"),
        Header::new(":authority", HOST),
        Header::new("x-first", "one"),
        Header::new("x-second", "two"),
    ]
}

fn response_headers() -> Vec<Header> {
    vec![
        Header::new(":status", "200"),
        Header::new("content-length", RESPONSE_BODY.len().to_string()),
    ]
}

fn queue_response(conn: &mut Connection, stream_id: u32) -> Result<(), BoxError> {
    conn.send_headers(stream_id, response_headers(), false)?;
    conn.send_data(stream_id, Bytes::from_static(&RESPONSE_BODY), true)?;
    Ok(())
}

fn reject_push(event: &Option<ReceivedFrame>) -> Result<(), BoxError> {
    if matches!(event, Some(ReceivedFrame::PushPromise { .. })) {
        return Err("server push is disabled for the supplied-stream client".into());
    }
    Ok(())
}

fn encode_frame(frame: &Frame, direction: &'static str) -> Result<RawFrame, BoxError> {
    let mut bytes = BytesMut::new();
    frame.encode(&mut bytes)?;
    Ok(RawFrame::from_bytes(direction, bytes.to_vec()))
}

async fn flush_frames<S: AsyncWrite + Unpin>(
    stream: &mut S,
    conn: &mut Connection,
    direction: &'static str,
    trace: &mut Trace,
) -> Result<(), BoxError> {
    let mut batch = Vec::new();
    while let Some(frame) = conn.next_frame() {
        let raw = encode_frame(&frame, direction)?;
        batch.extend_from_slice(&raw.bytes);
        trace.raw_frames.push(raw);
    }
    if !batch.is_empty() {
        stream.write_all(&batch).await?;
    }
    stream.flush().await?;
    Ok(())
}

async fn write_batch_once<S: AsyncWrite + Unpin>(
    stream: &mut S,
    conn: &mut Connection,
    direction: &'static str,
    trace: &mut Trace,
) -> Result<(), BoxError> {
    let mut batch = Vec::new();
    let mut frames = Vec::new();
    while let Some(frame) = conn.next_frame() {
        let raw = encode_frame(&frame, direction)?;
        batch.extend_from_slice(&raw.bytes);
        frames.push(raw);
    }
    let n = stream.write(&batch).await?;
    if n != batch.len() {
        return Err(format!("single write accepted {n} of {} bytes", batch.len()).into());
    }
    stream.flush().await?;
    trace.batch_frames = frames.len();
    trace.batch_bytes = batch.len();
    trace.raw_frames.extend(frames);
    Ok(())
}

async fn read_preface<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(), BoxError> {
    let mut got = [0_u8; CLIENT_PREFACE.len()];
    let mut used = 0;
    while used < got.len() {
        let n = stream.read(&mut got[used..]).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF in h2 preface").into());
        }
        used += n;
    }
    if got != CLIENT_PREFACE {
        return Err("bad client preface".into());
    }
    Ok(())
}

async fn server<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    requests: usize,
    settings: Settings,
) -> Result<Trace, BoxError> {
    read_preface(&mut stream).await?;
    let mut conn = Connection::server(settings.clone());
    let mut reader = Reader::new(settings.max_frame_size);
    let mut trace = Trace::default();
    conn.queue_initial_settings();
    flush_frames(&mut stream, &mut conn, "server->client", &mut trace).await?;

    let mut completed = 0;
    while completed < requests {
        let frame = next_frame(&mut reader, &mut stream, "client->server", &mut trace).await?;
        if let Some(event) = conn.process_frame(frame)? {
            match event {
                ReceivedFrame::Headers {
                    stream_id,
                    headers,
                    end_stream,
                } => {
                    trace
                        .received_header_orders
                        .push((stream_id, headers.iter().map(|h| h.name.clone()).collect()));
                    if end_stream {
                        queue_response(&mut conn, stream_id)?;
                        completed += 1;
                    }
                }
                ReceivedFrame::Data {
                    stream_id,
                    end_stream,
                    ..
                } if end_stream => {
                    queue_response(&mut conn, stream_id)?;
                    completed += 1;
                }
                _ => {}
            }
        }
        flush_frames(&mut stream, &mut conn, "server->client", &mut trace).await?;
    }
    // Large multiplexed responses can leave DATA queued behind the peer's
    // connection window after every request has been accepted. Keep driving
    // the supplied stream for WINDOW_UPDATE until all response frames leave.
    while conn.has_pending_frames() {
        let frame = next_frame(&mut reader, &mut stream, "client->server", &mut trace).await?;
        let _ = conn.process_frame(frame)?;
        flush_frames(&mut stream, &mut conn, "server->client", &mut trace).await?;
    }
    stream.shutdown().await?;
    Ok(trace)
}

async fn client<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    requests: usize,
    race_width: usize,
    settings: Settings,
    stats: Arc<TapStats>,
) -> Result<Trace, BoxError> {
    let mut trace = Trace::default();
    stream.write_all(CLIENT_PREFACE).await?;
    let mut conn = Connection::client(settings.clone());
    let mut reader = Reader::new(settings.max_frame_size);
    conn.queue_initial_settings();
    flush_frames(&mut stream, &mut conn, "client->server", &mut trace).await?;

    while conn.state() != asupersync::http::h2::ConnectionState::Open {
        let frame = next_frame(&mut reader, &mut stream, "server->client", &mut trace).await?;
        let _ = conn.process_frame(frame)?;
        flush_frames(&mut stream, &mut conn, "client->server", &mut trace).await?;
    }

    let ordinary = requests.saturating_sub(race_width);
    for i in 0..ordinary {
        let id = conn.open_stream(request_headers(i), true)?;
        flush_frames(&mut stream, &mut conn, "client->server", &mut trace).await?;
        loop {
            let frame = next_frame(&mut reader, &mut stream, "server->client", &mut trace).await?;
            let event = conn.process_frame(frame)?;
            reject_push(&event)?;
            flush_frames(&mut stream, &mut conn, "client->server", &mut trace).await?;
            if matches!(event,
                Some(ReceivedFrame::Headers { stream_id, end_stream: true, .. }
                    | ReceivedFrame::Data { stream_id, end_stream: true, .. }) if stream_id == id)
            {
                trace.response_streams.push(id);
                break;
            }
        }
    }

    // Stage every request head without END_STREAM. The server receives and
    // retains each stream but cannot act on a complete request yet.
    let mut race_ids = Vec::new();
    for i in ordinary..requests {
        race_ids.push(conn.open_stream(request_headers(i), false)?);
    }
    flush_frames(&mut stream, &mut conn, "client->server", &mut trace).await?;

    // Queue each final DATA frame, then drain them all to one contiguous
    // release buffer. This is the future engine/replay/hold.rs seam.
    for id in &race_ids {
        conn.send_data(*id, Bytes::from_static(b"x"), true)?;
    }
    let before = stats.poll_writes.load(Ordering::Relaxed);
    write_batch_once(&mut stream, &mut conn, "client->server", &mut trace).await?;
    trace.batch_poll_writes = stats.poll_writes.load(Ordering::Relaxed) - before;

    while trace.response_streams.len() < requests {
        let frame = next_frame(&mut reader, &mut stream, "server->client", &mut trace).await?;
        let event = conn.process_frame(frame)?;
        reject_push(&event)?;
        flush_frames(&mut stream, &mut conn, "client->server", &mut trace).await?;
        if let Some(
            ReceivedFrame::Headers {
                stream_id,
                end_stream: true,
                ..
            }
            | ReceivedFrame::Data {
                stream_id,
                end_stream: true,
                ..
            },
        ) = event
        {
            trace.response_streams.push(stream_id);
        }
    }
    Ok(trace)
}

async fn pipelined_client<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    requests: usize,
    in_flight: usize,
    settings: Settings,
) -> Result<Trace, BoxError> {
    let mut trace = Trace::default();
    stream.write_all(CLIENT_PREFACE).await?;
    let mut conn = Connection::client(settings.clone());
    let mut reader = Reader::new(settings.max_frame_size);
    conn.queue_initial_settings();
    flush_frames(&mut stream, &mut conn, "client->server", &mut trace).await?;
    while conn.state() != asupersync::http::h2::ConnectionState::Open {
        let frame = next_frame(&mut reader, &mut stream, "server->client", &mut trace).await?;
        let _ = conn.process_frame(frame)?;
        flush_frames(&mut stream, &mut conn, "client->server", &mut trace).await?;
    }

    let mut opened = 0;
    while opened < requests {
        let batch = in_flight.min(requests - opened);
        let mut ids = Vec::with_capacity(batch);
        for i in 0..batch {
            ids.push(conn.open_stream(request_headers(opened + i), true)?);
        }
        flush_frames(&mut stream, &mut conn, "client->server", &mut trace).await?;
        let target = trace.response_streams.len() + batch;
        while trace.response_streams.len() < target {
            let frame = next_frame(&mut reader, &mut stream, "server->client", &mut trace).await?;
            let event = conn.process_frame(frame)?;
            reject_push(&event)?;
            flush_frames(&mut stream, &mut conn, "client->server", &mut trace).await?;
            if let Some(
                ReceivedFrame::Headers {
                    stream_id,
                    end_stream: true,
                    ..
                }
                | ReceivedFrame::Data {
                    stream_id,
                    end_stream: true,
                    ..
                },
            ) = event
            {
                if !ids.contains(&stream_id) {
                    return Err(format!("response for unexpected stream {stream_id}").into());
                }
                trace.response_streams.push(stream_id);
            }
        }
        opened += batch;
    }
    Ok(trace)
}

struct Pki {
    acceptor: TlsAcceptor,
    connector: TlsConnector,
}

fn pki() -> Pki {
    let provider: Arc<CryptoProvider> = Arc::new(ring::default_provider());
    let ca =
        SpikeCa::generate_with_alg("teapot h2 spike CA", &rcgen::PKCS_ED25519).expect("Ed25519 CA");
    let (chain, key) = ca.mint(HOST).expect("Ed25519 leaf");
    let mut server = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("server certificate");
    server.alpn_protocols = vec![b"h2".to_vec()];

    let mut roots = RootCertStore::empty();
    roots.add(ca.cert_der().clone()).expect("CA root");
    let mut client = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![b"h2".to_vec()];
    Pki {
        acceptor: TlsAcceptor::new(server),
        connector: TlsConnector::new(client),
    }
}

fn settings_for_role(client: bool) -> Settings {
    Settings {
        max_concurrent_streams: 256,
        max_header_list_size: 64 * 1024,
        initial_window_size: 64 * 1024,
        continuation_timeout_ms: 50,
        ..if client {
            Settings::client()
        } else {
            Settings::server()
        }
    }
}

fn client_settings() -> Settings {
    settings_for_role(true)
}

fn server_settings() -> Settings {
    settings_for_role(false)
}

/// One fully TLS-wrapped virtual-stream run under the deterministic lab.
pub fn lab_run(seed: u64, requests: usize, race_width: usize) -> (Trace, Trace, LabRunReport) {
    let mut config = LabConfig::new(seed).worker_count(4).max_steps(500_000);
    config.auto_advance_time = true;
    let (run, report) = run_async_under_lab_with_config(config, move |cx| async move {
        let pki = pki();
        let (client_io, server_io) = VirtualTcpStream::pair(
            CLIENT_ADDR.parse().expect("client address"),
            SERVER_ADDR.parse().expect("server address"),
        );
        let acceptor = pki.acceptor;
        let settings = server_settings();
        let mut server_task = cx
            .spawn(move |_cx| async move {
                let tls = acceptor.accept(server_io).await?;
                let (tls, _) = Tap::new(tls);
                server(tls, requests, settings).await
            })
            .expect("spawn h2 server");

        let tls = pki.connector.connect(HOST, client_io).await?;
        let (tls, stats) = Tap::new(tls);
        let client_trace = client(tls, requests, race_width, client_settings(), stats).await?;
        let server_trace = server_task.join(&cx).await??;
        Ok::<_, BoxError>((client_trace, server_trace))
    });
    assert_eq!(report.seed, seed, "lab seed overridden by environment");
    let (client_trace, server_trace) = run.expect("lab h2 scenario");
    (client_trace, server_trace, report)
}

/// Result of the loopback throughput run.
#[derive(Clone, Debug)]
pub struct Throughput {
    pub requests: usize,
    pub elapsed: Duration,
    pub requests_per_second: f64,
    pub client_trace: Trace,
    pub server_trace: Trace,
}

/// Drive the same supplied-stream code over real loopback TCP + rustls.
pub fn loopback_run(requests: usize, in_flight: usize) -> Result<Throughput, BoxError> {
    let runtime = RuntimeBuilder::new().worker_threads(4).build()?;
    runtime.block_on(async move {
        let cx = asupersync::Cx::current().ok_or("missing Cx")?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let pki = pki();
        let acceptor = pki.acceptor;
        let settings = server_settings();
        let mut server_task = cx
            .spawn(move |_cx| async move {
                let (socket, _) = listener.accept().await?;
                socket.set_nodelay(true)?;
                let tls = acceptor.accept(socket).await?;
                let (tls, _) = Tap::new(tls);
                server(tls, requests, settings).await
            })
            .map_err(|e| format!("spawn server: {e:?}"))?;

        let socket = TcpStream::connect(address).await?;
        socket.set_nodelay(true)?;
        let tls = pki.connector.connect(HOST, socket).await?;
        let (tls, _) = Tap::new(tls);
        let started = Instant::now();
        let client_trace = pipelined_client(tls, requests, in_flight, client_settings()).await?;
        let elapsed = started.elapsed();
        let server_trace = server_task.join(&cx).await??;
        Ok(Throughput {
            requests,
            elapsed,
            requests_per_second: requests as f64 / elapsed.as_secs_f64(),
            client_trace,
            server_trace,
        })
    })
}

#[derive(Clone, Debug)]
pub struct BoundsEvidence {
    pub concurrent_stream_error: String,
    pub hostile_inbound_stream_result: String,
    pub push_disabled_error: String,
    pub header_list_error: String,
    pub initial_window_first_frame: usize,
    pub initial_window_blocked_after_first: bool,
    pub rapid_reset_error: String,
    pub continuation_frames_accepted: usize,
    pub continuation_count_error: String,
    pub continuation_timeout_error: String,
}

static TEST_TIME_NANOS: AtomicU64 = AtomicU64::new(0);

fn test_time() -> Time {
    Time::from_nanos(TEST_TIME_NANOS.load(Ordering::Relaxed))
}

fn settings_handshake(client: &mut Connection, server: &mut Connection) -> Result<(), BoxError> {
    client.queue_initial_settings();
    server.queue_initial_settings();
    let client_settings = client.next_frame().ok_or("client SETTINGS missing")?;
    let server_settings = server.next_frame().ok_or("server SETTINGS missing")?;
    let _ = server.process_frame(client_settings)?;
    let _ = client.process_frame(server_settings)?;
    while let Some(frame) = client.next_frame() {
        let _ = server.process_frame(frame)?;
    }
    while let Some(frame) = server.next_frame() {
        let _ = client.process_frame(frame)?;
    }
    Ok(())
}

/// Direct state-machine probes for every configured/resource bound.
pub fn bounds_evidence() -> Result<BoundsEvidence, BoxError> {
    // max_concurrent_streams is advertised by the server and enforced by the client.
    let mut compliant_server_settings = Settings::server();
    compliant_server_settings.max_concurrent_streams = 2;
    let mut client = Connection::client(Settings::client());
    let mut server = Connection::server(compliant_server_settings);
    settings_handshake(&mut client, &mut server)?;
    let _ = client.open_stream(request_headers(0), false)?;
    let _ = client.open_stream(request_headers(1), false)?;
    let concurrent_stream_error = client
        .open_stream(request_headers(2), false)
        .expect_err("third stream must exceed remote maximum")
        .to_string();

    // Bypass the compliant client's remote limit and feed three raw active
    // stream HEADERS blocks. The server must bound active state and refuse 5.
    let mut hostile_settings = Settings::server();
    hostile_settings.max_concurrent_streams = 2;
    let mut hostile_server = Connection::server(hostile_settings);
    let mut hostile_peer = Connection::client(Settings::client());
    settings_handshake(&mut hostile_peer, &mut hostile_server)?;
    let mut encoder = asupersync::http::h2::HpackEncoder::new();
    for (index, stream_id) in [1_u32, 3, 5].into_iter().enumerate() {
        let mut block = BytesMut::new();
        encoder.encode(&request_headers(index), &mut block);
        let _ = hostile_server.process_frame(Frame::Headers(HeadersFrame::new(
            stream_id,
            block.freeze(),
            false,
            true,
        )))?;
    }
    let refused = loop {
        match hostile_server.next_frame() {
            Some(Frame::RstStream(frame)) if frame.stream_id == 5 => break frame.error_code,
            Some(_) => {}
            None => return Err("hostile third stream was not refused".into()),
        }
    };
    let hostile_inbound_stream_result = format!(
        "active={} refused_stream=5 code={refused}",
        hostile_server.active_stream_count()
    );
    if hostile_server.active_stream_count() != 2 || refused != ErrorCode::RefusedStream {
        return Err(format!("bad hostile stream bound: {hostile_inbound_stream_result}").into());
    }

    // Client settings disable push, and the server cannot queue a promise.
    let mut push_client = Connection::client(client_settings());
    let mut push_server = Connection::server(server_settings());
    settings_handshake(&mut push_client, &mut push_server)?;
    let push_stream = push_client.open_stream(request_headers(0), false)?;
    while let Some(frame) = push_client.next_frame() {
        let _ = push_server.process_frame(frame)?;
    }
    let push_disabled_error = push_server
        .send_push_promise(push_stream, request_headers(99))
        .expect_err("peer-disabled push must be rejected")
        .to_string();

    // max_header_list_size is an actual HPACK decoded-size bound.
    let mut limited = Settings::server();
    limited.max_header_list_size = 128;
    let mut header_client = Connection::client(Settings::client());
    let mut header_server = Connection::server(limited);
    settings_handshake(&mut header_client, &mut header_server)?;
    let mut oversized = request_headers(0);
    oversized.push(Header::new("x-large", "z".repeat(512)));
    let _ = header_client.open_stream(oversized, true)?;
    let header_list_error = loop {
        let frame = header_client
            .next_frame()
            .ok_or("oversized HEADERS missing")?;
        match header_server.process_frame(frame) {
            Ok(_) => continue,
            Err(error) => break error.to_string(),
        }
    };

    // initial_window_size clamps DATA emitted for one stream.
    let mut window_settings = Settings::server();
    window_settings.initial_window_size = 1024;
    let mut window_client = Connection::client(Settings::client());
    let mut window_server = Connection::server(window_settings);
    settings_handshake(&mut window_client, &mut window_server)?;
    let stream = window_client.open_stream(request_headers(0), false)?;
    let headers = window_client
        .next_frame()
        .ok_or("request HEADERS missing")?;
    let _ = window_server.process_frame(headers)?;
    window_client.send_data(stream, Bytes::from(vec![0_u8; 2048]), true)?;
    let first = window_client.next_frame().ok_or("first DATA missing")?;
    let initial_window_first_frame = match first {
        Frame::Data(data) => data.data.len(),
        other => return Err(format!("expected DATA, got {other:?}").into()),
    };
    let initial_window_blocked_after_first = window_client.next_frame().is_none();

    // Rapid Reset: 101 peer resets inside one window trips default 100 budget.
    let mut reset_server =
        Connection::server(Settings::server()).rst_stream_rate_limit(RstStreamRateLimit {
            max_rst_streams: 100,
            rst_window_ms: 30_000,
        });
    let mut reset_client = Connection::client(Settings::client());
    settings_handshake(&mut reset_client, &mut reset_server)?;
    let mut rapid_reset_error = String::new();
    for i in 0..=100 {
        let id = reset_client.open_stream(request_headers(i), false)?;
        while let Some(frame) = reset_client.next_frame() {
            let _ = reset_server.process_frame(frame)?;
        }
        match reset_server
            .process_frame(Frame::RstStream(RstStreamFrame::new(id, ErrorCode::Cancel)))
        {
            Ok(_) => {}
            Err(error) => {
                rapid_reset_error = error.to_string();
                break;
            }
        }
    }
    if rapid_reset_error.is_empty() {
        return Err("rapid-reset limit did not fire".into());
    }

    // CONTINUATION flood: zero-length fragments are count-bounded at 1,024.
    let mut continuation = Connection::server(Settings::server());
    let mut peer = Connection::client(Settings::client());
    settings_handshake(&mut peer, &mut continuation)?;
    continuation.process_frame(Frame::Headers(HeadersFrame::new(
        1,
        Bytes::new(),
        false,
        false,
    )))?;
    let mut continuation_count_error = String::new();
    let mut continuation_frames_accepted = 0;
    for _ in 0..=1024 {
        match continuation.process_frame(Frame::Continuation(ContinuationFrame {
            stream_id: 1,
            header_block: Bytes::new(),
            end_headers: false,
        })) {
            Ok(_) => continuation_frames_accepted += 1,
            Err(error) => {
                continuation_count_error = error.to_string();
                break;
            }
        }
    }
    if continuation_count_error.is_empty() {
        return Err("continuation fragment-count limit did not fire".into());
    }

    TEST_TIME_NANOS.store(0, Ordering::Relaxed);
    let mut timeout_settings = Settings::server();
    timeout_settings.continuation_timeout_ms = 5;
    let mut timeout_conn = Connection::server_with_time_getter(timeout_settings, test_time);
    let mut timeout_peer = Connection::client_with_time_getter(Settings::client(), test_time);
    settings_handshake(&mut timeout_peer, &mut timeout_conn)?;
    timeout_conn.process_frame(Frame::Headers(HeadersFrame::new(
        1,
        Bytes::new(),
        false,
        false,
    )))?;
    TEST_TIME_NANOS.store(5_000_000, Ordering::Relaxed);
    let continuation_timeout_error = timeout_conn
        .check_continuation_timeout()
        .expect_err("continuation timeout must fire")
        .to_string();

    Ok(BoundsEvidence {
        concurrent_stream_error,
        hostile_inbound_stream_result,
        push_disabled_error,
        header_list_error,
        initial_window_first_frame,
        initial_window_blocked_after_first,
        rapid_reset_error,
        continuation_frames_accepted,
        continuation_count_error,
        continuation_timeout_error,
    })
}

pub fn representative_headers_frame(trace: &Trace) -> Option<&RawFrame> {
    trace
        .raw_frames
        .iter()
        .find(|f| f.direction == "client->server" && f.frame_type == 0x1 && f.stream_id != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FixedRead {
        bytes: Vec<u8>,
        offset: usize,
        max_chunk: usize,
    }

    impl FixedRead {
        fn new(bytes: Vec<u8>) -> Self {
            Self {
                bytes,
                offset: 0,
                max_chunk: usize::MAX,
            }
        }

        fn with_max_chunk(bytes: Vec<u8>, max_chunk: usize) -> Self {
            Self {
                bytes,
                offset: 0,
                max_chunk,
            }
        }
    }

    impl AsyncRead for FixedRead {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let count = buf
                .remaining()
                .min(self.max_chunk)
                .min(self.bytes.len() - self.offset);
            if count != 0 {
                let end = self.offset + count;
                buf.put_slice(&self.bytes[self.offset..end]);
                self.offset = end;
            }
            Poll::Ready(Ok(()))
        }
    }

    fn wire_frame_header(payload_len: usize, kind: u8, flags: u8, stream_id: u32) -> Vec<u8> {
        vec![
            ((payload_len >> 16) & 0xff) as u8,
            ((payload_len >> 8) & 0xff) as u8,
            (payload_len & 0xff) as u8,
            kind,
            flags,
            ((stream_id >> 24) & 0x7f) as u8,
            ((stream_id >> 16) & 0xff) as u8,
            ((stream_id >> 8) & 0xff) as u8,
            (stream_id & 0xff) as u8,
        ]
    }

    #[test]
    fn supplied_virtual_tls_stream_and_single_write_work() {
        let (client, server, report) = lab_run(0x32_45, 8, 4);
        assert!(report.quiescent, "{report:?}");
        assert_eq!(client.response_streams.len(), 8);
        assert_eq!(client.batch_frames, 4);
        assert_eq!(client.batch_poll_writes, 1);
        assert_eq!(server.received_header_orders.len(), 8);
        assert_eq!(
            server.received_header_orders[0].1,
            [
                ":method",
                ":path",
                ":scheme",
                ":authority",
                "x-first",
                "x-second"
            ]
        );
        let raw = representative_headers_frame(&client).expect("HEADERS frame");
        assert!(!raw.payload_hex().is_empty());
    }

    #[test]
    fn same_seed_same_lab_trace() {
        for seed in 0..20 {
            let (a_client, a_server, a_report) = lab_run(seed, 8, 4);
            let (b_client, b_server, b_report) = lab_run(seed, 8, 4);
            assert_eq!(a_client, b_client, "client trace seed {seed}");
            assert_eq!(a_server, b_server, "server trace seed {seed}");
            assert_eq!(a_report.steps_total, b_report.steps_total, "seed {seed}");
            assert_eq!(
                a_report.trace_fingerprint, b_report.trace_fingerprint,
                "seed {seed}"
            );
        }
    }

    #[test]
    fn rejected_and_truncated_frames_preserve_all_received_bytes() {
        let runtime = RuntimeBuilder::new()
            .worker_threads(1)
            .build()
            .expect("runtime");
        runtime.block_on(async {
            // SETTINGS payload length must be a multiple of six.
            let mut malformed = wire_frame_header(1, 0x4, 0, 0);
            malformed.push(0xaa);
            let mut stream = FixedRead::new(malformed.clone());
            let error = Reader::new(16_384)
                .item(&mut stream, "peer->teapot")
                .await
                .expect_err("malformed SETTINGS must fail");
            assert_eq!(error.bytes, malformed);
            assert!(error.reason.contains("SETTINGS"));

            let mut truncated = wire_frame_header(5, 0x0, 0, 1);
            truncated.extend_from_slice(&[0xaa, 0xbb]);
            let mut stream = FixedRead::new(truncated.clone());
            let error = Reader::new(16_384)
                .item(&mut stream, "peer->teapot")
                .await
                .expect_err("truncated DATA must fail");
            assert_eq!(error.bytes, truncated);
            assert!(error.reason.contains("EOF"));

            let oversized = wire_frame_header(16_385, 0x0, 0, 1);
            let mut stream = FixedRead::new(oversized.clone());
            let error = Reader::new(16_384)
                .item(&mut stream, "peer->teapot")
                .await
                .expect_err("oversized declaration must fail at its header");
            assert_eq!(error.bytes, oversized);
            assert!(error.reason.contains("declared frame payload"));

            // A maximum-size frame plus following bytes cannot make the
            // reader overshoot its exact frame+header buffer allowance.
            let mut maximum = wire_frame_header(16_384, 0x0, 0, 1);
            maximum.resize(FRAME_HEADER + 16_384, 0);
            let frame_len = maximum.len();
            maximum.extend_from_slice(b"not-read-yet");
            let mut stream = FixedRead::new(maximum);
            let mut reader = Reader::new(16_384);
            let (raw, _) = reader
                .item(&mut stream, "peer->teapot")
                .await
                .expect("maximum DATA frame");
            assert_eq!(raw.bytes.len(), frame_len);
            assert_eq!(stream.offset, frame_len);
            assert!(reader.buffer.is_empty());
        });
    }

    #[test]
    fn one_frame_decode_keeps_raw_and_semantic_evidence_aligned() {
        let runtime = RuntimeBuilder::new()
            .worker_threads(1)
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let mut unknown = wire_frame_header(1, 0xfe, 0, 0);
            unknown.push(0xaa);
            let mut data = wire_frame_header(1, 0x0, 0x1, 1);
            data.push(0xbb);
            let mut coalesced = unknown.clone();
            coalesced.extend_from_slice(&data);

            // A valid extension is an explicit Frame::Unknown, both by itself
            // and when the peer coalesces a following known frame. Passing it
            // into Connection preserves sequencing checks before it is ignored.
            let mut lone_reader = Reader::new(16_384);
            let mut lone_stream = FixedRead::new(unknown.clone());
            let (raw, Frame::Unknown { .. }) = lone_reader
                .item(&mut lone_stream, "peer->teapot")
                .await
                .expect("unknown extension")
            else {
                panic!("unknown extension decoded as a known frame");
            };
            assert_eq!(raw.bytes, unknown);

            // A one-byte transport read and a fully coalesced read must expose
            // the same two boundaries and pair DATA's raw bytes with DATA.
            for max_chunk in [1, usize::MAX] {
                let mut reader = Reader::new(16_384);
                let mut stream = FixedRead::with_max_chunk(coalesced.clone(), max_chunk);
                let (raw, Frame::Unknown { .. }) = reader
                    .item(&mut stream, "peer->teapot")
                    .await
                    .expect("unknown extension")
                else {
                    panic!("unknown extension decoded as a known frame");
                };
                assert_eq!(raw.bytes, unknown);
                let (raw, Frame::Data(_)) = reader
                    .item(&mut stream, "peer->teapot")
                    .await
                    .expect("following DATA")
                else {
                    panic!("following DATA lost or misclassified");
                };
                assert_eq!(raw.bytes, data);
            }

            // Unknown extensions remain illegal while a header block awaits
            // CONTINUATION, even though they are ignored between blocks.
            let headers = wire_frame_header(0, 0x1, 0, 1);
            let mut interrupted = headers.clone();
            interrupted.extend_from_slice(&unknown);
            let mut reader = Reader::new(16_384);
            let mut stream = FixedRead::new(interrupted);
            let (raw, Frame::Headers(_)) = reader
                .item(&mut stream, "peer->teapot")
                .await
                .expect("open header block")
            else {
                panic!("HEADERS frame lost");
            };
            assert_eq!(raw.bytes, headers);
            let error = reader
                .item(&mut stream, "peer->teapot")
                .await
                .expect_err("extension must not interrupt CONTINUATION");
            assert_eq!(error.bytes, unknown);
            assert!(error.reason.contains("interrupted header block"));

            // A terminal decode error returns the rejected frame plus every
            // following byte already read, not merely the first boundary.
            let mut malformed = wire_frame_header(1, 0x4, 0, 0);
            malformed.push(0xaa);
            let mut malformed_with_tail = malformed;
            malformed_with_tail.extend_from_slice(&data);
            let mut reader = Reader::new(16_384);
            let mut stream = FixedRead::new(malformed_with_tail.clone());
            let error = reader
                .item(&mut stream, "peer->teapot")
                .await
                .expect_err("malformed SETTINGS must fail");
            assert_eq!(error.bytes, malformed_with_tail);
        });
    }

    #[test]
    fn unknown_frames_reach_both_roles_handshake_guard() {
        let runtime = RuntimeBuilder::new()
            .worker_threads(1)
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let mut unknown = wire_frame_header(1, 0xfe, 0, 0);
            unknown.push(0xaa);
            let settings = wire_frame_header(0, 0x4, 0, 0);
            let mut unknown_then_settings = unknown.clone();
            unknown_then_settings.extend_from_slice(&settings);
            let mut settings_then_unknown = settings.clone();
            settings_then_unknown.extend_from_slice(&unknown);

            for client_role in [false, true] {
                for max_chunk in [1, usize::MAX] {
                    let mut connection = if client_role {
                        Connection::client(Settings::client())
                    } else {
                        Connection::server(Settings::server())
                    };
                    let mut reader = Reader::new(16_384);
                    let mut stream =
                        FixedRead::with_max_chunk(unknown_then_settings.clone(), max_chunk);
                    let (raw, frame) = reader
                        .item(&mut stream, "peer->teapot")
                        .await
                        .expect("unknown extension");
                    assert_eq!(raw.bytes, unknown);
                    let error = connection
                        .process_frame(frame)
                        .expect_err("unknown before SETTINGS must fail");
                    assert!(error.to_string().contains("first frame"));

                    let mut connection = if client_role {
                        Connection::client(Settings::client())
                    } else {
                        Connection::server(Settings::server())
                    };
                    let mut reader = Reader::new(16_384);
                    let mut stream =
                        FixedRead::with_max_chunk(settings_then_unknown.clone(), max_chunk);
                    let (raw, frame) = reader
                        .item(&mut stream, "peer->teapot")
                        .await
                        .expect("SETTINGS");
                    assert_eq!(raw.bytes, settings);
                    connection.process_frame(frame).expect("initial SETTINGS");
                    let (raw, frame) = reader
                        .item(&mut stream, "peer->teapot")
                        .await
                        .expect("unknown after SETTINGS");
                    assert_eq!(raw.bytes, unknown);
                    assert!(
                        connection
                            .process_frame(frame)
                            .expect("extension")
                            .is_none()
                    );
                }
            }
        });
    }

    #[test]
    fn resource_bounds_fire() {
        let evidence = bounds_evidence().expect("bounds");
        assert!(evidence.concurrent_stream_error.contains("concurrent"));
        assert!(
            evidence
                .hostile_inbound_stream_result
                .contains("active=2 refused_stream=5 code=REFUSED_STREAM")
        );
        assert!(evidence.push_disabled_error.contains("disabled"));
        assert!(evidence.header_list_error.contains("header"));
        assert_eq!(evidence.initial_window_first_frame, 1024);
        assert!(evidence.initial_window_blocked_after_first);
        assert!(evidence.rapid_reset_error.contains("ENHANCE_YOUR_CALM"));
        assert_eq!(evidence.continuation_frames_accepted, 1023);
        assert!(
            evidence
                .continuation_count_error
                .contains("ENHANCE_YOUR_CALM")
        );
        assert!(evidence.continuation_timeout_error.contains("timeout"));
    }
}
