//! bn-hty8: recorded-version selection through the real replay handler.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use asupersync::bytes::Bytes;
use asupersync::http::h2::frame::{ContinuationFrame, HeadersFrame, SettingsFrame};
use asupersync::http::h2::{Frame, connection::CLIENT_PREFACE};
use hallpass::StateDir;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{Value, json};
use teapot_api::registry::{ClientKind, CollectItems, CommandError, Confirmation};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_core::flow::{
    Annotations, ConnectionFacts, Destination, Flow, FlowHttpVersion, FlowId, FlowState, Headers,
    HttpVersion, Origin, Provenance, Request, RequestLine, Response, Scheme, StatusLine, Timing,
    WireBytes,
};
use teapot_core::scope::Scope;
use teapot_engine::clock::SystemClock;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_engine::h2::raw;
use teapot_lab::pki::{LabPki, Variant};
use teapot_store::blob::BlobConfig;
use teapot_store::project::ProjectDir;
use teapot_store::query::FlowReader;
use teapot_store::record::{BodyEnd, FlowEnd, FlowStart, MessageHead, MessageKind, Record};
use teapot_store::writer::{Writer, WriterConfig};
use teapot_test_support::sock::{Bounded, bounded_within};

const GUARD: Duration = Duration::from_secs(60);
const T0: time::OffsetDateTime = time::macros::datetime!(2026-11-25 00:00:00 UTC);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Observed {
    Http2,
    Http1,
}

struct Peer {
    addr: SocketAddr,
    thread: JoinHandle<Vec<Observed>>,
}

impl Peer {
    fn start() -> Self {
        Self::serving(|listener, config| {
            let (h2, _) = listener.accept().expect("accept recorded H2 replay");
            let first = serve_h2(h2, Arc::clone(&config), 0);
            let (h1, _) = listener.accept().expect("accept --http1 replay");
            let second = serve_h1(h1, config);
            vec![first, second]
        })
    }

    fn serving(serve: fn(&TcpListener, Arc<ServerConfig>) -> Vec<Observed>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind TLS peer");
        let addr = listener.local_addr().expect("peer address");
        let pki = LabPki::new(89, SystemClock::shared()).expect("lab PKI");
        let mut config = pki
            .server_config("127.0.0.1", Variant::Valid)
            .expect("server TLS");
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let config = Arc::new(config);
        let thread = std::thread::spawn(move || serve(&listener, config));
        Self { addr, thread }
    }

    fn finish(self) -> Vec<Observed> {
        self.thread.join().expect("TLS peer")
    }
}

fn tls(
    stream: TcpStream,
    config: Arc<ServerConfig>,
) -> StreamOwned<ServerConnection, Bounded<TcpStream>> {
    let stream = bounded_within(stream, GUARD);
    StreamOwned::new(
        ServerConnection::new(config).expect("server connection"),
        stream,
    )
}

fn write_frame(stream: &mut impl Write, frame: &Frame) {
    let encoded = raw::encode(frame).expect("encode H2 frame");
    stream.write_all(encoded.bytes()).expect("write H2 frame");
    stream.flush().expect("flush H2 frame");
}

fn read_frame(stream: &mut impl Read) -> (u8, u8, u32, Vec<u8>) {
    let mut head = [0_u8; 9];
    stream.read_exact(&mut head).expect("H2 frame head");
    let len = (usize::from(head[0]) << 16) | (usize::from(head[1]) << 8) | usize::from(head[2]);
    let mut payload = vec![0; len];
    stream.read_exact(&mut payload).expect("H2 frame payload");
    let stream_id = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
    (head[3], head[4], stream_id, payload)
}

/// The response has `large` fields of 14 KB.
fn serve_h2(stream: TcpStream, config: Arc<ServerConfig>, large: usize) -> Observed {
    let mut stream = tls(stream, config);
    let mut preface = [0_u8; CLIENT_PREFACE.len()];
    stream
        .read_exact(&mut preface)
        .expect("HTTP/2 client preface");
    assert_eq!(preface, CLIENT_PREFACE);
    assert_eq!(stream.conn.alpn_protocol(), Some(&b"h2"[..]));
    write_frame(
        &mut stream,
        &Frame::Settings(SettingsFrame::new(Vec::new())),
    );

    let stream_id = loop {
        let (kind, flags, stream_id, _) = read_frame(&mut stream);
        match kind {
            0x4 if flags & 0x1 == 0 => {
                write_frame(&mut stream, &Frame::Settings(SettingsFrame::ack()));
            }
            0x1 => {
                assert_ne!(stream_id, 0);
                assert_ne!(flags & 0x4, 0, "request headers must end in one block");
                break stream_id;
            }
            _ => {}
        }
    };
    let mut encoder = veilway_hpack::Encoder::new();
    let block = encoder.encode([
        (b":status".as_slice(), b"200".as_slice()),
        (b"content-length".as_slice(), b"0".as_slice()),
    ]);
    let first = HeadersFrame::new(stream_id, Bytes::from(block), true, large == 0);
    write_frame(&mut stream, &Frame::Headers(first));
    for n in 1..=large {
        let mut block = vec![0x00, 1, b'x', 0x7f, 0xb1, 0x6c];
        block.resize(6 + 14_000, b'v');
        let more = ContinuationFrame {
            stream_id,
            header_block: Bytes::from(block),
            end_headers: n == large,
        };
        write_frame(&mut stream, &Frame::Continuation(more));
    }
    if large > 0 {
        // Until it is refused, so that closing does not lose what was sent.
        while read_frame(&mut stream).0 != 0x3 {}
    }
    Observed::Http2
}

fn serve_h1(stream: TcpStream, config: Arc<ServerConfig>) -> Observed {
    let mut stream = tls(stream, config);
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte).expect("HTTP/1 request head");
        head.push(byte[0]);
    }
    assert_eq!(stream.conn.alpn_protocol(), Some(&b"http/1.1"[..]));
    assert!(head.starts_with(b"GET /recorded HTTP/1.1\r\n"), "{head:?}");
    stream
        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
        .expect("HTTP/1 response");
    Observed::Http1
}

fn stored_h2(port: u16) -> Flow {
    let timing = Timing::starting(T0);
    let request = Request {
        line: Some(RequestLine {
            method: "GET".into(),
            target: "/recorded".into(),
            version: HttpVersion::from_bytes(b"HTTP/2"),
        }),
        headers: Headers::from_iter([("Host", format!("127.0.0.1:{port}").into_bytes())]),
        body: None,
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: Vec::new(),
        timing: timing.clone(),
    };
    let response = Response {
        line: Some(StatusLine {
            version: HttpVersion::from_bytes(b"HTTP/2"),
            status: 200,
            reason: WireBytes::default(),
        }),
        headers: Headers::default(),
        body: None,
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: Vec::new(),
        timing,
    };
    Flow {
        http_version: Some(FlowHttpVersion::Http2),
        h2_stream: None,
        id: FlowId(0),
        state: FlowState::Complete,
        origin: Origin::Proxy,
        parent: None,
        provenance: Provenance::Originated,
        destination: Some(Destination {
            scheme: Scheme::Https,
            host: "127.0.0.1".to_owned(),
            port,
        }),
        connection: ConnectionFacts::default(),
        request,
        request_sent: None,
        response: Some(response),
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations::default(),
    }
}

fn seed_project(root: &Path, port: u16) -> PathBuf {
    seed_flow(root, &stored_h2(port))
}

fn seed_flow(root: &Path, flow: &Flow) -> PathBuf {
    let project = root.join("p");
    std::fs::create_dir_all(project.join(".teapot")).expect("project directory");
    std::fs::write(
        project.join(".teapot/config.toml"),
        "[proxy]\nport = 0\nworkers = 2\n\n[[scope]]\nhost = \"127.0.0.1\"\n",
    )
    .expect("project config");
    let dir = ProjectDir::new(&project);
    let acquired = dir.acquire("h2-replay-test").expect("project lock");
    let writer = Writer::start(
        &dir,
        &acquired.lock,
        WriterConfig {
            batch_window: Duration::from_millis(5),
            ..WriterConfig::default()
        },
        BlobConfig::default(),
    )
    .expect("store writer");
    let tx = writer.sender();
    let id = tx
        .start_flow_blocking(FlowStart::from_flow(flow))
        .expect("start stored flow");
    tx.send_blocking(Record::Head(Box::new(MessageHead::from_request(
        id,
        MessageKind::Request,
        &flow.request,
    ))))
    .expect("request head");
    if let Some(body) = &flow.request.body {
        let trailers = flow.request.trailers.clone();
        let end = BodyEnd::from_body(id, MessageKind::Request, body, None, trailers);
        tx.send_blocking(Record::Body(Box::new(end.expect("a body"))))
            .expect("request body");
    }
    tx.send_blocking(Record::Head(Box::new(MessageHead::from_response(
        id,
        MessageKind::Response,
        flow.response.as_ref().expect("response"),
    ))))
    .expect("response head");
    tx.send_blocking(Record::FlowEnd(FlowEnd {
        flow: id,
        state: FlowState::Complete,
        ended_at: T0 + time::Duration::seconds(1),
        error: None,
        tunnel: None,
    }))
    .expect("flow end");
    drop(tx);
    let deadline = Instant::now() + GUARD;
    while writer.stats().queued_records != 0 || writer.stats().oldest_uncommitted.is_some() {
        assert!(Instant::now() < deadline, "store writer did not commit");
        std::thread::sleep(Duration::from_millis(2));
    }
    writer.shutdown().expect("store shutdown");
    drop(acquired);
    project
}

struct Running {
    started: Started,
    thread: JoinHandle<Result<Stopped, EngineError>>,
}

impl Running {
    fn start(root: &Path, project: &Path, port: u16) -> Self {
        let run_dir = root.join("run");
        let state_dir = root.join("hallpass");
        std::fs::create_dir_all(&run_dir).expect("runtime directory");
        std::fs::create_dir_all(&state_dir).expect("hallpass directory");
        std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700))
            .expect("runtime permissions");
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700))
            .expect("hallpass permissions");
        let pass = root.join("engagement.toml");
        std::fs::write(
            &pass,
            format!(
                "format = 1\nid = \"h2-replay\"\nname = \"H2 replay lab\"\n\
                 [approval]\nowner = \"Owner\"\nreference = \"lab\"\noperator = \"tester\"\n\
                 valid_from = \"2020-01-01T00:00:00Z\"\nvalid_until = \"2100-01-01T00:00:00Z\"\nrevoked = false\n\
                 [[destination]]\nlabel = \"loopback\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = {port}\n\
                 [ceilings]\nrequests = 2\n"
            ),
        )
        .expect("pass");
        std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600))
            .expect("pass permissions");
        let env = Env::new()
            .with("XDG_RUNTIME_DIR", &run_dir)
            .with("XDG_DATA_HOME", root.join("data"))
            .with("XDG_STATE_HOME", root.join("state"));
        let mut options = EngineOptions::new(ProjectDir::new(project), env);
        options.handle_signals = false;
        options.log = None;
        options.insecure = true;
        options.policy.pass = Some(pass);
        options.hallpass_state_dir = Some(StateDir::new(state_dir));
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            engine::run(options, |started| {
                tx.send(started.clone()).expect("send started engine");
            })
        });
        let started = rx.recv_timeout(GUARD).expect("engine started");
        Self { started, thread }
    }

    fn call(&self, command: &str, args: &Value) -> Result<Value, CommandError> {
        let mut conn = Connection::connect(
            &self.started.control_socket,
            &Hello::new(ClientKind::Cli, None),
            &ClientConfig::default(),
        )
        .expect("control socket");
        conn.call(
            command,
            args,
            Confirmation::Yes,
            &mut CollectItems::default(),
        )
        .map(|reply| reply.value)
    }

    fn replay(&self, http1: bool) -> Result<Value, CommandError> {
        self.call(
            "flows.replay",
            &json!({"flow": "1", "http1": http1, "session": "none"}),
        )
    }

    fn stop(self) {
        self.started.shutdown.request();
        self.thread
            .join()
            .expect("engine thread")
            .expect("engine stopped cleanly");
    }
}

#[test]
fn recorded_h2_defaults_to_h2_and_http1_override_reaches_the_peer_and_store() {
    let peer = Peer::start();
    let tmp = tempfile::tempdir().expect("fixture");
    let project = seed_project(tmp.path(), peer.addr.port());
    let engine = Running::start(tmp.path(), &project, peer.addr.port());

    let scope = engine.started.engine.scope.current();
    engine.started.engine.scope.replace(Scope::default());
    assert!(matches!(
        engine.replay(false),
        Err(error) if error.reason() == "out-of-scope"
    ));
    assert!(matches!(
        engine.call("requests.send", &json!({
            "method": "GET",
            "url": format!("https://{}/health", peer.addr),
            "http2": true,
            "session": "none",
        })),
        Err(error) if error.reason() == "out-of-scope"
    ));
    engine.started.engine.scope.replace((*scope).clone());

    let h2 = engine.replay(false).expect("HTTP/2 replay");
    assert_eq!(h2["parent"], 1, "{h2}");
    assert_eq!(h2["status"], 200, "{h2}");
    let h1 = engine.replay(true).expect("HTTP/1 replay");
    assert_eq!(h1["parent"], 1, "{h1}");
    assert_eq!(h1["status"], 200, "{h1}");
    assert_eq!(
        engine
            .started
            .engine
            .allocator
            .status()
            .expect("request ceiling")
            .spent,
        Some(2),
        "one pass unit per replay"
    );
    assert_eq!(peer.finish(), [Observed::Http2, Observed::Http1]);

    let reader = FlowReader::open(&ProjectDir::new(&project)).expect("flow reader");
    let replayed_h2 = reader.get(FlowId(2)).expect("read H2").expect("H2 flow");
    let replayed_h1 = reader.get(FlowId(3)).expect("read H1").expect("H1 flow");
    assert_eq!(
        replayed_h2.request_http_version(),
        Some(FlowHttpVersion::Http2)
    );
    assert_eq!(
        replayed_h1.request_http_version(),
        Some(FlowHttpVersion::Http1_1)
    );
    assert_eq!(
        replayed_h2
            .request_sent
            .as_ref()
            .and_then(|request| request.line.as_ref())
            .map(|line| line.version.as_bytes()),
        Some(b"HTTP/2".as_slice())
    );
    assert_eq!(
        replayed_h1
            .request_sent
            .as_ref()
            .and_then(|request| request.line.as_ref())
            .map(|line| line.version.as_bytes()),
        Some(b"HTTP/1.1".as_slice())
    );
    drop(reader);
    engine.stop();
}

/// bn-1j3ob: the setting is a replay's, so its error names it.
#[test]
fn a_replay_names_the_setting_for_too_many_header_bytes() {
    let peer = Peer::serving(|listener, config| {
        let (h2, _) = listener.accept().expect("accept the replay");
        vec![serve_h2(h2, config, 5)]
    });
    let tmp = tempfile::tempdir().expect("fixture");
    let project = seed_project(tmp.path(), peer.addr.port());
    let engine = Running::start(tmp.path(), &project, peer.addr.port());
    let reply = engine.replay(false);
    assert_eq!(peer.finish(), [Observed::Http2]);
    engine.stop();
    let reader = FlowReader::open(&ProjectDir::new(&project)).expect("flow reader");
    let flow = reader.get(FlowId(2)).expect("read").expect("a flow");
    let error = flow.error.as_deref().expect("a reason");
    for part in [
        "more header bytes than teapot takes over HTTP/2: 70254, and the limit is 65536",
        "proxy.h2-max-header-list-bytes sets it for replays",
    ] {
        assert!(error.contains(part), "{error}\n{reply:?}");
    }
}

/// Answers one HTTP/2 request once it has ended: its header blocks, the
/// trailers last.
fn serve_h2_whole(stream: TcpStream, config: Arc<ServerConfig>) -> Vec<Vec<(String, String)>> {
    let mut stream = tls(stream, config);
    let mut preface = [0_u8; CLIENT_PREFACE.len()];
    stream.read_exact(&mut preface).expect("client preface");
    write_frame(
        &mut stream,
        &Frame::Settings(SettingsFrame::new(Vec::new())),
    );
    let mut decoder = veilway_hpack::Decoder::new();
    let mut blocks = Vec::new();
    let stream_id = loop {
        let (kind, flags, stream_id, payload) = read_frame(&mut stream);
        if kind == 0x4 && flags & 0x1 == 0 {
            write_frame(&mut stream, &Frame::Settings(SettingsFrame::ack()));
        }
        if kind == 0x1 {
            let fields = decoder.decode(&payload).expect("a header block");
            let text = |b: Vec<u8>| String::from_utf8_lossy(&b).into_owned();
            blocks.push(
                fields
                    .into_iter()
                    .map(|(n, v)| (text(n), text(v)))
                    .collect(),
            );
        }
        if matches!(kind, 0x0 | 0x1) && flags & 0x1 != 0 {
            break stream_id;
        }
    };
    let mut encoder = veilway_hpack::Encoder::new();
    let block = encoder.encode([
        (b":status".as_slice(), b"200".as_slice()),
        (b"content-length".as_slice(), b"0".as_slice()),
    ]);
    write_frame(
        &mut stream,
        &Frame::Headers(HeadersFrame::new(stream_id, Bytes::from(block), true, true)),
    );
    blocks
}

/// bn-347dj (review cr-1ag8l5, th-eoqvc3): the reviewer's case. A trailer the
/// stored head names in `Connection` does not reach an origin over HTTP/2.
#[test]
fn a_replay_over_h2_sends_no_trailer_that_connection_names() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind TLS peer");
    let port = listener.local_addr().expect("peer address").port();
    let pki = LabPki::new(90, SystemClock::shared()).expect("lab PKI");
    let mut config = pki
        .server_config("127.0.0.1", Variant::Valid)
        .expect("server TLS");
    config.alpn_protocols = vec![b"h2".to_vec()];
    let served = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("one connection");
        serve_h2_whole(stream, Arc::new(config))
    });
    let mut flow = stored_h2(port);
    flow.request.headers.push("Connection", "X-Local-Token");
    flow.request.body = Some(teapot_core::flow::Body::complete_bytes(b"abc".to_vec()));
    let trailers = [("X-Local-Token", &b"secret"[..]), ("X-Sum", b"1")];
    flow.request.trailers = Some(trailers.into_iter().collect());
    let tmp = tempfile::tempdir().expect("fixture");
    let project = seed_flow(tmp.path(), &flow);
    let engine = Running::start(tmp.path(), &project, port);
    let sent = engine.replay(false).expect("HTTP/2 replay");
    assert_eq!(sent["status"], 200, "{sent}");
    let blocks = served.join().expect("peer");
    assert_eq!(blocks.len(), 2, "{blocks:?}");
    assert_eq!(blocks[1], [("x-sum".to_owned(), "1".to_owned())]);
    engine.stop();
}
