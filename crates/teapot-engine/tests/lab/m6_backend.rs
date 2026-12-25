//! bn-x7lj: Native backend selection preserves existing checked connections.

use std::ffi::OsStr;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::tcp::TcpListenerApi;
use teapot_api::registry::{CommandError, Exit};
use teapot_core::flow::connection::UpstreamBackend::{Impersonate, Native};
use teapot_core::flow::{
    ConnectionFacts, Destination, Headers, HttpVersion, Request, RequestLine,
    ResponseRepresentation, Scheme, Timing, WireBytes,
};
use teapot_core::names::canonical::{WireHost, canonicalize_authority};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::allocator::{Allocator, Draw};
use teapot_engine::dispatch::{ConnContext, ConnSettings};
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{GateSettings, RelayPolicy};
use teapot_engine::pipeline::provenance::ListenerRole;
use teapot_engine::relay::http1::{ConnInfo, RelayParts, serve_http1};
use teapot_engine::replay::hold::Rendezvous;
use teapot_engine::replay::{
    Message, ReplayClient, ReplayParts, ReplaySettings, Send as Replay, SendError, WIRE_UNKNOWN_TAG,
};
use teapot_engine::stop::StopController;
use teapot_engine::upstream::backend::{Backend, BackendChoice, BackendOpen, CheckedRequest};
use teapot_engine::upstream::connector::UpstreamStream;
use teapot_engine::upstream::dial::Dial;
use teapot_engine::upstream::gate_hook::CandidateSource;
use teapot_engine::upstream::proxy::{ProxyAuth, UpstreamProxy};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::Lab;
use teapot_lab::peer::{HttpPeer, Peer};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::{NetListener, NetStream, VirtualNet};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::upstream::Upstream;
use teapot_store::config::{Config, SECTIONS};
use teapot_store::open::open_read;
use teapot_store::project::ProjectDir;
use teapot_store::writer::WriterConfig;
use time::OffsetDateTime;

const ALT: &str = "alternate.example.test";
const NATIVE: &str = "native.example.test";
const DENIED: &str = "denied.example.test";
const ALT_IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 10));
const NATIVE_IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 11));
const DENIED_IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 12));
const ALT_ADDR: SocketAddr = SocketAddr::new(ALT_IP, 80);
const NATIVE_ADDR: SocketAddr = SocketAddr::new(NATIVE_IP, 80);
const DENIED_ADDR: SocketAddr = SocketAddr::new(DENIED_IP, 80);
const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
const TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(5),
    head: Duration::from_secs(5),
    body_idle: Duration::from_secs(5),
};
const PASS: &str = r#"
format = 1
id = "backend-lab"
name = "backend lab"
[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "2030-01-01T01:00:00Z"
revoked = false

[[destination]]
label = "alternate"
address = "192.0.2.10"
protocol = "tcp"
ports = 80
names = ["alternate.example.test"]

[[destination]]
label = "native"
address = "192.0.2.11"
protocol = "tcp"
ports = 80
names = ["native.example.test"]
"#;

#[derive(Debug)]
struct Call {
    host: WireHost,
    addr: SocketAddr,
    raw_head: Vec<u8>,
    headers: Headers,
}

struct Alternate {
    net: VirtualNet,
    calls: Arc<Mutex<Vec<Call>>>,
}

impl Backend<NetStream> for Alternate {
    fn open<'a>(&'a self, cx: &'a Cx, checked: CheckedRequest<'a>) -> BackendOpen<'a, NetStream> {
        let head = checked.request().expect("admitted HTTP head");
        self.calls.lock().expect("call log").push(Call {
            host: checked.target().host.clone(),
            addr: checked.addr(),
            raw_head: head.raw_head.0.clone(),
            headers: head.headers.clone(),
        });
        Box::pin(async move {
            let stream = self
                .net
                .dial(cx, checked.addr(), checked.remaining(cx))
                .await
                .expect("registered virtual peer");
            Ok(checked.connected_with_metadata(
                cx,
                UpstreamStream::Plain(stream),
                None,
                Some("firefox-151".to_owned()),
                Some(b"http/1.1".to_vec()),
            ))
        })
    }
}

type Context = ConnContext<ScriptedResolver, VirtualNet>;

struct World {
    net: VirtualNet,
    listener: NetListener,
    ctx: Context,
    replay: ReplayClient<ScriptedResolver, VirtualNet>,
}

struct Run {
    net: VirtualNet,
    calls: Vec<Call>,
    captured: Vec<(String, i64, ConnectionFacts, bool)>,
}

#[derive(Clone, Copy)]
enum BackendSetup {
    Fake,
    NativeOnly,
    UpstreamProxy,
}

fn host(text: &str) -> WireHost {
    canonicalize_authority(text.as_bytes()).expect("fixture host")
}

fn config(text: &str) -> Result<Config, teapot_store::config::ConfigError> {
    Config::parse_with(Path::new("config.toml"), text, SECTIONS)
}

fn choice(text: &str) -> BackendChoice {
    let settings = config(text)
        .expect("config")
        .section::<Upstream>()
        .expect("upstream section");
    BackendChoice::new(settings.rules().expect("backend rules"))
}

#[allow(
    clippy::too_many_lines,
    reason = "keeps the lab gate, relay and replay setup together"
)]
fn world<F, Fut>(setup: BackendSetup, scenario: F) -> Run
where
    F: FnOnce(Cx, World) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let dir = tempfile::tempdir().expect("fixture directory");
    let project = ProjectDir::new(dir.path());
    let acquired = project.acquire("backend-lab").expect("project lock");
    let clock = LabClock::default().shared();
    let path = dir.path().join("backend.pass.toml");
    std::fs::write(&path, PASS).expect("pass");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .expect("pass permissions");
    let gate = Arc::new(load::open(
        Some(&PassLocation {
            path,
            source: PassSource::Flag,
        }),
        GateSettings {
            required: true,
            relay: RelayPolicy::Block,
        },
        clock.clone(),
    ));
    let mut scope = Scope::default();
    for name in [ALT, NATIVE, DENIED] {
        assert_eq!(
            scope.add(ScopeEntry::parse(name).expect("scope entry")),
            Ok(true)
        );
    }
    gate.scope().replace(scope);
    let capture_clock = clock.clone();
    let capture = CaptureSupervisor::start(
        SupervisorParts {
            dir: project.clone(),
            writer: WriterConfig::default(),
            blobs: BlobConfig::default(),
            budget: BudgetConfig {
                max_store: 64 * 1024 * 1024,
                min_free: 16 * 1024 * 1024,
                ..BudgetConfig::default()
            },
            probes: Arc::new(SystemProbes),
            clock: Arc::new(move || capture_clock.now_utc()),
            gate: GcGate::new(),
        },
        &acquired.lock,
    )
    .expect("capture start");

    let net = VirtualNet::new();
    let listener = net.listen("127.0.0.1:8080".parse().expect("virtual listener address"));
    for addr in [ALT_ADDR, NATIVE_ADDR, DENIED_ADDR] {
        net.peer(addr, Peer::http(HttpPeer::new().respond(OK)));
    }
    let resolver = ScriptedResolver::new()
        // Reject the first address even for the right name, then admit the second.
        // The denied name is also refused at the second address.
        .script(ALT, [Step::answer([DENIED_IP, ALT_IP])])
        .script(NATIVE, [Step::answer([NATIVE_IP])])
        .script(DENIED, [Step::answer([DENIED_IP, ALT_IP])]);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let alternate = Arc::new(Alternate {
        net: net.clone(),
        calls: Arc::clone(&calls),
    });
    let backends = Arc::new(choice(
        "[upstream.backend]\n\"alternate.example.test\" = \"impersonate\"\n\"denied.example.test\" = \"impersonate\"",
    ));
    let upstream = match setup {
        BackendSetup::UpstreamProxy => Some(
            UpstreamProxy::new(
                "192.0.2.12",
                80,
                &[DENIED_IP],
                CandidateSource::Literal,
                Some(
                    ProxyAuth::parse(OsStr::new("relay-user:upstream-secret"))
                        .expect("fixture auth"),
                ),
            )
            .expect("proxy"),
        ),
        _ => None,
    };
    let dialer = Arc::new(net.clone());
    let settings = ConnSettings::new(Duration::from_secs(5), Duration::from_secs(5));
    let mut relay_parts = RelayParts::new(Arc::clone(&gate), Vec::new());
    relay_parts.backends = backends;
    relay_parts.upstream = upstream;
    let resolver = Arc::new(resolver);
    let connector = relay_parts.connector(&clock, &resolver, &dialer, &settings);
    let connector = Arc::new(match setup {
        BackendSetup::Fake | BackendSetup::UpstreamProxy => {
            connector.with_alternate_backend(alternate)
        }
        BackendSetup::NativeOnly => connector,
    });
    let mut ctx = ConnContext::new(clock.clone(), resolver, dialer, settings);
    ctx.gate = Arc::clone(&gate);
    ctx.connector = Arc::clone(&connector);
    ctx.capture = Some(capture.handle());
    let replay = ReplayClient::new(ReplayParts {
        connector,
        window: Window::new(
            (*gate).clone(),
            StopController::new((*gate).clone(), clock.clone()),
            clock.clone(),
            TIME,
        ),
        gate: (*gate).clone(),
        allocator: Allocator::off(),
        capture: Some(capture.handle()),
        bus: ctx.bus.clone(),
        clock,
        settings: ReplaySettings::new(TIME),
    });
    let lab_net = net.clone();
    Lab::new("backend").run(1, move |cx| async move {
        let peers = lab_net.start(&cx).expect("virtual peers");
        scenario(
            cx.clone(),
            World {
                net: lab_net,
                listener,
                ctx,
                replay,
            },
        )
        .await;
        peers.stop(&cx).await;
    });
    capture.shutdown().expect("capture commit");
    let conn = open_read(&project).expect("capture reader");
    let mut query = conn
        .prepare(
            "SELECT path, status, connection, EXISTS(SELECT 1 FROM messages m \
             WHERE m.flow_id = flows.id AND m.kind = 'request_sent' AND length(m.raw_head) = 0) \
             FROM flows WHERE state = 'complete' ORDER BY id",
        )
        .expect("capture query");
    let captured = query
        .query_map([], |row| {
            let facts: String = row.get(2)?;
            Ok((
                row.get(0)?,
                row.get(1)?,
                serde_json::from_str(&facts).expect("connection facts"),
                row.get(3)?,
            ))
        })
        .expect("captured flows")
        .collect::<Result<_, _>>()
        .expect("capture rows");
    let calls = std::mem::take(&mut *calls.lock().expect("call log"));
    Run {
        net,
        calls,
        captured,
    }
}

async fn relay(cx: &Cx, world: &World, name: &str, path: &str) -> String {
    let mut client = world
        .net
        .client(world.listener.addr())
        .expect("virtual client");
    let (server, _) = world.listener.accept().await.expect("virtual accept");
    let ctx = world.ctx.sibling(None);
    let mut task = cx
        .spawn(move |cx| async move {
            Box::pin(serve_http1(
                &cx,
                &ctx,
                server,
                ConnInfo {
                    facts: ConnectionFacts::default(),
                    role: ListenerRole::Main,
                    first: Vec::new(),
                    inside_tunnel: false,
                },
            ))
            .await
        })
        .expect("relay task");
    let request = format!(
        "GET http://{name}{path} HTTP/1.1\r\nhost: {name}\r\n\
         connection: close, x-relay-only\r\nproxy-authorization: Basic relay-secret\r\n\
         x-relay-only: nominated-secret\r\nauthorization: Bearer origin-token\r\n\r\n",
    );
    client
        .write_all(request.as_bytes())
        .await
        .expect("client write");
    let mut received = Vec::new();
    client
        .read_to_end(&mut received)
        .await
        .expect("client response");
    task.join(cx).await.expect("relay ended");
    String::from_utf8(received).expect("fixture response")
}

fn destination(name: &str) -> Destination {
    Destination {
        scheme: Scheme::Http,
        host: name.to_owned(),
        port: 80,
    }
}

fn replay(name: &str, path: &str) -> Replay {
    let mut headers = Headers::default();
    headers.push("host", name);
    headers.push("proxy-authorization", "Basic relay-secret");
    headers.push("connection", "x-relay-only");
    headers.push("x-relay-only", "nominated-secret");
    headers.push("authorization", "Bearer origin-token");
    let request = Request {
        line: Some(RequestLine {
            method: WireBytes::from("GET"),
            target: WireBytes::from(path),
            version: HttpVersion::Http11,
        }),
        headers,
        body: None,
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: Vec::new(),
        timing: Timing::starting(OffsetDateTime::UNIX_EPOCH),
    };
    Replay::replay(
        Message::Request {
            request: Box::new(request),
            body: None,
        },
        destination(name),
        None,
    )
}

fn checked_call(run: &Run, path: &str) {
    assert_eq!(run.calls.len(), 1, "{:?}", run.calls);
    let call = &run.calls[0];
    assert_eq!(call.host, host(ALT));
    assert_eq!(call.addr, ALT_ADDR);
    assert_eq!(call.headers.get(b"proxy-authorization"), None);
    assert_eq!(call.headers.get(b"x-relay-only"), None);
    assert_eq!(
        call.headers.get(b"authorization"),
        Some(&b"Bearer origin-token"[..])
    );
    let requests = run.net.handle(ALT_ADDR).requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].target, path);
    assert_eq!(call.raw_head, requests[0].head);
    let text = std::str::from_utf8(&call.raw_head).expect("fixture head");
    assert!(!text.contains("relay-secret"), "{text}");
    assert!(!text.contains("nominated-secret"), "{text}");
    run.net.assert_untouched(DENIED_ADDR);
}

fn captured(
    run: &Run,
    path: &str,
    addr: SocketAddr,
    backend: teapot_core::flow::connection::UpstreamBackend,
) {
    let (_, status, facts, rebuilt_head_omitted) = run
        .captured
        .iter()
        .find(|row| row.0 == path)
        .expect("complete flow");
    assert_eq!(*status, 200);
    assert_eq!(facts.server_addr, Some(addr));
    assert_eq!(facts.upstream_backend, Some(backend));
    if backend == Impersonate {
        assert_eq!(
            facts.response_representation(),
            ResponseRepresentation::ParsedRebuilt
        );
        assert_eq!(facts.upstream_profile.as_deref(), Some("firefox-151"));
        assert_eq!(
            facts.upstream_alpn.as_ref().map(WireBytes::as_bytes),
            Some(&b"http/1.1"[..])
        );
        assert!(facts.upstream_request_rebuilt);
        assert!(
            rebuilt_head_omitted,
            "a rebuilt request must not claim byte-exact raw head evidence"
        );
    } else {
        assert_eq!(
            facts.response_representation(),
            ResponseRepresentation::PhysicalUpstream
        );
        assert_eq!(facts.upstream_profile, None);
        assert_eq!(facts.upstream_alpn, None);
        assert!(!facts.upstream_request_rebuilt);
        assert!(!rebuilt_head_omitted);
    }
}

#[test]
fn relay_selects_after_name_and_address_checks_and_keeps_native_pooling() {
    let run = world(BackendSetup::Fake, |cx, world| async move {
        let alternate = relay(&cx, &world, ALT, "/alternate").await;
        assert!(
            alternate.starts_with("HTTP/1.1 200") && alternate.ends_with("\r\n\r\nok"),
            "{alternate}"
        );
        let denied = relay(&cx, &world, DENIED, "/denied").await;
        assert!(denied.starts_with("HTTP/1.1 403"), "{denied}");
        for path in ["/native", "/native-again"] {
            assert_eq!(relay(&cx, &world, NATIVE, path).await, alternate);
        }
    });
    checked_call(&run, "/alternate");
    let native = run.net.handle(NATIVE_ADDR).requests();
    assert_eq!(native.len(), 2);
    assert_eq!(
        native[0].head,
        format!(
            "GET /native HTTP/1.1\r\nhost: {NATIVE}\r\nconnection: keep-alive\r\n\
             authorization: Bearer origin-token\r\n\r\n",
        )
        .as_bytes()
    );
    assert_eq!(native[0].conn, native[1].conn);
    assert_eq!(run.captured.len(), 3);
    captured(&run, "/alternate", ALT_ADDR, Impersonate);
    captured(&run, "/native", NATIVE_ADDR, Native);
    captured(&run, "/native-again", NATIVE_ADDR, Native);
}

fn native_required(error: &SendError, operation: &str) {
    let command = CommandError::from(error);
    assert_eq!(command.exit(), Exit::Refused);
    assert_eq!(command.reason(), "native-required", "{error}");
    let reason = error.to_string();
    assert!(
        reason.contains(operation) && reason.contains("requires the native upstream backend"),
        "{reason}"
    );
}

#[test]
fn replay_uses_the_checked_head_and_refuses_alternate_raw_and_race() {
    let run = world(BackendSetup::Fake, |cx, world| async move {
        let raw = Replay::replay(
            Message::Raw(format!("GET /raw HTTP/1.1\r\nhost: {ALT}\r\n\r\n").into_bytes()),
            destination(ALT),
            None,
        );
        let refusal = world.replay.send(&cx, &raw).await.expect_err("raw refused");
        native_required(&refusal, "--raw");

        let checked = world
            .replay
            .checked(replay(ALT, "/race"))
            .expect("race request gate");
        let units = Allocator::off()
            .reserve(&cx, Draw::one())
            .await
            .expect("race unit");
        let rendezvous = Rendezvous::new(2, world.ctx.clock.clone());
        let ready = checked.ready(units, Some(rendezvous.slot()));
        let refusal = world
            .replay
            .send_ready(&cx, ready)
            .await
            .expect_err("race refused");
        native_required(&refusal, "race");

        let refused = world
            .replay
            .send(&cx, &replay(DENIED, "/denied"))
            .await
            .expect_err("gate refusal");
        assert_eq!(CommandError::from(&refused).exit(), Exit::Refused);
        assert!(
            refused.to_string().contains("every address was refused"),
            "{refused}"
        );
        let sent = world
            .replay
            .send(&cx, &replay(ALT, "/replay"))
            .await
            .expect("alternate response");
        let hop = sent.last().expect("one hop");
        assert!(hop.outcome.is_complete());
        assert_eq!(hop.status, Some(200));
        assert_eq!(hop.length, Some(2));
        assert!(hop.sent_bytes_known, "plain stream has exact byte evidence");
        assert!(hop.sent_bytes > 0, "the peer accepted a request");
        assert!(
            !hop.tags.iter().any(|tag| tag == WIRE_UNKNOWN_TAG),
            "plain stream must not be tagged wire-unknown: {hop:?}"
        );
        let requests = world.net.handle(ALT_ADDR).requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(hop.sent_bytes, requests[0].bytes() as u64);
    });
    checked_call(&run, "/replay");
    run.net.assert_untouched(NATIVE_ADDR);
    assert_eq!(run.captured.len(), 1);
    captured(&run, "/replay", ALT_ADDR, Impersonate);
}

#[test]
fn unavailable_backend_never_falls_back_or_receives_upstream_proxy_credentials() {
    for (setup, status, why) in [
        (
            BackendSetup::NativeOnly,
            // bn-228o: a refusal too, never a failed connect.
            "HTTP/1.1 403",
            "this teapot does not have the impersonate backend that alternate.example.test is set to",
        ),
        // bn-f05w8: the refusal names the proxy.
        (
            BackendSetup::UpstreamProxy,
            "HTTP/1.1 403",
            "teapot sends through the upstream proxy http://192.0.2.12:80, and this backend cannot send through a proxy",
        ),
    ] {
        let run = world(setup, move |cx, world| async move {
            let reply = relay(&cx, &world, ALT, "/unavailable").await;
            assert!(reply.starts_with(status), "{reply}");
            assert!(!reply.contains("upstream-secret"), "{reply}");
            let refusal = world
                .replay
                .send(&cx, &replay(ALT, "/unavailable"))
                .await
                .expect_err("alternate backend unavailable");
            let reason = refusal.to_string();
            assert!(reason.contains(why), "{reason}");
            assert!(
                reason.contains("teapot upstream backend unset alternate.example.test"),
                "{reason}"
            );
            assert!(!reason.contains("upstream-secret"), "{reason}");
        });
        assert!(run.calls.is_empty(), "{:?}", run.calls);
        assert!(run.captured.is_empty(), "{:?}", run.captured);
        run.net.assert_no_dials();
    }
}

#[test]
fn configuration_validates_names_and_overrides_only_the_exact_host() {
    let backends = choice(
        r#"
        [upstream.backend]
        "*.example.test" = "impersonate"
        "*.internal.example.test" = "native"
        "pinned.internal.example.test" = "impersonate"
    "#,
    );
    let pinned = host("pinned.internal.example.test");
    let other = host("other.internal.example.test");
    assert_eq!(backends.for_host(&host(ALT)), Impersonate);
    assert_eq!(backends.for_host(&host("example.test")), Native);
    assert_eq!(backends.for_host(&other), Native);
    assert_eq!(backends.for_host(&pinned), Impersonate);
    backends.set_override(pinned.clone(), Some(Native));
    assert_eq!(backends.for_host(&pinned), Native);
    assert_eq!(backends.for_host(&host(ALT)), Impersonate);
    backends.set_override(pinned.clone(), None);
    assert_eq!(backends.for_host(&pinned), Impersonate);
    assert_eq!(choice("").for_host(&pinned), Native);

    for (key, value) in [
        ("alternate.example.test", "unrecognized-setting"),
        ("https://alternate.example.test", "native"),
        ("alternate.example.test:80", "native"),
        ("ALT.example.test", "native"),
        ("*.192.0.2.10", "native"),
    ] {
        let bad = config(&format!("[upstream.backend]\n\"{key}\" = \"{value}\""))
            .expect_err("invalid upstream config");
        assert!(bad.to_string().contains("upstream.backend"), "{bad}");
        assert!(!bad.to_string().contains(key), "{bad}");
    }
    assert!(config("[upstream]\nmissing-key = true").is_err());
}
