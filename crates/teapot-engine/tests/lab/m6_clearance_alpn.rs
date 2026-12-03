//! bn-inr9: a clearance is sent with the TLS ALPN offer it was earned with.
//!
//! The testbed's `/app/challenge/clearance` binds its cookie to the
//! `ClientHello` that earned it, ALPN list included, and answers a cookie
//! presented under any other hello with the challenge again. These cases run
//! the real testbed over TLS behind the real main listener (where a browser
//! earns the clearance by hand), a job listener bound to apply clearances,
//! and a job's own sends, and ask the route whether each later presentation
//! matched.

use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt as _;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::AsyncWriteExt as _;
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use hallpass::StateDir;
use teapot_api::registry::CommandError;
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::flow::{
    Destination, Headers, HttpVersion, Request, RequestLine, Scheme, Timing, WireBytes,
};
use teapot_core::mode::Mode;
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_core::session::{EgressIdentity, SessionRef, TransportGeneration};
use teapot_engine::allocator::{Allocator, SpendOn, StateDirSpender};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::challenge::{ChallengeStage, Challenges};
use teapot_engine::clearance::capture::ManualCapture;
use teapot_engine::clearance::{AlpnOffer, Clearances, FixedEgress};
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher};
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{GateSettings, RelayPolicy};
use teapot_engine::h2::driver::Limits;
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig};
use teapot_engine::obs::counters::Counters;
use teapot_engine::pipeline::stage::{Stage, StageSlot, Stages};
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::replay::{Message, ReplayClient, ReplayParts, ReplaySettings, Send as Replay};
use teapot_engine::sessions::stage::SessionStage;
use teapot_engine::sessions::{ListenerUse, SessionRequest, SessionSend, Sessions};
use teapot_engine::stop::StopController;
use teapot_engine::stream::read_some;
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::tls::intercept::Interception;
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::pki::{LabPki, Variant};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::{NetStream, VirtualNet};
use teapot_store::config::challenge::{Challenge, ChallengeConfig};

const PROXY: &str = "127.0.0.1:8080";
const JOB: &str = "127.0.0.1:8081";
const APP: &str = "app.example.test";
const APP_IP: &str = "192.0.2.10";
const UA: &str = "Mozilla/5.0 Fixture Browser/1";
const HINT: &str = "\"Fixture Browser\";v=\"1\"";
const ROUTE: &str = "/app/challenge/clearance";
const MAX_STEPS: u64 = 5_000_000;
const H2_HTTP1: &[&[u8]] = &[b"h2", b"http/1.1"];
const HTTP1: &[&[u8]] = &[b"http/1.1"];

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("address")
}

fn app() -> Destination {
    Destination {
        scheme: Scheme::Https,
        host: APP.to_owned(),
        port: 443,
    }
}

fn identity() -> EgressIdentity {
    EgressIdentity::direct(
        TransportGeneration::parse("00000000000000000000000000000001").expect("generation"),
        UpstreamBackend::Native,
    )
}

fn pass_text() -> String {
    format!(
        r#"format = 1
id = "clearance-alpn-lab"
name = "clearance alpn lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "2030-01-01T01:00:00Z"
revoked = false

[[destination]]
label = "app"
address = "{APP_IP}"
protocol = "tcp"
ports = [443]
names = ["{APP}"]
"#
    )
}

/// The ALPN protocols each TLS hello to the app offered, in order.
type Offers = Arc<Mutex<Vec<Vec<Vec<u8>>>>>;

/// The app's certificate resolver, noting what each hello offered first.
#[derive(Debug)]
struct NoteOffers {
    inner: Arc<dyn rustls::server::ResolvesServerCert>,
    offers: Offers,
}

impl rustls::server::ResolvesServerCert for NoteOffers {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let offered = hello
            .alpn()
            .map_or_default(|protocols| protocols.map(<[u8]>::to_vec).collect());
        self.offers.lock().expect("offers").push(offered);
        self.inner.resolve(hello)
    }
}

fn offered(offers: &[Vec<Vec<u8>>]) -> Vec<Vec<&[u8]>> {
    offers
        .iter()
        .map(|offer| offer.iter().map(Vec::as_slice).collect())
        .collect()
}

/// One response as a client reads it off a kept-alive connection, by the
/// response's own framing (RFC 9112 6.3).
#[derive(Debug)]
struct Answer {
    status: u16,
    head: String,
    body: Vec<u8>,
    /// The body ran to the end of the connection: the response was
    /// close-delimited, or the connection closed before a whole response.
    until_close: bool,
}

/// Reads one response to a `method` request; `pending` holds bytes read past
/// the previous response.
async fn answer(client: &mut NetStream, pending: &mut Vec<u8>, method: &str) -> Answer {
    async fn more(client: &mut NetStream, pending: &mut Vec<u8>) -> bool {
        let mut buffer = [0_u8; 4096];
        match read_some(&mut *client, &mut buffer).await {
            Ok(0) | Err(_) => false,
            Ok(n) => {
                pending.extend_from_slice(&buffer[..n]);
                true
            }
        }
    }
    let closed = |status, head| Answer {
        status,
        head,
        body: Vec::new(),
        until_close: true,
    };
    let end = loop {
        if let Some(at) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        if !more(client, pending).await {
            return closed(0, String::from_utf8_lossy(pending).into_owned());
        }
    };
    let head = String::from_utf8_lossy(&pending[..end]).into_owned();
    pending.drain(..end);
    let status = status(head.as_bytes());
    let field = |name: &str| {
        head.lines().skip(1).find_map(|line| {
            let (n, v) = line.split_once(':')?;
            n.trim()
                .eq_ignore_ascii_case(name)
                .then(|| v.trim().to_ascii_lowercase())
        })
    };
    let mut body = Vec::new();
    if method == "HEAD" || status == 204 || status == 304 || status < 200 {
    } else if field("transfer-encoding").is_some_and(|te| te.ends_with("chunked")) {
        loop {
            let Some(line) = pending.windows(2).position(|w| w == b"\r\n") else {
                if !more(client, pending).await {
                    return closed(status, head);
                }
                continue;
            };
            let size = std::str::from_utf8(&pending[..line])
                .ok()
                .and_then(|text| usize::from_str_radix(text.split(';').next()?.trim(), 16).ok())
                .expect("a chunk size");
            if size == 0 {
                // The last chunk, any trailer fields, the final CRLF.
                let end = loop {
                    if let Some(at) = pending[line..].windows(4).position(|w| w == b"\r\n\r\n") {
                        break line + at + 4;
                    }
                    if !more(client, pending).await {
                        return closed(status, head);
                    }
                };
                pending.drain(..end);
                break;
            }
            while pending.len() < line + 2 + size + 2 {
                if !more(client, pending).await {
                    return closed(status, head);
                }
            }
            body.extend_from_slice(&pending[line + 2..line + 2 + size]);
            pending.drain(..line + 2 + size + 2);
        }
    } else if let Some(length) = field("content-length") {
        let length: usize = length.parse().expect("a Content-Length");
        while pending.len() < length {
            if !more(client, pending).await {
                return closed(status, head);
            }
        }
        body = pending.drain(..length).collect();
    } else {
        while more(client, pending).await {}
        return Answer {
            status,
            head,
            body: std::mem::take(pending),
            until_close: true,
        };
    }
    Answer {
        status,
        head,
        body,
        until_close: false,
    }
}

/// One request for the clearance route through a proxy listener, absolute
/// form, as a browser sends it; the response head and its decoded body.
/// bn-nfl4: the response is read by its own framing ([`answer`]), as a
/// browser reads it: a response relayed from an h2 origin is chunked, and a
/// reader that knows only Content-Length waits for a close that a kept-alive
/// connection never makes.
async fn through(
    client: &mut NetStream,
    cookie: Option<&str>,
    capability: Option<&str>,
    extra: &str,
) -> Vec<u8> {
    let cookie = cookie.map_or_else(String::new, |value| format!("Cookie: {value}\r\n"));
    let capability = capability.map_or_else(String::new, |value| {
        format!("X-Teapot-Capture: {value}\r\n")
    });
    let connection = if extra.contains("Connection:") {
        ""
    } else {
        "Connection: keep-alive\r\n"
    };
    let request = format!(
        "GET https://{APP}{ROUTE} HTTP/1.1\r\nHost: {APP}\r\nUser-Agent: {UA}\r\nSec-CH-UA: {HINT}\r\n{cookie}{capability}{extra}{connection}\r\n"
    );
    client.write_all(request.as_bytes()).await.expect("write");
    let answer = answer(client, &mut Vec::new(), "GET").await;
    let mut response = answer.head.into_bytes();
    response.extend_from_slice(&answer.body);
    response
}

fn js_cookie(response: &[u8]) -> String {
    let text = std::str::from_utf8(response).expect("fixture response is text");
    let value = text
        .split("document.cookie='teapot_clearance=")
        .nth(1)
        .and_then(|rest| rest.split(';').next())
        .unwrap_or_else(|| panic!("JavaScript clearance token in {text}"));
    format!("teapot_clearance={value}")
}

fn status(response: &[u8]) -> u16 {
    String::from_utf8_lossy(response)
        .split(' ')
        .nth(1)
        .and_then(|status| status.parse().ok())
        .unwrap_or(0)
}

/// A job's own send of the clearance route: no cookie, no User-Agent of
/// its own. The clearance supplies both; `http2` is off, as on every job
/// send.
fn job_send() -> Replay {
    let mut headers = Headers::default();
    headers.push("Host", APP);
    let raw = format!("GET {ROUTE} HTTP/1.1\r\nHost: {APP}\r\n\r\n");
    let request = Request {
        line: Some(RequestLine {
            method: WireBytes::from("GET"),
            target: WireBytes::from(ROUTE),
            version: HttpVersion::Http11,
        }),
        headers,
        body: None,
        trailers: None,
        raw_head: WireBytes(raw.into_bytes()),
        anomalies: Vec::new(),
        timing: Timing::starting(time::OffsetDateTime::UNIX_EPOCH),
    };
    let send = Replay::replay(
        Message::Request {
            request: Box::new(request),
            body: None,
        },
        app(),
        None,
    );
    assert!(!send.http2, "a job send offers http/1.1 only by itself");
    send
}

/// What a scenario drives.
struct Ctl {
    net: VirtualNet,
    /// The armed browser capture's capability on the main listener.
    capability: String,
    /// A job's sends, sharing the engine's clearances.
    sender: SessionSend<ScriptedResolver, VirtualNet>,
}

impl Ctl {
    /// A browser on the main listener meets the challenge, runs its script
    /// and sends the cookie on: the armed capture records the clearance.
    /// The two responses.
    async fn earn(&self) -> (Vec<u8>, Vec<u8>) {
        let mut browser = self.net.client(addr(PROXY)).expect("browser");
        let challenged = through(&mut browser, None, Some(&self.capability), "").await;
        let cookie = js_cookie(&challenged);
        let passed = through(&mut browser, Some(&cookie), Some(&self.capability), "").await;
        (challenged, passed)
    }

    /// One request through the job listener, which applies the clearance.
    async fn relayed(&self, extra: &str) -> Vec<u8> {
        let mut client = self.net.client(addr(JOB)).expect("job client");
        through(&mut client, None, None, extra).await
    }

    /// One job send (on the fixed diagnostic `backend` when given): the
    /// status, or the refusal's code and text.
    async fn job_send(
        &self,
        cx: &Cx,
        backend: Option<UpstreamBackend>,
    ) -> Result<u16, (String, String)> {
        let mut send = job_send();
        send.backend = backend;
        self.sender
            .send(cx, SessionRequest::new(send, None))
            .await
            .map(|reply| {
                reply
                    .replayed
                    .last()
                    .and_then(|hop| hop.status)
                    .unwrap_or(0)
            })
            .map_err(|error| {
                let command = CommandError::from(&error);
                (command.reason().to_owned(), error.to_string())
            })
    }
}

/// The request heads an origin read, in order.
type Heads = Arc<Mutex<Vec<String>>>;

/// What answers at `APP`.
enum Origin {
    /// The real testbed, answering HTTP/1.1 whatever the hello offered.
    Testbed,
    /// The real testbed, selecting `h2` when the hello offers it; each
    /// connection, with the protocol it settled on, is noted.
    TestbedH2(teapot_testbed::server::Recorder),
    /// An HTTP/1.1 origin that answers its first connection's first
    /// request, keeps it alive, and closes it unanswered at its second; every
    /// later connection is answered.
    DropsSecondRequest(Heads),
}

const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";

/// [`Origin::DropsSecondRequest`], one connection at a time.
async fn drops_second_request<L>(listener: L, acceptor: asupersync::tls::TlsAcceptor, heads: Heads)
where
    L: asupersync::net::tcp::TcpListenerApi,
    L::Stream: Unpin,
{
    use asupersync::io::AsyncReadExt as _;
    let mut connection = 0_usize;
    while let Ok((stream, _)) = listener.accept().await {
        connection += 1;
        let Ok(mut tls) = acceptor.accept(stream).await else {
            continue;
        };
        let mut pending = Vec::new();
        let mut buffer = [0_u8; 4096];
        let mut answered = 0_usize;
        'requests: loop {
            while !pending.windows(4).any(|w| w == b"\r\n\r\n") {
                match tls.read(&mut buffer).await {
                    Ok(0) | Err(_) => break 'requests,
                    Ok(n) => pending.extend_from_slice(&buffer[..n]),
                }
            }
            let end = pending
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("a whole head")
                + 4;
            let head: Vec<u8> = pending.drain(..end).collect();
            heads
                .lock()
                .expect("heads")
                .push(String::from_utf8_lossy(&head).into_owned());
            if connection == 1 && answered == 1 {
                break;
            }
            if tls.write_all(OK).await.is_err() {
                break;
            }
            answered += 1;
        }
        let _ = tls.shutdown().await;
    }
}

/// [`run_at`] with the testbed answering.
fn run<T, F, Fut>(
    seed: u64,
    clearances: &Clearances,
    main_http2: bool,
    scenario: F,
) -> (T, Vec<Vec<Vec<u8>>>)
where
    T: Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    run_at(seed, clearances, main_http2, Origin::Testbed, scenario)
}

/// Runs `scenario` against `origin` at `APP`. The main listener has
/// `proxy.http2` set to `main_http2` and an armed manual capture; the job
/// listener has `proxy.http2` on and applies clearances. Every hello the app
/// saw is noted, in order.
#[allow(
    clippy::too_many_lines,
    reason = "the testbed, both listeners and a job's sender are built and torn down together"
)]
fn run_at<T, F, Fut>(
    seed: u64,
    clearances: &Clearances,
    main_http2: bool,
    origin: Origin,
    scenario: F,
) -> (T, Vec<Vec<Vec<u8>>>)
where
    T: Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let clock = LabClock::default().shared();
    let pki = LabPki::new(seed, clock.clone()).expect("origin pki");
    let root = pki.root().cert_der().to_vec();
    let offers = Offers::default();
    let mut app_tls = pki.server_config(APP, Variant::Valid).expect("app tls");
    // The app answers HTTP/1.1 whatever is offered unless it is the h2
    // testbed; what each hello offered is what is asked.
    app_tls.alpn_protocols = match origin {
        Origin::TestbedH2(_) => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        _ => vec![b"http/1.1".to_vec()],
    };
    app_tls.cert_resolver = Arc::new(NoteOffers {
        inner: Arc::clone(&app_tls.cert_resolver),
        offers: Arc::clone(&offers),
    });
    let acceptor = asupersync::tls::TlsAcceptor::new(app_tls);
    let net = VirtualNet::new();
    let resolver = || {
        Arc::new(ScriptedResolver::new().script(
            APP,
            [Step::answer([APP_IP.parse::<IpAddr>().expect("app ip")])],
        ))
    };

    let challenge_config = Challenge {
        clearance_cookies: Some(BTreeMap::from([(
            "cloudflare".to_owned(),
            vec!["teapot_clearance".to_owned()],
        )])),
        ..Challenge::default()
    };
    let (manual, capability) =
        ManualCapture::for_mode(clearances.clone(), &challenge_config, &Mode::Regular)
            .expect("capture config")
            .expect("regular mode captures")
            .arm(clock.monotonic())
            .expect("capability");
    let capability = capability.header_value().to_owned();

    let dir = tempfile::tempdir().expect("dir");
    let pass_path = dir.path().join("engagement.pass.toml");
    std::fs::write(&pass_path, pass_text()).expect("write pass");
    std::fs::set_permissions(&pass_path, std::fs::Permissions::from_mode(0o600))
        .expect("pass mode");
    let gate = load::open(
        Some(&PassLocation {
            path: pass_path,
            source: PassSource::Flag,
        }),
        GateSettings {
            relay: RelayPolicy::Block,
            required: true,
        },
        clock.clone(),
    );
    let mut scope = Scope::default();
    assert_eq!(
        scope.add(ScopeEntry::parse(APP).expect("scope entry")),
        Ok(true)
    );
    gate.scope().replace(scope);
    let state = StateDir::new(dir.path().join("state").join("hallpass"));

    let sessions = Sessions::new(clock.clone());
    sessions.bind_listener(addr(JOB), SessionRef::Anon, ListenerUse::Apply);
    let job_stages = Stages::new(vec![(
        StageSlot::Session,
        Arc::new(SessionStage::new(sessions.clone()).with_clearances(clearances.clone()))
            as Arc<dyn Stage>,
    )]);
    let main_stages = Stages::new(vec![(
        StageSlot::Classify,
        Arc::new(ChallengeStage::new(Challenges::bundled(
            ChallengeConfig::default(),
        ))) as Arc<dyn Stage>,
    )]);
    let http2 = |on: bool| on.then(Limits::default);
    let sender_clearances = clearances.clone();

    let lab_net = net;
    let out = Lab::new("m6-clearance-alpn")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(seed, move |cx| async move {
            let _dir = dir;
            let net = lab_net;
            let peers = net.start(&cx).expect("peers");
            let origin_listener = net.listen(sock(APP_IP, 443));
            let mut origin = cx
                .spawn(move |scx| async move {
                    name_task(&scx, "origin-tls");
                    match origin {
                        Origin::Testbed => {
                            teapot_testbed::server::serve(
                                scx,
                                origin_listener,
                                Some(acceptor),
                                teapot_testbed::server::Recorder::new(),
                            )
                            .await;
                        }
                        Origin::TestbedH2(recorder) => {
                            teapot_testbed::server::serve(
                                scx,
                                origin_listener,
                                Some(acceptor),
                                recorder,
                            )
                            .await;
                        }
                        Origin::DropsSecondRequest(heads) => {
                            drops_second_request(origin_listener, acceptor, heads).await;
                        }
                    }
                })
                .expect("spawn origin");

            let settings = ConnSettings {
                upstream_timeout: Duration::from_secs(9),
                ..ConnSettings::new(Duration::from_secs(5), Duration::from_secs(30))
            };
            let upstream_tls = || {
                UpstreamTls::new(clock.clone(), &TrustSettings::only(vec![root.clone()]))
                    .expect("upstream tls")
            };
            let mut main = ConnContext {
                clearance_capture: Some(manual),
                interception: Arc::new(Interception::default().with_http2(http2(main_http2))),
                ..ConnContext::new(clock.clone(), resolver(), Arc::new(net.clone()), settings)
            }
            .with_relay(RelayParts {
                tls: Some(upstream_tls()),
                ..RelayParts::new(Arc::new(gate.clone()), vec![addr(PROXY), addr(JOB)])
            });
            main.streaming.stages = main_stages;
            let mut job = main.sibling(None);
            job.interception = Arc::new(Interception::default().with_http2(http2(true)));
            job.streaming.stages = job_stages;

            let stop = StopController::new(gate.clone(), clock.clone());
            let window = Window::new(
                gate.clone(),
                stop.clone(),
                clock.clone(),
                RequestTime::default(),
            );
            let allocator = Allocator::with(
                &gate,
                &stop,
                &clock,
                Arc::new(StateDirSpender(state)),
                SpendOn::Caller,
            );
            let connector = RelayParts {
                tls: Some(upstream_tls()),
                ..RelayParts::new(Arc::new(gate.clone()), Vec::new())
            }
            .connector(&clock, &resolver(), &Arc::new(net.clone()), &settings);
            let client = ReplayClient::new(ReplayParts {
                connector: Arc::new(connector),
                gate: gate.clone(),
                window,
                allocator,
                capture: None,
                bus: EventBus::new(BusConfig::default(), Counters::shared()),
                clock: clock.clone(),
                settings: ReplaySettings::new(RequestTime::default()),
            });
            let sender = SessionSend::new(client, sessions).with_clearances(sender_clearances);

            let shutdown = Arc::new(ShutdownController::new());
            let mut serving = Vec::new();
            for (at, ctx) in [(PROXY, main), (JOB, job)] {
                let listener = net.listen(addr(at));
                let mut stopped = shutdown.subscribe();
                let ctx = Arc::new(ctx);
                serving.push(
                    cx.spawn(move |scx| async move {
                        name_task(&scx, "proxy");
                        listener::serve(
                            &scx,
                            listener,
                            Arc::new(Dispatcher),
                            ctx,
                            ServeConfig {
                                max_connections: 8,
                                shutdown_grace: Duration::from_secs(1),
                                regions: RegionMode::Shared,
                            },
                            Arc::new(ListenerStats::default()),
                            async move { stopped.wait().await },
                        )
                        .await
                    })
                    .expect("spawn listener"),
                );
            }
            let ctl = Ctl {
                net: net.clone(),
                capability,
                sender,
            };
            let out = scenario(cx.clone(), ctl).await;
            sleep(cx.now(), Duration::from_millis(50)).await;
            shutdown.shutdown();
            for mut task in serving {
                let report = task.join(&cx).await.expect("listener").expect("serve");
                assert!(report.quiescent, "{report:?}");
            }
            peers.stop(&cx).await;
            origin.abort();
            let _ = origin.join(&cx).await;
            out
        })
        .output;
    let offers = offers.lock().expect("offers").clone();
    (out, offers)
}

fn clearances() -> Clearances {
    let clearances = Clearances::memory(LabClock::default().shared());
    clearances.bind_egress_provider(Arc::new(FixedEgress::new(identity())));
    clearances
}

/// (a) A browser earns the clearance on the main listener with
/// `proxy.http2` on, so its hello offered `h2, http/1.1`. A job's send, which
/// offers `http/1.1` only by itself, makes the earned offer when it presents
/// the clearance, and the route accepts it. Without bn-inr9 the job send
/// offered `http/1.1` and the route answered with the challenge again.
#[test]
fn an_h2_earned_clearance_is_sent_by_a_job_with_the_offer_it_was_earned_with() {
    let clearances = clearances();
    let ((challenged, passed, sent), offers) =
        run(4_101, &clearances, true, |cx, ctl| async move {
            let (challenged, passed) = ctl.earn().await;
            let sent = ctl.job_send(&cx, None).await;
            let diagnostic = ctl.job_send(&cx, Some(UpstreamBackend::Native)).await;
            (challenged, passed, (sent, diagnostic))
        });
    let (sent, diagnostic) = sent;
    assert_eq!(status(&challenged), 403, "{challenged:?}");
    assert_eq!(status(&passed), 200, "{passed:?}");
    let mut headers = Headers::new();
    let applied = clearances
        .apply(&app(), &mut headers)
        .expect("binding matches")
        .expect("recorded clearance");
    assert_eq!(applied.alpn(), AlpnOffer::H2Http1);
    assert_eq!(
        applied.egress(),
        &identity().with_alpn(AlpnOffer::H2Http1),
        "the provider's route and the earning hello's offer"
    );
    assert_eq!(
        sent,
        Ok(200),
        "the job send presented the clearance under its earning hello"
    );
    // A send on a fixed diagnostic backend cannot negotiate h2, so it is
    // refused, with the reason, before any dial.
    let (code, text) = diagnostic.expect_err("the diagnostic send is refused");
    assert_eq!(code, "clearance-alpn-unavailable", "{text}");
    assert!(text.contains("h2,http/1.1"), "{text}");
    assert!(text.contains("diagnostic backend"), "{text}");
    let offers = offered(&offers);
    assert_eq!(
        offers.len(),
        2,
        "the browser's hello, then the job's: {offers:?}"
    );
    assert!(
        offers.iter().all(|offer| offer == H2_HTTP1),
        "every hello made the earning offer: {offers:?}"
    );
}

/// (b) A clearance earned with the `http/1.1` offer every solve makes
/// (bn-2w8r; here a browser on a main listener with `proxy.http2` off makes
/// it) and applied by a job listener's relay with `proxy.http2` on is sent
/// with `http/1.1` only, and the route accepts it. Without bn-inr9 the relay
/// offered `h2` too and the route answered with the challenge again.
#[test]
fn an_http1_earned_clearance_is_relayed_with_http1_only_on_an_h2_listener() {
    let clearances = clearances();
    let ((challenged, passed, relayed), offers) =
        run(4_102, &clearances, false, |_cx, ctl| async move {
            let (challenged, passed) = ctl.earn().await;
            let relayed = ctl.relayed("").await;
            (challenged, passed, relayed)
        });
    assert_eq!(status(&challenged), 403, "{challenged:?}");
    assert_eq!(status(&passed), 200, "{passed:?}");
    let mut headers = Headers::new();
    let applied = clearances
        .apply(&app(), &mut headers)
        .expect("binding matches")
        .expect("recorded clearance");
    assert_eq!(applied.alpn(), AlpnOffer::Http1);
    assert_eq!(
        status(&relayed),
        200,
        "the relay presented the clearance under its earning hello: {}",
        String::from_utf8_lossy(&relayed)
    );
    let offers = offered(&offers);
    assert!(!offers.is_empty(), "{offers:?}");
    assert!(
        offers.iter().all(|offer| offer == HTTP1),
        "every hello made the earning offer: {offers:?}"
    );
}

/// A relayed request that cannot make the earned `h2` offer is refused
/// before any dial, with the reason, and the app sees no hello for it.
#[test]
fn a_relayed_upgrade_that_cannot_make_the_earned_h2_offer_is_refused_unsent() {
    let clearances = clearances();
    let ((passed, refused), offers) = run(4_103, &clearances, true, |_cx, ctl| async move {
        let (_, passed) = ctl.earn().await;
        let refused = ctl
            .relayed(
                "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
            )
            .await;
        (passed, refused)
    });
    assert_eq!(status(&passed), 200, "{passed:?}");
    let text = String::from_utf8_lossy(&refused);
    assert_eq!(status(&refused), 403, "{text}");
    assert!(text.contains("clearance-alpn-unavailable"), "{text}");
    assert!(text.contains("h2,http/1.1"), "{text}");
    assert!(text.contains("upgrade"), "{text}");
    assert!(
        !text.contains("teapot_clearance="),
        "the refusal carries no credential: {text}"
    );
    let offers = offered(&offers);
    assert!(offers.iter().all(|offer| offer == H2_HTTP1), "{offers:?}");
}

/// A clearance stored before teapot recorded the ALPN offer is refused by
/// name on every send that would carry it; nothing reaches the app.
#[test]
fn a_clearance_stored_without_an_alpn_offer_is_refused_and_never_sent() {
    let tmp = tempfile::tempdir().expect("tmp");
    let dir = teapot_store::project::ProjectDir::new(tmp.path());
    {
        let acquired = dir.acquire("clearance-alpn-legacy").expect("project");
        let conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("write");
        teapot_store::clearances::replace(
            &conn,
            teapot_core::session::Clearance {
                record_id: teapot_core::session::ClearanceRecordId::from_bytes([7; 16]),
                host: APP.to_owned(),
                cookies: BTreeMap::from([(
                    "teapot_clearance".to_owned(),
                    teapot_core::session::Secret::new("old-marker"),
                )]),
                user_agent: teapot_core::session::Secret::new(UA),
                client_hints: BTreeMap::new(),
                earned_at: time::OffsetDateTime::from_unix_timestamp(10).expect("time"),
                expires_at: None,
                // As an egress-v2 row reads back: the route, no offer.
                egress: "egress-v2|00000000000000000000000000000001|direct|native"
                    .parse()
                    .expect("an old row reads"),
            },
        )
        .expect("old row");
    }
    let acquired = dir.acquire("clearance-alpn-legacy").expect("project");
    let mut store = teapot_store::budget::CaptureSupervisor::start(
        teapot_store::budget::SupervisorParts {
            dir: dir.clone(),
            writer: teapot_store::writer::WriterConfig::default(),
            blobs: teapot_store::blob::BlobConfig::default(),
            budget: teapot_store::config::budget::BudgetConfig {
                max_store: 64 * 1024 * 1024,
                min_free: 16 * 1024 * 1024,
                check_interval: Duration::from_secs(600),
                ..teapot_store::config::budget::BudgetConfig::default()
            },
            probes: Arc::new(teapot_store::budget::SystemProbes),
            clock: Arc::new(|| time::OffsetDateTime::UNIX_EPOCH + time::Duration::days(20_000)),
            gate: teapot_store::backup::GcGate::new(),
        },
        &acquired.lock,
    )
    .map(Some)
    .expect("supervisor");
    let clearances = teapot_engine::clearance::start(
        &dir,
        store.as_ref().expect("running").handle(),
        LabClock::default().shared(),
    );
    clearances.bind_egress_provider(Arc::new(FixedEgress::new(identity())));
    assert_eq!(
        clearances.hosts(),
        vec![APP.to_owned()],
        "the old row loads"
    );

    let ((relayed, sent), offers) = run(4_104, &clearances, true, |cx, ctl| async move {
        let relayed = ctl.relayed("").await;
        let sent = ctl.job_send(&cx, None).await;
        (relayed, sent)
    });
    let text = String::from_utf8_lossy(&relayed);
    assert_eq!(status(&relayed), 403, "{text}");
    assert!(text.contains("earn it again"), "{text}");
    assert!(!text.contains("old-marker"), "{text}");
    let (code, text) = sent.expect_err("the job send is refused");
    assert_eq!(code, "clearance-alpn-unrecorded", "{text}");
    assert!(text.contains("earn it again"), "{text}");
    assert!(offers.is_empty(), "nothing reached the app: {offers:?}");
    drop(clearances);
    if let Some(store) = store.take() {
        store.shutdown().expect("writer");
    }
}

/// The review's retry case (cr-3ei6kr): a clearance earned with `h2` whose
/// connection negotiated HTTP/1.1 is pooled; the reused connection closes
/// unanswered, and the fresh retry offers `h2,http/1.1` again, as the
/// clearance was earned. Before the fix the retry's hello offered
/// `http/1.1` only and carried the clearance.
#[test]
fn a_fresh_retry_of_an_h2_earned_clearance_makes_the_h2_offer_again() {
    let clearances = clearances();
    clearances
        .record(
            &app(),
            teapot_engine::clearance::CapturedClearance {
                cookies: BTreeMap::from([(
                    "teapot_clearance".to_owned(),
                    teapot_core::session::Secret::new("retry-marker"),
                )]),
                user_agent: teapot_core::session::Secret::new(UA),
                client_hints: BTreeMap::new(),
                earned_at: time::OffsetDateTime::UNIX_EPOCH,
                expires_at: None,
                alpn: AlpnOffer::H2Http1,
            },
        )
        .expect("record");
    let heads = Heads::default();
    let ((first, second), offers) = run_at(
        4_105,
        &clearances,
        true,
        Origin::DropsSecondRequest(Arc::clone(&heads)),
        |_cx, ctl| async move {
            let first = ctl.relayed("").await;
            let second = ctl.relayed("").await;
            (first, second)
        },
    );
    assert_eq!(status(&first), 200, "{}", String::from_utf8_lossy(&first));
    assert_eq!(status(&second), 200, "{}", String::from_utf8_lossy(&second));
    let heads = heads.lock().expect("heads").clone();
    assert_eq!(
        heads.len(),
        3,
        "the first, the second unanswered, its retry: {heads:?}"
    );
    assert!(
        heads
            .iter()
            .all(|head| head.contains("teapot_clearance=retry-marker")),
        "{heads:?}"
    );
    assert_eq!(
        offered(&offers),
        vec![H2_HTTP1.to_vec(), H2_HTTP1.to_vec()],
        "the pooled connection's hello, then the retry's"
    );
}

/// bn-nfl4: behind the main listener with `proxy.http2` on, an origin that
/// selects `h2` answers each request of one kept-alive HTTP/1.1 client
/// connection, and the client connection stays open after each response: a
/// body of known length, an empty one (`204`, and `HEAD`), and a body whose
/// length the h2 response does not declare, which is relayed chunked. Every
/// response is self-delimiting; none is closed to end it. (A streamed body
/// of known length is relayed chunked too, so HTTP/2 trailers can follow
/// it; the reader here, like a browser, reads either framing.)
#[test]
fn a_kept_alive_client_connection_survives_every_response_from_an_h2_origin() {
    let clearances = clearances();
    let recorder = teapot_testbed::server::Recorder::new();
    let (answers, offers) = run_at(
        4_106,
        &clearances,
        true,
        Origin::TestbedH2(recorder.clone()),
        |_cx, ctl| async move {
            let mut client = ctl.net.client(addr(PROXY)).expect("client");
            let mut pending = Vec::new();
            let mut answers = Vec::new();
            for (method, path) in [
                ("GET", "/hello"),
                ("GET", "/status?code=204"),
                ("HEAD", "/hello"),
                ("GET", "/chunked?chunks=3&size=5"),
                ("GET", "/hello"),
            ] {
                let request = format!(
                    "{method} https://{APP}{path} HTTP/1.1\r\nHost: {APP}\r\nUser-Agent: {UA}\r\n\r\n"
                );
                if client.write_all(request.as_bytes()).await.is_err() {
                    break;
                }
                let answer = answer(&mut client, &mut pending, method).await;
                let until_close = answer.until_close;
                answers.push(answer);
                if until_close {
                    break;
                }
            }
            answers
        },
    );
    let statuses: Vec<u16> = answers.iter().map(|a| a.status).collect();
    assert_eq!(statuses, vec![200, 204, 200, 200, 200], "{answers:#?}");
    assert!(
        answers
            .iter()
            .all(|a| !a.until_close && !a.head.to_ascii_lowercase().contains("connection: close")),
        "every response kept the client connection: {answers:#?}"
    );
    assert_eq!(answers[0].body, teapot_testbed::endpoints::plain::HELLO);
    assert!(answers[1].body.is_empty() && answers[2].body.is_empty());
    assert!(
        answers[2].head.to_ascii_lowercase().contains(&format!(
            "content-length: {}",
            teapot_testbed::endpoints::plain::HELLO.len()
        )),
        "HEAD keeps the declared length: {}",
        answers[2].head
    );
    assert!(
        answers[3]
            .head
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked"),
        "an undeclared h2 length is relayed chunked: {}",
        answers[3].head
    );
    assert_eq!(answers[3].body, b"abcdefghijklmno");
    assert_eq!(answers[4].body, teapot_testbed::endpoints::plain::HELLO);
    let offers = offered(&offers);
    assert!(
        !offers.is_empty() && offers.iter().all(|offer| offer == H2_HTTP1),
        "{offers:?}"
    );
    let connections = recorder.connections();
    assert!(
        connections
            .iter()
            .all(|conn| conn.alpn.as_deref() == Some("h2")),
        "the origin answered over h2: {connections:?}"
    );
    let requests: u64 = connections.iter().map(|conn| conn.requests).sum();
    assert_eq!(requests, 5, "{connections:?}");
}

/// bn-nfl4: the h2-leg branch of the manual capture
/// (`capture_clearance_after_dispatch`). A browser on the main listener with
/// `proxy.http2` on earns the clearance from an origin that selects `h2`: the
/// challenge and the cookie request share one kept-alive client connection,
/// each is relayed on an HTTP/2 stream, and the capture records the offer of
/// the HTTP/2 leg, `h2,http/1.1`. A job's later send carries the clearance
/// with that offer, and the route accepts it.
#[test]
fn an_h2_earned_clearance_is_captured_from_the_http2_leg_on_the_main_listener() {
    let clearances = clearances();
    let recorder = teapot_testbed::server::Recorder::new();
    let ((challenged, passed, sent), offers) = run_at(
        4_107,
        &clearances,
        true,
        Origin::TestbedH2(recorder.clone()),
        |cx, ctl| async move {
            let (challenged, passed) = ctl.earn().await;
            let sent = ctl.job_send(&cx, None).await;
            (challenged, passed, sent)
        },
    );
    assert_eq!(status(&challenged), 403, "{challenged:?}");
    assert_eq!(
        status(&passed),
        200,
        "the cookie request was answered on the challenge's client connection: {}",
        String::from_utf8_lossy(&passed)
    );
    let mut headers = Headers::new();
    let applied = clearances
        .apply(&app(), &mut headers)
        .expect("binding matches")
        .expect("recorded clearance");
    assert_eq!(applied.alpn(), AlpnOffer::H2Http1);
    assert_eq!(
        sent,
        Ok(200),
        "the job send presented the clearance under its earning hello"
    );
    let connections = recorder.connections();
    let browser = connections
        .first()
        .expect("the browser's origin connection");
    assert_eq!(
        browser.alpn.as_deref(),
        Some("h2"),
        "the capture read the HTTP/2 leg: {connections:?}"
    );
    assert_eq!(
        browser.requests, 2,
        "the challenge and the cookie request: {connections:?}"
    );
    let offers = offered(&offers);
    assert!(
        offers.len() >= 2,
        "the browser's hello, then the job's: {offers:?}"
    );
    assert!(
        offers.iter().all(|offer| offer == H2_HTTP1),
        "every hello made the earning offer: {offers:?}"
    );
}
