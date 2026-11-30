//! Setup page through the proxy: `http://teapot.invalid/` (bn-ra2).
//!
//! Every scenario runs the engine's real `listener::serve` with the production
//! `Dispatcher` (so the proxy loop answers) on a `VirtualNet` listener, with a
//! counting resolver, a real gate (with and without a pass) and a real store.
//! What the client gets is compared byte for byte; "no dial" is the net's
//! ledger (`assert_no_dials`), "no lookup" the resolver's record, "not
//! captured" the store's flow table.

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use sha2::{Digest, Sha256};
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher, MinterSlot};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig};
use teapot_engine::obs::counters::CountersSnapshot;
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::setup_page::{CRT_PATH, DER_PATH, PEM_PATH};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::peer::{HttpPeer, Peer};
use teapot_lab::pki::LabPki;
use teapot_lab::resolver::ScriptedResolver;
use teapot_lab::vnet::{NetStream, VirtualNet};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::writer::WriterConfig;
use time::OffsetDateTime;

const PROXY: &str = "127.0.0.1:8080";
const ORIGIN: &str = "192.0.2.10:80";
const SEED: u64 = 7;

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("addr")
}

// ---- the store ---------------------------------------------------------------------

/// A project in a temporary directory with a running capture supervisor.
struct Store {
    _tmp: tempfile::TempDir,
    dir: ProjectDir,
    _acquired: Acquired,
    supervisor: Option<CaptureSupervisor>,
}

impl Store {
    fn start() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("setup-page-test").expect("acquire");
        let supervisor = CaptureSupervisor::start(
            SupervisorParts {
                dir: dir.clone(),
                writer: WriterConfig {
                    batch_window: Duration::from_millis(5),
                    ..WriterConfig::default()
                },
                blobs: BlobConfig::default(),
                budget: BudgetConfig {
                    max_store: 64 * 1024 * 1024,
                    min_free: 16 * 1024 * 1024,
                    check_interval: Duration::from_secs(600),
                    ..BudgetConfig::default()
                },
                probes: Arc::new(SystemProbes),
                clock: Arc::new(|| OffsetDateTime::UNIX_EPOCH + time::Duration::days(20_000)),
                gate: GcGate::new(),
            },
            &acquired.lock,
        )
        .expect("supervisor");
        Self {
            _tmp: tmp,
            dir,
            _acquired: acquired,
            supervisor: Some(supervisor),
        }
    }

    fn handle(&self) -> CaptureHandle {
        self.supervisor.as_ref().expect("running").handle()
    }

    /// Stops the writer (every record committed) and counts the flows.
    fn flow_count(&mut self) -> i64 {
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.shutdown().expect("writer");
        }
        let conn = open_read(&self.dir).expect("reader");
        conn.query_row("SELECT COUNT(*) FROM flows", (), |r| r.get(0))
            .expect("count")
    }
}

// ---- the world ---------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Opts {
    /// Attach a pass (relay blocked) to the gate.
    pass: bool,
    /// Put the CA in the minter slot.
    ca: bool,
}

const WITH_CA: Opts = Opts {
    pass: false,
    ca: true,
};

/// A pass valid around the lab's base date for `192.0.2.10:80`.
const fn pass_text() -> &'static str {
    r#"format = 1
id = "setup-lab"
name = "setup lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "2030-01-01T01:00:00Z"
revoked = false

[[destination]]
label = "app"
address = "192.0.2.10"
protocol = "tcp"
ports = [80]
names = ["app.example.test"]
"#
}

/// What a run gave.
struct Ran<T> {
    out: T,
    counters: CountersSnapshot,
    /// Every name the resolver was asked about.
    lookups: Vec<String>,
    root_pem: String,
    root_der: Vec<u8>,
}

/// Runs the engine with `opts`, the scenario `client` against the proxy, then
/// shuts down. Asserts the engine dialled nothing at all and stopped
/// quiescent: no scenario here may reach a peer.
fn run<T, F, Fut>(opts: Opts, capture: Option<CaptureHandle>, client: F) -> Ran<T>
where
    T: Send + 'static,
    F: FnOnce(Cx, VirtualNet) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = T> + Send + 'static,
{
    let net = VirtualNet::new();
    // A peer that must never be reached.
    net.peer(
        addr(ORIGIN),
        Peer::http(HttpPeer::new().respond(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")),
    );
    let resolver = ScriptedResolver::new();
    let seen = resolver.clone();
    let clock = LabClock::default().shared();
    let pki = LabPki::new(SEED, clock.clone()).expect("pki");
    let root_pem = pki.root().cert_pem().to_owned();
    let root_der = pki.root().cert_der().to_vec();
    let minter = pki.minter();
    let dir = tempfile::tempdir().expect("tempdir");
    let gate = if opts.pass {
        let path = dir.path().join("lab.pass.toml");
        std::fs::write(&path, pass_text()).expect("write pass");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let loaded = hallpass::load(&path).expect("load pass");
        Gate::bound(
            loaded,
            GateSettings {
                relay: RelayPolicy::Block,
                required: false,
            },
            clock.clone(),
        )
    } else {
        Gate::unbound(GateSettings::default(), clock.clone())
    };
    let lab_net = net.clone();
    let counters_out = Arc::new(std::sync::Mutex::new(None));
    let counters_in = Arc::clone(&counters_out);
    let run = Lab::new("setup page")
        .workers(2)
        .run(SEED, move |cx| async move {
            let peers = lab_net.start(&cx).expect("peers");
            let listener = lab_net.listen(addr(PROXY));
            let ctx = ConnContext {
                capture,
                minter: Arc::new(if opts.ca {
                    MinterSlot::new(minter)
                } else {
                    MinterSlot::default()
                }),
                ..ConnContext::new(
                    clock,
                    Arc::new(resolver),
                    Arc::new(lab_net.clone()),
                    ConnSettings::new(Duration::from_secs(5), Duration::from_secs(7)),
                )
            }
            .with_relay(RelayParts::new(Arc::new(gate), vec![addr(PROXY)]));
            let counters = Arc::clone(&ctx.counters);
            let stats = Arc::new(ListenerStats::default());
            let shutdown = Arc::new(ShutdownController::new());
            let mut rx = shutdown.subscribe();
            let mut serve = cx
                .spawn(move |scx| async move {
                    name_task(&scx, "serve");
                    listener::serve(
                        &scx,
                        listener,
                        Arc::new(Dispatcher),
                        Arc::new(ctx),
                        ServeConfig {
                            max_connections: 16,
                            shutdown_grace: Duration::from_secs(1),
                            regions: RegionMode::Shared,
                        },
                        stats,
                        async move { rx.wait().await },
                    )
                    .await
                })
                .expect("spawn serve");
            let out = client(cx.clone(), lab_net.clone()).await;
            sleep(cx.now(), Duration::from_millis(50)).await;
            shutdown.shutdown();
            let report = serve.join(&cx).await.expect("serve task").expect("serve");
            assert!(report.quiescent, "{report:?}");
            peers.stop(&cx).await;
            *counters_in.lock().expect("lock") = Some(counters.snapshot());
            out
        });
    net.assert_no_dials();
    net.assert_no_peer_reached();
    drop(dir);
    let counters = counters_out.lock().expect("lock").take().expect("counters");
    Ran {
        out: run.output,
        counters,
        lookups: seen.queries().into_iter().map(|q| q.name).collect(),
        root_pem,
        root_der,
    }
}

/// Sends `request` on a new connection and reads until the proxy closes.
async fn exchange(net: &VirtualNet, request: &[u8]) -> Vec<u8> {
    let mut c: NetStream = net.client(addr(PROXY)).expect("client");
    c.write_all(request).await.expect("write");
    let mut got = Vec::new();
    let _ = c.read_to_end(&mut got).await;
    got
}

/// A reply taken apart.
struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    raw_head: String,
}

impl Reply {
    fn parse(bytes: &[u8]) -> Self {
        let at = bytes
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap_or_else(|| panic!("no head in {:?}", String::from_utf8_lossy(bytes)));
        let raw_head = String::from_utf8(bytes[..at].to_vec()).expect("utf8 head");
        let mut lines = raw_head.split("\r\n");
        let status = lines
            .next()
            .and_then(|l| l.split(' ').nth(1))
            .and_then(|s| s.parse().ok())
            .expect("status");
        let headers = lines
            .map(|l| {
                let (n, v) = l.split_once(": ").expect("header");
                (n.to_ascii_lowercase(), v.to_owned())
            })
            .collect();
        Self {
            status,
            headers,
            body: bytes[at + 4..].to_vec(),
            raw_head,
        }
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// The hardening every reply must carry.
    #[track_caller]
    fn assert_hardened(&self) {
        assert_eq!(self.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(self.header("cache-control"), Some("no-store"));
        assert_eq!(self.header("referrer-policy"), Some("no-referrer"));
        let csp = self.header("content-security-policy").expect("csp");
        assert!(csp.starts_with("default-src 'none'"), "{csp}");
        assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
        assert!(!csp.contains("unsafe"), "{csp}");
        assert_eq!(self.header("connection"), Some("close"));
        assert_eq!(
            self.header("content-length").map(str::to_owned),
            Some(self.body.len().to_string()),
            "{}",
            self.raw_head
        );
    }
}

fn get(target: &str, host: &str) -> Vec<u8> {
    format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes()
}

fn fingerprint(der: &[u8]) -> String {
    Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

// ---- the page and the downloads --------------------------------------------------

#[test]
fn the_page_and_both_downloads_are_byte_exact() {
    let ran = run(WITH_CA, None, |_cx, net| async move {
        let page = exchange(&net, &get("http://teapot.invalid/", "teapot.invalid")).await;
        let pem = exchange(&net, &get(PEM_PATH, "teapot.invalid")).await;
        let der = exchange(&net, &get(DER_PATH, "teapot.invalid")).await;
        let crt = exchange(&net, &get(CRT_PATH, "teapot.invalid")).await;
        [page, pem, der, crt].map(|b| Reply::parse(&b))
    });
    let [page, pem, der, crt] = &ran.out;
    for reply in &ran.out {
        assert_eq!(reply.status, 200, "{}", reply.raw_head);
        reply.assert_hardened();
    }

    // The page: HTML, no script, no external resource, the fingerprint.
    assert_eq!(
        page.header("content-type"),
        Some("text/html; charset=utf-8")
    );
    let html = page.text();
    let want = fingerprint(&ran.root_der);
    assert!(html.contains(&want), "fingerprint {want} missing");
    assert!(html.contains("teapot ca show"));
    assert!(!html.to_ascii_lowercase().contains("<script"), "{html}");
    assert!(
        !html.contains("http://") && !html.contains("https://"),
        "{html}"
    );
    for bad in [
        "PRIVATE KEY",
        " src=",
        "<iframe",
        "<link",
        "<img",
        "onclick",
    ] {
        assert!(!html.contains(bad), "{bad}");
    }
    for link in [PEM_PATH, CRT_PATH, DER_PATH] {
        assert!(html.contains(&format!("href=\"{link}\"")), "{link}");
    }
    let csp = page.header("content-security-policy").expect("csp");
    assert!(csp.contains("style-src 'sha256-"), "{csp}");
    assert!(csp.contains("default-src 'none'"), "{csp}");

    // The downloads are the root certificate and nothing else.
    assert_eq!(pem.body, ran.root_pem.as_bytes());
    assert_eq!(pem.header("content-type"), Some("application/x-pem-file"));
    assert_eq!(
        pem.header("content-disposition"),
        Some("attachment; filename=\"teapot-ca.pem\"")
    );
    assert!(!pem.text().contains("PRIVATE KEY"));
    assert_eq!(der.body, ran.root_der);
    assert_eq!(crt.body, ran.root_der);
    assert_eq!(
        der.header("content-type"),
        Some("application/x-x509-ca-cert")
    );
    assert_eq!(
        der.header("content-disposition"),
        Some("attachment; filename=\"teapot-ca.der\"")
    );
    assert_eq!(
        crt.header("content-disposition"),
        Some("attachment; filename=\"teapot-ca.crt\"")
    );
    // The DER parses and is the CA root.
    let (rest, x509) = x509_parser::parse_x509_certificate(&der.body).expect("DER parses");
    assert_eq!(rest.len(), 0);
    assert!(x509.is_ca());
    assert_eq!(x509.tbs_certificate.as_ref(), {
        let (_, root) = x509_parser::parse_x509_certificate(&ran.root_der).expect("root");
        root.tbs_certificate.as_ref().to_vec()
    });
    let pem_der = x509_parser::pem::parse_x509_pem(&pem.body).expect("PEM").1;
    assert_eq!(pem_der.contents, ran.root_der);

    // Nothing was looked up; each was counted as a local reply.
    assert!(ran.lookups.is_empty(), "{:?}", ran.lookups);
    assert_eq!(ran.counters.flows.local_reply, 4);
    assert_eq!(ran.counters.upstream.dials, 0);
}

#[test]
fn the_page_is_the_same_with_and_without_a_pass() {
    let fetch = |opts| {
        run(opts, None, |_cx, net| async move {
            let page = exchange(&net, &get("http://teapot.invalid/", "teapot.invalid")).await;
            let pem = exchange(&net, &get(PEM_PATH, "teapot.invalid")).await;
            (page, pem)
        })
    };
    let without = fetch(WITH_CA);
    let with = fetch(Opts {
        pass: true,
        ..WITH_CA
    });
    assert_eq!(without.out, with.out, "page and download differ");
    assert_eq!(Reply::parse(&with.out.0).status, 200);
    assert_eq!(with.lookups.len(), 0);
    assert_eq!(with.counters.gate_refusals, 0);
}

#[test]
fn the_exchange_is_not_captured_but_counted() {
    let mut store = Store::start();
    let ran = run(WITH_CA, Some(store.handle()), |_cx, net| async move {
        let page = exchange(&net, &get("/", "teapot.invalid")).await;
        let post = exchange(
            &net,
            b"POST / HTTP/1.1\r\nHost: teapot.invalid\r\nContent-Length: 2\r\n\r\nhi",
        )
        .await;
        (page, post)
    });
    assert_eq!(Reply::parse(&ran.out.0).status, 200);
    assert_eq!(Reply::parse(&ran.out.1).status, 405);
    assert_eq!(ran.counters.flows.local_reply, 2);
    assert_eq!(ran.counters.flows.total(), 2);
    assert_eq!(store.flow_count(), 0, "a setup exchange was recorded");
}

#[test]
fn without_a_ca_there_is_nothing_to_offer() {
    let ran = run(
        Opts {
            ca: false,
            ..WITH_CA
        },
        None,
        |_cx, net| async move {
            let page = exchange(&net, &get("/", "teapot.invalid")).await;
            let nope = exchange(&net, &get("/nope", "teapot.invalid")).await;
            [page, nope].map(|b| Reply::parse(&b))
        },
    );
    assert_eq!(ran.out[0].status, 503);
    assert!(ran.out[0].text().contains("code: no-ca"));
    ran.out[0].assert_hardened();
    assert_eq!(ran.out[1].status, 404);
}

// ---- the name ------------------------------------------------------------------------

#[test]
fn case_dot_port_and_form_variants_are_all_the_page() {
    let requests: Vec<Vec<u8>> = vec![
        get("http://TEAPOT.invalid/", "TEAPOT.invalid"),
        get("http://Teapot.Invalid./", "Teapot.Invalid."),
        get("http://teapot.invalid:8080/", "teapot.invalid:8080"),
        get("http://teapot.invalid:80/", "teapot.invalid"),
        get("/", "teapot.invalid."),
        get("/", "TeaPot.INVALID:81"),
        get("http://teapot.invalid", "teapot.invalid"),
        get("http://teapot.invalid/?x=1#y", "teapot.invalid"),
        get("/?utm=1", "teapot.invalid"),
        // IDNA full stops read as dots, as a browser reads them.
        get("/", "teapot\u{3002}invalid"),
        // HTTP/1.0 with an absolute target and no Host.
        b"GET http://teapot.invalid/ HTTP/1.0\r\n\r\n".to_vec(),
    ];
    let count = requests.len() as u64;
    let ran = run(WITH_CA, None, move |_cx, net| async move {
        let mut out = Vec::new();
        for request in &requests {
            out.push(exchange(&net, request).await);
        }
        out
    });
    let first = Reply::parse(&ran.out[0]);
    assert_eq!(first.status, 200);
    for (n, bytes) in ran.out.iter().enumerate() {
        let reply = Reply::parse(bytes);
        assert_eq!(reply.status, 200, "variant {n}: {}", reply.raw_head);
        assert_eq!(reply.body, first.body, "variant {n}");
    }
    assert!(ran.lookups.is_empty(), "{:?}", ran.lookups);
    assert_eq!(ran.counters.flows.local_reply, count);
}

#[test]
fn a_subdomain_is_not_the_page_and_is_never_looked_up() {
    let ran = run(WITH_CA, None, |_cx, net| async move {
        let mut out = Vec::new();
        for host in ["evil.teapot.invalid", "a.b.TEAPOT.invalid."] {
            out.push(exchange(&net, &get("/", host)).await);
            out.push(exchange(&net, &get(&format!("http://{host}/ca.pem"), host)).await);
        }
        out
    });
    for bytes in &ran.out {
        let reply = Reply::parse(bytes);
        assert_eq!(reply.status, 404, "{}", reply.raw_head);
        reply.assert_hardened();
        assert!(!reply.text().contains("BEGIN CERTIFICATE"));
    }
    assert!(ran.lookups.is_empty(), "{:?}", ran.lookups);
}

#[test]
fn a_lookalike_name_is_not_taken_over() {
    // `xteapot.invalid` and `teapot.invalid.example.test` are other names:
    // they go the ordinary way (here the lookup fails: the scripted resolver
    // knows nothing, and the pass lists neither), and are not the page.
    let ran = run(
        Opts {
            pass: true,
            ..WITH_CA
        },
        None,
        |_cx, net| async move {
            let a = exchange(&net, &get("http://xteapot.invalid/", "xteapot.invalid")).await;
            let b = exchange(
                &net,
                &get(
                    "http://teapot.invalid.example.test/",
                    "teapot.invalid.example.test",
                ),
            )
            .await;
            [a, b].map(|b| Reply::parse(&b))
        },
    );
    for reply in &ran.out {
        assert!(matches!(reply.status, 403 | 502), "{}", reply.raw_head);
        assert!(!reply.text().contains("setup-page"), "{}", reply.text());
    }
    assert_eq!(
        ran.lookups,
        ["xteapot.invalid", "teapot.invalid.example.test"],
        "the ordinary path looks the names up"
    );
    assert_eq!(ran.counters.flows.local_reply, 0);
}

#[test]
fn names_that_disagree_never_go_anywhere() {
    let ran = run(
        Opts {
            pass: true,
            ..WITH_CA
        },
        None,
        |_cx, net| async move {
            let mut out = Vec::new();
            out.push(exchange(&net, &get("http://teapot.invalid/", "app.example.test")).await);
            out.push(exchange(&net, &get("http://app.example.test/", "teapot.invalid")).await);
            out.push(
                exchange(
                    &net,
                    b"GET / HTTP/1.1\r\nHost: teapot.invalid\r\nHost: app.example.test\r\n\r\n",
                )
                .await,
            );
            out.into_iter()
                .map(|b| Reply::parse(&b))
                .collect::<Vec<_>>()
        },
    );
    for reply in &ran.out {
        assert_eq!(reply.status, 400, "{}", reply.raw_head);
        assert!(reply.text().contains("code: host-disagrees"));
        reply.assert_hardened();
    }
    assert!(ran.lookups.is_empty(), "{:?}", ran.lookups);
}

// ---- methods, paths, CONNECT -------------------------------------------------------------

#[test]
fn head_has_the_headers_of_get_and_no_body() {
    let ran = run(WITH_CA, None, |_cx, net| async move {
        let mut out = Vec::new();
        for path in ["/", PEM_PATH, DER_PATH] {
            let got = exchange(&net, &get(path, "teapot.invalid")).await;
            let head = exchange(
                &net,
                format!("HEAD {path} HTTP/1.1\r\nHost: teapot.invalid\r\n\r\n").as_bytes(),
            )
            .await;
            out.push((got, head));
        }
        out
    });
    for (got, head) in &ran.out {
        let got = Reply::parse(got);
        let head = Reply::parse(head);
        assert_eq!(head.status, 200);
        assert!(head.body.is_empty(), "HEAD carried a body");
        assert_ne!(got.body.len(), 0);
        assert_eq!(head.headers, got.headers, "HEAD headers differ from GET");
        assert_eq!(
            head.header("content-length"),
            Some(got.body.len().to_string().as_str())
        );
    }
}

#[test]
fn other_methods_get_405_and_nothing_is_forwarded() {
    let ran = run(
        Opts {
            pass: true,
            ..WITH_CA
        },
        None,
        |_cx, net| async move {
            let mut out = Vec::new();
            for method in [
                "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "get", "FOO",
            ] {
                out.push((
                    method,
                    exchange(
                        &net,
                        format!(
                            "{method} http://teapot.invalid/ HTTP/1.1\r\nHost: teapot.invalid\r\nContent-Length: 3\r\n\r\nabc"
                        )
                        .as_bytes(),
                    )
                    .await,
                ));
            }
            // A 405 is the method's answer even for an unknown path.
            out.push((
                "POST /nope",
                exchange(
                    &net,
                    b"POST /nope HTTP/1.1\r\nHost: teapot.invalid\r\nContent-Length: 0\r\n\r\n",
                )
                .await,
            ));
            out
        },
    );
    for (method, bytes) in &ran.out {
        let reply = Reply::parse(bytes);
        assert_eq!(reply.status, 405, "{method}: {}", reply.raw_head);
        assert_eq!(reply.header("allow"), Some("GET, HEAD"), "{method}");
        assert!(reply.text().contains("code: method-not-allowed"));
        reply.assert_hardened();
    }
    assert_eq!(ran.lookups.len(), 0);
}

#[test]
fn unknown_paths_are_404_and_nothing_hostile_is_reflected() {
    let hostile: &[&str] = &[
        "/<script>alert(1)</script>",
        "/%3Cscript%3Ealert(1)%3C/script%3E",
        "/\"onmouseover=\"x",
        "/a'b",
        "/ca.pem/",
        "/CA.PEM",
        "/ca.pem%00",
        "/../ca.pem",
        "//ca.pem",
        "/index.html",
        "/nope?q=<b>reflect-me</b>",
        "*",
    ];
    let ran = run(WITH_CA, None, move |_cx, net| async move {
        let mut out = Vec::new();
        for path in hostile {
            out.push(exchange(&net, &get(path, "teapot.invalid")).await);
        }
        // Hostile bytes outside printable ASCII in the target.
        out.push(
            exchange(
                &net,
                b"GET /\xff\xfe\xe2\x80\xae HTTP/1.1\r\nHost: teapot.invalid\r\n\r\n",
            )
            .await,
        );
        out
    });
    for (n, bytes) in ran.out.iter().enumerate() {
        let reply = Reply::parse(bytes);
        let all = String::from_utf8_lossy(bytes).into_owned();
        // A request the codec itself refuses is a 400 from the pipeline,
        // which does not reflect either.
        assert!(
            reply.status == 404 || (n == hostile.len() && reply.status == 400),
            "{n}: {}",
            reply.raw_head
        );
        reply.assert_hardened();
        for needle in [
            "script",
            "onmouseover",
            "a'b",
            "reflect-me",
            "\u{fffd}",
            "BEGIN CERT",
        ] {
            assert!(!all.contains(needle), "{n}: reflected {needle:?} in {all}");
        }
    }
    // The page itself carries no request text either.
    assert_eq!(ran.lookups.len(), 0);
}

#[test]
fn connect_to_the_name_is_refused_without_a_tunnel_or_lookup() {
    let ran = run(
        Opts {
            pass: true,
            ..WITH_CA
        },
        None,
        |_cx, net| async move {
            let mut out = Vec::new();
            for authority in [
                "teapot.invalid:443",
                "teapot.invalid:80",
                "TEAPOT.invalid.:443",
                "x.teapot.invalid:443",
            ] {
                out.push(
                    exchange(
                        &net,
                        format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n")
                            .as_bytes(),
                    )
                    .await,
                );
            }
            // An https:// target in a plain proxy request is the same.
            out.push(exchange(&net, &get("https://teapot.invalid/", "teapot.invalid")).await);
            out.into_iter()
                .map(|b| Reply::parse(&b))
                .collect::<Vec<_>>()
        },
    );
    for reply in &ran.out {
        assert_eq!(reply.status, 403, "{}", reply.raw_head);
        assert!(
            reply.text().contains("code: setup-page-http-only"),
            "{}",
            reply.text()
        );
        assert!(!reply.raw_head.contains("200 Connection established"));
        reply.assert_hardened();
    }
    assert!(ran.lookups.is_empty(), "{:?}", ran.lookups);
    assert_eq!(ran.counters.tls.client_handshakes, 0);
}
