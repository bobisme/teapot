//! bn-1wcr (M6.5, notes/m6-5-layout.md, plan 4, 9.5, 13): the setup
//! listener of `proxy setup`, through a real engine over the control socket,
//! and the listener alone on a hand-moved clock for its expiry.
//!
//! The listener binds loopback here (`127.0.0.1`, `::1`); the CLI suite
//! (`cli/m6_5_proxy_setup.rs`) binds a non-loopback address in a private
//! network namespace. What is checked:
//!
//! - the page and the certificate by the direct URL, the certificate byte
//!   for byte the CA's, never the key; IPv6 with a bracketed URL;
//! - a guessed path, other paths, other methods, a proxy request, a
//!   `CONNECT` and the control protocol all get the same bare `404`, and the
//!   fixture behind a proxy request reads nothing (no relay);
//! - the proxy listener and the control socket are the same before, during
//!   and after (no widening), and the proxy refuses a request to the setup
//!   listener as a loop;
//! - `proxy status` shows the address and the expiry, never the secret, and
//!   no file of the project holds it;
//! - `--stop`, the expiry and the engine's shutdown close the socket;
//! - under enforcement it is refused (exit 4) and the port is never bound;
//!   under the policy lock it is allowed;
//! - a call without confirmation is refused before anything is bound;
//! - bn-2id7: `proxy qr` reports the open session as it was opened, fails
//!   `setup-not-running` with none, is allowed while locked and is refused
//!   under enforcement like `proxy setup`, also for an explicit non-loopback
//!   address that an engine without enforcement serves (in a private network
//!   namespace).

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use hallpass::StateDir;
use serde_json::{Value, json};
use teapot_api::registry::{ClientKind, CollectItems, CommandError, Confirmation};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_engine::ca::authority::CaStore;
use teapot_engine::clock::{Clock, SharedClock, SystemClock};
use teapot_engine::dispatch::MinterSlot;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_engine::relay::loop_guard::OwnListeners;
use teapot_engine::runtime::{self, RuntimeSettings};
use teapot_engine::setup_listener::{OpenRequest, SetupEnv, SetupListener};
use teapot_store::project::ProjectDir;
use teapot_test_support::refused::RefusedPort;
use teapot_test_support::sock::bounded_within;
use time::OffsetDateTime;

/// A hang guard for every wait here, not a performance bound.
const GUARD: Duration = Duration::from_secs(60);

// ---- The engine --------------------------------------------------------------------

#[derive(Default)]
struct Start {
    pass: bool,
    enforce: bool,
    lock_policy: bool,
}

struct Running {
    started: Started,
    thread: JoinHandle<Result<Stopped, EngineError>>,
}

impl Running {
    fn start(root: &Path, how: &Start) -> Self {
        let project = root.join("p");
        std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
        std::fs::write(
            project.join(".teapot/config.toml"),
            "[proxy]\nport = 0\nworkers = 2\n",
        )
        .expect("config");
        let run_dir = root.join("run");
        let state_dir = root.join("hallpass");
        for dir in [&run_dir, &state_dir] {
            std::fs::create_dir_all(dir).expect("dir");
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).expect("mode");
        }
        let env = Env::new()
            .with("XDG_RUNTIME_DIR", &run_dir)
            .with("XDG_DATA_HOME", root.join("data"))
            .with("XDG_STATE_HOME", root.join("state"));
        let mut options = EngineOptions::new(ProjectDir::new(&project), env);
        options.handle_signals = false;
        options.log = None;
        options.policy.enforce = how.enforce;
        options.policy.lock_policy = how.lock_policy;
        if how.pass {
            let pass = root.join("engagement.toml");
            std::fs::write(
                &pass,
                "format = 1\nid = \"setup\"\nname = \"Setup lab\"\n\
                 [approval]\nowner = \"Owner\"\nreference = \"lab\"\noperator = \"tester\"\n\
                 valid_from = \"2020-01-01T00:00:00Z\"\nvalid_until = \"2100-01-01T00:00:00Z\"\nrevoked = false\n\
                 [[destination]]\nlabel = \"target\"\naddress = \"192.0.2.10\"\nprotocol = \"tcp\"\nports = [443]\n",
            )
            .expect("pass");
            std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).expect("mode");
            options.policy.pass = Some(pass);
            options.hallpass_state_dir = Some(StateDir::new(state_dir));
        }
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            engine::run(options, |started| {
                tx.send(started.clone()).expect("send started engine");
            })
        });
        let started = rx.recv_timeout(GUARD).expect("engine started");
        Self { started, thread }
    }

    fn call_as(
        &self,
        command: &str,
        args: &Value,
        confirmation: Confirmation,
    ) -> Result<Value, CommandError> {
        let mut conn = Connection::connect(
            &self.started.control_socket,
            &Hello::new(ClientKind::Cli, None),
            &ClientConfig::default(),
        )
        .expect("control socket");
        conn.call(command, args, confirmation, &mut CollectItems::default())
            .map(|reply| reply.value)
    }

    fn setup(&self, args: &Value) -> Result<Value, CommandError> {
        self.call_as("proxy.setup", args, Confirmation::Yes)
    }

    fn setup_ok(&self, args: &Value) -> Value {
        self.setup(args)
            .unwrap_or_else(|e| panic!("{args}: {} {}", e.reason(), e.message()))
    }

    fn status(&self) -> Value {
        self.call_as("proxy.status", &json!({}), Confirmation::None)
            .expect("proxy status")
    }

    fn stop(self) {
        self.started.shutdown.request();
        self.thread
            .join()
            .expect("engine thread")
            .expect("engine stopped cleanly");
    }
}

// ---- A plain HTTP client ------------------------------------------------------------

/// One exchange on a fresh connection: the raw reply, read to its end. The
/// client half-closes after its request, so a server that waits for more
/// sees the end at once.
fn exchange(addr: SocketAddr, request: &[u8]) -> Vec<u8> {
    let stream = TcpStream::connect_timeout(&addr, GUARD).expect("connect");
    let mut stream = bounded_within(stream, GUARD);
    stream.write_all(request).expect("write");
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply);
    reply
}

fn get(addr: SocketAddr, path: &str) -> Vec<u8> {
    exchange(
        addr,
        format!("GET {path} HTTP/1.1\r\nHost: phone\r\n\r\n").as_bytes(),
    )
}

fn status_of(reply: &[u8]) -> u16 {
    let text = String::from_utf8_lossy(reply);
    text.split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("no status in {text:?}"))
}

fn body_of(reply: &[u8]) -> &[u8] {
    let at = reply
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("end of head");
    &reply[at + 4..]
}

/// The URL's address and path.
fn split_url(url: &str) -> (SocketAddr, String) {
    let rest = url.strip_prefix("http://").expect("http URL");
    let (authority, path) = rest.split_at(rest.find('/').expect("path"));
    (authority.parse().expect("socket address"), path.to_owned())
}

/// True once `addr` refuses connections; a hang guard, not a bound.
fn refused_soon(addr: SocketAddr) -> bool {
    let deadline = Instant::now() + GUARD;
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_err() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

fn ipv6_loopback() -> bool {
    TcpListener::bind("[::1]:0").is_ok()
}

/// Every file under `dir`, read whole.
fn files_holding(dir: &Path, needle: &[u8]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_owned()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if std::fs::read(&path)
                .is_ok_and(|bytes| bytes.windows(needle.len()).any(|w| w == needle))
            {
                out.push(path);
            }
        }
    }
    out
}

// ---- The tests ---------------------------------------------------------------------

#[test]
#[allow(clippy::too_many_lines, reason = "one session, step by step")]
fn the_page_and_the_certificate_are_served_by_the_direct_url_and_nothing_else() {
    let root = tempfile::tempdir().expect("tempdir");
    let running = Running::start(root.path(), &Start::default());
    let before = running.status();
    let reply = running.setup_ok(&json!({"address": "127.0.0.1", "minutes": 5}));
    assert_eq!(reply["state"], "serving", "{reply:#}");
    let url = reply["url"].as_str().expect("url").to_owned();
    let (addr, path) = split_url(&url);
    assert_eq!(reply["address"], addr.to_string());
    assert_ne!(addr, running.started.listener, "a socket of its own");
    let secret = path.trim_matches('/').to_owned();
    assert!(secret.len() >= 43, "256 bits: {secret}");

    // The page, then each certificate file, byte for byte the CA's.
    let page = get(addr, &path);
    assert_eq!(status_of(&page), 200, "{}", String::from_utf8_lossy(&page));
    let html = String::from_utf8_lossy(body_of(&page)).into_owned();
    let fingerprint = reply["ca_sha256"].as_str().expect("fingerprint");
    assert!(html.contains(fingerprint), "{html}");
    assert!(html.contains("<a href=\"ca.pem\">"), "{html}");
    assert!(html.contains("closes at"), "{html}");
    let ca = CaStore::at(&running.started.ca_dir);
    let pem = std::fs::read(ca.cert_path()).expect("the CA certificate");
    let served = get(addr, &format!("{path}ca.pem"));
    assert_eq!(status_of(&served), 200);
    assert_eq!(body_of(&served), &pem[..]);
    for file in ["ca.der", "ca.crt"] {
        let served = get(addr, &format!("{path}{file}"));
        assert_eq!(status_of(&served), 200, "{file}");
        assert_eq!(body_of(&served)[0], 0x30, "{file} is DER");
    }
    let head = exchange(
        addr,
        format!("HEAD {path} HTTP/1.1\r\nHost: phone\r\n\r\n").as_bytes(),
    );
    assert_eq!(status_of(&head), 200);
    assert_eq!(body_of(&head), b"");
    // The key is never served, under any name.
    let key = std::fs::read(ca.key_path()).expect("the CA key");
    let key_line = &key[..key.len().min(64)];
    for served in [&page, &served] {
        assert!(!served.windows(key_line.len()).any(|w| w == key_line));
    }

    // Everything else is the same bare 404.
    let bare = get(addr, "/");
    assert_eq!(status_of(&bare), 404);
    assert!(body_of(&bare).is_empty(), "no detail");
    let mut guessed = secret.clone().into_bytes();
    guessed[0] = if guessed[0] == b'A' { b'B' } else { b'A' };
    let guessed = String::from_utf8(guessed).expect("ascii");
    for other in [
        format!("/{guessed}/"),
        format!("/{guessed}/ca.pem"),
        format!("/{secret}"),
        format!("/{secret}/ca.key"),
        format!("/{secret}/../ca.pem"),
        "/ca.pem".to_owned(),
        "/favicon.ico".to_owned(),
    ] {
        assert_eq!(get(addr, &other), bare, "{other}");
    }
    let post = exchange(
        addr,
        format!("POST {path} HTTP/1.1\r\nHost: phone\r\nContent-Length: 0\r\n\r\n").as_bytes(),
    );
    assert_eq!(post, bare, "POST");

    // No relay: a proxy request and a CONNECT reach nothing behind it.
    let fixture = TcpListener::bind("127.0.0.1:0").expect("fixture");
    let target = fixture.local_addr().expect("addr");
    fixture.set_nonblocking(true).expect("nonblocking");
    let proxied = exchange(
        addr,
        format!("GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes(),
    );
    assert_eq!(proxied, bare, "proxy request");
    let tunnel = exchange(
        addr,
        format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes(),
    );
    assert_eq!(tunnel, bare, "CONNECT");
    assert!(
        fixture.accept().is_err(),
        "nothing dialled the target behind the setup listener"
    );
    // No control socket: its handshake gets the 404 and no engine frame.
    let hello = serde_json::to_vec(&Hello::new(ClientKind::Cli, None)).expect("hello");
    let mut frame = hello;
    frame.push(b'\n');
    let control = exchange(addr, &frame);
    assert!(control.is_empty() || control == bare, "{control:?}");

    // The proxy refuses a request to the setup listener (the loop guard).
    // With the secret: the refused flow is stored, with it masked (the
    // file check below).
    let looped = exchange(
        running.started.listener,
        format!("GET http://{addr}{path} HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes(),
    );
    assert_eq!(
        status_of(&looped),
        403,
        "{}",
        String::from_utf8_lossy(&looped)
    );
    assert!(String::from_utf8_lossy(&looped).contains("loop-detected"));

    // No widening, and the status shows the session without its secret.
    let during = running.status();
    for (field, value) in [
        ("listener", &before["engine"]["listener"]),
        ("control_socket", &before["engine"]["control_socket"]),
    ] {
        assert_eq!(&during["engine"][field], value, "{field}");
    }
    assert_eq!(during["setup"]["active"], true, "{during:#}");
    assert_eq!(during["setup"]["address"], addr.to_string());
    assert_eq!(during["setup"]["expires_at"], reply["expires_at"]);
    assert!(!during.to_string().contains(&secret), "{during:#}");
    assert_eq!(before["setup"]["active"], false);

    // A second one while it runs is refused; --stop closes it.
    let again = running
        .setup(&json!({"address": "127.0.0.1"}))
        .expect_err("one at a time");
    assert_eq!(again.reason(), "setup-running");
    let stopped = running.setup_ok(&json!({"stop": true}));
    assert_eq!(stopped["state"], "stopped");
    assert!(refused_soon(addr), "closed by --stop");
    let after = running.status();
    assert_eq!(after["setup"]["active"], false);
    assert_eq!(after["engine"]["listener"], before["engine"]["listener"]);
    let none = running.setup_ok(&json!({"stop": true}));
    assert_eq!(none["state"], "not-serving");
    running.stop();

    // The secret is in no file the engine wrote: not the store, not the audit.
    let holding = files_holding(root.path(), secret.as_bytes());
    assert!(holding.is_empty(), "{holding:?}");
}

/// th-bgrxs6: every spelling of every interface, mapped forms included, is
/// refused before any question and binds nothing; a mapped address is its
/// IPv4 address.
#[test]
fn no_spelling_of_a_wildcard_binds_and_a_mapped_address_is_its_ipv4_address() {
    let root = tempfile::tempdir().expect("tempdir");
    let running = Running::start(root.path(), &Start::default());
    // A port held on the wildcard for the test (bn-sby1): a refused address
    // never reaches a bind, and one that did would fail on the held port.
    let held = RefusedPort::on(Ipv4Addr::UNSPECIFIED.into());
    let port = held.port();
    for address in [
        format!("0.0.0.0:{port}"),
        format!("[::]:{port}"),
        format!("[::ffff:0.0.0.0]:{port}"),
        "::ffff:0:0".to_owned(),
        format!("[::ffff:0:0]:{port}"),
        format!("[::ffff:224.0.0.1]:{port}"),
        format!("224.0.0.1:{port}"),
        format!("255.255.255.255:{port}"),
        format!("[::ffff:255.255.255.255]:{port}"),
    ] {
        // Unconfirmed: the address is refused, not asked about.
        let refused = running
            .call_as(
                "proxy.setup",
                &json!({"address": address}),
                Confirmation::None,
            )
            .expect_err(&address);
        assert_eq!(refused.reason(), "invalid-address", "{address}");
        let refused = running
            .setup(&json!({"address": address}))
            .expect_err(&address);
        assert_eq!(refused.reason(), "invalid-address", "{address}");
        // Nothing listens on the port.
        held.assert_refusing();
    }
    assert_eq!(running.status()["setup"]["active"], false);

    // Port 0: the listener takes a port and the URL reports it.
    let reply = running.setup_ok(&json!({"address": "[::ffff:127.0.0.1]:0"}));
    let url = reply["url"].as_str().expect("url");
    let (addr, path) = split_url(url);
    assert_eq!(addr.ip().to_string(), "127.0.0.1", "{url}");
    assert_ne!(addr.port(), 0, "{url}");
    assert_eq!(reply["address"], addr.to_string());
    assert_eq!(running.status()["setup"]["address"], addr.to_string());
    assert_eq!(status_of(&get(addr, &path)), 200);
    running.stop();
}

/// th-1tnqlv: the head is read up to 8192 bytes in all; a head that ends
/// at byte 8192 is served, one that ends at byte 8193 is closed with no
/// reply.
#[test]
fn a_head_past_8_kib_is_closed_with_no_reply() {
    let root = tempfile::tempdir().expect("tempdir");
    let running = Running::start(root.path(), &Start::default());
    let reply = running.setup_ok(&json!({"address": "127.0.0.1"}));
    let (addr, path) = split_url(reply["url"].as_str().expect("url"));
    let padded = |total: usize| {
        let mut head = format!("GET {path} HTTP/1.1\r\nX-Pad: ").into_bytes();
        head.resize(total - 4, b'A');
        head.extend_from_slice(b"\r\n\r\n");
        head
    };
    let at_cap = exchange(addr, &padded(teapot_engine::setup_listener::MAX_HEAD));
    assert_eq!(status_of(&at_cap), 200);
    let past = exchange(addr, &padded(teapot_engine::setup_listener::MAX_HEAD + 1));
    assert!(past.is_empty(), "{}", String::from_utf8_lossy(&past));
    // Extra bytes after a head: the head is answered, the rest never looked at.
    let mut extra = format!("GET {path} HTTP/1.1\r\nHost: phone\r\n\r\n").into_bytes();
    extra.extend_from_slice(b"GET /other HTTP/1.1\r\n\r\n");
    let answered = exchange(addr, &extra);
    assert_eq!(status_of(&answered), 200);
    assert_eq!(
        String::from_utf8_lossy(&answered)
            .matches("HTTP/1.1")
            .count(),
        1
    );
    running.stop();
}

#[test]
fn ipv6_is_served_on_a_bracketed_url() {
    if !ipv6_loopback() {
        eprintln!("SKIP ipv6_is_served_on_a_bracketed_url: no IPv6 loopback here");
        return;
    }
    let root = tempfile::tempdir().expect("tempdir");
    let running = Running::start(root.path(), &Start::default());
    let reply = running.setup_ok(&json!({"address": "[::1]:0"}));
    let url = reply["url"].as_str().expect("url");
    let (addr, path) = split_url(url);
    assert!(url.starts_with("http://[::1]:"), "{url}");
    assert!(addr.is_ipv6() && addr.port() != 0, "{url}");
    assert_eq!(status_of(&get(addr, &path)), 200);
    assert_eq!(status_of(&get(addr, &format!("{path}ca.crt"))), 200);
    assert_eq!(running.status()["setup"]["address"], addr.to_string());
    running.stop();
}

#[test]
fn the_engine_shutdown_closes_the_setup_listener() {
    let root = tempfile::tempdir().expect("tempdir");
    let running = Running::start(root.path(), &Start::default());
    let reply = running.setup_ok(&json!({"address": "127.0.0.1"}));
    let (addr, path) = split_url(reply["url"].as_str().expect("url"));
    assert_eq!(status_of(&get(addr, &path)), 200);
    // A connection left open does not hold the shutdown.
    let idle = TcpStream::connect(addr).expect("idle connection");
    running.stop();
    assert!(TcpStream::connect(addr).is_err(), "gone with the engine");
    drop(idle);
}

#[test]
fn under_enforcement_it_is_refused_and_nothing_is_bound() {
    let root = tempfile::tempdir().expect("tempdir");
    let running = Running::start(
        root.path(),
        &Start {
            pass: true,
            enforce: true,
            ..Start::default()
        },
    );
    // Held, not found: a bind of it would fail (bn-sby1).
    let held = RefusedPort::new();
    // Unconfirmed too: the refusal comes before the question.
    for confirmation in [Confirmation::Yes, Confirmation::None] {
        let error = running
            .call_as(
                "proxy.setup",
                &json!({"address": held.addr().to_string()}),
                confirmation,
            )
            .expect_err("refused under enforcement");
        assert_eq!(error.reason(), "setup-enforced", "{}", error.message());
        assert_eq!(error.exit().code(), 4);
        assert!(
            error.message().contains("nothing was bound"),
            "{}",
            error.message()
        );
    }
    // The port was never bound.
    held.assert_refusing();
    assert_eq!(running.status()["setup"]["active"], false);
    running.stop();
}

#[test]
fn the_policy_lock_lets_it_through() {
    let root = tempfile::tempdir().expect("tempdir");
    let running = Running::start(
        root.path(),
        &Start {
            lock_policy: true,
            ..Start::default()
        },
    );
    assert_eq!(running.status()["engine"]["policy_locked"], true);
    let reply = running.setup_ok(&json!({"address": "127.0.0.1"}));
    let (addr, path) = split_url(reply["url"].as_str().expect("url"));
    assert_eq!(status_of(&get(addr, &path)), 200);
    running.stop();
}

#[test]
fn without_confirmation_nothing_is_bound() {
    let root = tempfile::tempdir().expect("tempdir");
    let running = Running::start(root.path(), &Start::default());
    let held = RefusedPort::new();
    let error = running
        .call_as(
            "proxy.setup",
            &json!({"address": held.addr().to_string()}),
            Confirmation::None,
        )
        .expect_err("needs confirmation");
    assert_eq!(
        error.reason(),
        "confirmation-required",
        "{}",
        error.message()
    );
    held.assert_refusing();
    assert_eq!(running.status()["setup"]["active"], false);
    // Every interface is not an address.
    for unspecified in ["0.0.0.0", "[::]:0"] {
        let error = running
            .setup(&json!({"address": unspecified}))
            .expect_err("unspecified");
        assert_eq!(error.reason(), "invalid-address", "{unspecified}");
    }
    running.stop();
}

// ---- The listener alone, on a hand-moved clock --------------------------------------

/// A clock a test moves by hand.
#[derive(Debug)]
struct HandClock {
    base: OffsetDateTime,
    offset: Mutex<Duration>,
}

impl HandClock {
    fn advance(&self, by: Duration) {
        *self.offset.lock().unwrap_or_else(PoisonError::into_inner) += by;
    }
}

impl Clock for HandClock {
    fn now_utc(&self) -> OffsetDateTime {
        self.base + self.monotonic()
    }

    fn monotonic(&self) -> Duration {
        *self.offset.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn alone(clock: SharedClock) -> SetupListener {
    SetupListener::new(SetupEnv {
        enforced: false,
        clock,
        // No CA: a served route is the `503 no-ca`, a refusal the bare 404.
        minter: Arc::new(MinterSlot::default()),
        listeners: OwnListeners::default(),
        proxy: "127.0.0.1:8080".parse().expect("addr"),
    })
}

#[test]
fn an_expired_path_is_refused_and_the_expiry_closes_the_listener() {
    let rt = runtime::build(RuntimeSettings {
        workers: 1,
        platform_reactor: true,
    })
    .expect("runtime");
    let clock = Arc::new(HandClock {
        base: OffsetDateTime::UNIX_EPOCH + Duration::from_secs(1_900_000_000),
        offset: Mutex::new(Duration::ZERO),
    });
    let setup = alone(clock.clone());
    let opened = setup
        .open(
            &rt.runtime.handle(),
            OpenRequest {
                addr: "127.0.0.1:0".parse().expect("addr"),
                ttl: Duration::from_secs(600),
            },
        )
        .expect("opened");
    let (addr, path) = split_url(opened.url.expose_secret());
    assert_eq!(status_of(&get(addr, &path)), 503, "served (no CA here)");
    assert_eq!(setup.status().map(|s| s.addr), Some(addr));
    // bn-2id7: `proxy qr` reads the session exactly as it was opened.
    assert_eq!(setup.session().as_ref(), Some(&opened));
    // Past the expiry on the engine clock, before the timer: the bare 404,
    // and the status no longer shows it.
    clock.advance(Duration::from_secs(600));
    let expired = get(addr, &path);
    assert_eq!(status_of(&expired), 404);
    assert_eq!(body_of(&expired), b"");
    assert_eq!(setup.status(), None);
    assert_eq!(setup.session(), None);
    assert_eq!(rt.runtime.block_on(setup.close()), Some(addr));
    assert!(TcpStream::connect(addr).is_err());

    // The expiry timer closes the socket by itself.
    let timed = alone(SystemClock::shared());
    let opened = timed
        .open(
            &rt.runtime.handle(),
            OpenRequest {
                addr: "127.0.0.1:0".parse().expect("addr"),
                ttl: Duration::from_millis(200),
            },
        )
        .expect("opened");
    assert!(refused_soon(opened.addr), "closed at its expiry");
    assert_eq!(timed.status(), None);
    // A new session after it gets a new secret.
    let next = timed
        .open(
            &rt.runtime.handle(),
            OpenRequest {
                addr: "127.0.0.1:0".parse().expect("addr"),
                ttl: Duration::from_secs(60),
            },
        )
        .expect("reopened");
    assert_ne!(
        split_url(next.url.expose_secret()).1,
        split_url(opened.url.expose_secret()).1
    );
    assert!(rt.runtime.block_on(timed.close()).is_some());
}

#[test]
fn an_enforced_listener_binds_nothing_whatever_the_address() {
    let rt = runtime::build(RuntimeSettings {
        workers: 1,
        platform_reactor: true,
    })
    .expect("runtime");
    let setup = SetupListener::new(SetupEnv {
        enforced: true,
        clock: SystemClock::shared(),
        minter: Arc::new(MinterSlot::default()),
        listeners: OwnListeners::default(),
        proxy: "127.0.0.1:8080".parse().expect("addr"),
    });
    let used = AtomicUsize::new(0);
    let held = RefusedPort::new();
    for addr in ["127.0.0.1", "192.0.2.1", "::1", "0.0.0.0"] {
        let error = setup
            .open(
                &rt.runtime.handle(),
                OpenRequest {
                    addr: SocketAddr::new(addr.parse().expect("ip"), held.port()),
                    ttl: Duration::from_secs(60),
                },
            )
            .expect_err("enforced");
        assert!(
            matches!(error, teapot_engine::setup_listener::SetupError::Enforced),
            "{addr}: {error}"
        );
        if addr == "127.0.0.1" {
            held.assert_refusing();
            used.fetch_add(1, Ordering::Relaxed);
        }
    }
    assert_eq!(used.load(Ordering::Relaxed), 1);
    assert_eq!(setup.status(), None);
}

// ---- bn-2id7: `proxy qr` -----------------------------------------------------------

/// `proxy qr` under enforcement: refused like `proxy setup`, with or without
/// confirmation, and with nothing bound by either.
fn qr_and_setup_are_refused_under_enforcement(running: &Running, address: SocketAddr) {
    for confirmation in [Confirmation::Yes, Confirmation::None] {
        let setup = running
            .call_as(
                "proxy.setup",
                &json!({"address": address.to_string()}),
                confirmation,
            )
            .expect_err("setup is refused under enforcement");
        let qr = running
            .call_as("proxy.qr", &json!({}), confirmation)
            .expect_err("qr is refused under enforcement");
        for error in [&setup, &qr] {
            assert_eq!(error.reason(), "setup-enforced", "{}", error.message());
            assert_eq!(error.exit().code(), 4);
            assert!(
                error.message().contains("nothing was bound"),
                "{}",
                error.message()
            );
            assert_eq!(
                error.fix_line().map(|f| f.as_str().to_owned()).as_deref(),
                Some("teapot ca export ./teapot-ca.pem")
            );
        }
        assert_eq!(qr.message(), setup.message(), "the same refusal");
    }
    // `address` is a held port: a bind of it would have failed.
    assert_eq!(running.status()["setup"]["active"], false);
}

#[test]
fn proxy_qr_is_refused_under_enforcement_like_setup() {
    let root = tempfile::tempdir().expect("tempdir");
    let running = Running::start(
        root.path(),
        &Start {
            pass: true,
            enforce: true,
            ..Start::default()
        },
    );
    let held = RefusedPort::new();
    qr_and_setup_are_refused_under_enforcement(&running, held.addr());
    held.assert_refusing();
    running.stop();
}

#[test]
fn proxy_qr_shows_the_open_session_and_the_policy_lock_lets_it_through() {
    let root = tempfile::tempdir().expect("tempdir");
    let running = Running::start(
        root.path(),
        &Start {
            lock_policy: true,
            ..Start::default()
        },
    );
    let error = running
        .call_as("proxy.qr", &json!({}), Confirmation::None)
        .expect_err("nothing open");
    assert_eq!(error.reason(), "setup-not-running", "{}", error.message());
    assert_eq!(error.exit().code(), 2);
    let opened = running.setup_ok(&json!({"address": "127.0.0.1"}));
    let qr = running
        .call_as("proxy.qr", &json!({}), Confirmation::None)
        .expect("qr while locked");
    for field in [
        "url",
        "address",
        "expires_at",
        "ca_sha256",
        "proxy_listener",
    ] {
        assert_eq!(qr[field], opened[field], "{field}: {qr:#}");
    }
    assert_eq!(qr["proxy"], opened["proxy_listener"], "{qr:#}");
    assert!(qr.get("code").is_none(), "the engine draws nothing: {qr:#}");
    running.setup_ok(&json!({"stop": true}));
    let error = running
        .call_as("proxy.qr", &json!({}), Confirmation::None)
        .expect_err("closed");
    assert_eq!(error.reason(), "setup-not-running");
    running.stop();
}

/// The role's lab directory, when this process is the role.
const QR_ROLE_DIR_ENV: &str = "TEAPOT_QR_ENFORCE_LAB_DIR";

/// Why the namespace lab cannot run here.
fn namespace_unavailable() -> Option<String> {
    let ok = std::process::Command::new("unshare")
        .args(["-Urn", "ip", "link", "add", "d0", "type", "dummy"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    (!ok).then(|| {
        "unshare, ip, or unprivileged user and network namespaces with a dummy link are not available"
            .to_owned()
    })
}

/// The refusal holds for an explicitly chosen, otherwise reachable
/// non-loopback address: in a private network namespace (nothing reaches the
/// real network), an engine without enforcement serves the page on
/// `10.77.0.2:PORT` and `proxy qr` shows it; an enforced engine refuses both
/// commands for that same address and port and binds nothing.
#[test]
fn proxy_qr_and_setup_are_refused_under_enforcement_for_a_reachable_lan_address() {
    if let Some(why) = namespace_unavailable() {
        eprintln!(
            "SKIP proxy_qr_and_setup_are_refused_under_enforcement_for_a_reachable_lan_address: {why}"
        );
        return;
    }
    let base = Path::new(env!("CARGO_TARGET_TMPDIR")).join("qr-enforce-lab");
    std::fs::create_dir_all(&base).expect("mkdir");
    let dir = tempfile::Builder::new()
        .prefix("netns-")
        .tempdir_in(&base)
        .expect("tempdir");
    let exe = std::env::current_exe().expect("test binary");
    let id = |flag: &str| {
        let out = std::process::Command::new("id")
            .arg(flag)
            .output()
            .expect("id");
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    let (uid, gid) = (id("-u"), id("-g"));
    let script = format!(
        "set -eu\n\
         ip link set lo up\n\
         ip link add d0 type dummy\n\
         ip addr add 10.77.0.2/24 dev d0\n\
         ip link set d0 up\n\
         exec unshare -U --map-user={uid} --map-group={gid} '{}' --exact \
         m6_5_setup::qr_enforce_netns_role --ignored --nocapture --test-threads=1\n",
        exe.display()
    );
    let out = std::process::Command::new("unshare")
        .args(["-Urn", "sh", "-c", &script])
        .env(QR_ROLE_DIR_ENV, dir.path())
        .stdin(std::process::Stdio::null())
        .output()
        .expect("unshare");
    assert!(
        dir.path().join("done").exists(),
        "the role did not finish ({}):\n{}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The role of
/// [`proxy_qr_and_setup_are_refused_under_enforcement_for_a_reachable_lan_address`],
/// inside the namespace.
#[test]
#[ignore = "a role of m6_5_setup::proxy_qr_and_setup_are_refused_under_enforcement_for_a_reachable_lan_address, run by it"]
fn qr_enforce_netns_role() {
    let Some(dir) = std::env::var_os(QR_ROLE_DIR_ENV).map(PathBuf::from) else {
        return;
    };
    let lan = IpAddr::from([10, 77, 0, 2]);
    // Reachable: without enforcement the address serves (port 0: the
    // listener takes a port and the URL reports it), and `proxy qr` shows
    // the URL of it.
    let root = tempfile::tempdir().expect("tempdir");
    let open = Running::start(root.path(), &Start::default());
    let opened = open.setup_ok(&json!({"address": SocketAddr::new(lan, 0).to_string()}));
    let url = opened["url"].as_str().expect("url").to_owned();
    let (addr, path) = split_url(&url);
    assert_eq!(addr.ip(), lan);
    assert_ne!(addr.port(), 0, "{url}");
    let address = addr;
    assert_eq!(status_of(&get(addr, &path)), 200);
    let qr = open
        .call_as("proxy.qr", &json!({}), Confirmation::None)
        .expect("qr");
    assert_eq!(qr["url"], url);
    open.stop();
    assert!(refused_soon(address), "closed with its engine");
    // Enforced: an explicit address of the same host is refused, and
    // nothing binds it (a port held on it would make a bind fail).
    let held = RefusedPort::on(lan);
    let address = held.addr();
    let root = tempfile::tempdir().expect("tempdir");
    let enforced = Running::start(
        root.path(),
        &Start {
            pass: true,
            enforce: true,
            ..Start::default()
        },
    );
    qr_and_setup_are_refused_under_enforcement(&enforced, address);
    held.assert_refusing();
    enforced.stop();
    std::fs::write(dir.join("done"), b"ok").expect("done");
}
