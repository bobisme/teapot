//! `teapot oob serve` end to end on loopback (bn-gwy8): a real server, its
//! interaction listener reached from a second loopback address (as
//! Scourge's fixture does), its API reached over pinned TLS. Nothing leaves
//! this machine.

#![allow(clippy::assert_is_empty, reason = "tests")]

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};
use teapot_oob::cert::{Pin, SERVER_NAME, pinned_client_config};
use teapot_oob::limits::{Bound, Scope};
use teapot_oob::server::{self, Config, Limits, Server, StartError};
use teapot_oob::store::{Store, StoreError};
use teapot_oob::wire;
use teapot_test_support::sock::{Bounded, bounded_within};

const OK_KEEP: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok";
const OK_CLOSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

/// The second loopback address the target "lives" on.
const TARGET: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));

struct Fixture {
    dir: tempfile::TempDir,
    server: Option<Server>,
    a: String,
    b: String,
}

fn config(dir: &Path, limits: Limits) -> Config {
    Config {
        data: dir.to_owned(),
        http: "127.0.0.1:0".parse().expect("addr"),
        api: "127.0.0.1:0".parse().expect("addr"),
        public_http: None,
        limits,
    }
}

fn fixture(limits: Limits) -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("oob");
    let now = time::OffsetDateTime::now_utc();
    let mut store = Store::open(&data, true).expect("store");
    let a = store
        .add_client("alpha", now)
        .expect("alpha")
        .expose_secret()
        .to_owned();
    let b = store
        .add_client("beta", now)
        .expect("beta")
        .expose_secret()
        .to_owned();
    drop(store);
    let server = server::start(&config(&data, limits)).expect("start");
    Fixture {
        dir,
        server: Some(server),
        a,
        b,
    }
}

impl Fixture {
    const fn server(&self) -> &Server {
        self.server.as_ref().expect("running")
    }

    fn data(&self) -> std::path::PathBuf {
        self.dir.path().join("oob")
    }

    fn api(&self, secret: Option<&str>, method: &str, target: &str, body: &[u8]) -> Reply {
        let mut head = format!("{method} {target} HTTP/1.1\r\nHost: oob\r\n");
        if let Some(secret) = secret {
            let _ = write!(head, "Authorization: Bearer {secret}\r\n");
        }
        let _ = write!(head, "Content-Length: {}\r\n\r\n", body.len());
        let mut bytes = head.into_bytes();
        bytes.extend_from_slice(body);
        self.api_raw(&bytes)
    }

    /// A `POST /v1/labels` with `body`, authenticated as client A.
    fn api_body_request(&self, body: &[u8]) -> Vec<u8> {
        let mut request = format!(
            "POST /v1/labels HTTP/1.1\r\nHost: oob\r\nAuthorization: Bearer {}\r\n\
             Content-Length: {}\r\n\r\n",
            self.a,
            body.len()
        )
        .into_bytes();
        request.extend_from_slice(body);
        request
    }

    fn api_raw(&self, request: &[u8]) -> Reply {
        api_with_pin(self.server().api(), self.server().pin(), request).expect("api reply")
    }

    fn mint(&self, secret: &str, purpose: Option<&str>) -> wire::Minted {
        let body = purpose.map_or_else(Vec::new, |p| {
            serde_json::to_vec(&serde_json::json!({ "purpose": p })).expect("json")
        });
        let reply = self.api(Some(secret), "POST", "/v1/labels", &body);
        assert_eq!(reply.status, 201, "{}", reply.text());
        serde_json::from_slice(&reply.body).expect("minted")
    }

    fn list(&self, secret: &str, query: &str) -> wire::Page {
        let reply = self.api(
            Some(secret),
            "GET",
            &format!("/v1/interactions{query}"),
            b"",
        );
        assert_eq!(reply.status, 200, "{}", reply.text());
        serde_json::from_slice(&reply.body).expect("page")
    }

    fn health(&self) -> wire::Health {
        let reply = self.api(Some(&self.a), "GET", "/v1/health", b"");
        assert_eq!(reply.status, 200, "{}", reply.text());
        serde_json::from_slice(&reply.body).expect("health")
    }

    fn reached(&self, name: &str) -> u64 {
        limit(&self.health(), name).1
    }
}

/// A limit of `health`: its value and how often it was reached.
fn limit(health: &wire::Health, name: &str) -> (u64, u64) {
    health
        .limits
        .iter()
        .find(|l| l.name == name)
        .map_or_else(|| panic!("no limit {name}"), |l| (l.value, l.reached))
}

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Reply {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// One request over TLS to `api`, trusting only `pin`; the whole reply
/// (the server closes after it).
fn api_with_pin(api: SocketAddr, pin: Pin, request: &[u8]) -> Result<Reply, std::io::Error> {
    api_from(None, api, pin, request)
}

/// [`api_with_pin`] from the local address `from`, when given.
fn api_from(
    from: Option<IpAddr>,
    api: SocketAddr,
    pin: Pin,
    request: &[u8],
) -> Result<Reply, std::io::Error> {
    let config = Arc::new(pinned_client_config(pin).expect("client config"));
    let name = rustls::pki_types::ServerName::try_from(SERVER_NAME).expect("name");
    let conn = rustls::ClientConnection::new(config, name).expect("client");
    let sock = match from {
        None => TcpStream::connect(api)?,
        Some(ip) => {
            let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
            socket.bind(&SocketAddr::new(ip, 0).into())?;
            socket.connect(&api.into())?;
            socket.into()
        }
    };
    let sock = bounded_within(sock, Duration::from_secs(10));
    let mut tls = rustls::StreamOwned::new(conn, sock);
    tls.write_all(request)?;
    tls.flush()?;
    let mut out = Vec::new();
    match tls.read_to_end(&mut out) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !out.is_empty() => {}
        Err(e) => return Err(e),
    }
    let end = out
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("a reply head");
    let head = String::from_utf8(out[..end].to_vec()).expect("ascii head");
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|s| s.parse().ok())
        .expect("status");
    let headers = lines
        .filter_map(|l| l.split_once(": "))
        .map(|(n, v)| (n.to_owned(), v.to_owned()))
        .collect();
    Ok(Reply {
        status,
        headers,
        body: out[end + 4..].to_vec(),
    })
}

/// A socket to the interaction listener from [`TARGET`].
fn target_socket(http: SocketAddr) -> Bounded<TcpStream> {
    let socket =
        socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).expect("socket");
    socket
        .bind(&SocketAddr::new(TARGET, 0).into())
        .expect("bind 127.0.0.2");
    socket.connect(&http.into()).expect("connect");
    let stream: TcpStream = socket.into();
    bounded_within(stream, Duration::from_secs(10))
}

/// Sends `bytes` from [`TARGET`] and reads until the server closes or
/// `want` bytes of reply arrived.
fn interact(http: SocketAddr, bytes: &[u8], want: usize) -> Vec<u8> {
    let mut stream = target_socket(http);
    stream.write_all(bytes).expect("send");
    read_reply(&mut stream, want)
}

fn read_reply(stream: &mut Bounded<TcpStream>, want: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0_u8; 4096];
    while out.len() < want {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
    out
}

fn only(page: &wire::Page) -> &wire::Interaction {
    assert_eq!(page.interactions.len(), 1, "{page:?}");
    &page.interactions[0]
}

fn sha_hex(bytes: &[u8]) -> String {
    teapot_oob::hex(&Sha256::digest(bytes))
}

/// bn-283t: the mint answer names the address the request came from, so a
/// client knows its own egress as the server sees it.
#[test]
fn a_mint_answer_names_the_callers_address() {
    let f = fixture(Limits::default());
    assert_eq!(
        f.mint(&f.a, None).client_address.as_deref(),
        Some("127.0.0.1")
    );
    let reply = api_from(
        Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3))),
        f.server().api(),
        f.server().pin(),
        format!(
            "POST /v1/labels HTTP/1.1\r\nHost: oob\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\n\r\n",
            f.a
        )
        .as_bytes(),
    )
    .expect("reply");
    assert_eq!(reply.status, 201, "{}", reply.text());
    let minted: wire::Minted = serde_json::from_slice(&reply.body).expect("minted");
    assert_eq!(minted.client_address.as_deref(), Some("127.0.0.3"));
}

/// bn-9ys7f: the mint answer gives when the request arrived and when the
/// answer was made, around the mint time; the client's clock is the same
/// here, so they fall between the client's write and its read.
#[test]
fn a_mint_answer_gives_its_arrival_and_answer_times() {
    let f = fixture(Limits::default());
    let read = |text: Option<&str>| {
        time::OffsetDateTime::parse(
            text.expect("a time"),
            &time::format_description::well_known::Rfc3339,
        )
        .expect("RFC 3339")
    };
    let before = time::OffsetDateTime::now_utc() - time::Duration::microseconds(1);
    let minted = f.mint(&f.a, None);
    let after = time::OffsetDateTime::now_utc();
    let (received, created, answered) = (
        read(minted.received_at.as_deref()),
        read(Some(&minted.created_at)),
        read(minted.answered_at.as_deref()),
    );
    assert!(before <= received, "{before} {received}");
    assert!(received <= created, "{received} {created}");
    assert!(created <= answered, "{created} {answered}");
    assert!(answered <= after, "{answered} {after}");
}

#[test]
fn a_full_flow_records_the_raw_bytes_exactly() {
    let f = fixture(Limits::default());
    let minted = f.mint(&f.a, Some("ssrf webhook test"));
    assert_eq!(minted.label.len(), 26);
    assert_eq!(minted.purpose.as_deref(), Some("ssrf webhook test"));
    let http = f.server().http();
    assert_eq!(minted.urls.http, format!("http://{http}/{}/", minted.label));
    let sent = format!(
        "POST /{}/hook?x=1 HTTP/1.1\r\nHost: callback.test\r\nUser-Agent: target/1\r\n\
         Content-Length: 11\r\n\r\nhello there",
        minted.label
    )
    .into_bytes();
    let before = time::OffsetDateTime::now_utc();
    let reply = interact(http, &sent, OK_KEEP.len());
    assert_eq!(reply, OK_KEEP);

    let page = f.list(&f.a, &format!("?label={}", minted.label));
    let got = only(&page);
    assert_eq!(page.next_after, None);
    assert_eq!(got.label, minted.label);
    assert_eq!(got.protocol, "http");
    assert!(got.source.starts_with("127.0.0.2:"), "{}", got.source);
    assert_eq!(got.local, http.to_string());
    assert_eq!(got.method, "POST");
    assert_eq!(got.target, format!("/{}/hook?x=1", minted.label));
    assert_eq!(got.host.as_deref(), Some("callback.test"));
    assert_eq!(STANDARD.decode(&got.body).expect("b64"), b"hello there");
    assert!(!got.head_truncated && !got.body_truncated);
    let head = STANDARD.decode(&got.head).expect("b64");
    assert_eq!(head, sent[..sent.len() - 11]);
    let at = time::OffsetDateTime::parse(
        &got.received_at,
        &time::format_description::well_known::Rfc3339,
    )
    .expect("rfc3339");
    assert!(
        got.received_at.ends_with('Z') && got.received_at.len() == 27,
        "{}",
        got.received_at
    );
    assert!(at >= before - Duration::from_secs(1));
    assert_eq!(got.raw_len, sent.len() as u64);
    assert_eq!(got.raw_sha256, sha_hex(&sent));

    let raw = f.api(
        Some(&f.a),
        "GET",
        &format!("/v1/interactions/{}/raw", got.id),
        b"",
    );
    assert_eq!(raw.status, 200);
    assert_eq!(raw.body, sent, "raw bytes are byte-equal to what was sent");
    assert_eq!(
        raw.header(wire::RAW_SHA256_HEADER),
        Some(sha_hex(&sent).as_str())
    );
    assert_eq!(raw.header("content-type"), Some("application/octet-stream"));
}

#[test]
fn one_client_cannot_see_another_clients_interactions() {
    let f = fixture(Limits::default());
    let la = f.mint(&f.a, None);
    let lb = f.mint(&f.b, None);
    let http = f.server().http();
    for label in [&la.label, &lb.label] {
        let sent = format!("GET /{label}/ HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(interact(http, sent.as_bytes(), OK_KEEP.len()), OK_KEEP);
    }
    // A label minted by nobody: recorded for no client.
    let stray = teapot_oob::label::Label::random()
        .expect("random")
        .to_string();
    let sent = format!("GET /{stray}/ HTTP/1.1\r\nHost: x\r\n\r\n");
    assert_eq!(interact(http, sent.as_bytes(), OK_KEEP.len()), OK_KEEP);

    let a_all = f.list(&f.a, "");
    let b_all = f.list(&f.b, "");
    assert_eq!(only(&a_all).label, la.label);
    assert_eq!(only(&b_all).label, lb.label);
    let b_id = only(&b_all).id.clone();
    let a_id = only(&a_all).id.clone();

    // Listing, guessing and fetching across clients: one 404 body.
    let not_found = f.api(
        Some(&f.a),
        "GET",
        &format!("/v1/interactions?label={stray}"),
        b"",
    );
    assert_eq!(not_found.status, 404);
    let random_id = teapot_oob::ulid::Ulid::new(1).expect("random").to_string();
    for target in [
        format!("/v1/interactions?label={}", lb.label),
        format!("/v1/interactions?label={}", lb.label.to_ascii_uppercase()),
        "/v1/interactions?label=not-a-label".to_owned(),
        format!("/v1/interactions/{b_id}/raw"),
        format!("/v1/interactions/{random_id}/raw"),
        "/v1/interactions/garbage/raw".to_owned(),
        "/v1/nowhere".to_owned(),
    ] {
        let reply = f.api(Some(&f.a), "GET", &target, b"");
        assert_eq!(reply.status, 404, "{target}");
        assert_eq!(reply.body, not_found.body, "{target}");
    }
    // Paging past another client's id shows only one's own.
    let after_b = f.list(&f.a, &format!("?after={b_id}"));
    assert!(after_b.interactions.is_empty());
    let from_start = f.list(&f.a, &format!("?after={}", teapot_oob::ulid::Ulid(0)));
    assert_eq!(only(&from_start).id, a_id);
    // The stray label's request is counted for the operator only.
    assert_eq!(f.health().unmatched.requests, 1);
    assert_eq!(f.health().unmatched.sources, 1);
}

#[test]
fn wrong_removed_and_missing_secrets_get_one_401() {
    let mut f = fixture(Limits::default());
    let lb = f.mint(&f.b, None);
    let missing = f.api(None, "GET", "/v1/health", b"");
    assert_eq!(missing.status, 401);
    assert_eq!(missing.header("www-authenticate"), Some("Bearer"));
    let wrong = format!("{}x", f.a);
    for (secret, target) in [
        (Some(wrong.as_str()), "/v1/health"),
        (Some(""), "/v1/health"),
        (Some("Bearer"), "/v1/labels"),
        (None, "/v1/nowhere"),
        (
            Some(wrong.as_str()),
            &format!("/v1/interactions?label={}", lb.label) as &str,
        ),
    ] {
        let reply = f.api(secret, "GET", target, b"");
        assert_eq!(reply.status, 401, "{secret:?} {target}");
        assert_eq!(reply.body, missing.body);
    }
    // A scheme other than Bearer, and two Authorization headers.
    for request in [
        format!(
            "GET /v1/health HTTP/1.1\r\nAuthorization: Basic {}\r\n\r\n",
            f.a
        ),
        format!(
            "GET /v1/health HTTP/1.1\r\nAuthorization: Bearer {}\r\nAuthorization: Bearer {}\r\n\r\n",
            f.a, f.a
        ),
    ] {
        let reply = f.api_raw(request.as_bytes());
        assert_eq!(reply.status, 401);
        assert_eq!(reply.body, missing.body);
    }
    assert_eq!(f.api(Some(&f.b), "GET", "/v1/health", b"").status, 200);
    // Removed while the server runs: refused at once.
    let mut store = Store::open(&f.data(), false).expect("store");
    assert!(store.remove_client("beta").expect("remove"));
    // Added again under the same name: a new secret that sees no old label.
    let again = store
        .add_client("beta", time::OffsetDateTime::now_utc())
        .expect("re-add")
        .expose_secret()
        .to_owned();
    drop(store);
    let removed = f.api(Some(&f.b), "GET", "/v1/health", b"");
    assert_eq!(removed.status, 401);
    assert_eq!(removed.body, missing.body);
    let reply = f.api(
        Some(&again),
        "GET",
        &format!("/v1/interactions?label={}", lb.label),
        b"",
    );
    assert_eq!(reply.status, 404);
    f.b = again;
    assert!(f.list(&f.b, "").interactions.is_empty());
}

#[test]
fn a_client_pinning_another_certificate_refuses() {
    let f = fixture(Limits::default());
    let request = format!(
        "GET /v1/health HTTP/1.1\r\nAuthorization: Bearer {}\r\n\r\n",
        f.a
    );
    let mut other = f.server().pin().0;
    other[0] ^= 1;
    let err = api_with_pin(f.server().api(), Pin(other), request.as_bytes())
        .err()
        .expect("refused");
    assert!(err.to_string().contains("certificate"), "{err}");
    // The pin read back from its printed form works.
    let printed = f.server().pin().to_string();
    let pin: Pin = printed.parse().expect("pin");
    assert_eq!(
        api_with_pin(f.server().api(), pin, request.as_bytes())
            .expect("reply")
            .status,
        200
    );
}

#[test]
fn a_huge_head_is_cut_recorded_and_closed() {
    let f = fixture(Limits::default());
    let label = f.mint(&f.a, None).label;
    let mut sent = format!("GET /{label}/ HTTP/1.1\r\nHost: x\r\n").into_bytes();
    // Long lines, so the byte limit is reached before the line limit.
    let pad = format!("X-Pad: {}\r\n", "a".repeat(1000));
    while sent.len() < 100 * 1024 {
        sent.extend_from_slice(pad.as_bytes());
    }
    sent.extend_from_slice(b"\r\n");
    let mut stream = target_socket(f.server().http());
    // The server may close before it reads everything: ignore that.
    let _ = stream.write_all(&sent);
    let reply = read_reply(&mut stream, usize::MAX);
    assert_eq!(reply, OK_CLOSE);
    let got = f.list(&f.a, "");
    let got = only(&got);
    assert!(got.head_truncated);
    let head = STANDARD.decode(&got.head).expect("b64");
    assert_eq!(head.len(), 32 * 1024);
    assert_eq!(head, sent[..32 * 1024]);
    assert_eq!(got.raw_len, 32 * 1024);
    assert_eq!(got.raw_sha256, sha_hex(&sent[..32 * 1024]));
    assert_eq!(f.reached("head-bytes"), 1);
}

#[test]
fn a_slow_writer_is_cut_at_the_read_timeout() {
    let mut limits = Limits::default();
    limits.http.read_timeout = Duration::from_millis(1000);
    let f = fixture(limits);
    let label = f.mint(&f.a, None).label;
    let sent = format!("GET /{label}/slow HTTP/1.1\r\nHost: x\r\n");
    let mut stream = target_socket(f.server().http());
    let started = Instant::now();
    // One byte at a time, and the head never ends.
    for byte in sent.as_bytes() {
        stream.write_all(&[*byte]).expect("write");
        std::thread::sleep(Duration::from_millis(5));
    }
    // Closed with no reply once the timeout passed.
    let reply = read_reply(&mut stream, usize::MAX);
    assert!(reply.is_empty(), "{}", String::from_utf8_lossy(&reply));
    assert!(started.elapsed() < Duration::from_secs(5));
    let page = f.list(&f.a, "");
    let got = only(&page);
    assert!(got.head_truncated);
    let raw = f.api(
        Some(&f.a),
        "GET",
        &format!("/v1/interactions/{}/raw", got.id),
        b"",
    );
    assert_eq!(raw.body, sent.as_bytes(), "what arrived, exactly");
    assert!(started.elapsed() >= Duration::from_secs(1));
    assert_eq!(f.reached("read-timeout-ms"), 1);
}

#[test]
fn a_body_past_the_cap_is_cut_and_closed() {
    let f = fixture(Limits::default());
    let label = f.mint(&f.a, None).label;
    let head = format!("PUT /{label}/ HTTP/1.1\r\nHost: x\r\nContent-Length: 200000\r\n\r\n");
    let mut sent = head.clone().into_bytes();
    sent.extend(std::iter::repeat_n(b'b', 100 * 1024));
    let mut stream = target_socket(f.server().http());
    let _ = stream.write_all(&sent);
    let reply = read_reply(&mut stream, usize::MAX);
    assert_eq!(reply, OK_CLOSE);
    let page = f.list(&f.a, "");
    let got = only(&page);
    assert!(got.body_truncated && !got.head_truncated);
    assert_eq!(STANDARD.decode(&got.body).expect("b64").len(), 64 * 1024);
    let kept = head.len() + 64 * 1024;
    assert_eq!(got.raw_len, kept as u64);
    assert_eq!(got.raw_sha256, sha_hex(&sent[..kept]));
    assert_eq!(f.reached("body-bytes"), 1);
}

#[test]
fn invalid_utf8_is_kept_byte_for_byte() {
    let f = fixture(Limits::default());
    let label = f.mint(&f.a, None).label;
    let mut sent = format!("GET /{label}/a").into_bytes();
    sent.extend_from_slice(b"\xff?b=\xfe\xc0 HTTP/1.1\r\nHost: x\r\nX-Bin: \x80\x81\xff\r\n\r\n");
    let reply = interact(f.server().http(), &sent, OK_KEEP.len());
    assert_eq!(reply, OK_KEEP);
    let page = f.list(&f.a, "");
    let got = only(&page);
    // bn-gg3q: the listed target is escaped (`wire::escaped`), not
    // replaced; the exact bytes are in the head and the raw export.
    assert_eq!(got.target, format!(r"/{label}/a\xff?b=\xfe\xc0"));
    assert_eq!(got.host.as_deref(), Some("x"));
    assert!(got.cut.is_empty());
    let raw = f.api(
        Some(&f.a),
        "GET",
        &format!("/v1/interactions/{}/raw", got.id),
        b"",
    );
    assert_eq!(raw.body, sent);
    assert_eq!(STANDARD.decode(&got.head).expect("b64"), sent);
}

#[test]
fn pipelined_requests_are_recorded_one_by_one() {
    let f = fixture(Limits::default());
    let l1 = f.mint(&f.a, None).label;
    let l2 = f.mint(&f.a, None).label;
    let first = format!("POST /{l1}/ HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\none");
    let second = format!(
        "POST /{l2}/ HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\ntwo\r\n0\r\n\r\n"
    );
    let third = format!("GET /{l1}/last HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    let all = format!("{first}{second}{third}");
    let reply = interact(f.server().http(), all.as_bytes(), usize::MAX);
    assert_eq!(reply, [OK_KEEP, OK_KEEP, OK_CLOSE].concat());
    let page = f.list(&f.a, "");
    assert_eq!(page.interactions.len(), 3);
    for (got, want) in page.interactions.iter().zip([&first, &second, &third]) {
        let raw = f.api(
            Some(&f.a),
            "GET",
            &format!("/v1/interactions/{}/raw", got.id),
            b"",
        );
        assert_eq!(raw.body, want.as_bytes());
        assert_eq!(got.raw_sha256, sha_hex(want.as_bytes()));
    }
    let chunked = &page.interactions[1];
    assert_eq!(chunked.label, l2);
    assert_eq!(STANDARD.decode(&chunked.body).expect("b64"), b"two");
    // Paged one at a time, oldest first.
    let one = f.list(&f.a, "?limit=1");
    assert_eq!(one.interactions[0].id, page.interactions[0].id);
    let next = one.next_after.expect("more");
    let two = f.list(&f.a, &format!("?limit=1&after={next}"));
    assert_eq!(two.interactions[0].id, page.interactions[1].id);
    let by_label = f.list(&f.a, &format!("?label={l1}"));
    assert_eq!(by_label.interactions.len(), 2);
}

#[test]
fn no_label_is_counted_and_never_reflected() {
    let f = fixture(Limits::default());
    let marker = "zz-REFLECT-me-<script>";
    for sent in [
        format!("GET / HTTP/1.1\r\nHost: {marker}\r\n\r\n"),
        format!("GET /{marker} HTTP/1.1\r\nHost: x\r\nReferer: http://{marker}/\r\n\r\n"),
        format!("GET http://{marker}/ HTTP/1.1\r\nHost: x\r\n\r\n"),
        "OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n".to_owned(),
    ] {
        let reply = interact(f.server().http(), sent.as_bytes(), OK_KEEP.len());
        assert_eq!(reply, OK_KEEP, "{sent}");
    }
    // A labelled request with the marker everywhere: still the fixed answer.
    let label = f.mint(&f.a, None).label;
    let sent = format!(
        "POST /{label}/{marker}?r=https://{marker}/ HTTP/1.1\r\nHost: {marker}\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{marker}",
        marker.len()
    );
    assert_eq!(
        interact(f.server().http(), sent.as_bytes(), usize::MAX),
        OK_CLOSE
    );
    // HEAD gets the head of the same answer.
    let head = format!("HEAD /{label}/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    assert_eq!(
        interact(f.server().http(), head.as_bytes(), usize::MAX),
        OK_CLOSE[..OK_CLOSE.len() - 2]
    );
    let health = f.health();
    assert_eq!(health.unmatched.requests, 4);
    assert_eq!(health.unmatched.sources, 1);
    assert_eq!(f.list(&f.a, "").interactions.len(), 2);
    assert!(f.list(&f.b, "").interactions.is_empty());
    // An API error never echoes the request either.
    let reply = f.api(
        Some(&f.a),
        "GET",
        &format!("/v1/interactions?{marker}=1"),
        b"",
    );
    assert_eq!(reply.status, 400);
    assert!(!reply.text().contains("REFLECT"), "{}", reply.text());
}

#[test]
fn the_per_label_and_store_caps_refuse_and_count_never_evict() {
    let limits = Limits {
        per_label: 2,
        ..Limits::default()
    };
    let f = fixture(limits);
    let label = f.mint(&f.a, None).label;
    let sent = format!("GET /{label}/ HTTP/1.1\r\nHost: x\r\n\r\n");
    for _ in 0..3 {
        assert_eq!(
            interact(f.server().http(), sent.as_bytes(), OK_KEEP.len()),
            OK_KEEP
        );
    }
    assert_eq!(f.list(&f.a, "").interactions.len(), 2);
    assert_eq!(f.reached("per-label"), 1);
    drop(f);

    // A store with room for one label and one interaction.
    let limits = Limits {
        store_bytes: 700,
        ..Limits::default()
    };
    let f = fixture(limits);
    let label = f.mint(&f.a, None).label;
    let sent = format!("GET /{label}/first HTTP/1.1\r\nHost: x\r\n\r\n");
    assert_eq!(
        interact(f.server().http(), sent.as_bytes(), OK_KEEP.len()),
        OK_KEEP
    );
    let first = f.list(&f.a, "").interactions;
    assert_eq!(first.len(), 1);
    let sent = format!("GET /{label}/second HTTP/1.1\r\nHost: x\r\n\r\n");
    assert_eq!(
        interact(f.server().http(), sent.as_bytes(), OK_KEEP.len()),
        OK_KEEP
    );
    let after = f.list(&f.a, "").interactions;
    assert_eq!(after, first, "the first is kept, the second refused");
    assert_eq!(f.reached("store-bytes"), 1);
    let health = f.health();
    assert!(health.store.bytes <= health.store.cap);
}

/// `POST /v1/labels` with the store-full answer expected.
fn mint_refused(f: &Fixture, secret: &str) -> Vec<u8> {
    let body = serde_json::to_vec(&serde_json::json!({ "purpose": "fill" })).expect("json");
    let reply = f.api(Some(secret), "POST", "/v1/labels", &body);
    assert_eq!(reply.status, wire::STORE_FULL_STATUS, "{}", reply.text());
    let error: wire::Error = serde_json::from_slice(&reply.body).expect("error body");
    assert_eq!(error.error, wire::STORE_FULL);
    reply.body
}

#[test]
fn a_mint_at_the_store_cap_is_refused_counted_and_writes_nothing() {
    let limits = Limits {
        store_bytes: 1,
        ..Limits::default()
    };
    let f = fixture(limits);
    let before = f.health().store;
    let first = mint_refused(&f, &f.a);
    let second = mint_refused(&f, &f.b);
    assert_eq!(first, second, "one fixed answer");
    let after = f.health().store;
    assert_eq!(after, before, "nothing was written");
    assert_eq!(after.labels, 0);
    assert_eq!(after.bytes, 0);
    assert_eq!(f.reached("store-bytes"), 2);
    drop(f.server);
    // Still nothing after a restart: the count is the store's, not memory's.
    let store = Store::open(&f.dir.path().join("oob"), false).expect("store");
    assert_eq!(store.usage(1).expect("usage"), after);
    assert_eq!(
        store
            .counter(teapot_oob::store::STORE_BYTES)
            .expect("count"),
        2
    );
}

#[test]
fn interactions_fill_the_store_then_a_mint_is_refused() {
    // Measure what one label and one interaction cost.
    let f = fixture(Limits::default());
    let label = f.mint(&f.a, None).label;
    let one_label = f.health().store.bytes;
    let sent = |label: &str, n: usize| format!("GET /{label}/{n} HTTP/1.1\r\nHost: x\r\n\r\n");
    interact(f.server().http(), sent(&label, 1).as_bytes(), OK_KEEP.len());
    let one_interaction = f.health().store.bytes - one_label;
    assert!(one_label > 0 && one_interaction > 0);
    drop(f);

    // Room for one label, two interactions and one byte short of a label.
    let cap = one_label * 2 + one_interaction * 2 - 1;
    let f = fixture(Limits {
        store_bytes: cap,
        ..Limits::default()
    });
    let label = f.mint(&f.a, None).label;
    for n in 1..=2 {
        assert_eq!(
            interact(f.server().http(), sent(&label, n).as_bytes(), OK_KEEP.len()),
            OK_KEEP
        );
    }
    let full = f.health().store;
    assert_eq!(full.interactions, 2);
    assert_eq!(full.bytes, cap - (one_label - 1));
    assert_eq!(f.reached("store-bytes"), 0);
    let empty = serde_json::to_vec(&serde_json::json!({})).expect("json");
    let reply = f.api(Some(&f.a), "POST", "/v1/labels", &empty);
    assert_eq!(reply.status, wire::STORE_FULL_STATUS, "{}", reply.text());
    assert_eq!(f.health().store, full, "the refused mint wrote nothing");
    assert_eq!(f.reached("store-bytes"), 1);
    assert_eq!(f.list(&f.a, "").interactions.len(), 2, "nothing evicted");
}

#[test]
fn connections_past_the_cap_are_closed_unread() {
    let limits = Limits {
        max_connections: 2,
        ..Limits::default()
    };
    let f = fixture(limits);
    let http = f.server().http();
    let held: Vec<Bounded<TcpStream>> = (0..2).map(|_| target_socket(http)).collect();
    // Let the server take both before the third arrives.
    std::thread::sleep(Duration::from_millis(200));
    let mut third = target_socket(http);
    let label = f.mint(&f.a, None).label;
    let _ = third.write_all(format!("GET /{label}/ HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes());
    assert!(read_reply(&mut third, usize::MAX).is_empty());
    assert!(f.reached("connections") >= 1);
    drop(held);
    // Room again.
    let sent = format!("GET /{label}/ HTTP/1.1\r\nHost: x\r\n\r\n");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let reply = interact(http, sent.as_bytes(), OK_KEEP.len());
        if reply == OK_KEEP || Instant::now() > deadline {
            assert_eq!(reply, OK_KEEP);
            break; // skip-guard: a wait that ends after its check
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn health_shows_the_listeners_and_every_limit() {
    let f = fixture(Limits::default());
    let h = f.health();
    let roles: Vec<_> = h
        .listeners
        .iter()
        .map(|l| (l.role.as_str(), l.class.as_str(), l.bound))
        .collect();
    assert_eq!(
        roles,
        [("http", "loopback", true), ("api", "loopback", true)]
    );
    assert_eq!(h.listeners[0].addr, f.server().http().to_string());
    assert_eq!(h.public_http, format!("http://{}", f.server().http()));
    assert!(h.warnings.iter().any(|w| w.contains("--public-http")));
    // Every bound of the one table that applies without --domain
    // (bn-3fzd).
    let names: Vec<_> = h.limits.iter().map(|l| l.name.as_str()).collect();
    let always: Vec<_> = Bound::ALL
        .iter()
        .filter(|b| b.scope() == Scope::Always)
        .map(|b| b.name())
        .collect();
    assert_eq!(names, always);
    let value = |n: &str| limit(&h, n).0;
    for (name, want) in [
        ("connections", 256),
        ("requests-per-connection", 100),
        ("head-bytes", 32 * 1024),
        ("header-lines", 256),
        ("start-line-bytes", 16 * 1024),
        ("body-bytes", 64 * 1024),
        ("chunk-extension-bytes", 4 * 1024),
        ("trailer-bytes", 32 * 1024),
        ("api-chunk-extension-bytes", 1024),
        ("api-trailer-bytes", 2 * 1024),
        ("read-timeout-ms", 10_000),
        ("idle-timeout-ms", 30_000),
        ("api-connections", 32),
        ("api-head-bytes", 16 * 1024),
        ("api-header-lines", 256),
        ("api-start-line-bytes", 16 * 1024),
        ("api-body-bytes", 4 * 1024),
        ("api-read-timeout-ms", 10_000),
        ("api-idle-timeout-ms", 10_000),
        ("api-handshake-ms", 10_000),
        ("api-purpose-bytes", 128),
        ("api-page-size", 1000),
        ("write-timeout-ms", 10_000),
        ("linger-ms", 1000),
        ("linger-bytes", 256 * 1024),
        ("per-label", 1000),
        ("store-bytes", 1024 * 1024 * 1024),
        ("unmatched-sources", 4096),
        ("unmatched-keep-bytes", 4 * 1024),
    ] {
        assert_eq!(value(name), want, "{name}");
    }
    assert!(h.limits.iter().all(|l| l.reached == 0));
    assert_eq!(h.store.cap, 1024 * 1024 * 1024);
    assert_eq!(h.store.errors, 0);
}

/// Review cr-1hjuov th-3uwrjw: an authenticated mint with a 4097-byte body
/// gets 413, and health shows the API body limit reached.
#[test]
fn an_api_body_past_its_limit_is_counted() {
    let f = fixture(Limits::default());
    let body = vec![b' '; 4097];
    let reply = f.api(Some(&f.a), "POST", "/v1/labels", &body);
    assert_eq!(reply.status, 413, "{}", reply.text());
    let h = f.health();
    assert_eq!(limit(&h, "api-body-bytes"), (4096, 1));
    assert_eq!(limit(&h, "body-bytes").1, 0);
}

/// bn-20gbn (review cr-1u6ubd th-zsr20x): under the default limits every
/// way an authenticated API request can be cut counts under its own entry,
/// and under no other. Before, the 4 KiB body limit stopped a request
/// before its 4 KiB chunk extension or its 16 KiB trailers, so those two
/// entries could never count.
#[test]
fn every_api_cut_counts_under_its_own_entry_with_the_defaults() {
    let f = fixture(Limits::default());
    let chunked = |inner: &str| {
        format!(
            "POST /v1/labels HTTP/1.1\r\nHost: oob\r\nAuthorization: Bearer {}\r\n\
             Transfer-Encoding: chunked\r\n\r\n{inner}",
            f.a
        )
    };
    let counted = |h: &wire::Health| -> Vec<(String, u64)> {
        h.limits
            .iter()
            .filter(|l| l.name.starts_with("api-") && l.reached > 0)
            .map(|l| (l.name.clone(), l.reached))
            .collect()
    };
    // (the request, the one entry it reaches)
    let long_start = format!(
        "GET /v1/{} HTTP/1.1\r\nHost: oob\r\nAuthorization: Bearer {}\r\n\r\n",
        "a".repeat(17 * 1024),
        f.a
    );
    let cases: Vec<(&str, Vec<u8>, u16, &str)> = vec![
        (
            "a body over 4 KiB",
            f.api_body_request(&vec![b' '; 4097]),
            413,
            "api-body-bytes",
        ),
        (
            "a chunk extension over its limit",
            chunked(&format!("1;{}\r\na\r\n0\r\n\r\n", "e".repeat(1100))).into_bytes(),
            413,
            "api-chunk-extension-bytes",
        ),
        (
            "trailers over their limit",
            chunked(&format!("1\r\na\r\n0\r\nX: {}\r\n\r\n", "t".repeat(2100))).into_bytes(),
            413,
            "api-trailer-bytes",
        ),
        (
            "a start line over its limit",
            long_start.into_bytes(),
            400,
            "api-start-line-bytes",
        ),
    ];
    let mut total = 0;
    for (what, request, status, entry) in cases {
        let reply = f.api_raw(&request);
        assert_eq!(reply.status, status, "{what}: {}", reply.text());
        total += 1;
        let h = f.health();
        assert_eq!(limit(&h, entry).1, 1, "{what}: {entry}");
        assert_eq!(
            counted(&h).len(),
            total,
            "{what}: only the entries reached so far count: {:?}",
            counted(&h)
        );
        // The listener's own entries are not the API's.
        for own in ["body-bytes", "chunk-extension-bytes", "trailer-bytes"] {
            assert_eq!(limit(&h, own).1, 0, "{what}: {own}");
        }
    }
}

/// th-3uwrjw: a head over 256 lines counts under the line limit, not the
/// byte limit; a start line over its limit under its own; on both
/// listeners.
#[test]
fn each_head_limit_is_counted_apart() {
    let f = fixture(Limits::default());
    let label = f.mint(&f.a, None).label;
    let mut lines = format!("GET /{label}/lines HTTP/1.1\r\nHost: x\r\n");
    for i in 0..300 {
        let _ = write!(lines, "X-{i}: y\r\n");
    }
    lines.push_str("\r\n");
    assert!(lines.len() < 8 * 1024, "far under the byte limit");
    let reply = interact(f.server().http(), lines.as_bytes(), usize::MAX);
    assert_eq!(reply, OK_CLOSE);
    let got = f.list(&f.a, "");
    assert!(only(&got).head_truncated);
    let long = format!(
        "GET /{label}/{} HTTP/1.1\r\nHost: x\r\n\r\n",
        "a".repeat(17 * 1024)
    );
    let reply = interact(f.server().http(), long.as_bytes(), usize::MAX);
    assert_eq!(reply, OK_CLOSE);
    let h = f.health();
    assert_eq!(limit(&h, "header-lines"), (256, 1));
    assert_eq!(limit(&h, "start-line-bytes"), (16 * 1024, 1));
    assert_eq!(limit(&h, "head-bytes").1, 0);
    // The API: answered 400, counted under its own line limit.
    let mut head = format!(
        "GET /v1/health HTTP/1.1\r\nHost: oob\r\nAuthorization: Bearer {}\r\n",
        f.a
    );
    for i in 0..300 {
        let _ = write!(head, "X-{i}: y\r\n");
    }
    head.push_str("\r\n");
    assert_eq!(f.api_raw(head.as_bytes()).status, 400);
    let h = f.health();
    assert_eq!(limit(&h, "api-header-lines"), (256, 1));
    assert_eq!(limit(&h, "api-head-bytes").1, 0);
    assert_eq!(limit(&h, "header-lines").1, 1);
}

/// A chunk extension over its limit, and an unmatched first request kept
/// cut, each reach their own entry.
#[test]
fn a_chunk_extension_and_a_cut_unmatched_request_are_counted() {
    let f = fixture(Limits::default());
    let label = f.mint(&f.a, None).label;
    let sent = format!(
        "POST /{label}/ HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n\
         1;{}\r\na\r\n0\r\n\r\n",
        "e".repeat(5000)
    );
    let reply = interact(f.server().http(), sent.as_bytes(), usize::MAX);
    assert_eq!(reply, OK_CLOSE);
    assert_eq!(f.reached("chunk-extension-bytes"), 1);
    assert_eq!(f.reached("body-bytes"), 0);
    // No label, and longer than the 4 KiB kept of a new source's first
    // request; the second from the same source is only counted.
    let big = format!(
        "GET / HTTP/1.1\r\nHost: x\r\nX-Pad: {}\r\n\r\n",
        "p".repeat(5000)
    );
    for _ in 0..2 {
        let reply = interact(f.server().http(), big.as_bytes(), OK_KEEP.len());
        assert_eq!(reply, OK_KEEP);
    }
    let h = f.health();
    assert_eq!(limit(&h, "unmatched-keep-bytes"), (4096, 1));
    assert_eq!(h.unmatched.requests, 2);
}

/// Trailers over the interaction listener's limits count under
/// `trailer-bytes`, by bytes and by lines, and not under `body-bytes`.
#[test]
fn interaction_trailers_over_their_limits_are_counted() {
    let f = fixture(Limits::default());
    let label = f.mint(&f.a, None).label;
    let head = format!(
        "POST /{label}/ HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n"
    );
    let by_bytes = format!("{head}X: {}\r\n\r\n", "t".repeat(33 * 1024));
    assert_eq!(
        interact(f.server().http(), by_bytes.as_bytes(), usize::MAX),
        OK_CLOSE
    );
    assert_eq!(f.reached("trailer-bytes"), 1);
    let mut by_lines = head;
    for i in 0..300 {
        let _ = write!(by_lines, "T{i}: y\r\n");
    }
    by_lines.push_str("\r\n");
    assert_eq!(
        interact(f.server().http(), by_lines.as_bytes(), usize::MAX),
        OK_CLOSE
    );
    let h = f.health();
    assert_eq!(limit(&h, "trailer-bytes"), (32 * 1024, 2));
    assert_eq!(limit(&h, "body-bytes").1, 0);
    assert_eq!(limit(&h, "api-trailer-bytes").1, 0);
}

/// bn-2gse item 3: a store error is counted in health, from the
/// interaction listener and from the API alike.
#[test]
fn a_store_error_is_counted_in_health() {
    let f = fixture(Limits::default());
    assert_eq!(f.health().store.errors, 0);
    let db = rusqlite::Connection::open(f.data().join("oob.db")).expect("db");
    db.execute_batch("DROP TABLE unmatched; DROP TABLE interactions;")
        .expect("drop");
    drop(db);
    // An unmatched request: its count cannot be written.
    let reply = interact(
        f.server().http(),
        b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
        OK_KEEP.len(),
    );
    assert_eq!(reply, OK_KEEP);
    assert_eq!(f.health().store.errors, 1);
    // A listing cannot be read.
    let reply = f.api(Some(&f.a), "GET", "/v1/interactions", b"");
    assert_eq!(reply.status, 500);
    assert_eq!(f.health().store.errors, 2);
}

/// An API TLS handshake that never starts is counted at its timeout.
#[test]
fn an_api_handshake_past_its_time_is_counted() {
    let limits = Limits {
        handshake_timeout: Duration::from_secs(1),
        ..Limits::default()
    };
    let f = fixture(limits);
    let stream = TcpStream::connect(f.server().api()).expect("connect");
    let mut stream = bounded_within(stream, Duration::from_secs(10));
    let started = Instant::now();
    let mut buf = [0_u8; 16];
    assert!(matches!(stream.read(&mut buf), Ok(0) | Err(_)));
    assert!(started.elapsed() >= Duration::from_millis(900));
    assert_eq!(f.reached("api-handshake-ms"), 1);
}

#[test]
fn one_server_per_data_directory_and_private_files() {
    let mut f = fixture(Limits::default());
    let err = server::start(&config(&f.data(), Limits::default())).expect_err("second serve");
    assert!(
        matches!(err, StartError::Store(StoreError::Locked(_))),
        "{err}"
    );
    let label = f.mint(&f.a, None).label;
    let sent = format!("GET /{label}/ HTTP/1.1\r\nHost: x\r\n\r\n");
    assert_eq!(
        interact(f.server().http(), sent.as_bytes(), OK_KEEP.len()),
        OK_KEEP
    );
    let mode = |p: &Path| std::fs::metadata(p).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode(&f.data()), 0o700);
    for entry in std::fs::read_dir(f.data()).expect("dir") {
        let path = entry.expect("entry").path();
        assert_eq!(mode(&path), 0o600, "{}", path.display());
    }
    // A restart keeps the pin and the interactions; new ids sort after.
    let pin = f.server().pin();
    let before = f.list(&f.a, "").interactions;
    f.server.take().expect("running").shutdown();
    f.server = Some(server::start(&config(&f.data(), Limits::default())).expect("restart"));
    assert_eq!(f.server().pin(), pin);
    assert_eq!(f.list(&f.a, "").interactions, before);
    assert_eq!(
        interact(f.server().http(), sent.as_bytes(), OK_KEEP.len()),
        OK_KEEP
    );
    let after = f.list(&f.a, "").interactions;
    assert_eq!(after.len(), 2);
    assert!(after[1].id > after[0].id);
}

#[test]
fn api_input_is_checked() {
    let f = fixture(Limits::default());
    let long = "p".repeat(wire::MAX_PURPOSE + 1);
    let body = serde_json::to_vec(&serde_json::json!({ "purpose": long })).expect("json");
    assert_eq!(f.api(Some(&f.a), "POST", "/v1/labels", &body).status, 400);
    assert_eq!(f.reached("api-purpose-bytes"), 1);
    assert_eq!(
        f.api(Some(&f.a), "POST", "/v1/labels", b"{\"other\":1}")
            .status,
        400
    );
    assert_eq!(f.api(Some(&f.a), "GET", "/v1/labels", b"").status, 405);
    assert_eq!(f.api(Some(&f.a), "POST", "/v1/health", b"").status, 405);
    for query in [
        "?since=yesterday",
        "?until=2026",
        "?after=nope",
        "?limit=0",
        "?limit=1001",
        "?limit=1&limit=2",
        "?unknown=1",
    ] {
        let reply = f.api(Some(&f.a), "GET", &format!("/v1/interactions{query}"), b"");
        assert_eq!(reply.status, 400, "{query}");
    }
    // Over a page, however many digits; 0 is no number of the range, not
    // over it.
    let reply = f.api(
        Some(&f.a),
        "GET",
        "/v1/interactions?limit=99999999999999999999999",
        b"",
    );
    assert_eq!(reply.status, 400);
    assert_eq!(f.reached("api-page-size"), 2);
    // A time window.
    let label = f.mint(&f.a, None).label;
    let sent = format!("GET /{label}/ HTTP/1.1\r\nHost: x\r\n\r\n");
    assert_eq!(
        interact(f.server().http(), sent.as_bytes(), OK_KEEP.len()),
        OK_KEEP
    );
    let got = f.list(&f.a, "").interactions;
    let at = &got[0].received_at;
    assert_eq!(f.list(&f.a, &format!("?since={at}")).interactions.len(), 1);
    assert!(
        f.list(&f.a, &format!("?until={at}"))
            .interactions
            .is_empty()
    );
    assert!(
        f.list(&f.a, "?since=2999-01-01T00:00:00Z")
            .interactions
            .is_empty()
    );
}
