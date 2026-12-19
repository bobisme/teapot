//! Real loopback coverage for the M6 challenge fixtures (bn-1h64).
//! Everything here uses the local testbed CA and synthetic values; no request
//! reaches an external host.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use teapot_test_support::sock::bounded_within;
use teapot_testbed::endpoints::app::challenge::{CLEARANCE_COOKIE, CLEARANCE_TTL, FIXED_NOW};
use teapot_testbed::server::Testbed;

const TIMEOUT: Duration = Duration::from_secs(30);
const UA: &str = "Fixture Browser/1";

#[derive(Debug)]
struct Response {
    status: u16,
    head: String,
    body: String,
}

impl Response {
    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().skip(1).find_map(|line| {
            let (got, value) = line.split_once(':')?;
            got.eq_ignore_ascii_case(name).then_some(value.trim())
        })
    }
}

fn parse_response(bytes: &[u8]) -> Response {
    let text = String::from_utf8_lossy(bytes);
    let (head, body) = text.split_once("\r\n\r\n").expect("response head");
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .expect("status");
    Response {
        status,
        head: head.to_owned(),
        body: body.to_owned(),
    }
}

fn request(method: &str, path: &str, host: &str, ua: Option<&str>, extra: &str) -> Vec<u8> {
    let ua = ua.map_or_else(String::new, |ua| format!("User-Agent: {ua}\r\n"));
    format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\n{ua}{extra}Content-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

fn plain(addr: SocketAddr, req: &[u8]) -> Response {
    let mut socket = bounded_within(TcpStream::connect(addr).expect("connect"), TIMEOUT);
    socket.write_all(req).expect("write");
    let mut bytes = Vec::new();
    socket.read_to_end(&mut bytes).expect("read");
    parse_response(&bytes)
}

fn clearance_from(body: &str) -> String {
    let marker = format!("{CLEARANCE_COOKIE}=");
    let rest = body.split_once(&marker).expect("clearance script").1;
    rest.split(';').next().expect("cookie value").to_owned()
}

fn client_config(
    ca: &rustls_pki_types::CertificateDer<'static>,
    browser_shape: bool,
) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.clone()).expect("root");
    let mut provider = rustls::crypto::ring::default_provider();
    if browser_shape {
        provider.secure_random = Box::leak(Box::new(SeedRandom {
            calls: AtomicUsize::new(0),
        }));
    }
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = if browser_shape {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    Arc::new(config)
}

/// Rustls randomizes otherwise order-insensitive extensions. Seed 4 gives the
/// fixture's one admitted order (`BROWSER_SHAPE` in the fixture: SNI, groups,
/// session ticket, signature algorithms, ALPN, point formats, status request,
/// versions, PSK modes, key share, extended master secret; bn-2jf84). This is
/// synthetic test data, not a browser impersonation facility.
#[derive(Debug)]
struct SeedRandom {
    calls: AtomicUsize,
}

impl rustls::crypto::SecureRandom for SeedRandom {
    fn fill(&self, bytes: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
        let call = self.calls.fetch_add(1, Ordering::Relaxed);
        bytes.fill(0x42);
        if call == 1 && bytes.len() == 2 {
            bytes.copy_from_slice(&4u16.to_be_bytes());
        }
        Ok(())
    }
}

fn tls(addr: SocketAddr, config: Arc<rustls::ClientConfig>, req: &[u8]) -> Response {
    let socket = bounded_within(TcpStream::connect(addr).expect("connect"), TIMEOUT);
    let name = rustls_pki_types::ServerName::try_from("localhost".to_owned()).expect("name");
    let conn = rustls::ClientConnection::new(config, name).expect("client");
    let mut stream = rustls::StreamOwned::new(conn, socket);
    stream.write_all(req).expect("write");
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).expect("read");
    parse_response(&bytes)
}

fn fixture_tls(testbed: &Testbed, browser_shape: bool, req: &[u8]) -> Response {
    tls(
        testbed.https_addr(),
        client_config(testbed.ca_der(), browser_shape),
        req,
    )
}

fn assert_no_external_url(response: &Response) {
    let body = response.body.to_ascii_lowercase();
    assert!(!body.contains("http://"), "{}", response.body);
    assert!(!body.contains("https://"), "{}", response.body);
}

fn clearance_matrix(testbed: &Testbed) -> String {
    let path = "/app/challenge/clearance";
    let addr = testbed.http_addr();

    // Plain HTTP has no ClientHello facts, so it fails closed and cannot mint
    // a token that would falsely prove fingerprint binding.
    let plain_missing = plain(addr, &request("GET", path, "testbed", Some(UA), ""));
    assert_eq!(plain_missing.status, 403);
    assert!(
        !plain_missing
            .body
            .contains(&format!("{CLEARANCE_COOKIE}=v2."))
    );
    assert_no_external_url(&plain_missing);

    let missing = fixture_tls(
        testbed,
        true,
        &request("GET", path, "testbed", Some(UA), ""),
    );
    assert_eq!(missing.status, 403);
    assert_eq!(missing.header("cf-mitigated"), Some("challenge"));
    assert_no_external_url(&missing);
    let cookie = clearance_from(&missing.body);
    assert!(cookie.starts_with("v2."));

    let wrong = fixture_tls(
        testbed,
        true,
        &request(
            "GET",
            path,
            "testbed",
            Some(UA),
            &format!("Cookie: {CLEARANCE_COOKIE}=v2.2000000300.wrong\r\n"),
        ),
    );
    assert_eq!(wrong.status, 403);

    // A second TLS connection with the same normalized fingerprint succeeds.
    let accepted = fixture_tls(
        testbed,
        true,
        &request(
            "GET",
            path,
            "testbed:8080",
            Some(UA),
            &format!("Cookie: {CLEARANCE_COOKIE}={cookie}\r\n"),
        ),
    );
    assert_eq!(accepted.status, 200, "{}", accepted.body);

    // The same host and User-Agent on a different ClientHello fails closed.
    let fingerprint_mismatch = fixture_tls(
        testbed,
        false,
        &request(
            "GET",
            path,
            "testbed",
            Some(UA),
            &format!("Cookie: {CLEARANCE_COOKIE}={cookie}\r\n"),
        ),
    );
    assert_eq!(fingerprint_mismatch.status, 403);

    let ua_mismatch = fixture_tls(
        testbed,
        true,
        &request(
            "GET",
            path,
            "testbed",
            Some("Different Browser/1"),
            &format!("Cookie: {CLEARANCE_COOKIE}={cookie}\r\n"),
        ),
    );
    assert_eq!(ua_mismatch.status, 403);

    let expired = fixture_tls(
        testbed,
        true,
        &request(
            "GET",
            path,
            "testbed",
            Some(UA),
            &format!(
                "Cookie: {CLEARANCE_COOKIE}={cookie}\r\nX-Testbed-Now: {}\r\n",
                FIXED_NOW + CLEARANCE_TTL,
            ),
        ),
    );
    assert_eq!(expired.status, 403);

    let cross_host = fixture_tls(
        testbed,
        true,
        &request(
            "GET",
            path,
            "other.testbed.test",
            Some(UA),
            &format!("Cookie: {CLEARANCE_COOKIE}={cookie}\r\n"),
        ),
    );
    assert_eq!(cross_host.status, 403);

    let no_ua = fixture_tls(testbed, true, &request("GET", path, "testbed", None, ""));
    assert_eq!(no_ua.status, 403);
    assert!(!no_ua.body.contains(&format!("{CLEARANCE_COOKIE}=v2.")));

    cookie
}

fn rechallenge_switches_and_log(testbed: &Testbed, cookie: &str) {
    let addr = testbed.http_addr();
    let path = "/app/challenge/clearance";

    let rechallenge = fixture_tls(
        testbed,
        true,
        &request(
            "GET",
            "/app/challenge/rechallenge",
            "testbed",
            Some(UA),
            &format!("Cookie: {CLEARANCE_COOKIE}={cookie}\r\n"),
        ),
    );
    assert_eq!(rechallenge.status, 403);
    assert!(rechallenge.body.contains("var dd="));
    assert_no_external_url(&rechallenge);
    assert!(!rechallenge.body.contains(CLEARANCE_COOKIE));

    let off = plain(
        addr,
        &request(
            "POST",
            "/app/_protection?fixture=clearance&on=0",
            "testbed",
            None,
            "",
        ),
    );
    assert_eq!(off.status, 200);
    assert!(off.body.contains("\"clearance\":false"));
    assert_eq!(
        plain(addr, &request("GET", path, "testbed", None, "")).status,
        200,
    );
    let on = plain(
        addr,
        &request(
            "POST",
            "/app/_protection?fixture=clearance&on=1",
            "testbed",
            None,
            "",
        ),
    );
    assert_eq!(on.status, 200);

    // The same control turns every independent fixture off and back on.
    let all_off = plain(
        addr,
        &request(
            "POST",
            "/app/_protection?fixture=all&on=0",
            "testbed",
            None,
            "",
        ),
    );
    assert_eq!(all_off.status, 200);
    assert!(all_off.body.contains("\"fingerprint\":false"));
    assert!(all_off.body.contains("\"rechallenge\":false"));
    for path in [
        "/app/challenge/clearance",
        "/app/challenge/fingerprint",
        "/app/challenge/rechallenge",
    ] {
        assert_eq!(
            plain(addr, &request("GET", path, "testbed", None, "")).status,
            200,
            "{path}",
        );
    }
    assert_eq!(
        plain(
            addr,
            &request(
                "POST",
                "/app/_protection?fixture=all&on=1",
                "testbed",
                None,
                "",
            ),
        )
        .status,
        200,
    );

    // Recorder output is the testbed's connection log. It records targets and
    // byte counts, never request headers or synthetic cookie values.
    let recorded = format!("{:?}", testbed.recorder().connections());
    assert!(!recorded.contains(cookie));
}

#[test]
fn clearance_cookie_negatives_one_success_rechallenge_and_switches() {
    let testbed = Testbed::start().expect("start");
    let cookie = clearance_matrix(&testbed);
    rechallenge_switches_and_log(&testbed, &cookie);
    testbed.shutdown();
}

#[test]
fn fingerprint_gate_reads_the_accepted_client_hello_shape() {
    let testbed = Testbed::start().expect("start");
    let req = request("GET", "/app/challenge/fingerprint", "testbed", Some(UA), "");

    // No TLS facts fails closed.
    assert_eq!(plain(testbed.http_addr(), &req).status, 403);

    // The native rustls shape offers HTTP/1 only and is challenged.
    let native = tls(
        testbed.https_addr(),
        client_config(testbed.ca_der(), false),
        &req,
    );
    assert_eq!(native.status, 403);
    assert!(native.body.contains("Reference #18."));

    // A deterministic browser-shaped order and browser ALPN pair passes. The
    // client is still rustls test code; this fixture makes no evasion claim.
    let browser_shaped = tls(
        testbed.https_addr(),
        client_config(testbed.ca_der(), true),
        &req,
    );
    assert_eq!(browser_shaped.status, 200, "{}", browser_shaped.body);
    testbed.shutdown();
}
