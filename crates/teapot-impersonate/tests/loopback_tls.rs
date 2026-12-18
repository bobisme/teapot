#![cfg(feature = "backend")]

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use teapot_impersonate::{
    AlpnPolicy, AuthorizationGate, BodyFraming, BrowserProfile, ImpersonateClient, Method,
    Protocol, Request, RequestScope,
};
use teapot_test_support::sock::bounded_within;

const FIREFOX_UA: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:151.0) Gecko/20100101 Firefox/151.0";
const CHROME_UA: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36";

struct TlsFixture {
    root: Vec<u8>,
    server: Arc<ServerConfig>,
}

fn tls_fixture(name: &str) -> TlsFixture {
    tls_fixture_with_alpn(name, &[b"http/1.1"])
}

fn tls_fixture_with_alpn(name: &str, alpn: &[&[u8]]) -> TlsFixture {
    let ca_key = KeyPair::generate().expect("CA key");
    let mut ca = CertificateParams::new(Vec::<String>::new()).expect("CA params");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let root = ca.self_signed(&ca_key).expect("CA certificate");
    let issuer = Issuer::new(ca, ca_key);

    let leaf_key = KeyPair::generate().expect("leaf key");
    let mut leaf = CertificateParams::new(vec![name.to_owned()]).expect("leaf params");
    leaf.is_ca = IsCa::ExplicitNoCa;
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = leaf
        .signed_by(&leaf_key, &issuer)
        .expect("leaf certificate");

    let mut server =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![
                    leaf.der().clone(),
                    CertificateDer::from(root.der().to_vec()),
                ],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
            .expect("server config");
    server.alpn_protocols = alpn.iter().map(|id| id.to_vec()).collect();
    TlsFixture {
        root: root.der().to_vec(),
        server: Arc::new(server),
    }
}

fn serve_tls_once(server: Arc<ServerConfig>) -> (SocketAddr, thread::JoinHandle<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind TLS listener");
    let address = listener.local_addr().expect("TLS listener address");
    let worker = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept TLS client");
        let stream = bounded_within(stream, Duration::from_secs(2));
        let connection = ServerConnection::new(server).expect("server connection");
        let mut stream = StreamOwned::new(connection, stream);
        let mut request = Vec::new();
        let mut chunk = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let count = match stream.read(&mut chunk) {
                Ok(0) | Err(_) => return false,
                Ok(count) => count,
            };
            request.extend_from_slice(&chunk[..count]);
        }
        if stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .is_err()
        {
            return false;
        }
        stream.flush().is_ok()
    });
    (address, worker)
}

/// What one lab TLS server saw of one client (bn-2xtfq).
#[derive(Debug, Default)]
struct Seen {
    /// The `ClientHello`'s ALPN list, in offered order.
    offered_alpn: Vec<Vec<u8>>,
    /// The protocol the server selected.
    selected: Option<Vec<u8>>,
    /// HTTP/1: the request head as written.
    http1_head: Vec<u8>,
    /// HTTP/2: the client's SETTINGS, in order.
    settings: Vec<(u16, u32)>,
    /// HTTP/2: the client's connection `WINDOW_UPDATE` increment.
    window_update: Option<u32>,
    /// HTTP/2: the request's decoded header block, in order.
    h2_headers: Vec<(String, String)>,
}

/// Accepts one TLS client, recording its ALPN offer, and answers `ok` over
/// whichever of HTTP/2 and HTTP/1.1 `server` selects.
fn serve_recording_once(server: Arc<ServerConfig>) -> (SocketAddr, thread::JoinHandle<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind TLS listener");
    let address = listener.local_addr().expect("TLS listener address");
    let worker = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept TLS client");
        let mut stream = bounded_within(stream, Duration::from_secs(5));
        let mut acceptor = rustls::server::Acceptor::default();
        let accepted = loop {
            acceptor.read_tls(&mut stream).expect("read ClientHello");
            if let Some(accepted) = acceptor.accept().map_err(|(e, _)| e).expect("ClientHello") {
                break accepted;
            }
        };
        let mut seen = Seen {
            offered_alpn: accepted
                .client_hello()
                .alpn()
                .map_or_else(Vec::new, |ids| ids.map(<[u8]>::to_vec).collect()),
            ..Seen::default()
        };
        let connection = accepted
            .into_connection(server)
            .map_err(|(e, _)| e)
            .expect("TLS connection");
        let mut tls = StreamOwned::new(connection, stream);
        // The handshake completes on the first application read.
        let mut first = [0_u8; 1];
        tls.read_exact(&mut first).expect("first application byte");
        seen.selected = tls.conn.alpn_protocol().map(<[u8]>::to_vec);
        if seen.selected.as_deref() == Some(b"h2") {
            serve_h2(&mut tls, first[0], &mut seen);
        } else {
            seen.http1_head.push(first[0]);
            let mut chunk = [0_u8; 1024];
            while !seen.http1_head.windows(4).any(|w| w == b"\r\n\r\n") {
                let count = tls.read(&mut chunk).expect("HTTP/1 request head");
                assert_ne!(count, 0, "the client closed before its request head");
                seen.http1_head.extend_from_slice(&chunk[..count]);
            }
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .expect("HTTP/1 response");
            tls.flush().expect("flush HTTP/1 response");
        }
        seen
    });
    (address, worker)
}

fn h2_frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).expect("frame length");
    let mut frame = len.to_be_bytes()[1..].to_vec();
    frame.extend_from_slice(&[kind, flags]);
    frame.extend_from_slice(&stream.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn serve_h2(tls: &mut (impl Read + Write), first: u8, seen: &mut Seen) {
    let mut preface = [0_u8; 24];
    preface[0] = first;
    tls.read_exact(&mut preface[1..]).expect("HTTP/2 preface");
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    tls.write_all(&h2_frame(4, 0, 0, &[]))
        .expect("server SETTINGS");
    let mut decoder = asupersync::http::h2::HpackDecoder::new();
    let stream = loop {
        let mut header = [0_u8; 9];
        tls.read_exact(&mut header).expect("frame header");
        let len = usize::try_from(u32::from_be_bytes([0, header[0], header[1], header[2]]))
            .expect("frame length");
        let (kind, flags) = (header[3], header[4]);
        let stream = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff;
        let mut payload = vec![0_u8; len];
        tls.read_exact(&mut payload).expect("frame payload");
        match kind {
            4 if flags & 1 == 0 => {
                seen.settings = payload
                    .as_chunks::<6>()
                    .0
                    .iter()
                    .map(|s| {
                        (
                            u16::from_be_bytes([s[0], s[1]]),
                            u32::from_be_bytes([s[2], s[3], s[4], s[5]]),
                        )
                    })
                    .collect();
                tls.write_all(&h2_frame(4, 1, 0, &[]))
                    .expect("SETTINGS ACK");
            }
            8 if stream == 0 => {
                seen.window_update = Some(u32::from_be_bytes(
                    payload[..4].try_into().expect("increment"),
                ));
            }
            1 => {
                assert_ne!(flags & 0x4, 0, "one HEADERS frame carries the whole block");
                let mut block = &payload[..];
                let pad = if flags & 0x8 == 0 {
                    0
                } else {
                    let pad = usize::from(block[0]);
                    block = &block[1..];
                    pad
                };
                if flags & 0x20 != 0 {
                    block = &block[5..];
                }
                let block = &block[..block.len() - pad];
                let mut bytes = asupersync::bytes::Bytes::copy_from_slice(block);
                seen.h2_headers = decoder
                    .decode(&mut bytes)
                    .expect("HPACK header block")
                    .into_iter()
                    .map(|h| (h.name, h.value))
                    .collect();
                break stream;
            }
            _ => {}
        }
    };
    // :status 200 (static index 8), then the body and a clean GOAWAY.
    tls.write_all(&h2_frame(1, 0x4, stream, &[0x88]))
        .expect("response HEADERS");
    tls.write_all(&h2_frame(0, 0x1, stream, b"ok"))
        .expect("response DATA");
    let mut goaway = stream.to_be_bytes().to_vec();
    goaway.extend_from_slice(&[0, 0, 0, 0]);
    tls.write_all(&h2_frame(7, 0, 0, &goaway)).expect("GOAWAY");
    tls.flush().expect("flush HTTP/2 response");
    // Close only after the client does: closing with its SETTINGS ACK
    // unread would reset the connection under the response. The bounded
    // socket ends this read at its deadline at the latest.
    let mut rest = [0_u8; 1024];
    while matches!(tls.read(&mut rest), Ok(count) if count > 0) {}
}

fn request(gate: &AuthorizationGate, address: SocketAddr, insecure: bool) -> Request {
    let scope = RequestScope {
        profile: BrowserProfile::Chrome(149),
        method: Method::Get,
        framing: BodyFraming::None,
        scheme: "https".to_owned(),
        tls_server_name: "parity.test".to_owned(),
        checked_addr: address,
        host_header: "parity.test".to_owned(),
        path_and_query: "/".to_owned(),
        user_agent: CHROME_UA.to_owned(),
        headers: Vec::new(),
        accept_invalid_certificate: insecure,
    };
    Request {
        authorization: gate
            .authorize_for(Duration::from_secs(5), &scope)
            .expect("authorize TLS request"),
        scope,
        body: Vec::new(),
        alpn: AlpnPolicy::Profile,
    }
}

fn send_with_trust(
    trust: &[Vec<u8>],
    server: Arc<ServerConfig>,
    insecure: bool,
) -> (Result<Vec<u8>, String>, bool) {
    let (address, server) = serve_tls_once(server);
    let gate = AuthorizationGate::new();
    let client = ImpersonateClient::spawn(gate.clone(), trust).expect("spawn trusted worker");
    let result = client
        .try_reserve()
        .expect("reserve trusted worker")
        .send(request(&gate, address, insecure))
        .and_then(|response| response.body.collect_limited(2));
    let reached_http = server.join().expect("join TLS server");
    (result, reached_http)
}

fn capture_client_hello(run: impl FnOnce(SocketAddr)) -> Vec<u8> {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback TLS listener");
    let checked_addr = listener.local_addr().expect("listener address");
    let capture = thread::spawn(move || {
        let (stream, peer) = listener.accept().expect("accept one TLS connection");
        assert_eq!(peer.ip(), checked_addr.ip());
        let mut stream = bounded_within(stream, Duration::from_secs(2));
        let mut record_header = [0_u8; 5];
        stream
            .read_exact(&mut record_header)
            .expect("read TLS record header");
        assert_eq!(record_header[0], 22, "first record is a TLS handshake");
        let record_len = usize::from(u16::from_be_bytes([record_header[3], record_header[4]]));
        let mut hello = Vec::with_capacity(5 + record_len);
        hello.extend_from_slice(&record_header);
        hello.resize(5 + record_len, 0);
        stream
            .read_exact(&mut hello[5..])
            .expect("read complete ClientHello record");
        drop(stream);

        listener
            .set_nonblocking(true)
            .expect("make listener nonblocking");
        thread::sleep(Duration::from_millis(25));
        assert_eq!(
            listener
                .accept()
                .expect_err("dependency retries are disabled")
                .kind(),
            io::ErrorKind::WouldBlock
        );
        hello
    });
    run(checked_addr);
    capture.join().expect("join TLS capture")
}

fn rustls_client_hello(address: SocketAddr) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from("sni.test")
        .expect("server name")
        .to_owned();
    let mut connection = rustls::ClientConnection::new(Arc::new(config), name)
        .expect("build rustls client connection");
    connection
        .writer()
        .write_all(b"GET / HTTP/1.1\r\nHost: sni.test\r\n\r\n")
        .expect("queue request");
    let mut stream = TcpStream::connect(address).expect("connect checked loopback address");
    while connection.wants_write() {
        connection
            .write_tls(&mut stream)
            .expect("write ClientHello");
    }
}

fn cipher_suites(client_hello: &[u8]) -> Vec<u16> {
    let mut offset = 5 + 4 + 2 + 32;
    let session_len = usize::from(client_hello[offset]);
    offset += 1 + session_len;
    let suites_len = usize::from(u16::from_be_bytes([
        client_hello[offset],
        client_hello[offset + 1],
    ]));
    offset += 2;
    let (suites, remainder) = client_hello[offset..offset + suites_len].as_chunks::<2>();
    assert!(remainder.is_empty(), "cipher suites are pairs");
    suites
        .iter()
        .map(|suite| u16::from_be_bytes(*suite))
        .collect()
}

fn alpn_protocols(client_hello: &[u8]) -> Vec<Vec<u8>> {
    let mut offset = 5 + 4 + 2 + 32;
    offset += 1 + usize::from(client_hello[offset]);
    let suites_len = usize::from(u16::from_be_bytes([
        client_hello[offset],
        client_hello[offset + 1],
    ]));
    offset += 2 + suites_len;
    offset += 1 + usize::from(client_hello[offset]);
    let extensions_len = usize::from(u16::from_be_bytes([
        client_hello[offset],
        client_hello[offset + 1],
    ]));
    offset += 2;
    let extensions_end = offset + extensions_len;
    while offset < extensions_end {
        let kind = u16::from_be_bytes([client_hello[offset], client_hello[offset + 1]]);
        let len = usize::from(u16::from_be_bytes([
            client_hello[offset + 2],
            client_hello[offset + 3],
        ]));
        offset += 4;
        if kind == 16 {
            let protocols_end = offset
                + 2
                + usize::from(u16::from_be_bytes([
                    client_hello[offset],
                    client_hello[offset + 1],
                ]));
            offset += 2;
            let mut protocols = Vec::new();
            while offset < protocols_end {
                let protocol_len = usize::from(client_hello[offset]);
                offset += 1;
                protocols.push(client_hello[offset..offset + protocol_len].to_vec());
                offset += protocol_len;
            }
            return protocols;
        }
        offset += len;
    }
    Vec::new()
}

#[test]
fn checked_address_and_profile_control_the_client_hello() {
    const PATH_MARKER: &str = "tls-path-error-marker-5cc3";
    const QUERY_MARKER: &str = "tls-query-error-marker-895f";
    const HEADER_MARKER: &str = "tls-header-error-marker-a78f";

    let impersonated = capture_client_hello(|checked_addr| {
        let gate = AuthorizationGate::new();
        let client = ImpersonateClient::spawn(gate.clone(), &[]).expect("spawn private worker");
        let scope = RequestScope {
            profile: BrowserProfile::Firefox(151),
            method: Method::Get,
            framing: BodyFraming::None,
            scheme: "https".to_owned(),
            tls_server_name: "sni.test".to_owned(),
            checked_addr,
            host_header: "host-is-separate.example:8443".to_owned(),
            path_and_query: format!("/{PATH_MARKER}?token={QUERY_MARKER}"),
            user_agent: FIREFOX_UA.to_owned(),
            headers: vec![("Cookie".to_owned(), format!("session={HEADER_MARKER}"))],
            accept_invalid_certificate: true,
        };
        let request = Request {
            authorization: gate
                .authorize_for(Duration::from_secs(2), &scope)
                .expect("authorize checked request"),
            scope,
            body: Vec::new(),
            alpn: AlpnPolicy::Profile,
        };
        let error = client
            .try_reserve()
            .expect("reserve backend")
            .send(request)
            .expect_err("capture peer closes during TLS handshake");
        for marker in [PATH_MARKER, QUERY_MARKER, HEADER_MARKER] {
            assert!(!error.contains(marker), "TLS error exposed request data");
        }
        assert_eq!(error, "send wreq request: connection failed");
    });
    let rustls = capture_client_hello(rustls_client_hello);
    let chrome = capture_client_hello(|checked_addr| {
        let gate = AuthorizationGate::new();
        let client = ImpersonateClient::spawn(gate.clone(), &[]).expect("spawn Chrome worker");
        let scope = RequestScope {
            profile: BrowserProfile::Chrome(149),
            method: Method::Get,
            framing: BodyFraming::None,
            scheme: "https".to_owned(),
            tls_server_name: "sni.test".to_owned(),
            checked_addr,
            host_header: "host-is-separate.example:8443".to_owned(),
            path_and_query: "/".to_owned(),
            user_agent: CHROME_UA.to_owned(),
            headers: Vec::new(),
            accept_invalid_certificate: true,
        };
        let request = Request {
            authorization: gate
                .authorize_for(Duration::from_secs(2), &scope)
                .expect("authorize checked Chrome request"),
            scope,
            body: Vec::new(),
            alpn: AlpnPolicy::Profile,
        };
        client
            .try_reserve()
            .expect("reserve Chrome backend")
            .send(request)
            .expect_err("capture peer closes during Chrome TLS handshake");
    });

    assert!(
        impersonated
            .windows("sni.test".len())
            .any(|bytes| bytes == b"sni.test"),
        "ClientHello carries the separately supplied server name"
    );
    assert_eq!(
        alpn_protocols(&impersonated),
        vec![b"http/1.1".to_vec()],
        "a Host field apart from the TLS name never offers h2: HTTP/2 would send the TLS name as :authority"
    );
    assert_ne!(
        cipher_suites(&impersonated),
        cipher_suites(&rustls),
        "the selected browser profile must not emit rustls's cipher-suite fingerprint"
    );
    assert_ne!(
        cipher_suites(&impersonated),
        cipher_suites(&chrome),
        "a Firefox UA must emit the Firefox profile and never the Chrome profile"
    );
}

#[test]
fn explicit_startup_roots_control_verified_tls_and_insecure_remains_explicit() {
    let trusted = tls_fixture("parity.test");
    let omitted = tls_fixture("parity.test");
    let trust = [trusted.root.clone()];

    let (accepted, reached_http) = send_with_trust(&trust, Arc::clone(&trusted.server), false);
    assert_eq!(accepted.expect("selected private CA is trusted"), b"ok");
    assert!(reached_http, "trusted peer received the HTTP request");

    let (rejected, reached_http) = send_with_trust(&trust, Arc::clone(&omitted.server), false);
    let error = rejected.expect_err("an omitted CA must not be trusted");
    assert!(error.contains("connection failed"), "{error}");
    assert!(!reached_http, "untrusted peer must not receive HTTP bytes");

    let (overridden, reached_http) = send_with_trust(&trust, omitted.server, true);
    assert_eq!(
        overridden.expect("the explicit insecure policy overrides verification"),
        b"ok"
    );
    assert!(
        reached_http,
        "explicit insecure peer received the HTTP request"
    );
}

const H2_HELLO: [&[u8]; 2] = [b"h2", b"http/1.1"];

/// One verified request to `parity.test` at the lab server's port, its Host
/// field the TLS name and port (so h2 may be offered), over `server`.
fn send_recorded(
    server: Arc<ServerConfig>,
    root: &[u8],
    profile: BrowserProfile,
    user_agent: &str,
    alpn: AlpnPolicy,
) -> (Protocol, Vec<u8>, Seen, String) {
    let (address, seen) = serve_recording_once(server);
    let host = format!("parity.test:{}", address.port());
    let gate = AuthorizationGate::new();
    let client =
        ImpersonateClient::spawn(gate.clone(), &[root.to_vec()]).expect("spawn private worker");
    let scope = RequestScope {
        profile,
        method: Method::Get,
        framing: BodyFraming::None,
        scheme: "https".to_owned(),
        tls_server_name: "parity.test".to_owned(),
        checked_addr: address,
        host_header: host.clone(),
        path_and_query: "/h2?probe=1".to_owned(),
        user_agent: user_agent.to_owned(),
        headers: vec![("Accept".to_owned(), "text/html".to_owned())],
        accept_invalid_certificate: false,
    };
    let request = Request {
        authorization: gate
            .authorize_for(Duration::from_secs(5), &scope)
            .expect("authorize request"),
        scope,
        body: Vec::new(),
        alpn,
    };
    let response = client
        .try_reserve()
        .expect("reserve backend")
        .send(request)
        .expect("response head");
    let protocol = response.protocol;
    let body = response.body.collect_limited(16).expect("response body");
    (protocol, body, seen.join().expect("join lab server"), host)
}

/// bn-2xtfq: an HTTP/2-only server is reached with the profile's ALPN,
/// SETTINGS, connection window and pseudo-header order, and the approved Host
/// field as `:authority` with no Host field beside it.
#[test]
fn http2_only_server_gets_the_profile_alpn_settings_and_pseudo_order() {
    struct Case {
        profile: BrowserProfile,
        user_agent: &'static str,
        pseudo: [&'static str; 4],
        settings: &'static [(u16, u32)],
        window: u32,
    }
    let cases = [
        Case {
            profile: BrowserProfile::Chrome(149),
            user_agent: CHROME_UA,
            pseudo: [":method", ":authority", ":scheme", ":path"],
            // HEADER_TABLE_SIZE, ENABLE_PUSH, INITIAL_WINDOW_SIZE,
            // MAX_HEADER_LIST_SIZE: Chrome's own SETTINGS.
            settings: &[(1, 65_536), (2, 0), (4, 6_291_456), (6, 262_144)],
            window: 15_663_105,
        },
        Case {
            profile: BrowserProfile::Firefox(151),
            user_agent: FIREFOX_UA,
            pseudo: [":method", ":path", ":authority", ":scheme"],
            // HEADER_TABLE_SIZE, ENABLE_PUSH, INITIAL_WINDOW_SIZE,
            // MAX_FRAME_SIZE: Firefox's own SETTINGS.
            settings: &[(1, 65_536), (2, 0), (4, 131_072), (5, 16_384)],
            window: 12_517_377,
        },
    ];
    for case in cases {
        let fixture = tls_fixture_with_alpn("parity.test", &[b"h2"]);
        let (protocol, body, seen, host) = send_recorded(
            fixture.server,
            &fixture.root,
            case.profile,
            case.user_agent,
            AlpnPolicy::Profile,
        );
        let label = format!("{:?}", case.profile);
        assert_eq!(
            seen.offered_alpn, H2_HELLO,
            "{label}: the profile's ALPN, h2 first"
        );
        assert_eq!(seen.selected.as_deref(), Some(&b"h2"[..]), "{label}");
        assert_eq!(
            protocol,
            Protocol::Http2,
            "{label}: the response says HTTP/2"
        );
        assert_eq!(body, b"ok", "{label}");
        assert_eq!(seen.settings, case.settings, "{label}: SETTINGS");
        assert_eq!(
            seen.window_update,
            Some(case.window),
            "{label}: connection window"
        );
        let names: Vec<&str> = seen.h2_headers.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names[..4], case.pseudo, "{label}: pseudo-header order");
        let field = |name: &str| {
            seen.h2_headers
                .iter()
                .filter(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            field(":authority"),
            [host.as_str()],
            "{label}: the Host field"
        );
        assert_eq!(field(":path"), ["/h2?probe=1"], "{label}");
        assert_eq!(field(":scheme"), ["https"], "{label}");
        assert!(
            field("host").is_empty(),
            "{label}: no Host field over HTTP/2"
        );
        assert_eq!(field("user-agent"), [case.user_agent], "{label}");
        assert_eq!(field("accept"), ["text/html"], "{label}");
    }
}

/// bn-2xtfq: an HTTP/1.1-only server still works after the h2 offer, with
/// the approved Host field written once and first; `Http1Only` (a clearance
/// earned under that offer) offers http/1.1 alone.
#[test]
fn http1_only_server_still_works_and_http1_only_policy_offers_http1() {
    for (alpn, offered) in [
        (AlpnPolicy::Profile, &H2_HELLO[..]),
        (AlpnPolicy::Http1Only, &H2_HELLO[1..]),
    ] {
        let fixture = tls_fixture("parity.test");
        let (protocol, body, seen, host) = send_recorded(
            fixture.server,
            &fixture.root,
            BrowserProfile::Chrome(149),
            CHROME_UA,
            alpn,
        );
        assert_eq!(seen.offered_alpn, offered, "{alpn:?}");
        assert_eq!(seen.selected.as_deref(), Some(&b"http/1.1"[..]), "{alpn:?}");
        assert_eq!(protocol, Protocol::Http1, "{alpn:?}");
        assert_eq!(body, b"ok", "{alpn:?}");
        let head = String::from_utf8(seen.http1_head).expect("UTF-8 head");
        assert!(
            head.starts_with(&format!("GET /h2?probe=1 HTTP/1.1\r\nHost: {host}\r\n")),
            "{alpn:?}: {head}"
        );
        assert_eq!(
            head.to_ascii_lowercase().matches("\r\nhost:").count(),
            1,
            "{head}"
        );
    }
}
