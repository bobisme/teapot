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
use rustls::{NamedGroup, ServerConfig, ServerConnection, StreamOwned};
use teapot_impersonate::{
    AddressEvidence, AlpnPolicy, AuthorizationGate, BodyFraming, BrowserProfile, DEFAULT_PER_HOST,
    ImpersonateClient, Method, Protocol, Request, RequestCancellation, RequestScope,
    TransactionEvidence,
};
use teapot_test_support::sock::bounded_within;

/// No phase of these requests runs out of time.
const LIMITS: teapot_impersonate::PhaseLimits = teapot_impersonate::PhaseLimits {
    turn: Duration::from_secs(30),
    connect: Duration::from_secs(30),
    give_way: Duration::from_secs(30),
    head: Duration::from_secs(30),
};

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

    let mut server = ServerConfig::builder_with_provider(teapot_tls::provider())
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
        headers: vec![("User-Agent".to_owned(), CHROME_UA.to_owned())],
        accept_invalid_certificate: insecure,
    };
    Request {
        authorization: gate
            .authorize_for(Duration::from_secs(5), &scope)
            .expect("authorize TLS request"),
        scope,
        body: Vec::new(),
        alpn: AlpnPolicy::Profile,
        body_idle: Duration::from_secs(30),
        limits: LIMITS,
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
    let request = request(&gate, address, insecure);
    let result = client
        .reserve(&request.scope)
        .expect("reserve trusted worker")
        .send(request)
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
    let config = rustls::ClientConfig::builder_with_provider(teapot_tls::provider())
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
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

/// The extensions of a `ClientHello` record, in the order sent.
fn extensions(client_hello: &[u8]) -> Vec<(u16, &[u8])> {
    let u16_at =
        |at: usize| usize::from(u16::from_be_bytes([client_hello[at], client_hello[at + 1]]));
    // Record header, handshake header, version and random.
    let mut at = 5 + 4 + 2 + 32;
    at += 1 + usize::from(client_hello[at]); // session id
    at += 2 + u16_at(at); // cipher suites
    at += 1 + usize::from(client_hello[at]); // compression methods
    let end = at + 2 + u16_at(at);
    at += 2;
    let mut found = Vec::new();
    while at < end {
        let kind = u16::from_be_bytes([client_hello[at], client_hello[at + 1]]);
        let len = u16_at(at + 2);
        found.push((kind, &client_hello[at + 4..at + 4 + len]));
        at += 4 + len;
    }
    found
}

/// The names in extension `kind` (ALPN and ALPS share the form), or `None`
/// when the hello has no such extension.
fn protocol_names(client_hello: &[u8], kind: u16) -> Option<Vec<Vec<u8>>> {
    let (_, body) = extensions(client_hello)
        .into_iter()
        .find(|(k, _)| *k == kind)?;
    let mut rest = &body[2..];
    let mut names = Vec::new();
    while let Some((&len, after)) = rest.split_first() {
        let (name, next) = after.split_at(usize::from(len));
        names.push(name.to_vec());
        rest = next;
    }
    Some(names)
}

fn alpn_protocols(client_hello: &[u8]) -> Vec<Vec<u8>> {
    protocol_names(client_hello, 16).expect("the hello has an ALPN extension")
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
            headers: vec![
                ("User-Agent".to_owned(), FIREFOX_UA.to_owned()),
                ("Cookie".to_owned(), format!("session={HEADER_MARKER}")),
            ],
            accept_invalid_certificate: true,
        };
        let request = Request {
            authorization: gate
                .authorize_for(Duration::from_secs(2), &scope)
                .expect("authorize checked request"),
            scope,
            body: Vec::new(),
            alpn: AlpnPolicy::Profile,
            body_idle: Duration::from_secs(30),
            limits: LIMITS,
        };
        let error = client
            .reserve(&request.scope)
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
            headers: vec![("User-Agent".to_owned(), CHROME_UA.to_owned())],
            accept_invalid_certificate: true,
        };
        let request = Request {
            authorization: gate
                .authorize_for(Duration::from_secs(2), &scope)
                .expect("authorize checked Chrome request"),
            scope,
            body: Vec::new(),
            alpn: AlpnPolicy::Profile,
            body_idle: Duration::from_secs(30),
            limits: LIMITS,
        };
        client
            .reserve(&request.scope)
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

/// A User-Agent of `profile`'s family and major.
fn user_agent_of(profile: BrowserProfile) -> String {
    match profile {
        BrowserProfile::Chrome(n) => format!(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{n}.0.0.0 Safari/537.36"
        ),
        BrowserProfile::Firefox(n) => {
            format!("Mozilla/5.0 (X11; Linux x86_64; rv:{n}.0) Gecko/20100101 Firefox/{n}.0")
        }
        BrowserProfile::Safari(n) => format!(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{n}.0 Safari/605.1.15"
        ),
        BrowserProfile::SafariIos(n) => format!(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{n}.0 Mobile/15E148 Safari/604.1"
        ),
    }
}

/// The hello `profile` sends to a `sni.test` whose Host field is its TLS
/// name and port, so that under [`AlpnPolicy::Profile`] `h2` is offered as in
/// the doctor's trial.
fn profile_hello(profile: BrowserProfile, alpn: AlpnPolicy) -> Vec<u8> {
    let user_agent = user_agent_of(profile);
    assert_eq!(
        teapot_impersonate::profile_for_user_agent(&user_agent),
        Ok(profile),
        "the User-Agent selects the profile under test"
    );
    capture_client_hello(|checked_addr| {
        let gate = AuthorizationGate::new();
        let client = ImpersonateClient::spawn(gate.clone(), &[]).expect("spawn worker");
        let scope = RequestScope {
            profile,
            method: Method::Get,
            framing: BodyFraming::None,
            scheme: "https".to_owned(),
            tls_server_name: "sni.test".to_owned(),
            checked_addr,
            host_header: format!("sni.test:{}", checked_addr.port()),
            path_and_query: "/app/challenge/fingerprint".to_owned(),
            headers: vec![("User-Agent".to_owned(), user_agent)],
            accept_invalid_certificate: true,
        };
        let request = Request {
            authorization: gate
                .authorize_for(Duration::from_secs(2), &scope)
                .expect("authorize checked request"),
            scope,
            body: Vec::new(),
            alpn,
            body_idle: Duration::from_secs(30),
            limits: LIMITS,
        };
        client
            .reserve(&request.scope)
            .expect("reserve backend")
            .send(request)
            .expect_err("capture peer closes during the TLS handshake");
    })
}

/// Every profile the backend accepts: it refuses a fallback that is not
/// compiled in.
fn every_profile() -> Vec<BrowserProfile> {
    let families: [fn(u16) -> BrowserProfile; 4] = [
        BrowserProfile::Chrome,
        BrowserProfile::Firefox,
        BrowserProfile::Safari,
        BrowserProfile::SafariIos,
    ];
    let profiles: Vec<BrowserProfile> = families
        .iter()
        .flat_map(|family| (0..=400).map(family))
        .filter(|&p| teapot_impersonate::profile_for_user_agent_or("curl/8", p).is_ok())
        .collect();
    assert!(
        profiles.len() >= 60,
        "the profile walk found the compiled profiles: {profiles:?}"
    );
    profiles
}

/// The extensions `profile` sends where it offers `h2`, sorted, without
/// GREASE and padding (21), which comes and goes with the hello's size.
///
/// Chrome 147's list is the one the browser itself sends (captured from
/// Chrome for Testing 147 with its field trials off). The others record what
/// wreq sends.
fn offered_extensions(profile: BrowserProfile) -> Vec<u16> {
    // server_name, status_request, supported_groups, ec_point_formats,
    // signature_algorithms, ALPN, extended_master_secret, supported_versions,
    // key_share, renegotiation_info.
    let mut kinds = vec![0, 5, 10, 11, 13, 16, 23, 43, 51, 65281];
    // SCT 18, certificate compression 27, record size limit 28, delegated
    // credentials 34, session ticket 35, PSK modes 45, ALPS 17513 then 17613,
    // ECH 65037.
    kinds.extend_from_slice(match profile {
        BrowserProfile::Chrome(105 | 116..=131) => &[18, 27, 35, 45, 17513, 65037][..],
        BrowserProfile::Chrome(..=114) => &[18, 27, 35, 45, 17513],
        BrowserProfile::Chrome(_) => &[18, 27, 35, 45, 17613, 65037],
        BrowserProfile::Firefox(..=117) => &[28, 34, 35, 45],
        BrowserProfile::Firefox(..=128) => &[28, 34, 65037],
        BrowserProfile::Firefox(..=133) => &[27, 28, 34, 35, 45, 65037],
        BrowserProfile::Firefox(_) => &[18, 27, 28, 34, 35, 45, 65037],
        BrowserProfile::Safari(_) | BrowserProfile::SafariIos(_) => &[18, 27, 45],
    });
    kinds.sort_unstable();
    kinds
}

/// bn-3ezv6: the hello of every profile, as captured on the wire, for each
/// ALPN offer. A wreq upgrade that changes what a profile sends fails here.
/// ALPS (17513, or 17613 since Chrome 132) goes with `h2` alone, as in Chrome.
#[test]
fn every_profile_sends_its_extensions_and_alps_only_where_it_offers_h2() {
    const ALPS: [u16; 2] = [17513, 17613];
    let h2 = || b"h2".to_vec();
    let http1 = || b"http/1.1".to_vec();
    for profile in every_profile() {
        let with_h2 = offered_extensions(profile);
        let without: Vec<u16> = with_h2
            .iter()
            .copied()
            .filter(|kind| !ALPS.contains(kind))
            .collect();
        for (policy, alpn, expected) in [
            (AlpnPolicy::Profile, vec![h2(), http1()], &with_h2),
            (AlpnPolicy::Http1Only, vec![http1()], &without),
        ] {
            let hello = profile_hello(profile, policy);
            let mut kinds: Vec<u16> = extensions(&hello)
                .into_iter()
                .map(|(kind, _)| kind)
                .filter(|kind| kind & 0x0f0f != 0x0a0a && *kind != 21)
                .collect();
            kinds.sort_unstable();
            assert_eq!(&kinds, expected, "{profile:?} {policy:?}");
            assert_eq!(alpn_protocols(&hello), alpn, "{profile:?} {policy:?}");
            for kind in ALPS {
                if let Some(names) = protocol_names(&hello, kind) {
                    assert_eq!(names, [h2()], "{profile:?}: ALPS is for h2");
                }
            }
        }
    }
}

/// bn-2jf84: the testbed's fingerprint fixture challenges every browser
/// profile this backend can present, on every hello. The fixture admits one
/// exact extension list (its seeded rustls client's, `BROWSER_SHAPE`), so a
/// hello with any extension outside that list is refused in every order. A
/// shuffle changes a hello's order, not which extensions the profile's
/// configuration emits. Captured, every profile sends ones rustls does not:
/// renegotiation info (65281) in all; certificate compression (27), ALPS
/// (17513 or 17613) and SCT (18) in Chrome's; record size limit (28) and
/// delegated credentials (34) in Firefox's. Only padding (21) and ECH GREASE
/// (65037) come and go between one hello and the next, with its size and
/// randomness. So each profile's hellos, read by the testbed's own parser,
/// must share an extension outside the list (the configured ones), and none
/// may pass.
#[test]
fn every_browser_profile_is_challenged_by_the_testbed_fingerprint_fixture() {
    use teapot_testbed::endpoints::app::challenge::{BROWSER_SHAPE, fingerprint_admits};
    use teapot_testbed::server::ClientHelloFacts;

    for profile in every_profile() {
        let mut always_outside: Option<Vec<u16>> = None;
        for _ in 0..4 {
            let facts = ClientHelloFacts::from_wire(&profile_hello(profile, AlpnPolicy::Profile));
            assert!(
                !fingerprint_admits(Some(&facts)),
                "{profile:?} passed the fingerprint fixture: {facts:?}"
            );
            let Some(extensions) = facts.extensions() else {
                panic!("{profile:?}: the testbed could not read the hello");
            };
            let outside: Vec<u16> = extensions
                .iter()
                .copied()
                .filter(|e| !BROWSER_SHAPE.contains(e))
                .collect();
            always_outside = Some(match always_outside {
                None => outside,
                Some(before) => before.into_iter().filter(|e| outside.contains(e)).collect(),
            });
        }
        let always_outside = always_outside.unwrap_or_default();
        assert!(
            always_outside.contains(&65281),
            "{profile:?}: every hello carries renegotiation_info, outside the fixture's list: {always_outside:?}"
        );
    }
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

/// Serves two clients whose connections are up at the same time: each is
/// answered `ok` only once both handshakes are done. The key exchange groups.
fn serve_two(server: Arc<ServerConfig>) -> (SocketAddr, thread::JoinHandle<Vec<NamedGroup>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind TLS listener");
    let address = listener.local_addr().expect("TLS listener address");
    let worker = thread::spawn(move || {
        let mut clients: Vec<_> = (0..2)
            .map(|_| {
                let (stream, _) = listener.accept().expect("accept TLS client");
                let mut stream = bounded_within(stream, HANG_GUARD);
                let mut conn = ServerConnection::new(Arc::clone(&server)).expect("server");
                while conn.is_handshaking() {
                    conn.complete_io(&mut stream).expect("handshake");
                }
                StreamOwned::new(conn, stream)
            })
            .collect();
        clients
            .iter_mut()
            .map(|tls| {
                let mut head = Vec::new();
                let mut byte = [0_u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    tls.read_exact(&mut byte).expect("request head");
                    head.push(byte[0]);
                }
                tls.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                )
                .expect("response");
                tls.conn.send_close_notify();
                tls.flush().expect("flush");
                tls.conn
                    .negotiated_key_exchange_group()
                    .expect("a finished handshake")
                    .name()
            })
            .collect()
    });
    (address, worker)
}

/// bn-3mmjy: an impersonated client (`BoringSSL`) and a native one (rustls over
/// AWS-LC) live in one process, connected at the same time to one server,
/// and both use the post-quantum key exchange. The two libraries are forks of
/// one code base, so a clash of their symbols would show here, or at link.
#[test]
fn an_impersonated_and_a_native_connection_work_side_by_side() {
    let fixture = tls_fixture("parity.test");
    let (address, server) = serve_two(Arc::clone(&fixture.server));

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(fixture.root.clone()))
        .expect("root");
    let config = rustls::ClientConfig::builder_with_provider(teapot_tls::provider())
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from("parity.test").expect("server name");
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name).expect("native client");
    let stream = TcpStream::connect(address).expect("connect");
    let mut stream = bounded_within(stream, HANG_GUARD);
    while conn.is_handshaking() {
        conn.complete_io(&mut stream).expect("native handshake");
    }
    let mut native = StreamOwned::new(conn, stream);

    // The native connection is open; the impersonated one is made beside it.
    let gate = AuthorizationGate::new();
    let client = ImpersonateClient::spawn(gate.clone(), &[fixture.root]).expect("spawn worker");
    let request = request(&gate, address, false);
    let impersonated = thread::spawn(move || {
        client
            .reserve(&request.scope)?
            .send(request)?
            .body
            .collect_limited(2)
    });
    native
        .write_all(b"GET / HTTP/1.1\r\nHost: parity.test\r\n\r\n")
        .expect("native request");
    let mut answer = Vec::new();
    native.read_to_end(&mut answer).expect("native response");
    assert!(answer.ends_with(b"\r\n\r\nok"), "{answer:?}");
    assert_eq!(
        impersonated.join().expect("join").expect("impersonated"),
        b"ok"
    );
    assert_eq!(
        server.join().expect("join TLS server"),
        [NamedGroup::X25519MLKEM768; 2]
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
        headers: vec![
            ("User-Agent".to_owned(), user_agent.to_owned()),
            ("Accept".to_owned(), "text/html".to_owned()),
        ],
        accept_invalid_certificate: false,
    };
    let request = Request {
        authorization: gate
            .authorize_for(Duration::from_secs(5), &scope)
            .expect("authorize request"),
        scope,
        body: Vec::new(),
        alpn,
        body_idle: Duration::from_secs(30),
        limits: LIMITS,
    };
    let response = client
        .reserve(&request.scope)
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

/// bn-8og9q: what an HTTP/2 lab server saw over its one connection.
#[derive(Debug, Default)]
struct Streams {
    /// Request streams opened.
    opened: usize,
    /// The most request streams open at once.
    most_open: usize,
    /// Streams answered.
    answered: usize,
    /// The streams held and never answered.
    held: Vec<u32>,
    /// `RST_STREAM`s from the client: stream and error code.
    resets: Vec<(u32, u32)>,
    /// Another connection was made to the server.
    second_connection: bool,
}

/// bn-8og9q: one HTTP/2 lab connection. A stream whose `:path` is `/warm`
/// is answered at once; one whose `:path` is `/hold` is never answered;
/// every other stream is held until `gate` streams are
/// open at once, then answered, as is every later one. Once `done` holds
/// of what it saw, it reports it, then reads the connection out.
fn serve_h2_streams(
    server: Arc<ServerConfig>,
    gate: usize,
    done: fn(&Streams) -> bool,
) -> (
    SocketAddr,
    std::sync::mpsc::Receiver<Streams>,
    std::sync::mpsc::Receiver<u32>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind h2 listener");
    let address = listener.local_addr().expect("h2 listener address");
    let (report, reported) = std::sync::mpsc::sync_channel(1);
    let (holding, held) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept the h2 client");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let stream = bounded_within(stream, Duration::from_secs(30));
        let connection = ServerConnection::new(server).expect("server connection");
        let mut tls = StreamOwned::new(connection, stream);
        let mut preface = [0_u8; 24];
        tls.read_exact(&mut preface).expect("HTTP/2 preface");
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        tls.write_all(&h2_frame(4, 0, 0, &[]))
            .expect("server SETTINGS");
        let mut decoder = asupersync::http::h2::HpackDecoder::new();
        let mut seen = Streams::default();
        // Streams never answered, and streams answered once the gate opens.
        let (mut kept, mut waiting): (Vec<u32>, Vec<u32>) = (Vec::new(), Vec::new());
        let mut open = false;
        let answer = |tls: &mut StreamOwned<ServerConnection, _>, id: u32| {
            tls.write_all(&h2_frame(1, 0x4, id, &[0x88]))
                .expect("response HEADERS");
            tls.write_all(&h2_frame(0, 0x1, id, b"ok"))
                .expect("response DATA");
            tls.flush().expect("flush response");
        };
        loop {
            let mut header = [0_u8; 9];
            if tls.read_exact(&mut header).is_err() {
                break;
            }
            let len = usize::try_from(u32::from_be_bytes([0, header[0], header[1], header[2]]))
                .expect("frame length");
            let (kind, flags) = (header[3], header[4]);
            let id = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff;
            let mut payload = vec![0_u8; len];
            tls.read_exact(&mut payload).expect("frame payload");
            match kind {
                4 if flags & 1 == 0 => {
                    tls.write_all(&h2_frame(4, 1, 0, &[]))
                        .expect("SETTINGS ACK");
                }
                6 if flags & 1 == 0 => {
                    tls.write_all(&h2_frame(6, 1, 0, &payload))
                        .expect("PING ACK");
                }
                3 => {
                    let code = u32::from_be_bytes(payload[..4].try_into().expect("code"));
                    seen.resets.push((id, code));
                    kept.retain(|stream| *stream != id);
                    waiting.retain(|stream| *stream != id);
                }
                1 => {
                    let path = request_path(&mut decoder, flags, &payload);
                    seen.opened += 1;
                    if path == "/warm" {
                        answer(&mut tls, id);
                        seen.answered += 1;
                        continue;
                    }
                    if path == "/hold" {
                        kept.push(id);
                        seen.held.push(id);
                        let _ = holding.send(id);
                    } else {
                        waiting.push(id);
                    }
                    seen.most_open = seen.most_open.max(kept.len() + waiting.len());
                    open |= kept.len() + waiting.len() >= gate;
                    if open {
                        for stream in std::mem::take(&mut waiting) {
                            answer(&mut tls, stream);
                            seen.answered += 1;
                        }
                    }
                }
                _ => {}
            }
            seen.second_connection |= listener.accept().is_ok();
            if done(&seen) {
                break;
            }
        }
        let mut goaway = 0x7fff_ffff_u32.to_be_bytes().to_vec();
        goaway.extend_from_slice(&[0, 0, 0, 0]);
        let _ = tls.write_all(&h2_frame(7, 0, 0, &goaway));
        let _ = tls.flush();
        report.send(seen).expect("report what the server saw");
        let mut rest = [0_u8; 1024];
        while matches!(tls.read(&mut rest), Ok(count) if count > 0) {}
    });
    (address, reported, held)
}

/// The `:path` of a request HEADERS frame (one frame carries the block).
fn request_path(
    decoder: &mut asupersync::http::h2::HpackDecoder,
    flags: u8,
    payload: &[u8],
) -> String {
    assert_ne!(flags & 0x4, 0, "one HEADERS frame carries the block");
    let mut block = payload;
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
    let mut bytes = asupersync::bytes::Bytes::copy_from_slice(&block[..block.len() - pad]);
    decoder
        .decode(&mut bytes)
        .expect("HPACK header block")
        .into_iter()
        .find(|h| h.name == ":path")
        .map_or_else(String::new, |h| h.value)
}

/// A GET of `path` to `parity.test` at `address`, its Host field the TLS
/// name and port, so the hello offers h2.
fn h2_request(gate: &AuthorizationGate, address: SocketAddr, path: &str) -> Request {
    let scope = RequestScope {
        profile: BrowserProfile::Chrome(149),
        method: Method::Get,
        framing: BodyFraming::None,
        scheme: "https".to_owned(),
        tls_server_name: "parity.test".to_owned(),
        checked_addr: address,
        host_header: format!("parity.test:{}", address.port()),
        path_and_query: path.to_owned(),
        headers: vec![("User-Agent".to_owned(), CHROME_UA.to_owned())],
        accept_invalid_certificate: false,
    };
    Request {
        authorization: gate
            .authorize_for(Duration::from_secs(30), &scope)
            .expect("authorize h2 request"),
        scope,
        body: Vec::new(),
        alpn: AlpnPolicy::Profile,
        body_idle: Duration::from_secs(30),
        limits: LIMITS,
    }
}

/// One request alone first, so the pool knows the host speaks h2: wreq
/// dials once per request that starts before the first handshake has
/// negotiated ALPN, then keeps the first h2 connection.
fn warm(client: &ImpersonateClient, gate: &AuthorizationGate, address: SocketAddr) {
    let request = h2_request(gate, address, "/warm");
    let response = client
        .reserve(&request.scope)
        .expect("reserve")
        .send(request)
        .expect("the warming request");
    assert_eq!(response.protocol, Protocol::Http2);
    assert_eq!(response.address_evidence, AddressEvidence::FreshCheckedDial);
    assert_eq!(response.body.collect_limited(2).expect("body"), b"ok");
}

/// How long a test waits for what its lab has already decided.
const HANG_GUARD: Duration = Duration::from_secs(30);

/// bn-8og9q: eight GETs at once to one HTTP/2 host all succeed over one
/// connection, and the host never has more streams open than the per-host
/// limit. The lab holds each stream until the limit is open at once.
#[test]
fn concurrent_gets_over_h2_share_one_connection_up_to_the_per_host_limit() {
    let fixture = tls_fixture_with_alpn("parity.test", &[b"h2"]);
    let (address, seen, _held) =
        serve_h2_streams(fixture.server, DEFAULT_PER_HOST, |seen| seen.answered == 9);
    let gate = AuthorizationGate::new();
    let client = Arc::new(
        ImpersonateClient::spawn(gate.clone(), &[fixture.root]).expect("spawn private worker"),
    );
    warm(&client, &gate, address);
    let senders: Vec<_> = (0..8)
        .map(|_| {
            let (client, request) = (Arc::clone(&client), h2_request(&gate, address, "/"));
            thread::spawn(move || {
                let response = client.reserve(&request.scope)?.send(request)?;
                assert_eq!(response.protocol, Protocol::Http2);
                response.body.collect_limited(2)
            })
        })
        .collect();
    for sender in senders {
        assert_eq!(
            sender.join().expect("sender").expect("a GET over h2"),
            b"ok"
        );
    }
    let seen = seen.recv_timeout(HANG_GUARD).expect("the lab's report");
    assert_eq!((seen.opened, seen.answered), (9, 9), "{seen:?}");
    assert_eq!(
        seen.most_open, DEFAULT_PER_HOST,
        "streams open at once: {seen:?}"
    );
    assert!(!seen.second_connection, "one connection: {seen:?}");
    assert!(seen.resets.is_empty(), "{seen:?}");
}

/// bn-8og9q: cancelling one request resets its own stream (`RST_STREAM`,
/// `CANCEL`). The request beside it completes on the same connection, and
/// the next request reuses that connection: the client is not dropped.
#[test]
fn cancelling_one_h2_request_resets_its_stream_and_the_connection_goes_on() {
    let fixture = tls_fixture_with_alpn("parity.test", &[b"h2"]);
    let (address, seen, holding) = serve_h2_streams(fixture.server, 1, |seen| {
        seen.answered == 3 && !seen.resets.is_empty()
    });
    let gate = AuthorizationGate::new();
    let client = Arc::new(
        ImpersonateClient::spawn(gate.clone(), &[fixture.root]).expect("spawn private worker"),
    );
    warm(&client, &gate, address);
    let cancellation = RequestCancellation::new();
    let held = {
        let (client, cancellation) = (Arc::clone(&client), cancellation.clone());
        let request = h2_request(&gate, address, "/hold");
        thread::spawn(move || {
            client
                .reserve(&request.scope)?
                .send_controlled(request, &cancellation)
                .map(|_| ())
        })
    };
    let beside = h2_request(&gate, address, "/beside");
    let beside = client
        .reserve(&beside.scope)
        .expect("reserve")
        .send(beside)
        .expect("the request beside it");
    assert_eq!(beside.body.collect_limited(2).expect("body"), b"ok");
    // The lab holds the stream: cut it.
    holding
        .recv_timeout(HANG_GUARD)
        .expect("the lab holds the stream");
    assert_eq!(cancellation.cancel(), TransactionEvidence::Started);
    let error = held
        .join()
        .expect("held sender")
        .expect_err("the cancelled request ends");
    assert!(error.contains("cancelled"), "{error}");

    let next = h2_request(&gate, address, "/next");
    let next = client
        .reserve(&next.scope)
        .expect("reserve")
        .send(next)
        .expect("the next request");
    assert_eq!(next.protocol, Protocol::Http2);
    assert_eq!(next.address_evidence, AddressEvidence::ReusedExactTransport);
    assert_eq!(next.body.collect_limited(2).expect("body"), b"ok");

    let seen = seen.recv_timeout(HANG_GUARD).expect("the lab's report");
    assert_eq!((seen.opened, seen.answered), (4, 3), "{seen:?}");
    assert_eq!(seen.held.len(), 1, "{seen:?}");
    assert_eq!(
        seen.resets,
        [(seen.held[0], 0x8)],
        "only the held stream, CANCEL: {seen:?}"
    );
    assert!(!seen.second_connection, "one connection: {seen:?}");
}
