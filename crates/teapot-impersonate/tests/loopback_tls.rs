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
    AuthorizationGate, BodyFraming, BrowserProfile, ImpersonateClient, Method, Request,
    RequestScope,
};
use teapot_test_support::sock::bounded_within;

const FIREFOX_UA: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:151.0) Gecko/20100101 Firefox/151.0";
const CHROME_UA: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36";

struct TlsFixture {
    root: Vec<u8>,
    server: Arc<ServerConfig>,
}

fn tls_fixture(name: &str) -> TlsFixture {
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
    server.alpn_protocols = vec![b"http/1.1".to_vec()];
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
        "unsafe HTTP/2 authority/SNI combination must stay disabled"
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
