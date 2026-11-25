#![cfg(feature = "backend")]

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use teapot_impersonate::{
    AuthorizationGate, BrowserProfile, ImpersonateClient, Request, RequestScope,
};

const FIREFOX_UA: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:151.0) Gecko/20100101 Firefox/151.0";

fn capture_client_hello(run: impl FnOnce(SocketAddr)) -> Vec<u8> {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback TLS listener");
    let checked_addr = listener.local_addr().expect("listener address");
    let capture = thread::spawn(move || {
        let (mut stream, peer) = listener.accept().expect("accept one TLS connection");
        assert_eq!(peer.ip(), checked_addr.ip());
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set read timeout");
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
        let client = ImpersonateClient::spawn(gate.clone()).expect("spawn private worker");
        let scope = RequestScope {
            profile: BrowserProfile::Firefox151,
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
}
