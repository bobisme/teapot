//! Whole TLS 1.3 handshakes with mirrored hellos, against rustls and OpenSSL
//! servers on loopback, verified by teapot's own `UpstreamTls`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use mirror::{Hello, Template};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{
    ClientConnection, HandshakeKind, ProtocolVersion, ServerConfig, ServerConnection, StreamOwned,
};
use teapot_engine::clock::SystemClock;
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};

const NAME: &str = "sni.test";
const WAIT: Duration = Duration::from_secs(60);

struct Pki {
    root: Vec<u8>,
    chain: Vec<CertificateDer<'static>>,
    key: Vec<u8>,
    pem: String,
}

fn pki(name: &str) -> Pki {
    let ca_key = rcgen::KeyPair::generate().expect("CA key");
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA");
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, format!("CA of {name}"));
    let root = ca.self_signed(&ca_key).expect("root");
    let issuer = rcgen::Issuer::new(ca, ca_key);
    let key = rcgen::KeyPair::generate().expect("key");
    let leaf = rcgen::CertificateParams::new(vec![name.to_owned()])
        .expect("leaf")
        .signed_by(&key, &issuer)
        .expect("signed leaf");
    Pki {
        root: root.der().to_vec(),
        chain: vec![leaf.der().clone()],
        key: key.serialize_der(),
        pem: format!("{}{}", leaf.pem(), key.serialize_pem()),
    }
}

/// One captured hello of each browser and kind.
fn browsers() -> Vec<(String, Template)> {
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../notes/browser-hellos/hellos.txt"
    );
    let mut out: Vec<(String, Template)> = Vec::new();
    for line in std::fs::read_to_string(file).expect("hellos").lines() {
        let Some((label, hex)) = line.rsplit_once(" | ") else {
            continue;
        };
        if line.starts_with('#') || out.iter().any(|(seen, _)| seen == label) {
            continue;
        }
        let record: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("hex"))
            .collect();
        let hello = Hello::from_record(&record).expect("hello");
        out.push((
            label.to_owned(),
            Template::learn(&[hello]).expect("template"),
        ));
    }
    assert!(out.len() >= 10, "{} labels", out.len());
    out
}

struct Done {
    version: ProtocolVersion,
    alpn: Option<Vec<u8>>,
    kind: HandshakeKind,
    group: rustls::NamedGroup,
    reply: Vec<u8>,
    verified: String,
}

/// One connection of `template` to `port`: `GET /`, and all of the answer.
fn fetch(template: &Template, port: u16, root: &[u8]) -> Result<Done, String> {
    let provider = Arc::new(template.provider(&teapot_tls::provider())?);
    let trust = TrustSettings::only(vec![root.to_vec()]);
    let tls = UpstreamTls::with_provider(SystemClock::shared(), &trust, provider)
        .map_err(|e| e.to_string())?;
    let (mut config, slot) = tls.for_connection(false);
    template.configure(&mut config)?;
    let name = NAME.try_into().expect("name");
    let connection = ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    let socket = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    socket.set_read_timeout(Some(WAIT)).expect("timeout");
    let mut stream = StreamOwned::new(connection, socket);
    stream
        .write_all(b"GET / HTTP/1.0\r\n\r\n")
        .map_err(|e| e.to_string())?;
    let mut reply = Vec::new();
    // OpenSSL's test server closes without close_notify.
    if let Err(error) = stream.read_to_end(&mut reply) {
        if error.kind() != std::io::ErrorKind::UnexpectedEof {
            return Err(error.to_string());
        }
    }
    let record = slot.take().ok_or("the verifier did not run")?;
    Ok(Done {
        version: stream.conn.protocol_version().ok_or("no version")?,
        alpn: stream.conn.alpn_protocol().map(<[u8]>::to_vec),
        kind: stream.conn.handshake_kind().ok_or("no kind")?,
        group: stream
            .conn
            .negotiated_key_exchange_group()
            .ok_or("no group")?
            .name(),
        reply,
        verified: format!("{:?}", record.verification),
    })
}

/// A rustls server for `count` connections that answers `ok`.
fn rustls_server(pki: &Pki, groups: Option<rustls::NamedGroup>, count: usize) -> u16 {
    let mut provider = (*teapot_tls::provider()).clone();
    if let Some(only) = groups {
        provider.kx_groups.retain(|group| group.name() == only);
        assert_eq!(provider.kx_groups.len(), 1);
    }
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(pki.key.clone()));
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(pki.chain.clone(), key)
        .expect("certificate");
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("address").port();
    std::thread::spawn(move || {
        for _ in 0..count {
            let (socket, _) = listener.accept().expect("accept");
            socket.set_read_timeout(Some(WAIT)).expect("timeout");
            let connection = ServerConnection::new(Arc::clone(&config)).expect("connection");
            let mut stream = StreamOwned::new(connection, socket);
            let mut request = [0; 18];
            if stream.read_exact(&mut request).is_ok() {
                stream.write_all(b"ok").expect("answer");
                stream.conn.send_close_notify();
                stream.flush().expect("flush");
            }
        }
    });
    port
}

struct OpenSsl {
    child: Child,
    port: u16,
    _files: std::path::PathBuf,
}

impl Drop for OpenSsl {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `openssl s_server -www` with `args`, on a port of its own choice.
fn openssl(pki: &Pki, label: &str, args: &[&str]) -> OpenSsl {
    let files = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(label);
    std::fs::create_dir_all(&files).expect("directory");
    std::fs::write(files.join("server.pem"), &pki.pem).expect("pem");
    let mut child = Command::new("openssl")
        .args([
            "s_server",
            "-accept",
            "127.0.0.1:0",
            "-www",
            "-cert",
            "server.pem",
        ])
        .args(["-key", "server.pem", "-alpn", "h2,http/1.1"])
        .args(args)
        .current_dir(&files)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("openssl");
    let out = BufReader::new(child.stdout.take().expect("stdout"));
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in out.lines().map_while(Result::ok) {
            if let Some(port) = line.strip_prefix("ACCEPT 127.0.0.1:") {
                let _ = send.send(port.trim().parse::<u16>().expect("port"));
            }
        }
    });
    let port = receive.recv_timeout(WAIT).expect("OpenSSL's port");
    OpenSsl {
        child,
        port,
        _files: files,
    }
}

fn assert_done(label: &str, done: &Done, group: rustls::NamedGroup, kind: HandshakeKind) {
    assert_eq!(done.version, ProtocolVersion::TLSv1_3, "{label}");
    assert_eq!(done.group, group, "{label}");
    assert_eq!(done.kind, kind, "{label}");
    assert_eq!(done.verified, "Verified", "{label}");
    let wanted: &[u8] = if label.ends_with("wss") && label.starts_with("Chrome") {
        b"http/1.1"
    } else {
        b"h2"
    };
    assert_eq!(done.alpn.as_deref(), Some(wanted), "{label}");
}

#[test]
fn a_rustls_server_completes() {
    let pki = pki(NAME);
    let browsers = browsers();
    let port = rustls_server(&pki, None, browsers.len());
    for (label, template) in &browsers {
        let done = fetch(template, port, &pki.root).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_done(
            label,
            &done,
            rustls::NamedGroup::X25519MLKEM768,
            HandshakeKind::Full,
        );
        assert_eq!(done.reply, b"ok", "{label}");
    }
}

#[test]
fn an_openssl_server_completes() {
    let pki = pki(NAME);
    let server = openssl(&pki, "plain", &[]);
    for (label, template) in &browsers() {
        let done =
            fetch(template, server.port, &pki.root).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_done(
            label,
            &done,
            rustls::NamedGroup::X25519MLKEM768,
            HandshakeKind::Full,
        );
        assert!(done.reply.starts_with(b"HTTP/1.0 200"), "{label}");
    }
}

/// The X25519 share alone, both when it is its own key (Chromium) and when it
/// is the one inside the hybrid share (Firefox).
#[test]
fn the_second_key_share_works() {
    let pki = pki(NAME);
    let server = openssl(&pki, "x25519", &["-groups", "X25519"]);
    for (label, template) in &browsers() {
        let done =
            fetch(template, server.port, &pki.root).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_done(
            label,
            &done,
            rustls::NamedGroup::X25519,
            HandshakeKind::Full,
        );
    }
}

/// The second hello: P-384 is offered by both browsers without a key share.
#[test]
fn a_retry_request_completes() {
    let pki = pki(NAME);
    let browsers = browsers();
    let port = rustls_server(&pki, Some(rustls::NamedGroup::secp384r1), browsers.len());
    let server = openssl(&pki, "retry", &["-groups", "P-384"]);
    for (label, template) in &browsers {
        for port in [port, server.port] {
            let done = fetch(template, port, &pki.root).unwrap_or_else(|e| panic!("{label}: {e}"));
            assert_done(
                label,
                &done,
                rustls::NamedGroup::secp384r1,
                HandshakeKind::FullWithHelloRetryRequest,
            );
        }
    }
}

/// Verification is as strict as without a shape.
#[test]
fn a_wrong_certificate_is_refused() {
    let good = pki(NAME);
    let other_name = pki("other.test");
    let browsers = browsers();
    for (label, template) in &browsers {
        let port = rustls_server(&other_name, None, 1);
        let error = fetch(template, port, &other_name.root)
            .err()
            .expect("a wrong name");
        assert!(error.contains("not valid for name"), "{label}: {error}");

        let port = rustls_server(&good, None, 1);
        let error = fetch(template, port, &other_name.root)
            .err()
            .expect("an unknown issuer");
        assert!(error.contains("UnknownIssuer"), "{label}: {error}");
    }
}

/// RFC 8446 section 4.1.2: the second hello is the first with another key share
/// and, when asked, a cookie; the order, GREASE and ECH stay.
#[test]
fn a_second_hello_repeats_the_first() {
    let pki = pki(NAME);
    let mut only = (*teapot_tls::provider()).clone();
    only.kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::secp384r1);
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(pki.key.clone()));
    let server = ServerConfig::builder_with_provider(Arc::new(only))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(pki.chain.clone(), key)
        .expect("certificate");
    let server = Arc::new(server);
    for (label, template) in &browsers() {
        let provider = Arc::new(
            template
                .provider(&teapot_tls::provider())
                .expect("provider"),
        );
        let trust = TrustSettings::only(vec![pki.root.clone()]);
        let tls = UpstreamTls::with_provider(SystemClock::shared(), &trust, provider).expect("tls");
        let (mut config, _) = tls.for_connection(false);
        template.configure(&mut config).expect("shape");
        let name = NAME.try_into().expect("name");
        let mut client = ClientConnection::new(Arc::new(config), name).expect("client");
        let mut peer = ServerConnection::new(Arc::clone(&server)).expect("server");

        let mut first = Vec::new();
        client.write_tls(&mut first).expect("first hello");
        peer.read_tls(&mut first.as_slice()).expect("read");
        peer.process_new_packets().expect("first hello accepted");
        let mut retry = Vec::new();
        while peer.wants_write() {
            peer.write_tls(&mut retry).expect("retry request");
        }
        client.read_tls(&mut retry.as_slice()).expect("read");
        client
            .process_new_packets()
            .expect("retry request accepted");
        let mut second = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut second).expect("second hello");
        }
        // The compatibility change_cipher_spec comes before it.
        assert_eq!(second[..6], [20, 3, 3, 0, 1, 1], "{label}");
        let second = &second[6..];
        assert_eq!(second[1..3], [3, 3], "{label}: record version");

        // Version, random and session id, then the rest.
        assert_eq!(
            first[9..9 + 2 + 32 + 33],
            second[9..9 + 2 + 32 + 33],
            "{label}"
        );
        let (first, second) = (
            Hello::from_record(&first).expect("first"),
            Hello::from_record(second).expect("second"),
        );
        assert_eq!(first.suites, second.suites, "{label}");
        let shares: Vec<(u16, usize)> = second
            .shares()
            .expect("shares")
            .iter()
            .map(|(group, key)| (*group, key.len()))
            .collect();
        assert_eq!(shares, [(24, 97)], "{label}");
        let rest = |hello: &Hello| -> Vec<(u16, Vec<u8>)> {
            let mut all = hello.extensions.clone();
            all.iter_mut()
                .filter(|(kind, _)| *kind == 51)
                .for_each(|(_, body)| body.clear());
            all
        };
        assert_eq!(rest(&first), rest(&second), "{label}");
    }
}
