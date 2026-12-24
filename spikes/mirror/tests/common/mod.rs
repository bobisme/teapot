//! Servers on loopback and one connection with a mirrored hello.

#![allow(dead_code)]

use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use btls::ssl::{AlpnError, Ssl, SslContext, SslContextBuilder, SslMethod, SslRef, SslStream};
use mirror::{Hello, Template};
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use teapot_engine::clock::SystemClock;
use teapot_engine::h2::driver::{AllowAll, Driver, Limits, NoopRecorder};
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::tls::verify::VerifySlot;

pub const NAME: &str = "sni.test";
pub const WAIT: Duration = Duration::from_secs(60);

/// A certificate for a server, and the only root to trust.
pub struct Pki {
    pub root: Vec<u8>,
    /// The chain and the key.
    pub pem: String,
}

/// A leaf for `name` with a P-256 key, issued by a root of its own.
pub fn pki(name: &str) -> Pki {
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
        pem: format!("{}{}", leaf.pem(), key.serialize_pem()),
    }
}

/// A self-signed certificate with a key of `algorithm`, made by OpenSSL. It is
/// its own trust anchor.
pub fn openssl_pki(algorithm: &[&str]) -> Pki {
    let dir = scratch();
    let run = |args: &[&str]| {
        let done = Command::new("openssl")
            .args(args)
            .current_dir(&dir)
            .stderr(Stdio::null())
            .status();
        assert!(done.expect("openssl").success(), "{args:?}");
    };
    let mut args = vec![
        "req",
        "-x509",
        "-nodes",
        "-days",
        "30",
        "-subj",
        "/CN=sni.test",
    ];
    args.extend(["-addext", "basicConstraints=critical,CA:FALSE"]);
    args.extend(["-addext", "subjectAltName=DNS:sni.test"]);
    args.extend(["-keyout", "key.pem", "-out", "cert.pem"]);
    args.extend(algorithm);
    run(&args);
    run(&[
        "x509", "-in", "cert.pem", "-outform", "DER", "-out", "cert.der",
    ]);
    let text = |name: &str| std::fs::read_to_string(dir.join(name)).expect("pem");
    Pki {
        root: std::fs::read(dir.join("cert.der")).expect("der"),
        pem: text("cert.pem") + &text("key.pem"),
    }
}

fn scratch() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let next = NEXT.fetch_add(1, Ordering::Relaxed);
    let name = format!("{}-{next}", std::process::id());
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/tmp")
        .join(name);
    std::fs::create_dir_all(&dir).expect("directory");
    dir
}

/// One captured hello of each browser and kind.
pub fn hellos() -> Vec<(String, Hello)> {
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../notes/browser-hellos/hellos.txt"
    );
    let mut out: Vec<(String, Hello)> = Vec::new();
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
        out.push((
            label.to_owned(),
            Hello::from_record(&record).expect("hello"),
        ));
    }
    assert!(out.len() >= 10, "{} labels", out.len());
    out
}

pub fn browsers() -> Vec<(String, Template)> {
    let learn = |hello: Hello| Template::learn(&[hello]).expect("template");
    hellos()
        .into_iter()
        .map(|(label, hello)| (label, learn(hello)))
        .collect()
}

/// The hello of `label`, which starts with it.
pub fn hello(label: &str) -> Hello {
    let mut all = hellos().into_iter();
    all.find(|(found, _)| found.starts_with(label))
        .expect(label)
        .1
}

pub fn browser(label: &str) -> Template {
    Template::learn(&[hello(label)]).expect("template")
}

pub const CHROME: &str = "Chrome for Testing 160.0.8195.19 | on | https";
pub const FIREFOX: &str = "Firefox 162 (system package) | - | https";

/// The socket of a connection, with a copy of what is written to it.
pub struct Tap {
    socket: TcpStream,
    pub written: Vec<u8>,
}

impl Read for Tap {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        self.socket.read(out)
    }
}

impl Write for Tap {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let size = self.socket.write(data)?;
        self.written.extend_from_slice(&data[..size]);
        Ok(size)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.socket.flush()
    }
}

impl Tap {
    /// The type and size of every record written.
    pub fn records(&self) -> Vec<(u8, usize)> {
        let (mut at, mut out) = (0, Vec::new());
        while at + 5 <= self.written.len() {
            let size = usize::from(u16::from_be_bytes([
                self.written[at + 3],
                self.written[at + 4],
            ]));
            out.push((self.written[at], size));
            at += 5 + size;
        }
        out
    }
}

pub type Stream = StreamOwned<ClientConnection, Tap>;

/// The rustls error inside, or the text of any other.
fn reason(error: &std::io::Error) -> String {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .map_or_else(|| error.to_string(), |inner| format!("{inner:?}"))
}

/// teapot's own TLS configuration for one connection.
fn plain(template: Option<&Template>, root: &[u8]) -> Result<(ClientConfig, VerifySlot), String> {
    let base = teapot_tls::provider();
    let provider = match template {
        Some(template) => Arc::new(template.provider(&base)?),
        None => base,
    };
    let trust = TrustSettings::only(vec![root.to_vec()]);
    let tls = UpstreamTls::with_provider(SystemClock::shared(), &trust, provider)
        .map_err(|e| e.to_string())?;
    let (mut config, slot) = tls.for_connection(false);
    if let Some(template) = template {
        template.configure(&mut config)?;
    }
    Ok((config, slot))
}

/// The same, mirrored and changed by `change`.
pub fn configured(
    template: &Template,
    root: &[u8],
    change: impl FnOnce(&mut ClientConfig),
) -> (ClientConfig, VerifySlot) {
    let (mut config, slot) = plain(Some(template), root).expect("configuration");
    change(&mut config);
    (config, slot)
}

/// Connects to `port` with teapot's own TLS, mirrored if there is a `template`,
/// until the handshake is complete.
pub fn connect(
    template: Option<&Template>,
    port: u16,
    root: &[u8],
) -> Result<(Stream, VerifySlot), String> {
    let (config, slot) = plain(template, root)?;
    handshake(config, slot, port)
}

pub fn handshake(
    config: ClientConfig,
    slot: VerifySlot,
    port: u16,
) -> Result<(Stream, VerifySlot), String> {
    let name = NAME.try_into().expect("name");
    let connection = ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    let socket = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    socket.set_read_timeout(Some(WAIT)).expect("timeout");
    let tap = Tap {
        socket,
        written: Vec::new(),
    };
    let mut stream = StreamOwned::new(connection, tap);
    while stream.conn.is_handshaking() {
        stream
            .conn
            .complete_io(&mut stream.sock)
            .map_err(|e| reason(&e))?;
    }
    Ok((stream, slot))
}

/// `GET /`, and all of the answer. The certificate must have been verified.
pub fn get(connected: Result<(Stream, VerifySlot), String>) -> Result<(Stream, Vec<u8>), String> {
    let (mut stream, slot) = connected?;
    let record = slot.take().ok_or("the verifier did not run")?;
    assert_eq!(format!("{:?}", record.verification), "Verified");
    stream
        .write_all(b"GET / HTTP/1.0\r\n\r\n")
        .map_err(|e| reason(&e))?;
    let mut reply = Vec::new();
    match stream.read_to_end(&mut reply) {
        Ok(_) => {}
        // OpenSSL's test server closes without close_notify.
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
        Err(e) => return Err(reason(&e)),
    }
    Ok((stream, reply))
}

/// A blocking connection for the asynchronous driver: enough for one request.
pub struct Blocking(Stream);

impl AsyncRead for Blocking {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let size = self.0.read(out.unfilled())?;
        out.advance(size);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Blocking {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(self.0.write(data))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(self.0.flush())
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// teapot's own HTTP/2 on `stream`.
pub fn driver(stream: Stream, limits: Limits) -> Driver<Blocking> {
    let clock = SystemClock::shared();
    Driver::client(Blocking(stream), limits, clock, NoopRecorder, AllowAll)
}

pub fn block_on<F: Future>(work: F) -> F::Output {
    asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("runtime")
        .block_on(work)
}

/// A server program that ends with this value.
pub struct Program {
    child: Child,
    pub port: u16,
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `openssl s_server` with `args`, on a port of its own choice.
pub fn openssl(pki: &Pki, args: &[&str]) -> Program {
    let mut command = Command::new("openssl");
    command
        .args(["s_server", "-accept", "127.0.0.1:0", "-cert", "server.pem"])
        .args(["-key", "server.pem", "-alpn", "h2,http/1.1"])
        .args(args);
    start(command, pki)
}

/// `answering_server.c`: an OpenSSL server that answers `extension` with `body`
/// in the message that `context` names.
pub fn answering(pki: &Pki, version: &str, context: u32, extension: u16, body: &[u8]) -> Program {
    static BUILT: std::sync::LazyLock<PathBuf> = std::sync::LazyLock::new(|| {
        let program = scratch().join("answering_server");
        let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/answering_server.c");
        let mut compile = Command::new("cc");
        compile
            .arg(source)
            .arg("-o")
            .arg(&program)
            .args(["-lssl", "-lcrypto"]);
        assert!(compile.status().expect("cc").success());
        program
    });
    let hex = body.iter().fold(String::new(), |mut hex, byte| {
        write!(hex, "{byte:02x}").expect("text");
        hex
    });
    let mut command = Command::new(&*BUILT);
    command
        .args(["server.pem", version])
        .args([extension.to_string(), context.to_string(), hex]);
    start(command, pki)
}

/// `http_server.mjs`, for one TLS version and one protocol.
pub fn http_server(pki: &Pki, version: &str, protocol: &str) -> Program {
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/http_server.mjs");
    let mut command = Command::new(std::env::var("MIRROR_JS").unwrap_or("bun".to_owned()));
    command.args([source, "server.pem", version, protocol]);
    start(command, pki)
}

/// Starts a server that prints `ACCEPT 127.0.0.1:PORT`.
fn start(mut command: Command, pki: &Pki) -> Program {
    let dir = scratch();
    std::fs::write(dir.join("server.pem"), &pki.pem).expect("pem");
    let mut child = command
        .current_dir(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("a server");
    let out = BufReader::new(child.stdout.take().expect("stdout"));
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in out.lines().map_while(Result::ok) {
            if let Some(port) = line.strip_prefix("ACCEPT 127.0.0.1:") {
                let _ = send.send(port.trim().parse::<u16>().expect("port"));
            }
        }
    });
    let port = receive.recv_timeout(WAIT).expect("the server's port");
    Program { child, port }
}

/// `gnutls-serv` as an echo server that advertises a record size `limit`. It
/// listens on every interface, so there must be loopback only (run-tests.sh).
pub fn gnutls(pki: &Pki, version: &str, limit: u16) -> Program {
    let links = std::fs::read_to_string("/proc/net/dev").expect("interfaces");
    let others = links
        .lines()
        .skip(2)
        .filter(|line| !line.trim().starts_with("lo:"));
    assert_eq!(others.count(), 0, "run the tests with run-tests.sh");
    let dir = scratch();
    std::fs::write(dir.join("server.pem"), &pki.pem).expect("pem");
    let priority = format!("NORMAL:-VERS-ALL:+{version}:%ALLOW_SMALL_RECORDS");
    let child = Command::new("gnutls-serv")
        .args(["--echo", "--port=0", "--disable-client-cert", "--noticket"])
        .args(["--x509certfile=server.pem", "--x509keyfile=server.pem"])
        .args([
            format!("--recordsize={limit}"),
            format!("--priority={priority}"),
        ])
        .current_dir(&dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("gnutls-serv");
    let mut server = Program { child, port: 0 };
    // It does not print the port it got; `ss` knows.
    let mine = format!("pid={},", server.child.id());
    let until = std::time::Instant::now() + WAIT;
    while server.port == 0 {
        assert!(
            std::time::Instant::now() < until,
            "gnutls-serv does not listen"
        );
        std::thread::sleep(Duration::from_millis(20));
        let sockets = Command::new("ss")
            .args(["-Hltnp4"])
            .output()
            .expect("ss")
            .stdout;
        let sockets = String::from_utf8_lossy(&sockets).into_owned();
        let line = sockets.lines().find(|line| line.contains(&mine));
        let address = line.and_then(|line| line.split_whitespace().nth(3));
        if let Some((_, port)) = address.and_then(|address| address.rsplit_once(':')) {
            server.port = port.parse().expect("port");
        }
    }
    server
}

/// What a BoringSSL server saw of one connection.
pub type Seen<T> = std::thread::JoinHandle<Vec<Result<T, String>>>;

/// A BoringSSL server for `count` connections. It answers `ok` to a request and
/// keeps what `look` says about each.
pub fn boringssl<T: Send + 'static>(
    pki: &Pki,
    count: usize,
    context: impl FnOnce(&mut SslContextBuilder),
    each: impl Fn(&mut SslRef) + Send + 'static,
    look: impl Fn(&SslRef) -> T + Send + 'static,
) -> (u16, Seen<T>) {
    let mut builder = SslContext::builder(SslMethod::tls()).expect("context");
    let chain = btls::x509::X509::stack_from_pem(pki.pem.as_bytes()).expect("chain");
    let key = btls::pkey::PKey::private_key_from_pem(pki.pem.as_bytes()).expect("key");
    builder.set_certificate(&chain[0]).expect("certificate");
    builder.set_private_key(&key).expect("private key");
    builder.set_alpn_select_callback(|_, client| {
        btls::ssl::select_next_proto(b"\x02h2\x08http/1.1", client).ok_or(AlpnError::NOACK)
    });
    context(&mut builder);
    let context = builder.build();
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let port = listener.local_addr().expect("address").port();
    let seen = std::thread::spawn(move || {
        let serve = || -> Result<T, String> {
            let (socket, _) = listener.accept().map_err(|e| e.to_string())?;
            socket.set_read_timeout(Some(WAIT)).expect("timeout");
            let mut ssl = Ssl::new(&context).map_err(|e| e.to_string())?;
            each(&mut ssl);
            let mut stream: SslStream<TcpStream> = ssl.accept(socket).map_err(|e| e.to_string())?;
            let mut request = [0; 18];
            stream.read_exact(&mut request).map_err(|e| e.to_string())?;
            let seen = look(stream.ssl());
            stream.write_all(b"ok").map_err(|e| e.to_string())?;
            let _ = stream.shutdown();
            Ok(seen)
        };
        (0..count).map(|_| serve()).collect()
    });
    (port, seen)
}
