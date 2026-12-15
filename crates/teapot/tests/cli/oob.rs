//! bn-gwy8: `teapot oob serve|client`, the built binary on loopback: a
//! client made with `client add`, the server started with `serve`, a label
//! minted over the pinned API, a callback from a second loopback address,
//! poll and raw export, `client remove` taking effect at once, a second
//! `serve` refused, and a clean stop on SIGINT. No engine is started.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
use sha2::{Digest, Sha256};
use teapot_oob::cert::{Pin, SERVER_NAME, pinned_client_config};

use crate::exit_codes::{code, stderr, stdout};

/// Hang guard for one wait.
const GUARD: Duration = Duration::from_secs(30);

struct World {
    tmp: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        Self {
            tmp: tempfile::tempdir().expect("tempdir"),
        }
    }

    fn data(&self) -> String {
        self.tmp.path().join("oob").display().to_string()
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
        cmd.args(args)
            .args(["--data", &self.data()])
            .env("HOME", self.tmp.path())
            .env("XDG_STATE_HOME", self.tmp.path().join("state"))
            .env("XDG_RUNTIME_DIR", self.tmp.path().join("run"))
            .env_remove("TEAPOT_FORMAT")
            .env_remove("NO_COLOR")
            .stdin(Stdio::null());
        cmd
    }

    fn run(&self, args: &[&str]) -> std::process::Output {
        self.command(args).output().expect("teapot runs")
    }

    fn json(&self, args: &[&str]) -> Value {
        let out = self.run(args);
        assert_eq!(code(&out), 0, "{args:?}: {}", stderr(&out));
        serde_json::from_str(&stdout(&out)).expect("json")
    }
}

struct Serving {
    child: Child,
    http: SocketAddr,
    api: SocketAddr,
    pin: Pin,
}

impl Serving {
    fn start(w: &World) -> Self {
        let mut child = w
            .command(&[
                "--json",
                "oob",
                "serve",
                "--http",
                "127.0.0.1:0",
                "--api",
                "127.0.0.1:0",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("serve runs");
        let mut line = String::new();
        BufReader::new(child.stdout.take().expect("stdout"))
            .read_line(&mut line)
            .expect("the start line");
        let value: Value = serde_json::from_str(&line).unwrap_or_else(|_| {
            let mut err = String::new();
            let _ = child
                .stderr
                .take()
                .expect("stderr")
                .read_to_string(&mut err);
            panic!("serve did not start: {line} {err}")
        });
        let addr = |k: &str| {
            value[k]["addr"]
                .as_str()
                .expect("addr")
                .parse()
                .expect("addr")
        };
        assert_eq!(value["http"]["class"], "loopback");
        Self {
            http: addr("http"),
            api: addr("api"),
            pin: value["pin"].as_str().expect("pin").parse().expect("pin"),
            child,
        }
    }

    /// One API request; (status, header lines, body).
    fn api(&self, secret: &str, method: &str, target: &str, body: &str) -> (u16, String, Vec<u8>) {
        let config = Arc::new(pinned_client_config(self.pin).expect("config"));
        let name = rustls::pki_types::ServerName::try_from(SERVER_NAME).expect("name");
        let conn = rustls::ClientConnection::new(config, name).expect("client");
        let sock = TcpStream::connect(self.api).expect("connect");
        sock.set_read_timeout(Some(GUARD)).expect("timeout");
        let mut tls = rustls::StreamOwned::new(conn, sock);
        let request = format!(
            "{method} {target} HTTP/1.1\r\nHost: oob\r\nAuthorization: Bearer {secret}\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        tls.write_all(request.as_bytes()).expect("send");
        let mut out = Vec::new();
        let _ = tls.read_to_end(&mut out);
        let end = out.windows(4).position(|w| w == b"\r\n\r\n").expect("head");
        let head = String::from_utf8(out[..end].to_vec()).expect("head");
        let status = head[9..12].parse().expect("status");
        (status, head, out[end + 4..].to_vec())
    }

    fn interrupt(mut self) -> std::process::ExitStatus {
        let kill = Command::new("kill")
            .args(["-INT", &self.child.id().to_string()])
            .status()
            .expect("kill");
        assert!(kill.success());
        let sent = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().expect("wait") {
                return status;
            }
            assert!(sent.elapsed() < GUARD, "serve did not stop on SIGINT");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn client_add_serve_mint_callback_poll_and_raw_export() {
    let w = World::new();
    let added = w.json(&["--json", "oob", "client", "add", "verifier"]);
    let secret = added["secret"].as_str().expect("secret").to_owned();
    let other = w.json(&["--json", "oob", "client", "add", "explorer"])["secret"]
        .as_str()
        .expect("secret")
        .to_owned();
    let listed = w.json(&["--json", "oob", "client", "list"]);
    let names: Vec<_> = listed["clients"]
        .as_array()
        .expect("clients")
        .iter()
        .map(|c| c["name"].as_str().expect("name"))
        .collect();
    assert_eq!(names, ["explorer", "verifier"]);
    assert!(
        !listed.to_string().contains(&secret),
        "the secret is shown once"
    );

    let serving = Serving::start(&w);
    // `client add` printed the pin `serve` serves.
    assert_eq!(
        added["pin"].as_str(),
        Some(serving.pin.to_string().as_str())
    );

    let (status, _, body) = serving.api(&secret, "POST", "/v1/labels", r#"{"purpose":"cli test"}"#);
    assert_eq!(status, 201);
    let minted: Value = serde_json::from_slice(&body).expect("minted");
    let label = minted["label"].as_str().expect("label").to_owned();
    let url = minted["urls"]["http"].as_str().expect("url");
    assert_eq!(url, format!("http://{}/{label}/", serving.http));

    // The callback, from a second loopback address.
    let sent = format!(
        "GET /{label}/fetched?u=1 HTTP/1.1\r\nHost: {}\r\nAccept: */*\r\n\r\n",
        serving.http
    );
    let socket =
        socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).expect("socket");
    socket
        .bind(&"127.0.0.2:0".parse::<SocketAddr>().expect("addr").into())
        .expect("bind");
    socket.connect(&serving.http.into()).expect("connect");
    let mut target: TcpStream = socket.into();
    target.set_read_timeout(Some(GUARD)).expect("timeout");
    target.write_all(sent.as_bytes()).expect("send");
    let want = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok";
    let mut reply = Vec::new();
    let mut buf = [0_u8; 256];
    while reply.len() < want.len() {
        let n = target.read(&mut buf).expect("reply");
        assert!(n > 0, "closed early");
        reply.extend_from_slice(&buf[..n]);
    }
    assert_eq!(reply, want);

    let (status, _, body) = serving.api(
        &secret,
        "GET",
        &format!("/v1/interactions?label={label}"),
        "",
    );
    assert_eq!(status, 200);
    let page: Value = serde_json::from_slice(&body).expect("page");
    let got = &page["interactions"][0];
    assert_eq!(page["interactions"].as_array().map(Vec::len), Some(1));
    assert!(
        got["source"]
            .as_str()
            .expect("source")
            .starts_with("127.0.0.2:")
    );
    let digest = teapot_oob::hex(&Sha256::digest(sent.as_bytes()));
    assert_eq!(got["raw_sha256"].as_str(), Some(digest.as_str()));
    let id = got["id"].as_str().expect("id");
    let (status, head, raw) =
        serving.api(&secret, "GET", &format!("/v1/interactions/{id}/raw"), "");
    assert_eq!(status, 200);
    assert_eq!(raw, sent.as_bytes());
    assert!(
        head.contains(&format!("teapot-raw-sha256: {digest}")),
        "{head}"
    );
    // The other client sees nothing of it.
    let (status, _, _) = serving.api(
        &other,
        "GET",
        &format!("/v1/interactions?label={label}"),
        "",
    );
    assert_eq!(status, 404);

    // Removed while serving: refused at once.
    let out = w.run(&["oob", "client", "remove", "explorer"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(serving.api(&other, "GET", "/v1/health", "").0, 401);
    assert_eq!(serving.api(&secret, "GET", "/v1/health", "").0, 200);

    // One server per data directory.
    let second = w.run(&[
        "oob",
        "serve",
        "--http",
        "127.0.0.1:0",
        "--api",
        "127.0.0.1:0",
    ]);
    assert_eq!(code(&second), 2);
    assert!(
        stderr(&second).contains("oob-in-use"),
        "{}",
        stderr(&second)
    );

    let status = serving.interrupt();
    assert_eq!(status.code(), Some(0), "{status:?}");
}

#[test]
fn bad_flags_and_names_are_usage_errors() {
    let w = World::new();
    let out = w.run(&["oob", "serve", "--http", "127.0.0.1:0"]);
    assert_eq!(code(&out), 1);
    assert!(stderr(&out).contains("--api"), "{}", stderr(&out));
    for args in [
        &[
            "oob",
            "serve",
            "--http",
            "224.0.0.1:80",
            "--api",
            "127.0.0.1:0",
        ][..],
        &[
            "oob",
            "serve",
            "--http",
            "127.0.0.1:0",
            "--api",
            "127.0.0.1:0",
            "--public-http",
            "https://x/",
        ],
        &[
            "oob",
            "serve",
            "--http",
            "127.0.0.1:0",
            "--api",
            "127.0.0.1:0",
            "--max-store",
            "1TB",
        ],
        &["oob", "client", "add", "Bad Name"],
    ] {
        let out = w.run(args);
        assert_eq!(code(&out), 1, "{args:?}: {}", stderr(&out));
    }
    // Nothing to list before a client exists.
    let out = w.run(&["oob", "client", "list"]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("oob-no-data"), "{}", stderr(&out));
    let out = w.run(&["oob", "client", "add", "one"]);
    assert_eq!(code(&out), 0);
    let out = w.run(&["oob", "client", "remove", "two"]);
    assert_eq!(code(&out), 1);
    assert!(stderr(&out).contains("oob-no-client"));
    // Help names the commands and says there is no public server.
    let out = w.run(&["oob", "--help"]);
    assert_eq!(code(&out), 0);
    // bn-a4rr: one noun, the front-end verbs and the registry's, as
    // `teapot oob --help` is the registry's help now; words, not wrapping.
    let help = stdout(&out)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for verb in [
        "client", "export", "mint", "poll", "serve", "show", "status",
    ] {
        assert!(help.contains(&format!(" {verb} ")), "{verb}: {help}");
    }
    assert!(help.contains("no default public server"), "{help}");
}
