//! bn-gwy8: `teapot oob serve|client`, the built binary on loopback: a
//! client made with `client add`, the server started with `serve`, a label
//! minted over the pinned API, a callback from a second loopback address,
//! poll and raw export, `client remove` taking effect at once, a second
//! `serve` refused, and a clean stop on SIGINT. No engine is started.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
use sha2::{Digest, Sha256};
use teapot_oob::cert::{Pin, SERVER_NAME, pinned_client_config};
use teapot_test_support::pipe::{LineReader, read_all};

use crate::exit_codes::{code, stderr, stdout};
use teapot_test_support::sock::bounded_within;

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
        let line =
            LineReader::spawn(child.stdout.take().expect("stdout")).expect_line("the start line");
        let value: Value = serde_json::from_str(&line).unwrap_or_else(|_| {
            // Stopped first: a server that is still running holds its stderr.
            let _ = child.kill();
            let _ = child.wait();
            let err = read_all(child.stderr.take().expect("stderr"));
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
        let sock = bounded_within(sock, GUARD);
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
    let target: TcpStream = socket.into();
    let mut target = bounded_within(target, GUARD);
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

/// bn-2gse: `teapot oob unmatched` reads the store while `serve` runs, and
/// shows each kept source with its listener, verification, time and first
/// bytes, escaped and bounded.
#[test]
fn unmatched_shows_the_kept_requests_while_serve_runs() {
    let w = World::new();
    let secret = w.json(&["--json", "oob", "client", "add", "verifier"])["secret"]
        .as_str()
        .expect("secret")
        .to_owned();
    // Nothing is kept yet.
    let out = w.run(&["oob", "unmatched"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(stdout(&out).contains("No request"), "{}", stdout(&out));

    let serving = Serving::start(&w);
    // A request with no label, from a second loopback address, whose bytes
    // would reach a terminal as controls if they were printed as they are.
    let sent = b"GET /nothing HTTP/1.1\r\nHost: x\r\nX-Evil: \x1b[31mred\x1b]0;title\x07\r\n\r\n";
    let socket =
        socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).expect("socket");
    socket
        .bind(&"127.0.0.2:0".parse::<SocketAddr>().expect("addr").into())
        .expect("bind");
    socket.connect(&serving.http.into()).expect("connect");
    let target: TcpStream = socket.into();
    let mut target = bounded_within(target, GUARD);
    target.write_all(sent).expect("send");
    let mut reply = [0_u8; 256];
    assert!(target.read(&mut reply).expect("reply") > 0);
    // It is written before it is answered: read at once.
    let shown = w.json(&["--json", "oob", "unmatched"]);
    assert_eq!(shown["sources"], 1);
    assert_eq!(shown["shown"], 1);
    let row = &shown["unmatched"][0];
    assert_eq!(row["source"], "127.0.0.2");
    assert_eq!(row["protocol"], "http");
    assert_eq!(row["source_verified"], true);
    assert_eq!(row["requests"], 1);
    assert_eq!(row["kept_bytes"], sent.len());
    assert_eq!(row["first_bytes_cut"], false);
    let first = row["first_bytes"].as_str().expect("first bytes");
    assert!(
        first.starts_with(r"GET /nothing HTTP/1.1\r\nHost: x\r\nX-Evil: \x1b[31mred"),
        "{first}"
    );
    assert!(first.is_ascii() && !first.contains('\u{1b}'), "{first}");
    assert!(row["first_at"].as_str().expect("time").ends_with('Z'));

    // Text: one block per source; no control character reaches stdout.
    let out = w.run(&["oob", "unmatched"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains("127.0.0.2  http  verified  first at "),
        "{text}"
    );
    assert!(text.contains(r"\x1b[31mred"), "{text}");
    assert!(
        text.chars().all(|c| c == '\n' || !c.is_control()),
        "{text:?}"
    );

    // Bounded: 10 bytes shown, the rest said to be kept.
    let cut = w.json(&["--json", "oob", "unmatched", "--bytes", "10"]);
    assert_eq!(cut["unmatched"][0]["first_bytes"], "GET /nothi");
    assert_eq!(cut["unmatched"][0]["first_bytes_cut"], true);
    let out = w.run(&["oob", "unmatched", "--bytes", "10"]);
    assert!(
        stdout(&out).contains(&format!("({} more bytes kept, not shown)", sent.len() - 10)),
        "{}",
        stdout(&out)
    );
    for bad in [
        &["--bytes", "0"][..],
        &["--limit", "0"],
        &["--bytes", "4097"],
    ] {
        let mut args = vec!["oob", "unmatched"];
        args.extend_from_slice(bad);
        assert_eq!(code(&w.run(&args)), 1, "{bad:?}");
    }

    // Serve is untouched and still answers.
    assert_eq!(serving.api(&secret, "GET", "/v1/health", "").0, 200);
    let status = serving.interrupt();
    assert_eq!(status.code(), Some(0), "{status:?}");
}

/// bn-2gse: the read-only commands (`unmatched`, `client list`) open the
/// store read-only. On a version 4 store, also held open by another
/// connection as an older `serve` would, they read it as it is and leave
/// the file's bytes and `user_version` unchanged; a newer store is refused.
#[test]
fn read_only_commands_do_not_migrate_an_older_store() {
    let w = World::new();
    w.json(&["--json", "oob", "client", "add", "verifier"]);
    let db = std::path::Path::new(&w.data()).join("oob.db");
    // A kept unmatched source, then the store as version 4 made it.
    let conn = rusqlite::Connection::open(&db).expect("db");
    conn.execute(
        "INSERT INTO unmatched (source, count, first_at, first_raw, size, protocol, source_verified)
         VALUES ('192.0.2.7', 3, 1700000000000000, x'474554202f', 133, 'http', 1)",
        [],
    )
    .expect("row");
    conn.execute_batch(
        "ALTER TABLE unmatched DROP COLUMN protocol;
         ALTER TABLE unmatched DROP COLUMN source_verified;
         PRAGMA user_version = 4;",
    )
    .expect("version 4");
    let version = |conn: &rusqlite::Connection| -> i64 {
        conn.pragma_query_value(None, "user_version", |r| r.get(0))
            .expect("version")
    };
    // `conn` stays open, in WAL mode, as a running server's would.
    assert_eq!(
        conn.pragma_query_value(None, "journal_mode", |r| r.get::<_, String>(0))
            .expect("mode"),
        "wal"
    );
    // The main file as the writer leaves it: a checkpoint, so the reads
    // below cannot find a reason to move frames into it.
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .expect("checkpoint");
    let before = std::fs::read(&db).expect("bytes");
    let files = |dir: &str| -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .expect("dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };
    let listing = files(&w.data());

    let shown = w.json(&["--json", "oob", "unmatched"]);
    assert_eq!(shown["sources"], 1);
    let row = &shown["unmatched"][0];
    assert_eq!(row["source"], "192.0.2.7");
    assert_eq!(row["requests"], 3);
    assert_eq!(row["first_bytes"], "GET /");
    // An older store did not record these.
    assert!(row["protocol"].is_null(), "{row}");
    assert!(row["source_verified"].is_null(), "{row}");
    let text = stdout(&w.run(&["oob", "unmatched"]));
    assert!(
        text.contains("192.0.2.7  unknown  unknown  first at "),
        "{text}"
    );
    let listed = w.json(&["--json", "oob", "client", "list"]);
    assert_eq!(listed["clients"][0]["name"], "verifier");

    assert_eq!(version(&conn), 4);
    assert_eq!(std::fs::read(&db).expect("bytes"), before);
    assert_eq!(files(&w.data()), listing);
    drop(conn);
    // With nothing holding it, too.
    w.json(&["--json", "oob", "unmatched"]);
    w.json(&["--json", "oob", "client", "list"]);
    let conn = rusqlite::Connection::open(&db).expect("db");
    assert_eq!(version(&conn), 4);
    drop(conn);
    assert_eq!(std::fs::read(&db).expect("bytes"), before);

    // A store of a newer version is refused, and left alone.
    let conn = rusqlite::Connection::open(&db).expect("db");
    conn.pragma_update(None, "user_version", 99)
        .expect("version");
    drop(conn);
    let before = std::fs::read(&db).expect("bytes");
    for args in [&["oob", "unmatched"][..], &["oob", "client", "list"]] {
        let out = w.run(args);
        assert_eq!(code(&out), 2, "{args:?}");
        assert!(
            stderr(&out).contains("store version 99, newer than this teapot reads"),
            "{}",
            stderr(&out)
        );
    }
    assert_eq!(std::fs::read(&db).expect("bytes"), before);
}

/// Review th-3on0yf: the read-only commands run the same private-store
/// guard as the writing ones: a store left 0755/0644 (it holds the API
/// private key) is tightened to 0700/0600 by `client list` and by
/// `unmatched`, which then work.
#[test]
fn read_only_commands_tighten_a_loose_store() {
    use std::os::unix::fs::PermissionsExt as _;
    let w = World::new();
    w.json(&["--json", "oob", "client", "add", "verifier"]);
    let dir = std::path::PathBuf::from(w.data());
    let db = dir.join("oob.db");
    let mode =
        |p: &std::path::Path| std::fs::metadata(p).expect("meta").permissions().mode() & 0o777;
    for args in [&["oob", "client", "list"][..], &["oob", "unmatched"]] {
        for (path, loose) in [(&dir, 0o755), (&db, 0o644)] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(loose)).expect("chmod");
        }
        let out = w.run(args);
        assert_eq!(code(&out), 0, "{args:?}: {}", stderr(&out));
        assert_eq!(mode(&dir), 0o700, "{args:?}");
        assert_eq!(mode(&db), 0o600, "{args:?}");
    }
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
    // bn-2gse: one `--http` address, so one family. Two (one IPv4, one
    // IPv6) are refused, not read as the last one.
    let out = w.run(&[
        "oob",
        "serve",
        "--http",
        "127.0.0.1:0",
        "--http",
        "[::1]:0",
        "--api",
        "127.0.0.1:0",
    ]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    assert!(stderr(&out).contains("--http"), "{}", stderr(&out));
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
