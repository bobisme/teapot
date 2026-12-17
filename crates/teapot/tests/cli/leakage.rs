//! Marker credentials in every place a session carries them; none reaches the
//! logs, the audit, diagnostics, error output or the default HAR export, and
//! nothing is written outside the project and teapot's own directories
//! (bn-3g8).
//!
//! One session, in a child process (`role_leaky_session`), against an engine
//! logging at `trace` with a scratch `HOME`, `TMPDIR` and XDG directories.
//! Distinct markers are planted in the query, `Authorization`, `Cookie`,
//! `Set-Cookie`, the user information (refused with a local `400`), `Proxy-Authorization`, a form body and
//! a JSON body under secret keys, the response body, a WebSocket message each
//! way, the TLS server name of a `CONNECT`, a host name, a path, and the
//! value of `teapot config set` (the one secret command argument in M1). The
//! host name is pinned to 127.0.0.1 in `[hosts]`, so nothing is looked up.
//! Afterwards a second engine is killed with SIGKILL mid-request, so crash
//! leftovers are scanned too.
//!
//! Where each marker may appear, by the privacy rules (plan 6.6, 13;
//! `teapot-engine/src/obs/mask.rs`):
//!
//! | where | secrets | host / SNI | path |
//! |---|---|---|---|
//! | database and blobs | all, whole | yes | yes |
//! | log, `error`/`warn`/`info` | never | never | never |
//! | log, `debug` | never | yes | never |
//! | log, `trace` | never | yes | yes |
//! | audit `args` | never | never | never |
//! | local replies, CLI errors | never | | |
//! | default HAR export (`flows export`) | never (one body: see below) | yes | yes |
//! | anything else written | never | never | never |
//!
//! The default HAR redaction (`teapot-store/src/export/redact.rs`) masks
//! credential headers, cookies, sensitive query parameters and form and JSON
//! fields with sensitive names, all checked absent. Arbitrary text in a body,
//! under no sensitive name, survives by design (a HAR carries the bodies):
//! the response body marker is checked present, so a change of that rule is
//! seen.
//!
//! Every file created is 0600 and every directory 0700 (except the CA's
//! public certificate, 0644 by design: `ca::authority::CERT_MODE`), and the
//! only paths
//! created are under `p/.teapot`, `data/teapot`, `state/teapot` and `run/`.

use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use serde_json::Value;
use teapot_core::flow::BodyHash;
use teapot_engine::ca::authority::CERT_MODE;
use teapot_engine::engine::{self, EngineOptions};
use teapot_engine::obs::log::LogOptions;
use teapot_store::blob::{BlobConfig, BlobStore, Verify};
use teapot_store::project::ProjectDir;
use teapot_test_support::refused::RefusedPort;

use crate::exit_codes::{stderr, stdout};
use crate::kill::{GUARD, Scratch, exchange, recover, start_engine, wait_exit, walk};
use teapot_test_support::sock::{Bounded, bounded_within};

const QUERY: &str = "LEAK-QUERY-1a2b";
const AUTHZ: &str = "LEAK-AUTHZ-3c4d";
const COOKIE: &str = "LEAK-COOKIE-5e6f";
const SET_COOKIE: &str = "LEAK-SETCOOKIE-7a8b";
const USERINFO: &str = "LEAK-USERINFO-9c0d";
const PROXY_AUTH: &str = "LEAK-PROXYAUTH-1e2f";
const FORM: &str = "LEAK-FORM-3a4b";
const JSON: &str = "LEAK-JSON-5c6d";
const RESP_BODY: &str = "LEAK-RESPBODY-7e8f";
const WS_UP: &str = "LEAK-WSUP-9a0b";
const WS_DOWN: &str = "LEAK-WSDOWN-1c2d";
const CMD_ARG: &str = "LEAK-CMDARG-3e4f";
const KILLED: &str = "LEAK-KILLED-5a6b";

/// Secret values: never outside the database and blobs.
const SECRETS: [&str; 13] = [
    QUERY, AUTHZ, COOKIE, SET_COOKIE, USERINFO, PROXY_AUTH, FORM, JSON, RESP_BODY, WS_UP, WS_DOWN,
    CMD_ARG, KILLED,
];
/// Arbitrary body text, under no sensitive name: kept by the HAR.
const BODIES: [&str; 1] = [RESP_BODY];
/// Planted in traffic, so stored. (`CMD_ARG` and `USERINFO` are refused,
/// never stored: the proxy answers a target with user information `400`.)
const STORED: [&str; 10] = [
    QUERY, AUTHZ, COOKIE, SET_COOKIE, PROXY_AUTH, FORM, JSON, RESP_BODY, WS_UP, WS_DOWN,
];

/// A host name: `debug` and `trace` lines only.
const HOST: &str = "leak-host-5f6a.test";
/// A TLS server name: like a host.
const SNI: &str = "leak-sni-7b8c.test";
/// A path: `trace` lines only.
const PATH: &str = "/leak-path-9d0e";

/// RFC 6455's example key and its accept value.
const WS_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const WS_ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

// ---------------------------------------------------------------- upstream

fn read_head(stream: &mut Bounded<TcpStream>) -> Vec<u8> {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") && head.len() < 64 * 1024 {
        match stream.read(&mut byte) {
            Ok(0) | Err(_) => break,
            Ok(_) => head.push(byte[0]),
        }
    }
    head
}

fn content_length(head: &[u8]) -> usize {
    String::from_utf8_lossy(head)
        .lines()
        .find_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().ok())
                .flatten()
        })
        .unwrap_or(0)
}

/// An unmasked (server) or masked (client) text frame, payload under 126.
fn text_frame(payload: &str, mask: Option<[u8; 4]>) -> Vec<u8> {
    let bytes = payload.as_bytes();
    let len = u8::try_from(bytes.len()).expect("short");
    assert!(len < 126);
    let mut frame = vec![0x81];
    match mask {
        None => {
            frame.push(len);
            frame.extend_from_slice(bytes);
        }
        Some(key) => {
            frame.push(0x80 | len);
            frame.extend_from_slice(&key);
            frame.extend(bytes.iter().zip(key.iter().cycle()).map(|(b, k)| b ^ k));
        }
    }
    frame
}

/// The upstream: `/ws` answers the WebSocket handshake, reads one message
/// and sends one; anything else is answered with a planted cookie and body.
fn upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            std::thread::spawn(move || {
                let mut stream = bounded_within(stream, GUARD);
                let head = read_head(&mut stream);
                let mut body = vec![0_u8; content_length(&head)];
                let _ = stream.read_exact(&mut body);
                if head.starts_with(b"GET /ws ") {
                    let _ = write!(
                        stream,
                        "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: {WS_ACCEPT}\r\n\r\n"
                    );
                    // The client's message: 2 + 4 + payload bytes.
                    let mut frame = vec![0_u8; 6 + WS_UP.len()];
                    let _ = stream.read_exact(&mut frame);
                    let _ = stream.write_all(&text_frame(WS_DOWN, None));
                    // Its close, then ours.
                    let mut close = [0_u8; 8];
                    let _ = stream.read(&mut close);
                    let _ = stream.write_all(&[0x88, 0x02, 0x03, 0xe8]);
                    return;
                }
                let reply = format!("ok {RESP_BODY}");
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nset-cookie: sid={SET_COOKIE}; HttpOnly\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
                    reply.len()
                );
            });
        }
    });
    addr
}

/// A TLS 1.2 `ClientHello` naming `name` (SNI), enough for the engine to
/// read the name and answer.
fn client_hello(name: &str) -> Vec<u8> {
    fn u16be(n: usize) -> [u8; 2] {
        u16::try_from(n).expect("short").to_be_bytes()
    }
    let name = name.as_bytes();
    let mut sni = Vec::new();
    sni.extend_from_slice(&u16be(name.len() + 3));
    sni.push(0);
    sni.extend_from_slice(&u16be(name.len()));
    sni.extend_from_slice(name);
    let mut extensions = Vec::new();
    for (kind, data) in [
        (0x0000_u16, sni),
        (0x000a, vec![0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]),
        (0x000b, vec![0x01, 0x00]),
        (0x000d, vec![0x00, 0x04, 0x08, 0x04, 0x04, 0x03]),
    ] {
        extensions.extend_from_slice(&kind.to_be_bytes());
        extensions.extend_from_slice(&u16be(data.len()));
        extensions.extend_from_slice(&data);
    }
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x5a; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x04, 0xc0, 0x2f, 0xc0, 0x2b]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&u16be(extensions.len()));
    body.extend_from_slice(&extensions);
    let mut handshake = vec![0x01];
    handshake.extend_from_slice(&u32::try_from(body.len()).expect("short").to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&u16be(handshake.len()));
    record.extend_from_slice(&handshake);
    record
}

/// The WebSocket exchange through the proxy: handshake, one message each
/// way, close.
fn websocket(proxy: SocketAddr, port: u16) -> Vec<u8> {
    let mut stream = bounded_within(TcpStream::connect(proxy).expect("connect"), GUARD);
    write!(
        stream,
        "GET http://{HOST}:{port}/ws HTTP/1.1\r\nhost: {HOST}:{port}\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-key: {WS_KEY}\r\nsec-websocket-version: 13\r\n\r\n"
    )
    .expect("write");
    let head = read_head(&mut stream);
    assert!(
        head.starts_with(b"HTTP/1.1 101"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    stream
        .write_all(&text_frame(WS_UP, Some([1, 2, 3, 4])))
        .expect("send");
    let mut frame = vec![0_u8; 2 + WS_DOWN.len()];
    stream.read_exact(&mut frame).expect("receive");
    assert!(contains(&frame, WS_DOWN));
    stream
        .write_all(&[0x88, 0x82, 9, 9, 9, 9, 0x03 ^ 9, 0xe8 ^ 9])
        .expect("close");
    let mut rest = Vec::new();
    let _ = stream.read_to_end(&mut rest);
    head
}

/// `CONNECT` to a loopback port, then a `ClientHello` naming [`SNI`]. The
/// port's listener accepts and closes.
fn tls_name(proxy: SocketAddr) -> Vec<u8> {
    let dead = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = dead.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        for stream in dead.incoming().take(4) {
            drop(stream);
        }
    });
    let mut stream = bounded_within(
        TcpStream::connect(proxy).expect("connect"),
        Duration::from_secs(10),
    );
    write!(
        stream,
        "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\n\r\n"
    )
    .expect("write");
    let head = read_head(&mut stream);
    if head.starts_with(b"HTTP/1.1 200") {
        let _ = stream.write_all(&client_hello(SNI));
        // bn-2358: the client then leaves (half-close), so the proxy sends
        // its server flight and closes at once. Stalled instead, the proxy
        // held the connection for its 10 s client-handshake timeout, all of
        // the test's time; the bytes read back are the same flight.
        let _ = stream.shutdown(std::net::Shutdown::Write);
    }
    let mut rest = Vec::new();
    let _ = stream.read_to_end(&mut rest);
    let mut all = head;
    all.extend_from_slice(&rest);
    all
}

/// What another test process does under a parallel check: bind `port` the
/// moment it is free and answer every connection with a `404`. A test that
/// frees a port and expects a refused connection fails when this wins; a test
/// that holds the port ([`RefusedPort`]) cannot lose to it (bn-5hgf).
fn take_the_port_if_free(port: u16) -> bool {
    let Ok(listener) = TcpListener::bind(("127.0.0.1", port)) else {
        return false;
    };
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            let mut stream = bounded_within(stream, GUARD);
            let _ = read_head(&mut stream);
            let _ = stream.write_all(
                b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            );
        }
    });
    true
}

// ------------------------------------------------------------------ the role

fn config(extra: &str) -> String {
    format!(
        "[proxy]\nport = 0\n[log]\nlevel = \"trace\"\n[hosts]\n\"{HOST}\" = \"127.0.0.1\"\n{extra}"
    )
}

/// The session. Writes `replies` (what the proxy itself answered, local
/// replies) for the parent to scan.
#[test]
#[ignore = "a role of every_marker_stays_in_the_project"]
fn role_leaky_session() {
    let Some(scratch) = Scratch::of_role() else {
        return; // skip-guard: a role: runs only when its test sets its variable
    };
    let mut options = EngineOptions::new(scratch.project(), scratch.env());
    options.handle_signals = false;
    options.log = Some(LogOptions::default());
    let (tx, rx) = mpsc::channel();
    let thread = std::thread::spawn(move || {
        engine::run(options, |started| {
            tx.send(started.clone()).expect("started");
        })
    });
    let started = rx.recv_timeout(GUARD).expect("the engine started");
    let proxy = started.listener;
    let up = upstream();
    let port = up.port();

    let ok = [
        // Query, authorization, cookie, proxy authorization, a host and a
        // path; the reply sets a cookie and carries a body.
        format!(
            "GET http://{HOST}:{port}{PATH}?token={QUERY}&x=1 HTTP/1.1\r\nhost: {HOST}:{port}\r\nauthorization: Bearer {AUTHZ}\r\ncookie: session={COOKIE}\r\nproxy-authorization: Basic {PROXY_AUTH}\r\nconnection: close\r\n\r\n"
        ),
        // A form body and a JSON body under secret keys.
        format!(
            "POST http://{HOST}:{port}/login HTTP/1.1\r\nhost: {HOST}:{port}\r\ncontent-type: application/x-www-form-urlencoded\r\ncontent-length: {}\r\nconnection: close\r\n\r\nuser=a&password={FORM}",
            "user=a&password=".len() + FORM.len()
        ),
        format!(
            "POST http://{HOST}:{port}/api HTTP/1.1\r\nhost: {HOST}:{port}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{{\"api_key\":\"{JSON}\"}}",
            "{\"api_key\":\"\"}".len() + JSON.len()
        ),
    ];
    for request in &ok {
        let reply = exchange(proxy, request.as_bytes());
        assert!(
            reply.starts_with(b"HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&reply)
        );
        assert!(contains(&reply, RESP_BODY), "relayed whole");
    }
    websocket(proxy, port);

    // Local replies: a loop to the proxy itself, a refused upstream, the
    // TLS name. Each carries planted values.
    // A port nothing listens on, held until the test ends: a dropped port is
    // free for another process to answer on (bn-7cy2, bn-5hgf).
    let closed_hold = RefusedPort::new();
    let closed = closed_hold.port();
    assert!(
        !take_the_port_if_free(closed),
        "another process could take the port that must refuse"
    );
    let mut local = Vec::new();
    local.push(exchange(
        proxy,
        format!(
            "GET http://{proxy}/x?token={QUERY} HTTP/1.1\r\nhost: {proxy}\r\nauthorization: Bearer {AUTHZ}\r\nconnection: close\r\n\r\n"
        )
        .as_bytes(),
    ));
    local.push(exchange(
        proxy,
        format!(
            "GET http://127.0.0.1:{closed}/x?token={QUERY} HTTP/1.1\r\nhost: 127.0.0.1:{closed}\r\ncookie: s={COOKIE}\r\nconnection: close\r\n\r\n"
        )
        .as_bytes(),
    ));
    // User information is refused before anything is stored.
    local.push(exchange(
        proxy,
        format!(
            "GET http://u:{USERINFO}@{HOST}:{port}/x HTTP/1.1\r\nhost: {HOST}:{port}\r\nconnection: close\r\n\r\n"
        )
        .as_bytes(),
    ));
    local.push(tls_name(proxy));
    assert!(
        local[0].starts_with(b"HTTP/1.1 403"),
        "{:?}",
        String::from_utf8_lossy(&local[0])
    );
    assert!(
        local[1].starts_with(b"HTTP/1.1 502"),
        "{:?}",
        String::from_utf8_lossy(&local[1])
    );
    assert!(
        local[2].starts_with(b"HTTP/1.1 400"),
        "{:?}",
        String::from_utf8_lossy(&local[2])
    );
    let mut replies = Vec::new();
    for reply in &local {
        replies.extend_from_slice(reply);
        replies.extend_from_slice(b"\n----\n");
    }
    std::fs::write(scratch.root.join("replies"), &replies).expect("replies");

    let health = serde_json::to_string(&started.engine.health()).expect("json");
    std::fs::write(scratch.root.join("health"), health).expect("health");
    started.shutdown.request();
    thread.join().expect("engine thread").expect("stopped");
    println!("\nCHILD DONE");
}

// ------------------------------------------------------------------ checks

/// Every marker of [`STORED`] is in the database or a blob, read back
/// through the store: the capture is whole.
fn assert_stored(dir: &ProjectDir) {
    let conn = teapot_store::open::open_read(dir).expect("reader");
    let mut text = std::fs::read(dir.db_path()).expect("db");
    let store = BlobStore::open(dir, BlobConfig::default()).expect("blobs");
    let hashes: Vec<Vec<u8>> = conn
        .prepare("SELECT hash FROM blobs")
        .expect("prepare")
        .query_map([], |r| r.get(0))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    for hash in hashes {
        let hash = BodyHash(hash.try_into().expect("32 bytes"));
        store
            .open_blob(&conn, &hash, Verify::Rehash)
            .expect("blob")
            .read_to_end(&mut text)
            .expect("read");
    }
    for marker in STORED.iter().chain([&HOST, &PATH, &SNI]) {
        assert!(contains(&text, marker), "{marker} was not captured");
    }
    let ws: i64 = conn
        .query_row("SELECT count(*) FROM ws_messages", [], |r| r.get(0))
        .expect("count");
    assert!(ws >= 2, "both WebSocket messages are rows: {ws}");
}

/// The default HAR of every flow, from the real `teapot flows export`
/// (no engine runs, so the CLI reads the store itself).
fn har(scratch: &Scratch) -> Vec<u8> {
    har_with(scratch, false)
}

/// The HAR of every flow, redacted or (`complete`) not.
fn har_with(scratch: &Scratch, complete: bool) -> Vec<u8> {
    let listed = scratch.teapot(&["flows", "list", "--limit", "1000"]);
    assert_eq!(listed.status.code(), Some(0), "{}", stderr(&listed));
    let listed: Value = serde_json::from_str(stdout(&listed).trim()).expect("one JSON object");
    let ids: Vec<String> = listed["flows"]
        .as_array()
        .expect("flows")
        .iter()
        .map(|f| f["id"].to_string())
        .collect();
    let mut args = vec!["flows", "export"];
    args.extend(ids.iter().map(String::as_str));
    if complete {
        args.push("--no-redact");
    }
    let out = scratch.teapot(&args);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let reply: Value = serde_json::from_str(stdout(&out).trim()).expect("one JSON object");
    let export = &reply["export"];
    assert_eq!(export["format"], "har", "{export}");
    assert_eq!(
        export["redacted"], !complete,
        "the default export is redacted, the complete one is not"
    );
    let flows = export["flows"].as_array().expect("flows");
    assert!(flows.len() >= 4, "{} flows", flows.len());
    export["content"]
        .as_str()
        .expect("a HAR is UTF-8 text")
        .as_bytes()
        .to_vec()
}

/// The log: one JSON object per line; secrets on none, host names only at
/// `debug` and `trace`, the path only at `trace`. Returns the lines seen.
fn assert_log(scratch: &Scratch) -> usize {
    let mut lines = 0;
    let mut host_seen = false;
    let mut path_seen = false;
    for file in walk(&scratch.root.join("state/teapot/logs")) {
        if file.is_dir() {
            continue;
        }
        let text = std::fs::read_to_string(&file).expect("log");
        for line in text.lines() {
            lines += 1;
            let value: Value = serde_json::from_str(line).expect("one JSON object per line");
            let level = value["level"].as_str().unwrap_or_default().to_owned();
            for marker in SECRETS {
                assert!(!line.contains(marker), "{marker} in the log: {line}");
            }
            for marker in [HOST, SNI] {
                if line.contains(marker) {
                    host_seen = true;
                    assert!(
                        level == "DEBUG" || level == "TRACE",
                        "a host name at {level}: {line}"
                    );
                }
            }
            if line.contains(PATH) {
                path_seen = true;
                assert_eq!(level, "TRACE", "a path at {level}: {line}");
            }
        }
    }
    // Not vacuous: at trace the host and path are there to be found.
    assert!(
        host_seen && path_seen,
        "the trace log names neither host nor path"
    );
    lines
}

/// Every path under `root`, relative.
fn listing(root: &Path) -> BTreeSet<PathBuf> {
    walk(root)
        .into_iter()
        .map(|p| p.strip_prefix(root).expect("under root").to_owned())
        .collect()
}

/// Everything created under the scratch root is owner-only and in an
/// allowed place, and holds no secret outside the project.
fn assert_files(scratch: &Scratch, before: &BTreeSet<PathBuf>) {
    let allowed = ["p/.teapot", "data/teapot", "state/teapot", "run"];
    let ours = ["replies", "health", "ready", ".ready.tmp"];
    for path in walk(&scratch.root) {
        let rel = path.strip_prefix(&scratch.root).expect("under root");
        let meta = std::fs::symlink_metadata(&path).expect("meta");
        let mode = meta.permissions().mode() & 0o777;
        if ours.iter().any(|o| rel == Path::new(o)) {
            continue;
        }
        if rel == Path::new("data/teapot/ca/teapot-ca.pem") {
            // The one exception, by design: the CA's public certificate is
            // world-readable so trust stores and browsers can import it. It
            // holds no key.
            assert_eq!(mode, CERT_MODE, "{}", rel.display());
            let pem = std::fs::read_to_string(&path).expect("cert");
            assert!(!pem.contains("PRIVATE KEY"), "the certificate holds a key");
        } else if meta.is_dir() {
            assert_eq!(mode, 0o700, "{}", rel.display());
        } else if !meta.file_type().is_socket_like() {
            assert_eq!(mode, 0o600, "{}", rel.display());
        }
        if !before.contains(rel) {
            assert!(
                allowed.iter().any(|a| rel.starts_with(a)),
                "created outside the project and teapot's directories: {}",
                rel.display()
            );
        }
        if meta.is_file() && !rel.starts_with("p/.teapot") {
            let bytes = std::fs::read(&path).expect("read");
            for marker in SECRETS {
                assert!(!contains(&bytes, marker), "{marker} in {}", rel.display());
            }
        }
    }
    let tmp: Vec<_> = walk(&scratch.root.join("tmp"));
    assert!(tmp.is_empty(), "temporary files left: {tmp:?}");
    let home: Vec<_> = walk(&scratch.root.join("home"));
    assert!(home.is_empty(), "written to HOME: {home:?}");
}

trait SocketLike {
    fn is_socket_like(&self) -> bool;
}

impl SocketLike for std::fs::FileType {
    fn is_socket_like(&self) -> bool {
        use std::os::unix::fs::FileTypeExt as _;
        self.is_socket() || self.is_fifo()
    }
}

/// Crash leftovers: an engine killed with SIGKILL mid-request, a planted
/// credential in the live flow; then the next start's recovery.
fn kill_mid_request(scratch: &Scratch) {
    let dir = scratch.project();
    let (mut engine, proxy) = start_engine(scratch);
    let up = upstream();
    // Half a request body: the flow is live when the engine dies.
    let mut half = TcpStream::connect(proxy).expect("connect");
    write!(
        half,
        "POST http://{up}/k?token={KILLED} HTTP/1.1\r\nhost: {up}\r\nauthorization: Bearer {KILLED}\r\ncontent-length: 1000\r\n\r\n{KILLED}"
    )
    .expect("write");
    wait_for_flow(&dir, "/k");
    engine.kill().expect("SIGKILL");
    wait_exit(&mut engine);
    drop(half);
    recover(scratch);
}

#[test]
fn every_marker_stays_in_the_project() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let scratch = Scratch::new(tmp.path(), &config(""));
    let before = listing(&scratch.root);
    let dir = scratch.project();

    let child = scratch.spawn_role("leakage::role_leaky_session", None);
    let out = child.wait_with_output().expect("role");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success() && text.contains("CHILD DONE"),
        "{text}"
    );
    for marker in SECRETS {
        assert!(
            !text.contains(marker),
            "{marker} on the engine's output: {text}"
        );
    }

    // A secret command argument, refused: not in the error, not in the
    // audit, not in config.toml. (Also with --json.)
    let mut errors = Vec::new();
    for key in ["proxy.port", "log.level"] {
        let out = scratch.teapot(&["config", "set", key, CMD_ARG]);
        assert_ne!(out.status.code(), Some(0), "{key} = {CMD_ARG} was accepted");
        errors.push(format!("{}{}", stdout(&out), stderr(&out)));
    }
    // An accepted change, so the audit has a `config.set` row.
    let out = scratch.teapot(&["config", "set", "log.keep-files", "3"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    // Diagnostics.
    for args in [
        &["projects", "verify"][..],
        &["projects", "show"],
        &["doctor"],
    ] {
        let out = scratch.teapot(args);
        errors.push(format!("{}{}", stdout(&out), stderr(&out)));
    }
    for (n, text) in errors.iter().enumerate() {
        for marker in SECRETS {
            assert!(
                !text.contains(marker),
                "{marker} in command output {n}: {text}"
            );
        }
    }

    kill_mid_request(&scratch);

    // Where markers may be.
    assert_stored(&dir);
    let replies = std::fs::read(scratch.root.join("replies")).expect("replies");
    for marker in SECRETS {
        assert!(!contains(&replies, marker), "{marker} in a local reply");
    }
    let har = har(&scratch);
    for marker in SECRETS {
        // Before bn-26rd round 8 the default HAR kept arbitrary response body
        // text (plan 6.6); every body that is not JSON, form or multipart is
        // masked whole now, so no marker is in it.
        assert!(
            !contains(&har, marker),
            "{marker} in the default HAR export"
        );
    }
    // The complete export is where a body is kept.
    let complete = har_with(&scratch, true);
    for marker in BODIES {
        assert!(
            contains(&complete, marker),
            "{marker}: the complete export keeps body text"
        );
    }
    assert!(contains(&har, HOST) && contains(&har, PATH));

    let conn = teapot_store::open::open_read(&dir).expect("reader");
    let audit: Vec<(String, String)> = conn
        .prepare("SELECT command, args FROM events")
        .expect("prepare")
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    assert!(
        audit
            .iter()
            .any(|(c, a)| c == "config.set" && a.contains("\"secret\"")),
        "the audited config.set names its value by reference: {audit:?}"
    );
    for (command, args) in &audit {
        for marker in SECRETS.iter().chain([&HOST, &PATH, &SNI]) {
            assert!(
                !args.contains(marker),
                "{marker} in the audit of {command}: {args}"
            );
        }
    }
    drop(conn);
    let config = std::fs::read_to_string(dir.store().join("config.toml")).expect("config");
    assert!(!config.contains(CMD_ARG), "{config}");

    assert!(assert_log(&scratch) > 0);
    assert_files(&scratch, &before);
}

/// Waits (hang guard) until a flow for `path` is visible to a reader.
fn wait_for_flow(dir: &ProjectDir, path: &str) {
    let deadline = std::time::Instant::now() + GUARD;
    loop {
        if let Ok(conn) = teapot_store::open::open_read(dir) {
            let n: i64 = conn
                .query_row("SELECT count(*) FROM flows WHERE path = ?1", [path], |r| {
                    r.get(0)
                })
                .unwrap_or(0);
            if n > 0 {
                return;
            }
        }
        assert!(std::time::Instant::now() < deadline, "no flow for {path}");
        std::thread::sleep(Duration::from_millis(10));
    }
}
