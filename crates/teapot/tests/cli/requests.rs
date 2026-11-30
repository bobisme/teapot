//! CLI tests of `teapot requests send` (bn-2tc): the built binary, a real
//! engine on loopback, a private HOME and XDG directories, a pass that lists
//! the loopback origin of the test, and a one-shot origin server in this
//! process that records the bytes it receives.
//!
//! Every wait has a hang guard of 30 s or more; nothing asserts a wall-clock
//! duration. Each test stops its engine through `Drop`, and sends only to
//! `127.0.0.1`.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::exit_codes::{code, stderr, stdout};

/// Hang guard for one read of the origin server.
const GUARD: Duration = Duration::from_secs(30);

/// The version the `User-Agent` names.
const VERSION: &str = env!("CARGO_PKG_VERSION");

struct World {
    tmp: tempfile::TempDir,
    origin: TcpListener,
    port: u16,
}

impl World {
    /// A project directory, a loopback origin and an engine under a pass that
    /// lists only that origin. The scope is empty.
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "p"] {
            fs::create_dir(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let origin = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = origin.local_addr().expect("addr").port();
        let world = Self { tmp, origin, port };
        world.write_pass();
        let (exit, value) = world.json(&[
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--pass",
            &world.pass_path().to_string_lossy(),
        ]);
        assert_eq!(exit, 0, "{value:#}");
        world
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn pass_path(&self) -> PathBuf {
        self.root().join("engagement.pass.toml")
    }

    fn write_pass(&self) {
        let stamp = |at: OffsetDateTime| {
            at.replace_nanosecond(0)
                .expect("ns")
                .format(&Rfc3339)
                .expect("format")
        };
        let now = OffsetDateTime::now_utc();
        let text = format!(
            "format = 1\nid = \"teapot-requests-cli\"\nname = \"teapot requests send cli tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-2tc\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"origin\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = {}\n",
            stamp(now - time::Duration::hours(1)),
            stamp(now + time::Duration::days(1)),
            self.port,
        );
        let path = self.pass_path();
        fs::write(&path, text).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
        cmd.args(args)
            .arg("--project")
            .arg(self.root().join("p"))
            .env("HOME", self.root())
            .env("PATH", self.root().join("bin"))
            .env("XDG_RUNTIME_DIR", self.root().join("run"))
            .env("XDG_DATA_HOME", self.root().join("data"))
            .env("XDG_STATE_HOME", self.root().join("state"))
            .env_remove("XDG_CACHE_HOME")
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("TEAPOT_PLAYPEN")
            .env_remove("TEAPOT_ENFORCED")
            .env_remove("TEAPOT_DETACHED")
            .env("TERM", "xterm")
            .env("NO_COLOR", "1")
            .current_dir(self.root())
            .stdin(Stdio::null());
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("teapot runs")
    }

    /// Runs with `--json`: the exit code and the envelope (stdout on
    /// success, stderr otherwise).
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        let text = if code(&out) == 0 {
            stdout(&out)
        } else {
            stderr(&out)
        };
        let last = text
            .lines()
            .rev()
            .find(|l| l.starts_with('{'))
            .unwrap_or("null");
        let value = serde_json::from_str(last).unwrap_or_else(|e| {
            panic!(
                "not JSON ({e}): stdout {} stderr {}",
                stdout(&out),
                stderr(&out)
            )
        });
        (code(&out), value)
    }

    /// `host:port` of the origin.
    fn authority(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.authority())
    }

    fn scope_origin(&self) {
        let (exit, value) = self.json(&["scope", "add", "127.0.0.1"]);
        assert_eq!(exit, 0, "{value:#}");
    }

    /// Serves one connection: reads until `want` bytes arrived, answers
    /// `200 ok` and returns what it read. A listener clone, so the world
    /// keeps its own for "nothing connected" checks.
    fn serve(&self, want: usize) -> JoinHandle<Vec<u8>> {
        let listener = self.origin.try_clone().expect("clone");
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            stream.set_read_timeout(Some(GUARD)).expect("timeout");
            let mut got = Vec::new();
            let mut buf = [0_u8; 4096];
            while got.len() < want {
                let n = stream.read(&mut buf).expect("read");
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .expect("answer");
            got
        })
    }

    /// True when no request reached the origin. A connection that carries
    /// no request (a stray loopback connect to a recycled ephemeral port, from
    /// another test's or worker's client) is drained and ignored: only bytes
    /// that look like an HTTP request count as "connected" (bn-3n0s).
    fn nothing_connected(&self) -> bool {
        self.origin.set_nonblocking(true).expect("nonblocking");
        let mut none = true;
        loop {
            match self.origin.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).expect("blocking");
                    // A real send writes its request as soon as it connects.
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .expect("timeout");
                    let mut buf = [0_u8; 4096];
                    if let Ok(n) = stream.read(&mut buf) {
                        let head = &buf[..n];
                        if head.windows(8).any(|w| w == b" HTTP/1.") {
                            none = false;
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(ref e) if e.kind() == std::io::ErrorKind::ConnectionAborted => {}
                Err(e) => panic!("accept: {e}"),
            }
        }
        self.origin.set_nonblocking(false).expect("blocking");
        none
    }

    fn flows(&self) -> Vec<Value> {
        let (exit, value) = self.json(&["flows", "list"]);
        assert_eq!(exit, 0, "{value:#}");
        value["flows"].as_array().cloned().unwrap_or_default()
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.command(&["proxy", "stop", "--timeout", "10"]).output();
    }
}

/// The error object of a refusal: its fix commands and advice texts.
fn commands_in(value: &Value) -> Vec<String> {
    let mut found = Vec::new();
    let error = &value["error"];
    if let Some(fix) = error["fix"].as_str() {
        found.push(fix.to_owned());
    }
    for advice in error["advice"]
        .as_array()
        .into_iter()
        .chain(value["advice"].as_array())
        .flatten()
    {
        if let Some(c) = advice["command"].as_str() {
            found.push(c.to_owned());
        }
    }
    found
}

const JSON_BODY: &str = r#"{"qty":1}"#;

#[test]
fn an_empty_scope_refuses_with_the_command_that_fixes_it() {
    let w = World::new();
    let url = w.url("/api/items");
    let args = ["requests", "send", "POST", &url, "--body", JSON_BODY];

    let out = w.run(&args);
    assert_eq!(code(&out), 4, "{}{}", stdout(&out), stderr(&out));
    assert!(
        stderr(&out).contains("teapot scope add 127.0.0.1"),
        "stderr: {}",
        stderr(&out)
    );

    let (exit, value) = w.json(&args);
    assert_eq!(exit, 4, "{value:#}");
    assert!(
        commands_in(&value)
            .iter()
            .any(|c| c.contains("teapot scope add 127.0.0.1")),
        "no scope command in the JSON advice: {value:#}"
    );
    assert!(w.nothing_connected(), "a refused send reached the origin");
    let left = w.flows();
    assert!(left.is_empty(), "a refused send left a flow: {left:#?}");
}

#[test]
fn a_post_with_a_json_body_arrives_with_exactly_the_headers_help_lists() {
    let w = World::new();
    w.scope_origin();
    let help = stdout(&w.run(&["requests", "send", "--help"]));
    assert!(
        help.contains("Host")
            && help.contains("User-Agent: teapot/<version>")
            && help.contains("Content-Length"),
        "help does not list the default headers"
    );

    let expected = format!(
        "POST /api/items HTTP/1.1\r\nHost: {}\r\nUser-Agent: teapot/{VERSION}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{JSON_BODY}",
        w.authority(),
        JSON_BODY.len()
    );
    let server = w.serve(expected.len());
    let url = w.url("/api/items");
    let (exit, value) = w.json(&[
        "requests",
        "send",
        "POST",
        &url,
        "--header",
        "Content-Type: application/json",
        "--body",
        JSON_BODY,
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let got = server.join().expect("server");
    assert_eq!(String::from_utf8_lossy(&got), expected);

    let sent = &value["sent"];
    assert_eq!(sent["dry_run"], false, "{value:#}");
    assert_eq!(sent["status"], 200);
    assert_eq!(sent["hops"][0]["outcome"], "complete");
    let flow = sent["flow"].as_u64().expect("a flow id").to_string();

    // The flow: origin replay and no parent (`flows show` has no parent
    // field to show, so a null one is what is checked).
    // The command returned after the flow was committed: no waiting.
    let (exit, shown) = w.json(&["flows", "show", &flow]);
    assert_eq!(exit, 0, "{shown:#}");
    assert_eq!(shown["flow"]["origin"], "replay", "{shown:#}");
    assert_eq!(shown["flow"]["parent"], Value::Null, "{shown:#}");
    assert_eq!(shown["flow"]["http_version"], "HTTP/1.1", "{shown:#}");
    assert_eq!(shown["flow"]["method"], "POST", "{shown:#}");
    assert_eq!(shown["flow"]["response_body"], "ok", "{shown:#}");
    assert_eq!(
        shown["flow"]["response_body_info"]["capture"], "complete",
        "{shown:#}"
    );
    assert_eq!(
        shown["flow"]["response_body_info"]["whole"], true,
        "{shown:#}"
    );
}

#[test]
fn a_get_sends_only_host_and_user_agent() {
    let w = World::new();
    w.scope_origin();
    let expected = format!(
        "GET /health?x=1 HTTP/1.1\r\nHost: {}\r\nUser-Agent: teapot/{VERSION}\r\n\r\n",
        w.authority()
    );
    let server = w.serve(expected.len());
    let url = w.url("/health?x=1#frag");
    let (exit, value) = w.json(&["requests", "send", "GET", &url]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(
        String::from_utf8_lossy(&server.join().expect("server")),
        expected
    );
}

#[test]
fn body_from_a_file_and_from_stdin_and_a_set_edit() {
    let w = World::new();
    w.scope_origin();
    fs::write(w.root().join("item.json"), br#"{"qty":1,"name":"a"}"#).expect("file");
    let expected_body = r#"{"qty":7,"name":"a"}"#;
    let server = w.serve(1);
    let url = w.url("/api/items");
    let (exit, value) = w.json(&[
        "requests",
        "send",
        "PUT",
        &url,
        "--body",
        "@item.json",
        "--set",
        "json:qty=7",
        "--header",
        "Content-Type: application/json",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let got = String::from_utf8_lossy(&server.join().expect("server")).into_owned();
    assert!(got.starts_with("PUT /api/items HTTP/1.1\r\n"), "{got}");
    assert!(got.ends_with(expected_body), "{got}");
    assert!(
        got.contains(&format!("Content-Length: {}\r\n", expected_body.len())),
        "{got}"
    );

    // Standard input.
    let server = w.serve(1);
    let mut cmd = w.command(&["requests", "send", "POST", &url, "--body", "-", "--json"]);
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"from stdin")
        .expect("write");
    let out = child.wait_with_output().expect("wait");
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let got = String::from_utf8_lossy(&server.join().expect("server")).into_owned();
    assert!(got.ends_with("\r\n\r\nfrom stdin"), "{got}");
}

#[test]
fn raw_bytes_arrive_byte_for_byte() {
    let w = World::new();
    w.scope_origin();
    // Lower-case names, a bare LF, a tab, a duplicate header and a body that
    // does not match its Content-Length: nothing is corrected.
    let mut raw = format!(
        "POST /raw HTTP/1.1\nhost: {}\nX-Dup: 1\nx-dup:\t2\nContent-Length: 3\n\nabcdef\x00",
        w.authority()
    )
    .into_bytes();
    raw.push(0xff);
    fs::write(w.root().join("req.http"), &raw).expect("file");
    let server = w.serve(raw.len());
    let url = w.url("/ignored");
    let (exit, value) = w.json(&["requests", "send", "--raw-file", "req.http", &url]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(server.join().expect("server"), raw);
    assert_eq!(value["sent"]["request_bytes"], raw.len());
    assert_eq!(value["sent"]["request_representation"], "command_input");
}

#[test]
fn an_out_of_scope_host_inside_raw_bytes_is_refused_and_nothing_is_sent() {
    let w = World::new();
    w.scope_origin();
    let raw = b"GET / HTTP/1.1\r\nHost: elsewhere.example\r\n\r\n";
    fs::write(w.root().join("bad.http"), raw).expect("file");
    let url = w.url("/");
    let (exit, value) = w.json(&["requests", "send", "--raw-file", "bad.http", &url]);
    assert_eq!(exit, 4, "{value:#}");
    assert!(
        commands_in(&value)
            .iter()
            .any(|c| c.contains("teapot scope add elsewhere.example")),
        "{value:#}"
    );
    assert!(
        w.nothing_connected(),
        "a refused raw send reached the origin"
    );
    assert_eq!(w.flows().len(), 0);

    // The same for a Host header added to a curl-like request.
    let (exit, value) = w.json(&[
        "requests",
        "send",
        "GET",
        &url,
        "--header",
        "Host: elsewhere.example",
    ]);
    assert_eq!(exit, 4, "{value:#}");
    assert!(w.nothing_connected());
}

#[test]
fn dry_run_sends_nothing_and_shows_the_request() {
    let w = World::new();
    w.scope_origin();
    let url = w.url("/api/items");
    let (exit, value) = w.json(&[
        "requests",
        "send",
        "POST",
        &url,
        "--body",
        JSON_BODY,
        "--dry-run",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let sent = &value["sent"];
    assert_eq!(sent["dry_run"], true);
    assert_eq!(sent["version"], "HTTP/1.1");
    assert_eq!(sent["flow"], Value::Null);
    assert_eq!(sent["would_refuse"], Value::Null);
    assert_eq!(sent["hops"], Value::Array(Vec::new()));
    let request = sent["request"].as_str().expect("request");
    assert!(
        request.starts_with("POST /api/items HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(request.ends_with(JSON_BODY), "{request}");

    let (exit, h2) = w.json(&[
        "requests",
        "send",
        "POST",
        &url,
        "--body",
        JSON_BODY,
        "--http2",
        "--dry-run",
    ]);
    assert_eq!(exit, 0, "{h2:#}");
    assert_eq!(
        h2["sent"]["version"], "HTTP/2 (HTTP/1.1 fallback)",
        "{h2:#}"
    );
    assert!(w.nothing_connected(), "--dry-run connected");
    let left = w.flows();
    assert!(left.is_empty(), "--dry-run left a flow: {left:#?}");

    // Even with nothing in scope: a dry run is not a send.
    let (exit, _) = w.json(&["scope", "clear"]);
    assert_eq!(exit, 0);
    let (exit, value) = w.json(&["requests", "send", "GET", &url, "--dry-run"]);
    assert_eq!(exit, 0, "{value:#}");
    let refusal = &value["sent"]["would_refuse"];
    assert_eq!(refusal["reason"], "out-of-scope", "{value:#}");
    assert!(
        refusal["fix"]
            .as_str()
            .is_some_and(|f| f.contains("teapot scope add 127.0.0.1")),
        "{value:#}"
    );
    assert!(w.nothing_connected());
    // Nothing was counted either: the send that follows a scope add works.
    w.scope_origin();
    let server = w.serve(1);
    let (exit, value) = w.json(&["requests", "send", "GET", &url]);
    assert_eq!(exit, 0, "{value:#}");
    server.join().expect("server");
}

#[test]
fn mistakes_are_usage_errors_that_say_what_to_type() {
    let w = World::new();
    let url = w.url("/");
    for (args, reason) in [
        (vec!["requests", "send"], "method-missing"),
        (vec!["requests", "send", "GET"], "url-missing"),
        (vec!["requests", "send", "GET", "ftp://x/"], "invalid-url"),
        (
            vec!["requests", "send", "GET", "http://u@x/"],
            "invalid-url",
        ),
        (vec!["requests", "send", "GET", "x.example"], "invalid-url"),
        (
            vec!["requests", "send", "GET", &url, "--set", "nonesuch:a=1"],
            "invalid-edit",
        ),
        (
            vec!["requests", "send", "GET", &url, "--set", "json:a=1"],
            "edit-failed",
        ),
        (
            vec![
                "requests",
                "send",
                "GET",
                &url,
                "--raw-file",
                "x",
                "--body",
                "y",
            ],
            "raw-has-no-method",
        ),
        (
            vec!["requests", "send", "--raw-file", "missing.http", &url],
            "raw-file-unreadable",
        ),
        (
            vec!["requests", "send", "GET", &url, "--http1", "--http2"],
            "http-version-conflict",
        ),
        (
            vec![
                "requests",
                "send",
                "--raw-file",
                "missing.http",
                &url,
                "--http2",
            ],
            "raw-http2-conflict",
        ),
    ] {
        let (exit, value) = w.json(&args);
        assert_eq!(exit, 1, "{args:?}: {value:#}");
        assert_eq!(value["error"]["reason"], reason, "{args:?}: {value:#}");
        assert!(w.nothing_connected());
    }
}

#[test]
fn text_and_json_output_are_stable() {
    let w = World::new();
    w.scope_origin();
    let url = w.url("/api/items");
    let args = [
        "requests",
        "send",
        "POST",
        url.as_str(),
        "--header",
        "Content-Type: application/json",
        "--body",
        JSON_BODY,
    ];
    let clean = |text: String| {
        // bn-20av: printed commands carry `--project <root>/p`.
        let text = crate::test_support::normalize_temp_path(&text, w.tmp.path(), "<root>")
            .replace(VERSION, "VERSION");
        crate::port_text::unport(&text, w.port, "PORT")
    };

    let server = w.serve(1);
    let text = clean(stdout(&w.run(&args)));
    server.join().expect("server");
    insta::assert_snapshot!("send-text", text);

    let server = w.serve(1);
    let mut json_args = args.to_vec();
    json_args.push("--json");
    let out = w.run(&json_args);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    server.join().expect("server");
    let mut value: Value = serde_json::from_str(clean(stdout(&out)).trim()).expect("json");
    value["sent"]["hops"][0]["elapsed_ms"] = 0.into();
    insta::assert_json_snapshot!("send-json", value);

    let dry = clean(stdout(&w.run(&[&args[..], &["--dry-run"]].concat())));
    insta::assert_snapshot!("send-dry-run-text", dry);
    // bn-z8rh: a dry run records no flow: the shared list is empty.
    let (exit, dry) = w.json(&[&args[..], &["--dry-run"]].concat());
    assert_eq!(exit, 0, "{dry:#}");
    assert_eq!(dry["sent"]["flow_ids"], serde_json::json!([]), "{dry:#}");
    assert_eq!(dry["sent"]["hops"], serde_json::json!([]), "{dry:#}");
}

#[test]
fn a_redirect_is_followed_only_when_asked_and_each_hop_is_checked() {
    let w = World::new();
    w.scope_origin();
    let url = w.url("/start");
    // No --follow: the redirect is the result.
    let listener = w.origin.try_clone().expect("clone");
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut buf = [0_u8; 1024];
        let _ = stream.read(&mut buf).expect("read");
        stream
            .write_all(
                b"HTTP/1.1 302 Found\r\nLocation: http://elsewhere.example/x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .expect("answer");
    });
    let (exit, value) = w.json(&["requests", "send", "GET", &url]);
    assert_eq!(exit, 0, "{value:#}");
    server.join().expect("server");
    assert_eq!(value["sent"]["status"], 302);
    assert_eq!(value["sent"]["hops"].as_array().map(Vec::len), Some(1));

    // With --follow the hop to an out-of-scope host is refused; the
    // redirect stays as the result and the advice says why.
    let listener = w.origin.try_clone().expect("clone");
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut buf = [0_u8; 1024];
        let _ = stream.read(&mut buf).expect("read");
        stream
            .write_all(
                b"HTTP/1.1 302 Found\r\nLocation: http://elsewhere.example/x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .expect("answer");
    });
    let (exit, value) = w.json(&["requests", "send", "GET", &url, "--follow", "3"]);
    assert_eq!(exit, 0, "{value:#}");
    server.join().expect("server");
    assert_eq!(value["sent"]["status"], 302);
    assert!(
        value["advice"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|a| a["type"] == "follow-refused"),
        "{value:#}"
    );
}

#[test]
fn a_lost_connection_after_the_write_exits_2_outcome_unknown_and_keeps_the_flow() {
    let w = World::new();
    w.scope_origin();
    let listener = w.origin.try_clone().expect("clone");
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut buf = [0_u8; 1024];
        let _ = stream.read(&mut buf).expect("read");
        // Close with no answer.
    });
    let url = w.url("/x");
    let (exit, value) = w.json(&["requests", "send", "POST", &url, "--body", "a"]);
    server.join().expect("server");
    assert_eq!(exit, 2, "{value:#}");
    assert_eq!(value["error"]["reason"], "outcome-unknown", "{value:#}");
    let flows = w.flows();
    assert_eq!(flows.len(), 1, "{flows:?}");
    assert_eq!(flows[0]["state"], "interrupted", "{flows:?}");
    // bn-32pm: the advice `flows show` gives such a flow, with the command
    // that would send it again (not run: it would send).
    let id = flows[0]["id"].as_u64().expect("id");
    let advice = value["advice"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|a| a["type"] == "outcome-unknown")
        .unwrap_or_else(|| panic!("no outcome-unknown advice: {value:#}"));
    let command = advice["command"].as_str().expect("command");
    assert_eq!(
        command.split(" --project ").next(),
        Some(format!("teapot flows replay {id}").as_str()),
        "{advice:#}"
    );
}
