//! bn-a4rr: `teapot oob status|mint|poll|show|export`, the engine binding of
//! the out-of-band interaction server, through the built binary.
//!
//! Each test starts a real `teapot oob serve` on loopback (its clients made
//! with `oob client add`) and real engines under a pass that lists the
//! server's API port. A target's callback comes from 127.0.0.2. The tests
//! check the whole path (status, mint, a callback, poll twice with no
//! duplicate row, show, and export with a byte-equal digest), a wrong pin,
//! a removed client, two projects that never see each other's
//! interactions (even when they share a client), a pass that does not list
//! the server, and that the client secret is in no output, audit row or log.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use base64::Engine as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use teapot_test_support::pipe::{LineReader, read_all};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::exit_codes::{code, stderr, stdout};
use crate::m6_surface::Surface;
use teapot_test_support::sock::bounded_within;

pub const SURFACE: Surface = Surface {
    bone: "bn-a4rr",
    commands: &[
        "oob.status",
        "oob.mint",
        "oob.poll",
        "oob.show",
        "oob.export",
    ],
    structural_only: &[
        (
            "oob.status",
            "a scratch project runs no engine, so status refuses; oob_binding.rs checks its output against the schema with a real server",
        ),
        (
            "oob.mint",
            "it needs a running engine and an oob server; oob_binding.rs checks its output against the schema",
        ),
        (
            "oob.poll",
            "it needs a running engine and an oob server; oob_binding.rs checks its output against the schema",
        ),
        (
            "oob.show",
            "a scratch project holds no interaction; oob_binding.rs checks its output against the schema after a poll",
        ),
        (
            "oob.export",
            "a scratch project holds no interaction; oob_binding.rs checks its output against the schema after a poll",
        ),
    ],
    example_exits: &[
        // A scratch project runs no engine: status, mint and poll say so
        // (exit 2); it holds no interaction to show or export (exit 1).
        ("teapot oob status", 2),
        ("teapot oob status --json", 2),
        ("teapot oob mint --purpose ssrf", 2),
        ("teapot oob mint --job 3 --point p1:query:url --json", 2),
        ("teapot oob poll", 2),
        (
            "teapot oob poll --label 7q3vxm2kd4hp6rt5wjc2bne4aa --since 2026-12-15T10:00:00Z --json",
            2,
        ),
        ("teapot oob show 01JFZ8K3W4XQ0B6V9T2N5R7M1C", 1),
        ("teapot oob show 01JFZ8K3W4XQ0B6V9T2N5R7M1C --json", 1),
        ("teapot oob export 01JFZ8K3W4XQ0B6V9T2N5R7M1C --json", 1),
        (
            "teapot oob export 01JFZ8K3W4XQ0B6V9T2N5R7M1C --output request.bin",
            1,
        ),
    ],
    shows_captured: &["oob.poll", "oob.show"],
    escape_tested_in: &[
        (
            "oob.poll",
            "oob_binding.rs: the_binding_mints_polls_twice_shows_and_exports_byte_exact",
        ),
        (
            "oob.show",
            "oob_binding.rs: the_binding_mints_polls_twice_shows_and_exports_byte_exact",
        ),
    ],
    no_captured: &[
        (
            "oob.status",
            "the configured server, pin and secret name, addresses, check results, and the server's own health text (escaped); never a byte a target sent",
        ),
        (
            "oob.mint",
            "the label and callback URL the server minted and the purpose and IDs the caller typed",
        ),
        (
            "oob.export",
            "the ID, a path, a length and a SHA-256; the bytes only in base64 or in the file written",
        ),
    ],
    printed_templates: &[
        (
            "teapot oob poll --label {} --json",
            "crates/teapot/tests/cli/oob_binding.rs",
        ),
        (
            "teapot oob show {} --json",
            "crates/teapot/tests/cli/oob_binding.rs",
        ),
        (
            "teapot oob export {} --output request.bin",
            "crates/teapot/tests/cli/oob_binding.rs",
        ),
        (
            "teapot hosts add {}=ADDR",
            "crates/teapot/tests/cli/oob_binding.rs",
        ),
        (
            "teapot sessions create {} --origin {} --secret {}=@FILE",
            "crates/teapot/tests/cli/oob_binding.rs",
        ),
        (
            "teapot sessions set {} --add-origin {}",
            "crates/teapot/tests/cli/oob_binding.rs",
        ),
        (
            "teapot sessions remove {}",
            "crates/teapot/tests/cli/oob_binding.rs",
        ),
    ],
    ..Surface::EMPTY
};

/// Hang guard for one wait.
const GUARD: Duration = Duration::from_secs(30);

/// Runs `teapot` with `HOME`, the XDG directories and the working
/// directory under `root`.
fn teapot_in(root: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
    cmd.env("HOME", root)
        .env("XDG_RUNTIME_DIR", root.join("run"))
        .env("XDG_DATA_HOME", root.join("data"))
        .env("XDG_STATE_HOME", root.join("state"))
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env_remove("XDG_CACHE_HOME")
        .env_remove("TEAPOT_PASS")
        .env_remove("TEAPOT_FORMAT")
        .env_remove("TEAPOT_PLAYPEN")
        .env_remove("TEAPOT_ENFORCED")
        .env_remove("TEAPOT_DETACHED")
        .env("TERM", "xterm")
        .env("NO_COLOR", "1")
        .current_dir(root)
        .stdin(Stdio::null());
    cmd
}

/// A running `teapot oob serve` and its data directory.
struct Server {
    tmp: tempfile::TempDir,
    child: Child,
    http: SocketAddr,
    api: SocketAddr,
    pin: String,
}

impl Server {
    fn start() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data = tmp.path().join("oob").display().to_string();
        let mut child = teapot_in(tmp.path())
            .args(["--json", "oob", "serve", "--data", &data])
            .args(["--http", "127.0.0.1:0", "--api", "127.0.0.1:0"])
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
        Self {
            http: addr("http"),
            api: addr("api"),
            pin: value["pin"].as_str().expect("pin").to_owned(),
            child,
            tmp,
        }
    }

    fn client(&self, args: &[&str]) -> Output {
        let data = self.tmp.path().join("oob").display().to_string();
        teapot_in(self.tmp.path())
            .args(["--json", "oob", "client"])
            .args(args)
            .args(["--data", &data])
            .output()
            .expect("client runs")
    }

    /// `oob client add NAME`: the secret it prints once.
    fn add_client(&self, name: &str) -> String {
        let out = self.client(&["add", name]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        let value: Value = serde_json::from_str(&stdout(&out)).expect("json");
        value["secret"].as_str().expect("secret").to_owned()
    }

    fn origin(&self) -> String {
        format!("https://{}", self.api)
    }

    /// A target's request to the interaction listener, from 127.0.0.2:
    /// the bytes sent.
    fn callback(&self, label: &str, extra: &str) -> Vec<u8> {
        let sent = format!(
            "GET /{label}/fetched?u=1 HTTP/1.1\r\nHost: {}\r\nX-Probe: {extra}\r\nAccept: */*\r\n\r\n",
            self.http
        )
        .into_bytes();
        let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)
            .expect("socket");
        socket
            .bind(&"127.0.0.2:0".parse::<SocketAddr>().expect("addr").into())
            .expect("bind");
        socket.connect(&self.http.into()).expect("connect");
        let target: TcpStream = socket.into();
        let mut target = bounded_within(target, GUARD);
        target.write_all(&sent).expect("send");
        // The fixed answer, read whole; the connection stays open for more
        // requests, so this does not wait for it to close.
        let want = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok";
        let mut reply = Vec::new();
        let mut buf = [0_u8; 256];
        while reply.len() < want.len() {
            let n = target.read(&mut buf).expect("reply");
            assert!(n > 0, "closed early");
            reply.extend_from_slice(&buf[..n]);
        }
        assert_eq!(reply, want, "{}", String::from_utf8_lossy(&reply));
        sent
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// What a project is set up with.
pub struct Setup<'a> {
    /// The pin configured: the server's, or another to test a mismatch.
    pin: &'a str,
    /// The client secret stored in the session secret `oob.client`.
    secret: &'a str,
    /// The ports the pass lists on 127.0.0.1.
    pass_ports: &'a [u16],
    /// `log.level`, when set.
    log: Option<&'a str>,
}

impl<'a> Setup<'a> {
    /// `pin`, `secret` and a pass listing `pass_ports`; no log level.
    pub const fn plain(pin: &'a str, secret: &'a str, pass_ports: &'a [u16]) -> Self {
        Self {
            pin,
            secret,
            pass_ports,
            log: None,
        }
    }
}

/// A project bound to a server, and its running engine.
pub struct Project {
    tmp: tempfile::TempDir,
}

impl Project {
    fn start(server: &Server, setup: &Setup<'_>) -> Self {
        Self::start_at(&server.origin(), setup)
    }

    /// A project bound to the API at `origin` (`https://ADDR:PORT`).
    pub fn start_at(origin: &str, setup: &Setup<'_>) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let run = tmp.path().join("run");
        fs::create_dir_all(&run).expect("run");
        fs::set_permissions(&run, fs::Permissions::from_mode(0o700)).expect("chmod");
        let project = Self { tmp };
        project.ok(&["projects", "init"]);
        let secret_file = project.root().join("oob-client-secret");
        fs::write(&secret_file, setup.secret).expect("secret file");
        fs::set_permissions(&secret_file, fs::Permissions::from_mode(0o600)).expect("chmod");
        let secret_arg = format!("client=@{}", secret_file.display());
        project.ok(&[
            "sessions",
            "create",
            "oob",
            "--origin",
            origin,
            "--secret",
            &secret_arg,
        ]);
        project.ok(&["config", "set", "oob.server", origin]);
        project.ok(&["config", "set", "oob.pin", setup.pin]);
        project.ok(&["config", "set", "oob.client", "oob.client"]);
        if let Some(level) = setup.log {
            project.ok(&["config", "set", "log.level", level]);
        }
        project.write_pass(
            setup.pass_ports,
            OffsetDateTime::now_utc() + time::Duration::days(1),
        );
        let pass = project.pass_path().display().to_string();
        project.ok(&[
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--pass",
            &pass,
        ]);
        project
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    pub fn project(&self) -> PathBuf {
        self.root().join("p")
    }

    fn pass_path(&self) -> PathBuf {
        self.root().join("engagement.pass.toml")
    }

    /// Writes the pass file whole (a rename), as an owner's edit: a running
    /// engine never reads half of it.
    fn write_pass(&self, ports: &[u16], ends: OffsetDateTime) {
        let stamp = |at: OffsetDateTime| {
            at.replace_nanosecond(0)
                .expect("ns")
                .format(&Rfc3339)
                .expect("format")
        };
        let now = OffsetDateTime::now_utc();
        let ports: Vec<String> = ports.iter().map(ToString::to_string).collect();
        let text = format!(
            "format = 1\nid = \"teapot-oob-binding-cli\"\nname = \"teapot oob binding cli tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-a4rr\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"oob-server\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = [{}]\n",
            stamp(now - time::Duration::hours(1)),
            stamp(ends),
            ports.join(", "),
        );
        let tmp = self.pass_path().with_extension("tmp");
        fs::write(&tmp, text).expect("pass");
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).expect("chmod");
        fs::rename(&tmp, self.pass_path()).expect("rename");
    }

    /// The owner ends the running engine's window (an earlier
    /// `valid_until`, which applies without a restart): returns that end
    /// once the engine itself says the window ended. An engine that reads
    /// the edit only after the end says the same, so no clock is raced.
    fn end_window(&self, ports: &[u16]) -> OffsetDateTime {
        // Whole seconds, as the pass file has them, and still to come.
        let ends = OffsetDateTime::now_utc().replace_nanosecond(0).expect("ns")
            + time::Duration::seconds(2);
        self.write_pass(ports, ends);
        let began = std::time::Instant::now();
        loop {
            let (exit, status, _) = self.json(&["proxy", "status"]);
            assert_eq!(exit, 0, "{status:#}");
            let latched = &status["health"]["stop"]["latched"];
            if latched["reason"] == "pass-expired" {
                return ends;
            }
            assert!(latched.is_null(), "another stop: {status:#}");
            assert!(
                began.elapsed() < GUARD,
                "the engine never saw the window end: {status:#}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn run(&self, args: &[&str]) -> Output {
        teapot_in(self.root())
            .args(args)
            .arg("--project")
            .arg(self.project())
            .output()
            .expect("teapot runs")
    }

    fn ok(&self, args: &[&str]) -> Output {
        let out = self.run(args);
        assert_eq!(code(&out), 0, "{args:?}: {}{}", stdout(&out), stderr(&out));
        out
    }

    /// `args --json`, the envelope checked against the command's published
    /// schema: the exit, the result (under its key on 0 and 3) or the error
    /// envelope, and the output.
    pub fn json(&self, args: &[&str]) -> (i32, Value, Output) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        let exit = code(&out);
        let text = if matches!(exit, 0 | 3) {
            stdout(&out)
        } else {
            stderr(&out)
        };
        let last = text
            .lines()
            .rev()
            .find(|l| l.starts_with('{'))
            .unwrap_or("null");
        let value: Value = serde_json::from_str(last).unwrap_or_else(|e| {
            panic!("{args:?}: not JSON ({e}): {}{}", stdout(&out), stderr(&out))
        });
        let infos = teapot_api::commands::all().expect("registry");
        let line = format!("teapot {}", args.join(" "));
        let info = teapot_api::commands::guide::command_of(&infos, &line).expect("a command");
        let schema = if matches!(exit, 0 | 3) {
            info.schema().result.clone()
        } else {
            teapot_api::registry::error_schema()
        };
        let errors = crate::json_schema::check(&schema, &value);
        assert!(errors.is_empty(), "{line}: {errors:#?}\n{value:#}");
        if !matches!(exit, 0 | 3) {
            return (exit, value, out);
        }
        // The result is under its key; the advice is beside it.
        let object = value.as_object().expect("an object");
        let keys: Vec<&String> = object.keys().filter(|k| *k != "advice").collect();
        assert_eq!(keys.len(), 1, "{line}: {value:#}");
        (exit, object[keys[0].as_str()].clone(), out)
    }

    /// The interaction rows the project store holds.
    fn stored(&self) -> Vec<(String, String)> {
        let dir = teapot_store::project::ProjectDir::new(self.project());
        let conn = teapot_store::open::open_read(&dir).expect("open");
        let mut stmt = conn
            .prepare("SELECT id, label FROM oob_interactions ORDER BY id")
            .expect("prepare");
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .expect("query")
            .map(|r| r.expect("row"))
            .collect()
    }

    /// The audit rows of the project, as text.
    fn audit_text(&self) -> String {
        let dir = teapot_store::project::ProjectDir::new(self.project());
        let conn = teapot_store::open::open_read(&dir).expect("open");
        let rows = teapot_store::audit::recent(&conn, 10_000).expect("audit");
        assert!(!rows.is_empty(), "the audit log is empty");
        format!("{rows:?}")
    }

    /// Every file under the state directory (the engine log among them),
    /// as text.
    fn state_text(&self) -> String {
        let mut out = String::new();
        let mut dirs = vec![self.root().join("state")];
        while let Some(dir) = dirs.pop() {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    dirs.push(path);
                } else if let Ok(bytes) = fs::read(&path) {
                    out.push_str(&String::from_utf8_lossy(&bytes));
                }
            }
        }
        out
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
    }
}

fn reason(value: &Value) -> &str {
    value["error"]["reason"].as_str().unwrap_or_default()
}

/// The `mint` of a project: (label, callback URL).
fn mint(project: &Project, purpose: &str) -> (String, String) {
    let (exit, minted, _) = project.json(&["oob", "mint", "--purpose", purpose]);
    assert_eq!(exit, 0, "{minted:#}");
    let label = minted["label"].as_str().expect("label").to_owned();
    let url = minted["callback_http"].as_str().expect("url").to_owned();
    // bn-gg3q: a server with no --domain gives no other callback name, and
    // the reply has no key for one (never an empty string).
    for key in ["callback_host", "callback_https", "callback_dns"] {
        assert!(minted.get(key).is_none(), "{key}: {minted:#}");
    }
    (label, url)
}

/// `oob export ID` writes the exact bytes `sent` (SHA-256 `digest`) to a
/// private file, and carries them in base64 without `--output`.
fn exports_byte_exact(project: &Project, id: &str, sent: &[u8], digest: &str) {
    let file = project.root().join("request.bin");
    let file_arg = file.display().to_string();
    let (exit, exported, _) = project.json(&["oob", "export", id, "--output", &file_arg]);
    assert_eq!(exit, 0, "{exported:#}");
    let written = fs::read(&file).expect("export file");
    assert_eq!(written, sent);
    assert_eq!(teapot_oob::hex(&Sha256::digest(&written)), digest);
    assert_eq!(exported["sha256"].as_str(), Some(digest));
    assert_eq!(
        fs::metadata(&file).expect("meta").permissions().mode() & 0o777,
        0o600
    );
    let (exit, exported, _) = project.json(&["oob", "export", id]);
    assert_eq!(exit, 0, "{exported:#}");
    let raw = base64::engine::general_purpose::STANDARD
        .decode(exported["raw"].as_str().expect("raw"))
        .expect("base64");
    assert_eq!(raw, sent);
}

/// `oob status`: each check passed, the listener among them.
fn status_passes(project: &Project, server: &Server) {
    let (exit, status, _) = project.json(&["oob", "status"]);
    assert_eq!(exit, 0, "{status:#}");
    let checks: Vec<(&str, &str)> = status["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .map(|c| {
            (
                c["check"].as_str().expect("check"),
                c["state"].as_str().expect("state"),
            )
        })
        .collect();
    assert_eq!(
        checks,
        [
            ("config", "ok"),
            ("resolve", "ok"),
            ("connect", "ok"),
            ("pin", "ok"),
            ("credential", "ok"),
            ("listener", "ok"),
            ("delegation", "not-applicable"),
        ],
        "{status:#}"
    );
    assert_eq!(status["server"].as_str(), Some(server.origin().as_str()));
    assert_eq!(status["pin"].as_str(), Some(server.pin.as_str()));
    assert_eq!(status["client"], "oob.client");
}

#[test]
fn the_binding_mints_polls_twice_shows_and_exports_byte_exact() {
    let server = Server::start();
    let secret = server.add_client("verifier");
    let project = Project::start(
        &server,
        &Setup {
            pin: &server.pin,
            secret: &secret,
            pass_ports: &[server.api.port()],
            log: None,
        },
    );

    status_passes(&project, &server);

    // A flow the project does not hold is refused before the server is
    // asked for anything.
    let (exit, value, _) = project.json(&["oob", "mint", "--flow", "99"]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(reason(&value), "no-such-flow", "{value:#}");

    // mint: the label and its callback URL, recorded with what it is for.
    let (exit, minted, _) = project.json(&[
        "oob",
        "mint",
        "--purpose",
        "ssrf",
        "--job",
        "3",
        "--check",
        "ssrf.fetch",
        "--point",
        "p1:query:url",
    ]);
    assert_eq!(exit, 0, "{minted:#}");
    let label = minted["label"].as_str().expect("label").to_owned();
    assert_eq!(
        minted["callback_http"].as_str(),
        Some(format!("http://{}/{label}/", server.http).as_str())
    );
    assert_eq!(minted["purpose"], "ssrf");
    assert_eq!(minted["job"], 3);
    assert_eq!(minted["check"], "ssrf.fetch");
    assert_eq!(minted["point"], "p1:query:url");
    assert!(
        stdout(&project.json(&["oob", "mint", "--purpose", "ssrf"]).2)
            .contains("teapot oob poll --label ")
    );

    // A callback with a terminal escape and a bidi override in a header.
    let sent = server.callback(&label, "\u{1b}]0;owned\u{7}\u{202e}evil");

    // poll: copied once; a second poll writes nothing.
    let (exit, polled, out) = project.json(&["oob", "poll", "--label", &label]);
    assert_eq!(exit, 0, "{polled:#}");
    assert_eq!(polled["copied"], 1, "{polled:#}");
    assert_eq!(polled["foreign"], 0, "{polled:#}");
    let got = &polled["interactions"][0];
    assert_eq!(got["label"].as_str(), Some(label.as_str()));
    assert_eq!(got["new"], true);
    assert!(
        got["source"]
            .as_str()
            .expect("source")
            .starts_with("127.0.0.2:"),
        "{got:#}"
    );
    let digest = teapot_oob::hex(&Sha256::digest(&sent));
    assert_eq!(got["raw_sha256"].as_str(), Some(digest.as_str()));
    assert_eq!(got["raw_len"], sent.len());
    let id = got["id"].as_str().expect("id").to_owned();
    assert!(
        stdout(&out).contains(&format!("teapot oob show {id} --json")),
        "{}",
        stdout(&out)
    );
    let (exit, again, _) = project.json(&["oob", "poll"]);
    assert_eq!(exit, 0, "{again:#}");
    assert_eq!(again["copied"], 0, "{again:#}");
    assert_eq!(again["held"], 1, "{again:#}");
    assert_eq!(again["interactions"][0]["new"], false);
    assert_eq!(project.stored(), [(id.clone(), label)]);

    // Text output of poll and show escapes what the target sent.
    for args in [&["oob", "poll"][..], &["oob", "show", &id][..]] {
        let out = project.ok(args);
        let text = stdout(&out);
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{202e}'),
            "{args:?}: {text:?}"
        );
    }

    // show: the stored record and its label.
    let (exit, shown, out) = project.json(&["oob", "show", &id]);
    assert_eq!(exit, 0, "{shown:#}");
    assert_eq!(
        shown["interaction"]["raw_sha256"].as_str(),
        Some(digest.as_str())
    );
    assert_eq!(shown["label"]["purpose"], "ssrf");
    assert!(
        stdout(&out).contains(&format!("teapot oob export {id} --output request.bin")),
        "{}",
        stdout(&out)
    );

    exports_byte_exact(&project, &id, &sent, &digest);

    // show and export read the store: they work with no engine.
    project.ok(&["proxy", "stop", "--timeout", "10"]);
    let (exit, shown, _) = project.json(&["oob", "show", &id]);
    assert_eq!(exit, 0, "{shown:#}");
}

#[test]
fn a_wrong_pin_refuses_every_command_that_reaches_the_server() {
    let server = Server::start();
    let secret = server.add_client("verifier");
    let other = format!("sha256:{}", "ab".repeat(32));
    assert_ne!(other, server.pin);
    let project = Project::start(
        &server,
        &Setup {
            pin: &other,
            secret: &secret,
            pass_ports: &[server.api.port()],
            log: None,
        },
    );
    let (exit, status, _) = project.json(&["oob", "status"]);
    assert_eq!(exit, 3, "{status:#}");
    let pin = status["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|c| c["check"] == "pin")
        .expect("the pin check");
    assert_eq!(pin["state"], "failed", "{status:#}");
    // The certificate the server showed is named, so the operator can
    // compare it with the one `oob serve` printed.
    assert!(
        pin["detail"]
            .as_str()
            .expect("detail")
            .contains(&server.pin),
        "{status:#}"
    );
    let (exit, value, _) = project.json(&["oob", "mint", "--purpose", "ssrf"]);
    assert_eq!(exit, 2, "{value:#}");
    assert_eq!(reason(&value), "oob-pin-mismatch", "{value:#}");
    // No label was minted, so poll has nothing to ask the server for and
    // sends nothing.
    let (exit, polled, out) = project.json(&["oob", "poll"]);
    assert_eq!(exit, 0, "{polled:#}");
    assert_eq!(polled["listed"], 0, "{polled:#}");
    assert!(stdout(&out).contains("no-labels"), "{}", stdout(&out));
    assert_eq!(project.stored(), []);
}

#[test]
fn a_removed_client_is_refused_with_the_way_back() {
    let server = Server::start();
    let secret = server.add_client("verifier");
    let project = Project::start(
        &server,
        &Setup {
            pin: &server.pin,
            secret: &secret,
            pass_ports: &[server.api.port()],
            log: None,
        },
    );
    let (label, _) = mint(&project, "ssrf");
    server.callback(&label, "one");
    let out = server.client(&["remove", "verifier"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let (exit, value, _) = project.json(&["oob", "poll"]);
    assert_eq!(exit, 2, "{value:#}");
    assert_eq!(reason(&value), "oob-credential-refused", "{value:#}");
    let message = value["error"]["message"].as_str().expect("message");
    assert!(message.contains("teapot oob client add"), "{message}");
    assert!(
        value["error"]["fix"]
            .as_str()
            .expect("fix")
            .starts_with("teapot sessions remove oob"),
        "{value:#}"
    );
    let (exit, status, _) = project.json(&["oob", "status"]);
    assert_eq!(exit, 3, "{status:#}");
    let credential = status["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|c| c["check"] == "credential")
        .expect("the credential check");
    assert_eq!(credential["state"], "failed", "{status:#}");
    assert!(
        credential["fix"]
            .as_str()
            .expect("fix")
            .starts_with("teapot sessions remove oob"),
        "{status:#}"
    );
    assert_eq!(project.stored(), []);
}

#[test]
fn two_projects_never_see_each_others_interactions() {
    let server = Server::start();
    let first_secret = server.add_client("first");
    let second_secret = server.add_client("second");
    let ports = [server.api.port()];
    let first = Project::start(&server, &Setup::plain(&server.pin, &first_secret, &ports));
    let second = Project::start(&server, &Setup::plain(&server.pin, &second_secret, &ports));
    // A third project shares the first one's client: the server gives it
    // the first project's interactions too, and it must keep none of them.
    let shared = Project::start(&server, &Setup::plain(&server.pin, &first_secret, &ports));

    let (first_label, _) = mint(&first, "first");
    let (second_label, _) = mint(&second, "second");
    let (shared_label, _) = mint(&shared, "shared");
    server.callback(&first_label, "for the first");
    server.callback(&second_label, "for the second");
    server.callback(&shared_label, "for the shared");

    let (exit, polled, _) = first.json(&["oob", "poll"]);
    assert_eq!(exit, 0, "{polled:#}");
    let first_rows = first.stored();
    assert_eq!(first_rows.len(), 1, "{first_rows:?}");
    assert_eq!(first_rows[0].1, first_label);
    // The first client's listing holds the shared project's label too.
    assert_eq!(polled["foreign"], 1, "{polled:#}");

    let (exit, polled, _) = second.json(&["oob", "poll"]);
    assert_eq!(exit, 0, "{polled:#}");
    assert_eq!(polled["foreign"], 0, "{polled:#}");
    let second_rows = second.stored();
    assert_eq!(second_rows.len(), 1, "{second_rows:?}");
    assert_eq!(second_rows[0].1, second_label);

    let (exit, polled, out) = shared.json(&["oob", "poll"]);
    assert_eq!(exit, 0, "{polled:#}");
    let shared_rows = shared.stored();
    assert_eq!(shared_rows.len(), 1, "{shared_rows:?}");
    assert_eq!(shared_rows[0].1, shared_label);
    assert_eq!(polled["foreign"], 1, "{polled:#}");
    assert!(
        stdout(&out).contains("oob-shared-client"),
        "{}",
        stdout(&out)
    );

    // Another project's IDs and labels are not this project's.
    let first_id = &first_rows[0].0;
    for project in [&second, &shared] {
        let (exit, value, _) = project.json(&["oob", "show", first_id]);
        assert_eq!(exit, 1, "{value:#}");
        assert_eq!(reason(&value), "no-such-interaction");
        let (exit, value, _) = project.json(&["oob", "export", first_id]);
        assert_eq!(exit, 1, "{value:#}");
        let (exit, value, _) = project.json(&["oob", "poll", "--label", &first_label]);
        assert_eq!(exit, 1, "{value:#}");
        assert_eq!(reason(&value), "oob-unknown-label");
    }
    // The second client cannot ask for the first one's label at all.
    assert_eq!(second.stored().len(), 1);
    assert_eq!(shared.stored().len(), 1);
}

#[test]
fn a_pass_that_does_not_list_the_server_refuses_every_reaching_command() {
    let server = Server::start();
    let secret = server.add_client("verifier");
    // The pass lists another port of 127.0.0.1, not the API's.
    let other = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let project = Project::start(
        &server,
        &Setup {
            pin: &server.pin,
            secret: &secret,
            pass_ports: &[other.local_addr().expect("addr").port()],
            log: None,
        },
    );
    for args in [
        &["oob", "status"][..],
        &["oob", "mint", "--purpose", "ssrf"][..],
        &["oob", "poll"][..],
    ] {
        let (exit, value, _) = project.json(args);
        assert_eq!(exit, 4, "{args:?}: {value:#}");
        assert!(!reason(&value).is_empty(), "{args:?}: {value:#}");
        assert!(
            !reason(&value).starts_with("oob-"),
            "{args:?}: the pass's reason: {value:#}"
        );
    }
}

#[test]
fn the_client_secret_appears_in_no_output_audit_or_log() {
    let server = Server::start();
    let secret = server.add_client("verifier");
    let project = Project::start(
        &server,
        &Setup {
            pin: &server.pin,
            secret: &secret,
            pass_ports: &[server.api.port()],
            log: Some("trace"),
        },
    );
    let mut outputs = Vec::new();
    let mut keep = |out: Output| {
        outputs.push(format!("{}{}", stdout(&out), stderr(&out)));
    };
    for args in [
        &["oob", "status"][..],
        &["oob", "status", "--json"][..],
        &["oob", "mint", "--purpose", "ssrf"][..],
        &["oob", "mint", "--purpose", "ssrf", "--json"][..],
    ] {
        keep(project.run(args));
    }
    let (label, _) = mint(&project, "ssrf");
    server.callback(&label, &format!("echo {}", &secret[..8]));
    let (_, polled, out) = project.json(&["oob", "poll"]);
    keep(out);
    let id = polled["interactions"][0]["id"]
        .as_str()
        .expect("id")
        .to_owned();
    keep(project.run(&["oob", "poll"]));
    keep(project.run(&["oob", "show", &id]));
    keep(project.run(&["oob", "show", &id, "--json"]));
    keep(project.run(&["oob", "export", &id, "--json"]));
    keep(project.run(&["config", "list"]));
    keep(project.run(&["config", "list", "--json"]));
    keep(project.run(&["sessions", "show", "oob", "--json"]));
    // Refusals carry no secret either: a removed client.
    let removed = server.client(&["remove", "verifier"]);
    assert_eq!(code(&removed), 0, "{}", stderr(&removed));
    keep(project.run(&["oob", "status"]));
    keep(project.run(&["oob", "status", "--json"]));
    keep(project.run(&["oob", "poll", "--json"]));
    keep(project.run(&["proxy", "status", "--json"]));
    for (i, text) in outputs.iter().enumerate() {
        assert!(
            !text.contains(&secret),
            "output {i} carries the client secret: {text}"
        );
    }
    assert!(outputs.iter().any(|t| t.contains("oob-credential-refused")));
    let audit = project.audit_text();
    assert!(
        audit.contains("oob.mint"),
        "the audit log records the commands"
    );
    assert!(
        !audit.contains(&secret),
        "the audit log carries the client secret"
    );
    let state = project.state_text();
    assert!(!state.is_empty(), "no engine log was written");
    assert!(!state.contains(&secret), "a log carries the client secret");
    let config = fs::read_to_string(project.project().join(".teapot/config.toml")).expect("config");
    assert!(
        !config.contains(&secret),
        "config.toml carries the client secret"
    );
}

// ---------------------------------------------------------------------------
// A pinned API that is not `teapot oob serve`: it answers what a test says,
// so a server that lies, delays or floods is tried against the binding.
// ---------------------------------------------------------------------------

/// One request the fake API read, and when its head was whole.
#[derive(Debug, Clone)]
struct Seen {
    at: OffsetDateTime,
    method: String,
    target: String,
}

/// What the fake API answers one request with.
struct Canned {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Canned {
    fn json<T: serde::Serialize>(status: u16, value: &T) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: serde_json::to_vec(value).expect("json"),
        }
    }

    /// `raw` as `GET /v1/interactions/ID/raw` answers it.
    fn raw(raw: &[u8]) -> Self {
        Self {
            status: 200,
            headers: vec![(
                teapot_oob::wire::RAW_SHA256_HEADER.into(),
                teapot_oob::hex(&Sha256::digest(raw)),
            )],
            body: raw.to_vec(),
        }
    }
}

type Handler = Arc<dyn Fn(&Seen) -> Canned + Send + Sync>;

/// A TLS API on loopback, pinned by its own fresh certificate, whose
/// answers come from a handler the test can change.
struct FakeApi {
    addr: SocketAddr,
    pin: String,
    seen: Arc<Mutex<Vec<Seen>>>,
    handler: Arc<Mutex<Handler>>,
    stop: Arc<AtomicBool>,
}

impl FakeApi {
    fn start(handler: Handler) -> Self {
        let cert = teapot_oob::cert::ApiCert::generate().expect("cert");
        let config = Arc::new(cert.server_config().expect("config"));
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let api = Self {
            addr: listener.local_addr().expect("addr"),
            pin: cert.pin().to_string(),
            seen: Arc::default(),
            handler: Arc::new(Mutex::new(handler)),
            stop: Arc::default(),
        };
        let (seen, handler, stop) = (
            Arc::clone(&api.seen),
            Arc::clone(&api.handler),
            Arc::clone(&api.stop),
        );
        std::thread::spawn(move || {
            for tcp in listener.incoming() {
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                let Ok(tcp) = tcp else { continue };
                let (config, seen, handler) =
                    (Arc::clone(&config), Arc::clone(&seen), Arc::clone(&handler));
                std::thread::spawn(move || {
                    let _ = Self::serve(tcp, config, &seen, &handler);
                });
            }
        });
        api
    }

    fn serve(
        tcp: TcpStream,
        config: Arc<rustls::ServerConfig>,
        seen: &Mutex<Vec<Seen>>,
        handler: &Mutex<Handler>,
    ) -> std::io::Result<()> {
        let tcp = bounded_within(tcp, GUARD);
        let conn = rustls::ServerConnection::new(config).map_err(std::io::Error::other)?;
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let mut buf = Vec::new();
        let mut chunk = [0_u8; 4096];
        let end = loop {
            if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break end;
            }
            let n = tls.read(&mut chunk)?;
            if n == 0 {
                return Ok(());
            }
            buf.extend_from_slice(&chunk[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..end]).into_owned();
        let mut words = head.split_whitespace();
        let request = Seen {
            at: OffsetDateTime::now_utc(),
            method: words.next().unwrap_or_default().to_owned(),
            target: words.next().unwrap_or_default().to_owned(),
        };
        seen.lock().expect("seen").push(request.clone());
        let answer = {
            let handler = Arc::clone(&handler.lock().expect("handler"));
            handler(&request)
        };
        let mut out = format!("HTTP/1.1 {} X\r\n", answer.status).into_bytes();
        for (name, value) in &answer.headers {
            out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        out.extend_from_slice(
            format!(
                "Content-Length: {}\r\nConnection: close\r\n\r\n",
                answer.body.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(&answer.body);
        tls.write_all(&out)?;
        tls.conn.send_close_notify();
        tls.flush()?;
        Ok(())
    }

    fn origin(&self) -> String {
        format!("https://{}", self.addr)
    }

    /// From now on the API answers with `handler`.
    fn set(&self, handler: Handler) {
        *self.handler.lock().expect("handler") = handler;
    }

    /// Every request read so far.
    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().expect("seen").clone()
    }

    /// The `GET /v1/interactions/ID/raw` requests read so far.
    fn raw_fetches(&self) -> usize {
        self.seen()
            .iter()
            .filter(|s| s.target.ends_with("/raw"))
            .count()
    }

    /// A project bound to this API.
    fn project(&self) -> Project {
        Project::start_at(
            &self.origin(),
            &Setup {
                pin: &self.pin,
                secret: FAKE_SECRET,
                pass_ports: &[self.addr.port()],
                log: None,
            },
        )
    }
}

impl Drop for FakeApi {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
    }
}

/// A client secret the fake API takes without looking.
const FAKE_SECRET: &str = "fake-client-secret-0123456789abcdefghijklmnop";

/// The fake API's answer to a mint: a fresh label.
fn minted() -> Canned {
    let label = teapot_oob::label::Label::random()
        .expect("random")
        .to_string();
    Canned::json(
        201,
        &teapot_oob::wire::Minted {
            urls: teapot_oob::wire::CallbackUrls {
                http: format!("http://127.0.0.1:9/{label}/"),
                host: None,
                https: None,
                dns: None,
            },
            label,
            purpose: Some("ssrf".into()),
            created_at: OffsetDateTime::now_utc().format(&Rfc3339).expect("time"),
            client_address: None,
            received_at: None,
            answered_at: None,
        },
    )
}

/// A listed interaction `id` under `label` whose raw bytes are `raw`.
fn listed(id: &str, label: &str, raw: &[u8]) -> teapot_oob::wire::Interaction {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(raw.len(), |p| p + 4);
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    teapot_oob::wire::Interaction {
        id: id.to_owned(),
        label: label.to_owned(),
        received_at: OffsetDateTime::now_utc().format(&Rfc3339).expect("time"),
        protocol: "http".into(),
        source: "127.0.0.2:40000".into(),
        local: "127.0.0.1:80".into(),
        method: "GET".into(),
        target: format!("/{label}/x"),
        host: Some("oob.test".into()),
        head: b64(&raw[..split]),
        head_truncated: false,
        body: b64(&raw[split..]),
        body_truncated: false,
        raw_len: raw.len() as u64,
        raw_sha256: teapot_oob::hex(&Sha256::digest(raw)),
        sni: None,
        dns: None,
        note: None,
        no_request: false,
        request_unmatched: false,
        source_verified: Some(true),
        cut: Vec::new(),
    }
}

/// A fresh interaction id.
fn fresh_id() -> String {
    let millis = u64::try_from(OffsetDateTime::now_utc().unix_timestamp()).expect("time") * 1000;
    teapot_oob::ulid::Ulid::new(millis)
        .expect("random")
        .to_string()
}

/// A callback's raw bytes: a short head, then `body` bytes of `x`.
fn raw_request(label: &str, body: usize) -> Vec<u8> {
    let mut raw =
        format!("POST /{label}/x HTTP/1.1\r\nHost: oob.test\r\nContent-Length: {body}\r\n\r\n")
            .into_bytes();
    raw.resize(raw.len() + body, b'x');
    raw
}

/// A handler that mints, lists `page` for every list request and answers
/// each raw request from `raws` (by id).
fn handler(page: Vec<teapot_oob::wire::Interaction>, raws: Vec<(String, Vec<u8>)>) -> Handler {
    Arc::new(move |seen: &Seen| {
        if seen.method == "POST" && seen.target == teapot_oob::wire::LABELS {
            return minted();
        }
        if let Some(id) = seen
            .target
            .strip_prefix(&format!("{}/", teapot_oob::wire::INTERACTIONS))
            .and_then(|t| t.strip_suffix("/raw"))
        {
            return raws.iter().find(|(i, _)| i == id).map_or_else(
                || Canned::json(404, &Value::Null),
                |(_, raw)| Canned::raw(raw),
            );
        }
        Canned::json(
            200,
            &teapot_oob::wire::Page {
                interactions: page.clone(),
                next_after: None,
            },
        )
    })
}

/// A handler that only mints.
fn mint_only() -> Handler {
    handler(Vec::new(), Vec::new())
}

/// The rows the project holds: (id, label, SHA-256 of raw).
fn stored_digests(project: &Project) -> Vec<(String, String, String)> {
    let dir = teapot_store::project::ProjectDir::new(project.project());
    let conn = teapot_store::open::open_read(&dir).expect("open");
    let mut stmt = conn
        .prepare("SELECT id, label, raw_sha256 FROM oob_interactions ORDER BY id")
        .expect("prepare");
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect()
}

/// bn-341az: the order comes from events, never from how long the setup
/// takes: the API has read the list request, then the window ends and the
/// engine says so, then the list is answered.
#[test]
fn a_window_that_ends_between_the_list_and_the_raw_fetch_refuses_the_fetch() {
    let api = FakeApi::start(mint_only());
    let project = api.project();
    let (label, _) = mint(&project, "ssrf");
    let id = fresh_id();
    let raw = raw_request(&label, 10);
    let inner = handler(vec![listed(&id, &label, &raw)], vec![(id, raw)]);
    let (list_read, at_the_list) = mpsc::channel();
    let (answer_it, may_answer) = mpsc::channel::<()>();
    let may_answer = Mutex::new(may_answer);
    api.set(Arc::new(move |seen: &Seen| {
        if !seen.target.ends_with("/raw") {
            let _ = list_read.send(());
            // An error is a test that failed already: answer, so it ends.
            let _ = may_answer.lock().expect("may answer").recv_timeout(GUARD);
        }
        inner(seen)
    }));
    let (ends, (exit, value, _)) = std::thread::scope(|scope| {
        // Owned here: a failure below drops it and frees the API's answer.
        let answer_it = answer_it;
        let poll = scope.spawn(|| project.json(&["oob", "poll"]));
        at_the_list.recv_timeout(GUARD).expect("the list request");
        let ends = project.end_window(&[api.addr.port()]);
        answer_it.send(()).expect("the API waits to answer");
        (ends, poll.join().expect("the poll"))
    });
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(reason(&value), "expired", "{value:#}");
    let seen = api.seen();
    assert!(
        seen.iter().all(|s| s.at < ends),
        "a request reached the API after the window ended: {seen:#?}"
    );
    // The mint and the one list; no raw fetch.
    assert_eq!(seen.len(), 2, "{seen:#?}");
    assert_eq!(api.raw_fetches(), 0, "{seen:#?}");
    assert_eq!(project.stored(), Vec::<(String, String)>::new());
}

/// A project that minted two labels on the fake API and copied one
/// interaction under the first: (project, labels, id, raw bytes).
fn holding_one(api: &FakeApi) -> (Project, [String; 2], String, Vec<u8>) {
    let project = api.project();
    let first = mint(&project, "ssrf").0;
    let second = mint(&project, "ssrf").0;
    let id = fresh_id();
    let raw = raw_request(&first, 10);
    api.set(handler(
        vec![listed(&id, &first, &raw)],
        vec![(id.clone(), raw.clone())],
    ));
    let (exit, polled, _) = project.json(&["oob", "poll"]);
    assert_eq!(exit, 0, "{polled:#}");
    assert_eq!(polled["copied"], 1, "{polled:#}");
    (project, [first, second], id, raw)
}

/// A poll with `args` sees the held interaction changed: exit 3, counted,
/// fetched never, the stored row as it was.
fn polls_changed(
    api: &FakeApi,
    project: &Project,
    args: &[&str],
    id: &str,
    held: &[(String, String, String)],
) {
    let fetches = api.raw_fetches();
    let (exit, polled, out) = project.json(args);
    assert_eq!(exit, 3, "{args:?}: {polled:#}");
    assert_eq!(polled["changed"], 1, "{args:?}: {polled:#}");
    assert_eq!(polled["held"], 0, "{args:?}: {polled:#}");
    assert_eq!(polled["copied"], 0, "{args:?}: {polled:#}");
    assert_eq!(polled["changed_ids"][0].as_str(), Some(id), "{polled:#}");
    assert!(
        stdout(&out).contains("oob-interaction-changed"),
        "{args:?}: {}",
        stdout(&out)
    );
    assert_eq!(
        api.raw_fetches(),
        fetches,
        "{args:?}: a changed row was fetched"
    );
    assert_eq!(
        stored_digests(project),
        held,
        "{args:?}: the stored row changed"
    );
}

/// Stores `count` interactions of `label`, all older than any callback here, and first
/// the label itself when it is of another `server`.
fn store_old(project: &Project, label: &str, server: Option<&str>, count: usize) {
    use teapot_store::oob;

    let dir = teapot_store::project::ProjectDir::new(project.project());
    let conn = teapot_store::annotate::Connection::open(dir.db_path()).expect("open");
    conn.busy_timeout(GUARD).expect("busy");
    // A writer from the start: a read that becomes one does not wait for the engine.
    let immediate = rusqlite::TransactionBehavior::Immediate;
    let tx = rusqlite::Transaction::new_unchecked(&conn, immediate).expect("transaction");
    if let Some(server) = server {
        let known = "SELECT label FROM oob_labels LIMIT 1";
        let known: String = tx.query_row(known, [], |r| r.get(0)).expect("a label");
        let mut row = oob::label(&tx, &known).expect("read").expect("there");
        label.clone_into(&mut row.label);
        server.clone_into(&mut row.server);
        oob::insert_label(&tx, &row).expect("label");
    }
    let held = "SELECT id FROM oob_interactions LIMIT 1";
    let held: String = tx.query_row(held, [], |r| r.get(0)).expect("one");
    let mut row = oob::interaction(&tx, &held).expect("read").expect("there");
    label.clone_into(&mut row.label);
    for n in 0..count {
        row.id = teapot_oob::ulid::Ulid::new(1).expect("random").to_string();
        row.received_ns = i64::try_from(n).expect("small");
        assert!(oob::insert_interaction(&tx, &row).expect("insert"));
    }
    tx.commit().expect("commit");
}

/// bn-2hja8: 1000 old interactions of another server hid this one's. The limit is for
/// this server's own, and what it cuts is said.
#[test]
fn a_poll_lists_this_servers_interactions_whatever_else_the_project_holds() {
    let api = FakeApi::start(mint_only());
    let (project, [first, _], id, raw) = holding_one(&api);
    let elsewhere = "zyxwvutsrqponmlkjihgfedcba";
    store_old(&project, elsewhere, Some("https://127.0.0.1:1"), 1000);

    let (exit, polled, out) = project.json(&["oob", "poll"]);
    assert_eq!(exit, 0, "{polled:#}");
    assert_eq!(polled["matched"], 1, "{polled:#}");
    assert_eq!(polled["interactions"][0]["id"].as_str(), Some(&*id));
    assert!(!stdout(&out).contains("oob-listed-cut"), "{}", stdout(&out));
    assert!(!stdout(&out).contains(elsewhere), "{}", stdout(&out));

    // The same number of its own, and one that this poll copies: older ones are listed
    // first, so the new one is not, and the reply says so.
    store_old(&project, &first, None, 1000);
    let new = fresh_id();
    let page = [&id, &new].map(|id| listed(id, &first, &raw)).to_vec();
    api.set(handler(page, vec![(new, raw)]));
    let (exit, polled, out) = project.json(&["oob", "poll"]);
    assert_eq!(exit, 0, "{polled:#}");
    assert_eq!(
        (&polled["matched"], &polled["copied"]),
        (&json!(1002), &json!(1))
    );
    assert_eq!(polled["interactions"].as_array().map(Vec::len), Some(1000));
    let cut =
        "1002 interactions match; the oldest 1000 are listed, without 1 that this poll copied";
    assert!(stdout(&out).contains(cut), "{}", stdout(&out));
}

/// bn-gg3q, review th-1nz0xr: a server from before `source_verified` (its
/// listing has no such field) is unknown, not a claim: the project keeps
/// it as unknown, JSON says null, and text says `unknown`.
#[test]
fn a_listing_without_source_verified_reads_as_unknown() {
    let api = FakeApi::start(mint_only());
    let project = api.project();
    let (label, _) = mint(&project, "ssrf");
    let id = fresh_id();
    let raw = raw_request(&label, 4);
    let mut old = listed(&id, &label, &raw);
    old.source_verified = None;
    // The page as an older server sends it: no `source_verified` key.
    let page = serde_json::to_value(teapot_oob::wire::Page {
        interactions: vec![old.clone()],
        next_after: None,
    })
    .expect("json");
    assert!(
        page["interactions"][0].get("source_verified").is_none(),
        "{page:#}"
    );
    api.set(handler(vec![old], vec![(id.clone(), raw)]));
    let (exit, polled, _) = project.json(&["oob", "poll"]);
    assert_eq!(exit, 0, "{polled:#}");
    assert!(
        polled["interactions"][0]["source_verified"].is_null(),
        "{polled:#}"
    );
    let (exit, shown, _) = project.json(&["oob", "show", &id]);
    assert_eq!(exit, 0, "{shown:#}");
    assert!(
        shown["interaction"]["source_verified"].is_null(),
        "{shown:#}"
    );
    for args in [
        &["oob", "show", id.as_str()][..],
        &["oob", "poll", "--label", label.as_str()],
    ] {
        let out = project.run(args);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        assert!(
            stdout(&out).contains("unknown"),
            "{args:?}: {}",
            stdout(&out)
        );
    }
}
#[test]
fn a_held_id_listed_with_another_digest_is_changed_evidence() {
    let api = FakeApi::start(mint_only());
    let (project, [first, _], id, _) = holding_one(&api);
    let held = stored_digests(&project);
    // The same id and label, other bytes.
    let other = raw_request(&first, 11);
    api.set(handler(
        vec![listed(&id, &first, &other)],
        vec![(id.clone(), other)],
    ));
    polls_changed(&api, &project, &["oob", "poll"], &id, &held);
    polls_changed(
        &api,
        &project,
        &["oob", "poll", "--label", &first],
        &id,
        &held,
    );
}

#[test]
fn a_held_id_listed_under_another_owned_label_is_changed_evidence() {
    let api = FakeApi::start(mint_only());
    let (project, [_, second], id, raw) = holding_one(&api);
    let held = stored_digests(&project);
    // The same id and bytes, under the project's other label.
    api.set(handler(
        vec![listed(&id, &second, &raw)],
        vec![(id.clone(), raw)],
    ));
    polls_changed(&api, &project, &["oob", "poll"], &id, &held);
    polls_changed(
        &api,
        &project,
        &["oob", "poll", "--label", &second],
        &id,
        &held,
    );
}

#[test]
fn a_page_longer_than_asked_is_refused_before_any_fetch() {
    let api = FakeApi::start(mint_only());
    let project = api.project();
    let (label, _) = mint(&project, "ssrf");
    let raw = raw_request(&label, 4);
    let page: Vec<_> = (0..=100)
        .map(|_| listed(&fresh_id(), &label, &raw))
        .collect();
    let raws = page.iter().map(|l| (l.id.clone(), raw.clone())).collect();
    api.set(handler(page, raws));
    let (exit, value, _) = project.json(&["oob", "poll"]);
    assert_eq!(exit, 2, "{value:#}");
    assert_eq!(reason(&value), "oob-page-too-long", "{value:#}");
    assert_eq!(api.raw_fetches(), 0);
    assert_eq!(project.stored(), Vec::<(String, String)>::new());
}

#[test]
fn an_advertised_raw_length_past_the_wire_limit_is_refused_before_the_fetch() {
    let api = FakeApi::start(mint_only());
    let project = api.project();
    let (label, _) = mint(&project, "ssrf");
    let id = fresh_id();
    let raw = raw_request(&label, 4);
    let mut entry = listed(&id, &label, &raw);
    entry.raw_len = teapot_oob::wire::MAX_RAW as u64 + 1;
    api.set(handler(vec![entry], vec![(id, raw)]));
    let (exit, value, _) = project.json(&["oob", "poll"]);
    assert_eq!(exit, 2, "{value:#}");
    assert_eq!(reason(&value), "oob-interaction-too-large", "{value:#}");
    assert_eq!(api.raw_fetches(), 0);
    assert_eq!(project.stored(), Vec::<(String, String)>::new());
}

#[test]
fn a_raw_answer_longer_than_advertised_is_refused_unread() {
    let api = FakeApi::start(mint_only());
    let project = api.project();
    let (label, _) = mint(&project, "ssrf");
    let id = fresh_id();
    let raw = raw_request(&label, 4);
    // Listed for `raw`; answered with a byte more (its digest matching
    // what is sent, so only the length can refuse it).
    let mut longer = raw.clone();
    longer.push(b'x');
    api.set(handler(vec![listed(&id, &label, &raw)], vec![(id, longer)]));
    let (exit, value, _) = project.json(&["oob", "poll"]);
    assert_eq!(exit, 2, "{value:#}");
    assert_eq!(reason(&value), "oob-answer-too-large", "{value:#}");
    assert_eq!(api.raw_fetches(), 1);
    assert_eq!(project.stored(), Vec::<(String, String)>::new());
}

/// A canned answer, made fresh for each request.
type ErrorAnswer = fn() -> Canned;

/// The server's error answer: its status and its one JSON body.
fn error_answer(status: u16, code: &str, message: &str) -> Canned {
    let mut answer = Canned::json(
        status,
        &teapot_oob::wire::Error {
            error: code.to_owned(),
            message: message.to_owned(),
        },
    );
    if status == 401 {
        answer
            .headers
            .push(("WWW-Authenticate".into(), "Bearer".into()));
    }
    answer
}

#[test]
fn an_error_answer_to_a_raw_fetch_is_mapped_whatever_the_listed_length() {
    let api = FakeApi::start(mint_only());
    let project = api.project();
    let (label, _) = mint(&project, "ssrf");
    // Listed with one raw byte: every error body below is longer.
    let id = fresh_id();
    let raw = b"x".to_vec();
    let page = vec![listed(&id, &label, &raw)];
    let fetch_answers = |answer: fn() -> Canned| {
        let inner = handler(page.clone(), Vec::new());
        Arc::new(move |seen: &Seen| {
            if seen.target.ends_with("/raw") {
                answer()
            } else {
                inner(seen)
            }
        }) as Handler
    };
    let cases: [(ErrorAnswer, &str, &str); 3] = [
        // The client was removed between the list and the fetch.
        (
            || error_answer(401, "unauthorized", "a valid client secret is required"),
            "oob-credential-refused",
            "teapot sessions remove oob",
        ),
        (
            || error_answer(404, "not-found", "no such resource"),
            "oob-api-error",
            "404 (not-found)",
        ),
        (
            || error_answer(500, "internal", "the server could not complete the request"),
            "oob-api-error",
            "500 (internal)",
        ),
    ];
    for (n, (answer, want, says)) in cases.into_iter().enumerate() {
        assert!(answer().body.len() > raw.len());
        api.set(fetch_answers(answer));
        let (exit, value, _) = project.json(&["oob", "poll"]);
        assert_eq!(exit, 2, "{want}: {value:#}");
        assert_eq!(reason(&value), want, "{value:#}");
        let text = format!("{}", value["error"]);
        assert!(text.contains(says), "{want}: {value:#}");
        assert_eq!(api.raw_fetches(), n + 1);
        assert_eq!(project.stored(), Vec::<(String, String)>::new());
    }
    // A 200 one byte past the listed length is still refused.
    let mut longer = raw;
    longer.push(b'x');
    api.set(handler(page, vec![(id, longer)]));
    let (exit, value, _) = project.json(&["oob", "poll"]);
    assert_eq!(exit, 2, "{value:#}");
    assert_eq!(reason(&value), "oob-answer-too-large", "{value:#}");
    assert_eq!(project.stored(), Vec::<(String, String)>::new());
}

#[test]
fn a_page_past_the_byte_budget_is_written_as_it_is_fetched() {
    use teapot_engine::commands::oob::POLL_BATCH_BYTES;
    let api = FakeApi::start(mint_only());
    let project = api.project();
    let (label, _) = mint(&project, "ssrf");
    // A full page whose raw bytes sum past the budget.
    let raw = raw_request(&label, 60 * 1024);
    let page: Vec<_> = (0..100)
        .map(|_| listed(&fresh_id(), &label, &raw))
        .collect();
    assert!(raw.len() * page.len() > POLL_BATCH_BYTES);
    // A row holds its raw bytes and its head and body split from them.
    let per_batch = POLL_BATCH_BYTES.div_ceil(2 * raw.len());
    let path = project.project();
    // At each raw fetch: how many were fetched before it, and how many
    // rows the store held.
    let counts: Arc<Mutex<Vec<(usize, usize)>>> = Arc::default();
    let inner = handler(
        page.clone(),
        page.iter().map(|l| (l.id.clone(), raw.clone())).collect(),
    );
    let fetched = Arc::new(AtomicUsize::new(0));
    {
        let counts = Arc::clone(&counts);
        api.set(Arc::new(move |seen: &Seen| {
            if seen.target.ends_with("/raw") {
                let dir = teapot_store::project::ProjectDir::new(path.clone());
                let conn = teapot_store::open::open_read(&dir).expect("open");
                let rows: i64 = conn
                    .query_row("SELECT count(*) FROM oob_interactions", [], |r| r.get(0))
                    .expect("count");
                let before = fetched.fetch_add(1, Ordering::SeqCst);
                counts
                    .lock()
                    .expect("counts")
                    .push((before, usize::try_from(rows).expect("rows")));
            }
            inner(seen)
        }));
    }
    let (exit, polled, _) = project.json(&["oob", "poll"]);
    assert_eq!(exit, 0, "{polled:#}");
    assert_eq!(polled["copied"], 100, "{polled:#}");
    let counts = counts.lock().expect("counts").clone();
    assert_eq!(counts.len(), 100);
    // Fetched and not yet written: never more than one batch.
    for &(before, rows) in &counts {
        assert!(
            before - rows <= per_batch,
            "{before} fetched and {rows} written: more than {per_batch} rows held ({counts:?})"
        );
    }
    assert!(
        counts.iter().any(|&(_, rows)| rows > 0),
        "nothing was written before the page ended"
    );
    assert_eq!(project.stored().len(), 100);
}

#[test]
fn a_callback_past_the_capture_limits_is_polled_whole() {
    let server = Server::start();
    let secret = server.add_client("verifier");
    let project = Project::start(
        &server,
        &Setup::plain(&server.pin, &secret, &[server.api.port()]),
    );
    let (label, _) = mint(&project, "ssrf");
    // One request with a head past the head limit, one with a body past
    // the body limit: the server cuts each and keeps what it read.
    let long_head = format!(
        "GET /{label}/head HTTP/1.1\r\nHost: oob.test\r\nX-Pad: {}\r\n\r\n",
        "a".repeat(teapot_oob::wire::MAX_HEAD + 1024)
    );
    let long_body = raw_request(&label, teapot_oob::wire::MAX_BODY + 4096);
    for sent in [long_head.as_bytes(), &long_body[..]] {
        let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)
            .expect("socket");
        socket
            .bind(&"127.0.0.2:0".parse::<SocketAddr>().expect("addr").into())
            .expect("bind");
        socket.connect(&server.http.into()).expect("connect");
        let target: TcpStream = socket.into();
        let mut target = bounded_within(target, GUARD);
        // The server may stop reading at its limit and close.
        let _ = target.write_all(sent);
        let _ = target.shutdown(std::net::Shutdown::Write);
        let mut sink = Vec::new();
        let _ = target.read_to_end(&mut sink);
    }
    let deadline = std::time::Instant::now() + GUARD;
    loop {
        let (exit, polled, _) = project.json(&["oob", "poll"]);
        assert_eq!(exit, 0, "{polled:#}");
        if polled["interactions"].as_array().map_or(0, Vec::len) == 2 {
            for got in polled["interactions"].as_array().expect("interactions") {
                let raw_len = got["raw_len"].as_u64().expect("raw_len");
                assert!(raw_len <= teapot_oob::wire::MAX_RAW as u64, "{got:#}");
            }
            break; // skip-guard: a wait that ends after its checks
        }
        assert!(std::time::Instant::now() < deadline, "{polled:#}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

// ---------------------------------------------------------------------------
// The delegation check in `oob status` (bn-bze7's Health.dns): a real server
// started in this process with an injected resolver, so nothing leaves
// this machine.
// ---------------------------------------------------------------------------

/// What the injected resolver answers for the domain's NS records.
#[derive(Clone, Copy)]
enum Delegated {
    /// `--ns` exactly, each resolving to `--public-ip`.
    Yes,
    /// Another name server.
    Elsewhere,
    /// No answer.
    Dead,
}

impl teapot_oob::delegation::Resolve for Delegated {
    fn ns(
        &self,
        _: &teapot_oob::dns::Name,
        _: std::time::Instant,
    ) -> teapot_oob::delegation::Lookup<Vec<teapot_oob::dns::Name>> {
        use teapot_oob::delegation::Lookup;
        let host = |n: &str| teapot_oob::dns::Name::host(n).expect("name");
        match self {
            Self::Yes => Lookup::Found(vec![host("ns1.oob.test")]),
            Self::Elsewhere => Lookup::Found(vec![host("ns1.registrar.example")]),
            Self::Dead => Lookup::Failed("no resolver answered".into()),
        }
    }

    fn addrs(
        &self,
        _: &teapot_oob::dns::Name,
        _: std::time::Instant,
    ) -> teapot_oob::delegation::Lookup<Vec<std::net::IpAddr>> {
        teapot_oob::delegation::Lookup::Found(vec!["127.0.0.1".parse().expect("ip")])
    }
}

/// A `teapot oob serve --domain oob.test` in this process, with a DNS
/// listener on loopback when `resolver` is given (its delegation check
/// asks that resolver), and one client.
struct DomainServer {
    _dir: tempfile::TempDir,
    server: teapot_oob::server::Server,
    secret: String,
}

impl DomainServer {
    fn start(resolver: Option<Delegated>) -> Self {
        use teapot_oob::server::{self, Config, DomainConfig, Limits};
        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("oob");
        let secret = teapot_oob::store::Store::open(&data, true)
            .expect("store")
            .add_client("verifier", OffsetDateTime::now_utc())
            .expect("client");
        // --ns and --public-ip need --dns.
        let domain = match resolver {
            Some(_) => DomainConfig {
                dns: Some("127.0.0.1:0".parse().expect("addr")),
                ns: vec!["ns1.oob.test".to_owned()],
                public_ip: vec!["127.0.0.1".parse().expect("ip")],
                ..DomainConfig::new("oob.test")
            },
            None => DomainConfig::new("oob.test"),
        };
        let config = Config {
            data,
            http: "127.0.0.1:0".parse().expect("addr"),
            api: "127.0.0.1:0".parse().expect("addr"),
            public_http: None,
            limits: Limits::default(),
        };
        let resolver: Arc<dyn teapot_oob::delegation::Resolve> =
            Arc::new(resolver.unwrap_or(Delegated::Dead));
        let server = server::start_with(&config, Some(&domain), resolver).expect("start");
        Self {
            _dir: dir,
            server,
            secret: secret.expose_secret().to_owned(),
        }
    }

    /// A project bound to this server, and its `delegation` check.
    fn delegation(&self) -> (Project, i32, Value, Output) {
        let pin = self.server.pin().to_string();
        let project = Project::start_at(
            &format!("https://{}", self.server.api()),
            &Setup::plain(&pin, &self.secret, &[self.server.api().port()]),
        );
        let (exit, status, out) = project.json(&["oob", "status"]);
        let checks = status["checks"].as_array().expect("checks");
        let names: Vec<&str> = checks
            .iter()
            .map(|c| c["check"].as_str().expect("check"))
            .collect();
        assert_eq!(
            names,
            [
                "config",
                "resolve",
                "connect",
                "pin",
                "credential",
                "listener",
                "delegation"
            ],
            "{status:#}"
        );
        let delegation = checks[6].clone();
        (project, exit, delegation, out)
    }
}

#[test]
fn status_shows_the_servers_delegation_check() {
    // Delegated: ok, with the NS names.
    let (_p, exit, check, _) = DomainServer::start(Some(Delegated::Yes)).delegation();
    assert_eq!(exit, 0, "{check:#}");
    assert_eq!(check["state"], "ok", "{check:#}");
    let detail = check["detail"].as_str().expect("detail");
    assert!(
        detail.contains("oob.test is delegated") && detail.contains("ns1.oob.test"),
        "{detail}"
    );

    // Another name server: a warning that names what was found and the
    // server's fix; HTTP callbacks still work, so it is not a failure.
    let (_p, exit, check, out) = DomainServer::start(Some(Delegated::Elsewhere)).delegation();
    assert_eq!(exit, 0, "{check:#}");
    assert_eq!(check["state"], "warn", "{check:#}");
    let detail = check["detail"].as_str().expect("detail");
    assert!(detail.contains("not delegated"), "{detail}");
    assert!(detail.contains("ns1.registrar.example"), "{detail}");
    assert!(
        detail.contains("the server's fix: ") && detail.contains("ns1.oob.test"),
        "{detail}"
    );
    assert!(
        stdout(&out).contains("oob-not-delegated"),
        "{}",
        stdout(&out)
    );

    // No answer from the resolver: unresolvable, with the server's fix.
    let (_p, exit, check, out) = DomainServer::start(Some(Delegated::Dead)).delegation();
    assert_eq!(exit, 0, "{check:#}");
    assert_eq!(check["state"], "warn", "{check:#}");
    let detail = check["detail"].as_str().expect("detail");
    assert!(
        detail.contains("could not resolve") && detail.contains("the server's fix: "),
        "{detail}"
    );
    assert!(
        stdout(&out).contains("oob-delegation-unresolvable"),
        "{}",
        stdout(&out)
    );

    // --domain without --dns: no delegation to check, and not a failure.
    let (_p, exit, check, out) = DomainServer::start(None).delegation();
    assert_eq!(exit, 0, "{check:#}");
    assert_eq!(check["state"], "not-applicable", "{check:#}");
    assert!(
        check["detail"]
            .as_str()
            .is_some_and(|d| d.contains("no DNS listener")),
        "{check:#}"
    );
    // No delegation advice.
    assert!(
        !stdout(&out).contains("oob-not-delegated") && !stdout(&out).contains("oob-delegation-"),
        "{}",
        stdout(&out)
    );
}
