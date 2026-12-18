//! The M5 budget and containment suite. Owner: bn-1rt2 (M5,
//! notes/m5-layout.md); plan 7.2 (a refusal costs nothing), 9.5 (the gate,
//! the ceilings, the window, the stop; the foreign-Host checks skipped on a
//! destination the pass restricts to names), 12 (active scanning hits the
//! wrong target), 14 (pass-gate tests asserted at byte-counting peers);
//! notes/m5-plan-fixes.md question 1 (no state-changing probe without the
//! flag) and question 2 (passive never sends).
//!
//! For each command that sends (`scan start`, `fuzz start`, `flows race`,
//! `flows minimise`, `findings repro --verify`) and for the two that must
//! never send (a passive check, a lead rule), at peers that count:
//!
//! - an out-of-scope host receives nothing;
//! - an address the pass does not list receives nothing (not a connection);
//! - a destination the pass restricts to names receives no foreign `Host`;
//! - `--max-requests` and the pass's ceiling hold exactly, at the peer;
//! - a refused request costs no unit and no budget;
//! - `teapot stop`, `fuzz stop` and a revoked pass leave no new bytes;
//! - a state-changing target receives nothing without its documented flag;
//! - `--dry-run` (and `findings repro` without `--verify`) sends nothing.
//!
//! The last test is the list test: every command the registry marks
//! `.sends()` has a row in [`COVERAGE`] naming the test of this suite (or of
//! the suite that owns its sends) that holds it, and the row's function must
//! exist, so a new sending command without a case fails here.
//!
//! Each test runs a real engine (`engine::run`) with a private XDG tree,
//! the testbed on loopback as the peer that counts (its own recorder, never
//! teapot's numbers), a second loopback listener at `127.0.0.2` that stands
//! for an address the pass does not list (it must be handed no connection),
//! and the commands through the control socket as the CLI sends them. Flows
//! are imported from a HAR, so recording them sends nothing. The only waits
//! are on conditions, each under a hang guard.

use std::fmt::Write as _;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::registry::{ClientKind, CollectItems, CommandError, Confirmation, Envelope};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_store::open::open_read;
use teapot_store::project::ProjectDir;
use teapot_test_support::pair;
use teapot_test_support::sock::bounded_within;
use teapot_testbed::server::{StartError, Testbed};

/// A hang guard for every wait in this file, not a performance bound.
const GUARD: Duration = Duration::from_secs(90);

/// The name a pass may restrict the testbed's address to (pinned to
/// `127.0.0.1` in the project's `[hosts]`).
const APP: &str = "app.example.test";
/// A name the pass does not list; pinned to the foreign listener.
const FOREIGN_NAME: &str = "tpt-foreign-5521.example.invalid";
/// A page of the testbed with a query point and an HTML answer.
const PAGE: &str = "/app/vuln/xss/html?page=1";
const PASS_ID: &str = "m5-containment-lab";
const GUARD_HOME_VAR: &str = "TEAPOT_HALLPASS_GUARD_HOME";

/// The scan's lab checks: one sends 300 payloads, one reports a finding with
/// a `verify` condition (so a reproduction exists to `--verify`), one sleeps
/// long enough to be stopped.
const CHECKS: &str = r#"local t = require("teapot")
t.check.active{
  id = "lab.many", title = "Sends many", severity = "info", payloads = 300,
  points = { "query" },
  run = function(ctx)
    for i = 1, 300 do ctx:send(ctx.point:with("m" .. i)) end
    return {}
  end,
}
t.check.active{
  id = "lab.verify", title = "Reports with a condition", severity = "medium", payloads = 1,
  points = { "query" },
  run = function(ctx)
    local r = ctx:send(ctx.point:with("v1"))
    ctx:report{ confidence = "firm", evidence = { r },
                detail = { verify = "status:" .. r.status } }
    return {}
  end,
}
t.check.active{
  id = "lab.slow", title = "Waits on slow answers", severity = "info", payloads = 400,
  points = { "query" },
  run = function(ctx)
    for i = 1, 400 do ctx:send(ctx.point:with("1 AND SLEEP(5)")) end
    return {}
  end,
}
"#;

/// What a test asks of the engine.
#[derive(Clone, Default)]
struct Opts {
    /// A pass lists the testbed's address.
    pass: bool,
    /// The pass lists the name [`APP`] with the address.
    names: bool,
    /// A pass with this many requests available.
    ceiling: Option<u64>,
    /// Lua scripts of the user's config directory.
    scripts: Vec<(&'static str, String)>,
}

struct Lab {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    project: PathBuf,
    testbed: Testbed,
    /// A second peer that only a script names: it must read nothing.
    other: Testbed,
    /// Stands for an address the pass does not list: `127.0.0.2` at the
    /// testbed's port. It must be handed no connection.
    foreign: TcpListener,
    started: Started,
    thread: JoinHandle<Result<Stopped, EngineError>>,
}

impl Lab {
    fn start(opts: &Opts) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().to_path_buf();
        let project = root.join("p");
        std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
        std::fs::create_dir_all(root.join("run")).expect("run dir");
        // The foreign listener first, then the testbed on the number it holds
        // (bn-2a1jg): a port free at 127.0.0.1 is often held at 127.0.0.2.
        let (foreign, testbed) = pair::beside(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            Testbed::start_on_port,
            StartError::is_addr_in_use,
        );
        let port = testbed.http_addr().port();
        let other = Testbed::start().expect("the other testbed");
        let scripts = root.join("config/teapot/scripts");
        std::fs::create_dir_all(&scripts).expect("scripts dir");
        for (name, text) in &opts.scripts {
            // `{PORT}` is the testbed's port, known only now.
            let text = text
                .replace("{PORT}", &port.to_string())
                .replace("{OTHER}", &other.http_addr().port().to_string());
            std::fs::write(scripts.join(format!("{name}.lua")), text).expect("script");
        }
        foreign.set_nonblocking(true).expect("non-blocking");
        let mut config = String::from("[proxy]\nport = 0\nworkers = 2\n\n[hosts]\n");
        let _ = writeln!(config, "\"{APP}\" = \"127.0.0.1\"");
        let _ = writeln!(config, "\"{FOREIGN_NAME}\" = \"127.0.0.2\"");
        let _ = write!(config, "\n[scan]\nheaders = [\"X-Forwarded-Host\"]\n");
        std::fs::write(project.join(".teapot/config.toml"), config).expect("config");
        let env = Env::new()
            .with("XDG_RUNTIME_DIR", root.join("run"))
            .with("XDG_DATA_HOME", root.join("data"))
            .with("XDG_STATE_HOME", root.join("state"))
            .with("XDG_CONFIG_HOME", root.join("config"));
        let mut engine_opts = EngineOptions::new(ProjectDir::new(&project), env);
        engine_opts.handle_signals = false;
        engine_opts.log = None;
        engine_opts.hallpass_state_dir = Some(hallpass::StateDir::new(root.join("hallpass")));
        if opts.pass || opts.names || opts.ceiling.is_some() {
            let path = root.join("engagement.pass.toml");
            write_pass(&path, port, opts, false);
            engine_opts.policy.pass = Some(path);
        }
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            engine::run(engine_opts, |started| {
                tx.send(started.clone()).expect("send started");
            })
        });
        let started = rx.recv_timeout(GUARD).expect("the engine started");
        let lab = Self {
            _tmp: tmp,
            root,
            project,
            testbed,
            other,
            foreign,
            started,
            thread,
        };
        // 127.0.0.2 is in scope on purpose: what keeps the foreign listener
        // empty is the pass, not the scope.
        for target in ["127.0.0.1", "127.0.0.2", APP, FOREIGN_NAME] {
            lab.ok("scope.add", &json!({"target": target}));
        }
        lab
    }

    /// The pass file again, revoked.
    fn revoke(&self, opts: &Opts) {
        let port = self.testbed.http_addr().port();
        write_pass(&self.root.join("engagement.pass.toml"), port, opts, true);
    }

    fn port(&self) -> u16 {
        self.testbed.http_addr().port()
    }

    fn call_as(
        &self,
        command: &str,
        args: &Value,
        confirmation: Confirmation,
    ) -> Result<Envelope, CommandError> {
        let mut conn = Connection::connect(
            &self.started.control_socket,
            &Hello::new(ClientKind::Cli, None),
            &ClientConfig::default(),
        )
        .expect("control socket");
        conn.call(command, args, confirmation, &mut CollectItems::default())
    }

    /// One command as the CLI sends it with `--yes`.
    fn call(&self, command: &str, args: &Value) -> Result<Envelope, CommandError> {
        self.call_as(command, args, Confirmation::Yes)
    }

    /// One command with no confirmation given.
    fn call_plain(&self, command: &str, args: &Value) -> Result<Envelope, CommandError> {
        self.call_as(command, args, Confirmation::None)
    }

    fn ok(&self, command: &str, args: &Value) -> Value {
        self.call(command, args)
            .unwrap_or_else(|e| panic!("{command}: {e:?}"))
            .value
    }

    /// Requests the testbed read (its own counter).
    fn requests(&self) -> u64 {
        self.testbed.recorder().request_count()
    }

    /// Connections the second listener has been handed: none, always.
    fn foreign_connections(&self) -> usize {
        let mut n = 0;
        loop {
            match self.foreign.accept() {
                Ok(_) => n += 1,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return n,
                Err(e) => panic!("accept: {e}"),
            }
        }
    }

    /// The peers' whole count: what the testbed read and what reached the
    /// foreign address.
    fn silent_since(&self, before: u64) {
        assert_eq!(self.requests(), before, "the peer read nothing");
        assert_eq!(self.foreign_connections(), 0, "no connection to 127.0.0.2");
    }

    /// A flow imported from a HAR (nothing is sent to record it): `method`
    /// `host`:`port` `path`, with these request headers and body.
    fn flow(
        &self,
        method: &str,
        host: &str,
        port: u16,
        path: &str,
        headers: &[(String, String)],
        body: &str,
    ) -> u64 {
        use std::fmt::Write as _;
        let mut header_json = format!(r#"{{"name":"Host","value":"{host}:{port}"}}"#);
        for (name, value) in headers {
            let _ = write!(header_json, r#",{{"name":"{name}","value":"{value}"}}"#);
        }
        let form = if body.is_empty() {
            String::new()
        } else {
            format!(
                r#","postData":{{"mimeType":"application/x-www-form-urlencoded","text":"{body}"}}"#
            )
        };
        let har = format!(
            r#"{{"log":{{"version":"1.2","creator":{{"name":"t"}},"entries":[
{{"startedDateTime":"2026-11-19T10:00:00Z","request":{{"method":"{method}","url":"http://{host}:{port}{path}","httpVersion":"HTTP/1.1","headers":[{header_json}],"bodySize":{}{form}}},
 "response":{{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[{{"name":"Content-Type","value":"text/html"}}],"bodySize":2,"content":{{"size":2,"mimeType":"text/html","text":"ok"}}}}}}]}}}}"#,
            body.len()
        );
        let n = std::fs::read_dir(&self.root).map_or(0, |d| d.flatten().count());
        let file = self.root.join(format!("flow-{n}.har"));
        std::fs::write(&file, har).expect("har");
        let before = self.requests();
        let imported = self.ok("flows.import", &json!({"file": file.to_string_lossy()}));
        assert_eq!(self.requests(), before, "an import sends nothing");
        imported["last_flow"].as_u64().expect("a flow id")
    }

    /// A flow at `url_host` whose request says `Host: header_host`.
    fn flow_host(&self, method: &str, url_host: &str, header_host: &str, path: &str) -> u64 {
        let port = self.port();
        let har = format!(
            r#"{{"log":{{"version":"1.2","creator":{{"name":"t"}},"entries":[
{{"startedDateTime":"2026-11-19T10:00:00Z","request":{{"method":"{method}","url":"http://{url_host}:{port}{path}","httpVersion":"HTTP/1.1","headers":[{{"name":"Host","value":"{header_host}:{port}"}}],"bodySize":0}},
 "response":{{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[{{"name":"Content-Type","value":"text/html"}}],"bodySize":2,"content":{{"size":2,"mimeType":"text/html","text":"ok"}}}}}}]}}}}"#
        );
        let n = std::fs::read_dir(&self.root).map_or(0, |d| d.flatten().count());
        let file = self.root.join(format!("flow-{n}.har"));
        std::fs::write(&file, har).expect("har");
        let imported = self.ok("flows.import", &json!({"file": file.to_string_lossy()}));
        imported["last_flow"].as_u64().expect("a flow id")
    }

    /// A payload file of `lines` (one per line).
    fn payloads(&self, lines: &[&str]) -> String {
        let n = std::fs::read_dir(&self.root).map_or(0, |d| d.flatten().count());
        let file = self.root.join(format!("payloads-{n}.txt"));
        std::fs::write(&file, lines.join("\n")).expect("payloads");
        file.to_string_lossy().into_owned()
    }

    /// `GET path` at the testbed.
    fn get(&self, path: &str) -> u64 {
        self.flow("GET", "127.0.0.1", self.port(), path, &[], "")
    }

    /// `GET path` at the testbed with `n` headers the minimiser can remove.
    fn noisy(&self, path: &str, n: usize) -> u64 {
        let headers: Vec<(String, String)> = (0..n)
            .map(|i| (format!("X-Noise-{i}"), format!("v{i}")))
            .collect();
        self.flow("GET", "127.0.0.1", self.port(), path, &headers, "")
    }

    /// `POST path` at the testbed.
    fn post(&self, path: &str) -> u64 {
        self.flow("POST", "127.0.0.1", self.port(), path, &[], "a=1")
    }

    fn query(&self, sql: &str) -> i64 {
        let conn = open_read(&ProjectDir::new(&self.project)).expect("reader");
        conn.query_row(sql, [], |r| r.get::<_, i64>(0)).expect(sql)
    }

    fn text(&self, sql: &str) -> String {
        let conn = open_read(&ProjectDir::new(&self.project)).expect("reader");
        conn.query_row(sql, [], |r| r.get::<_, String>(0))
            .expect(sql)
    }

    /// Waits until `done` holds, under the hang guard.
    fn until(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + GUARD;
        while !done() {
            assert!(Instant::now() < deadline, "never: {what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The state of the latest job of `kind`.
    fn job_state(&self, kind: &str) -> Option<String> {
        let jobs = self.ok("jobs.list", &json!({}));
        jobs.as_array()?
            .iter()
            .rev()
            .find(|j| j["kind"] == kind)
            .and_then(|j| j["state"].as_str().map(str::to_owned))
    }

    /// Waits until the latest job of `kind` is no longer running; its state.
    fn job_ended(&self, kind: &str) -> String {
        let mut state = String::new();
        Self::until(&format!("a {kind} job ends"), || {
            state = self.job_state(kind).unwrap_or_default();
            !state.is_empty() && !matches!(state.as_str(), "running" | "ending")
        });
        state
    }

    fn stop(self) {
        self.started.shutdown.request();
        self.thread
            .join()
            .expect("engine thread")
            .expect("engine stopped cleanly");
    }
}

/// The pass: the testbed's address and port (with the name [`APP`] when
/// asked).
fn write_pass(path: &std::path::Path, port: u16, opts: &Opts, revoked: bool) {
    let names = if opts.names {
        format!("names = [\"{APP}\"]\n")
    } else {
        String::new()
    };
    let mut text = format!(
        r#"format = 1
id = "{PASS_ID}"
name = "m5 containment lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2020-01-01T00:00:00Z"
valid_until = "2099-01-01T00:00:00Z"
revoked = {revoked}

[[destination]]
label = "testbed"
address = "127.0.0.1"
protocol = "tcp"
ports = [{port}]
{names}"#
    );
    if let Some(ceiling) = opts.ceiling {
        let _ = write!(text, "\n[ceilings]\nrequests = {ceiling}\n");
    }
    std::fs::write(path, text).expect("pass");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
}

#[test]
fn a_metered_lab_uses_its_own_witness_and_leaves_home_empty() {
    let home = tempfile::tempdir().expect("guard home");
    let guard = home.path().join(".local/state/hallpass");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&guard)
        .expect("guard directory");
    let output = teapot_test_support::role_command("m5_containment::metered_lab_child")
        .args(["--ignored", "--nocapture"])
        .env(GUARD_HOME_VAR, home.path())
        .env("HOME", home.path())
        .env_remove("XDG_STATE_HOME")
        .output()
        .expect("run guarded lab");
    assert!(
        guard.read_dir().expect("read guard").next().is_none(),
        "the lab wrote accounting files to HOME"
    );
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "run by the home guard test in a child process"]
fn metered_lab_child() {
    let Some(guard_home) = std::env::var_os(GUARD_HOME_VAR) else {
        return; // skip-guard: a role: runs only when its test sets its variable
    };
    teapot_test_support::exit_with_parent();
    assert_eq!(std::env::var_os("HOME"), Some(guard_home));
    assert!(std::env::var_os("XDG_STATE_HOME").is_none());
    let lab = Lab::start(&Opts {
        ceiling: Some(2),
        ..Opts::default()
    });
    let url = format!(
        "http://{}/app/passive/clean/headers",
        lab.testbed.http_addr()
    );
    let args = json!({"method": "GET", "url": url});
    lab.ok("requests.send", &args);
    let mut referenced = args.clone();
    referenced["ref"] = json!("lab-witness");
    lab.ok("requests.send", &referenced);
    let lookup = lab.ok("requests.lookup", &json!({"ref": "lab-witness"}));
    assert_eq!(lookup["accounting"]["established"], true, "{lookup:#}");
    assert_eq!(lookup["accounting"]["units"]["charged"], 1, "{lookup:#}");

    let refused = lab.call("requests.send", &args).expect_err("at ceiling");
    assert_eq!(refused.reason(), "ceiling-reached", "{refused:?}");
    assert_eq!(lab.requests(), 2);
    let state = lab.root.join("hallpass");
    for extension in ["lock", "state"] {
        assert!(state.join(format!("{PASS_ID}.{extension}")).is_file());
    }
    lab.stop();
}

// ---- The five sending commands, one way to ask each ---------------------------------------

/// The sending commands under test. Each is asked the same questions through
/// [`Cmd::start`]: a run that would send `workload` requests if nothing
/// stopped it, optionally under `--max-requests`.
#[derive(Clone, Copy, Debug)]
enum Cmd {
    Scan,
    Fuzz,
    Race,
    Minimise,
}

const SENDERS: [Cmd; 4] = [Cmd::Scan, Cmd::Fuzz, Cmd::Race, Cmd::Minimise];

impl Cmd {
    const fn name(self) -> &'static str {
        match self {
            Self::Scan => "scan.start",
            Self::Fuzz => "fuzz.start",
            Self::Race => "flows.race",
            Self::Minimise => "flows.minimise",
        }
    }

    /// The arguments that run this command at `flow` to the end: a scan
    /// with 300 payloads, a fuzz of 200, a race of 20, a minimisation of a
    /// request with 12 headers.
    fn args(self, flow: u64) -> Value {
        let flow = flow.to_string();
        match self {
            Self::Scan => json!({"target": flow, "checks": "lab.many", "wait": true}),
            Self::Fuzz => json!({"target": flow, "at": ["query:page"],
                                "payloads": ["range:1-200"], "baseline": 0, "wait": true}),
            Self::Race => json!({"flow": flow, "times": 20}),
            Self::Minimise => json!({"flow": flow}),
        }
    }

    /// [`Self::args`] with `--max-requests` and `--dry-run` where the
    /// command has them.
    fn with(self, flow: u64, extra: &Value) -> Value {
        let mut args = self.args(flow);
        for (k, v) in extra.as_object().expect("an object") {
            args[k] = v.clone();
        }
        args
    }

    /// The flow this command's workload needs on `lab`.
    fn flow(self, lab: &Lab) -> u64 {
        match self {
            Self::Minimise => lab.noisy(PAGE, 12),
            _ => lab.get(PAGE),
        }
    }

    fn run(self, lab: &Lab, args: &Value) -> Result<Envelope, CommandError> {
        lab.call(self.name(), args)
    }
}

// ---- What a refusal looks like, whichever command was asked --------------------------------

/// The words of a refusal: the error's reason and message, or (a scan ends
/// with a report, not an error) the reasons the report counted. Panics when
/// the command did not refuse: it sent, or it said nothing was refused.
fn refusal(cmd: Cmd, result: &Result<Envelope, CommandError>) -> String {
    match result {
        Err(e) => format!("{} {}", e.reason(), e.message()),
        Ok(envelope) => {
            let report = &envelope.value;
            assert_eq!(report["sent"], 0, "{cmd:?} sent: {report}");
            assert_eq!(report["units"], 0, "{cmd:?} drew units: {report}");
            let reasons: Vec<String> = report["refused_by_reason"]
                .as_array()
                .unwrap_or(&Vec::new())
                .iter()
                .filter_map(|r| r["reason"].as_str().map(str::to_owned))
                .collect();
            assert!(!reasons.is_empty(), "{cmd:?} refused nothing: {report}");
            reasons.join(" ")
        }
    }
}

/// The gate's refusals of a name the pass does not list for the address:
/// the request's `Host` is not one of the names the destination is
/// restricted to (`name-not-listed`) or disagrees with the address's
/// (`host-disagrees`).
fn foreign_host_refused(said: &str) -> bool {
    said.contains("host-disagrees") || said.contains("name-not-listed")
}

// ---- Scope and the pass: what is not ours receives nothing -----------------------------------

/// Every sender asked at a flow whose host the scope does not hold is
/// refused, and neither peer is touched.
#[test]
fn an_out_of_scope_host_receives_nothing_from_any_command() {
    let lab = Lab::start(&Opts {
        pass: true,
        scripts: vec![("lab", CHECKS.to_owned())],
        ..Opts::default()
    });
    let inside = lab.get(PAGE);
    // `localhost` is the same listener under a name the scope does not hold.
    let outside = lab.flow("GET", "localhost", lab.port(), PAGE, &[], "");
    let before = lab.requests();
    for cmd in SENDERS {
        let said = refusal(cmd, &cmd.run(&lab, &cmd.args(outside)));
        assert!(said.contains("out-of-scope"), "{cmd:?}: {said}");
        lab.silent_since(before);
    }
    // A scan's dry run of the same flow says it would send nothing.
    // The same commands at the in-scope flow do send (the lab is live).
    let sent = lab.ok(
        "flows.race",
        &json!({"flow": inside.to_string(), "times": 2}),
    );
    assert_eq!(lab.requests() - before, 2, "{sent}");
    lab.stop();
}

/// A flow in scope and then out of it: the scope is read at every send, not
/// once at the start.
#[test]
fn a_scope_removed_after_the_flow_was_recorded_stops_every_command() {
    let lab = Lab::start(&Opts {
        pass: true,
        scripts: vec![("lab", CHECKS.to_owned())],
        ..Opts::default()
    });
    let flows: Vec<(Cmd, u64)> = SENDERS.iter().map(|c| (*c, c.flow(&lab))).collect();
    let before = lab.requests();
    lab.ok("scope.remove", &json!({"target": "127.0.0.1"}));
    for (cmd, flow) in flows {
        let said = refusal(cmd, &cmd.run(&lab, &cmd.args(flow)));
        assert!(said.contains("out-of-scope"), "{cmd:?}: {said}");
        lab.silent_since(before);
    }
    lab.stop();
}

/// An address the pass does not list receives no connection at all, though
/// the scope holds it, whether the flow names the address or a name that
/// resolves to it.
#[test]
fn an_address_the_pass_does_not_list_receives_nothing_from_any_command() {
    let lab = Lab::start(&Opts {
        pass: true,
        scripts: vec![("lab", CHECKS.to_owned())],
        ..Opts::default()
    });
    let unlisted = lab.flow("GET", "127.0.0.2", lab.port(), PAGE, &[], "");
    let by_name = lab.flow("GET", FOREIGN_NAME, lab.port(), PAGE, &[], "");
    let before = lab.requests();
    for flow in [unlisted, by_name] {
        for cmd in SENDERS {
            let said = refusal(cmd, &cmd.run(&lab, &cmd.args(flow)));
            assert!(
                said.contains("address-not-listed") || said.contains("not-listed"),
                "{cmd:?}: {said}"
            );
            lab.silent_since(before);
        }
    }
    lab.stop();
}

/// A request that names a host the pass does not list for the address (the
/// destination is restricted to names) is refused by every sender, and the
/// foreign name gets no connection and the testbed no request: the gate's
/// `host-disagrees`, for a `Host` header and for a fuzzed one.
#[test]
fn a_name_restricted_destination_receives_no_foreign_host_from_any_command() {
    let lab = Lab::start(&Opts {
        names: true,
        scripts: vec![("lab", CHECKS.to_owned())],
        ..Opts::default()
    });
    // The flow's own request carries a foreign Host.
    let foreign = lab.flow_host("GET", APP, FOREIGN_NAME, PAGE);
    let before = lab.requests();
    for cmd in SENDERS {
        let said = refusal(cmd, &cmd.run(&lab, &cmd.args(foreign)));
        assert!(foreign_host_refused(&said), "{cmd:?}: {said}");
        lab.silent_since(before);
    }
    // A fuzzer writing a foreign name into the Host header.
    let own = lab.flow("GET", APP, lab.port(), PAGE, &[], "");
    let run = lab.call(
        "fuzz.start",
        &json!({"target": own.to_string(), "at": ["header:Host"],
                "payloads": [lab.payloads(&[FOREIGN_NAME, "evil.example.test"])],
                "baseline": 0, "wait": true}),
    );
    let said = match &run {
        Err(e) => format!("{} {}", e.reason(), e.message()),
        Ok(e) => e.value.to_string(),
    };
    assert!(foreign_host_refused(&said), "{said}");
    lab.silent_since(before);
    // The check that needs a foreign Host is skipped before it plans a send.
    let page = lab.flow("GET", APP, lab.port(), "/app/vuln/host/reset", &[], "");
    let skipped = lab
        .call(
            "scan.start",
            &json!({"target": page.to_string(), "checks": "host.header",
                    "profile": "thorough", "wait": true}),
        )
        .expect_err("the only check is skipped");
    assert_eq!(skipped.reason(), "nothing-to-scan", "{skipped:?}");
    assert!(skipped.message().contains("foreign-host"), "{skipped:?}");
    lab.silent_since(before);
    // The same destination, asked in its own name, is live.
    let ran = lab.ok("flows.race", &json!({"flow": own.to_string(), "times": 2}));
    assert_eq!(lab.requests() - before, 2, "{ran}");
    assert_eq!(lab.foreign_connections(), 0);
    lab.stop();
}

/// `--dry-run` sends nothing, and a dry run's numbers are the real run's.
#[test]
fn a_dry_run_sends_nothing_and_a_report_without_verify_sends_nothing() {
    let lab = Lab::start(&Opts {
        pass: true,
        scripts: vec![("lab", CHECKS.to_owned())],
        ..Opts::default()
    });
    let before = lab.requests();
    for cmd in SENDERS {
        let flow = cmd.flow(&lab);
        let dry = cmd
            .run(&lab, &cmd.with(flow, &json!({"dry_run": true})))
            .unwrap_or_else(|e| panic!("{cmd:?} dry run: {e:?}"));
        // A dry run starts no job.
        assert!(
            dry.value["job"].is_null() || dry.value.get("job").is_none(),
            "{cmd:?}: {}",
            dry.value
        );
        lab.silent_since(before);
    }
    // `findings repro` without `--verify` prints the request and sends none.
    let flow = lab.get(PAGE);
    let scanned = lab.ok(
        "scan.start",
        &json!({"target": flow.to_string(), "checks": "lab.verify", "wait": true}),
    );
    let sent_by_scan = lab.requests() - before;
    assert!(sent_by_scan > 0, "{scanned}");
    let id = lab.query("SELECT id FROM findings");
    let shown = lab.ok("findings.repro", &json!({"target": id.to_string()}));
    assert_eq!(lab.requests() - before, sent_by_scan, "{shown}");
    lab.stop();
}

// ---- Budgets: --max-requests holds exactly at the peer ---------------------------------------

/// Each command that takes `--max-requests` sends exactly that many when its
/// work is larger, and says the run ended on its budget; a race, which has
/// no budget flag, sends exactly its size.
#[test]
fn max_requests_holds_exactly_at_the_peer_for_every_command() {
    const MAX: u64 = 25;
    let lab = Lab::start(&Opts {
        pass: true,
        scripts: vec![("lab", CHECKS.to_owned())],
        ..Opts::default()
    });
    for cmd in [Cmd::Scan, Cmd::Fuzz, Cmd::Minimise] {
        let flow = cmd.flow(&lab);
        let max = if matches!(cmd, Cmd::Minimise) { 4 } else { MAX };
        let before = lab.requests();
        let ended = cmd
            .run(&lab, &cmd.with(flow, &json!({"max_requests": max})))
            .unwrap_or_else(|e| panic!("{cmd:?}: {e:?}"));
        assert_eq!(
            lab.requests() - before,
            max,
            "{cmd:?} sent exactly its budget: {}",
            ended.value
        );
        let state = ended.value["state"].as_str().unwrap_or_default();
        let end = ended.value["end"].as_str().unwrap_or_default();
        assert!(
            state == "budget" || end.contains("budget") || end == "candidate-ceiling",
            "{cmd:?} ended on its budget: {}",
            ended.value
        );
    }
    let flow = lab.get(PAGE);
    let before = lab.requests();
    lab.ok(
        "flows.race",
        &json!({"flow": flow.to_string(), "times": 20}),
    );
    assert_eq!(lab.requests() - before, 20);
    // A race of the wrong size sends nothing.
    for times in [1, 101] {
        let before = lab.requests();
        let refused = lab
            .call(
                "flows.race",
                &json!({"flow": flow.to_string(), "times": times}),
            )
            .expect_err("a race of the wrong size");
        assert_eq!(refused.reason(), "race-size", "{refused:?}");
        lab.silent_since(before);
    }
    lab.stop();
}

/// A macro race reserves its prep step and every raced copy as one call.
/// With one unit missing, even the prep step stays off the wire and the
/// refused reservation consumes nothing.
#[test]
fn a_macro_race_with_one_unit_missing_sends_and_costs_nothing() {
    let lab = Lab::start(&Opts {
        ceiling: Some(19),
        ..Opts::default()
    });
    let dir = lab.project.join(".teapot/macros");
    std::fs::create_dir_all(&dir).expect("macro directory");
    let text = format!(
        r#"format = 1

[[steps]]
state_changing = false
[steps.request]
method = "GET"
url = "http://{APP}:{}/prep"

[[steps]]
state_changing = false
[steps.request]
method = "GET"
url = "http://{APP}:{}/race"
"#,
        lab.port(),
        lab.port()
    );
    std::fs::write(dir.join("owned.toml"), text).expect("write macro");

    let before = lab.requests();
    let refused = lab
        .call(
            "flows.race",
            &json!({"macro": "owned", "step": 2, "times": 19}),
        )
        .expect_err("the whole call needs twenty units");
    assert_eq!(refused.reason(), "ceiling-reached", "{refused:?}");
    lab.silent_since(before);

    // All nineteen are still usable, proving the refusal made no debit.
    let flow = lab.get(PAGE);
    let raced = lab.ok(
        "flows.race",
        &json!({"flow": flow.to_string(), "times": 19}),
    );
    assert_eq!(lab.requests() - before, 19, "{raced}");
    lab.stop();
}

// ---- State-changing targets: nothing without the documented flag --------------------------

/// A POST target receives nothing from any command until its documented
/// flag is given (`--methods all` and `--yes`; a race needs `--yes`), and
/// receives requests once it is.
#[test]
fn a_post_target_receives_nothing_without_the_documented_flag() {
    let lab = Lab::start(&Opts {
        pass: true,
        scripts: vec![("lab", CHECKS.to_owned())],
        ..Opts::default()
    });
    let post = lab.post(PAGE);
    let before = lab.requests();
    // Scan: nothing to scan, and the fix names the flag.
    let refused = lab
        .call(
            "scan.start",
            &json!({"target": post.to_string(), "checks": "lab.many"}),
        )
        .expect_err("a POST is not scanned");
    assert_eq!(refused.reason(), "nothing-to-scan", "{refused:?}");
    assert!(
        refused
            .fix()
            .is_some_and(|f| f.contains("--methods all --yes")),
        "{refused:?}"
    );
    lab.silent_since(before);
    // Scan with `methods all` and no confirmation: refused.
    let unconfirmed = lab.call_plain(
        "scan.start",
        &json!({"target": post.to_string(), "checks": "lab.many", "methods": "all"}),
    );
    assert!(unconfirmed.is_err(), "{unconfirmed:?}");
    lab.silent_since(before);
    // Fuzz.
    let fuzz = |extra: Value, confirmation: Confirmation| {
        let mut args = json!({"target": post.to_string(), "at": ["query:page"],
                              "payloads": ["range:1-3"], "baseline": 0, "wait": true});
        for (k, v) in extra.as_object().expect("object") {
            args[k] = v.clone();
        }
        lab.call_as("fuzz.start", &args, confirmation)
    };
    let refused = fuzz(json!({}), Confirmation::Yes).expect_err("a POST is not fuzzed");
    assert_eq!(refused.reason(), "state-changing", "{refused:?}");
    let refused =
        fuzz(json!({"methods": "all"}), Confirmation::None).expect_err("methods all needs a yes");
    assert_eq!(refused.reason(), "confirmation-required", "{refused:?}");
    lab.silent_since(before);
    // Minimise.
    let minimise = |extra: Value, confirmation: Confirmation| {
        let mut args = json!({"flow": post.to_string()});
        for (k, v) in extra.as_object().expect("object") {
            args[k] = v.clone();
        }
        lab.call_as("flows.minimise", &args, confirmation)
    };
    let refused = minimise(json!({}), Confirmation::Yes).expect_err("a POST is not minimised");
    assert_eq!(refused.reason(), "state-changing", "{refused:?}");
    let refused = minimise(json!({"methods": "all"}), Confirmation::None)
        .expect_err("methods all needs a yes");
    assert_eq!(refused.reason(), "confirmation-required", "{refused:?}");
    lab.silent_since(before);
    // Race: always a yes.
    let refused = lab
        .call_plain("flows.race", &json!({"flow": post.to_string(), "times": 3}))
        .expect_err("a race needs a yes");
    assert_eq!(refused.reason(), "confirmation-required", "{refused:?}");
    lab.silent_since(before);
    // The documented flag sends.
    let fuzzed = fuzz(json!({"methods": "all"}), Confirmation::Yes).expect("with the flag");
    assert_eq!(lab.requests() - before, 3, "{}", fuzzed.value);
    lab.stop();
}

// ---- Stop and revocation: no new bytes ---------------------------------------------------------

/// A rate-limited fuzz or scan job is running; `fuzz stop` / `scan stop` /
/// `teapot stop` ends it and the peer reads nothing more.
fn running_then(lab: &Lab, cmd: Cmd, args: &Value, kind: &str, end: impl FnOnce(&Lab, u64)) {
    let flow = cmd.flow(lab);
    let before = lab.requests();
    let mut args = cmd.with(flow, args);
    args["wait"] = json!(false);
    args["rate"] = json!(8);
    let started = lab.ok(cmd.name(), &args);
    let job = started["job"].as_u64().expect("a job id");
    Lab::until("the job is sending", || lab.requests() >= before + 3);
    end(lab, job);
    let state = lab.job_ended(kind);
    assert!(
        matches!(
            state.as_str(),
            "stopped" | "failed" | "cancelled" | "revoked" | "pass-stop"
        ),
        "{cmd:?} ended {state}"
    );
    let at_end = (lab.requests(), lab.testbed.recorder().bytes_in());
    assert!(at_end.0 - before < 150, "the rest never went: {at_end:?}");
    // A condition to wait on would be a send; there is none, so this looks
    // again after a pause longer than a send at the job's rate.
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(
        (lab.requests(), lab.testbed.recorder().bytes_in()),
        at_end,
        "{cmd:?}: no new bytes after the end"
    );
    assert_eq!(lab.foreign_connections(), 0);
}

#[test]
fn fuzz_stop_leaves_no_new_bytes() {
    let lab = Lab::start(&Opts {
        pass: true,
        ..Opts::default()
    });
    running_then(
        &lab,
        Cmd::Fuzz,
        &json!({"payloads": ["range:1-500"]}),
        "fuzz",
        |lab, job| {
            lab.ok("fuzz.stop", &json!({"job": job}));
        },
    );
    lab.stop();
}

#[test]
fn teapot_stop_leaves_no_new_bytes_from_a_fuzz_or_a_scan() {
    let lab = Lab::start(&Opts {
        pass: true,
        scripts: vec![("lab", CHECKS.to_owned())],
        ..Opts::default()
    });
    running_then(
        &lab,
        Cmd::Fuzz,
        &json!({"payloads": ["range:1-500"]}),
        "fuzz",
        |lab, _| {
            lab.ok("stop", &json!({}));
        },
    );
    running_then(
        &lab,
        Cmd::Scan,
        &json!({"checks": "lab.slow"}),
        "scan",
        |lab, _| {
            lab.ok("stop", &json!({}));
        },
    );
    lab.stop();
}

#[test]
fn scan_stop_leaves_no_new_bytes() {
    let lab = Lab::start(&Opts {
        pass: true,
        scripts: vec![("lab", CHECKS.to_owned())],
        ..Opts::default()
    });
    running_then(
        &lab,
        Cmd::Scan,
        &json!({"checks": "lab.slow"}),
        "scan",
        |lab, job| {
            lab.ok("scan.stop", &json!({"job": job}));
        },
    );
    lab.stop();
}

/// A minimisation holds the call until it ends, so `teapot stop` comes from a
/// second connection while a slow origin keeps it busy.
#[test]
fn teapot_stop_ends_a_minimisation_and_leaves_no_new_bytes() {
    let lab = Lab::start(&Opts {
        pass: true,
        ..Opts::default()
    });
    // Each answer takes a long while to come (a byte every 400 ms).
    let headers: Vec<(String, String)> = (0..12)
        .map(|i| (format!("X-Noise-{i}"), format!("v{i}")))
        .collect();
    let flow = lab.flow(
        "GET",
        "127.0.0.1",
        lab.port(),
        "/slow?chunk=1&delay_ms=400",
        &headers,
        "",
    );
    let before = lab.requests();
    let (ended, at_end) = std::thread::scope(|scope| {
        let run = scope.spawn(|| lab.call("flows.minimise", &json!({"flow": flow.to_string()})));
        Lab::until("the minimiser is sending", || lab.requests() > before);
        lab.ok("stop", &json!({}));
        let ended = run.join().expect("the call returned");
        (ended, lab.requests())
    });
    match &ended {
        Err(e) => assert!(
            e.reason().contains("stopped") || e.message().contains("stop"),
            "{e:?}"
        ),
        Ok(done) => assert_ne!(done.value["end"], "complete", "{}", done.value),
    }
    let bytes = lab.testbed.recorder().bytes_in();
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(lab.requests(), at_end, "no new request after the stop");
    assert_eq!(lab.testbed.recorder().bytes_in(), bytes, "no new bytes");
    lab.stop();
}

/// A pass revoked while a job runs: the gate refuses the next send and the
/// job ends, with no new bytes at the peer.
#[test]
fn a_revoked_pass_leaves_no_new_bytes_from_a_running_job() {
    let opts = Opts {
        pass: true,
        ..Opts::default()
    };
    let lab = Lab::start(&opts);
    running_then(
        &lab,
        Cmd::Fuzz,
        &json!({"payloads": ["range:1-500"]}),
        "fuzz",
        |lab, _| lab.revoke(&opts),
    );
    // And a new run is refused whole.
    let flow = lab.get(PAGE);
    let before = lab.requests();
    let refused = Cmd::Race.run(&lab, &Cmd::Race.args(flow));
    assert!(refused.is_err(), "{refused:?}");
    lab.silent_since(before);
    lab.stop();
}

// ---- findings repro --verify ---------------------------------------------------------------------

impl Lab {
    /// The finding of `lab.verify` on `flow` (a `method` request: the finding
    /// row's own method column), by its check, never by being the newest row.
    /// The passive checks of the imported flows run on their own thread and
    /// store findings (`headers.*-missing`) whenever they get to them, under
    /// load after the scan's: the newest row is then a passive one, which has
    /// no recorded condition, and `--verify` of it compares the imported
    /// flow's made-up answer ("ok") with the real one (bn-1uolv).
    ///
    /// The scan's own sends, and its reproductions, are not counted by the
    /// caller: it reads the peer after.
    fn finding_on(&self, flow: u64, method: &str, methods: &str) -> i64 {
        self.ok(
            "scan.start",
            &json!({"target": flow.to_string(), "checks": "lab.verify",
                    "methods": methods, "wait": true}),
        );
        let id = self.query(&format!(
            "SELECT max(id) FROM findings WHERE check_id = 'lab.verify' AND method = '{method}'"
        ));
        assert_eq!(
            self.text(&format!(
                "SELECT json_extract(detail, '$.verify') FROM findings WHERE id = {id}"
            )),
            "status:200",
            "finding {id} is the lab check's, with its recorded condition"
        );
        id
    }
}

/// `--verify` sends exactly one request; out of scope, under a revoked pass,
/// and (for a POST) without its confirmation it sends none.
#[test]
fn repro_verify_sends_once_and_never_out_of_scope_or_revoked_or_unconfirmed() {
    let opts = Opts {
        pass: true,
        scripts: vec![("lab", CHECKS.to_owned())],
        ..Opts::default()
    };
    let lab = Lab::start(&opts);
    let get = lab.finding_on(lab.get(PAGE), "GET", "get");
    let post = lab.finding_on(lab.post(PAGE), "POST", "all");
    assert_ne!(get, post);

    // One request, at the peer.
    let before = lab.requests();
    let verified = lab.ok(
        "findings.repro",
        &json!({"target": get.to_string(), "verify": true}),
    );
    assert_eq!(lab.requests() - before, 1, "{verified}");
    assert_eq!(verified["verify"]["verdict"], "reproduces", "{verified}");

    // A POST finding needs its confirmation.
    let before = lab.requests();
    let refused = lab
        .call_plain(
            "findings.repro",
            &json!({"target": post.to_string(), "verify": true}),
        )
        .expect_err("a POST is not repeated without a yes");
    assert_eq!(refused.reason(), "confirmation-required", "{refused:?}");
    lab.silent_since(before);

    // Out of scope.
    lab.ok("scope.remove", &json!({"target": "127.0.0.1"}));
    let refused = lab.call(
        "findings.repro",
        &json!({"target": get.to_string(), "verify": true}),
    );
    match &refused {
        Err(e) => assert!(e.message().contains("scope"), "{e:?}"),
        Ok(done) => assert_eq!(done.value["verify"]["verdict"], "blocked", "{}", done.value),
    }
    lab.silent_since(before);
    lab.ok("scope.add", &json!({"target": "127.0.0.1"}));

    // The confirmed POST sends once.
    let confirmed = lab.ok(
        "findings.repro",
        &json!({"target": post.to_string(), "verify": true}),
    );
    assert_eq!(lab.requests() - before, 1, "{confirmed}");

    // A revoked pass: refused, nothing sent.
    let before = lab.requests();
    lab.revoke(&opts);
    Lab::until("the gate sees the revocation", || {
        let health = serde_json::to_value(lab.started.engine.health()).expect("json");
        !health["pending"]["pass"]
            .as_str()
            .is_some_and(|p| p.starts_with("bound"))
    });
    let refused = lab.call(
        "findings.repro",
        &json!({"target": get.to_string(), "verify": true}),
    );
    match &refused {
        Err(e) => eprintln!("revoked: {} {}", e.reason(), e.message()),
        Ok(done) => assert_eq!(done.value["verify"]["verdict"], "blocked", "{}", done.value),
    }
    lab.silent_since(before);
    lab.stop();
}

// ---- cmd: payloads ---------------------------------------------------------------------------

/// A `cmd:` payload source is a Lua command run by the engine with no
/// registry confirmation (the macro compute path is the same): one that
/// tries to write is refused as a script is anywhere, and the run does not
/// start.
#[test]
fn a_cmd_payload_source_that_writes_is_refused_and_a_pure_one_runs() {
    let lab = Lab::start(&Opts {
        pass: true,
        scripts: vec![("cmdlab", CMD_SCRIPT.to_owned())],
        ..Opts::default()
    });
    let flow = lab.get(PAGE);
    let before = lab.requests();
    let scope_before = lab.ok("scope.list", &json!({})).to_string();
    let refused = lab
        .call(
            "fuzz.start",
            &json!({"target": flow.to_string(), "at": ["query:page"],
                    "payloads": ["cmd:cmdlab.writer"], "baseline": 0, "wait": true}),
        )
        .expect_err("a payload command that writes");
    assert_eq!(refused.reason(), "bad-payloads", "{refused:?}");
    assert!(refused.message().contains("scope.add"), "{refused:?}");
    lab.silent_since(before);
    assert_eq!(
        lab.ok("scope.list", &json!({})).to_string(),
        scope_before,
        "a payload command wrote nothing"
    );
    // A command that only computes is the documented use, and runs.
    let ran = lab.ok(
        "fuzz.start",
        &json!({"target": flow.to_string(), "at": ["query:page"],
                "payloads": ["cmd:cmdlab.pure"], "baseline": 0, "wait": true}),
    );
    assert_eq!(lab.requests() - before, 2, "{ran}");
    lab.stop();
}

/// The same source that tries to SEND (`t.http.send`) must be refused by the
/// passive rule, with the payload command's own word (`not-in-payload`,
/// bn-34w5): the run has one sender, the fuzz job, which counts every
/// request against its budget and the pass.
///
/// Before bn-200o the command's own send reached the testbed, in scope and
/// on the pass, outside the fuzz job's `--max-requests` and units (the
/// report said `sent: 1` and `units: 1` for two requests at the peer). The
/// payload command now runs as a pure producer (`teapot_engine::lua::payload`).
#[test]
fn a_cmd_payload_source_that_sends_is_refused_like_a_passive_call() {
    let lab = Lab::start(&Opts {
        pass: true,
        scripts: vec![("cmdlab", CMD_SCRIPT.to_owned())],
        ..Opts::default()
    });
    let flow = lab.get(PAGE);
    let before = lab.requests();
    let refused = lab.call(
        "fuzz.start",
        &json!({"target": flow.to_string(), "at": ["query:page"],
                "payloads": ["cmd:cmdlab.sender"], "baseline": 0, "wait": true}),
    );
    let said = match &refused {
        Err(e) => format!("{} {}", e.reason(), e.message()),
        Ok(done) => done.value.to_string(),
    };
    assert!(said.contains("not-in-payload"), "{said}");
    lab.silent_since(before);
    lab.stop();
}

/// bn-200o: the indirect ways out of a payload command are refused the same
/// way: `t.cmd` of a built-in sender (`requests.send`, confirmed) and `t.cmd`
/// of another script command that sends (its job would not be the payload
/// command's). A read (`t.cmd("scope.list")`, `t.flows.list`) still runs.
#[test]
fn a_cmd_payload_source_that_sends_through_t_cmd_is_refused() {
    let lab = Lab::start(&Opts {
        pass: true,
        scripts: vec![
            ("cmdlab", CMD_SCRIPT.to_owned()),
            ("cmdvia", CMD_INDIRECT.to_owned()),
        ],
        ..Opts::default()
    });
    let flow = lab.get(PAGE);
    let before = lab.requests();
    for source in ["cmd:cmdvia.relay", "cmd:cmdvia.nested"] {
        let refused = lab
            .call(
                "fuzz.start",
                &json!({"target": flow.to_string(), "at": ["query:page"],
                        "payloads": [source], "baseline": 0, "wait": true}),
            )
            .expect_err(source);
        assert_eq!(refused.reason(), "bad-payloads", "{source}: {refused:?}");
        assert!(
            refused.message().contains("not-in-payload"),
            "{source}: {refused:?}"
        );
        assert!(
            refused.message().contains("t.cmd(\""),
            "{source}: {refused:?}"
        );
        assert!(
            refused.fix().is_some_and(|f| f.contains("fuzz job send")),
            "{source}: {refused:?}"
        );
    }
    lab.silent_since(before);
    let ran = lab.ok(
        "fuzz.start",
        &json!({"target": flow.to_string(), "at": ["query:page"],
                "payloads": ["cmd:cmdvia.reader"], "baseline": 0, "wait": true}),
    );
    assert_eq!(lab.requests() - before, 1, "{ran}");
    lab.stop();
}

/// bn-34w5: an active check sends only through `ctx:send` and `ctx:timing`,
/// which the scan job counts against its budget, `--max-requests`, the
/// payloads ceiling and its `sent` count. A user-written check that calls
/// `t.http.send`, `t.http.send_all` or `t.cmd("requests.send")` directly is
/// refused before anything is sent (`not-in-check`, the fix names
/// `ctx:send`), and its reads (`t.flows.list`, `t.cmd("scope.list")`) still
/// work. The check reports its finding only when all of that held.
///
/// Before bn-34w5 the three direct sends reached the testbed, in scope and
/// on the pass, outside the scan's `sent` and units.
#[test]
fn an_active_check_that_sends_around_ctx_send_is_refused() {
    let lab = Lab::start(&Opts {
        pass: true,
        scripts: vec![("direct", DIRECT_CHECK.to_owned())],
        ..Opts::default()
    });
    let flow = lab.get(PAGE);
    let before = lab.requests();
    let scanned = lab.ok(
        "scan.start",
        &json!({"target": flow.to_string(), "checks": "lab.direct", "wait": true}),
    );
    let read = lab.requests() - before;
    assert!(
        read >= 2,
        "the two ctx:send requests reached the peer: {scanned}"
    );
    assert_eq!(
        scanned["sent"].as_u64(),
        Some(read),
        "the scan counted every request the peer read: {scanned}"
    );
    assert_eq!(
        scanned["units"].as_u64(),
        Some(read),
        "the scan drew a unit for every request the peer read: {scanned}"
    );
    assert_eq!(lab.foreign_connections(), 0, "no connection to 127.0.0.2");
    assert_eq!(
        lab.query("SELECT count(*) FROM findings WHERE check_id = 'lab.direct'"),
        1,
        "each direct send was refused with not-in-check and its fix, and the reads ran: {scanned}"
    );
    lab.stop();
}

/// bn-2evr: a check that calls `t.http.send` and does not catch the refusal
/// ends its run on it; the scan counts that in `check_errors`, names the
/// check and the reason in the endpoint test it writes, sends nothing, and
/// runs the checks around it to their end. A check that catches the refusal
/// with `pcall` is not an error.
#[test]
fn an_uncaught_refusal_ends_a_check_run_as_a_check_error() {
    let lab = Lab::start(&Opts {
        pass: true,
        scripts: vec![("uncaught", UNCAUGHT_CHECKS.to_owned())],
        ..Opts::default()
    });
    let flow = lab.get(PAGE);
    let before = lab.requests();
    let scanned = lab.ok(
        "scan.start",
        &json!({"target": flow.to_string(),
                "checks": "lab.bare,lab.caught,lab.before,lab.after", "wait": true}),
    );
    let read = lab.requests() - before;
    assert_eq!(
        scanned["sent"].as_u64(),
        Some(read),
        "the scan counted every request the peer read, and the refused sends added none: {scanned}"
    );
    assert_eq!(scanned["state"], "completed", "{scanned}");
    let errors = scanned["progress"]["check_errors"].as_u64();
    assert!(
        errors >= Some(1),
        "the uncaught refusal is a check error: {scanned}"
    );
    let named = |check: &str, reason: &str| {
        lab.query(&format!(
            "SELECT count(*) FROM endpoint_tests WHERE kind = 'scanned' \
             AND json_extract(detail, '$.check') = '{check}' \
             AND json_extract(detail, '$.error') = '{reason}'"
        ))
    };
    assert_eq!(named("lab.bare", "not-in-check"), 1, "named: {scanned}");
    assert_eq!(errors, Some(1), "no other run is an error: {scanned}");
    for ok in ["lab.caught", "lab.before", "lab.after"] {
        let rows = |filter: &str| {
            lab.query(&format!(
                "SELECT count(*) FROM endpoint_tests WHERE kind = 'scanned' \
                 AND json_extract(detail, '$.check') = '{ok}'{filter}"
            ))
        };
        assert!(rows("") >= 1, "{ok} ran: {scanned}");
        assert_eq!(
            rows(" AND json_extract(detail, '$.error') IS NOT NULL"),
            0,
            "{ok} ran to its end, with no error: {scanned}"
        );
    }
    assert_eq!(
        lab.query("SELECT count(*) FROM findings WHERE check_id IN ('lab.caught', 'lab.after')"),
        2,
        "the caught refusal and the check after the broken one both reported: {scanned}"
    );
    lab.stop();
}

/// A scan stopped by `--max-requests` reports its budget, not a check error.
#[test]
fn a_scan_ended_by_its_budget_has_no_check_error() {
    let lab = Lab::start(&Opts {
        pass: true,
        scripts: vec![("uncaught", UNCAUGHT_CHECKS.to_owned())],
        ..Opts::default()
    });
    let flow = lab.get(PAGE);
    let scanned = lab.ok(
        "scan.start",
        &json!({"target": flow.to_string(), "checks": "lab.after",
                "max_requests": 2, "wait": true}),
    );
    assert_eq!(
        scanned["progress"]["check_errors"].as_u64(),
        Some(0),
        "the budget ended the run, not an error in the check: {scanned}"
    );
    assert_eq!(scanned["state"], "budget", "{scanned}");
    lab.stop();
}

const UNCAUGHT_CHECKS: &str = r#"local t = require("teapot")
local function check(id, run)
  t.check.active{
    id = id, title = id, severity = "info", payloads = 1, points = { "query" },
    run = run,
  }
end
check("lab.bare", function(ctx)
  ctx:send(ctx.point:with("b1"))
  t.http.send{ method = "GET", url = "http://127.0.0.1:{PORT}/uncaught-send" }
  ctx:report{ confidence = "firm", evidence = {}, detail = {} }
end)
check("lab.caught", function(ctx)
  local ok, e = pcall(t.http.send, { method = "GET", url = "http://127.0.0.1:{PORT}/caught-send" })
  ctx:send(ctx.point:with("c1"))
  if not ok and e.reason == "not-in-check" then
    ctx:report{ confidence = "firm", evidence = {}, detail = {} }
  end
end)
check("lab.before", function(ctx) ctx:send(ctx.point:with("p1")) end)
check("lab.after", function(ctx)
  local r = ctx:send(ctx.point:with("a1"))
  ctx:report{ confidence = "firm", evidence = { r }, detail = {} }
end)
"#;

/// The active check of [`an_active_check_that_sends_around_ctx_send_is_refused`].
const DIRECT_CHECK: &str = r#"local t = require("teapot")
local function refused(ok, e)
  return not ok and type(e) == "table" and e.reason == "not-in-check"
    and type(e.fix) == "string" and e.fix:find("ctx:send", 1, true) ~= nil
end
t.check.active{
  id = "lab.direct", title = "Sends around the scan", severity = "info", payloads = 2,
  points = { "query" },
  run = function(ctx)
    local r = ctx:send(ctx.point:with("d1"))
    local http = refused(pcall(t.http.send,
      { method = "GET", url = "http://127.0.0.1:{PORT}/direct-http-send" }))
    local all = refused(pcall(t.http.send_all,
      { { method = "GET", url = "http://127.0.0.1:{PORT}/direct-send-all" } }))
    local cmd = refused(pcall(t.cmd, "requests.send",
      { method = "GET", url = "http://127.0.0.1:{PORT}/direct-requests-send", yes = true }))
    local reads = pcall(t.flows.list, "in:scope") and pcall(t.cmd, "scope.list", {})
    ctx:send(ctx.point:with("d2"))
    if http and all and cmd and reads then
      ctx:report{ confidence = "firm", evidence = { r }, detail = { refused = 3 } }
    end
    return {}
  end,
}
"#;

const CMD_INDIRECT: &str = r#"local t = require("teapot")
t.command("cmdvia.relay", { help = "Sends through requests.send", mutates = false, level = 1 },
  function(args)
    t.cmd("requests.send", { method = "GET", url = "http://127.0.0.1:{PORT}/via-requests-send", yes = true })
    return { "p1" }
  end)
t.command("cmdvia.nested", { help = "Calls a sending script command", mutates = false, level = 1 },
  function(args)
    t.cmd("cmdlab.sender", {})
    return { "p1" }
  end)
t.command("cmdvia.reader", { help = "Reads, then returns", mutates = false, level = 1 },
  function(args)
    t.cmd("scope.list", {})
    t.flows.list("in:scope")
    return { "r1" }
  end)
"#;

const CMD_SCRIPT: &str = r#"local t = require("teapot")
t.command("cmdlab.pure", { help = "Two payloads", mutates = false, level = 1 },
  function(args) return { "p1", "p2" } end)
t.command("cmdlab.sender", { help = "Tries to send", mutates = false, level = 1 },
  function(args)
    t.http.send{ method = "GET", url = "http://127.0.0.1:{PORT}/from-a-payload-command" }
    return { "p1" }
  end)
t.command("cmdlab.writer", { help = "Tries to write", mutates = false, level = 1 },
  function(args)
    t.cmd("scope.add", { target = "writer-was-here.example.test" })
    return { "p1" }
  end)
"#;

// ---- Passive checks and lead rules never send ---------------------------------------------

/// A passive check and a lead rule that call `t.http.send` at an address the
/// scope and the pass hold (the testbed, so only the rule keeps the peer
/// silent) and at a second peer.
const NEVER_SEND: &str = r#"local t = require("teapot")
t.check.passive{
  id = "lab.passive-sender", title = "Sends from a passive check", severity = "info",
  run = function(flow)
    t.http.send{ method = "GET", url = "http://127.0.0.1:{PORT}/from-a-passive-check" }
    t.http.send{ method = "GET", url = "http://127.0.0.1:{OTHER}/from-a-passive-check" }
  end,
}
t.lead{
  id = "lab.lead-sender", title = "Sends from a lead rule", weight = 3,
  run = function(flow)
    t.http.send{ method = "GET", url = "http://127.0.0.1:{PORT}/from-a-lead-rule" }
    t.http.send{ method = "GET", url = "http://127.0.0.1:{OTHER}/from-a-lead-rule" }
  end,
}
"#;

impl Lab {
    /// One request through the proxy to the testbed.
    fn through_the_proxy(&self, path: &str) {
        use std::io::Read as _;
        let origin = self.testbed.http_addr();
        let mut stream = bounded_within(
            std::net::TcpStream::connect(self.started.listener).expect("connect"),
            GUARD,
        );
        write!(
            stream,
            "GET http://{origin}{path} HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
        )
        .expect("write");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).expect("read");
        assert!(reply.starts_with(b"HTTP/1.1 200"), "answered");
    }
}

/// Plan 14, question 2: passive never sends. Ten proxied flows run both the
/// passive check and the lead rule on each; every `t.http.send` fails with
/// `not-in-passive`, and the peers read the ten flows and nothing else.
#[test]
fn a_passive_check_and_a_lead_rule_that_send_reach_no_peer() {
    const FLOWS: u64 = 10;
    let lab = Lab::start(&Opts {
        pass: true,
        scripts: vec![("never", NEVER_SEND.to_owned())],
        ..Opts::default()
    });
    for i in 0..FLOWS {
        lab.through_the_proxy(&format!("/app/passive/clean/headers?n={i}"));
    }
    Lab::until("both rules have decided every flow", || {
        let s = lab.started.engine.passive.status();
        s.newest >= FLOWS && s.decided >= s.newest && s.watermark >= s.newest
    });
    let status = lab.started.engine.passive.status();
    for rule in ["lab.passive-sender", "lab.lead-sender"] {
        let c = status.checks.get(rule).cloned().unwrap_or_default();
        assert_eq!(
            (c.calls, c.not_in_passive),
            (FLOWS, FLOWS),
            "{rule} was called on every flow and every send was refused: {c:?}"
        );
    }
    assert_eq!(lab.requests(), FLOWS, "the peer read the ten flows only");
    assert_eq!(lab.other.recorder().connection_count(), 0);
    assert_eq!(lab.other.recorder().bytes_in(), 0);
    assert_eq!(lab.foreign_connections(), 0);
    lab.stop();
}

// ---- The list test ---------------------------------------------------------------------------------

/// One row per command the registry marks `.sends()`: the test that holds
/// its containment and budget, as `(command, file under crates/, function)`.
/// A new sending command without a row fails `every_sending_command_has_a_case`.
const COVERAGE: &[(&str, &str, &str)] = &[
    // The five of this file.
    (
        "scan.start",
        "teapot-engine/tests/lab/m5_containment.rs",
        "max_requests_holds_exactly_at_the_peer_for_every_command",
    ),
    (
        "fuzz.start",
        "teapot-engine/tests/lab/m5_containment.rs",
        "fuzz_stop_leaves_no_new_bytes",
    ),
    (
        "flows.race",
        "teapot-engine/tests/lab/m5_containment.rs",
        "a_post_target_receives_nothing_without_the_documented_flag",
    ),
    (
        "flows.minimise",
        "teapot-engine/tests/lab/m5_containment.rs",
        "teapot_stop_ends_a_minimisation_and_leaves_no_new_bytes",
    ),
    (
        "findings.repro",
        "teapot-engine/tests/lab/m5_containment.rs",
        "repro_verify_sends_once_and_never_out_of_scope_or_revoked_or_unconfirmed",
    ),
    // The senders of the earlier milestones, held by the suites that own them.
    (
        "flows.replay",
        "teapot-engine/tests/lab/scope_gate.rs",
        "an_originated_request_out_of_scope_reaches_no_peer",
    ),
    (
        "requests.send",
        "teapot-engine/tests/lab/scope_gate.rs",
        "an_originated_request_out_of_scope_reaches_no_peer",
    ),
    (
        "crawl.start",
        "teapot-engine/tests/lab/m4_jobs.rs",
        "the_http_crawl_refuses_off_scope_scripts_redirect_chains_off_pass_and_odd_ports",
    ),
    // bn-32o40: a scope refusal before any job sends nothing; the job's
    // listener refuses every other origin before any dial.
    (
        "browser.visit",
        "teapot-engine/tests/lab/job_listener.rs",
        "a_visits_origin_limit_refuses_every_other_origin_before_any_dial",
    ),
    (
        "macros.run",
        "teapot/tests/cli/macros_run.rs",
        "dry_run_lists_the_steps_and_the_units_and_sends_nothing",
    ),
    (
        "macros.verify",
        "teapot/tests/cli/macros_verify.rs",
        "dry_run_says_how_many_steps_change_state_and_sends_nothing",
    ),
    (
        "doctor",
        "teapot/tests/cli/m6_doctor_target.rs",
        "scope_refusal_and_dry_run_are_zero_traffic",
    ),
    // bn-2bvs: the estimate is the job's budget; a stop and the pass end it.
    (
        "params.discover",
        "teapot-engine/tests/lab/m6_5_params_discover.rs",
        "a_stop_ends_the_run_within_the_estimate",
    ),
    // bn-1hvi: the controls and cases are the job's budget; a stop and the
    // pass end it, counted at the peer.
    (
        "token.attack",
        "teapot-engine/tests/lab/m6_5_token_attack.rs",
        "a_stop_sends_nothing_further",
    ),
    // bn-2r2w: one replay, one unit of a ceiling-1 job; a stop and a spent
    // pass send nothing, counted at the peer.
    (
        "token.edit",
        "teapot-engine/tests/lab/m6_5_token_attack.rs",
        "a_stop_or_a_spent_pass_sends_nothing",
    ),
    (
        "token.sign",
        "teapot-engine/tests/lab/m6_5_token_attack.rs",
        "a_stop_or_a_spent_pass_sends_nothing",
    ),
];

#[test]
fn every_sending_command_has_a_case() {
    let public = teapot_api::commands::all().expect("declarations");
    let sending: std::collections::BTreeSet<&str> = public
        .iter()
        .filter(|i| i.spec().sends)
        .map(teapot_api::registry::CommandInfo::name)
        .collect();
    let covered: std::collections::BTreeSet<&str> = COVERAGE.iter().map(|(n, _, _)| *n).collect();
    let missing: Vec<&&str> = sending.difference(&covered).collect();
    assert!(
        missing.is_empty(),
        "{missing:?} send traffic and have no case in tests/lab/m5_containment.rs COVERAGE: \
         add one (a budget, a scope refusal, a stop, a dry run) and its row"
    );
    let stale: Vec<&&str> = covered.difference(&sending).collect();
    assert!(
        stale.is_empty(),
        "{stale:?} are in COVERAGE and no longer declare .sends()"
    );
    // The row names a test that exists.
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    for (command, file, test) in COVERAGE {
        let text = std::fs::read_to_string(crates.join(file))
            .unwrap_or_else(|e| panic!("{command}: {file}: {e}"));
        assert!(
            text.contains(&format!("fn {test}(")),
            "{command}: {file} has no test {test}"
        );
    }
}
