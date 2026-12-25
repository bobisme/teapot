//! `teapot authz compare` against a real engine on loopback (bn-yur1).
//!
//! admin, alice and bob log in to the testbed out of band; their `sid`
//! cookies become sessions; their flows are recorded with
//! `requests send --session NAME`; then the comparison runs as a job. The
//! planted catalogue (`teapot_testbed::endpoints::app::planted`) decides
//! what each cell must be: the IDOR order read as alice is `same`, the
//! invoice and admin controls are `denied`, the challenge fixture
//! `blocked`. No cookie, header value or password is printed, stored in a
//! job row, an audit row or a result row.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::commands::all;
use teapot_api::commands::guide::command_of;
use teapot_api::registry::error_schema;
use teapot_store::lock::EngineLock;
use teapot_store::project::ProjectDir;
use teapot_testbed::server::Testbed;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::exit_codes::{code, stderr, stdout};
use crate::json_schema::check;
use teapot_test_support::sock::bounded_within;

/// Hang guard.
const GUARD: Duration = Duration::from_secs(30);

/// Held by every test that reads the testbed's orders (`/app/api/orders/{id}`)
/// through a compare or asserts on a compare of them: an order's
/// `fetched_at` and `request_id` come from the process-wide `orders_read`
/// counter, so another test's read between the two references and the
/// candidate can make a cell `different`. Taken after
/// [`crate::macros_run::ORDERS`] when a test holds both.
static ORDER_READS: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Holds [`ORDER_READS`] for the caller's scope.
pub fn order_reads() -> std::sync::MutexGuard<'static, ()> {
    ORDER_READS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// carol's `Authorization` value: never printed, never sent as another
/// session.
const HEADER_MARK: &str = "MARKER-authz-header-5c1e9a07d2";

const USERS: [(&str, &str); 3] = [
    ("admin", "admin-pass-1"),
    ("alice", "alice-pass-1"),
    ("bob", "bob-pass-1"),
];

/// The testbed world (bn-10kq's `authz_matrix.rs` reuses it).
pub struct World {
    tmp: tempfile::TempDir,
    testbed: Testbed,
    /// Each user's `sid`, to look for in every output.
    sids: Vec<String>,
}

/// `teapot <args> --project <project>` with a private HOME, PATH and XDG
/// directories under `root`, no inherited teapot settings (bn-10kq: shared
/// with `authz_matrix.rs`'s offline projects).
pub fn teapot_command(root: &Path, project: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
    cmd.args(args)
        .arg("--project")
        .arg(project)
        .env("HOME", root)
        // Marks every process the world starts: the environment survives a
        // fork and a change of parent (m6_5_release.rs finds them by it).
        .env("TEAPOT_TEST_WORLD", root)
        .env("PATH", root.join("bin"))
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

fn exchange(at: SocketAddr, request: &str) -> String {
    let mut stream = bounded_within(TcpStream::connect(at).expect("connect"), GUARD);
    stream.write_all(request.as_bytes()).expect("write");
    let mut got = Vec::new();
    stream.read_to_end(&mut got).expect("read");
    String::from_utf8_lossy(&got).into_owned()
}

/// Logs `user` in; the `sid` value.
fn log_in(at: SocketAddr, user: &str, password: &str) -> String {
    let form = exchange(
        at,
        &format!("GET /app/login HTTP/1.1\r\nHost: {at}\r\nConnection: close\r\n\r\n"),
    );
    let marker = "name=\"csrf_token\" value=\"";
    let start = form.find(marker).expect("a token") + marker.len();
    let token = &form[start..start + form[start..].find('"').expect("quote")];
    let body = format!("username={user}&password={password}&csrf_token={token}&next=%2Fapp%2F");
    let posted = exchange(
        at,
        &format!(
            "POST /app/login HTTP/1.1\r\nHost: {at}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    assert!(posted.starts_with("HTTP/1.1 302"), "{posted}");
    let line = posted
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie: sid="))
        .expect("a session cookie");
    let value = &line["set-cookie: sid=".len()..];
    value.split(';').next().expect("value").trim().to_owned()
}

impl World {
    /// A project; admin, alice and bob logged in (cookie sessions); carol,
    /// a header session on the testbed's origin; `eve` paused (written
    /// offline); an engine under a pass for the testbed, everything in
    /// scope.
    pub fn new() -> Self {
        Self::with_config(&[])
    }

    fn with_config(config: &[(&str, &str)]) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run"] {
            fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let testbed = Testbed::start().expect("testbed");
        let mut world = Self {
            tmp,
            testbed,
            sids: Vec::new(),
        };
        let out = world.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        for (key, value) in config {
            let out = world.run(&["config", "set", key, value]);
            assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        }
        let at = world.testbed.http_addr();
        for (user, password) in USERS {
            let sid = log_in(at, user, password);
            let file = world.root().join(format!("{user}-sid.txt"));
            fs::write(&file, format!("{sid}\n")).expect("sid file");
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).expect("chmod");
            let cookie = format!("sid=@{}", file.display());
            let (exit, value) = world.json(&[
                "sessions",
                "create",
                user,
                "--domain",
                "127.0.0.1",
                "--cookie",
                &cookie,
            ]);
            assert_eq!(exit, 0, "{value:#}");
            world.sids.push(sid);
        }
        let origin = world.origin();
        let out = world.run_with(
            &[
                "sessions",
                "create",
                "carol",
                "--origin",
                &origin,
                "--header",
                "Authorization: -",
                "--json",
            ],
            Some(&format!("Bearer {HEADER_MARK}\n")),
        );
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        {
            let dir = ProjectDir::new(world.project());
            let acquired = dir.acquire("test").expect("project");
            let mut conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
            let mut eve = teapot_core::session::Session::new(
                teapot_core::session::SessionName::new("eve").expect("name"),
                time::macros::datetime!(2026-11-19 10:00:00 UTC),
            );
            eve.state = teapot_core::session::SessionState::paused("logged out twice", Vec::new())
                .expect("paused");
            teapot_store::sessions::save(&mut conn, &eve).expect("save");
        }
        world.write_pass();
        world.start();
        let (exit, value) = world.json(&["scope", "add", "127.0.0.1"]);
        assert_eq!(exit, 0, "{value:#}");
        world
    }

    /// Starts the engine under the pass (again, after `proxy stop`).
    pub fn start(&self) {
        let (exit, value) = self.json(&[
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--pass",
            &self.pass_path().to_string_lossy(),
        ]);
        assert_eq!(exit, 0, "{value:#}");
    }

    pub fn root(&self) -> &Path {
        self.tmp.path()
    }

    pub fn project(&self) -> PathBuf {
        self.root().join("p")
    }

    fn origin(&self) -> String {
        format!("http://{}", self.testbed.http_addr())
    }

    /// `path` on the testbed's origin (bn-2bre: the M4 exit test).
    pub(crate) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.origin())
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
            "format = 1\nid = \"teapot-authz-compare-cli\"\nname = \"teapot authz compare cli tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-yur1\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"testbed\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = [{}]\n",
            stamp(now - time::Duration::hours(1)),
            stamp(now + time::Duration::days(1)),
            self.testbed.http_addr().port(),
        );
        let path = self.pass_path();
        fs::write(&path, text).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    fn command(&self, args: &[&str]) -> Command {
        teapot_command(self.root(), &self.project(), args)
    }

    pub fn run(&self, args: &[&str]) -> Output {
        self.run_with(args, None)
    }

    fn run_with(&self, args: &[&str], input: Option<&str>) -> Output {
        let mut cmd = self.command(args);
        let Some(input) = input else {
            return cmd.output().expect("teapot runs");
        };
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("teapot runs");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(input.as_bytes())
            .expect("write stdin");
        child.wait_with_output().expect("teapot ends")
    }

    /// With `--json`: the exit code and the envelope.
    pub fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        let text = if matches!(code(&out), 0 | 3) {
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

    /// `args` as JSON, checked against the published schema.
    pub fn checked(&self, args: &[&str]) -> (i32, Value) {
        let (exit, value) = self.json(args);
        let infos = all().expect("registry");
        let line = format!("teapot {}", args.join(" "));
        let info = command_of(&infos, &line).expect("a command");
        let schema = if matches!(exit, 0 | 3) {
            info.schema().result.clone()
        } else {
            error_schema()
        };
        let errors = check(&schema, &value);
        assert!(errors.is_empty(), "{line}: {errors:#?}\n{value:#}");
        (exit, value)
    }

    /// `requests send GET <path> --session <session>`: the flow id.
    pub fn record(&self, session: &str, path: &str) -> u64 {
        let url = self.url(path);
        let (exit, value) = self.json(&["requests", "send", "GET", &url, "--session", session]);
        assert_eq!(exit, 0, "{value:#}");
        value["sent"]["flow"].as_u64().expect("a flow")
    }

    /// `sessions set USER --identity USER,USER@...`: the testbed user's
    /// name and e-mail, declared (bn-28z2).
    pub fn declare(&self, user: &str) {
        let values = format!(
            "{user},{}",
            teapot_testbed::endpoints::app::identity::email(user)
        );
        let (exit, value) = self.json(&["sessions", "set", user, "--identity", &values]);
        assert_eq!(exit, 0, "{value:#}");
    }

    /// `authz compare <args> --wait` as JSON, checked.
    pub fn compare(&self, args: &[&str]) -> (i32, Value) {
        let mut all = vec!["authz", "compare"];
        all.extend_from_slice(args);
        self.checked(&all)
    }

    /// Open the store after the live engine has settled its writer's accepted
    /// records. A direct SQLite read can see a batch before it commits.
    pub fn store(&self) -> teapot_store::annotate::Connection {
        let dir = ProjectDir::new(self.project());
        if EngineLock::holder(&dir.lock_path())
            .expect("lock readable")
            .is_some()
        {
            let out = self.run(&["flows", "list", "--limit", "1", "--json"]);
            assert_eq!(code(&out), 0, "wait for store: {}", stderr(&out));
        }
        teapot_store::open::open_read(&dir).expect("open")
    }

    /// The job rows once no `authz-compare` job is `running` (hang guard).
    fn jobs(&self) -> Vec<teapot_store::jobs::JobRow> {
        let began = std::time::Instant::now();
        loop {
            let rows =
                teapot_store::jobs::list(&self.store(), &teapot_store::jobs::JobFilter::default())
                    .expect("jobs");
            if rows
                .iter()
                .all(|j| j.kind != "authz-compare" || j.state != "running")
                || began.elapsed() > GUARD
            {
                return rows;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Every stored result row of `job`.
    fn results(&self, job: u64) -> Vec<teapot_store::authz::ResultRow> {
        teapot_store::authz::by_job(&self.store(), job, 1000).expect("rows")
    }

    fn assert_audit_no_value(&self) {
        let audit = teapot_store::audit::recent(&self.store(), 1000).expect("audit");
        self.assert_no_value("audit", &format!("{audit:?}"));
    }

    /// No session value in `text`.
    pub fn assert_no_value(&self, what: &str, text: &str) {
        for sid in &self.sids {
            assert!(!text.contains(sid.as_str()), "a cookie in {what}: {text}");
        }
        assert!(
            !text.contains(HEADER_MARK),
            "a header value in {what}: {text}"
        );
        for (_, password) in USERS {
            assert!(!text.contains(password), "a password in {what}: {text}");
        }
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.command(&["proxy", "stop", "--timeout", "10"]).output();
    }
}

/// The rows of a comparison's result.
fn rows(value: &Value) -> Vec<Value> {
    value["comparison"]["rows"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

/// The row of `flow` as `session`.
fn cell<'a>(rows: &'a [Value], flow: u64, session: &str) -> &'a Value {
    rows.iter()
        .find(|r| r["flow"] == flow && r["session"] == session)
        .unwrap_or_else(|| panic!("no row for flow {flow} as {session}: {rows:#?}"))
}

// ---- tests ------------------------------------------------------------------------------------

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine, the planted catalogue: every class in order, then where values must not be"
)]
fn the_planted_idor_is_same_the_controls_denied_and_no_value_is_shown() {
    let _reads = order_reads();
    let w = World::new();
    let order = w.record("bob", "/app/api/orders/1003");
    let invoice = w.record("bob", "/app/api/invoices/1003");
    let users = w.record("admin", "/app/api/admin/users");
    // carol (a header session) reads the public catalog.
    let catalog = w.record("carol", "/app/api/catalog");
    let anonymous = w.record("anon", "/app/api/me");

    // The dry run: units per flow, nothing sent. Four flows have a
    // reference (2 + one per other session); the anonymous one is skipped.
    let (exit, dry) = w.compare(&[
        "path:/app/api/",
        "--sessions",
        "alice,bob,anon",
        "--dry-run",
    ]);
    assert_eq!(exit, 0, "{dry:#}");
    let c = &dry["comparison"];
    assert_eq!(c["flows"], 5, "{dry:#}");
    assert_eq!(c["skipped_no_reference"], 1, "{dry:#}");
    // order, invoice (bob): 2 + 2; users (admin): 2 + 3; catalog (carol):
    // 2 + 3.
    assert_eq!(c["units"], 4 + 4 + 5 + 5, "{dry:#}");
    assert_eq!(c["sent"], 0);
    assert!(c["job"].is_null(), "{dry:#}");
    let text = stdout(&w.run(&[
        "authz",
        "compare",
        "path:/app/api/",
        "--sessions",
        "alice,bob,anon",
        "--dry-run",
    ]));
    assert!(text.contains("units left"), "{text}");

    let (exit, value) = w.compare(&[
        "path:/app/api/",
        "--sessions",
        "alice,bob,anon,eve",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let got = rows(&value);
    // The IDOR: bob's order as alice is the reference's answer.
    let idor = cell(&got, order, "alice");
    assert_eq!(idor["class"], "same", "{idor:#}");
    // bn-32pm, bn-1ohf: the matrix's word for the cell is `seen-only-as`
    // (the order is seen only in bob's traffic): the compare waited for
    // the site map, so it is never `check` here.
    assert_eq!(idor["surprise"], "seen-only-as", "{idor:#}");
    assert!(
        idor["note"]
            .as_str()
            .is_some_and(|n| n.starts_with("seen-only-as:")),
        "{idor:#}"
    );
    let diff = idor["diff"].as_str().expect("a diff command");
    assert!(diff.starts_with("teapot flows diff "), "{diff}");
    assert_eq!(cell(&got, order, "anon")["class"], "denied");
    // The controls.
    assert_eq!(cell(&got, invoice, "alice")["class"], "denied");
    assert_eq!(cell(&got, users, "alice")["class"], "denied");
    assert_eq!(cell(&got, users, "bob")["class"], "denied");
    assert_eq!(cell(&got, users, "anon")["class"], "denied");
    // The public catalog: everyone gets it, and anonymous too: `public`.
    let public = cell(&got, catalog, "bob");
    assert_eq!(public["class"], "same", "{public:#}");
    assert_eq!(public["surprise"], "public", "{public:#}");
    assert!(
        public["note"]
            .as_str()
            .is_some_and(|n| n.starts_with("public:")),
        "{public:#}"
    );
    // No reference session: skipped, nothing sent for it.
    assert_eq!(cell(&got, anonymous, "alice")["class"], "skipped");
    assert_eq!(
        cell(&got, anonymous, "alice")["reason"],
        "no-reference-session"
    );
    // The paused session's column is skipped.
    for flow in [order, invoice, users, catalog] {
        let paused = cell(&got, flow, "eve");
        assert_eq!(paused["class"], "skipped", "{paused:#}");
        assert_eq!(paused["reason"], "session-paused", "{paused:#}");
        assert!(paused["candidate"].is_null(), "a paused session sent");
    }
    // The reference session has no row of its own.
    assert!(
        got.iter()
            .all(|r| !(r["flow"] == order && r["session"] == "bob"))
    );
    let job = value["comparison"]["job"].as_u64().expect("a job");
    assert_eq!(value["comparison"]["state"], "completed", "{value:#}");

    // carol's Authorization never went as alice: the candidate flow of
    // carol's catalog request carries alice's cookie only.
    let as_alice = cell(&got, catalog, "alice")["candidate"]
        .as_u64()
        .expect("sent as alice");
    let (exit, shown) = w.json(&["flows", "show", &as_alice.to_string(), "--raw"]);
    assert_eq!(exit, 0, "{shown:#}");
    assert!(!shown.to_string().contains(HEADER_MARK), "{shown:#}");

    // The rows are stored for the matrix, without a value.
    let stored = w.results(job);
    assert_eq!(stored.len(), got.len(), "{stored:#?}");
    for (record, reply) in stored.iter().zip(&got) {
        assert_eq!(reply["flow"].as_u64(), record.flow);
        assert_eq!(reply["shape_key"], record.shape_key);
        assert_eq!(reply["session"], record.session);
        assert_eq!(reply["class"], record.class);
        assert_eq!(reply["candidate"].as_u64(), record.candidate_flow);
        assert_eq!(
            reply["references"],
            serde_json::json!(record.reference_flows)
        );
    }
    let idor_row = stored
        .iter()
        .find(|r| r.flow == Some(order) && r.session == "alice")
        .expect("the idor row");
    assert_eq!(idor_row.class, "same");
    assert_eq!(idor_row.reference_flows.len(), 2);
    let job_row = w
        .jobs()
        .into_iter()
        .find(|j| j.id == job)
        .expect("the job row");
    assert_eq!(job_row.kind, "authz-compare");

    // The text: one line per flow and session, the summary, the mark.
    let out = w.run(&[
        "authz",
        "compare",
        "path:/app/api/orders",
        "--sessions",
        "alice,anon",
        "--wait",
    ]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("same"), "{text}");
    // bn-32pm, bn-1ohf: the matrix's word, one word.
    assert!(
        text.contains("seen-only-as: the site map saw it only"),
        "{text}"
    );
    assert!(text.contains("teapot flows diff "), "{text}");
    assert!(
        text.contains("1 same, 0 different, 1 denied, 0 blocked, 0 skipped"),
        "{text}"
    );

    // An unknown session: exit 1, the fix names `sessions list`.
    let (exit, unknown) = w.compare(&["--sessions", "mallory", "--wait"]);
    assert_eq!(exit, 1, "{unknown:#}");

    // Nowhere a value: text, JSON, errors, audit, job rows, result rows.
    w.assert_no_value("text", &text);
    w.assert_no_value("json", &value.to_string());
    w.assert_no_value("dry run", &dry.to_string());
    w.assert_no_value("error", &unknown.to_string());
    w.assert_audit_no_value();
    w.assert_no_value("jobs", &format!("{:?}", w.jobs()));
    w.assert_no_value("results", &format!("{stored:?}"));
}

#[test]
#[should_panic(expected = "a header value in audit")]
fn the_audit_check_catches_a_marker_queued_by_the_last_command() {
    let w = World::with_config(&[("writer.batch-ms", "60000")]);
    let flow = w.record("anon", "/app/api/catalog");
    // A finding target is recorded as typed (`Kept`; bn-13yf round 10: a
    // note has no class and is recorded as its size). Its audit row is
    // queued by the engine, so the writer's batch can still hold the row
    // when the command answers.
    let _ = flow;
    let out = w.run(&["findings", "show", HEADER_MARK]);
    assert_ne!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    w.assert_audit_no_value();
}

/// bn-1ohf: browse as bob and compare at once: the site map folds behind
/// the writer, and the compare waits for it to reach the newest flow
/// written when it started, so the IDOR cell is `seen-only-as` every time,
/// never `check`, and the answer carries no "site map behind" advice.
#[test]
fn the_idor_cell_is_seen_only_as_when_the_compare_starts_right_after_browsing() {
    let _reads = order_reads();
    let w = World::new();
    let order = w.record("bob", "/app/api/orders/1003");
    let (exit, value) = w.compare(&["path:/app/api/orders", "--sessions", "alice", "--wait"]);
    assert_eq!(exit, 0, "{value:#}");
    let got = rows(&value);
    let idor = cell(&got, order, "alice");
    assert_eq!(idor["class"], "same", "{idor:#}");
    assert_eq!(idor["surprise"], "seen-only-as", "{idor:#}");
    let advice = value["advice"].to_string();
    assert!(!advice.contains("sitemap-behind"), "{advice}");
}

#[test]
fn the_challenge_fixture_is_blocked_and_nothing_is_sent_as_the_candidates() {
    let w = World::new();
    // The fixture challenges the first three requests of a client: the
    // recording and both references.
    let challenged = w.record("bob", "/app/challenge?client=authz");
    let (exit, value) = w.compare(&["path:/app/challenge", "--sessions", "alice,anon", "--wait"]);
    assert_eq!(exit, 0, "{value:#}");
    let got = rows(&value);
    for session in ["alice", "anon"] {
        let row = cell(&got, challenged, session);
        assert_eq!(row["class"], "blocked", "{row:#}");
        assert_eq!(row["reason"], "reference-challenge", "{row:#}");
        assert!(row["candidate"].is_null(), "{row:#}");
    }
    assert_eq!(
        value["comparison"]["sent"], 2,
        "only the references went: {value:#}"
    );
}

#[test]
fn max_requests_ends_the_job_and_the_rest_is_skipped() {
    let _reads = order_reads();
    let w = World::new();
    let first = w.record("bob", "/app/api/orders/1003");
    let second = w.record("bob", "/app/api/invoices/1003");
    // Newest first: the invoice flow takes the three units (2 + alice);
    // anon and the order flow are past the budget.
    let (exit, value) = w.compare(&[
        "path:/app/api/",
        "--sessions",
        "alice,anon",
        "--max-requests",
        "3",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let c = &value["comparison"];
    assert_eq!(c["sent"], 3, "{value:#}");
    assert_eq!(c["state"], "budget", "{value:#}");
    let got = rows(&value);
    assert_eq!(cell(&got, second, "alice")["class"], "denied");
    assert_eq!(cell(&got, second, "anon")["reason"], "job-ended");
    assert_eq!(cell(&got, first, "alice")["reason"], "job-ended");
}

#[test]
fn without_wait_the_job_runs_in_the_engine_and_stores_its_rows() {
    let _reads = order_reads();
    let w = World::new();
    let order = w.record("bob", "/app/api/orders/1003");
    let (exit, value) = w.compare(&["path:/app/api/orders", "--sessions", "alice"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["comparison"]["state"], "running", "{value:#}");
    let job = value["comparison"]["job"].as_u64().expect("a job");
    // The job's row is written by its own thread after the command
    // answered: wait for it to exist (hang guard), then for it to end.
    let began = std::time::Instant::now();
    let row = loop {
        if let Some(row) = w.jobs().into_iter().find(|j| j.id == job) {
            break row;
        }
        assert!(began.elapsed() < GUARD, "the job row was never written");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(row.state, "completed", "{row:?}");
    let stored = w.results(job);
    assert_eq!(stored.len(), 1, "{stored:?}");
    assert_eq!(stored[0].flow, Some(order));
    assert_eq!(stored[0].class, "same");
}

#[test]
fn waiting_authz_compare_outlives_a_disconnected_caller() {
    let w = World::new();
    // Hold the first replay at the origin. Disconnect while it is in flight,
    // then release it; later replays answer immediately.
    let flow = w.record("bob", "/slow?chunk=64&delay_ms=0");
    let first = w.testbed.recorder().hold_next_request("GET /slow");
    let before = w.testbed.recorder().request_count();
    let (exit, status) = w.json(&["proxy", "status"]);
    assert_eq!(exit, 0, "{status:#}");
    let socket = PathBuf::from(
        status["proxy"]["engine"]["control_socket"]
            .as_str()
            .expect("socket"),
    );
    let (control, caller) = crate::scan::waiting_caller(
        &socket,
        "authz.compare",
        serde_json::json!({"filter": ["path:/slow"], "sessions": "alice", "wait": true}),
    );
    let list = || {
        let (exit, value) = w.json(&["jobs", "list", "--kind", "authz-compare"]);
        assert_eq!(exit, 0, "{value:#}");
        value
    };
    let id = crate::scan::wait_for_job(list, "authz-compare", "running");
    assert!(
        first.wait_entered(GUARD),
        "the first replay never reached the origin"
    );
    assert_eq!(w.testbed.recorder().request_count(), before + 1);
    control.shutdown(std::net::Shutdown::Both).expect("hang up");
    caller.join().expect("caller");
    first.release();
    assert_eq!(
        crate::scan::wait_for_job(list, "authz-compare", "completed"),
        id
    );
    let job = w.jobs().into_iter().find(|row| row.id == id).expect("job");
    assert_eq!(job.end_reason, None);
    assert_eq!(job.counters.sent, 3);
    assert_eq!(w.testbed.recorder().request_count(), before + 3);
    let stored = w.results(id);
    assert_eq!(stored.len(), 1, "{stored:?}");
    assert_eq!(stored[0].flow, Some(flow));
    assert_eq!(stored[0].class, "same");
    assert!(stored[0].candidate_flow.is_some(), "{stored:?}");
}

/// bn-2tqj: the id `authz compare` (no `--wait`) hands out is in
/// `jobs list` at once, as the next command a person types sees it: the
/// job's row is written before the command answers.
#[test]
fn without_wait_the_job_id_is_in_jobs_list_right_after_the_answer() {
    const ROUNDS: usize = 10;
    let _reads = order_reads();
    let w = World::new();
    w.record("bob", "/app/api/orders/1003");
    let mut missed = Vec::new();
    let mut ids = Vec::new();
    for round in 0..ROUNDS {
        let (exit, value) = w.compare(&["path:/app/api/orders", "--sessions", "alice"]);
        let Some(id) = value["comparison"]["job"].as_u64().filter(|_| exit == 0) else {
            missed.push(format!(
                "round {round}: authz compare: exit {exit}: {value}"
            ));
            continue;
        };
        ids.push(id);
        let (exit, list) = w.json(&["jobs", "list", "--kind", "authz-compare"]);
        let listed = list["jobs"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|r| r["id"].as_u64() == Some(id)));
        if exit != 0 || !listed {
            missed.push(format!(
                "round {round}: jobs list: exit {exit}: no {id} in {list}"
            ));
        }
    }
    assert!(missed.is_empty(), "{missed:#?}");
    // Every job ends, completed, with its row (hang guard).
    let rows = w.jobs();
    for id in ids {
        let row = rows.iter().find(|j| j.id == id).expect("the job row");
        assert_eq!(row.state, "completed", "{row:?}");
    }
}

#[test]
fn a_ten_mebibyte_answer_is_compared_within_bounds() {
    let w = World::new();
    let big = w.record("bob", "/large?bytes=10485760");
    let (exit, value) = w.compare(&["path:/large", "--sessions", "alice", "--wait"]);
    assert_eq!(exit, 0, "{value:#}");
    let got = rows(&value);
    let row = cell(&got, big, "alice");
    assert_eq!(row["class"], "same", "{row:#}");
    assert_eq!(row["length"], 10_485_760, "{row:#}");
}

#[test]
fn a_hostile_path_is_escaped_in_text_and_the_row_is_still_reported() {
    let w = World::new();
    let port = w.testbed.http_addr().port();
    // JSON escapes of a right-to-left override and a zero-width space.
    let evil = concat!("\\", "u202e", "\\", "u200b");
    let har = format!(
        r#"{{"log":{{"version":"1.2","creator":{{"name":"t"}},"entries":[
{{"startedDateTime":"2026-11-19T10:00:00Z","request":{{"method":"GET","url":"http://127.0.0.1:{port}/app/api/catalog?x={evil}gnp.exe","httpVersion":"HTTP/1.1","headers":[{{"name":"Host","value":"127.0.0.1:{port}"}}],"bodySize":0}},
 "response":{{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[],"bodySize":2,"content":{{"size":2,"text":"ok"}}}}}}]}}}}"#
    );
    let file = w.root().join("hostile.har");
    fs::write(&file, har).expect("har");
    let (exit, value) = w.json(&["flows", "import", &file.to_string_lossy()]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["import"]["imported"], 1, "{value:#}");
    let out = w.run(&[
        "authz",
        "compare",
        "path:/app/api/catalog",
        "--sessions",
        "alice",
        "--reference",
        "bob",
        "--wait",
    ]);
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text}{}", stderr(&out));
    assert!(text.contains("/app/api/catalog"), "{text}");
    // A URL with a control character is never captured (`flows import`
    // refuses it, as the proxy does); a direction override is, and is shown
    // escaped.
    assert!(
        !text.contains('\u{202e}') && !text.contains('\u{200b}'),
        "{text:?}"
    );
    // JSON carries the path intact.
    let (exit, value) = w.checked(&[
        "authz",
        "compare",
        "path:/app/api/catalog",
        "--sessions",
        "alice",
        "--reference",
        "bob",
        "--dry-run",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let (exit, value) = w.compare(&[
        "path:/app/api/catalog",
        "--sessions",
        "alice",
        "--reference",
        "bob",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let path = rows(&value)[0]["path"].as_str().expect("a path").to_owned();
    assert!(path.contains('\u{202e}'), "{path:?}");
}

#[test]
fn methods_all_asks_and_names_the_state_changing_requests() {
    let w = World::new();
    let url = w.url("/app/api/catalog");
    let (exit, value) = w.json(&[
        "requests",
        "send",
        "POST",
        &url,
        "--session",
        "bob",
        "--body",
        "{}",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    // By default a POST is never sent: it is counted.
    let (exit, dry) = w.compare(&["--sessions", "alice", "--dry-run"]);
    assert_eq!(exit, 0, "{dry:#}");
    assert_eq!(dry["comparison"]["skipped_state_changing"], 1, "{dry:#}");
    assert_eq!(dry["comparison"]["flows"], 0, "{dry:#}");
    // `--methods all` is level 2: without --yes and no terminal, refused,
    // the words naming the state-changing requests per session.
    let (exit, refused) = w.json(&[
        "authz",
        "compare",
        "--sessions",
        "alice",
        "--methods",
        "all",
    ]);
    assert_eq!(exit, 1, "{refused:#}");
    assert_eq!(
        refused["error"]["reason"], "confirmation-required",
        "{refused:#}"
    );
    let message = refused["error"]["message"].as_str().expect("message");
    assert!(
        message.contains("1 state-changing request per session (as alice)"),
        "{message}"
    );
    assert!(
        w.jobs().iter().all(|j| j.kind != "authz-compare"),
        "nothing ran"
    );
    // With --yes it is sent.
    let (exit, value) = w.compare(&["--sessions", "alice", "--methods", "all", "--yes", "--wait"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(
        value["comparison"]["state_changing_per_session"], 1,
        "{value:#}"
    );
    assert_eq!(value["comparison"]["flows"], 1, "{value:#}");
}

// ---- bn-1lsm: the retry rules in the compare ---------------------------------------------------

/// `alicia`'s login macro: the testbed's form as alice, with her own
/// `password` secret.
const ALICIA_LOGIN: &str = r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://TB/app/login"

[[steps.extract]]
name = "login_csrf"
from = "css_selector"
expr = "input[name=csrf_token]"

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://TB/app/login"
headers = [
    ["Content-Type", "application/x-www-form-urlencoded"],
]
body = { text = "username=alice&password={{secret:alicia.password}}&csrf_token={{login_csrf}}&next=/app/account" }
"#;

/// The testbed's logged-out answers: `401` from the API, a redirect to the
/// sign-in page from a page.
const RULE: &str = "status:401 or (status:3xx and res.header:location=\"/app/login\")";

/// `POST /app/login` requests the testbed read (its own recorder: other
/// tests' testbeds do not count).
fn logins_at(testbed: &Testbed) -> usize {
    testbed
        .recorder()
        .connections()
        .iter()
        .flat_map(|c| c.targets.iter())
        .filter(|t| t.starts_with("POST /app/login"))
        .count()
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "two candidates over two flows: the expired one logged in again, the dead one paused"
)]
fn a_candidate_expired_before_the_compare_is_logged_in_once_and_its_cell_is_its_real_class() {
    let _reads = order_reads();
    let w = World::new();
    let at = w.testbed.http_addr();
    let order = w.record("bob", "/app/api/orders/1003");
    let invoice = w.record("bob", "/app/api/invoices/1003");
    // alicia: alice logged in out of band, with a login macro, her password
    // as a secret and the logged-out rule; then expired at the peer.
    let tb = format!("{at}");
    let dir = w.project().join(".teapot/macros");
    fs::create_dir_all(&dir).expect("macros dir");
    fs::write(
        dir.join("login-alicia.toml"),
        ALICIA_LOGIN.replace("TB", &tb),
    )
    .expect("macro");
    let sid = log_in(at, "alice", "alice-pass-1");
    let sid_file = w.root().join("alicia-sid.txt");
    fs::write(&sid_file, format!("{sid}\n")).expect("sid file");
    fs::set_permissions(&sid_file, fs::Permissions::from_mode(0o600)).expect("chmod");
    let password_file = w.root().join("alicia-password.txt");
    fs::write(&password_file, "alice-pass-1").expect("password file");
    fs::set_permissions(&password_file, fs::Permissions::from_mode(0o600)).expect("chmod");
    let cookie = format!("sid=@{}", sid_file.display());
    let secret = format!("password=@{}", password_file.display());
    let origin = w.origin();
    let (exit, created) = w.json(&[
        "sessions",
        "create",
        "alicia",
        "--origin",
        &origin,
        "--domain",
        "127.0.0.1",
        "--cookie",
        &cookie,
        "--secret",
        &secret,
        "--login",
        "login-alicia",
        "--logged-out",
        RULE,
    ]);
    assert_eq!(exit, 0, "{created:#}");
    // nemo: a cookie the testbed never issued, the rule, no login macro: in
    // a job its logged-out answer pauses it.
    let bogus = w.root().join("nemo-sid.txt");
    fs::write(&bogus, "sess-never-issued\n").expect("sid file");
    fs::set_permissions(&bogus, fs::Permissions::from_mode(0o600)).expect("chmod");
    let cookie = format!("sid=@{}", bogus.display());
    let (exit, created) = w.json(&[
        "sessions",
        "create",
        "nemo",
        "--domain",
        "127.0.0.1",
        "--cookie",
        &cookie,
        "--logged-out",
        RULE,
    ]);
    assert_eq!(exit, 0, "{created:#}");
    let expired = exchange(
        at,
        &format!(
            "POST /app/_expire HTTP/1.1\r\nHost: {at}\r\nCookie: sid={sid}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(expired.starts_with("HTTP/1.1 200"), "{expired}");

    let logins = logins_at(&w.testbed);
    let (exit, value) = w.compare(&["path:/app/api/", "--sessions", "alicia,nemo", "--wait"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(
        logins_at(&w.testbed),
        logins + 1,
        "exactly one login at the peer: {value:#}"
    );
    let got = rows(&value);
    // The cell is the class of the answer after the login, not
    // `denied`/`logged-out`: bob's order read as alice is the IDOR.
    let idor = cell(&got, order, "alicia");
    assert_eq!(idor["class"], "same", "{idor:#}");
    assert!(idor["reason"].is_null(), "{idor:#}");
    assert_eq!(idor["status"], 200, "{idor:#}");
    assert!(idor["candidate"].is_u64(), "{idor:#}");
    // The control stays denied, on its own answer, with no second login.
    let control = cell(&got, invoice, "alicia");
    assert_eq!(control["class"], "denied", "{control:#}");
    assert_ne!(control["reason"], "logged-out", "{control:#}");
    // nemo is paused by its first logged-out answer: that cell and every
    // later one is skipped, `session-paused`.
    for flow in [order, invoice] {
        let paused = cell(&got, flow, "nemo");
        assert_eq!(paused["class"], "skipped", "{paused:#}");
        assert_eq!(paused["reason"], "session-paused", "{paused:#}");
    }
    let (exit, nemo) = w.json(&["sessions", "show", "nemo"]);
    assert_eq!(exit, 0, "{nemo:#}");
    assert!(nemo.to_string().contains("paused"), "{nemo:#}");
    w.assert_no_value("the comparison", &value.to_string());
    assert!(!value.to_string().contains(&sid), "alicia's cookie shown");
}

/// bn-28z2 (bug 8 of docs/validation/third-party-2026-12.md): a page that
/// differs between two users only in each one's own name and e-mail is
/// `own-data`, not `same`; a page that shows alice's profile to bob is
/// still `same`, with the reason `other-identity`. Each session's identity
/// comes from its own "who am I" answer (`/app/api/me`), recorded as it.
/// No identity value is in any output.
#[test]
fn own_identity_is_own_data_and_another_users_profile_is_still_flagged() {
    let w = World::new();
    // Their own answers say who they are.
    w.record("alice", "/app/api/me");
    w.record("bob", "/app/api/me");
    let own = w.record("alice", "/app/me/profile");
    let leak = w.record("alice", "/app/people/alice");
    // Review cr-uxh733: only declared values prove own data.
    w.declare("alice");
    w.declare("bob");

    let (exit, value) = w.compare(&["path:/app/me/", "--sessions", "bob,anon", "--wait"]);
    assert_eq!(exit, 0, "{value:#}");
    let got = rows(&value);
    let mine = cell(&got, own, "bob");
    assert_eq!(mine["class"], "own-data", "{mine:#}");
    // Review cr-uxh733: masking explains a cell, it never clears one.
    assert_eq!(mine["surprise"], "own-data", "surprising: {mine:#}");
    assert!(
        mine["note"]
            .as_str()
            .is_some_and(|n| n.contains("not proven")),
        "{mine:#}"
    );
    assert!(
        value["advice"]
            .to_string()
            .contains("\"type\":\"own-data\""),
        "{value:#}"
    );
    // The stored row's proof marker.
    assert_eq!(mine["reason"], "declared-identity", "{mine:#}");
    assert!(
        !value["advice"].to_string().contains("identity-undeclared"),
        "{value:#}"
    );
    // Unmasked, one name and one e-mail apart is above the threshold.
    let similarity = mine["similarity"].as_f64().expect("a similarity");
    assert!((0.95..1.0).contains(&similarity), "{mine:#}");
    let diff = mine["diff"].as_str().expect("a diff command");
    assert!(diff.starts_with("teapot flows diff "), "{diff}");
    assert_eq!(cell(&got, own, "anon")["class"], "denied");
    let c = &value["comparison"];
    assert_eq!(c["counts"]["own_data"], 1, "{value:#}");
    assert_eq!(c["counts"]["same"], 0, "{value:#}");
    assert!(
        c["summary"]
            .as_str()
            .is_some_and(|s| s.starts_with("0 same, 1 own-data, 0 different")),
        "{value:#}"
    );

    // alice's profile as bob: bob's name in the header, alice's card.
    let (exit, leaked) = w.compare(&["path:/app/people/", "--sessions", "bob", "--wait"]);
    assert_eq!(exit, 0, "{leaked:#}");
    let got = rows(&leaked);
    let other = cell(&got, leak, "bob");
    assert_eq!(other["class"], "same", "{other:#}");
    assert_eq!(other["reason"], "other-identity", "{other:#}");
    assert!(other["surprise"].is_string(), "{other:#}");

    // The text names the class; the matrix shows it as `O`.
    let out = w.run(&[
        "authz",
        "compare",
        "path:/app/me/",
        "--sessions",
        "bob",
        "--wait",
    ]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("own-data"), "{text}");
    let (exit, matrix) = w.checked(&["authz", "matrix", "path:/app/me/"]);
    assert_eq!(exit, 0, "{matrix:#}");
    let shown = matrix.to_string();
    assert!(shown.contains("\"state\":\"own-data\""), "{matrix:#}");
    assert!(shown.contains("\"mark\":\"O\""), "{matrix:#}");
    // Kept under --surprising (review cr-uxh733).
    let (exit, flagged) = w.checked(&["authz", "matrix", "path:/app/me/", "--surprising"]);
    assert_eq!(exit, 0, "{flagged:#}");
    assert!(
        flagged.to_string().contains("\"surprise\":\"own-data\""),
        "{flagged:#}"
    );
    let grid = stdout(&w.run(&["authz", "matrix", "path:/app/me/"]));
    assert!(grid.contains("own data"), "the legend: {grid}");

    // No identity value anywhere: the e-mail addresses are only in the
    // pages (the session names are names, not values).
    for (what, output) in [
        ("json", value.to_string()),
        ("leak", leaked.to_string()),
        ("text", text),
        ("matrix", shown),
        ("grid", grid),
    ] {
        for user in ["alice", "bob"] {
            let mail = teapot_testbed::endpoints::app::identity::email(user);
            assert!(!output.contains(&mail), "{mail} in {what}: {output}");
        }
        w.assert_no_value(what, &output);
    }
    w.assert_audit_no_value();
}

/// bn-2xgm: only structured owner evidence clears an `own-data` cell. Each
/// caller's own account (`/app/me/account`: `data.owner` follows the
/// declared identity, the caller's own orders differ, a large catalog is
/// shared) is `own-data` with the reason `owner-evidence`, the evidence in
/// the row (paths and counts), not surprising, and `Oe` in the matrix. The
/// wallet (a `viewer` envelope around one account's data) and the
/// statement (a "Signed in as" banner) stay surprising `own-data`, each
/// with why there is no evidence. No identity value in any output.
#[test]
fn only_structured_owner_evidence_clears_an_own_data_cell() {
    let w = World::new();
    let account = w.record("alice", "/app/me/account");
    let wallet = w.record("alice", "/app/me/wallet");
    let statement = w.record("alice", "/app/me/statement");
    w.declare("alice");
    w.declare("bob");

    let (exit, value) = w.compare(&["path:/app/me/", "--sessions", "bob,anon", "--wait"]);
    assert_eq!(exit, 0, "{value:#}");
    let got = rows(&value);
    let mine = cell(&got, account, "bob");
    assert_eq!(mine["class"], "own-data", "{mine:#}");
    assert_eq!(mine["reason"], "owner-evidence", "{mine:#}");
    assert!(mine["surprise"].is_null(), "cleared: {mine:#}");
    assert!(mine["note"].is_null(), "{mine:#}");
    let owner = &mine["owner"];
    assert_eq!(owner["evidence"], "found", "{mine:#}");
    assert_eq!(owner["path"], "$[key][key]", "{mine:#}");
    assert_eq!(
        owner["fields"],
        serde_json::json!(["$[key][key][key]", "$[key][key][key]"]),
        "{mine:#}"
    );
    // The two orders' ids and totals.
    assert_eq!(owner["changed"], 4, "{mine:#}");
    assert!(owner["protected"].as_u64() > Some(100), "{mine:#}");

    let envelope = cell(&got, wallet, "bob");
    assert_eq!(envelope["class"], "own-data", "{envelope:#}");
    assert_eq!(envelope["reason"], "declared-identity", "{envelope:#}");
    assert_eq!(envelope["surprise"], "own-data", "{envelope:#}");
    assert_eq!(envelope["owner"]["evidence"], "missing", "{envelope:#}");
    assert_eq!(envelope["owner"]["reason"], "envelope-only", "{envelope:#}");
    let banner = cell(&got, statement, "bob");
    assert_eq!(banner["class"], "own-data", "{banner:#}");
    assert_eq!(banner["surprise"], "own-data", "{banner:#}");
    assert_eq!(banner["owner"]["reason"], "not-json", "{banner:#}");

    // The matrix: `Oe`, not surprising; the others stay `O` and flagged.
    let (exit, matrix) = w.checked(&["authz", "matrix", "path:/app/me/account"]);
    assert_eq!(exit, 0, "{matrix:#}");
    let shown = matrix.to_string();
    assert!(shown.contains("\"mark\":\"Oe\""), "{matrix:#}");
    assert!(!shown.contains("\"surprise\":\"own-data\""), "{matrix:#}");
    let (exit, flagged) = w.checked(&["authz", "matrix", "path:/app/me/", "--surprising"]);
    assert_eq!(exit, 0, "{flagged:#}");
    let flagged_text = flagged.to_string();
    assert!(flagged_text.contains("/app/me/wallet"), "{flagged:#}");
    assert!(!flagged_text.contains("/app/me/account"), "{flagged:#}");

    for (what, output) in [("json", value.to_string()), ("matrix", shown)] {
        for user in ["alice", "bob"] {
            let mail = teapot_testbed::endpoints::app::identity::email(user);
            assert!(!output.contains(&mail), "{mail} in {what}: {output}");
        }
        w.assert_no_value(what, &output);
    }
}

/// Review th-2zgsq7 of bn-2xgm: the vault's evidence path runs through a
/// tenant key and an owner field key that are the target's text. The
/// compare shows them as `[key]`, in JSON and in text, never the key.
#[test]
fn owner_evidence_paths_never_show_the_targets_keys() {
    use teapot_testbed::endpoints::app::identity::{ALPHA_MARK, KEY_MARK};
    let w = World::new();
    let vault = w.record("alice", "/app/me/vault");
    w.declare("alice");
    w.declare("bob");
    let args = ["path:/app/me/vault", "--sessions", "bob,anon", "--wait"];
    let (exit, value) = w.compare(&args);
    assert_eq!(exit, 0, "{value:#}");
    let got = rows(&value);
    let mine = cell(&got, vault, "bob");
    assert_eq!(mine["reason"], "owner-evidence", "{mine:#}");
    // tenants, the e-mail-like key, the all-letter key, owner.
    assert_eq!(
        mine["owner"]["path"], "$[key][key][key][key][key]",
        "{mine:#}"
    );
    let fields = mine["owner"]["fields"].as_array().expect("fields");
    assert_eq!(fields.len(), 4, "{mine:#}");
    assert!(
        fields
            .iter()
            .all(|f| f == "$[key][key][key][key][key][key]"),
        "{mine:#}"
    );
    let mut all = vec!["authz", "compare"];
    all.extend_from_slice(&args);
    let out = w.run(&all);
    let text = format!("{}{}", stdout(&out), stderr(&out));
    for (what, output) in [("json", value.to_string()), ("text", text)] {
        assert!(!output.contains(KEY_MARK), "{KEY_MARK} in {what}: {output}");
        // A piece of the key that no hex hash in the output can contain by
        // chance (a bare `7f3a` can: shape keys are random-per-run hashes).
        assert!(
            !output.contains("tenant-7f3a"),
            "the key in {what}: {output}"
        );
        assert!(
            !output.contains(ALPHA_MARK),
            "{ALPHA_MARK} in {what}: {output}"
        );
    }
}

/// Review cr-uxh733 of bn-28z2: values only the target vouches for (each
/// session's "who am I" answer) never prove own data. The profile that is
/// own data with declared identities stays `same`, the cell says
/// `identity-undeclared`, and the compare says once per session what to
/// declare, naming no value.
#[test]
fn a_session_without_a_declared_identity_is_never_own_data_and_the_compare_says_so() {
    let w = World::new();
    w.record("alice", "/app/api/me");
    w.record("bob", "/app/api/me");
    let own = w.record("alice", "/app/me/profile");
    let (exit, value) = w.compare(&["path:/app/me/", "--sessions", "bob", "--wait"]);
    assert_eq!(exit, 0, "{value:#}");
    let got = rows(&value);
    let mine = cell(&got, own, "bob");
    assert_eq!(mine["class"], "same", "{mine:#}");
    assert_eq!(mine["reason"], "identity-undeclared", "{mine:#}");
    assert_eq!(value["comparison"]["counts"]["own_data"], 0, "{value:#}");
    let notices: Vec<&str> = value["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .filter(|a| a["type"] == "identity-undeclared")
        .filter_map(|a| a["message"].as_str())
        .collect();
    for user in ["alice", "bob"] {
        let named = format!("own-data needs a declared identity for {user}");
        assert_eq!(
            notices.iter().filter(|n| n.starts_with(&named)).count(),
            1,
            "{notices:?}"
        );
    }
    let text = stdout(&w.run(&[
        "authz",
        "compare",
        "path:/app/me/profile",
        "--sessions",
        "bob",
        "--wait",
    ]));
    assert!(
        text.contains("own-data needs a declared identity for bob"),
        "{text}"
    );
    for (what, output) in [("json", value.to_string()), ("text", text)] {
        for user in ["alice", "bob"] {
            let mail = teapot_testbed::endpoints::app::identity::email(user);
            assert!(!output.contains(&mail), "{mail} in {what}: {output}");
        }
        w.assert_no_value(what, &output);
    }
}

/// A login macro for `user` that posts a user name and an e-mail field as
/// literals (a hidden field of the target's form, kept with
/// `--keep-literals`), the testbed at `at`.
fn literal_login(at: SocketAddr, user: &str) -> String {
    let mail = teapot_testbed::endpoints::app::identity::email(user).replace('@', "%40");
    format!(
        r#"format = 1

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://{at}/app/login"
headers = [
    ["Content-Type", "application/x-www-form-urlencoded"],
]
body = {{ text = "username={user}&email={mail}&next=/app/account" }}
"#
    )
}

/// Review cr-uxh733 of bn-28z2 (th-15oyzi): a login macro's literal
/// user-name fields can come from the target's own form (a hidden field), so
/// they never prove own data. A session with only those gets the notice
/// naming the fields, never a value; declared with `--identity`, the same
/// page is own data.
#[test]
fn a_login_macros_literal_fields_never_prove_own_data_and_the_notice_names_the_fields() {
    let w = World::new();
    let dir = w.project().join(".teapot/macros");
    fs::create_dir_all(&dir).expect("macros dir");
    for user in ["alice", "bob"] {
        let name = format!("login-{user}");
        fs::write(
            dir.join(format!("{name}.toml")),
            literal_login(w.testbed.http_addr(), user),
        )
        .expect("macro");
        let (exit, set) = w.json(&["sessions", "set", user, "--login", &name]);
        assert_eq!(exit, 0, "{set:#}");
    }
    let own = w.record("alice", "/app/me/profile");
    let (exit, value) = w.compare(&["path:/app/me/profile", "--sessions", "bob", "--wait"]);
    assert_eq!(exit, 0, "{value:#}");
    let got = rows(&value);
    let mine = cell(&got, own, "bob");
    assert_eq!(mine["class"], "same", "the ordinary class: {mine:#}");
    assert_eq!(mine["reason"], "identity-undeclared", "{mine:#}");
    assert_eq!(value["comparison"]["counts"]["own_data"], 0, "{value:#}");
    let notices: Vec<&str> = value["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .filter(|a| a["type"] == "identity-undeclared")
        .filter_map(|a| a["message"].as_str())
        .collect();
    for user in ["alice", "bob"] {
        let named = format!(
            "own-data needs a declared identity for {user} (until then such a page keeps its class); the login macro sends the user-name fields `username`, `email`, so declare them with `teapot sessions set {user} --identity <value>,<value>"
        );
        assert_eq!(
            notices.iter().filter(|n| n.starts_with(&named)).count(),
            1,
            "{notices:?}"
        );
    }
    let text = stdout(&w.run(&[
        "authz",
        "compare",
        "path:/app/me/profile",
        "--sessions",
        "bob",
        "--wait",
    ]));
    assert!(
        text.contains("the login macro sends the user-name fields `username`, `email`"),
        "{text}"
    );

    // Declared with --identity: the same page is own data, no notice.
    w.declare("alice");
    w.declare("bob");
    let (exit, declared) = w.compare(&["path:/app/me/profile", "--sessions", "bob", "--wait"]);
    assert_eq!(exit, 0, "{declared:#}");
    let got = rows(&declared);
    let mine = cell(&got, own, "bob");
    assert_eq!(mine["class"], "own-data", "{mine:#}");
    assert_eq!(mine["reason"], "declared-identity", "{mine:#}");
    assert!(
        !declared["advice"]
            .to_string()
            .contains("identity-undeclared"),
        "{declared:#}"
    );
    for (what, output) in [
        ("json", value.to_string()),
        ("text", text),
        ("declared", declared.to_string()),
    ] {
        for user in ["alice", "bob"] {
            let mail = teapot_testbed::endpoints::app::identity::email(user);
            assert!(!output.contains(&mail), "{mail} in {what}: {output}");
            let encoded = mail.replace('@', "%40");
            assert!(!output.contains(&encoded), "{encoded} in {what}: {output}");
        }
        w.assert_no_value(what, &output);
    }
}

/// Review cr-uxh733 of bn-28z2 (th-254jsq): a captured login body with
/// 20,000 user-like fields whose values are unusable, and 5,000 more that
/// repeat the user's name. The compare stays quick, and the notice names at
/// most four fields and counts the rest.
#[test]
fn a_login_macro_with_twenty_thousand_user_fields_keeps_the_compare_quick_and_the_notice_short() {
    use std::fmt::Write as _;
    let w = World::new();
    let dir = w.project().join(".teapot/macros");
    fs::create_dir_all(&dir).expect("macros dir");
    for user in ["alice", "bob"] {
        let mut body = String::new();
        for i in 0..20_000 {
            write!(body, "&user{i}=x").expect("a string");
        }
        for i in 0..5_000 {
            write!(body, "&login{i}={user}").expect("a string");
        }
        let name = format!("login-{user}");
        let text = literal_login(w.testbed.http_addr(), user)
            .replace("&next=/app/account", &format!("{body}&next=/app/account"));
        fs::write(dir.join(format!("{name}.toml")), text).expect("macro");
        let (exit, set) = w.json(&["sessions", "set", user, "--login", &name]);
        assert_eq!(exit, 0, "{set:#}");
    }
    let own = w.record("alice", "/app/me/profile");
    let started = std::time::Instant::now();
    let (exit, value) = w.compare(&["path:/app/me/profile", "--sessions", "bob", "--wait"]);
    let took = started.elapsed();
    assert_eq!(exit, 0, "{value:#}");
    // Generous: the compare itself is well under a second.
    assert!(took < Duration::from_secs(5), "{took:?}");
    let got = rows(&value);
    assert_eq!(cell(&got, own, "bob")["reason"], "identity-undeclared");
    let notices: Vec<&str> = value["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .filter(|a| a["type"] == "identity-undeclared")
        .filter_map(|a| a["message"].as_str())
        .collect();
    assert_eq!(notices.len(), 2, "{notices:?}");
    for user in ["alice", "bob"] {
        let named = format!(
            "own-data needs a declared identity for {user} (until then such a page keeps its class); the login macro sends the user-name fields `username`, `email`, `login0`, `login1` and many more, so declare them with `teapot sessions set {user} --identity <value>,<value>"
        );
        assert_eq!(
            notices.iter().filter(|n| n.starts_with(&named)).count(),
            1,
            "{notices:?}"
        );
    }
    let all = value.to_string();
    assert!(!all.contains("`login2`"), "{all}");
    assert!(!all.contains("`user0`"), "{all}");
    for user in ["alice", "bob"] {
        let mail = teapot_testbed::endpoints::app::identity::email(user);
        assert!(!all.contains(&mail), "{mail}: {all}");
    }
    w.assert_no_value("json", &all);
}

/// Review cr-uxh733 of bn-28z2 (th-2mu6t8): the target sets bob a token
/// cookie naming a victim, and answers bob with the victim's note. bob's
/// token is the target's word, not bob's identity: the cell is not own
/// data. When the victim is alice's declared id, bob's answer holds it: a
/// leak, surprising.
#[test]
fn a_token_cookie_the_target_set_never_proves_own_data() {
    use teapot_testbed::endpoints::app::identity::VICTIM;
    let w = World::new();
    w.record("alice", "/app/api/me");
    w.record("bob", "/app/api/me");
    // bob learns the badge cookie from the target.
    w.record("bob", "/app/me/badge");
    let note = w.record("alice", "/app/me/note");
    w.declare("alice");
    w.declare("bob");
    let (exit, value) = w.compare(&["path:/app/me/note", "--sessions", "bob", "--wait"]);
    assert_eq!(exit, 0, "{value:#}");
    let got = rows(&value);
    let bob = cell(&got, note, "bob");
    assert_ne!(bob["class"], "own-data", "{bob:#}");
    assert_eq!(bob["class"], "same", "the ordinary class: {bob:#}");
    assert!(bob["surprise"].is_string(), "{bob:#}");
    assert_eq!(value["comparison"]["counts"]["own_data"], 0, "{value:#}");
    // The victim is alice's own id: bob's answer naming it is a leak.
    let values = format!("alice,{VICTIM}");
    let (exit, set) = w.json(&["sessions", "set", "alice", "--identity", &values]);
    assert_eq!(exit, 0, "{set:#}");
    let (exit, again) = w.compare(&["path:/app/me/note", "--sessions", "bob", "--wait"]);
    assert_eq!(exit, 0, "{again:#}");
    let got = rows(&again);
    let bob = cell(&got, note, "bob");
    assert_eq!(bob["reason"], "other-identity", "{bob:#}");
    assert_eq!(bob["surprise"], "other-identity", "{bob:#}");
    for (what, output) in [("first", value.to_string()), ("second", again.to_string())] {
        assert!(!output.contains(VICTIM), "{VICTIM} in {what}: {output}");
        w.assert_no_value(what, &output);
    }
}

/// Review cr-uxh733 of bn-28z2: another user's identity in an answer with
/// enough other changes to read `different` is still a finding: the
/// compare marks it `other-identity`, and the matrix keeps it under
/// `--surprising` with its own mark `L` (text and JSON).
#[test]
fn a_different_answer_with_another_users_identity_is_a_surprising_leak() {
    let w = World::new();
    w.record("alice", "/app/api/me");
    w.record("bob", "/app/api/me");
    let leak = w.record("alice", "/app/people/alice?feed=1");
    let (exit, value) = w.compare(&["path:/app/people/", "--sessions", "bob", "--wait"]);
    assert_eq!(exit, 0, "{value:#}");
    let got = rows(&value);
    let bob = cell(&got, leak, "bob");
    assert_eq!(bob["class"], "different", "{bob:#}");
    assert_eq!(bob["reason"], "other-identity", "{bob:#}");
    assert_eq!(bob["surprise"], "other-identity", "{bob:#}");
    assert!(
        bob["note"]
            .as_str()
            .is_some_and(|n| n.starts_with("other-identity:")),
        "{bob:#}"
    );

    let (exit, matrix) = w.checked(&["authz", "matrix", "path:/app/people/", "--surprising"]);
    assert_eq!(exit, 0, "{matrix:#}");
    let rows = matrix["matrix"]["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 1, "{matrix:#}");
    let row = &rows[0];
    assert_eq!(row["surprising"], true, "{row:#}");
    assert_eq!(
        row["reasons"],
        serde_json::json!(["other-identity"]),
        "{row:#}"
    );
    let shown = row["cells"]
        .as_array()
        .and_then(|cells| cells.iter().find(|c| c["session"] == "bob"))
        .expect("bob's cell");
    assert_eq!(shown["state"], "different", "{shown:#}");
    assert_eq!(shown["mark"], "L", "{shown:#}");
    assert_eq!(shown["reason"], "other-identity", "{shown:#}");
    assert_eq!(shown["surprise"], "other-identity", "{shown:#}");
    assert_eq!(matrix["matrix"]["surprising"], 1, "{matrix:#}");
    let out = w.run(&["authz", "matrix", "path:/app/people/", "--surprising"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let grid = stdout(&out);
    assert!(grid.contains("1 surprising"), "{grid}");
    assert!(
        grid.lines()
            .any(|l| l.starts_with("* GET") && l.split_whitespace().any(|t| t == "L")),
        "the mark: {grid}"
    );
    assert!(grid.contains("other-identity"), "the note line: {grid}");
    assert!(grid.contains("L leak:"), "the legend: {grid}");

    for (what, output) in [
        ("json", value.to_string()),
        ("matrix", matrix.to_string()),
        ("grid", grid),
    ] {
        for user in ["alice", "bob"] {
            let mail = teapot_testbed::endpoints::app::identity::email(user);
            assert!(!output.contains(&mail), "{mail} in {what}: {output}");
        }
        w.assert_no_value(what, &output);
    }
}

/// Lead review of bn-28z2: the compare reads the first MiB of an answer.
/// A page whose first MiB differs only in the caller's own identity and
/// that shows every user's card after it (plain and gzip-coded) is never
/// `own-data`: the identity check was incomplete, and the cell says so
/// (the flag `identity_partial`, beside its own reason: review cr-2htawl).
#[test]
fn an_answer_past_the_read_limit_is_never_own_data() {
    let w = World::new();
    w.record("alice", "/app/me/identity");
    w.record("bob", "/app/me/identity");
    let plain = w.record("alice", "/app/me/directory");
    let coded = w.record("alice", "/app/me/directory?enc=gzip");
    let (exit, value) = w.compare(&[
        "path:/app/me/directory",
        "--all",
        "--sessions",
        "bob",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let got = rows(&value);
    for flow in [plain, coded] {
        let row = cell(&got, flow, "bob");
        assert_ne!(row["class"], "own-data", "{row:#}");
        assert!(
            matches!(row["class"].as_str(), Some("same" | "different")),
            "{row:#}"
        );
        assert_eq!(row["identity_partial"], true, "{row:#}");
        assert_ne!(row["reason"], "identity-partial", "{row:#}");
    }
    assert_eq!(value["comparison"]["counts"]["own_data"], 0, "{value:#}");
}

/// Review cr-2htawl of bn-28z2: a session whose token holds more
/// identity-named claims than the identity keeps (16) has a truncated
/// identity: its cell is flagged `identity_partial`, counted and named in the
/// summary, with advice, and never a silent clean. No value is shown.
#[test]
fn a_session_token_past_the_identity_cap_makes_its_cells_identity_partial() {
    let w = World::new();
    let claims = serde_json::json!({
        "a": {"email": "a@decoy.test", "username": "a-user", "login": "a-login", "upn": "a-upn", "nickname": "a-nick"},
        "b": {"email": "b@decoy.test", "username": "b-user", "login": "b-login", "upn": "b-upn", "nickname": "b-nick"},
        "c": {"email": "c@decoy.test", "username": "c-user", "login": "c-login", "upn": "c-upn", "nickname": "c-nick"},
        "d": {"email": "d@decoy.test", "username": "d-user", "login": "d-login", "upn": "d-upn", "nickname": "d-nick"},
        "zz": {"email": "real.bob@shop.test"},
    });
    let token = teapot_testbed::endpoints::app::passive::jwt("none", &claims);
    // bob's own cookie, plus the token in a header of its own.
    let sid_file = w.root().join("crowd-sid.txt");
    fs::write(&sid_file, format!("{}\n", w.sids[2])).expect("sid file");
    fs::set_permissions(&sid_file, fs::Permissions::from_mode(0o600)).expect("chmod");
    let cookie = format!("sid=@{}", sid_file.display());
    let origin = w.origin();
    let out = w.run_with(
        &[
            "sessions",
            "create",
            "crowd",
            "--origin",
            &origin,
            "--domain",
            "127.0.0.1",
            "--cookie",
            &cookie,
            "--header",
            "X-Token: -",
            "--json",
        ],
        Some(&format!("BEARER {token}\n")),
    );
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let flow = w.record("alice", "/app/me/wallet");
    let (exit, value) = w.compare(&[
        "path:/app/me/wallet",
        "--all",
        "--sessions",
        "crowd",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let got = rows(&value);
    let row = cell(&got, flow, "crowd");
    assert_eq!(row["identity_partial"], true, "{row:#}");
    assert_ne!(row["reason"], "identity-partial", "{row:#}");
    assert!(
        value["comparison"]["counts"]["identity_partial"].as_u64() >= Some(1),
        "{value:#}"
    );
    let advice = |kind: &str| {
        value["advice"]
            .as_array()
            .and_then(|a| a.iter().find(|x| x["type"] == kind))
            .and_then(|x| x["message"].as_str())
            .unwrap_or_default()
            .to_owned()
    };
    assert!(
        advice("compared").contains("(1 identity-partial)"),
        "{value:#}"
    );
    assert!(
        advice("identity-partial").contains("review it"),
        "{value:#}"
    );
    let shown = value.to_string();
    for secret in [
        "real.bob@shop.test",
        "a@decoy.test",
        token.as_str(),
        w.sids[2].as_str(),
    ] {
        assert!(!shown.contains(secret), "a value is shown");
    }
}

/// Review cr-2htawl of bn-28z2 (decision 1): a session whose token holds
/// its e-mail one object past the depth limit has a truncated identity
/// (the value it did not read may be the one that names the user): its
/// cell is flagged `identity_partial` and counted, never a silent clean.
#[test]
fn a_session_token_value_past_the_depth_limit_makes_its_cells_identity_partial() {
    let w = World::new();
    let claims = serde_json::json!({"a": {"b": {"c": {"email": "real.bob@shop.test"}}}});
    let token = teapot_testbed::endpoints::app::passive::jwt("none", &claims);
    let sid_file = w.root().join("deep-sid.txt");
    fs::write(&sid_file, format!("{}\n", w.sids[2])).expect("sid file");
    fs::set_permissions(&sid_file, fs::Permissions::from_mode(0o600)).expect("chmod");
    let cookie = format!("sid=@{}", sid_file.display());
    let origin = w.origin();
    let out = w.run_with(
        &[
            "sessions",
            "create",
            "deep",
            "--origin",
            &origin,
            "--domain",
            "127.0.0.1",
            "--cookie",
            &cookie,
            "--header",
            "X-Token: -",
            "--json",
        ],
        Some(&format!("Bearer {token}\n")),
    );
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let flow = w.record("alice", "/app/me/wallet");
    let (exit, value) = w.compare(&[
        "path:/app/me/wallet",
        "--all",
        "--sessions",
        "deep",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let got = rows(&value);
    let row = cell(&got, flow, "deep");
    assert_eq!(row["identity_partial"], true, "{row:#}");
    assert_ne!(row["reason"], "identity-partial", "{row:#}");
    assert_eq!(
        value["comparison"]["counts"]["identity_partial"], 1,
        "{value:#}"
    );
    let shown = value.to_string();
    for secret in ["real.bob@shop.test", token.as_str(), w.sids[2].as_str()] {
        assert!(!shown.contains(secret), "a value is shown");
    }
}

/// bn-1yzh: a session whose token has a key twice (two `email` claims, or
/// two `alg` header keys) gives no identity value from it, never the first
/// or the last: its cells are `identity_partial`, and the compare says why
/// in `token decode`'s words. Before, the last `email` was taken as the
/// session's own.
#[test]
fn a_session_token_with_a_duplicate_key_gives_no_identity_and_the_compare_says_why() {
    use base64::Engine as _;
    let e = |t: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(t);
    let w = World::new();
    let flow = w.record("alice", "/app/me/wallet");
    for (name, header, claims, part) in [
        (
            "dupclaim",
            r#"{"alg":"none"}"#,
            r#"{"email":"real.bob@shop.test","email":"other@shop.test"}"#,
            "payload",
        ),
        (
            "dupheader",
            r#"{"alg":"none","alg":"HS256"}"#,
            r#"{"email":"real.bob@shop.test"}"#,
            "header",
        ),
    ] {
        let token = format!("{}.{}.", e(header), e(claims));
        let sid_file = w.root().join(format!("{name}-sid.txt"));
        fs::write(&sid_file, format!("{}\n", w.sids[2])).expect("sid file");
        fs::set_permissions(&sid_file, fs::Permissions::from_mode(0o600)).expect("chmod");
        let cookie = format!("sid=@{}", sid_file.display());
        let origin = w.origin();
        let out = w.run_with(
            &[
                "sessions",
                "create",
                name,
                "--origin",
                &origin,
                "--domain",
                "127.0.0.1",
                "--cookie",
                &cookie,
                "--header",
                "X-Token: -",
                "--json",
            ],
            Some(&format!("Bearer {token}\n")),
        );
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        let (exit, value) =
            w.compare(&["path:/app/me/wallet", "--all", "--sessions", name, "--wait"]);
        assert_eq!(exit, 0, "{value:#}");
        let got = rows(&value);
        let row = cell(&got, flow, name);
        assert_eq!(row["identity_partial"], true, "{name}: {row:#}");
        let said: Vec<&Value> = value["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .filter(|a| a["type"] == "identity-token-refused")
            .collect();
        assert_eq!(said.len(), 1, "{name}: {}", value["advice"]);
        let message = said[0]["message"].as_str().expect("message");
        assert!(
            message.contains(&format!(
                "the token's {part} has a duplicate key in an object (jwt-refused-duplicate-key)"
            )) && message.contains(name),
            "{name}: {message}"
        );
        let shown = value.to_string();
        for secret in [
            "real.bob@shop.test",
            "other@shop.test",
            token.as_str(),
            w.sids[2].as_str(),
        ] {
            assert!(!shown.contains(secret), "{name}: a value is shown");
        }
    }
}

/// bn-1u5ys: `scan start --checks authz.idor` says the same as `authz
/// compare` for a session whose token has a key twice: the report's
/// `identity_refused` names the session with the reader's word
/// (`jwt-refused-duplicate-key`), and an `identity-token-refused` warning
/// says it is partial. A session whose token has each key once is not
/// named, and gets no warning. No value of either token is shown.
#[test]
fn a_scan_names_a_session_whose_token_is_refused_with_the_readers_word() {
    use base64::Engine as _;
    let e = |t: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(t);
    let w = World::new();
    let flow = w.record("alice", "/app/me/wallet").to_string();
    let mut tokens = Vec::new();
    for (name, claims) in [
        (
            "dupclaim",
            r#"{"email":"real.bob@shop.test","email":"other@shop.test"}"#,
        ),
        ("onceclaim", r#"{"email":"real.bob@shop.test"}"#),
    ] {
        let token = format!("{}.{}.", e(r#"{"alg":"none"}"#), e(claims));
        let sid_file = w.root().join(format!("{name}-sid.txt"));
        fs::write(&sid_file, format!("{}\n", w.sids[2])).expect("sid file");
        fs::set_permissions(&sid_file, fs::Permissions::from_mode(0o600)).expect("chmod");
        let cookie = format!("sid=@{}", sid_file.display());
        let origin = w.origin();
        let out = w.run_with(
            &[
                "sessions",
                "create",
                name,
                "--origin",
                &origin,
                "--domain",
                "127.0.0.1",
                "--cookie",
                &cookie,
                "--header",
                "X-Token: -",
                "--json",
            ],
            Some(&format!("Bearer {token}\n")),
        );
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        tokens.push(token);
    }
    for (sessions, refused) in [("alice,dupclaim", true), ("alice,onceclaim", false)] {
        let (exit, value) = w.json(&[
            "scan",
            "start",
            &flow,
            "--checks",
            "authz.idor",
            "--sessions",
            sessions,
            "--wait",
            "--yes",
        ]);
        assert_eq!(exit, 0, "{sessions}: {value:#}");
        let report = &value["scan"];
        let warned: Vec<&Value> = value["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .filter(|a| a["type"] == "identity-token-refused")
            .collect();
        if refused {
            assert_eq!(
                report["identity_refused"],
                serde_json::json!([{"session": "dupclaim", "reason": "jwt-refused-duplicate-key"}]),
                "{value:#}"
            );
            assert_eq!(warned.len(), 1, "{}", value["advice"]);
            let message = warned[0]["message"].as_str().expect("message");
            assert!(
                message.contains("the identity of dupclaim is partial")
                    && message.contains("(jwt-refused-duplicate-key)"),
                "{message}"
            );
        } else {
            assert!(report.get("identity_refused").is_none(), "{value:#}");
            assert!(warned.is_empty(), "{}", value["advice"]);
            assert!(!value.to_string().contains("jwt-refused"), "{value:#}");
        }
        let shown = value.to_string();
        for secret in [
            "real.bob@shop.test",
            "other@shop.test",
            tokens[0].as_str(),
            tokens[1].as_str(),
            w.sids[2].as_str(),
        ] {
            assert!(!shown.contains(secret), "{sessions}: a value is shown");
        }
    }
}

// ---- review cr-2htawl of bn-28z2: identities follow the session --------------------------------

/// The testbed's pass boards (`/app/passes/...`) count per process, and a
/// test leaves them where it ended: one test at a time reads them, and each
/// starts from no pass issued (under `cargo test` the tests share a process
/// and run in any order; nextest gives each its own).
static PASSES: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn passes_turn() -> std::sync::MutexGuard<'static, ()> {
    let turn = PASSES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    teapot_testbed::endpoints::app::identity::reset_passes();
    turn
}

/// No pass value is in `text`.
fn assert_no_pass(what: &str, text: &str) {
    assert!(!text.contains("tkt-"), "a pass value in {what}");
}

/// Review cr-2htawl of bn-28z2 (decision 2): every read of alice's own
/// board issues her a new pass in a token cookie. Her references during
/// the run rotate it twice; bob's answer shows the newest, which only the
/// re-derived identity knows: `other-identity`. A leak of the pass she had
/// before the run (her first) is still caught: the identity is the union.
#[test]
fn a_reference_whose_sends_rotate_its_token_has_its_new_and_old_subjects_caught() {
    let _turn = passes_turn();
    let w = World::new();
    // Recorded as alice: her board (her first pass, learned into her jar),
    // then her first pass's page.
    let board = w.record("alice", "/app/passes/alice");
    let first = w.record("alice", "/app/passes/alice/first");
    let (exit, value) = w.compare(&["path:/app/passes/", "--all", "--sessions", "bob", "--wait"]);
    assert_eq!(exit, 0, "{value:#}");
    let got = rows(&value);
    for flow in [board, first] {
        let row = cell(&got, flow, "bob");
        assert_eq!(row["reason"], "other-identity", "{row:#}");
    }
    w.assert_no_value("the comparison", &value.to_string());
    assert_no_pass("the comparison", &value.to_string());
}

/// Review cr-2htawl (decision 2): bob's own read of his board issues his
/// first pass during the run (a `Set-Cookie` on the candidate's answer);
/// the next flow's references (alice reading bob's first pass) show it:
/// `other-identity`, which the identity derived before the run (no pass)
/// cannot see.
#[test]
fn a_candidates_new_token_subject_in_a_later_reference_answer_is_caught() {
    let _turn = passes_turn();
    let w = World::new();
    // The compare goes newest flow first: the board (bob's read issues
    // his first pass), then the first pass's page.
    let first = w.record("alice", "/app/passes/bob/first");
    let board = w.record("alice", "/app/passes/bob");
    let (exit, value) = w.compare(&["path:/app/passes/", "--all", "--sessions", "bob", "--wait"]);
    assert_eq!(exit, 0, "{value:#}");
    let got = rows(&value);
    assert!(cell(&got, board, "bob")["candidate"].is_u64(), "{value:#}");
    let row = cell(&got, first, "bob");
    assert_eq!(row["reason"], "other-identity", "{row:#}");
    w.assert_no_value("the comparison", &value.to_string());
    assert_no_pass("the comparison", &value.to_string());
}

/// `alicia`'s login macro of the pass boards: the form as alice, then her
/// own board, which issues her a pass in a token cookie.
const ALICIA_PASS_LOGIN: &str = r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://TB/app/login"

[[steps.extract]]
name = "login_csrf"
from = "css_selector"
expr = "input[name=csrf_token]"

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://TB/app/login"
headers = [
    ["Content-Type", "application/x-www-form-urlencoded"],
]
body = { text = "username=alice&password={{secret:alicia.password}}&csrf_token={{login_csrf}}&next=/app/account" }

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://TB/app/passes/alice"
"#;

/// Review cr-2htawl (decision 2): alicia's jar holds a session cookie and
/// no token (no identity), and it expired at the peer. Her first reference
/// is logged out, her login runs and gets her first pass in a token
/// cookie; bob's answer shows that pass: `other-identity`, from the
/// identity re-derived after the login.
#[test]
fn a_reference_that_logs_in_again_has_its_new_token_subject_caught() {
    let _turn = passes_turn();
    let _reads = order_reads();
    let w = World::new();
    let at = w.testbed.http_addr();
    let dir = w.project().join(".teapot/macros");
    fs::create_dir_all(&dir).expect("macros dir");
    fs::write(
        dir.join("login-alicia.toml"),
        ALICIA_PASS_LOGIN.replace("TB", &format!("{at}")),
    )
    .expect("macro");
    let sid = log_in(at, "alice", "alice-pass-1");
    let sid_file = w.root().join("alicia-sid.txt");
    fs::write(&sid_file, format!("{sid}\n")).expect("sid file");
    fs::set_permissions(&sid_file, fs::Permissions::from_mode(0o600)).expect("chmod");
    let password_file = w.root().join("alicia-password.txt");
    fs::write(&password_file, "alice-pass-1").expect("password file");
    fs::set_permissions(&password_file, fs::Permissions::from_mode(0o600)).expect("chmod");
    let cookie = format!("sid=@{}", sid_file.display());
    let secret = format!("password=@{}", password_file.display());
    let origin = w.origin();
    let (exit, created) = w.json(&[
        "sessions",
        "create",
        "alicia",
        "--origin",
        &origin,
        "--domain",
        "127.0.0.1",
        "--cookie",
        &cookie,
        "--secret",
        &secret,
        "--login",
        "login-alicia",
        "--logged-out",
        RULE,
    ]);
    assert_eq!(exit, 0, "{created:#}");
    // Recorded while her cookie works: alice has no pass yet.
    let first = w.record("alicia", "/app/passes/alice/first");
    let expired = exchange(
        at,
        &format!(
            "POST /app/_expire HTTP/1.1\r\nHost: {at}\r\nCookie: sid={sid}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(expired.starts_with("HTTP/1.1 200"), "{expired}");
    let logins = logins_at(&w.testbed);
    let (exit, value) = w.compare(&[
        "path:/app/passes/",
        "--all",
        "--sessions",
        "alicia,bob",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(logins_at(&w.testbed), logins + 1, "one login: {value:#}");
    let got = rows(&value);
    let row = cell(&got, first, "bob");
    assert_eq!(row["reason"], "other-identity", "{row:#}");
    w.assert_no_value("the comparison", &value.to_string());
    assert!(!value.to_string().contains(&sid), "alicia's cookie shown");
    assert_no_pass("the comparison", &value.to_string());
}

/// bn-3a33 (third-party validation, bug 6): teapot's own active flows
/// (origin scan, fuzz, race, minimise, params discover, token attack)
/// carry payloads, not the application's requests. The default selection
/// leaves them out, before its bound counts them; `--all-origins` takes them
/// too.
#[test]
fn active_flows_are_not_selected_unless_all_origins() {
    let _reads = order_reads();
    let w = World::new();
    let order = w.record("bob", "/app/api/orders/1003");
    let out = w.run(&["proxy", "stop", "--timeout", "10"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    // One flow of each active origin on its own endpoint shape, newer than
    // bob's, as a scan, a fuzz run, a race and a minimisation leave them.
    let port = w.testbed.http_addr().port();
    let active: Vec<_> = teapot_core::flow::Origin::ACTIVE
        .iter()
        .map(|origin| {
            let path = format!("/app/api/{}/1", origin.as_str());
            let mut flow = crate::flows::flow(crate::flows::spec(&path));
            flow.origin = *origin;
            flow.destination = Some(teapot_core::flow::Destination {
                scheme: teapot_core::flow::Scheme::Http,
                host: "127.0.0.1".to_owned(),
                port,
            });
            flow
        })
        .collect();
    assert_eq!(active.len(), 6);
    crate::flows::write_flows(&w.project(), &active);
    w.start();
    let args = ["path:/app/api/", "--sessions", "alice", "--dry-run"];
    let (exit, dry) = w.compare(&args);
    assert_eq!(exit, 0, "{dry:#}");
    let c = &dry["comparison"];
    assert_eq!(c["matched"], 1, "only bob's flow: {dry:#}");
    assert_eq!(c["flows"], 1, "{dry:#}");
    assert_eq!(c["skipped_no_reference"], 0, "{dry:#}");
    let (exit, all) = w.compare(&[
        "path:/app/api/",
        "--sessions",
        "alice",
        "--all-origins",
        "--dry-run",
    ]);
    assert_eq!(exit, 0, "{all:#}");
    let c = &all["comparison"];
    assert_eq!(c["matched"], 7, "{all:#}");
    assert_eq!(c["flows"], 7, "{all:#}");
    // The active flows were recorded with no session: no reference.
    assert_eq!(c["skipped_no_reference"], 6, "{all:#}");
    // The run itself compares only bob's flow.
    let (exit, ran) = w.compare(&["path:/app/api/", "--sessions", "alice", "--wait"]);
    assert_eq!(exit, 0, "{ran:#}");
    let got = rows(&ran);
    assert_eq!(got.len(), 1, "{ran:#}");
    assert_eq!(got[0]["flow"], order, "{ran:#}");
}

/// bn-e3up: a comparison whose requests scope refuses fails as a command,
/// before any job starts, and proves that nothing was written, so a client
/// may add the host and run it again.
#[test]
fn an_out_of_scope_compare_is_refused_before_a_job_with_the_zero_proof() {
    let _reads = order_reads();
    let w = World::new();
    w.record("bob", "/app/api/orders/1003");
    let (exit, value) = w.json(&["scope", "remove", "127.0.0.1"]);
    assert_eq!(exit, 0, "{value:#}");
    let (exit, value) = w.compare(&["path:/app/api/", "--sessions", "alice", "--wait"]);
    assert_ne!(exit, 0, "{value:#}");
    assert_eq!(value["error"]["reason"], "out-of-scope", "{value:#}");
    let proof = value["advice"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["type"] == "requests-sent"))
        .unwrap_or_else(|| panic!("a requests-sent advice: {value:#}"));
    assert_eq!(proof["message"], "0", "{value:#}");
    assert!(
        w.jobs().iter().all(|j| j.kind != "authz-compare"),
        "no job was started"
    );
}

/// bn-1u63l: a flow whose request body is not stored is left out and counted,
/// and an older one of its endpoint stands in; a cut body has its reason in
/// the row; an old HTTP/2 request that broke off is compared and counted.
#[test]
fn a_request_without_its_body_is_counted_and_a_skip_keeps_its_reason() {
    use teapot_core::flow::{Body, Completeness, FlowHttpVersion, FlowState};
    let _reads = order_reads();
    let w = World::new();
    let good = w.record("bob", "/app/api/orders/1003");
    let out = w.run(&["proxy", "stop", "--timeout", "10"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let port = w.testbed.http_addr().port();
    let flow = |path: &str| {
        let mut f = crate::flows::flow(crate::flows::spec(path));
        f.annotations.session = Some("bob".to_owned());
        f.request.headers.remove_all(b"host");
        f.request
            .headers
            .push("host", format!("127.0.0.1:{port}").as_bytes());
        f.destination = Some(teapot_core::flow::Destination {
            scheme: teapot_core::flow::Scheme::Http,
            host: "127.0.0.1".to_owned(),
            port,
        });
        f
    };
    let mut lost = flow("/app/api/orders/1003");
    lost.state = FlowState::Interrupted;
    lost.request.headers.push("content-length", "5");
    // th-ujgr83: a recorded end does not make a lost body an empty one.
    let mut chunked = flow("/app/api/orders/1003");
    chunked.request.headers.push("transfer-encoding", "chunked");
    chunked.request.timing.body_done = Some(chunked.request.timing.start);
    let mut cut = flow("/app/api/cut/1");
    let mut body = Body::complete_bytes(b"a=1".to_vec());
    body.completeness = Completeness::Truncated;
    cut.request.body = Some(body);
    let mut old = flow("/app/api/old/1");
    old.state = FlowState::Interrupted;
    old.http_version = Some(FlowHttpVersion::Http2);
    crate::flows::write_flows(&w.project(), &[lost, chunked, cut, old]);
    w.start();

    let (exit, dry) = w.compare(&["path:/app/api/", "--sessions", "alice", "--dry-run"]);
    assert_eq!(exit, 0, "{dry:#}");
    let c = &dry["comparison"];
    assert_eq!(c["skipped_body_unknown"], 2, "{dry:#}");
    assert_eq!(c["body_not_known"], 1, "{dry:#}");
    assert_eq!(c["flows"], 3, "{dry:#}");
    let advice = dry["advice"].to_string();
    assert!(
        advice.contains("had not ended, or its body is not stored"),
        "{advice}"
    );
    assert!(advice.contains("each is sent without one"), "{advice}");

    let (exit, ran) = w.compare(&["path:/app/api/", "--sessions", "alice", "--wait"]);
    assert_eq!(exit, 0, "{ran:#}");
    let got = rows(&ran);
    assert!(got.iter().any(|r| r["flow"] == good), "{ran:#}");
    let row = got
        .iter()
        .find(|r| r["path"] == "/app/api/cut/1")
        .expect("the cut one's row");
    // Its send is refused before anything goes out.
    assert_eq!(row["class"], "blocked", "{ran:#}");
    assert_eq!(row["reason"], "body-incomplete", "{ran:#}");
    let c = &ran["comparison"];
    // `/app/api/old/1` is no page of the testbed.
    let reasons = c["skipped_reasons"].as_array().expect("reasons");
    assert_eq!(
        reasons,
        &[json!({"reason": "reference-not-ok", "count": 1})],
        "{ran:#}"
    );
    let counted: u64 = reasons.iter().filter_map(|r| r["count"].as_u64()).sum();
    assert_eq!(c["counts"]["skipped"], counted, "{ran:#}");
    let summary = c["summary"].as_str().expect("summary");
    assert!(
        summary.contains("(skipped: 1 reference-not-ok)"),
        "{summary}"
    );
}
