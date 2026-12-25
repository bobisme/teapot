//! CLI tests of `macros run` (bn-3v8u, M4, notes/m4-layout.md): the built
//! binary, a real engine on loopback, the real testbed in this process, a
//! private HOME and XDG directories, and a pass that lists only the loopback
//! ports of the test (the testbed and two origin listeners of its own).
//!
//! The testbed's app state (counters, orders, sessions) is one per process;
//! only the checkout test places orders and only the act-then-drop test
//! counts `act_drop`, so the counters each test reads move only by its own
//! runs. Every wait has a hang guard of 30 s or more; nothing asserts a
//! wall-clock duration. Each test stops its engine through `Drop`, and sends
//! only to `127.0.0.1`.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, TcpListener};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::Value;
use teapot_api::commands::all;
use teapot_api::commands::guide::command_of;
use teapot_api::registry::error_schema;
use teapot_store::lock::EngineLock;
use teapot_store::project::ProjectDir;
use teapot_test_support::pair;
use teapot_testbed::endpoints::app::state;
use teapot_testbed::server::{StartError, Testbed};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::exit_codes::{code, stderr, stdout};
use crate::json_schema::check;
use teapot_test_support::sock::bounded_within;

/// Hang guard for one read of an origin listener, and for the audit writer.
pub const GUARD: Duration = Duration::from_secs(30);

/// Held by every test that places orders or acts on `act-drop` and reads
/// `orders_placed` or `act_drop`: the testbed's counters are one per
/// process, and tests run in threads (`macros_verify.rs` does both too).
pub static ORDERS: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Held by every test that moves or asserts the testbed's `act_drop_get`
/// (a GET to `/app/api/act-drop`): the counter is one per process, so a
/// test's exact `before + n` holds only while no other test sends that GET
/// (`macros_run.rs`, `replay_macro.rs`, `crawl.rs`).
pub static ACT_DROP_GET: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// A secret value that must never be printed or stored outside the
/// secrets table and the request it is put into.
pub const SECRET_MARK: &str = "MARKER-macro-secret-5d1e0c93aa";

/// A value an origin answers, which the macro extracts into a variable: it
/// must never be printed or stored either.
const VAR_MARK: &str = "MARKER-macro-variable-8b27f4e610";

/// The testbed checkout as one macro (planted.rs): sign in as alice with
/// the login form's token, read the checkout page's tokens, add to the
/// basket with them (a new checkout token comes back in the JSON, and a
/// new CSRF token in the header), confirm with those.
pub const CHECKOUT: &str = r#"format = 1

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
body = { text = "username=alice&password={{secret:alice.password}}&csrf_token={{login_csrf}}&next=/app/checkout" }

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://TB/app/checkout"

[[steps.extract]]
name = "csrf"
from = "css_selector"
expr = "input[name=csrf_token]"

[[steps.extract]]
name = "token"
from = "css_selector"
expr = "input[name=checkout_token]"

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://TB/app/api/basket"
headers = [
    ["Content-Type", "application/json"],
    ["X-CSRF-Token", "{{csrf}}"],
]
body = { text = '{"item":"teapot","qty":1,"checkout_token":"{{token}}"}' }

[[steps.extract]]
name = "basket"
from = "json_pointer"
expr = "/basket_id"

[[steps.extract]]
name = "token2"
from = "json_pointer"
expr = "/checkout_token"

[[steps.extract]]
name = "csrf2"
from = "header"
expr = "X-CSRF-Token"

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://TB/app/checkout/confirm"
headers = [
    ["Content-Type", "application/json"],
    ["X-CSRF-Token", "{{csrf2}}"],
    ["X-Checkout-Token", "{{token2}}"],
]
body = { text = '{"basket_id":"{{basket}}"}' }

[[steps.extract]]
name = "order"
from = "json_pointer"
expr = "/order_id"
"#;

/// The command a compute step calls, and one that tries to send.
const SCRIPT: &str = r#"local t = require("teapot")

t.command("macro.sign", { help = "Signs a token", mutates = false, level = 1 }, function(args)
  return { sig = "sig-" .. args.login_csrf, count = 7 }
end)

t.command("macro.leak", { help = "Tries to send", mutates = false, level = 1 }, function(args)
  t.http.send({ url = "http://ORIGIN_A/leak?v=" .. args.login_csrf })
  return { sig = "never" }
end)
"#;

pub struct World {
    tmp: tempfile::TempDir,
    testbed: Testbed,
    /// An origin of this test (alice's second origin in some tests).
    pub(crate) a: TcpListener,
    /// Another origin, never one of alice's.
    pub(crate) b: TcpListener,
}

impl World {
    /// A project, alice (origin: the testbed, or `alice_origin`; secrets
    /// `password` for the testbed and `token` = [`SECRET_MARK`]), bob
    /// (secret `password`), the user script, and an engine under a pass
    /// that lists the testbed and both listeners, everything in scope.
    pub(crate) fn new(alice_origins: &[&str]) -> Self {
        Self::with_log(alice_origins, None)
    }

    /// [`World::new`] with `[log] level` set before the engine starts
    /// (bn-pr9j: the leakage suite reads the log at `trace`).
    pub(crate) fn with_log(alice_origins: &[&str], level: Option<&str>) -> Self {
        Self::build(alice_origins, level, &[], &[])
    }

    /// [`World::new`] with more user scripts (`name.lua`, text) written
    /// before the engine starts (bn-3w0b: the scan's lab checks).
    pub(crate) fn with_scripts(alice_origins: &[&str], scripts: &[(&str, &str)]) -> Self {
        Self::build(alice_origins, None, scripts, &[])
    }

    pub(crate) fn with_scripts_and_config(
        alice_origins: &[&str],
        scripts: &[(&str, &str)],
        config: &[(&str, &str)],
    ) -> Self {
        Self::build(alice_origins, None, scripts, config)
    }

    /// [`World::new`] with `config` keys set before the engine starts: a
    /// `[jobs]` limit applies at start, so `config set` after it is not seen
    /// (bn-3mhv: the guide worlds lift `jobs.rate` this way).
    pub(crate) fn with_config(alice_origins: &[&str], config: &[(&str, &str)]) -> Self {
        Self::build(alice_origins, None, &[], config)
    }

    /// [`World::with_log`] and [`World::with_config`] together (bn-2358: the
    /// leakage suite scans at `trace` with `jobs.rate` lifted).
    pub(crate) fn with_log_and_config(
        alice_origins: &[&str],
        level: Option<&str>,
        config: &[(&str, &str)],
    ) -> Self {
        Self::build(alice_origins, level, &[], config)
    }

    fn build(
        alice_origins: &[&str],
        level: Option<&str>,
        scripts: &[(&str, &str)],
        config: &[(&str, &str)],
    ) -> Self {
        Self::build_beside(alice_origins, level, scripts, config, None).0
    }

    /// [`World::new`] and a listener at `peer_ip` on the testbed's port, both
    /// held (bn-2a1jg): for a test that needs an address the pass does not
    /// list at the number it does. The listener is bound first, and the
    /// testbed takes its number, because a port free at `127.0.0.1` is often
    /// held at `127.0.0.2`.
    #[cfg(feature = "impersonate")]
    pub(crate) fn new_beside(alice_origins: &[&str], peer_ip: IpAddr) -> (Self, TcpListener) {
        let (world, peer) = Self::build_beside(alice_origins, None, &[], &[], Some(peer_ip));
        (world, peer.expect("the peer listener"))
    }

    fn build_beside(
        alice_origins: &[&str],
        level: Option<&str>,
        scripts: &[(&str, &str)],
        config: &[(&str, &str)],
        peer_ip: Option<IpAddr>,
    ) -> (Self, Option<TcpListener>) {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "config/teapot/scripts"] {
            fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let (testbed, peer) = peer_ip.map_or_else(
            || (Testbed::start().expect("testbed"), None),
            |ip| {
                let (peer, testbed) =
                    pair::beside(ip, Testbed::start_on_port, StartError::is_addr_in_use);
                (testbed, Some(peer))
            },
        );
        let a = TcpListener::bind("127.0.0.1:0").expect("bind a");
        let b = TcpListener::bind("127.0.0.1:0").expect("bind b");
        let world = Self { tmp, testbed, a, b };
        let out = world.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        if let Some(level) = level {
            let out = world.run(&["config", "set", "log.level", level]);
            assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        }
        for (key, value) in config {
            let out = world.run(&["config", "set", key, value]);
            assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        }
        fs::write(
            world.root().join("config/teapot/scripts/macro.lua"),
            SCRIPT.replace("ORIGIN_A", &world.authority_a()),
        )
        .expect("script");
        for (name, text) in scripts {
            fs::write(
                world
                    .root()
                    .join(format!("config/teapot/scripts/{name}.lua")),
                text,
            )
            .expect("script");
        }
        world.secret_file("alice-password", "alice-pass-1");
        world.secret_file("alice-token", SECRET_MARK);
        world.secret_file("bob-password", "bob-pass-1");
        let tb = world.tb_origin();
        let mut create = vec!["sessions", "create", "alice"];
        let origins: Vec<String> = if alice_origins.is_empty() {
            vec![tb]
        } else {
            alice_origins.iter().map(|o| world.expand(o)).collect()
        };
        for o in &origins {
            create.extend(["--origin", o.as_str()]);
        }
        let password = format!(
            "password=@{}",
            world.root().join("alice-password").display()
        );
        let token = format!("token=@{}", world.root().join("alice-token").display());
        create.extend(["--secret", password.as_str(), "--secret", token.as_str()]);
        let out = world.run(&create);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        let bob = format!("password=@{}", world.root().join("bob-password").display());
        let out = world.run(&[
            "sessions",
            "create",
            "bob",
            "--origin",
            &world.tb_origin(),
            "--secret",
            &bob,
        ]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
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
        let (exit, value) = world.json(&["scope", "add", "127.0.0.1"]);
        assert_eq!(exit, 0, "{value:#}");
        (world, peer)
    }

    pub(crate) fn root(&self) -> &Path {
        self.tmp.path()
    }

    /// The testbed of this world (its recorder counts what it read).
    pub(crate) const fn testbed(&self) -> &Testbed {
        &self.testbed
    }

    pub(crate) fn project(&self) -> PathBuf {
        self.root().join("p")
    }

    pub(crate) fn secret_file(&self, name: &str, value: &str) {
        let path = self.root().join(name);
        fs::write(&path, value).expect("secret file");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    pub(crate) fn tb_origin(&self) -> String {
        format!("http://{}", self.testbed.http_addr())
    }

    /// The `METHOD target` lines the testbed's listener has parsed so far
    /// (bn-td0z: what a crawl really sent, read at the origin).
    pub(crate) fn testbed_targets(&self) -> Vec<String> {
        self.testbed
            .recorder()
            .connections()
            .into_iter()
            .flat_map(|c| c.targets)
            .collect()
    }

    pub(crate) fn authority_a(&self) -> String {
        format!("127.0.0.1:{}", self.a.local_addr().expect("a").port())
    }

    pub(crate) fn authority_b(&self) -> String {
        format!("127.0.0.1:{}", self.b.local_addr().expect("b").port())
    }

    /// `TB`, `ORIGIN_A` and `ORIGIN_B` replaced by the authorities.
    pub(crate) fn expand(&self, text: &str) -> String {
        text.replace("ORIGIN_A", &self.authority_a())
            .replace("ORIGIN_B", &self.authority_b())
            .replace("http://TB", &self.tb_origin())
    }

    pub(crate) fn pass_path(&self) -> PathBuf {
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
            "format = 1\nid = \"teapot-macros-run-cli\"\nname = \"teapot macros run cli tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-3v8u\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"origins\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = [{}, {}, {}]\n",
            stamp(now - time::Duration::hours(1)),
            stamp(now + time::Duration::days(1)),
            self.testbed.http_addr().port(),
            self.a.local_addr().expect("a").port(),
            self.b.local_addr().expect("b").port(),
        );
        let path = self.pass_path();
        fs::write(&path, text).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    /// Writes `.teapot/macros/<name>.toml`, the authorities filled in.
    pub(crate) fn macro_file(&self, name: &str, text: &str) {
        let dir = self.project().join(".teapot/macros");
        fs::create_dir_all(&dir).expect("macros dir");
        fs::write(dir.join(format!("{name}.toml")), self.expand(text)).expect("macro");
    }

    /// `teapot <args> --project <the project>`. With a `--` in `args`
    /// (`run -- <cmd…>`), `--project` goes before it: after it, it would be
    /// two more words of the command (bn-4j5i).
    pub(crate) fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
        let end = args.iter().position(|a| *a == "--").unwrap_or(args.len());
        cmd.args(&args[..end])
            .arg("--project")
            .arg(self.project())
            .args(&args[end..])
            .env("HOME", self.root())
            .env("PATH", self.root().join("bin"))
            .env("XDG_RUNTIME_DIR", self.root().join("run"))
            .env("XDG_DATA_HOME", self.root().join("data"))
            .env("XDG_STATE_HOME", self.root().join("state"))
            .env("XDG_CONFIG_HOME", self.root().join("config"))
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

    pub(crate) fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("teapot runs")
    }

    /// Runs with `--json`: the exit code and the envelope (stdout on
    /// success, stderr otherwise).
    pub(crate) fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        // A failed gate (exit 3) prints its result on standard output.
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

    /// `macros run <name> --session <session> --yes <extra>` as JSON, checked
    /// against the published schema (the result on exit 0, the error
    /// otherwise).
    fn run_macro(&self, name: &str, session: &str, extra: &[&str]) -> (i32, Value) {
        let mut args = vec!["macros", "run", name, "--session", session, "--yes"];
        args.extend_from_slice(extra);
        self.checked(&args)
    }

    /// `args` as JSON, checked against the published schema of the command
    /// (the result on exit 0 or 3, the error otherwise).
    pub(crate) fn checked(&self, args: &[&str]) -> (i32, Value) {
        let (exit, value) = self.json(args);
        let infos = all().expect("registry");
        let line = format!("teapot {}", args.join(" "));
        let info = command_of(&infos, &line).expect("macros run is a command");
        let schema = if matches!(exit, 0 | 3) {
            info.schema().result.clone()
        } else {
            error_schema()
        };
        let errors = check(&schema, &value);
        assert!(errors.is_empty(), "{line}: {errors:#?}\n{value:#}");
        (exit, value)
    }

    /// Open the store after the live engine has settled its writer's accepted
    /// records. A direct SQLite read can see a batch before it commits.
    pub(crate) fn store(&self) -> teapot_store::annotate::Connection {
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

    /// Every job row, newest first, once no `macro-*` or `replay-macro` row
    /// is `running` (the end row is written by the job row thread after
    /// the command answered; hang guard).
    pub(crate) fn jobs(&self) -> Vec<teapot_store::jobs::JobRow> {
        let began = std::time::Instant::now();
        loop {
            let rows =
                teapot_store::jobs::list(&self.store(), &teapot_store::jobs::JobFilter::default())
                    .expect("jobs");
            if rows.iter().all(|j| {
                !(j.kind.starts_with("macro-") || j.kind == "replay-macro") || j.state != "running"
            }) || began.elapsed() > GUARD
            {
                return rows;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// The job rows of `kind` (newest first), once there are `at_least` of
    /// them and none is `running`. Since bn-2tqj a job's start row is
    /// written before its id is handed out, and the end row before a
    /// command that waited for its job answers, so this only waits for
    /// background jobs (`crawl start`, `authz compare` without `--wait`)
    /// to end; it stays as a hang guard (bn-39nr).
    pub(crate) fn jobs_of(&self, kind: &str, at_least: usize) -> Vec<teapot_store::jobs::JobRow> {
        let began = std::time::Instant::now();
        loop {
            let rows: Vec<_> = self.jobs().into_iter().filter(|j| j.kind == kind).collect();
            let settled = rows.len() >= at_least && rows.iter().all(|j| j.state != "running");
            if settled || began.elapsed() > GUARD {
                return rows;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// The audit rows, once there are `at_least` of `command` (the writer
    /// is asynchronous; hang guard).
    pub(crate) fn audited(
        &self,
        command: &str,
        at_least: usize,
    ) -> Vec<teapot_store::audit::Event> {
        let began = std::time::Instant::now();
        loop {
            let rows = teapot_store::audit::recent(&self.store(), 1000).expect("rows");
            if rows.iter().filter(|e| e.command == command).count() >= at_least
                || began.elapsed() > GUARD
            {
                return rows;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// `flows show <id>` as JSON.
    pub(crate) fn flow(&self, id: u64) -> Value {
        let (exit, value) = self.json(&["flows", "show", &id.to_string()]);
        assert_eq!(exit, 0, "{value:#}");
        value
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.command(&["proxy", "stop", "--timeout", "10"]).output();
    }
}

/// Serves `answers.len()` connections on `listener`, one answer each, and
/// returns the requests read (head and `Content-Length` body).
pub fn serve(listener: &TcpListener, answers: Vec<String>) -> JoinHandle<Vec<String>> {
    let count = answers.len();
    let mut answers = answers.into_iter();
    serve_by(listener, count, move |_| answers.next().expect("an answer"))
}

/// [`serve`] for `count` connections, each answered by what was asked.
pub fn serve_by(
    listener: &TcpListener,
    count: usize,
    mut answer: impl FnMut(&str) -> String + Send + 'static,
) -> JoinHandle<Vec<String>> {
    let listener = listener.try_clone().expect("clone");
    std::thread::spawn(move || {
        let mut seen = Vec::new();
        for _ in 0..count {
            let (stream, _) = listener.accept().expect("accept");
            let mut stream = bounded_within(stream, GUARD);
            let mut got = Vec::new();
            let mut buf = [0_u8; 4096];
            loop {
                let n = stream.read(&mut buf).expect("read");
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&got).into_owned();
                if let Some(end) = text.find("\r\n\r\n") {
                    let length = text[..end]
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if got.len() >= end + 4 + length {
                        break;
                    }
                }
            }
            let got = String::from_utf8_lossy(&got).into_owned();
            stream.write_all(answer(&got).as_bytes()).expect("answer");
            seen.push(got);
        }
        seen
    })
}

/// True when no request reached `listener` (a connection that carries no
/// request bytes is ignored, as in `requests.rs`).
pub fn nothing_connected(listener: &TcpListener) -> bool {
    listener.set_nonblocking(true).expect("nonblocking");
    let mut none = true;
    while let Ok((stream, _)) = listener.accept() {
        stream.set_nonblocking(false).expect("blocking");
        let mut stream = bounded_within(stream, Duration::from_secs(2));
        let mut buf = [0_u8; 64];
        if matches!(stream.read(&mut buf), Ok(n) if n > 0) {
            none = false;
        }
    }
    listener.set_nonblocking(false).expect("blocking");
    none
}

/// The first value under `key` anywhere in `value`.
pub fn find<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Object(map) => map
            .get(key)
            .or_else(|| map.values().find_map(|v| find(v, key))),
        Value::Array(items) => items.iter().find_map(|v| find(v, key)),
        _ => None,
    }
}

/// The run's step rows.
pub fn steps(value: &Value) -> Vec<Value> {
    find(value, "steps")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

/// The `X-Checkout-Token` a flow's request carried.
pub fn checkout_token(flow: &Value) -> String {
    let head = find(flow, "request_sent_head")
        .or_else(|| find(flow, "request_head"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    head.lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("x-checkout-token")
                .then(|| v.trim().to_owned())
        })
        .unwrap_or_else(|| panic!("no X-Checkout-Token in {flow:#}"))
}

#[test]
fn the_testbed_checkout_runs_twice_with_new_tokens_and_one_order_each() {
    let _orders = ORDERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let world = World::new(&[]);
    world.macro_file("checkout", CHECKOUT);
    let before = state::counter("orders_placed");

    let (exit, first) = world.run_macro("checkout", "alice", &[]);
    assert_eq!(exit, 0, "{first:#}");
    assert_eq!(state::counter("orders_placed"), before + 1, "{first:#}");
    let (exit, second) = world.run_macro("checkout", "alice", &[]);
    assert_eq!(exit, 0, "{second:#}");
    assert_eq!(state::counter("orders_placed"), before + 2, "{second:#}");

    for run in [&first, &second] {
        let rows = steps(run);
        assert_eq!(rows.len(), 5, "{run:#}");
        for row in &rows {
            assert_eq!(row["outcome"], "complete", "{run:#}");
        }
        assert_eq!(rows[1]["status"], 302, "{run:#}");
        assert_eq!(rows[1]["class"], "3xx", "{run:#}");
        assert_eq!(rows[4]["status"], 200, "{run:#}");
        let set: Vec<&str> = rows[3]["set"]
            .as_array()
            .expect("set")
            .iter()
            .filter_map(|s| s["name"].as_str())
            .collect();
        assert_eq!(set, ["basket", "token2", "csrf2"], "{run:#}");
        assert_eq!(find(run, "units"), Some(&Value::from(5)), "{run:#}");
        assert_eq!(
            find(run, "state_changing"),
            Some(&serde_json::json!([2, 4, 5])),
            "{run:#}"
        );
        // References by name, values never.
        let refs = rows[1]["references"].to_string();
        assert!(refs.contains("{{secret:alice.password}}"), "{refs}");
        assert!(!run.to_string().contains("alice-pass-1"), "{run:#}");
    }

    // Each confirm carried the checkout token its own basket step minted.
    let flow_of = |run: &Value| steps(run)[4]["flow"].as_u64().expect("flow");
    let one = checkout_token(&world.flow(flow_of(&first)));
    let two = checkout_token(&world.flow(flow_of(&second)));
    assert!(one.starts_with("chk-"), "{one}");
    assert_ne!(one, two);

    // Two jobs of the macro kind, completed; `macros list` and `show` read
    // the last one.
    let jobs = world.jobs_of("macro-run", 2);
    assert_eq!(jobs.len(), 2, "{jobs:?}");
    assert!(jobs.iter().all(|j| j.state == "completed"), "{jobs:?}");
    assert!(jobs.iter().all(|j| j.session.as_deref() == Some("alice")));
    assert!(jobs.iter().all(|j| j.settings["macro"] == "checkout"));
    let (exit, listed) = world.json(&["macros", "list"]);
    assert_eq!(exit, 0, "{listed:#}");
    assert_eq!(
        find(&listed, "last_run_state"),
        Some(&Value::from("completed"))
    );
    assert!(
        find(&listed, "last_run").is_some_and(Value::is_string),
        "{listed:#}"
    );
    let (exit, shown) = world.json(&["macros", "show", "checkout"]);
    assert_eq!(exit, 0, "{shown:#}");
    assert_eq!(
        find(&shown, "last_run_state"),
        Some(&Value::from("completed"))
    );
}

#[test]
fn an_unknown_outcome_stops_the_run_and_is_not_sent_again() {
    let _counters = ORDERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let world = World::new(&[]);
    world.macro_file(
        "drop",
        r#"format = 1

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://TB/app/api/act-drop"
headers = [["Content-Type", "application/x-www-form-urlencoded"]]
body = { text = "go=1" }

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://TB/hello"
"#,
    );
    let before = state::counter("act_drop");
    let (exit, value) = world.run_macro("drop", "alice", &[]);
    assert_eq!(exit, 2, "{value:#}");
    assert_eq!(value["error"]["reason"], "outcome-unknown", "{value:#}");
    let message = value["error"]["message"].as_str().expect("message");
    assert!(message.contains("step 1"), "{message}");
    // The server acted once: one try, never a retry.
    assert_eq!(state::counter("act_drop"), before + 1);
    let job = world
        .jobs_of("macro-run", 1)
        .into_iter()
        .next()
        .expect("job");
    assert_eq!(job.state, "failed", "{job:?}");
    assert_eq!(
        job.end_reason.as_deref(),
        Some("outcome-unknown"),
        "{job:?}"
    );
    let result = job.result.expect("result");
    let rows = steps(&result);
    assert_eq!(rows[0]["outcome"], "unknown", "{result:#}");
    assert_eq!(rows[1]["outcome"], "not-run", "{result:#}");
    assert_eq!(find(&result, "units"), Some(&Value::from(1)), "{result:#}");
}

/// bn-k64x: every flow of the project's store, with its tags.
fn flow_rows(world: &World) -> Vec<(i64, String, Vec<String>)> {
    let conn = world.store();
    let rows: Vec<(i64, String)> = conn
        .prepare("SELECT id, COALESCE(path, '') FROM flows ORDER BY id")
        .expect("prepare")
        .query_map((), |r| Ok((r.get(0)?, r.get(1)?)))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    rows.into_iter()
        .map(|(id, path)| {
            let tags: Vec<String> = conn
                .prepare("SELECT tag FROM flow_tags WHERE flow_id = ?1 ORDER BY tag")
                .expect("prepare")
                .query_map([id], |r| r.get(0))
                .expect("query")
                .collect::<Result<_, _>>()
                .expect("tags");
            (id, path, tags)
        })
        .collect()
}

#[test]
fn act_then_drop_replayed_as_a_session_is_sent_once_and_never_again() {
    // bn-k64x: `flows replay` of a GET that acts and drops, as alice (the
    // retry rules apply to it): the peer counts one, the flow is tagged
    // outcome-unknown, and no second flow is made. This is the only test
    // here that counts `act_drop_get`.
    let _act_drop_get = ACT_DROP_GET
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let world = World::new(&[]);
    let url = format!("{}/app/api/act-drop", world.tb_origin());
    let before = state::counter("act_drop_get");
    let (exit, sent) = world.json(&["requests", "send", "GET", &url, "--session", "none"]);
    assert_eq!(exit, 2, "{sent:#}");
    assert_eq!(state::counter("act_drop_get"), before + 1);
    let first = flow_rows(&world);
    assert_eq!(first.len(), 1, "{first:?}");
    let id = first[0].0.to_string();
    let (exit, replayed) = world.json(&["flows", "replay", &id, "--session", "alice"]);
    assert_eq!(exit, 2, "{replayed:#}");
    assert_eq!(
        replayed["error"]["reason"], "outcome-unknown",
        "{replayed:#}"
    );
    // At the peer: once more, not twice.
    assert_eq!(state::counter("act_drop_get"), before + 2);
    let rows = flow_rows(&world);
    assert_eq!(rows.len(), 2, "one new flow, no second: {rows:?}");
    assert!(rows[1].2.iter().any(|t| t == "outcome-unknown"), "{rows:?}");
    assert!(
        !rows[1].2.iter().any(|t| t.starts_with("retry:")),
        "{rows:?}"
    );
}

/// bn-k64x: a login macro that does not log in: alice's `token` secret
/// ([`SECRET_MARK`]) as the password.
const BAD_LOGIN: &str = r#"format = 1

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
body = { text = "username=alice&password={{secret:alice.token}}&csrf_token={{login_csrf}}&next=/app/account" }
"#;

#[test]
fn a_paused_session_resumes_and_its_next_logged_out_answer_gets_one_login_and_one_retry() {
    // bn-k64x: `sessions resume`. Only this test counts `login_failed`.
    let world = World::new(&[]);
    world.macro_file("login-bad", BAD_LOGIN);
    let (exit, set) = world.json(&[
        "sessions",
        "set",
        "alice",
        "--login",
        "login-bad",
        "--logged-out",
        "status:401",
    ]);
    assert_eq!(exit, 0, "{set:#}");
    let me = format!("{}/app/api/me", world.tb_origin());
    let send = || world.json(&["requests", "send", "GET", &me, "--session", "alice"]);
    let mut printed: Vec<String> = Vec::new();

    // Logged out, one login that does not log in, one retry: paused.
    let failed = state::counter("login_failed");
    let (exit, first) = send();
    printed.push(first.to_string());
    assert_eq!(exit, 0, "{first:#}");
    let relogin = find(&first, "relogin").expect("relogin");
    assert_eq!(relogin["retried"], true, "{first:#}");
    assert_eq!(relogin["paused"], true, "{first:#}");
    assert_eq!(state::counter("login_failed"), failed + 1);

    // Refused, with the resume as the fix.
    let (exit, refused) = send();
    printed.push(refused.to_string());
    assert_eq!(exit, 4, "{refused:#}");
    assert_eq!(refused["error"]["reason"], "session-paused", "{refused:#}");
    assert!(
        refused["error"]["fix"]
            .as_str()
            .is_some_and(|f| f.starts_with("teapot sessions resume alice")),
        "{refused:#}"
    );

    // A dry run changes nothing.
    let (exit, dry) = world.checked(&["sessions", "resume", "alice", "--dry-run"]);
    printed.push(dry.to_string());
    assert_eq!(exit, 0, "{dry:#}");
    // The result is under the envelope's `resumed` key.
    assert_eq!(dry["resumed"]["was_paused"], true, "{dry:#}");
    assert_eq!(dry["resumed"]["resumed"], false, "{dry:#}");
    let (exit, still) = send();
    assert_eq!(exit, 4, "{still:#}");

    // Resumed: the reason and the evidence flows, and `sessions check` next.
    let (exit, resumed) = world.checked(&["sessions", "resume", "alice"]);
    printed.push(resumed.to_string());
    assert_eq!(exit, 0, "{resumed:#}");
    let result = &resumed["resumed"];
    assert_eq!(result["was_paused"], true, "{resumed:#}");
    assert_eq!(result["resumed"], true, "{resumed:#}");
    assert!(
        result["reason"]
            .as_str()
            .is_some_and(|r| r.contains("logged out again")),
        "{resumed:#}"
    );
    assert!(
        result["evidence"]
            .as_array()
            .is_some_and(|e| !e.is_empty() && e.iter().all(Value::is_u64)),
        "{resumed:#}"
    );
    assert!(
        resumed.to_string().contains("teapot sessions check alice"),
        "{resumed:#}"
    );

    // Not refused any more: it reaches the peer, and the logged-out answer
    // is a first one again: one login, one retry, then paused again.
    let before = state::counter("login_failed");
    let (exit, again) = send();
    printed.push(again.to_string());
    assert_eq!(exit, 0, "{again:#}");
    let relogin = find(&again, "relogin").expect("relogin");
    assert_eq!(relogin["ran"], true, "{again:#}");
    assert_eq!(relogin["retried"], true, "{again:#}");
    assert_eq!(relogin["paused"], true, "{again:#}");
    assert_eq!(state::counter("login_failed"), before + 1, "one login");

    // Not paused: says so, changes nothing; unknown: no-such-session.
    let (exit, _) = world.checked(&["sessions", "resume", "alice"]);
    assert_eq!(exit, 0);
    let (exit, active) = world.checked(&["sessions", "resume", "alice"]);
    printed.push(active.to_string());
    assert_eq!(exit, 0, "{active:#}");
    assert_eq!(active["resumed"]["was_paused"], false, "{active:#}");
    assert_eq!(active["resumed"]["resumed"], false, "{active:#}");
    assert!(active.to_string().contains("not paused"), "{active:#}");
    let (exit, unknown) = world.checked(&["sessions", "resume", "nobody"]);
    assert_eq!(exit, 1, "{unknown:#}");
    assert_eq!(unknown["error"]["reason"], "no-such-session", "{unknown:#}");
    let out = world.run(&["sessions", "resume", "alice"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(stdout(&out).contains("not paused"), "{}", stdout(&out));
    printed.push(stdout(&out));
    assert_no_session_values(&world, printed);
}

/// bn-k64x: no secret, password or cookie value in `printed` or in the
/// audit rows of `sessions resume`.
fn assert_no_session_values(world: &World, mut printed: Vec<String>) {
    let rows = world.audited("sessions.resume", 3);
    assert!(
        rows.iter()
            .filter(|e| e.command == "sessions.resume")
            .count()
            >= 3,
        "{rows:?}"
    );
    printed.extend(rows.iter().map(|e| format!("{e:?}")));
    let (_, values) = world.json(&["sessions", "show", "alice", "--values", "--yes"]);
    let cookies: Vec<String> = values["values"]["cookies"]
        .as_array()
        .or_else(|| find(&values, "cookies").and_then(Value::as_array))
        .map_or_default(|c| {
            c.iter()
                .filter_map(|c| c["value"].as_str().map(str::to_owned))
                .collect()
        });
    // The failed login sets no cookie, so the jar may be empty; the
    // password marker went out in each login's POST (not vacuous).
    for text in &printed {
        assert!(!text.contains(SECRET_MARK), "{text}");
        assert!(!text.contains("alice-pass-1"), "{text}");
        for cookie in cookies.iter().filter(|c| c.len() >= 8) {
            assert!(!text.contains(cookie.as_str()), "{text}");
        }
    }
}

#[test]
fn a_missing_extraction_names_the_step_and_the_rule() {
    let world = World::new(&[]);
    world.macro_file(
        "missing",
        r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://TB/hello"

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://TB/hello"

[[steps.extract]]
name = "order_ref"
from = "regex"
expr = "ORDER-([0-9]+)"

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://TB/hello?ref={{order_ref}}"
"#,
    );
    let (exit, value) = world.run_macro("missing", "alice", &[]);
    assert_eq!(exit, 2, "{value:#}");
    assert_eq!(value["error"]["reason"], "extract-missing", "{value:#}");
    let message = value["error"]["message"].as_str().expect("message");
    assert!(message.contains("step 2"), "{message}");
    assert!(message.contains("order_ref"), "{message}");
    assert!(message.contains("regex"), "{message}");
    // The text error says the same.
    let out = world.run(&["macros", "run", "missing", "--session", "alice", "--yes"]);
    assert_eq!(code(&out), 2);
    let text = stderr(&out);
    assert!(
        text.contains("step 2") && text.contains("order_ref"),
        "{text}"
    );
}

#[test]
fn a_ten_mebibyte_answer_is_read_within_bounds() {
    let world = World::new(&[]);
    world.macro_file(
        "large",
        r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://TB/large?bytes=10485760"

[[steps.extract]]
name = "never"
from = "regex"
expr = "NOT-IN-THE-PATTERN-([0-9]+)"
"#,
    );
    let (exit, value) = world.run_macro("large", "alice", &[]);
    assert_eq!(exit, 2, "{value:#}");
    assert_eq!(value["error"]["reason"], "extract-missing", "{value:#}");
    let message = value["error"]["message"].as_str().expect("message");
    assert!(
        message.contains("step 1") && message.contains("never"),
        "{message}"
    );
    assert!(message.len() < 2048, "{message}");
    // The engine is still there and answers.
    let (exit, status) = world.json(&["proxy", "status"]);
    assert_eq!(exit, 0, "{status:#}");
}

#[test]
fn dry_run_lists_the_steps_and_the_units_and_sends_nothing() {
    let world = World::new(&["http://ORIGIN_A"]);
    world.macro_file(
        "plan",
        r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://ORIGIN_A/form"

[[steps.extract]]
name = "csrf"
from = "css_selector"
expr = "input[name=csrf]"

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://ORIGIN_A/buy"
headers = [["X-Token", "{{secret:alice.token}}"], ["Content-Type", "application/x-www-form-urlencoded"]]
body = { text = "csrf={{csrf}}" }

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://ORIGIN_A/confirm"
"#,
    );
    let (exit, value) = world.run_macro("plan", "alice", &["--dry-run"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(
        find(&value, "dry_run"),
        Some(&Value::from(true)),
        "{value:#}"
    );
    assert_eq!(
        find(&value, "outcome"),
        Some(&Value::from("planned")),
        "{value:#}"
    );
    assert_eq!(find(&value, "units"), Some(&Value::from(3)), "{value:#}");
    assert_eq!(
        find(&value, "state_changing"),
        Some(&serde_json::json!([2, 3])),
        "{value:#}"
    );
    let rows = steps(&value);
    assert_eq!(rows.len(), 3, "{value:#}");
    assert!(rows.iter().all(|r| r["outcome"] == "planned"), "{value:#}");
    assert_eq!(rows[0]["set"][0]["name"], "csrf", "{value:#}");

    // --until 1: one step planned, one unit.
    let (exit, value) = world.run_macro("plan", "alice", &["--dry-run", "--until", "1"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(find(&value, "units"), Some(&Value::from(1)), "{value:#}");
    let rows = steps(&value);
    assert_eq!(rows[0]["outcome"], "planned", "{value:#}");
    assert_eq!(rows[1]["outcome"], "not-run", "{value:#}");

    // Text: the steps as a table, and what would be spent.
    let out = world.run(&["macros", "run", "plan", "--session", "alice", "--dry-run"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = format!("{}{}", stdout(&out), stderr(&out));
    assert!(text.contains("/buy") && text.contains("planned"), "{text}");
    assert!(!text.contains(SECRET_MARK), "{text}");

    assert!(nothing_connected(&world.a), "a dry run sent a request");
    assert!(
        world.jobs().iter().all(|j| j.kind != "macro-run"),
        "a dry run started a job"
    );
}

#[test]
fn until_stops_after_that_step() {
    let world = World::new(&[]);
    world.macro_file("checkout", CHECKOUT);
    let (exit, value) = world.run_macro("checkout", "alice", &["--until", "2"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(
        find(&value, "outcome"),
        Some(&Value::from("until")),
        "{value:#}"
    );
    let rows = steps(&value);
    assert_eq!(rows[1]["outcome"], "complete", "{value:#}");
    assert_eq!(rows[2]["outcome"], "not-run", "{value:#}");
    assert_eq!(find(&value, "units"), Some(&Value::from(2)), "{value:#}");
    assert!(rows[2]["flow"].is_null(), "{value:#}");
    let (exit, value) = world.run_macro("checkout", "alice", &["--until", "9"]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "bad-until", "{value:#}");
}

#[test]
fn compute_fills_a_value_through_a_lua_command_and_cannot_send() {
    let world = World::new(&[]);
    world.macro_file(
        "signed",
        r#"format = 1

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
state_changing = false

[steps.compute]
command = "macro.sign"
sets = ["sig", "count"]

[steps.request]
method = "GET"
url = "http://TB/echo"
headers = [["X-Sig", "{{sig}}"], ["X-Count", "{{count}}"]]

[[steps.extract]]
name = "echoed"
from = "regex"
# bn-13yf round 12: not `x-sig: (...)`: `X-Sig` is a sensitive name now, and
# a sensitive name with a separator in an extract expression reads as a
# pasted value.
expr = "(sig-csrf-[0-9]+)"
"#,
    );
    let (exit, value) = world.run_macro("signed", "alice", &[]);
    assert_eq!(exit, 0, "{value:#}");
    let rows = steps(&value);
    assert_eq!(rows[1]["compute"], "macro.sign", "{value:#}");
    let set = rows[1]["set"].as_array().expect("set");
    let sig = set.iter().find(|s| s["name"] == "sig").expect("sig");
    assert_eq!(sig["by"], "compute", "{value:#}");
    // `sig-` and the testbed's `csrf-NNNN`.
    assert_eq!(sig["len"], 13, "{value:#}");
    let echoed = set.iter().find(|s| s["name"] == "echoed").expect("echoed");
    assert_eq!(
        echoed["len"], 13,
        "the echo carried the computed value: {value:#}"
    );
    let count = set.iter().find(|s| s["name"] == "count").expect("count");
    assert_eq!(count["len"], 1, "{value:#}");

    // A compute command that sends is refused, and nothing reaches the
    // origin it names.
    world.macro_file(
        "leaky",
        r#"format = 1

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
state_changing = false

[steps.compute]
command = "macro.leak"
sets = ["sig"]

[steps.request]
method = "GET"
url = "http://TB/hello?s={{sig}}"
"#,
    );
    let (exit, value) = world.run_macro("leaky", "alice", &[]);
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(value["error"]["reason"], "compute-cannot-send", "{value:#}");
    assert!(
        nothing_connected(&world.a),
        "a compute command sent a request"
    );
}

#[test]
fn another_sessions_secret_is_refused_before_anything_is_sent() {
    let world = World::new(&["http://ORIGIN_A"]);
    world.macro_file(
        "foreign",
        r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://ORIGIN_A/start"

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://ORIGIN_A/login"
headers = [["Content-Type", "application/x-www-form-urlencoded"]]
body = { text = "password={{secret:bob.password}}" }
"#,
    );
    for extra in [&[][..], &["--dry-run"][..]] {
        let (exit, value) = world.run_macro("foreign", "alice", extra);
        assert_eq!(exit, 4, "{value:#}");
        assert_eq!(
            value["error"]["reason"], "macro-foreign-secret",
            "{value:#}"
        );
        let error = value["error"].to_string();
        assert!(
            error.contains("teapot macros run foreign --session bob"),
            "{error}"
        );
        assert!(!error.contains("bob-pass-1"), "{error}");
    }
    assert!(
        nothing_connected(&world.a),
        "a refused macro sent a request"
    );
    assert!(
        world.jobs().iter().all(|j| j.kind != "macro-run"),
        "a refused macro started a job"
    );
}

/// bn-2k90 (review th-1s4upd): a secret whose value would change the shape
/// of the body it is put in (an HTML attribute quote, an end tag, an XML
/// element split, a form pair) refuses the step before anything is sent; the
/// error names the reference, never the value.
#[test]
#[allow(clippy::too_many_lines)]
fn a_secret_that_would_change_the_body_shape_is_refused_before_anything_is_sent() {
    const LEAK: &str = "LEAK-1s4upd-77c1";
    let world = World::new(&["http://ORIGIN_A"]);
    let values = [
        ("quote", format!("x\" data-note=\"{LEAK}")),
        ("tag", format!("x</textarea><p>{LEAK}</p><textarea>")),
        ("xml", format!("x</password><note>{LEAK}</note><password>")),
        ("attr", format!("x' note='{LEAK}")),
        ("pair", format!("x&note={LEAK}")),
        ("json", format!("x\",\"note\":\"{LEAK}")),
        // Review th-zea803: no byte of it is structural alone.
        ("dash", "-Bnd".to_owned()),
    ];
    let mut create = vec![
        "sessions".to_owned(),
        "create".to_owned(),
        "carol".to_owned(),
        "--origin".to_owned(),
        world.expand("http://ORIGIN_A"),
    ];
    for (name, value) in &values {
        world.secret_file(&format!("carol-{name}"), value);
        create.push("--secret".to_owned());
        create.push(format!(
            "{name}=@{}",
            world.root().join(format!("carol-{name}")).display()
        ));
    }
    let args: Vec<&str> = create.iter().map(String::as_str).collect();
    let out = world.run(&args);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let cases = [
        (
            "quote",
            "text/html",
            "<form><input type=password name=password value=\\\"{{secret:carol.quote}}\\\"></form>",
        ),
        (
            "tag",
            "text/html",
            "<form><textarea name=password>{{secret:carol.tag}}</textarea></form>",
        ),
        (
            "xml",
            "application/xml",
            "<a><password>{{secret:carol.xml}}</password></a>",
        ),
        (
            "attr",
            "application/atom+xml",
            "<a password='{{secret:carol.attr}}'/>",
        ),
        (
            "pair",
            "application/x-www-form-urlencoded",
            "password={{secret:carol.pair}}",
        ),
        (
            "json",
            "application/json",
            "{\\\"password\\\": \\\"{{secret:carol.json}}\\\"}",
        ),
        // Review th-zea803: `\r\n-` + `-Bnd` opens a part across pieces.
        (
            "dash",
            "multipart/form-data; boundary=Bnd",
            "--Bnd\\r\\nContent-Disposition: form-data; name=\\\"a\\\"\\r\\n\\r\\nv\\r\\n-{{secret:carol.dash}}\\r\\nContent-Disposition: form-data; name=\\\"note\\\"\\r\\n\\r\\nLEAK\\r\\n--Bnd--\\r\\n",
        ),
    ];
    for (name, content_type, body) in cases {
        world.macro_file(
            &format!("shape-{name}"),
            &format!(
                r#"format = 1

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://ORIGIN_A/login"
headers = [["Content-Type", "{content_type}"]]
body = {{ text = "{body}" }}
"#
            ),
        );
        let (exit, value) = world.run_macro(&format!("shape-{name}"), "carol", &[]);
        assert_ne!(exit, 0, "{name}: {value:#}");
        assert_eq!(
            value["error"]["reason"], "render-failed",
            "{name}: {value:#}"
        );
        let error = value["error"].to_string();
        assert!(
            error.contains(&format!("{{{{secret:carol.{name}}}}}")),
            "{error}"
        );
        assert!(error.contains("it was not sent"), "{error}");
        if name == "dash" {
            assert!(error.contains("change its structure"), "{error}");
        }
        assert!(!value.to_string().contains(LEAK), "{name}: {value:#}");
        assert_eq!(requests_sent(&value), "0", "{name}: {value:#}");
    }
    // The same secret anywhere in the URL (reviews th-1s4upd, th-169bmk):
    // a whole query, a pair start, a query name, a whole path, a value, and
    // after another reference.
    for (n, url) in [
        "http://ORIGIN_A/login?password={{secret:carol.pair}}&n=1",
        "http://ORIGIN_A/login?{{secret:carol.pair}}",
        "http://ORIGIN_A/login?a=1&{{secret:carol.pair}}",
        "http://ORIGIN_A/login?{{secret:carol.pair}}=fixed",
        "http://ORIGIN_A/{{secret:carol.pair}}",
        "http://ORIGIN_A/login?{{secret:carol.quote}}{{secret:carol.pair}}",
    ]
    .into_iter()
    .enumerate()
    {
        world.macro_file(
            &format!("shape-url-{n}"),
            &format!(
                r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "{url}"
"#
            ),
        );
        let (exit, value) = world.run_macro(&format!("shape-url-{n}"), "carol", &[]);
        assert_ne!(exit, 0, "{url}: {value:#}");
        assert_eq!(
            value["error"]["reason"], "render-failed",
            "{url}: {value:#}"
        );
        let error = value["error"].to_string();
        assert!(error.contains("{{secret:carol."), "{error}");
        assert!(error.contains("a request URL"), "{error}");
        assert!(!value.to_string().contains(LEAK), "{url}: {value:#}");
        assert_eq!(requests_sent(&value), "0", "{url}: {value:#}");
    }
    assert!(nothing_connected(&world.a), "a refused step sent a request");
}

/// bn-2vhz: every Fix line of a failing `macros run` is the call as given
/// plus every requirement known at that point (`--yes`, `--session`), so
/// running each one as printed gets further and the last one succeeds.
#[test]
fn each_fix_of_a_macros_run_runs_as_printed_and_the_chain_ends_in_success() {
    let world = World::new(&[]);
    world.macro_file("checkout", CHECKOUT);
    for start in [
        &["macros", "run", "checkout", "--until", "2"][..],
        &["macros", "run", "checkout", "--until", "2", "--yes"][..],
        &[
            "macros",
            "run",
            "checkout",
            "--until",
            "2",
            "--session",
            "alice",
        ][..],
    ] {
        let mut args: Vec<String> = start.iter().map(|a| (*a).to_owned()).collect();
        let mut fixes = Vec::new();
        let value = loop {
            let words: Vec<&str> = args.iter().map(String::as_str).collect();
            let (exit, value) = world.checked(&words);
            if exit == 0 {
                break value;
            }
            let fix = value["error"]["fix"]
                .as_str()
                .unwrap_or_else(|| panic!("no fix for {args:?}: {value:#}"))
                .to_owned();
            fixes.push(fix.clone());
            assert!(fixes.len() <= 2, "{start:?}: still failing: {fixes:?}");
            let rest = fix.strip_prefix("teapot ").expect("a teapot command");
            // The CLI adds `--project DIR`; the harness adds its own.
            let rest = rest.split(" --project ").next().unwrap_or(rest);
            args = rest.split(' ').map(ToOwned::to_owned).collect();
        };
        assert_eq!(
            find(&value, "outcome"),
            Some(&Value::from("until")),
            "{start:?}: {value:#}"
        );
        // The first fix already carries all of it: one rerun succeeds.
        assert!(fixes.len() <= 1, "{start:?}: {fixes:?}");
        for fix in &fixes {
            for part in ["--until 2", "--session alice", "--yes"] {
                assert!(fix.contains(part), "{start:?}: {fix}");
            }
        }
    }
}

/// The two-origin macro: step 1 sends alice's secret to her origin (A),
/// which answers a 307 to B with a value the macro extracts; step 2 would
/// send the secret to B, which is not one of alice's origins.
const OFF_ORIGIN: &str = r#"format = 1

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://ORIGIN_A/start"
headers = [["X-Token", "{{secret:alice.token}}"], ["Content-Type", "application/x-www-form-urlencoded"]]
body = { text = "t={{secret:alice.token}}" }

[[steps.extract]]
name = "ticket"
from = "regex"
expr = "ticket=([A-Za-z0-9-]+)"

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://ORIGIN_B/next?ticket={{ticket}}"
headers = [["X-Token", "{{secret:alice.token}}"]]
"#;

#[test]
fn a_redirect_off_origin_is_not_followed_and_a_secret_never_goes_to_another_origin() {
    let world = World::new(&["http://ORIGIN_A"]);
    world.macro_file("hop", OFF_ORIGIN);
    let answer = format!(
        "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{}/steal\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\nticket={VAR_MARK}",
        world.authority_b(),
        "ticket=".len() + VAR_MARK.len(),
    );
    let server = serve(&world.a, vec![answer.clone(), answer]);

    // JSON and text: the run stops at step 2 with session-origin.
    let (exit, value) = world.run_macro("hop", "alice", &[]);
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(value["error"]["reason"], "session-origin", "{value:#}");
    let message = value["error"]["message"].as_str().expect("message");
    assert!(message.contains("step 2"), "{message}");
    assert!(message.contains("{{secret:alice.token}}"), "{message}");
    let out = world.run(&["macros", "run", "hop", "--session", "alice", "--yes"]);
    assert_eq!(code(&out), 4);
    let text = format!("{}{}", stdout(&out), stderr(&out));
    assert!(text.contains("session-origin"), "{text}");

    // A got the secret twice (its origin); B got nothing (no redirect
    // followed, no step 2).
    let seen = server.join().expect("server");
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|r| r.contains(SECRET_MARK)), "{seen:?}");
    assert!(
        nothing_connected(&world.b),
        "a request reached the other origin"
    );

    // The step table of the stored result: step 1 is the 307 itself.
    // Two jobs ran (the JSON run and the text run); wait for both rows so
    // the marker loop below reads them.
    let job = world
        .jobs_of("macro-run", 2)
        .into_iter()
        .next()
        .expect("job");
    assert_eq!(job.state, "failed", "{job:?}");
    assert_eq!(job.end_reason.as_deref(), Some("session-origin"));
    let result = job.result.expect("result");
    let rows = steps(&result);
    assert_eq!(rows[0]["status"], 307, "{result:#}");
    assert_eq!(rows[0]["class"], "3xx", "{result:#}");
    assert_eq!(rows[0]["outcome"], "complete", "{result:#}");
    assert_eq!(rows[1]["outcome"], "refused", "{result:#}");
    assert_eq!(rows[1]["reason"], "session-origin", "{result:#}");

    // Neither the secret nor the extracted value is in any output, error,
    // audit row or job result.
    let all = format!("{value}{text}");
    for mark in [SECRET_MARK, VAR_MARK] {
        assert!(!all.contains(mark), "{mark} printed: {all}");
        for job in world.jobs_of("macro-run", 2) {
            let row = format!(
                "{:?} {} {:?} {}",
                job.result, job.settings, job.end_reason, job.scope
            );
            assert!(!row.contains(mark), "{mark} in a job row: {row}");
        }
        for event in world.audited("macros.run", 2) {
            let row = format!("{} {:?} {}", event.args, event.reason, event.command);
            assert!(!row.contains(mark), "{mark} in an audit row: {row}");
        }
    }
}

/// bn-e3up: a macro refused for scope at a later step has already sent the
/// earlier steps. The refusal says how many requests it sent, so a client
/// never runs the whole macro again by guess: step 1 reaches the peer once.
#[test]
fn a_macro_refused_for_scope_at_step_two_reports_the_requests_it_sent() {
    let _counters = ORDERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let world = World::new(&["http://TB", "http://other.example.test"]);
    world.macro_file(
        "twostep",
        r#"format = 1

[[steps]]
state_changing = true

[steps.request]
method = "GET"
url = "http://TB/app/api/catalog"

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://other.example.test/x"
"#,
    );
    let before = state::counter("catalog_reads");
    let (exit, value) = world.run_macro("twostep", "alice", &[]);
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(value["error"]["reason"], "out-of-scope", "{value:#}");
    assert_eq!(
        state::counter("catalog_reads"),
        before + 1,
        "step 1 reached the peer once"
    );
    let sent = value["advice"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["type"] == "requests-sent"))
        .unwrap_or_else(|| panic!("a requests-sent advice: {value:#}"));
    assert_eq!(sent["message"], "1", "{value:#}");
}

/// bn-e3up: refused at step 1, nothing was sent and the refusal says so.
#[test]
fn a_macro_refused_for_scope_at_step_one_reports_zero_requests() {
    let world = World::new(&["http://TB", "http://other.example.test"]);
    world.macro_file(
        "firstout",
        r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://other.example.test/x"

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://TB/hello"
"#,
    );
    let (exit, value) = world.run_macro("firstout", "alice", &[]);
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(value["error"]["reason"], "out-of-scope", "{value:#}");
    let sent = value["advice"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["type"] == "requests-sent"))
        .unwrap_or_else(|| panic!("a requests-sent advice: {value:#}"));
    assert_eq!(sent["message"], "0", "{value:#}");
}

/// bn-e3up: the number a refusal reports as `requests-sent`.
fn requests_sent(value: &Value) -> String {
    value["advice"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["type"] == "requests-sent"))
        .unwrap_or_else(|| panic!("a requests-sent advice: {value:#}"))["message"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// bn-e3up: `requests send` and a one-flow replay refused for scope say 0:
/// the client may offer add-and-send on that proof alone.
#[test]
fn a_single_send_refused_for_scope_reports_zero_requests() {
    let world = World::new(&["http://TB", "http://other.example.test"]);
    let (exit, value) = world.json(&[
        "requests",
        "send",
        "GET",
        "http://other.example.test/x",
        "--session",
        "alice",
    ]);
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(value["error"]["reason"], "out-of-scope", "{value:#}");
    assert_eq!(requests_sent(&value), "0", "{value:#}");
}
