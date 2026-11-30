//! `pass` and `hosts` commands in a running engine (bn-2sh): the policy lock
//! refuses `pass attach` and `pass detach` over the control socket (and from
//! the CLI's own process while the engine runs), `pass show` prints the lock,
//! and an edit that widens the pass is reported waiting while the running
//! engine still refuses what the start pass did not allow.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::registry::{ClientKind, CollectItems, CommandError, Confirmation, Envelope, Exit};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_core::names::canonical::{WireHost, canonicalize_authority};
use teapot_engine::commands::{Offline, offline_registry};
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_engine::gate::load::PASS_ENV;
use teapot_engine::policy_lock::{FIX, REASON, StartPolicy};
use teapot_store::audit;
use teapot_store::open;
use teapot_store::project::ProjectDir;

const PASS_TEXT: &str = r#"format = 1
id = "pass-cmd-1"
name = "pass commands"

[approval]
owner = "Owner"
reference = "lock"
operator = "tester"
valid_from = "2020-01-01T00:00:00Z"
valid_until = "2099-01-01T00:00:00Z"
revoked = false

[[destination]]
label = "app"
address = "192.0.2.10"
protocol = "tcp"
ports = [80]
names = ["app.example.test"]
"#;

struct Running {
    started: Started,
    thread: JoinHandle<Result<Stopped, EngineError>>,
}

fn env(root: &Path) -> Env {
    Env::new()
        .with("XDG_RUNTIME_DIR", root.join("run"))
        .with("XDG_DATA_HOME", root.join("data"))
        .with("XDG_STATE_HOME", root.join("state"))
}

impl Running {
    fn start(root: &Path, policy: StartPolicy, env: Env) -> Self {
        fs::create_dir_all(root.join(".teapot")).expect("project dir");
        fs::create_dir_all(root.join("run")).expect("run dir");
        let mut options = EngineOptions::new(ProjectDir::new(root), env);
        options.handle_signals = false;
        options.log = None;
        options.policy = policy;
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            engine::run(options, |started| {
                tx.send(started.clone()).expect("send started");
            })
        });
        // A hang guard, not a measurement.
        let started = rx
            .recv_timeout(Duration::from_secs(60))
            .expect("the engine started");
        Self { started, thread }
    }

    /// One call over the control socket, as a CLI in another terminal sends it.
    fn socket(&self, command: &str, args: &Value) -> Result<Envelope, CommandError> {
        let mut conn = Connection::connect(
            &self.started.control_socket,
            &Hello::new(ClientKind::Cli, Some(self.started.project_id.to_string())),
            &ClientConfig::default(),
        )
        .expect("control socket");
        conn.call(
            command,
            args,
            Confirmation::Yes,
            &mut CollectItems::default(),
        )
    }

    fn stop(self) {
        self.started.shutdown.request();
        self.thread
            .join()
            .expect("engine thread")
            .expect("engine stopped cleanly");
    }
}

/// One call in the CLI's own process, as when it does not reach the engine.
fn offline(root: &Path, command: &str, args: Value) -> Result<Envelope, CommandError> {
    let registry = offline_registry(Some(root.to_owned())).expect("registry");
    let request = teapot_api::registry::Request::new(
        command,
        args,
        teapot_api::registry::Client::new(ClientKind::Cli),
        time::macros::datetime!(2026-11-19 12:00 UTC),
    )
    .confirmed(Confirmation::Yes);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let mut items = CollectItems::default();
    let ctx = Offline::new(Some(root.to_owned()));
    let mut future = std::pin::pin!(registry.invoke(&ctx, &request, &mut items));
    match future.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(result) => result,
        std::task::Poll::Pending => panic!("an offline handler waited"),
    }
}

impl Running {
    /// `pass show` until `done` holds of its report: the engine's watch
    /// re-reads the pass file every second of runtime. The loop is a hang
    /// guard (about 30 s), not a measurement.
    fn show_until(&self, done: impl Fn(&Value) -> bool) -> Envelope {
        for _ in 0..300 {
            let shown = self.socket("pass.show", &json!({})).expect("show");
            if done(&shown.value) {
                return shown;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("the watch never applied the edit");
    }
}

fn assert_locked(result: Result<Envelope, CommandError>, what: &str) {
    let err = result.expect_err(what);
    assert_eq!(
        (err.exit(), err.reason(), err.fix()),
        (Exit::Refused, REASON, Some(FIX)),
        "{what}: {err:?}"
    );
}

fn write_pass(path: &Path, text: &str) {
    fs::write(path, text).expect("pass");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod");
}

fn project() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().join("p");
    (tmp, root)
}

#[test]
fn a_locked_engine_refuses_pass_attach_and_detach_over_the_socket_and_offline() {
    let (tmp, root) = project();
    let pass = tmp.path().join("engagement.pass.toml");
    write_pass(&pass, PASS_TEXT);
    let engine = Running::start(
        &root,
        StartPolicy::default(),
        env(&root).with(PASS_ENV, &pass),
    );
    let dir = ProjectDir::new(&root);
    let config_before = fs::read_to_string(dir.config_path()).unwrap_or_default();
    let other = tmp.path().join("other.pass.toml");
    write_pass(&other, PASS_TEXT);

    let attach = json!({"file": other.to_string_lossy()});
    assert_locked(engine.socket("pass.attach", &attach), "attach");
    assert_locked(engine.socket("pass.detach", &json!({})), "detach");
    assert_locked(offline(&root, "pass.attach", attach), "offline attach");
    assert_locked(offline(&root, "pass.detach", json!({})), "offline detach");
    assert_eq!(
        fs::read_to_string(dir.config_path()).unwrap_or_default(),
        config_before,
        "nothing was written"
    );

    // The refusals over the socket carry the pass in force.
    let conn = open::open_read(&dir).expect("open");
    let rows = audit::recent(&conn, 100).expect("events");
    for command in ["pass.attach", "pass.detach"] {
        let row = rows
            .iter()
            .find(|r| r.command == command)
            .unwrap_or_else(|| panic!("{command}: {rows:#?}"));
        assert_eq!((row.exit_code, row.reason.as_deref()), (4, Some(REASON)));
        assert_eq!(row.pass.as_ref().map(|p| p.0.as_str()), Some("pass-cmd-1"));
    }

    // `pass show` prints the lock; reads and `hosts` are not locked.
    let shown = engine.socket("pass.show", &json!({})).expect("show");
    let lock = &shown.value["lock"];
    assert_eq!(lock["locked"], true, "{shown:#?}");
    assert_eq!(lock["reasons"], json!(["started with TEAPOT_PASS"]));
    assert!(
        lock["refused"]
            .as_array()
            .is_some_and(|l| l.iter().any(|x| x == "pass attach" || x == "pass detach")),
        "{lock}"
    );
    assert_eq!(shown.value["state"], "bound");
    assert_eq!(shown.value["source"], "env");
    assert_eq!(shown.value["id"], "pass-cmd-1");
    assert_eq!(shown.value["enforcement"]["on"], false);
    assert_eq!(shown.value["enforcement"]["playpen_enforces_names"], false);
    engine
        .socket("hosts.add", &json!({"pin": "app.example.test=192.0.2.10"}))
        .expect("hosts add is not locked");
    let listed = engine.socket("hosts.list", &json!({})).expect("hosts list");
    assert_eq!(listed.value[0]["name"], "app.example.test");
    // The engine reads pins at start: it says so.
    let removed = engine
        .socket("hosts.remove", &json!({"name": "app.example.test"}))
        .expect("remove");
    assert!(removed.advice.iter().any(|a| a.kind == "restart-to-apply"));
    engine.stop();

    // Stopped, the person can change it.
    offline(&root, "pass.detach", json!({})).expect("no engine, no lock");
}

#[test]
fn a_widening_edit_is_reported_waiting_and_the_running_engine_still_refuses_the_name() {
    let (tmp, root) = project();
    let pass = tmp.path().join("engagement.pass.toml");
    write_pass(&pass, PASS_TEXT);
    let engine = Running::start(
        &root,
        StartPolicy::default(),
        env(&root).with(PASS_ENV, &pass),
    );
    let gate = &engine.started.engine.gate;
    let addr = "192.0.2.10:80".parse().expect("addr");
    let name = |n: &str| match canonicalize_authority(n.as_bytes()) {
        Ok(WireHost::Name(name)) => name,
        other => panic!("{n}: {other:?}"),
    };
    assert!(
        gate.check_address(addr, None, Some(&name("app.example.test")))
            .is_ok()
    );
    assert_eq!(
        gate.check_address(addr, None, Some(&name("new.example.test")))
            .expect_err("not listed")
            .code(),
        "name-not-listed"
    );
    let before = engine.socket("pass.show", &json!({})).expect("show");
    assert_eq!(before.value["newer_pass"], Value::Null);

    // The owner adds a name to the file while the engine runs.
    let widened = PASS_TEXT.replace(
        "names = [\"app.example.test\"]",
        "names = [\"app.example.test\", \"new.example.test\"]",
    );
    assert_ne!(widened, PASS_TEXT);
    write_pass(&pass, &widened);

    let shown = engine.show_until(|v| !v["newer_pass"].is_null());
    let newer = &shown.value["newer_pass"];
    let widens = newer["widens"].to_string();
    assert!(widens.contains("new.example.test"), "{shown:#?}");
    assert_eq!(newer["narrows"], json!([]));
    assert!(
        shown
            .advice
            .iter()
            .any(|a| a.kind == "newer-pass-waiting" && a.message.contains("new.example.test")),
        "{shown:#?}"
    );
    // The engine still applies the pass it started with.
    assert_eq!(shown.value["digest"], before.value["digest"]);
    assert_eq!(
        gate.check_address(addr, None, Some(&name("new.example.test")))
            .expect_err("still refused")
            .code(),
        "name-not-listed"
    );
    // `pass check` asks the start pass, not the file on disk.
    engine
        .socket("hosts.add", &json!({"pin": "new.example.test=192.0.2.10"}))
        .expect("pin");
    let err = engine
        .socket("pass.check", &json!({"target": "new.example.test:80"}))
        .expect_err("refused");
    assert_eq!(
        (err.exit(), err.reason()),
        (Exit::Refused, "name-not-listed")
    );
    engine.stop();
}

#[test]
fn pass_check_over_the_socket_is_not_counted_as_a_refusal() {
    let (tmp, root) = project();
    let pass = tmp.path().join("engagement.pass.toml");
    write_pass(&pass, PASS_TEXT);
    let engine = Running::start(
        &root,
        StartPolicy::default(),
        env(&root).with(PASS_ENV, &pass),
    );
    engine
        .socket("hosts.add", &json!({"pin": "app.example.test=192.0.2.10"}))
        .expect("pin");
    // The engine's resolver was built at start, but `check` reads the pins
    // in config.toml: the name resolves to the pinned address.
    let ok = engine
        .socket(
            "pass.check",
            &json!({"target": "https://app.example.test:80"}),
        )
        .expect("allowed");
    assert_eq!(ok.value["resolved_by"], "pinned");
    let err = engine
        .socket("pass.check", &json!({"target": "192.0.2.77:80"}))
        .expect_err("refused");
    assert_eq!(
        (err.exit(), err.reason()),
        (Exit::Refused, "address-not-listed")
    );
    let status = engine.started.engine.gate.status();
    assert_eq!((status.refusals_total, status.questions), (0, 0));
    engine.stop();
}

#[test]
fn a_narrowing_edit_is_applied_and_pass_check_refuses_the_removed_name() {
    let (tmp, root) = project();
    let pass = tmp.path().join("engagement.pass.toml");
    let two = PASS_TEXT.replace(
        "names = [\"app.example.test\"]",
        "names = [\"app.example.test\", \"gone.example.test\"]",
    );
    write_pass(&pass, &two);
    let engine = Running::start(
        &root,
        StartPolicy::default(),
        env(&root).with(PASS_ENV, &pass),
    );
    engine
        .socket("hosts.add", &json!({"pin": "gone.example.test=192.0.2.10"}))
        .expect("pin");
    let args = json!({"target": "gone.example.test:80"});
    engine
        .socket("pass.check", &args)
        .expect("allowed at start");

    // The owner removes a name: the watch applies it without a restart.
    write_pass(&pass, PASS_TEXT);
    let shown = engine.show_until(|v| !v["newer_pass"].is_null());
    let newer = &shown.value["newer_pass"];
    assert_eq!(newer["widens"], json!([]), "{shown:#?}");
    assert!(
        newer["narrows"].to_string().contains("gone.example.test"),
        "{shown:#?}"
    );
    assert_eq!(shown.value["state"], "bound");
    assert!(
        shown.advice.iter().any(|a| a.kind == "newer-pass-waiting"
            && a.message.contains("in force from the next request"))
    );

    let err = engine.socket("pass.check", &args).expect_err("refused now");
    assert_eq!(
        (err.exit(), err.reason()),
        (Exit::Refused, "name-not-listed")
    );
    // The name still listed is still allowed, and the gate counted nothing
    // for the checks (the engine's real refusals are the only ones counted).
    engine
        .socket("pass.check", &json!({"target": "192.0.2.10:80"}))
        .expect_err("address alone needs a name");
    let status = engine.started.engine.gate.status();
    assert_eq!(status.refusals_total, 0);
    engine.stop();
}
