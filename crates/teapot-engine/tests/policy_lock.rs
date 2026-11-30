//! The policy lock in a running engine (bn-3p1): refusals over the control
//! socket, the same refusals from the CLI's own process while the engine
//! runs, the lock in the start-up summary and `proxy status` (health), and
//! audit rows that carry the pass.
//!
//! Commands that are not built yet (`pass attach|detach`, `scripts trust`,
//! `lua eval`) are refused by name; their tests at the registry boundary are
//! in `src/policy_lock/tests.rs`. Here the engine's own registry is used.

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
use teapot_engine::commands::{Offline, offline_registry};
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_engine::gate::load::PASS_ENV;
use teapot_engine::policy_lock::{FIX, LockReason, MARKER_FILE, REASON, StartPolicy};
use teapot_store::audit;
use teapot_store::open;
use teapot_store::project::ProjectDir;

const PASS_TEXT: &str = r#"format = 1
id = "lock-test-1"
name = "policy lock"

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

fn assert_locked(result: Result<Envelope, CommandError>, what: &str) {
    let err = result.expect_err(what);
    assert_eq!(
        (err.exit(), err.reason(), err.fix()),
        (Exit::Refused, REASON, Some(FIX)),
        "{what}: {err:?}"
    );
}

fn project() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().join("p");
    (tmp, root)
}

/// Every policy change the engine registry has today, as `(command, args)`.
fn policy_changes() -> Vec<(&'static str, Value)> {
    vec![
        ("config.set", json!({"key": "pass.relay", "value": "block"})),
        (
            "config.set",
            json!({"key": "pass.required", "value": "false"}),
        ),
        (
            "config.set",
            json!({"key": "pass.path", "value": "other.pass.toml"}),
        ),
        (
            "config.set",
            json!({"key": "pass", "value": "{relay = \"allow\"}"}),
        ),
        ("config.set", json!({"key": "PASS.Relay", "value": "allow"})),
        ("config.unset", json!({"key": "pass.path"})),
        ("config.unset", json!({"key": "pass"})),
    ]
}

#[test]
fn a_locked_engine_refuses_policy_changes_over_the_socket_and_offline() {
    let (_tmp, root) = project();
    let engine = Running::start(
        &root,
        StartPolicy {
            lock_policy: true,
            ..StartPolicy::default()
        },
        env(&root),
    );
    let dir = ProjectDir::new(&root);
    let config_before = fs::read_to_string(dir.config_path()).unwrap_or_default();

    let summary = engine.started.summary().join("\n");
    assert!(summary.contains("policy locked"), "{summary}");
    let health = serde_json::to_value(engine.started.engine.health()).expect("json");
    assert_eq!(health["policy_lock"]["locked"], true, "{health:#}");
    assert_eq!(
        health["policy_lock"]["reasons"],
        json!(["lock-policy-flag"])
    );
    assert!(dir.store().join(MARKER_FILE).exists());

    for (command, args) in policy_changes() {
        assert_locked(engine.socket(command, &args), command);
        assert_locked(offline(&root, command, args), &format!("offline {command}"));
    }
    assert_eq!(
        fs::read_to_string(dir.config_path()).unwrap_or_default(),
        config_before,
        "nothing was written"
    );

    // A hand edit of the pass section is not applied, and reload says so.
    fs::write(
        dir.config_path(),
        format!("{config_before}\n[pass]\nrequired = true\n"),
    )
    .expect("hand edit");
    assert_locked(engine.socket("config.reload", &json!({})), "reload");
    assert_locked(offline(&root, "config.reload", json!({})), "offline reload");
    fs::write(dir.config_path(), &config_before).expect("revert");
    engine
        .socket("config.reload", &json!({}))
        .expect("reload with the pass section as at start");

    // Typos get the typo error; reads and other settings are untouched.
    let err = engine
        .socket(
            "config.set",
            &json!({"key": "pass.requird", "value": "true"}),
        )
        .expect_err("typo");
    assert_eq!((err.exit(), err.reason()), (Exit::Usage, "unknown-key"));
    engine
        .socket("config.get", &json!({"key": "pass.relay"}))
        .expect("read");
    engine.socket("config.list", &json!({})).expect("list");
    engine
        .socket("config.set", &json!({"key": "log.level", "value": "debug"}))
        .expect("other settings");

    engine.stop();
    assert!(!dir.store().join(MARKER_FILE).exists(), "marker removed");
    // With the engine stopped, the person can change the policy.
    offline(
        &root,
        "config.set",
        json!({"key": "pass.relay", "value": "block"}),
    )
    .expect("no engine, no lock");

    // The refusals over the socket were audited.
    let conn = open::open_read(&dir).expect("open");
    let rows = audit::recent(&conn, 200).expect("events");
    let refused = rows
        .iter()
        .filter(|r| r.reason.as_deref() == Some(REASON))
        .count();
    assert!(refused > policy_changes().len(), "{rows:#?}");
}

#[test]
fn an_engine_started_with_a_pass_is_locked_and_its_refusals_carry_the_pass() {
    let (tmp, root) = project();
    let pass = tmp.path().join("engagement.pass.toml");
    fs::write(&pass, PASS_TEXT).expect("pass");
    fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).expect("chmod");
    let engine = Running::start(
        &root,
        StartPolicy::default(),
        env(&root).with(PASS_ENV, pass),
    );
    let status = engine
        .started
        .engine
        .policy
        .status(teapot_engine::policy_lock::pass_in_force(
            &engine.started.engine.gate,
        ));
    assert!(status.locked);
    assert_eq!(status.reasons, [LockReason::PassEnv]);
    let in_force = status.pass.expect("pass in force");
    assert_eq!(in_force.id, "lock-test-1");
    assert!(
        in_force.digest.starts_with("sha256:"),
        "{}",
        in_force.digest
    );

    assert_locked(
        engine.socket(
            "config.set",
            &json!({"key": "pass.relay", "value": "allow"}),
        ),
        "set",
    );
    assert_locked(
        engine.socket("config.unset", &json!({"key": "pass.required"})),
        "unset",
    );
    engine.stop();

    let conn = open::open_read(&ProjectDir::new(&root)).expect("open");
    let rows = audit::recent(&conn, 100).expect("events");
    let refused: Vec<_> = rows
        .iter()
        .filter(|r| r.reason.as_deref() == Some(REASON))
        .collect();
    assert_eq!(refused.len(), 2, "{rows:#?}");
    for row in refused {
        assert_eq!(row.exit_code, 4);
        assert_eq!(
            row.pass,
            Some((in_force.id.clone(), in_force.digest.clone())),
            "{row:?}"
        );
    }
}

#[test]
fn an_unlocked_engine_lets_policy_settings_change() {
    let (_tmp, root) = project();
    let engine = Running::start(&root, StartPolicy::default(), env(&root));
    assert!(!engine.started.engine.policy.is_locked());
    assert!(!ProjectDir::new(&root).store().join(MARKER_FILE).exists());
    let valid = policy_changes()
        .into_iter()
        .filter(|(_, args)| args["key"] != "PASS.Relay");
    for (command, args) in valid {
        // `pass` as a whole table, and its removal, are valid edits here too.
        engine.socket(command, &args).expect(command);
        offline(&root, command, args).expect(command);
    }
    engine.stop();
}
