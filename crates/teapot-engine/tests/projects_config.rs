//! `projects` and `config` commands inside a running engine (bn-lxs): the
//! engine registry with its audit middleware, the shared garbage-collection
//! gate for `projects backup`, and the honest `config reload`.
//!
//! The engine runs in a thread of this process on a temporary project; the
//! commands are invoked on its registry, as the control socket would.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::mpsc;
use std::task::{Context, Poll, Waker};
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::registry::{
    Client, ClientKind, CollectItems, CommandError, Envelope, Exit, Handler as _, Registry, Request,
};
use teapot_core::dirs::Env;
use teapot_engine::commands::engine_registry;
use teapot_engine::engine::{self, EngineCtx, EngineError, EngineOptions, Started, Stopped};
use teapot_store::audit;
use teapot_store::open;
use teapot_store::project::ProjectDir;
use time::macros::datetime;

/// The handlers finish without waiting, so one poll is enough.
fn block_on<F: Future>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match pin!(future).poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("a handler waited"),
    }
}

struct Running {
    started: Started,
    thread: JoinHandle<Result<Stopped, EngineError>>,
    registry: Registry<EngineCtx>,
}

impl Running {
    fn start(root: &Path) -> Self {
        std::fs::create_dir_all(root.join(".teapot")).expect("project dir");
        std::fs::create_dir_all(root.join("run")).expect("run dir");
        let env = Env::new()
            .with("XDG_RUNTIME_DIR", root.join("run"))
            .with("XDG_DATA_HOME", root.join("data"))
            .with("XDG_STATE_HOME", root.join("state"));
        let mut options = EngineOptions::new(ProjectDir::new(root), env);
        options.handle_signals = false;
        options.log = None;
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
        let registry = engine_registry(&started.engine).expect("registry");
        Self {
            started,
            thread,
            registry,
        }
    }

    fn call(&self, command: &str, args: Value) -> Result<Envelope, CommandError> {
        let request = Request::new(
            command,
            args,
            Client::new(ClientKind::Socket),
            datetime!(2026-11-19 12:00 UTC),
        );
        block_on(
            self.registry
                .invoke(&self.started.engine, &request, &mut CollectItems::default()),
        )
    }

    fn stop(self) {
        drop(self.registry);
        self.started.shutdown.request();
        self.thread
            .join()
            .expect("engine thread")
            .expect("engine stopped cleanly");
    }
}

fn project() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().join("p");
    (tmp, root)
}

#[test]
fn the_engine_serves_projects_and_config_and_audits_through_the_writer() {
    let (tmp, root) = project();
    let engine = Running::start(&root);

    // show: this project, with the engine's own pid as the lock holder.
    let shown = engine.call("projects.show", json!({})).expect("show");
    assert_eq!(shown.value["exists"], true);
    assert_eq!(shown.value["engine_pid"], std::process::id());
    assert_eq!(
        shown.value["id"],
        engine.started.project_id.to_string().as_str()
    );

    // backup: through the engine's gate, into an absolute destination.
    let dest = tmp.path().join("copy");
    let made = engine
        .call("projects.backup", json!({"dest": dest}))
        .expect("backup");
    assert_eq!(made.exit, Exit::Success);
    let verified = engine.call("projects.verify", json!({})).expect("verify");
    assert_eq!(verified.value["clean"], true);

    // A relative destination means nothing to an engine; a refused one is exit 1.
    let err = engine
        .call("projects.backup", json!({"dest": "relative"}))
        .expect_err("relative");
    assert_eq!(
        (err.exit(), err.reason()),
        (Exit::Usage, "absolute-path-needed")
    );
    let err = engine
        .call("projects.backup", json!({"dest": root.join("inside")}))
        .expect_err("inside");
    assert_eq!((err.exit(), err.reason()), (Exit::Usage, "backup-refused"));

    // Removal is level 2, so it needs --yes before it is even tried.
    let err = engine
        .call("projects.remove", json!({}))
        .expect_err("needs --yes");
    assert_eq!(err.reason(), "confirmation-required");

    // config: set saves, and the engine says honestly it needs a restart.
    let set = engine
        .call("config.set", json!({"key": "log.level", "value": "debug"}))
        .expect("set");
    assert_eq!(set.value["saved"], true);
    assert!(set.advice.iter().any(|a| a.kind == "restart-to-apply"));
    let got = engine
        .call("config.get", json!({"key": "log.level"}))
        .expect("get");
    assert_eq!(got.value["value"], "debug");
    let reload = engine.call("config.reload", json!({})).expect("reload");
    assert_eq!(reload.value["applied"], false);
    assert!(reload.advice.iter().any(|a| a.kind == "restart-to-apply"));
    let err = engine
        .call("config.set", json!({"key": "log.levl", "value": "debug"}))
        .expect_err("typo");
    assert_eq!(err.reason(), "unknown-key");

    engine.stop();

    // The rows went through the writer, so they are in the database now.
    let conn = open::open_read(&ProjectDir::new(&root)).expect("open");
    let rows = audit::recent(&conn, 100).expect("events");
    let seen: Vec<(&str, u8, &str)> = rows
        .iter()
        .map(|r| (r.command.as_str(), r.exit_code, r.client.as_str()))
        .collect();
    assert_eq!(
        seen,
        [
            ("projects.backup", 0, "socket"),
            ("projects.backup", 1, "socket"),
            ("projects.backup", 1, "socket"),
            ("projects.remove", 1, "socket"),
            ("config.set", 0, "socket"),
            ("config.reload", 0, "socket"),
            ("config.set", 1, "socket"),
        ]
    );
}

/// bn-1922t: an engine never removes a project, not even when its path names
/// a copy that nobody holds and the check before every command was passed (as
/// when the path cannot be examined, or the project moves just after it).
#[test]
fn an_engine_never_removes_a_project() {
    use teapot_api::commands::projects::{ProjectsRemove, ProjectsRemoveArgs};
    let (tmp, root) = project();
    let engine = Running::start(&root);
    let moved = tmp.path().join("moved");
    std::fs::rename(&root, &moved).expect("move the project");
    ProjectDir::new(&root).acquire("copy").expect("another one");

    let args: ProjectsRemoveArgs = serde_json::from_value(json!({})).expect("args");
    let err = block_on(ProjectsRemove::run(&*engine.started.engine, args)).expect_err("refused");
    assert_eq!((err.exit(), err.reason()), (Exit::System, "engine-running"));
    assert!(ProjectDir::new(&root).exists(), "the other was removed");
    engine.stop();
}

/// bn-1922t: the commands let through for a moved project are real ones.
#[test]
fn the_commands_for_the_engine_alone_exist() {
    let (_tmp, root) = project();
    let engine = Running::start(&root);
    for name in teapot_engine::commands::moved::ENGINE_ONLY {
        assert!(engine.registry.get(name).is_some(), "{name}");
    }
    engine.stop();
}
