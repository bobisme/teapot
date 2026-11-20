//! The engine-side parts of bn-6vy, in a real engine in this process:
//! `CaptureChanged` on the event bus when capture fails, the indexer
//! started at engine start (the health snapshot's index backlog), and
//! `proxy capture resume` through the engine's registry.
//!
//! Every wait has a hang guard of 30 s; nothing asserts a duration.

use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::json;
use teapot_api::registry::{Client, ClientKind, CollectItems, Request};
use teapot_core::dirs::Env;
use teapot_engine::capture::bus::{EngineEvent, EventKind, Item};
use teapot_engine::engine::{self, EngineOptions};
use teapot_store::project::ProjectDir;
use time::OffsetDateTime;

const GUARD: Duration = Duration::from_secs(30);

fn scratch(config: &str) -> (tempfile::TempDir, EngineOptions) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir: PathBuf = tmp.path().to_owned();
    std::fs::create_dir_all(dir.join("p/.teapot")).expect("project dir");
    std::fs::create_dir_all(dir.join("run")).expect("runtime dir");
    std::fs::write(dir.join("p/.teapot/config.toml"), config).expect("config");
    let env = Env::new()
        .with("XDG_RUNTIME_DIR", dir.join("run"))
        .with("XDG_DATA_HOME", dir.join("data"))
        .with("XDG_STATE_HOME", dir.join("state"));
    let mut options = EngineOptions::new(ProjectDir::new(dir.join("p")), env);
    options.handle_signals = false;
    options.log = None;
    (tmp, options)
}

#[test]
fn a_capture_failure_is_published_and_resume_is_refused_while_the_disk_is_short() {
    // No filesystem has an exbibyte free: capture fails at the first look.
    let (_tmp, options) =
        scratch("[proxy]\nport = 0\n[budget]\nmin-free-mib = 1099511627776\ncheck-ms = 100\n");
    let (tx, rx) = mpsc::channel();
    let thread = std::thread::spawn(move || {
        engine::run(options, |started| {
            let events = started.engine.bus.subscribe_thread(None);
            tx.send((started.clone(), events)).expect("send");
        })
    });
    let (started, events) = rx.recv_timeout(GUARD).expect("the engine started");

    // The indexer runs from start: the backlog is a number, not null.
    assert!(started.engine.health().pending.index_backlog.is_some());

    let began = Instant::now();
    let reason = loop {
        assert!(began.elapsed() < GUARD, "no CaptureChanged event");
        let mut got = Vec::new();
        events.drain_into(&mut got, 64);
        let found = got.into_iter().find_map(|item| match item {
            Item::Event(e) => match e.kind {
                EventKind::Engine(EngineEvent::CaptureChanged {
                    capturing: false,
                    reason,
                }) => Some(reason),
                _ => None,
            },
            Item::Gap(_) => None,
        });
        if let Some(reason) = found {
            break reason;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(reason.as_deref(), Some("budget-free"));

    // `proxy capture resume` through the engine's own registry.
    let registry = teapot_engine::commands::engine_registry(&started.engine).expect("registry");
    let request = Request::new(
        "proxy.capture.resume",
        json!({}),
        Client::new(ClientKind::Cli),
        OffsetDateTime::UNIX_EPOCH,
    );
    let err = asupersync_free_block_on(registry.invoke(
        &started.engine,
        &request,
        &mut CollectItems::default(),
    ))
    .expect_err("still short of disk");
    assert_eq!(err.reason(), "capture-still-exhausted");
    assert_eq!(started.engine.health().capture.state, "capture-failed");

    started.shutdown.request();
    let stopped = thread.join().expect("engine thread").expect("stopped");
    assert!(stopped.proxy.quiescent);
    assert!(
        started.engine.control.upgrade().is_none(),
        "control outlived the engine"
    );
}

/// Polls a future that needs no reactor (the handler above completes at
/// once) on this thread.
fn asupersync_free_block_on<F: std::future::Future>(future: F) -> F::Output {
    use std::sync::Arc;
    use std::task::{Context, Poll, Wake, Waker};
    struct Unpark(std::thread::Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let mut future = std::pin::pin!(future);
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(out) = future.as_mut().poll(&mut cx) {
            return out;
        }
        std::thread::park();
    }
}
