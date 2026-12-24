//! The engine's `t.store`, `t.scope` and `t.log` services, without Lua
//! (the Lua side is tested in `teapot-lua`, both together in
//! `tests/lab/lua_store.rs`).

use std::sync::mpsc;

use serde_json::json;
use teapot_core::scope::{Scope, ScopeEntry};
use time::OffsetDateTime;

use super::*;
use crate::clock::Clock;
use crate::obs::log::LogOptions;
use teapot_store::config::log::{LogConfig, LogLevel as Level};

/// A hang guard only (WORKER rule 11).
const GUARD: Duration = Duration::from_secs(30);

/// A clock a test moves.
#[derive(Debug, Default)]
struct Step(Mutex<Duration>);

impl Step {
    fn advance(&self, by: Duration) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) += by;
    }
}

impl Clock for Step {
    fn now_utc(&self) -> OffsetDateTime {
        time::macros::datetime!(1970-01-01 0:00 UTC)
    }
    fn monotonic(&self) -> Duration {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Records each batch; refuses while `fail` is set.
struct Recorder {
    batches: Mutex<mpsc::Sender<Vec<Change>>>,
    fail: Mutex<bool>,
}

impl Persist for Recorder {
    fn write(&self, changes: Vec<Change>) -> Result<(), String> {
        if *self.fail.lock().unwrap_or_else(PoisonError::into_inner) {
            let _ = self
                .batches
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .send(Vec::new());
            return Err("capture is paused".to_owned());
        }
        let _ = self
            .batches
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .send(changes);
        Ok(())
    }
}

fn bound(
    rows: Vec<Row>,
    scope: Scope,
) -> (
    Access,
    Arc<Recorder>,
    mpsc::Receiver<Vec<Change>>,
    Arc<Step>,
) {
    let (tx, rx) = mpsc::channel();
    let recorder = Arc::new(Recorder {
        batches: Mutex::new(tx),
        fail: Mutex::new(false),
    });
    let clock = Arc::new(Step::default());
    let access = Access::new();
    access.bind(Binding {
        clock: Arc::clone(&clock) as SharedClock,
        scope: ScopeSnapshot::new(scope),
        rows,
        persist: Arc::clone(&recorder) as Arc<dyn Persist>,
    });
    (access, recorder, rx, clock)
}

fn change(key: &str, value: Option<&str>) -> Change {
    Change {
        script: "s".to_owned(),
        key: key.to_owned(),
        value: value.map(ToOwned::to_owned),
    }
}

/// Every change received until `want` (by key) is reached.
fn until(rx: &mpsc::Receiver<Vec<Change>>, want: &Change) -> Vec<Change> {
    let mut seen = Vec::new();
    while !seen.contains(want) {
        seen.extend(rx.recv_timeout(GUARD).expect("a batch"));
    }
    seen
}

#[test]
fn writes_are_seen_at_once_and_written_behind() {
    let (access, _, rx, _) = bound(
        vec![Row {
            script: "s".to_owned(),
            key: "old".to_owned(),
            value: r#"{"n":1}"#.to_owned(),
        }],
        Scope::default(),
    );
    let store = access.store();
    assert_eq!(store.get("s", "old"), Some(json!({"n": 1})));
    store.set("s", "k", json!([1, "two"])).expect("set");
    // Memory first: the read does not wait for the write.
    assert_eq!(store.get("s", "k"), Some(json!([1, "two"])));
    assert_eq!(store.keys("s"), ["k", "old"]);
    assert!(store.get("other", "k").is_none());
    let seen = until(&rx, &change("k", Some(r#"[1,"two"]"#)));
    assert!(seen.iter().all(|c| c.script == "s"));
    assert!(store.delete("s", "old"));
    assert!(!store.delete("s", "old"));
    until(&rx, &change("old", None));
    access.stop();
    assert_eq!(store.stats().pending, 0);
}

#[test]
fn a_refused_write_is_kept_and_written_at_stop() {
    let (access, recorder, rx, _) = bound(Vec::new(), Scope::default());
    *recorder.fail.lock().unwrap_or_else(PoisonError::into_inner) = true;
    access.store().set("s", "a", json!(1)).expect("set");
    // The refused try.
    assert_eq!(rx.recv_timeout(GUARD).expect("a try"), Vec::<Change>::new());
    let clock = crate::clock::SystemClock::shared();
    let deadline = clock.monotonic() + GUARD;
    while access.store().stats().failed == 0 {
        assert!(clock.monotonic() < deadline, "no refused try");
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        access.store().stats().pending,
        1,
        "kept, not retried in a loop"
    );
    *recorder.fail.lock().unwrap_or_else(PoisonError::into_inner) = false;
    access.store().set("s", "a", json!(2)).expect("set");
    access.store().set("s", "b", json!(3)).expect("set");
    access.stop();
    let mut written = Vec::new();
    while let Ok(batch) = rx.try_recv() {
        written.extend(batch);
    }
    assert!(written.contains(&change("a", Some("2"))), "{written:?}");
    assert!(written.contains(&change("b", Some("3"))), "{written:?}");
    assert!(
        !written.contains(&change("a", Some("1"))),
        "folded into the last value"
    );
    assert_eq!(access.store().stats().pending, 0);
}

#[test]
fn the_caps_name_their_limit() {
    let store = KvStore::default();
    let big = Value::String("x".repeat(VALUE_MAX));
    let error = store.set("s", "k", big).expect_err("too big").to_string();
    assert!(error.contains("65536"), "{error}");
    let error = store
        .set("s", &"k".repeat(257), json!(1))
        .expect_err("key")
        .to_string();
    assert!(error.contains("256"), "{error}");
    // 60,000-byte values: the 18th passes 1 MiB.
    let value = Value::String("x".repeat(60_000));
    for i in 0..17 {
        store
            .set("s", &format!("k{i:02}"), value.clone())
            .expect("fits");
    }
    let error = store
        .set("s", "k17", value.clone())
        .expect_err("full")
        .to_string();
    assert!(error.contains("1048576"), "{error}");
    // Replacing a key counts the new size only; deleting frees its share.
    store.set("s", "k00", value.clone()).expect("replace");
    assert!(store.delete("s", "k00"));
    store.set("s", "k17", value.clone()).expect("room again");
    // Another script has its own cap.
    store.set("t", "k", value).expect("other script");
}

#[test]
fn the_store_without_a_binding_keeps_values_in_memory() {
    let access = Access::new();
    access.store().set("s", "k", json!(true)).expect("set");
    assert_eq!(access.store().get("s", "k"), Some(json!(true)));
    access.stop();
}

#[test]
fn the_scope_is_the_confirmed_one() {
    let entry = ScopeEntry::parse("app.example")
        .expect("entry")
        .with_subdomains()
        .expect("subdomains");
    let https = ScopeEntry::parse("https://pay.test").expect("entry");
    let scope = Scope::from_entries(vec![entry, https]).expect("scope");
    let (access, _, _, _) = bound(Vec::new(), scope);
    let view = &access.scope;
    assert!(view.contains("https://api.app.example/login?x=1"));
    assert!(view.contains("http://app.example/"));
    assert!(view.contains("api.app.example"));
    assert!(view.contains("API.App.Example:8443"));
    assert!(view.contains("https://pay.test/a"));
    assert!(!view.contains("http://pay.test/a"), "another scheme");
    assert!(!view.contains("https://other.example/"));
    assert!(!view.contains("badapp.example"));
    assert!(!view.contains("ftp://app.example/"));
    assert!(!view.contains("not a host"));
    assert!(!view.contains(""));
    assert_eq!(
        view.list(),
        ["app.example (with subdomains)", "https://pay.test"]
    );
    // Unbound: empty.
    let none = ScopeAccess::default();
    assert!(!none.contains("app.example"));
    assert_eq!(none.list(), Vec::<String>::new());
    access.stop();
}

#[test]
fn a_script_in_a_loop_cannot_flood_the_log() {
    let (access, _, _, clock) = bound(Vec::new(), Scope::default());
    let log = access.log();
    let admitted = (0..1000).filter(|_| log.admit("loop").is_some()).count();
    assert_eq!(admitted, usize::try_from(LOG_BURST).expect("small"));
    // Another script has its own budget.
    assert_eq!(log.admit("quiet"), Some(0));
    clock.advance(Duration::from_secs(1));
    let after = (0..1000).filter(|_| log.admit("loop").is_some()).count();
    assert_eq!(after, usize::try_from(LOG_PER_SECOND).expect("small"));
    clock.advance(Duration::from_millis(100));
    // The next line out says how many were dropped.
    assert_eq!(log.admit("loop"), Some(1000 - 10));
    access.stop();
}

#[test]
fn log_lines_are_escaped_and_carry_the_script() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("p.log");
    let clock: SharedClock = Arc::new(Step::default());
    let config = LogConfig {
        level: Level::Debug,
        ..LogConfig::default()
    };
    let (subscriber, handle) =
        crate::obs::log::build(path.clone(), &config, LogOptions::default(), &clock).expect("log");
    let log = LogAccess::default();
    tracing::subscriber::with_default(subscriber, || {
        log.log(
            "evil\nname",
            LogLevel::Warn,
            b"a\x1b[31mred\r\n{\"level\":\"ERROR\"} \xff\xe2\x80\xae done",
        );
        log.log("s", LogLevel::Debug, &[b'x'; 2000]);
    });
    assert!(handle.flush(std::time::Duration::from_secs(60)));
    let text = std::fs::read_to_string(&path).expect("read");
    assert!(!text.contains('\u{1b}'), "{text}");
    let lines: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).expect("json"))
        .collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert_eq!(lines[0]["target"], LOG_TARGET);
    assert_eq!(lines[0]["level"], "WARN");
    assert_eq!(lines[0]["script"], "evil\\x0aname");
    assert_eq!(
        lines[0]["message"],
        "a\\x1b[31mred\\x0d\\x0a{\\\"level\\\":\\\"ERROR\\\"} \\xff\\xe2\\x80\\xae done"
    );
    let cut = lines[1]["message"].as_str().expect("text");
    assert!(cut.ends_with("...(+976 bytes)"), "{cut}");
    assert_eq!(lines[1]["level"], "DEBUG");
}

#[test]
fn a_change_is_not_durable_until_it_reached_the_table() {
    // The barrier the passive watermark waits on: a value that was set (or
    // a deletion) is pending, so not durable, until the writer took it; a
    // refused write stays pending (the watermark must wait for it).
    let (access, recorder, rx, _) = bound(Vec::new(), Scope::default());
    let store = access.store();
    assert!(store.is_durable());
    *recorder.fail.lock().unwrap_or_else(PoisonError::into_inner) = true;
    store.set("s", "k", json!(1)).expect("set");
    let _ = rx.recv_timeout(GUARD).expect("a refused batch");
    // The flusher records the refusal after the write returns: wait for it.
    for _ in 0..6000 {
        if store.stats().failed == 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(store.stats().failed, 1);
    assert!(!store.is_durable(), "a refused write is still pending");
    *recorder.fail.lock().unwrap_or_else(PoisonError::into_inner) = false;
    assert!(store.delete("s", "k"));
    until(&rx, &change("k", None));
    for _ in 0..6000 {
        if store.is_durable() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(store.is_durable(), "never durable");
    access.stop();
}
