//! Tests of bn-2x2x (M4, notes/m4-layout.md): the CDP driver against a fake
//! CDP peer on a pipe pair (scripted replies and events), including a reply
//! that never comes; one ignored real-Chromium test on a small SPA.
//!
//! Time is virtual: the driver's idle hook advances a `ManualClock` by
//! [`TICK`] and releases the events scheduled up to the new time. Each
//! look for a message blocks for [`LOOK`] of real time at most, so a 10 s
//! virtual timeout costs about 100 looks.

use std::io::{BufRead as _, BufReader, PipeWriter, Write as _};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::{Value, json};
use teapot_engine::browser::cdp::{self, Cdp, Pipes};
use teapot_engine::clock::Clock as _;
use teapot_engine::crawl::browser::driver::{
    CookieParam, Driver, DriverConfig, DriverError, ElementKind, ElementProblem, MAX_ELEMENTS,
    MAX_FILL, MAX_HREF, MAX_LABEL, MAX_LINKS, MAX_MATCH, MAX_RESULT_BYTES, MAX_ROUTE_CHANGES,
    MAX_SELECTOR, MAX_URL, Pace, PageDriver as _, RouteChangeKind, SCRIPT, SCRIPT_BUDGET, SameSite,
};
use teapot_lab::clock::{DEFAULT_BASE, ManualClock};
use teapot_test_support::pipe::{DRAIN_BOUND, join_within};

/// Virtual time per idle look.
const TICK: Duration = Duration::from_millis(100);
/// Real time one look blocks.
const LOOK: Duration = Duration::from_millis(20);
const SESSION: &str = "S1";

/// What the fake browser does with one command.
#[derive(Default)]
struct Reply {
    /// Raw messages written before the reply.
    before: Vec<Vec<u8>>,
    /// The result; `None` with no `error`: no reply at all.
    result: Option<Value>,
    /// An error reply instead.
    error: Option<String>,
    /// Raw messages written after it.
    after: Vec<Vec<u8>>,
}

impl Reply {
    fn ok(result: Value) -> Self {
        Self {
            result: Some(result),
            ..Self::default()
        }
    }

    fn never() -> Self {
        Self::default()
    }

    fn script(value: &Value) -> Self {
        Self::ok(json!({"result": {"type": "string", "value": value.to_string()}}))
    }

    fn then(mut self, message: Vec<u8>) -> Self {
        self.after.push(message);
        self
    }

    fn first(mut self, message: Vec<u8>) -> Self {
        self.before.push(message);
        self
    }
}

/// One message as the browser frames it.
fn frame(value: &Value) -> Vec<u8> {
    let mut bytes = value.to_string().into_bytes();
    bytes.push(0);
    bytes
}

/// An event of the tab's session.
fn ev(method: &str, params: &Value) -> Vec<u8> {
    frame(&json!({"method": method, "sessionId": SESSION, "params": params}))
}

/// The script operation of a `Runtime.callFunctionOn` command.
fn op(msg: &Value) -> String {
    msg.pointer("/params/arguments/0/value")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned()
}

fn default_reply(method: &str, msg: &Value) -> Reply {
    match method {
        "Page.getFrameTree" => {
            Reply::ok(json!({"frameTree": {"frame": {"id": "F1", "url": "about:blank"}}}))
        }
        "Page.createIsolatedWorld" => Reply::ok(json!({"executionContextId": 7})),
        "Runtime.callFunctionOn" => match op(msg).as_str() {
            "install" => Reply::script(&json!({"installed": true})),
            "mutations" => Reply::script(&json!({"mutations": 0, "installed": true})),
            _ => Reply::script(&json!({})),
        },
        "Page.navigate" => Reply::ok(json!({"frameId": "F1", "loaderId": "L1"}))
            .then(ev(
                "Page.frameNavigated",
                &json!({"frame": {"id": "F1", "url": msg["params"]["url"]}}),
            ))
            .then(ev("Page.loadEventFired", &json!({"timestamp": 1.0}))),
        "Network.setCookie" => Reply::ok(json!({"success": true})),
        "Browser.close" => Reply::never(),
        _ => Reply::ok(json!({})),
    }
}

type Responder = Box<dyn FnMut(&str, &Value) -> Option<Reply> + Send>;

/// The fake browser: the other ends of the pipes, the virtual clock, the
/// commands it saw, and events scheduled by virtual time.
struct Peer {
    clock: ManualClock,
    seen: Arc<Mutex<Vec<Value>>>,
    timed: Timed,
    ended: Arc<AtomicUsize>,
    thread: Option<JoinHandle<()>>,
}

/// Messages due at a virtual time.
type Timed = Arc<Mutex<Vec<(Duration, Vec<u8>)>>>;

fn write_all(writer: &Mutex<PipeWriter>, bytes: &[u8]) {
    let mut w = writer.lock().unwrap_or_else(PoisonError::into_inner);
    let _ = w.write_all(bytes);
}

impl Peer {
    /// Methods seen, in order.
    fn methods(&self) -> Vec<String> {
        self.seen
            .lock()
            .expect("seen")
            .iter()
            .map(|m| m["method"].as_str().unwrap_or("").to_owned())
            .collect()
    }

    fn commands(&self, method: &str) -> Vec<Value> {
        self.seen
            .lock()
            .expect("seen")
            .iter()
            .filter(|m| m["method"] == method)
            .cloned()
            .collect()
    }

    /// Schedules `message` at virtual time `at` (from now).
    fn at(&self, at: Duration, message: Vec<u8>) {
        let due = self.clock.monotonic() + at;
        self.timed.lock().expect("timed").push((due, message));
    }

    fn now(&self) -> Duration {
        self.clock.monotonic()
    }

    /// Virtual time since `t0`.
    fn since(&self, t0: Duration) -> Duration {
        self.now().saturating_sub(t0)
    }

    fn finish(mut self, driver: Driver) {
        drop(driver);
        if let Some(thread) = self.thread.take() {
            join_within(thread, DRAIN_BOUND, "the fake browser's peer");
        }
    }
}

/// A driver over a fake browser that answers with `responder` first and
/// [`default_reply`] otherwise; attached.
fn start(
    config: DriverConfig,
    responder: impl FnMut(&str, &Value) -> Option<Reply> + Send + 'static,
) -> (Driver, Peer) {
    let mut responder: Responder = Box::new(responder);
    let Pipes {
        child_commands,
        child_messages,
        commands,
        messages,
    } = cdp::pipes().expect("pipes");
    let clock = ManualClock::new(DEFAULT_BASE);
    let writer = Arc::new(Mutex::new(child_messages));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let timed: Timed = Arc::new(Mutex::new(Vec::new()));
    let thread = {
        let writer = Arc::clone(&writer);
        let seen = Arc::clone(&seen);
        std::thread::spawn(move || {
            let mut reader = BufReader::new(child_commands);
            loop {
                let mut raw = Vec::new();
                if reader.read_until(0, &mut raw).unwrap_or(0) == 0 {
                    return;
                }
                raw.pop();
                let msg: Value = serde_json::from_slice(&raw).expect("the driver sends JSON");
                let method = msg["method"].as_str().expect("method").to_owned();
                seen.lock().expect("seen").push(msg.clone());
                let reply =
                    responder(&method, &msg).unwrap_or_else(|| default_reply(&method, &msg));
                for m in &reply.before {
                    write_all(&writer, m);
                }
                let mut out = json!({"id": msg["id"], "sessionId": msg["sessionId"]});
                if let Some(error) = reply.error {
                    out["error"] = json!({"code": -32000, "message": error});
                    write_all(&writer, &frame(&out));
                } else if let Some(result) = reply.result {
                    out["result"] = result;
                    write_all(&writer, &frame(&out));
                }
                for m in &reply.after {
                    write_all(&writer, m);
                }
            }
        })
    };
    let idle = {
        let clock = clock.clone();
        let timed = Arc::clone(&timed);
        let writer = Arc::clone(&writer);
        Box::new(move || {
            clock.advance(TICK);
            let now = clock.monotonic();
            let due: Vec<(Duration, Vec<u8>)> = {
                let mut timed = timed.lock().expect("timed");
                let (due, later) = timed.drain(..).partition(|(at, _)| *at <= now);
                *timed = later;
                due
            };
            for (_, m) in due {
                write_all(&writer, &m);
            }
        })
    };
    let ended = Arc::new(AtomicUsize::new(0));
    let hook = {
        let ended = Arc::clone(&ended);
        Box::new(move || {
            ended.fetch_add(1, Ordering::SeqCst);
        })
    };
    let cdp = Cdp::new(commands, messages, clock.shared());
    let mut driver = Driver::new(
        cdp,
        SESSION.to_owned(),
        clock.shared(),
        Pace { wait: LOOK, idle },
        config,
    )
    .on_end(hook);
    driver.attach().expect("attach");
    (
        driver,
        Peer {
            clock,
            seen,
            timed,
            ended,
            thread: Some(thread),
        },
    )
}

const fn quick() -> DriverConfig {
    DriverConfig {
        call_timeout: Duration::from_secs(5),
        load_timeout: Duration::from_secs(5),
    }
}

fn cookie() -> CookieParam {
    CookieParam {
        name: "sid".to_owned(),
        value: "s3cret-value".to_owned(),
        domain: "app.test".to_owned(),
        path: "/".to_owned(),
        secure: true,
        http_only: true,
        same_site: Some(SameSite::Lax),
        expires: None,
    }
}

#[test]
fn attach_cookies_then_navigation_in_that_order() {
    let (mut driver, peer) = start(quick(), |_, _| None);
    driver.set_cookies(&[cookie()]).expect("cookies");
    let nav = driver.navigate("https://app.test/").expect("navigate");
    assert_eq!(nav.error, None);
    assert!(nav.loaded);
    assert_eq!(
        peer.methods(),
        [
            "Page.enable",
            "Network.enable",
            "Page.getFrameTree",
            "Network.setCookie",
            "Page.navigate"
        ]
    );
    let set = &peer.commands("Network.setCookie")[0];
    assert_eq!(
        set["params"],
        json!({"name": "sid", "value": "s3cret-value", "domain": "app.test", "path": "/",
               "secure": true, "httpOnly": true, "sameSite": "Lax"})
    );
    assert_eq!(set["sessionId"], SESSION);
    // After the first navigation cookies are refused.
    assert_eq!(
        driver.set_cookies(&[cookie()]),
        Err(DriverError::CookiesAfterNavigation)
    );
    // Debug never shows the value.
    assert!(!format!("{:?}", cookie()).contains("s3cret"));
    // The navigation's frameNavigated is a document route change.
    let activity = driver.take_activity().expect("activity");
    assert_eq!(activity.route_changes.len(), 1);
    assert_eq!(activity.route_changes[0].kind, RouteChangeKind::Document);
    assert_eq!(activity.route_changes[0].url, "https://app.test/");
    peer.finish(driver);
}

#[test]
fn a_refused_cookie_names_the_cookie_not_its_value() {
    let (mut driver, peer) = start(quick(), |method, _| {
        (method == "Network.setCookie").then(|| Reply {
            error: Some("Invalid cookie fields: s3cret-value".to_owned()),
            ..Reply::default()
        })
    });
    let err = driver.set_cookies(&[cookie()]).expect_err("refused");
    let text = err.to_string();
    assert!(text.contains("sid"), "{text}");
    assert!(!text.contains("s3cret"), "{text}");
    peer.finish(driver);
}

#[test]
fn a_refused_navigation_is_reported_not_failed() {
    let (mut driver, peer) = start(quick(), |method, _| {
        (method == "Page.navigate").then(|| {
            Reply::ok(json!({"frameId": "F1", "errorText": "net::ERR_PROXY_CONNECTION_FAILED"}))
        })
    });
    let nav = driver.navigate("https://app.test/").expect("navigate");
    assert_eq!(
        nav.error.as_deref(),
        Some("net::ERR_PROXY_CONNECTION_FAILED")
    );
    assert!(!nav.loaded);
    assert!(driver.is_live());
    peer.finish(driver);
}

#[test]
fn a_load_event_that_never_comes_is_not_loaded_and_the_browser_lives() {
    let (mut driver, peer) = start(quick(), |method, _| {
        (method == "Page.navigate").then(|| Reply::ok(json!({"frameId": "F1", "loaderId": "L1"})))
    });
    let began = peer.now();
    let nav = driver.navigate("https://app.test/").expect("navigate");
    assert!(!nav.loaded);
    assert!(peer.since(began) >= quick().load_timeout);
    assert!(driver.is_live());
    assert_eq!(peer.ended.load(Ordering::SeqCst), 0);
    peer.finish(driver);
}

fn request(id: &str, kind: &str) -> Vec<u8> {
    ev(
        "Network.requestWillBeSent",
        &json!({"requestId": id, "type": kind, "request": {"url": format!("https://app.test/{id}")}}),
    )
}

fn finished(id: &str) -> Vec<u8> {
    ev("Network.loadingFinished", &json!({"requestId": id}))
}

#[test]
fn quiet_waits_for_requests_in_flight_and_then_the_idle_time() {
    let (mut driver, peer) = start(quick(), |method, msg| {
        (method == "Page.navigate").then(|| {
            default_reply(method, msg)
                .first(request("D", "Document"))
                .first(request("R1", "XHR"))
                .first(request("R2", "Fetch"))
                // A stream never finishes and is not waited for.
                .first(request("ES", "EventSource"))
                .first(finished("D"))
        })
    });
    driver.navigate("https://app.test/").expect("navigate");
    assert_eq!(driver.in_flight(), 2);
    let t0 = peer.now();
    peer.at(Duration::from_millis(300), finished("R1"));
    peer.at(
        Duration::from_millis(700),
        ev(
            "Network.loadingFailed",
            &json!({"requestId": "R2", "errorText": "net::ERR_FAILED"}),
        ),
    );
    let idle = Duration::from_millis(500);
    let quiet = driver
        .wait_quiet(idle, Duration::from_secs(5))
        .expect("quiet");
    assert!(quiet.quiet, "{quiet:?}");
    assert_eq!(quiet.in_flight, 0);
    let at = peer.since(t0);
    // Never before the last request ended plus the idle time.
    assert!(at >= Duration::from_millis(1200), "{at:?}");
    // One look late at most if the scheduler was slow.
    assert!(at <= Duration::from_millis(1200) + TICK * 2, "{at:?}");
    assert_eq!(quiet.waited, at);
    let activity = driver.take_activity().expect("activity");
    assert_eq!(activity.requests, 4);
    peer.finish(driver);
}

#[test]
fn a_quiet_page_still_waits_the_idle_time_once() {
    let (mut driver, peer) = start(quick(), |_, _| None);
    driver.navigate("https://app.test/").expect("navigate");
    let t0 = peer.now();
    let quiet = driver
        .wait_quiet(Duration::from_millis(500), Duration::from_secs(5))
        .expect("quiet");
    assert!(quiet.quiet);
    assert_eq!(peer.since(t0), Duration::from_millis(500));
    peer.finish(driver);
}

/// A request of document `loader`.
fn request_of(id: &str, kind: &str, loader: &str) -> Vec<u8> {
    ev(
        "Network.requestWillBeSent",
        &json!({"requestId": id, "loaderId": loader, "type": kind,
                "request": {"url": format!("https://app.test/{id}")}}),
    )
}

/// bn-m7gj: a request in flight when the main frame moves to a new document is
/// cancelled, and Chromium sends no `loadingFailed` for it (a held long-poll,
/// seen with real Chromium on the testbed's live view). Counting it made every
/// later page of the browser never-quiet. The new document's own requests
/// still count.
#[test]
fn a_request_of_a_replaced_document_is_not_in_flight() {
    let mut loads = 0;
    let (mut driver, peer) = start(quick(), move |method, msg| {
        (method == "Page.navigate").then(|| {
            loads += 1;
            let loader = format!("L{loads}");
            let doc = format!("D{loads}");
            let commit = ev(
                "Page.frameNavigated",
                &json!({"frame": {"id": "F1", "loaderId": loader, "url": msg["params"]["url"]}}),
            );
            let reply = Reply::ok(json!({"frameId": "F1", "loaderId": loader}))
                .then(request_of(&doc, "Document", &loader))
                .then(commit);
            let reply = match loads {
                // The first document's poll: never answered.
                1 => reply
                    .then(finished(&doc))
                    .then(request_of("P1", "Fetch", &loader)),
                // The second document is still loading, and it starts a
                // request that is never answered either.
                2 => reply.then(request_of("N1", "Fetch", &loader)),
                _ => reply,
            };
            reply.then(ev("Page.loadEventFired", &json!({"timestamp": 1.0})))
        })
    });
    driver.navigate("https://app.test/live").expect("navigate");
    assert_eq!(driver.in_flight(), 1, "the poll");
    driver.navigate("https://app.test/next").expect("navigate");
    assert_eq!(driver.in_flight(), 2, "D2 and N1, not P1");
    // D2 ends; N1 never does: the page is busy, P1 or not.
    let t0 = peer.now();
    peer.at(Duration::from_millis(300), finished("D2"));
    let busy = driver
        .wait_quiet(Duration::from_millis(500), Duration::from_secs(2))
        .expect("quiet");
    assert!(!busy.quiet);
    assert_eq!(busy.in_flight, 1, "N1");
    assert_eq!(peer.since(t0), Duration::from_secs(2));
    // A third document: N1 goes the way of P1, and only D3 is left.
    driver.navigate("https://app.test/last").expect("navigate");
    assert_eq!(driver.in_flight(), 1, "D3");
    let t1 = peer.now();
    peer.at(Duration::from_millis(300), finished("D3"));
    let quiet = driver
        .wait_quiet(Duration::from_millis(500), Duration::from_secs(5))
        .expect("quiet");
    assert!(quiet.quiet, "{quiet:?}");
    assert_eq!(quiet.in_flight, 0);
    // D3's end plus the idle time; one look late at most.
    let at = peer.since(t1);
    assert!(at >= Duration::from_millis(800), "{at:?}");
    assert!(at <= Duration::from_millis(800) + TICK * 2, "{at:?}");
    peer.finish(driver);
}

#[test]
fn a_page_that_never_goes_quiet_ends_at_max() {
    let (mut driver, peer) = start(quick(), |method, msg| {
        (method == "Page.navigate").then(|| default_reply(method, msg).first(request("R1", "XHR")))
    });
    driver.navigate("https://app.test/").expect("navigate");
    let t0 = peer.now();
    let max = Duration::from_secs(3);
    let quiet = driver
        .wait_quiet(Duration::from_millis(500), max)
        .expect("quiet");
    assert!(!quiet.quiet);
    assert_eq!(quiet.in_flight, 1);
    assert_eq!(peer.since(t0), max);
    assert!(driver.is_live());
    peer.finish(driver);
}

#[test]
fn a_reply_that_never_comes_is_a_timeout_and_the_browser_is_ended() {
    let (mut driver, peer) = start(quick(), |method, msg| {
        (method == "Runtime.callFunctionOn" && op(msg) == "elements").then(Reply::never)
    });
    driver.navigate("https://app.test/").expect("navigate");
    let t0 = peer.now();
    let err = driver.interactive_elements().expect_err("timeout");
    assert_eq!(
        err,
        DriverError::Timeout {
            method: "Runtime.callFunctionOn".to_owned()
        }
    );
    assert!(peer.since(t0) >= quick().call_timeout);
    assert_eq!(peer.ended.load(Ordering::SeqCst), 1, "the owner's hook ran");
    assert!(!driver.is_live());
    // Every later call is refused at once, and the hook runs only once.
    assert_eq!(driver.routes(), Err(DriverError::Ended));
    assert_eq!(
        driver.wait_quiet(Duration::from_secs(1), Duration::from_secs(1)),
        Err(DriverError::Ended)
    );
    driver.end();
    assert_eq!(peer.ended.load(Ordering::SeqCst), 1);
    let seen = Arc::clone(&peer.seen);
    // Joining the peer makes sure it has read everything sent.
    peer.finish(driver);
    let last = seen
        .lock()
        .expect("seen")
        .last()
        .map(|m| m["method"].clone());
    assert_eq!(last, Some(json!("Browser.close")));
}

#[test]
fn a_browser_that_goes_away_is_closed() {
    let Pipes {
        child_commands,
        child_messages,
        commands,
        messages,
    } = cdp::pipes().expect("pipes");
    let clock = ManualClock::new(DEFAULT_BASE);
    let ticking = clock.clone();
    let mut driver = Driver::new(
        Cdp::new(commands, messages, clock.shared()),
        SESSION.to_owned(),
        clock.shared(),
        Pace {
            wait: LOOK,
            idle: Box::new(move || ticking.advance(TICK)),
        },
        quick(),
    );
    drop((child_commands, child_messages));
    let err = driver.attach().expect_err("closed");
    assert!(
        matches!(err, DriverError::Closed | DriverError::Write(_)),
        "{err:?}"
    );
    assert!(!driver.is_live());
    // Well before any timeout: the pipe's end is seen at once.
    assert!(clock.monotonic() < quick().call_timeout);
    assert!(matches!(
        driver.routes(),
        Err(DriverError::Closed | DriverError::Write(_))
    ));
}

#[test]
fn elements_are_parsed_and_bounded() {
    let long = "x".repeat(MAX_SELECTOR + 1);
    let label = "L".repeat(MAX_LABEL * 3);
    let elements = json!({"elements": [
        {"selector": "#go", "kind": "button", "tag": "button", "label": "Go", "visible": true, "disabled": false},
        {"selector": "a:nth-of-type(1)", "kind": "link", "tag": "a", "label": label, "visible": true, "disabled": false, "href": "https://app.test/x"},
        {"selector": "#t", "kind": "tab", "tag": "div", "label": "Tab", "visible": false, "disabled": false},
        {"selector": "input[name=\"q\"]", "kind": "input", "tag": "input", "label": "", "visible": true, "disabled": false, "input_type": "text", "form": "#f"},
        {"selector": "#f", "kind": "form", "tag": "form", "label": "", "visible": true, "disabled": false, "action": "https://app.test/s", "method": "get"},
        {"selector": "#odd", "kind": "marquee", "tag": "marquee", "label": "", "visible": true, "disabled": false},
        {"selector": long, "kind": "button", "tag": "button", "label": "", "visible": true, "disabled": false}
    ], "truncated": false});
    let (mut driver, peer) = start(quick(), move |method, msg| {
        (method == "Runtime.callFunctionOn" && op(msg) == "elements")
            .then(|| Reply::script(&elements))
    });
    let got = driver.interactive_elements().expect("elements");
    let kinds: Vec<ElementKind> = got.elements.iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        [
            ElementKind::Button,
            ElementKind::Link,
            ElementKind::Tab,
            ElementKind::Input,
            ElementKind::Form
        ]
    );
    assert!(
        got.truncated,
        "the unknown kind and the long selector are dropped"
    );
    assert_eq!(got.elements[1].label.chars().count(), MAX_LABEL);
    assert!(!got.elements[2].visible);
    assert_eq!(got.elements[3].form.as_deref(), Some("#f"));
    assert_eq!(got.elements[4].method.as_deref(), Some("get"));
    // The script went in an isolated world, unchanged, with the operation
    // as a JSON argument.
    let world = &peer.commands("Page.createIsolatedWorld")[0];
    assert_eq!(world["params"]["frameId"], "F1");
    assert_eq!(world["params"]["worldName"], "teapot-crawl");
    let calls = peer.commands("Runtime.callFunctionOn");
    assert_eq!(op(&calls[0]), "install");
    assert_eq!(op(&calls[1]), "elements");
    for call in &calls {
        assert_eq!(call["params"]["functionDeclaration"], SCRIPT);
        assert_eq!(call["params"]["executionContextId"], 7);
        assert_eq!(call["params"]["returnByValue"], true);
    }
    // One world per document: a second listing makes no new one.
    driver.interactive_elements().expect("again");
    assert_eq!(peer.commands("Page.createIsolatedWorld").len(), 1);
    peer.finish(driver);
}

#[test]
fn a_script_result_over_the_limit_is_refused_before_parsing() {
    let (mut driver, peer) = start(quick(), |method, msg| {
        (method == "Runtime.callFunctionOn").then(|| match op(msg).as_str() {
            "elements" => Reply::ok(
                json!({"result": {"type": "string", "value": "[".repeat(MAX_RESULT_BYTES + 1)}}),
            ),
            "routes" => Reply::ok(json!({"result": {"type": "string", "value": "not json"}})),
            "mutations" => Reply::ok(json!({"result": {"type": "number", "value": 3}})),
            "point" => Reply::ok(json!({"exceptionDetails": {"text": "Uncaught", "exception": {"description": "TypeError: boom"}}, "result": {"type": "object"}})),
            _ => default_reply(method, msg),
        })
    });
    assert_eq!(
        driver.interactive_elements(),
        Err(DriverError::TooLarge {
            what: "the page script's result",
            len: MAX_RESULT_BYTES + 1,
            limit: MAX_RESULT_BYTES
        })
    );
    assert!(matches!(driver.routes(), Err(DriverError::BadReply { .. })));
    assert!(matches!(
        driver.take_activity(),
        Err(DriverError::BadReply { .. })
    ));
    assert_eq!(
        driver.click("#go"),
        Err(DriverError::Script {
            op: "point".to_owned(),
            message: "TypeError: boom".to_owned()
        })
    );
    // None of that ends the session.
    assert!(driver.is_live());
    peer.finish(driver);
}

#[test]
fn routes_are_parsed_and_bounded() {
    let mut links: Vec<Value> = (0..MAX_LINKS + 5)
        .map(
            |i| json!({"href": format!("https://app.test/{i}"), "label": "l", "hash_route": false}),
        )
        .collect();
    links[0] = json!({"href": format!("https://app.test/#/{}", "a".repeat(MAX_HREF * 2)), "label": "About", "hash_route": true});
    let routes = json!({"location": "https://app.test/", "links": links, "truncated": false});
    let (mut driver, peer) = start(quick(), move |method, msg| {
        (method == "Runtime.callFunctionOn" && op(msg) == "routes").then(|| Reply::script(&routes))
    });
    let got = driver.routes().expect("routes");
    assert_eq!(got.location, "https://app.test/");
    assert_eq!(got.links.len(), MAX_LINKS);
    assert!(got.truncated);
    assert!(got.links[0].hash_route);
    assert_eq!(got.links[0].href.chars().count(), MAX_HREF);
    peer.finish(driver);
}

#[test]
fn a_click_reports_route_changes_requests_and_dom_mutations() {
    let (mut driver, peer) = start(quick(), |method, msg| match method {
        "Runtime.callFunctionOn" => match op(msg).as_str() {
            "point" => Some(Reply::script(&json!({"x": 40.5, "y": 12}))),
            "mutations" => Some(Reply::script(&json!({"mutations": 3, "installed": true}))),
            _ => None,
        },
        "Input.dispatchMouseEvent" if msg["params"]["type"] == "mouseReleased" => Some(
            Reply::ok(json!({}))
                .then(ev(
                    "Page.navigatedWithinDocument",
                    &json!({"frameId": "F1", "url": "https://app.test/reports"}),
                ))
                // A sub-frame's navigation is not a route change.
                .then(ev(
                    "Page.frameNavigated",
                    &json!({"frame": {"id": "F2", "parentId": "F1", "url": "https://ads.test/"}}),
                ))
                .then(ev(
                    "Page.navigatedWithinDocument",
                    &json!({"frameId": "F2", "url": "https://ads.test/#x"}),
                ))
                // Another tab's events are not this page's.
                .then(frame(
                    &json!({"method": "Network.requestWillBeSent", "sessionId": "S9",
                    "params": {"requestId": "X", "type": "XHR"}}),
                ))
                .then(request("R9", "Fetch"))
                .then(finished("R9")),
        ),
        _ => None,
    });
    driver.navigate("https://app.test/").expect("navigate");
    driver.take_activity().expect("reset");
    driver.click("#go").expect("click");
    let mouse = peer.commands("Input.dispatchMouseEvent");
    let types: Vec<&str> = mouse
        .iter()
        .map(|m| m["params"]["type"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(types, ["mouseMoved", "mousePressed", "mouseReleased"]);
    assert_eq!(mouse[1]["params"]["x"], 40.5);
    assert_eq!(mouse[1]["params"]["y"], 12.0);
    assert_eq!(mouse[1]["params"]["button"], "left");
    let point = peer
        .commands("Runtime.callFunctionOn")
        .into_iter()
        .find(|c| op(c) == "point")
        .expect("point");
    assert_eq!(point["params"]["arguments"][1]["value"], "#go");
    driver
        .wait_quiet(Duration::from_millis(200), Duration::from_secs(2))
        .expect("quiet");
    let activity = driver.take_activity().expect("activity");
    assert_eq!(activity.requests, 1);
    assert_eq!(activity.dom_mutations, 3);
    assert_eq!(activity.route_changes.len(), 1);
    assert_eq!(activity.route_changes[0].url, "https://app.test/reports");
    assert_eq!(
        activity.route_changes[0].kind,
        RouteChangeKind::WithinDocument
    );
    peer.finish(driver);
}

#[test]
fn fill_types_selects_or_clicks_and_names_element_problems() {
    let (mut driver, peer) = start(quick(), |method, msg| {
        if method != "Runtime.callFunctionOn" {
            return None;
        }
        let selector = msg
            .pointer("/params/arguments/1/value")
            .and_then(Value::as_str)
            .unwrap_or("");
        Some(match (op(msg).as_str(), selector) {
            ("fill", "#q") => Reply::script(&json!({"mode": "type"})),
            ("fill", "#sort") => Reply::script(&json!({"mode": "done"})),
            ("fill", "#agree") => Reply::script(&json!({"mode": "click"})),
            ("fill", "#gone") => Reply::script(&json!({"error": "not-found"})),
            ("fill", _) => Reply::script(&json!({"error": "not-fillable"})),
            ("point", _) => Reply::script(&json!({"x": 1, "y": 2})),
            ("submit", "#nope") => Reply::script(&json!({"error": "not-a-form"})),
            ("submit", _) => Reply::script(&json!({"mode": "done"})),
            _ => default_reply(method, msg),
        })
    });
    // A value that looks like script is only ever data.
    let value = "'); alert(1); ('";
    driver.fill("#q", value).expect("type");
    let typed = peer.commands("Input.insertText");
    assert_eq!(typed.len(), 1);
    assert_eq!(typed[0]["params"]["text"], value);
    let fill = peer
        .commands("Runtime.callFunctionOn")
        .into_iter()
        .find(|c| op(c) == "fill")
        .expect("fill");
    assert_eq!(fill["params"]["arguments"][2]["value"], value);
    assert_eq!(fill["params"]["functionDeclaration"], SCRIPT);

    driver.fill("#sort", "old").expect("select");
    assert_eq!(peer.commands("Input.insertText").len(), 1);
    driver.fill("#agree", "on").expect("checkbox");
    assert_eq!(peer.commands("Input.dispatchMouseEvent").len(), 3);
    assert_eq!(
        driver.fill("#gone", "x"),
        Err(DriverError::Element {
            selector: "#gone".to_owned(),
            problem: ElementProblem::NotFound
        })
    );
    assert!(matches!(
        driver.fill("#button", "x"),
        Err(DriverError::Element {
            problem: ElementProblem::NotFillable,
            ..
        })
    ));
    assert!(matches!(
        driver.fill("#q", &"v".repeat(MAX_FILL + 1)),
        Err(DriverError::TooLarge { .. })
    ));
    assert!(matches!(
        driver.click(&"x".repeat(MAX_SELECTOR + 1)),
        Err(DriverError::Element {
            problem: ElementProblem::BadSelector,
            ..
        })
    ));
    driver.submit("#f").expect("submit");
    assert!(matches!(
        driver.submit("#nope"),
        Err(DriverError::Element {
            problem: ElementProblem::NotAForm,
            ..
        })
    ));
    peer.finish(driver);
}

#[test]
fn back_goes_to_the_previous_history_entry() {
    let at_start = Arc::new(Mutex::new(false));
    let flag = Arc::clone(&at_start);
    let (mut driver, peer) = start(quick(), move |method, _| {
        (method == "Page.getNavigationHistory").then(|| {
            if *flag.lock().expect("flag") {
                Reply::ok(json!({"currentIndex": 0, "entries": [{"id": 11, "url": "https://app.test/"}]}))
            } else {
                Reply::ok(json!({"currentIndex": 1, "entries": [
                    {"id": 11, "url": "https://app.test/"}, {"id": 12, "url": "https://app.test/r"}]}))
            }
        })
    });
    assert_eq!(driver.back(), Ok(true));
    let went = peer.commands("Page.navigateToHistoryEntry");
    assert_eq!(went[0]["params"]["entryId"], 11);
    *at_start.lock().expect("flag") = true;
    assert_eq!(driver.back(), Ok(false));
    assert_eq!(peer.commands("Page.navigateToHistoryEntry").len(), 1);
    peer.finish(driver);
}

#[test]
fn a_dialog_is_dismissed_at_once() {
    let (mut driver, peer) = start(quick(), |method, msg| {
        (method == "Runtime.callFunctionOn" && op(msg) == "point").then(|| {
            Reply::script(&json!({"x": 1, "y": 1})).first(ev(
                "Page.javascriptDialogOpening",
                &json!({"type": "alert", "message": "hi", "url": "https://app.test/"}),
            ))
        })
    });
    driver.click("#go").expect("click");
    let dismissed = peer.commands("Page.handleJavaScriptDialog");
    assert_eq!(dismissed.len(), 1);
    assert_eq!(dismissed[0]["params"]["accept"], false);
    assert_eq!(dismissed[0]["sessionId"], SESSION);
    assert_eq!(driver.take_activity().expect("activity").dialogs, 1);
    peer.finish(driver);
}

#[test]
fn a_crashed_page_is_gone() {
    let (mut driver, peer) = start(quick(), |method, msg| {
        (method == "Runtime.callFunctionOn" && op(msg) == "routes")
            .then(|| Reply::never().then(ev("Inspector.targetCrashed", &json!({}))))
    });
    assert!(matches!(driver.routes(), Err(DriverError::PageGone(_))));
    assert!(!driver.is_live());
    // A crash is reported, not ended by the driver: the owner decides.
    assert_eq!(peer.ended.load(Ordering::SeqCst), 0);
    peer.finish(driver);
}

#[test]
fn hostile_messages_are_bounded_and_never_panic() {
    let huge = "u".repeat(MAX_URL * 4);
    let flood = MAX_ROUTE_CHANGES + 10;
    let (mut driver, peer) = start(quick(), move |method, msg| {
        (method == "Page.navigate").then(|| {
            let mut reply = default_reply(method, msg)
                .first(b"this is not json\0".to_vec())
                .first(b"[1,2,3]\0".to_vec())
                .first(frame(&json!({"method": 7, "params": "x"})))
                .first(frame(&json!({"method": "Network.requestWillBeSent", "sessionId": SESSION, "params": {"requestId": ["no"]}})))
                .first(frame(&json!({"id": "nan", "result": {}})))
                .first(ev("Page.frameNavigated", &json!({"frame": {"id": 5, "url": 9}})))
                .first(ev("Network.requestWillBeSent", &json!({"requestId": "i".repeat(10_000), "type": "XHR"})))
                .first(ev("Page.navigatedWithinDocument", &json!({"frameId": "F1", "url": huge})));
            for i in 0..flood {
                reply = reply.first(ev(
                    "Page.navigatedWithinDocument",
                    &json!({"frameId": "F1", "url": format!("https://app.test/{i}")}),
                ));
            }
            reply
        })
    });
    driver.navigate("https://app.test/").expect("navigate");
    assert!(driver.is_live());
    assert_eq!(driver.bad_messages(), 1);
    // An id too long to track is not tracked.
    assert_eq!(driver.in_flight(), 0);
    let activity = driver.take_activity().expect("activity");
    assert_eq!(activity.route_changes.len(), MAX_ROUTE_CHANGES);
    // The flood, the long URL, the bad frameNavigated and the navigation's
    // own route change: everything past the cap is counted.
    let total = flood + 3;
    assert_eq!(
        activity.route_changes_dropped,
        u64::try_from(total - MAX_ROUTE_CHANGES).expect("fits")
    );
    assert!(
        activity
            .route_changes
            .iter()
            .all(|r| r.url.chars().count() <= MAX_URL)
    );
    assert_eq!(activity.route_changes[1].url.chars().count(), MAX_URL);
    peer.finish(driver);
}

#[test]
fn too_many_requests_in_flight_is_never_quiet_until_the_next_navigation() {
    let (mut driver, peer) = start(quick(), |method, msg| {
        (method == "Page.navigate" && msg["params"]["url"] == "https://app.test/busy").then(|| {
            let mut reply = default_reply(method, msg);
            for i in 0..=teapot_engine::crawl::browser::driver::MAX_IN_FLIGHT {
                reply = reply.first(request(&format!("R{i}"), "XHR"));
            }
            for i in 0..=teapot_engine::crawl::browser::driver::MAX_IN_FLIGHT {
                reply = reply.then(finished(&format!("R{i}")));
            }
            reply
        })
    });
    driver.navigate("https://app.test/busy").expect("navigate");
    let quiet = driver
        .wait_quiet(Duration::from_millis(100), Duration::from_secs(1))
        .expect("wait");
    assert!(!quiet.quiet, "one request was not tracked: not quiet");
    driver.navigate("https://app.test/calm").expect("navigate");
    let quiet = driver
        .wait_quiet(Duration::from_millis(100), Duration::from_secs(1))
        .expect("wait");
    assert!(quiet.quiet);
    peer.finish(driver);
}

#[test]
fn the_script_file_and_the_rust_limits_agree() {
    assert!(SCRIPT.starts_with("function (op, a, b) {"));
    for (name, value) in [
        ("BUDGET", SCRIPT_BUDGET),
        ("MAX_ELEMENTS", MAX_ELEMENTS),
        ("MAX_LINKS", MAX_LINKS),
        ("MAX_LABEL", MAX_LABEL),
        ("MAX_MATCH", MAX_MATCH),
        ("MAX_SELECTOR", MAX_SELECTOR),
        ("MAX_HREF", MAX_HREF),
        ("MAX_FILL", MAX_FILL),
    ] {
        let line = format!("const {name} = {value};");
        assert!(SCRIPT.contains(&line), "driver.js lacks `{line}`");
    }
    // The script's budget leaves room under the Rust limit.
    const { assert!(SCRIPT_BUDGET + 32 * 1024 <= MAX_RESULT_BYTES) };
    // The script never builds code from strings.
    for banned in ["eval(", "new Function", "setTimeout(", "innerHTML"] {
        assert!(!SCRIPT.contains(banned), "driver.js uses {banned}");
    }
}

// ------------------------------------------------- real Chromium (ignored)

// bn-1gy3: `pub` so the exploration's real-Chromium test (crawl_explore)
// reuses this SPA and launcher.
pub mod real {
    use std::io::{Read as _, Write as _};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use teapot_core::dirs::Env;
    use teapot_engine::browser::cdp;
    use teapot_engine::browser::discover;
    use teapot_engine::browser::launch::{LaunchSpec, LiveBrowser, Purpose};
    use teapot_engine::browser::profile::Profile;
    use teapot_engine::clock::SystemClock;
    use teapot_engine::crawl::browser::driver::{
        CookieParam, Driver, DriverConfig, ElementKind, Pace, PageDriver as _, RouteChangeKind,
    };
    use teapot_test_support::sock::bounded_within;

    const SPA: &str = r##"<!doctype html><html><head><title>SPA</title></head><body>
<nav><a id="home" href="/">Home</a> <a href="#/about">About</a> <a href="http://elsewhere.test/x">Off</a></nav>
<main id="view">loading</main>
<button id="go">Open reports</button>
<div role="tab" data-testid="tab-two" tabindex="0">Tab two</div>
<button id="hidden" style="display:none">Hidden</button>
<form id="search" action="/search"><label for="q">Search for</label><input id="q" name="q">
<select name="sort"><option value="new">Newest</option><option value="old">Oldest</option></select>
<button type="submit">Find</button></form>
<script>
const view = document.getElementById('view');
fetch('/api/items').then(r => r.json()).then(j => { view.textContent = 'items: ' + j.ok; });
document.getElementById('go').addEventListener('click', () => {
  history.pushState({}, '', '/reports');
  fetch('/api/reports').then(r => r.text()).then(t => { view.textContent = 'reports ' + t; });
});
document.getElementById('q').addEventListener('input', (e) => {
  fetch('/api/search?q=' + encodeURIComponent(e.target.value));
});
document.getElementById('search').addEventListener('submit', (e) => {
  e.preventDefault();
  history.pushState({}, '', '/search?q=' + encodeURIComponent(document.getElementById('q').value));
});
window.addEventListener('popstate', () => { view.textContent = 'back at ' + location.pathname; });
</script></body></html>"##;

    /// A loopback server that is also the browser's proxy: it serves the
    /// SPA for any page, JSON under `/api/` (`/api/items` after 300 ms),
    /// refuses `CONNECT`, and logs each request line with its cookies.
    pub struct Spa {
        pub addr: SocketAddr,
        log: Arc<Mutex<Vec<String>>>,
        stop: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    fn serve(stream: TcpStream, log: &Mutex<Vec<String>>) {
        let mut stream = bounded_within(stream, Duration::from_secs(10));
        let mut head = Vec::new();
        let mut byte = [0_u8; 1];
        while head.len() < 64 * 1024 && !head.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(1) => head.push(byte[0]),
                _ => return,
            }
        }
        let head = String::from_utf8_lossy(&head).into_owned();
        let line = head.lines().next().unwrap_or("").to_owned();
        let cookies = head
            .lines()
            .find_map(|l| {
                l.strip_prefix("Cookie: ")
                    .or_else(|| l.strip_prefix("cookie: "))
            })
            .unwrap_or("")
            .to_owned();
        log.lock().expect("log").push(format!("{line} | {cookies}"));
        let target = line.split(' ').nth(1).unwrap_or("");
        let path = target
            .strip_prefix("http://spa.test")
            .unwrap_or(target)
            .to_owned();
        let (status, kind, body) = if line.starts_with("CONNECT ") {
            ("403 Forbidden", "text/plain", String::new())
        } else if path.starts_with("/api/") {
            if path == "/api/items" {
                std::thread::sleep(Duration::from_millis(300));
            }
            ("200 OK", "application/json", r#"{"ok":true}"#.to_owned())
        } else {
            ("200 OK", "text/html", SPA.to_owned())
        };
        let _ = write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
    }

    impl Spa {
        pub fn start() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let addr = listener.local_addr().expect("addr");
            let log = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let thread = {
                let log = Arc::clone(&log);
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    for stream in listener.incoming() {
                        if stop.load(Ordering::SeqCst) {
                            return;
                        }
                        if let Ok(stream) = stream {
                            let log = Arc::clone(&log);
                            std::thread::spawn(move || serve(stream, &log));
                        }
                    }
                })
            };
            Self {
                addr,
                log,
                stop,
                thread: Some(thread),
            }
        }

        pub fn seen(&self, needle: &str) -> bool {
            self.log
                .lock()
                .expect("log")
                .iter()
                .any(|l| l.contains(needle))
        }
    }

    impl Drop for Spa {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            let _ = TcpStream::connect(self.addr);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    fn chromium() -> PathBuf {
        let mut env = Env::new();
        for name in ["HOME", discover::PLAYWRIGHT_ENV] {
            if let Some(v) = std::env::var_os(name) {
                env = env.with(name, v);
            }
        }
        discover::playwright(&env).expect("Playwright's Chromium (~/.cache/ms-playwright)")
    }

    /// A tempdir on disk (the workspace's `target/`), never /tmp: the
    /// profiles of real browsers go there.
    pub fn disk_tempdir() -> tempfile::TempDir {
        tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir")
    }

    /// Starts Playwright's Chromium headless through the product's one
    /// launch path (bn-11yf: `LiveBrowser::launch`, the crawl's flags), with
    /// a fresh profile under `cache`. The browser ends and its profile goes
    /// when the `LiveBrowser` is finished or dropped (also while a failed
    /// test unwinds).
    pub fn launch(cache: &Path, proxy: SocketAddr) -> LiveBrowser {
        let profile = Profile::create(cache).expect("profile");
        let browser = LiveBrowser::launch(LaunchSpec {
            executable: chromium(),
            found_by: discover::FoundBy::Playwright,
            profile,
            proxy,
            spki_pin: "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=".to_owned(),
            headless: true,
            config_args: Vec::new(),
            start_url: None,
            purpose: Purpose::Crawl,
            extra_env: Vec::new(),
            clock: SystemClock::shared(),
        })
        .map_err(|(e, _)| e)
        .expect("launch");
        assert!(
            !browser.args().iter().any(|a| a.contains("no-sandbox")),
            "never without the sandbox"
        );
        assert!(browser.args().iter().any(|a| a == "--headless=new"));
        browser
    }

    /// The blank tab, then the sandbox check with `need_one` (bn-1nz3),
    /// then a driver over the tab, attached.
    pub fn driver_for(browser: &mut LiveBrowser) -> Driver {
        let timeout = Duration::from_secs(30);
        let session =
            cdp::open_page(browser.cdp().expect("cdp"), timeout).expect("open the blank tab");
        let report = browser.sandbox_must_hold(true).expect("the sandbox holds");
        assert!(report.verified, "{report:?}");
        assert!(
            report.renderers.iter().all(|r| r.seccomp == 2),
            "{report:?}"
        );
        let cdp = browser.take_cdp().expect("cdp");
        let killer = browser.killer();
        let mut driver = Driver::new(
            cdp,
            session,
            SystemClock::shared(),
            Pace::real(),
            DriverConfig::default(),
        )
        .on_end(Box::new(move || {
            killer.kill();
        }));
        driver.attach().expect("attach");
        driver
    }

    /// Ends the driver and the browser; the profile is gone after.
    pub fn end(mut driver: Driver, mut browser: LiveBrowser) {
        driver.end();
        drop(driver);
        let root = browser.profile_root().expect("profile").to_owned();
        let pid = browser.pid();
        let ended = browser.finish();
        drop(browser);
        assert!(ended.profile_removed);
        assert!(std::fs::symlink_metadata(&root).is_err(), "profile left");
        assert!(!Path::new(&format!("/proc/{pid}")).exists(), "browser left");
    }

    /// The testbed's SPA (bn-1lww) is not merged yet: this page stands in
    /// for it (links, a hash route, a button that pushes a route and
    /// fetches, a tab, a hidden button, a form).
    #[test]
    #[ignore = "needs Playwright's Chromium; run with --ignored"]
    fn real_chromium_crawls_a_small_spa() {
        let spa = Spa::start();
        let cache = disk_tempdir();
        let mut browser = launch(cache.path(), spa.addr);
        let mut driver = driver_for(&mut browser);
        explore(&mut driver, &spa);
        end(driver, browser);
    }

    /// Cookies, the page, its elements and routes, a click, a fill, a
    /// submit and back, as bn-1gy3 will do them.
    fn explore(driver: &mut Driver, spa: &Spa) {
        {
            driver
                .set_cookies(&[CookieParam {
                    name: "sid".to_owned(),
                    value: "abc123".to_owned(),
                    domain: "spa.test".to_owned(),
                    path: "/".to_owned(),
                    secure: false,
                    http_only: true,
                    same_site: None,
                    expires: None,
                }])
                .expect("cookies");
            let nav = driver.navigate("http://spa.test/").expect("navigate");
            assert_eq!(nav.error, None, "{:?}", spa.log.lock().expect("log"));
            assert!(nav.loaded);
            let quiet = driver
                .wait_quiet(Duration::from_millis(500), Duration::from_secs(10))
                .expect("quiet");
            assert!(quiet.quiet, "{quiet:?}");
            assert!(
                spa.seen("GET http://spa.test/ HTTP/1.1 | sid=abc123"),
                "{:?}",
                spa.log
            );
            assert!(spa.seen("/api/items"));

            let elements = driver.interactive_elements().expect("elements");
            eprintln!("{elements:#?}");
            let by = |sel: &str| elements.elements.iter().find(|e| e.selector == sel);
            let go = by("#go").expect("#go");
            assert_eq!(go.kind, ElementKind::Button);
            assert_eq!(go.label, "Open reports");
            assert!(go.visible);
            assert!(!by("#hidden").expect("#hidden").visible);
            let tab = by("div[data-testid=\"tab-two\"]").expect("tab");
            assert_eq!(tab.kind, ElementKind::Tab);
            let q = by("#q").expect("#q");
            assert_eq!(q.label, "Search for");
            assert_eq!(q.form.as_deref(), Some("#search"));
            assert!(by("select[name=\"sort\"]").is_some());
            assert_eq!(by("#search").expect("form").kind, ElementKind::Form);

            let routes = driver.routes().expect("routes");
            assert_eq!(routes.location, "http://spa.test/");
            assert!(
                routes
                    .links
                    .iter()
                    .any(|l| l.hash_route && l.href.ends_with("#/about"))
            );
            assert!(!routes.links.iter().any(|l| l.href.contains("elsewhere")));

            driver.take_activity().expect("reset");
            driver.click("#go").expect("click");
            let quiet = driver
                .wait_quiet(Duration::from_millis(500), Duration::from_secs(10))
                .expect("quiet");
            assert!(quiet.quiet);
            let activity = driver.take_activity().expect("activity");
            eprintln!("{activity:#?}");
            assert!(
                activity
                    .route_changes
                    .iter()
                    .any(|r| r.kind == RouteChangeKind::WithinDocument
                        && r.url == "http://spa.test/reports"),
                "{activity:?}"
            );
            assert!(activity.requests >= 1);
            assert!(activity.dom_mutations >= 1);
            assert!(spa.seen("/api/reports"));

            driver.fill("#q", "hello").expect("fill");
            driver.fill("select[name=\"sort\"]", "old").expect("select");
            driver
                .wait_quiet(Duration::from_millis(300), Duration::from_secs(10))
                .expect("quiet");
            assert!(spa.seen("/api/search?q=hello"), "{:?}", spa.log);
            driver.submit("#q").expect("submit");
            driver
                .wait_quiet(Duration::from_millis(300), Duration::from_secs(10))
                .expect("quiet");
            assert_eq!(
                driver.routes().expect("routes").location,
                "http://spa.test/search?q=hello"
            );
            assert!(driver.back().expect("back"));
            driver
                .wait_quiet(Duration::from_millis(300), Duration::from_secs(10))
                .expect("quiet");
            assert_eq!(
                driver.routes().expect("routes").location,
                "http://spa.test/reports"
            );
        }
    }
}
