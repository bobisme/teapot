//! The `/app/` group over real loopback sockets (bn-11nm): path parameters,
//! cookies, the per-run state and its reset, and counters under parallel
//! requests.
//!
//! The app state is per process, so the tests here take turns ([`app_turn`]).
//! This file is its own test binary, so other test files never see the state.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};
use teapot_test_support::sock::bounded_within;
use teapot_testbed::endpoints::app::router::{CONTROL_PREFIX, groups};
use teapot_testbed::endpoints::app::state;
use teapot_testbed::routes::ROUTES;
use teapot_testbed::server::Testbed;

/// Hang guard for reads; never a performance bound.
const TIMEOUT: Duration = Duration::from_secs(30);

static APP_SERIAL: Mutex<()> = Mutex::new(());

/// Take the turn and start from a reset state.
fn app_turn() -> MutexGuard<'static, ()> {
    let g = APP_SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    state::reset();
    g
}

/// One request over a fresh connection: status, head and body (every answer of
/// this group carries `Content-Length`, and the connection is closed after it).
fn call(addr: SocketAddr, method: &str, target: &str, extra: &str) -> (u16, String, String) {
    let mut s = bounded_within(TcpStream::connect(addr).expect("connect"), TIMEOUT);
    let body = if method == "POST" { "x=1" } else { "" };
    let req = format!(
        "{method} {target} HTTP/1.1\r\nHost: testbed\r\nConnection: close\r\n{extra}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).expect("write");
    let mut got = Vec::new();
    s.read_to_end(&mut got).expect("read");
    let text = String::from_utf8_lossy(&got).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("head");
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("status");
    (status, head.to_owned(), body.to_owned())
}

fn get_json(addr: SocketAddr, method: &str, target: &str, extra: &str) -> Value {
    let (status, _, body) = call(addr, method, target, extra);
    assert_eq!(status, 200, "{method} {target}: {body}");
    serde_json::from_str(&body).expect("json")
}

#[test]
fn path_parameters_and_cookies_reach_the_handler() {
    let _g = app_turn();
    let testbed = Testbed::start().expect("start");
    let addr = testbed.http_addr();
    let v = get_json(
        addr,
        "GET",
        "/app/_params/1001/x%2Fy?q=1",
        "Cookie: session=sess-0001; theme=dark\r\nCookie: extra=1\r\n",
    );
    assert_eq!(v["params"], json!({"a": "1001", "b": "x%2Fy"}));
    assert_eq!(
        v["cookies"],
        json!([["session", "sess-0001"], ["theme", "dark"], ["extra", "1"]])
    );
    // HEAD is served as GET.
    let (status, head, body) = call(addr, "HEAD", "/app/_params/1/2", "");
    assert_eq!((status, body.as_str()), (200, ""));
    assert!(head.contains("Content-Length: "));
    // A path that fits no pattern, a missing or empty segment and a trailing
    // slash are 404.
    for path in [
        "/app",
        "/app/",
        "/app/nope",
        "/app/_params/1",
        "/app/_params/1/2/",
        "/app/_params//2",
    ] {
        assert_eq!(call(addr, "GET", path, "").0, 404, "{path}");
    }
    // A known path under another method is 405 with Allow.
    let (status, head, _) = call(addr, "GET", "/app/_reset", "");
    assert_eq!(status, 405);
    assert!(head.contains("Allow: POST"), "{head}");
    // The exact table is untouched.
    assert_eq!(call(addr, "GET", "/hello", "").0, 200);
    assert_eq!(call(addr, "GET", "/hello/1", "").0, 404);
    testbed.shutdown();
}

#[test]
fn reset_zeroes_counters_and_restores_users_and_orders() {
    let _g = app_turn();
    let testbed = Testbed::start().expect("start");
    let addr = testbed.http_addr();

    let first = get_json(addr, "GET", "/app/_state", "");
    assert_eq!(first["users"].as_array().map(Vec::len), Some(3));
    let ids: Vec<u64> = first["orders"]
        .as_array()
        .expect("orders")
        .iter()
        .filter_map(|o| o["id"].as_u64())
        .collect();
    assert_eq!(ids, [1001, 1002, 1003, 1004, 1005]);
    assert!(
        !first.to_string().contains("pass"),
        "no password in the state"
    );

    // Change everything the reset must restore, and count some requests.
    state::with(|s| {
        s.remove_order(1001);
        s.add_order("bob", "extra", 1, 1);
        s.start_session("alice");
        s.bump("app_requests");
    });
    assert_eq!(call(addr, "GET", "/app/missing", "").0, 404);
    let c = get_json(addr, "GET", "/app/_counters", "");
    assert_eq!(c["counters"]["app_requests"], 2, "{c}");
    // Reading the counters is not an application request.
    let c = get_json(addr, "GET", "/app/_counters", "");
    assert_eq!(c["counters"]["app_requests"], 2, "{c}");

    assert_eq!(get_json(addr, "POST", "/app/_reset", "")["reset"], true);
    let c = get_json(addr, "GET", "/app/_counters", "");
    assert_eq!(c["counters"]["app_requests"], 0, "{c}");
    assert_eq!(
        get_json(addr, "GET", "/app/_state", ""),
        first,
        "state is deterministic after a reset"
    );
    state::with(|s| {
        assert_eq!(s.add_order("bob", "x", 1, 1).map(|o| o.id), Some(2001));
        assert_eq!(s.start_session("bob"), "sess-0001");
    });
    testbed.shutdown();
}

#[test]
fn counters_are_exact_under_parallel_requests() {
    let _g = app_turn();
    let testbed = Testbed::start().expect("start");
    let addr = testbed.http_addr();
    let threads: Vec<_> = (0..16)
        .map(|_| {
            std::thread::spawn(move || {
                for _ in 0..20 {
                    assert_eq!(call(addr, "GET", "/app/missing", "").0, 404);
                }
            })
        })
        .collect();
    for t in threads {
        t.join().expect("thread");
    }
    let c = get_json(addr, "GET", "/app/_counters", "");
    assert_eq!(c["counters"]["app_requests"], 16 * 20, "{c}");
    testbed.shutdown();
}

#[test]
fn control_routes_are_marked_test_only() {
    for r in groups().into_iter().flatten() {
        assert_eq!(
            r.test_only(),
            r.pattern.starts_with(CONTROL_PREFIX),
            "{}",
            r.pattern
        );
    }
    // The exact table (the crawl-facing catalogue) never lists the group.
    assert!(ROUTES.iter().all(|r| !r.path.starts_with("/app")));
}
