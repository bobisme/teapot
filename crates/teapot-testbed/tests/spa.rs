//! The single-page section over real loopback sockets (bn-1lww): the shell for
//! every route, the API's auth and CSRF rules, exact counters, the reset, the
//! off-scope setting, and that no response body names an API path.
//!
//! The app state is per process, so the tests here take turns ([`turn`]). This
//! file is its own test binary, so other test files never see the state.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Barrier, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::Value;
use teapot_test_support::sock::bounded_within;
use teapot_testbed::endpoints::app::router::groups;
use teapot_testbed::endpoints::app::spa::{self, CATALOGUE, Kind};
use teapot_testbed::endpoints::app::state;
use teapot_testbed::server::Testbed;

/// Hang guard for reads; never a performance bound.
const TIMEOUT: Duration = Duration::from_secs(30);

static SERIAL: Mutex<()> = Mutex::new(());

fn turn() -> MutexGuard<'static, ()> {
    let g = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    state::reset();
    spa::set_offscope(None).expect("clear");
    g
}

struct Reply {
    status: u16,
    head: String,
    body: String,
}

impl Reply {
    fn header(&self, name: &str) -> Option<String> {
        let prefix = format!("{}:", name.to_ascii_lowercase());
        self.head
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with(&prefix))
            .map(|l| l[prefix.len()..].trim().to_owned())
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("json {e}: {}", self.body))
    }
}

fn call(addr: SocketAddr, method: &str, target: &str, extra: &str, body: &str) -> Reply {
    let mut s = bounded_within(TcpStream::connect(addr).expect("connect"), TIMEOUT);
    let req = format!(
        "{method} {target} HTTP/1.1\r\nHost: testbed\r\nConnection: close\r\n{extra}Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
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
    Reply {
        status,
        head: head.to_owned(),
        body: body.to_owned(),
    }
}

fn counters(addr: SocketAddr) -> Value {
    call(addr, "GET", "/app/_counters", "", "").json()["counters"].clone()
}

fn n(addr: SocketAddr, name: &str) -> u64 {
    counters(addr)[name]
        .as_u64()
        .unwrap_or_else(|| panic!("{name}"))
}

/// Log in as alice; the `Cookie` header line to send.
fn login(addr: SocketAddr) -> String {
    let form = call(addr, "GET", "/app/login", "", "");
    let marker = "name=\"csrf_token\" value=\"";
    let at = form.body.find(marker).expect("token") + marker.len();
    let token = form.body[at..].split('"').next().expect("end");
    let r = call(
        addr,
        "POST",
        "/app/login",
        "",
        &format!("csrf_token={token}&username=alice&password=alice-pass-1"),
    );
    assert_eq!(r.status, 302, "{}", r.body);
    let set = r
        .head
        .lines()
        .find_map(|l| l.strip_prefix("Set-Cookie: "))
        .expect("cookie");
    format!("Cookie: {}\r\n", set.split(';').next().expect("pair"))
}

/// A fresh CSRF token for the session of `cookie`.
fn token(addr: SocketAddr, cookie: &str) -> String {
    let r = call(addr, "GET", "/app/api/csrf", cookie, "");
    assert_eq!(r.status, 200, "{}", r.body);
    r.json()["csrf_token"].as_str().expect("token").to_owned()
}

fn csrf_header(token: &str) -> String {
    format!("X-CSRF-Token: {token}\r\n")
}

/// The shell routes with an id filled in.
fn shell_targets() -> Vec<String> {
    CATALOGUE
        .iter()
        .filter(|e| e.kind == Kind::Shell)
        .map(|e| e.page.path.replace("{id}", "3"))
        .collect()
}

#[test]
fn every_route_of_the_shell_serves_the_same_page_logged_in() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let cookie = login(addr);
    let mut first: Option<String> = None;
    let targets = shell_targets();
    for target in &targets {
        let r = call(addr, "GET", target, &cookie, "");
        assert_eq!(r.status, 200, "{target}");
        assert!(r.body.contains("<div id=\"root\"></div>"), "{target}");
        assert!(r.body.contains("<script src=\"/app/spa/app.js\">"));
        assert!(
            r.header("content-type")
                .is_some_and(|c| c.starts_with("text/html")),
            "{target}"
        );
        match &first {
            None => first = Some(r.body),
            Some(f) => assert_eq!(&r.body, f, "{target}: not the same shell"),
        }
    }
    // Any id serves the shell, in range or not; the page decides what to draw.
    for id in ["1", "2", "3", "4", "5", "6", "99999", "abc"] {
        let r = call(addr, "GET", &format!("/app/spa/items/{id}"), &cookie, "");
        assert_eq!(r.status, 200, "{id}");
        assert_eq!(Some(&r.body), first.as_ref(), "{id}");
    }
    let shells = targets.len() as u64 + 8;
    assert_eq!(n(addr, "spa_shell"), shells);
    assert_eq!(n(addr, "spa_api_items"), 0, "a shell calls no API");
}

#[test]
fn the_shell_logged_out_redirects_to_the_sign_in_page() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    for target in shell_targets() {
        let r = call(addr, "GET", &target, "", "");
        assert_eq!(r.status, 302, "{target}");
        let location = r.header("location").expect("location");
        assert!(
            location.starts_with("/app/login?next=/app/spa"),
            "{location}"
        );
    }
    assert_eq!(n(addr, "spa_shell"), 0);
    assert_eq!(
        n(addr, "logged_out_responses"),
        shell_targets().len() as u64
    );
}

#[test]
fn the_script_is_public_and_counted() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let r = call(addr, "GET", "/app/spa/app.js", "", "");
    assert_eq!(r.status, 200);
    assert!(
        r.header("content-type")
            .is_some_and(|c| c.starts_with("text/javascript"))
    );
    assert_eq!(r.body, spa::SCRIPT);
    assert_eq!(n(addr, "spa_script"), 1);
}

#[test]
fn the_api_logged_out_answers_401_json_and_counts_nothing_of_its_own() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let mut calls = 0;
    for e in CATALOGUE.iter().filter(|e| e.kind == Kind::Api) {
        let target = e.page.path.replace("{id}", "2");
        let r = call(addr, e.page.method, &target, "", "message=x");
        assert_eq!(r.status, 401, "{} {target}", e.page.method);
        assert_eq!(r.json()["error"], "unauthorized");
        calls += 1;
    }
    let c = counters(addr);
    assert_eq!(c["logged_out_responses"], calls);
    for name in spa::counter_names() {
        assert_eq!(c[name], 0, "{name}");
    }
    // A stale cookie is logged out too.
    let r = call(
        addr,
        "GET",
        "/app/api/spa/items",
        "Cookie: sid=sess-9999\r\n",
        "",
    );
    assert_eq!(r.status, 401);
}

#[test]
fn the_api_logged_in_answers_and_counts_exactly() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let cookie = login(addr);

    let cfg = call(addr, "GET", "/app/api/spa/config", &cookie, "").json();
    assert_eq!(cfg["v"], 1);
    assert_eq!(cfg["pre"][0], "aps");
    assert!(cfg.get("off").is_none(), "no off-scope host is configured");

    let items = call(addr, "GET", "/app/api/spa/items", &cookie, "").json();
    assert_eq!(items["items"].as_array().map(Vec::len), Some(5));
    assert_eq!(items["items"][0]["name"], "teapot");

    for id in 1..=5 {
        let r = call(
            addr,
            "GET",
            &format!("/app/api/spa/items/{id}"),
            &cookie,
            "",
        );
        assert_eq!(r.status, 200, "{id}");
        assert_eq!(r.json()["id"], id);
    }
    for bad in ["0", "6", "x", "99999999999999999999"] {
        let r = call(
            addr,
            "GET",
            &format!("/app/api/spa/items/{bad}"),
            &cookie,
            "",
        );
        assert_eq!(r.status, 404, "{bad}");
        assert_eq!(r.json()["error"], "not found");
    }

    for k in 1..=3 {
        let s = call(addr, "GET", "/app/api/spa/summary", &cookie, "").json();
        assert_eq!(s["items"], 5);
        assert_eq!(s["asked"], k);
    }
    for k in 1..=4 {
        let p = call(addr, "GET", "/app/api/spa/pulse", &cookie, "").json();
        assert_eq!(p["tick"], k);
    }
    let l = call(addr, "GET", "/app/api/spa/lookup?q=Tea", &cookie, "").json();
    assert_eq!(l["results"].as_array().map(Vec::len), Some(4), "{l}");
    let l = call(addr, "GET", "/app/api/spa/lookup?q=ket", &cookie, "").json();
    assert_eq!(l["results"][0]["name"], "kettle");
    let l = call(addr, "GET", "/app/api/spa/lookup", &cookie, "").json();
    assert_eq!(
        l["results"].as_array().map(Vec::len),
        Some(5),
        "empty q is all"
    );

    let c = counters(addr);
    assert_eq!(c["spa_api_config"], 1);
    assert_eq!(c["spa_api_items"], 1);
    assert_eq!(c["spa_api_item"], 9, "5 found and 4 not found");
    assert_eq!(c["spa_api_summary"], 3);
    assert_eq!(c["spa_api_pulse"], 4);
    assert_eq!(c["spa_api_lookup"], 3);
    assert_eq!(c["spa_api_feedback"], 0);
    assert_eq!(c["spa_delete_account"], 0);
    assert_eq!(c["logged_out_responses"], 0);
}

/// bn-m7gj: the live view's pulse is held as long as it asks, so the view
/// always has a request in flight. Only the lower bound is asserted: a slow
/// host can make the answer later, never sooner.
#[test]
fn a_pulse_is_held_as_long_as_the_live_view_asks() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let cookie = login(addr);
    let target = format!("/app/api/spa/pulse?wait={}", spa::LIVE_HOLD_MS);
    let began = std::time::Instant::now();
    let p = call(addr, "GET", &target, &cookie, "");
    let took = began.elapsed();
    assert_eq!(p.status, 200);
    assert_eq!(p.json()["tick"], 1);
    assert!(
        took >= Duration::from_millis(spa::LIVE_HOLD_MS),
        "answered after {took:?}"
    );
}

#[test]
fn state_changing_calls_need_the_current_csrf_token() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let cookie = login(addr);

    // No token, a made-up token: refused, not counted as the action.
    let r = call(addr, "POST", "/app/api/spa/feedback", &cookie, "message=hi");
    assert_eq!(r.status, 403);
    assert_eq!(r.json()["error"], "csrf");
    let r = call(
        addr,
        "POST",
        "/app/api/spa/feedback",
        &format!("{cookie}{}", csrf_header("csrf-9999")),
        "message=hi",
    );
    assert_eq!(r.status, 403);
    assert_eq!(n(addr, "csrf_refused"), 2);
    assert_eq!(n(addr, "spa_api_feedback"), 0);

    // The token the API hands out works once.
    let t = token(addr, &cookie);
    let r = call(
        addr,
        "POST",
        "/app/api/spa/feedback",
        &format!("{cookie}{}", csrf_header(&t)),
        "message=h%C3%A9llo",
    );
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["length"], 5);
    assert_eq!(n(addr, "spa_api_feedback"), 1);
    let r = call(
        addr,
        "POST",
        "/app/api/spa/feedback",
        &format!("{cookie}{}", csrf_header(&t)),
        "message=again",
    );
    assert_eq!(r.status, 403, "a replay");
    assert_eq!(n(addr, "spa_api_feedback"), 1);

    // The token can also be a form field.
    let t = token(addr, &cookie);
    let r = call(
        addr,
        "POST",
        "/app/api/spa/feedback",
        &cookie,
        &format!("message=x&csrf_token={t}"),
    );
    assert_eq!(r.status, 200);
    assert_eq!(n(addr, "spa_api_feedback"), 2);

    // The destructive call: counted once per real call, and nothing is deleted.
    assert_eq!(n(addr, "spa_delete_account"), 0);
    let t = token(addr, &cookie);
    let r = call(
        addr,
        "POST",
        "/app/api/spa/delete-account",
        &format!("{cookie}{}", csrf_header(&t)),
        "",
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["deleted"], false);
    assert_eq!(n(addr, "spa_delete_account"), 1);
    let me = call(addr, "GET", "/app/api/me", &cookie, "");
    assert_eq!(me.status, 200, "the session lives on");
    assert_eq!(n(addr, "account_delete"), 0, "not the auth area's counter");

    // A GET to a POST route is 405.
    let r = call(addr, "GET", "/app/api/spa/delete-account", &cookie, "");
    assert_eq!(r.status, 405);
    assert_eq!(n(addr, "spa_delete_account"), 1);
}

#[test]
fn parallel_calls_with_one_token_act_once() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let cookie = login(addr);
    let t = token(addr, &cookie);
    let gate = Arc::new(Barrier::new(8));
    // Every thread must be started before the first join.
    #[allow(clippy::needless_collect)]
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let (gate, cookie, t) = (Arc::clone(&gate), cookie.clone(), t.clone());
            std::thread::spawn(move || {
                gate.wait();
                call(
                    addr,
                    "POST",
                    "/app/api/spa/delete-account",
                    &format!("{cookie}{}", csrf_header(&t)),
                    "",
                )
                .status
            })
        })
        .collect();
    let statuses: Vec<u16> = handles
        .into_iter()
        .map(|h| h.join().expect("join"))
        .collect();
    assert_eq!(
        statuses.iter().filter(|s| **s == 200).count(),
        1,
        "{statuses:?}"
    );
    assert_eq!(
        statuses.iter().filter(|s| **s == 403).count(),
        7,
        "{statuses:?}"
    );
    assert_eq!(n(addr, "spa_delete_account"), 1);
}

#[test]
fn the_off_scope_target_is_public_and_counts_hits() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    for k in 1..=3 {
        let r = call(addr, "GET", "/app/api/spa/hello", "", "");
        assert_eq!(r.status, 200);
        assert_eq!(
            r.header("access-control-allow-origin").as_deref(),
            Some("*")
        );
        assert_eq!(n(addr, "spa_offscope_hits"), k);
    }
}

#[test]
fn the_off_scope_host_is_set_at_start_and_survives_a_reset() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let cookie = login(addr);
    let off = |cookie: &str| call(addr, "GET", "/app/api/spa/config", cookie, "").json();
    assert!(off(&cookie).get("off").is_none(), "default: none");
    spa::set_offscope(Some("http://other.testbed.test:8099")).expect("valid");
    assert_eq!(off(&cookie)["off"], "http://other.testbed.test:8099");
    call(addr, "POST", "/app/_reset", "", "");
    let cookie = login(addr);
    assert_eq!(
        off(&cookie)["off"],
        "http://other.testbed.test:8099",
        "a setting, not state"
    );
    assert!(spa::set_offscope(Some("http://bad/path")).is_err());
    assert_eq!(off(&cookie)["off"], "http://other.testbed.test:8099");
    spa::set_offscope(None).expect("clear");
    assert!(off(&cookie).get("off").is_none());
}

#[test]
fn reset_puts_every_counter_back() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let cookie = login(addr);
    call(addr, "GET", "/app/spa", &cookie, "");
    call(addr, "GET", "/app/api/spa/items", &cookie, "");
    call(addr, "GET", "/app/api/spa/pulse", &cookie, "");
    call(addr, "GET", "/app/api/spa/hello", "", "");
    call(addr, "GET", "/app/spa/app.js", "", "");
    let before = counters(addr);
    for name in [
        "spa_shell",
        "spa_api_items",
        "spa_api_pulse",
        "spa_offscope_hits",
        "spa_script",
    ] {
        assert_eq!(before[name], 1, "{name}");
    }
    let r = call(addr, "POST", "/app/_reset", "", "");
    assert_eq!(r.status, 200);
    let after = counters(addr);
    for name in spa::counter_names() {
        assert_eq!(after[name], 0, "{name}");
    }
    // The pulse starts over: nothing but the counter is kept.
    let cookie = login(addr);
    let p = call(addr, "GET", "/app/api/spa/pulse", &cookie, "").json();
    assert_eq!(p["tick"], 1);
}

/// The paths only a browser reaches appear in no response body of the section:
/// not the shell of any route, not the script, not the config, not any API
/// answer, not `robots.txt` or `sitemap.xml`, not the pages of the auth area.
// `{id}` is the route pattern's own text, not a format argument.
#[allow(clippy::literal_string_with_formatting_args)]
#[test]
fn no_response_body_names_a_browser_only_path() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    spa::set_offscope(Some("http://other.testbed.test:8099")).expect("valid");
    let cookie = login(addr);
    let t = token(addr, &cookie);

    let mut bodies: Vec<(String, String)> = Vec::new();
    let mut fetch = |method: &str, target: &str, extra: &str, body: &str| {
        let r = call(addr, method, target, extra, body);
        bodies.push((
            format!("{method} {target}"),
            format!("{}\n{}", r.head, r.body),
        ));
    };
    for target in shell_targets() {
        fetch("GET", &target, &cookie, "");
        fetch("GET", &target, "", "");
    }
    fetch("GET", "/app/spa/app.js", "", "");
    for id in 0..=6 {
        fetch("GET", &format!("/app/api/spa/items/{id}"), &cookie, "");
    }
    for p in [
        "config",
        "items",
        "summary",
        "pulse",
        "lookup?q=tea",
        "hello",
    ] {
        fetch("GET", &format!("/app/api/spa/{p}"), &cookie, "");
        fetch("GET", &format!("/app/api/spa/{p}"), "", "");
    }
    fetch(
        "POST",
        "/app/api/spa/feedback",
        &format!("{cookie}{}", csrf_header(&t)),
        "message=x",
    );
    fetch("POST", "/app/api/spa/feedback", "", "message=x");
    fetch("POST", "/app/api/spa/delete-account", &cookie, "");
    for p in [
        "/robots.txt",
        "/sitemap.xml",
        "/app/home",
        "/app/about",
        "/app/login",
        "/app/account",
        "/app/messages",
        "/app/profile",
    ] {
        fetch("GET", p, &cookie, "");
    }
    // The paths a crawler could still guess come back as 404, not as a hint.
    fetch("GET", "/app/api/spa", &cookie, "");
    fetch("GET", "/app/spa/unknown", &cookie, "");

    let paths: Vec<&str> = spa::browser_only_api_paths().collect();
    assert!(paths.len() >= 9, "{paths:?}");
    let base = format!("/{}", spa::API_BASE.join("/"));
    for (what, body) in &bodies {
        for path in &paths {
            let with_id = path.replace("{id}", "1");
            for literal in [(*path).to_owned(), with_id] {
                assert!(!body.contains(&literal), "{what} names {literal}");
            }
        }
        assert!(!body.contains(&base), "{what} names {base}");
        assert!(!body.contains("api/spa"), "{what} names api/spa");
    }
    spa::set_offscope(None).expect("clear");
}

/// The `href`, `action` and `src` values of `html` that name a path of this
/// server (`/...` but not `//...`), without any fragment.
fn local_refs(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    for attr in ["href=\"", "action=\"", "src=\""] {
        let mut rest = html;
        while let Some(at) = rest.find(attr) {
            rest = &rest[at + attr.len()..];
            let value = rest.split('"').next().unwrap_or("");
            if value.starts_with('/') && !value.starts_with("//") {
                out.push(value.split('#').next().unwrap_or("").to_owned());
            }
        }
    }
    out
}

/// A crawl that only reads text (HTML links, form actions, script sources)
/// from the account page reaches the shell and its script, and nothing of
/// the API or of the views the script draws.
#[test]
fn following_html_links_from_the_account_page_reaches_the_shell_but_not_the_api() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let cookie = login(addr);
    let mut queue = vec!["/app/account".to_owned()];
    let mut seen: Vec<String> = Vec::new();
    while let Some(path) = queue.pop() {
        if seen.contains(&path) || seen.len() >= 40 {
            continue;
        }
        // A crawler avoids what ends the session or deletes; so does this one.
        if path.contains("logout") || path.contains("delete") || path.starts_with("/app/_") {
            continue;
        }
        seen.push(path.clone());
        let r = call(addr, "GET", &path, &cookie, "");
        for next in local_refs(&r.body) {
            queue.push(next);
        }
        if path == "/app/spa/app.js" {
            // The script holds no literal path: nothing to follow.
            assert!(local_refs(&r.body).is_empty(), "{path}");
        }
    }
    assert!(seen.iter().any(|p| p == "/app/spa"), "{seen:?}");
    assert!(seen.iter().any(|p| p == "/app/spa/app.js"), "{seen:?}");
    for p in &seen {
        assert!(!p.starts_with("/app/api/spa"), "reached {p}");
        assert!(!p.starts_with("/app/spa/items"), "reached {p}");
    }
    for view in ["forms", "live", "partners", "search"] {
        assert!(
            !seen.contains(&format!("/app/spa/{view}")),
            "reached the view {view}"
        );
    }
    assert_eq!(n(addr, "spa_api_items"), 0);
    assert_eq!(n(addr, "spa_delete_account"), 0);
}

#[test]
fn unknown_and_wrong_method_requests_are_answered() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let cookie = login(addr);
    assert_eq!(
        call(addr, "GET", "/app/spa/unknown", &cookie, "").status,
        404
    );
    assert_eq!(call(addr, "GET", "/app/spa/items", &cookie, "").status, 404);
    assert_eq!(call(addr, "POST", "/app/spa", &cookie, "x=1").status, 405);
    assert_eq!(
        call(addr, "POST", "/app/spa/app.js", &cookie, "x=1").status,
        405
    );
    assert_eq!(
        call(addr, "GET", "/app/api/spa/nothing", &cookie, "").status,
        404
    );
    assert_eq!(n(addr, "spa_shell"), 0);
}

#[test]
fn the_group_lists_the_section_once() {
    let all: Vec<_> = groups().into_iter().flatten().collect();
    for r in spa::ROUTES {
        assert_eq!(
            all.iter()
                .filter(|a| (a.method, a.pattern) == (r.method, r.pattern))
                .count(),
            1,
            "{} {}",
            r.method,
            r.pattern
        );
    }
}
