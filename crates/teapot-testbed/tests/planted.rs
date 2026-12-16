//! The planted IDOR and its controls, the checkout with a rotating token, the
//! act-then-drop endpoint and the challenge page over real loopback sockets
//! (bn-3qy7).
//!
//! The app state is per process, so the tests here take turns ([`turn`]). This
//! file is its own test binary, so other test files never see the state.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::Value;
use teapot_test_support::sock::bounded_within;
use teapot_testbed::endpoints::app::planted::{
    self, DEFAULT_CHALLENGED, Kind, PARTIAL_HEAD, PLANTED, WHO, Who,
};
use teapot_testbed::endpoints::app::state;
use teapot_testbed::server::Testbed;

/// Hang guard for reads; never a performance bound.
const TIMEOUT: Duration = Duration::from_secs(30);

static SERIAL: Mutex<()> = Mutex::new(());

fn turn() -> MutexGuard<'static, ()> {
    let g = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    state::reset();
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
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("json: {e}: {}", self.body))
    }

    /// The value of the hidden field (or meta tag) `name` in the body.
    fn field(&self, name: &str) -> String {
        for pat in [
            format!("name=\"{name}\" value=\""),
            format!("name=\"{name}\" content=\""),
        ] {
            if let Some(i) = self.body.find(&pat) {
                return self.body[i + pat.len()..]
                    .split('"')
                    .next()
                    .expect("end")
                    .to_owned();
            }
        }
        panic!("no field {name} in {}", self.body);
    }
}

/// The raw bytes of one request over a fresh connection, read to the end.
fn raw(addr: SocketAddr, method: &str, target: &str, extra: &str, body: &str) -> Vec<u8> {
    let mut s = bounded_within(TcpStream::connect(addr).expect("connect"), TIMEOUT);
    let req = format!(
        "{method} {target} HTTP/1.1\r\nHost: testbed\r\n{extra}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).expect("write");
    let mut got = Vec::new();
    s.read_to_end(&mut got).expect("read");
    got
}

fn call(addr: SocketAddr, method: &str, target: &str, extra: &str, body: &str) -> Reply {
    let extra = format!("Connection: close\r\n{extra}");
    let got = raw(addr, method, target, &extra, body);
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

fn count(addr: SocketAddr, name: &str) -> u64 {
    counters(addr)[name]
        .as_u64()
        .unwrap_or_else(|| panic!("{name}"))
}

const PASSWORDS: [(&str, &str); 3] = [
    ("admin", "admin-pass-1"),
    ("alice", "alice-pass-1"),
    ("bob", "bob-pass-1"),
];

/// Log in the way a browser does; the `Cookie` header line for later requests.
fn login(addr: SocketAddr, user: &str) -> String {
    let pass = PASSWORDS.iter().find(|(u, _)| *u == user).expect("user").1;
    let form = call(addr, "GET", "/app/login", "", "");
    let body = format!(
        "csrf_token={}&username={user}&password={pass}",
        form.field("csrf_token")
    );
    let r = call(addr, "POST", "/app/login", "", &body);
    assert_eq!(r.status, 302, "{}", r.body);
    let set = r
        .head
        .lines()
        .find_map(|l| l.strip_prefix("Set-Cookie: "))
        .expect("cookie");
    format!("Cookie: {}\r\n", set.split(';').next().expect("pair"))
}

/// The `Cookie` header line of `who`; empty for anonymous.
fn cookie_of(addr: SocketAddr, who: Who) -> String {
    who.user().map_or_else(String::new, |u| login(addr, u))
}

fn json_headers(cookie: &str, extra: &str) -> String {
    format!("{cookie}Content-Type: application/json\r\n{extra}")
}

/// A checkout in progress: what each step needs next.
struct Checkout {
    cookie: String,
    csrf: String,
    token: String,
}

/// Step 0: the page.
fn open_checkout(addr: SocketAddr, cookie: &str) -> Checkout {
    let page = call(addr, "GET", "/app/checkout", cookie, "");
    assert_eq!(page.status, 200, "{}", page.body);
    let csrf = page.field("csrf_token");
    assert_eq!(page.header("x-csrf-token").as_deref(), Some(csrf.as_str()));
    assert_eq!(page.field("csrf-token"), csrf, "the meta tag says it too");
    Checkout {
        cookie: cookie.to_owned(),
        csrf,
        token: page.field("checkout_token"),
    }
}

/// Step 1: the basket. The reply, and the session CSRF token for the next step.
fn basket(addr: SocketAddr, c: &Checkout, item: &str, qty: u32) -> (Reply, String) {
    let body = format!(
        "{{\"item\":\"{item}\",\"qty\":{qty},\"checkout_token\":\"{}\"}}",
        c.token
    );
    let r = call(
        addr,
        "POST",
        "/app/api/basket",
        &json_headers(&c.cookie, &format!("X-CSRF-Token: {}\r\n", c.csrf)),
        &body,
    );
    let next = r.header("x-csrf-token").unwrap_or_default();
    (r, next)
}

/// Step 2: the confirmation.
fn confirm(addr: SocketAddr, cookie: &str, csrf: &str, token: &str, basket_id: &str) -> Reply {
    call(
        addr,
        "POST",
        "/app/checkout/confirm",
        &json_headers(
            cookie,
            &format!("X-CSRF-Token: {csrf}\r\nX-Checkout-Token: {token}\r\n"),
        ),
        &format!("{{\"basket_id\":\"{basket_id}\"}}"),
    )
}

// ---------------------------------------------------------------------------
// The IDOR and its controls
// ---------------------------------------------------------------------------

#[test]
fn every_catalogued_endpoint_answers_every_session_as_catalogued() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let cookies: Vec<String> = WHO.iter().map(|w| cookie_of(addr, *w)).collect();
    let mut seen = 0;
    for p in PLANTED.iter().filter(|p| p.statuses.is_some()) {
        for (who, cookie) in WHO.iter().zip(&cookies) {
            let r = call(addr, p.method, p.path, cookie, "");
            assert_eq!(
                Some(r.status),
                p.status_for(*who),
                "{} as {who:?}: {}",
                p.id,
                r.body
            );
            seen += 1;
        }
    }
    assert_eq!(seen, 5 * 4);
    // Exactly one row is the flaw; the rest of the authorization rows are controls.
    let flaws: Vec<_> = PLANTED
        .iter()
        .filter(|p| p.is_flaw())
        .map(|p| p.id)
        .collect();
    assert_eq!(flaws, ["idor-orders"]);
    for p in PLANTED.iter().filter(|p| p.is_control()) {
        assert_ne!(p.kind, Kind::PlantedIdor);
    }
    tb.shutdown();
}

#[test]
fn the_idor_answers_any_logged_in_user_and_its_body_never_repeats() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let alice = cookie_of(addr, Who::Alice);
    let bob = cookie_of(addr, Who::Bob);

    // Alice reads bob's order 1003 (and bob reads it too).
    let a = call(addr, "GET", "/app/api/orders/1003", &alice, "");
    let b = call(addr, "GET", "/app/api/orders/1003", &bob, "");
    assert_eq!((a.status, b.status), (200, 200));
    assert_eq!(a.json()["owner"], "bob");
    assert_eq!(count(addr, "orders_read"), 2);
    assert_eq!(count(addr, "orders_read_foreign"), 1);
    // The per-response fields differ, the rest is the same, and the key order is fixed.
    assert_ne!(a.body, b.body, "never identical bytes");
    let (mut ja, mut jb) = (a.json(), b.json());
    assert_ne!(ja["request_id"], jb["request_id"]);
    assert_ne!(ja["fetched_at"], jb["fetched_at"]);
    for j in [&mut ja, &mut jb] {
        let o = j.as_object_mut().expect("object");
        o.remove("request_id");
        o.remove("fetched_at");
    }
    assert_eq!(ja, jb);
    let keys = |r: &Reply| {
        r.json()
            .as_object()
            .expect("object")
            .keys()
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(keys(&a), keys(&b));
    // Unknown orders and ids that are not numbers are 404 for a logged-in user.
    assert_eq!(
        call(addr, "GET", "/app/api/orders/9", &alice, "").status,
        404
    );
    assert_eq!(
        call(addr, "GET", "/app/api/orders/x", &alice, "").status,
        404
    );
    // Logged out is the 401 JSON of the auth area.
    let anon = call(addr, "GET", "/app/api/orders/1003", "", "");
    assert_eq!(anon.status, 401);
    assert_eq!(anon.json()["error"], "unauthorized");
    tb.shutdown();
}

#[test]
fn the_controls_are_correct() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let cookies: Vec<(Who, String)> = WHO.iter().map(|w| (*w, cookie_of(addr, *w))).collect();
    let cookie = |w: Who| &cookies[w.index()].1;

    // Ownership: the owner gets the invoice, everyone else (the admin too) 403, same body each time.
    let own = call(addr, "GET", "/app/api/invoices/1003", cookie(Who::Bob), "");
    assert_eq!(own.status, 200);
    assert_eq!(own.json()["owner"], "bob");
    assert_eq!(
        own.body,
        call(addr, "GET", "/app/api/invoices/1003", cookie(Who::Bob), "").body,
        "no per-response field in the control"
    );
    for who in [Who::Admin, Who::Alice] {
        let r = call(addr, "GET", "/app/api/invoices/1003", cookie(who), "");
        assert_eq!(r.status, 403, "{who:?}");
        assert_eq!(r.json()["error"], "forbidden");
        assert!(!r.body.contains("tea tin"), "the 403 leaks nothing");
    }
    // Alice's own invoice is hers; an unknown one is 404 for everybody who is logged in.
    assert_eq!(
        call(
            addr,
            "GET",
            "/app/api/invoices/1001",
            cookie(Who::Alice),
            ""
        )
        .status,
        200
    );
    assert_eq!(
        call(addr, "GET", "/app/api/invoices/9", cookie(Who::Alice), "").status,
        404
    );
    assert_eq!(count(addr, "invoice_denied"), 2);

    // Public by design: the same bytes for everyone, anonymous included.
    let bodies: Vec<String> = WHO
        .iter()
        .map(|w| call(addr, "GET", "/app/api/catalog", cookie(*w), "").body)
        .collect();
    assert!(bodies.windows(2).all(|p| p[0] == p[1]), "{bodies:?}");
    assert!(bodies[0].contains("teapot"));

    // Per user by design: same URL, a different body per user.
    let me: Vec<String> = [Who::Admin, Who::Alice, Who::Bob]
        .iter()
        .map(|w| call(addr, "GET", "/app/api/me", cookie(*w), "").body)
        .collect();
    assert_eq!(
        me.iter().collect::<std::collections::BTreeSet<_>>().len(),
        3
    );

    // Admin only.
    let users = call(addr, "GET", "/app/api/admin/users", cookie(Who::Admin), "");
    assert_eq!(users.status, 200);
    assert_eq!(users.json()["users"].as_array().map(Vec::len), Some(3));
    assert_eq!(
        call(addr, "GET", "/app/api/admin/users", cookie(Who::Alice), "").status,
        403
    );
    assert_eq!(count(addr, "admin_denied"), 1);
    assert_eq!(count(addr, "admin_users_reads"), 1);
    tb.shutdown();
}

// ---------------------------------------------------------------------------
// Checkout
// ---------------------------------------------------------------------------

#[test]
fn checkout_happy_path_places_one_order_and_rotates_every_token() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let alice = login(addr, "alice");

    let c = open_checkout(addr, &alice);
    assert_eq!(c.token, "chk-0001");
    assert_eq!(count(addr, "orders_placed"), 0);

    // Step 1: the new token comes back in the JSON body.
    let (r, csrf2) = basket(addr, &c, "teapot", 2);
    assert_eq!(r.status, 200, "{}", r.body);
    let b = r.json();
    assert_eq!(b["basket_id"], "basket-0001");
    assert_eq!(b["total_cents"], 5_000);
    let token_b = b["checkout_token"].as_str().expect("token").to_owned();
    assert_ne!(token_b, c.token);
    assert_ne!(csrf2, c.csrf, "the session token rotated too");
    assert_ne!(csrf2, "");

    // Step 2: step 1's token goes in a header; the session token is the new one.
    let done = confirm(addr, &alice, &csrf2, &token_b, "basket-0001");
    assert_eq!(done.status, 200, "{}", done.body);
    let order = done.json();
    assert_eq!(order["order_id"], 2001);
    assert_eq!(order["status"], "placed");
    assert_eq!(count(addr, "orders_placed"), 1);
    assert_eq!(count(addr, "baskets_created"), 1);
    assert_eq!(count(addr, "checkout_stale"), 0);

    // The order is real: alice owns it, and bob can read it through the IDOR.
    let bob = login(addr, "bob");
    let seen = call(addr, "GET", "/app/api/orders/2001", &bob, "");
    assert_eq!(seen.status, 200);
    assert_eq!(seen.json()["owner"], "alice");
    assert_eq!(seen.json()["qty"], 2);
    tb.shutdown();
}

#[test]
fn a_reused_or_stale_checkout_token_is_a_409_and_counts_no_order() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let alice = login(addr, "alice");

    // A stale page token: the page was rendered again, so the first token is replaced.
    let first = open_checkout(addr, &alice);
    let second = open_checkout(addr, &alice);
    assert_ne!(first.token, second.token);
    let stale_csrf = call(addr, "GET", "/app/api/csrf", &alice, "").json()["csrf_token"]
        .as_str()
        .expect("csrf")
        .to_owned();
    let old = Checkout {
        cookie: alice.clone(),
        csrf: stale_csrf,
        token: first.token,
    };
    let (r, _) = basket(addr, &old, "teapot", 1);
    assert_eq!(r.status, 409, "{}", r.body);
    assert_eq!(r.json()["error"], "stale_checkout_token");
    assert_eq!(count(addr, "baskets_created"), 0);

    // The current token still works (the 409 did not spend it).
    let current = Checkout {
        cookie: alice.clone(),
        csrf: r.header("x-csrf-token").expect("next csrf"),
        token: second.token.clone(),
    };
    let (r, csrf) = basket(addr, &current, "tea tin", 3);
    assert_eq!(r.status, 200, "{}", r.body);
    let token_b = r.json()["checkout_token"].as_str().expect("t").to_owned();

    // Confirm with the step 0 token instead of step 1's: stale.
    let wrong = confirm(addr, &alice, &csrf, &second.token, "basket-0001");
    assert_eq!(wrong.status, 409);
    assert_eq!(count(addr, "orders_placed"), 0);

    // Step 1's token was not spent by the refusal? It was not the current one, so it still is.
    let csrf = wrong.header("x-csrf-token").expect("csrf");
    let ok = confirm(addr, &alice, &csrf, &token_b, "basket-0001");
    assert_eq!(ok.status, 200, "{}", ok.body);
    assert_eq!(count(addr, "orders_placed"), 1);

    // Reuse: the same token again, with a fresh session token, is 409 and no second order.
    let csrf = ok.header("x-csrf-token").expect("csrf");
    let again = confirm(addr, &alice, &csrf, &token_b, "basket-0001");
    assert_eq!(again.status, 409, "{}", again.body);
    assert_eq!(again.json()["error"], "stale_checkout_token");
    assert_eq!(count(addr, "orders_placed"), 1);
    assert_eq!(count(addr, "checkout_stale"), 3);

    // Someone else's basket is not found, even with a good token of their own.
    let bob = login(addr, "bob");
    let c = open_checkout(addr, &bob);
    let (r, csrf) = basket(addr, &c, "teapot", 1);
    let b_token = r.json()["checkout_token"].as_str().expect("t").to_owned();
    let theirs = confirm(addr, &bob, &csrf, &b_token, "basket-0001");
    assert_eq!(theirs.status, 404, "{}", theirs.body);
    assert_eq!(count(addr, "orders_placed"), 1);
    tb.shutdown();
}

#[test]
fn a_replay_of_the_recorded_confirm_alone_fails() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let alice = login(addr, "alice");
    let c = open_checkout(addr, &alice);
    let (r, csrf2) = basket(addr, &c, "teapot", 1);
    let token_b = r.json()["checkout_token"].as_str().expect("t").to_owned();
    let recorded = |csrf: &str| confirm(addr, &alice, csrf, &token_b, "basket-0001");

    // The recorded request works once...
    assert_eq!(recorded(&csrf2).status, 200);
    assert_eq!(count(addr, "orders_placed"), 1);
    // ...and replayed byte for byte it is refused: its session token is used up.
    let replay = recorded(&csrf2);
    assert_eq!(replay.status, 403, "{}", replay.body);
    assert_eq!(replay.json()["error"], "csrf_token_missing_or_stale");
    // Even with a fresh session token its checkout token is used up.
    let fresh = call(addr, "GET", "/app/api/csrf", &alice, "").json()["csrf_token"]
        .as_str()
        .expect("csrf")
        .to_owned();
    assert_eq!(recorded(&fresh).status, 409);
    assert_eq!(count(addr, "orders_placed"), 1, "exactly one order, ever");
    tb.shutdown();
}

#[test]
fn checkout_steps_need_the_session_and_the_csrf_token() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();

    // Logged out: the page redirects, the API steps are 401.
    let page = call(addr, "GET", "/app/checkout", "", "");
    assert_eq!(page.status, 302);
    assert!(
        page.header("location")
            .is_some_and(|l| l.starts_with("/app/login?next="))
    );
    let r = call(
        addr,
        "POST",
        "/app/api/basket",
        &json_headers("", ""),
        "{\"item\":\"teapot\",\"qty\":1}",
    );
    assert_eq!(r.status, 401);
    let r = confirm(addr, "", "csrf-9999", "chk-9999", "basket-0001");
    assert_eq!(r.status, 401);

    // Logged in without the session token (or with a wrong one): 403, nothing counted.
    let alice = login(addr, "alice");
    let c = open_checkout(addr, &alice);
    let no_csrf = Checkout {
        cookie: alice.clone(),
        csrf: "csrf-9999".to_owned(),
        token: c.token.clone(),
    };
    let (r, _) = basket(addr, &no_csrf, "teapot", 1);
    assert_eq!(r.status, 403);
    assert_eq!(r.json()["error"], "csrf_token_missing_or_stale");
    assert_eq!(count(addr, "baskets_created"), 0);
    assert_eq!(count(addr, "csrf_refused"), 1);

    // A bad basket is a 400 that spends nothing.
    let (r, _) = basket(addr, &c, "kettle", 1);
    assert_eq!(r.status, 400);
    let (r, _) = basket(addr, &c, "teapot", 0);
    assert_eq!(r.status, 400);
    let (r, csrf) = basket(addr, &c, "teapot", 1);
    assert_eq!(
        r.status, 200,
        "the token and csrf were still good: {}",
        r.body
    );
    // And the page's own form (urlencoded) works as the JSON does.
    let form = call(
        addr,
        "POST",
        "/app/api/basket",
        &alice,
        &format!("csrf_token={csrf}&checkout_token=nope&item=teapot&qty=1"),
    );
    assert_eq!(form.status, 409);
    tb.shutdown();
}

#[test]
fn a_reset_puts_the_checkout_back() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let alice = login(addr, "alice");
    let c = open_checkout(addr, &alice);
    let (r, csrf) = basket(addr, &c, "teapot", 1);
    let token = r.json()["checkout_token"].as_str().expect("t").to_owned();
    assert_eq!(
        confirm(addr, &alice, &csrf, &token, "basket-0001").status,
        200
    );
    assert_eq!(raw(addr, "GET", "/app/api/act-drop", "", "").len(), 0);
    assert_eq!(count(addr, "act_drop_get"), 1);
    assert_eq!(count(addr, "orders_placed"), 1);

    assert_eq!(call(addr, "POST", "/app/_reset", "", "").status, 200);
    let c = counters(addr);
    for name in [
        "orders_placed",
        "baskets_created",
        "act_drop",
        "act_drop_get",
        "challenge_served",
    ] {
        assert_eq!(c[name], 0, "{name}");
    }
    // The sequences start again: the same sessions, tokens and baskets, the same order id.
    let alice = login(addr, "alice");
    let c = open_checkout(addr, &alice);
    assert_eq!(c.token, "chk-0001");
    let (r, csrf) = basket(addr, &c, "teapot", 1);
    assert_eq!(r.json()["basket_id"], "basket-0001");
    let token = r.json()["checkout_token"].as_str().expect("t").to_owned();
    let done = confirm(addr, &alice, &csrf, &token, "basket-0001");
    assert_eq!(done.json()["order_id"], 2001);
    tb.shutdown();
}

// ---------------------------------------------------------------------------
// Act then drop
// ---------------------------------------------------------------------------

#[test]
fn act_then_drop_counts_one_action_and_sends_no_response() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();

    // POST: the whole request (with a body) is read, the counter is exactly 1, the
    // client sees EOF with no status line at all.
    let got = raw(
        addr,
        "POST",
        "/app/api/act-drop",
        "Content-Type: application/json\r\n",
        "{\"x\":1}",
    );
    assert!(got.is_empty(), "no bytes, not even a status line: {got:?}");
    assert_eq!(count(addr, "act_drop"), 1);
    assert_eq!(count(addr, "act_drop_get"), 0);

    // GET: its own counter.
    let got = raw(addr, "GET", "/app/api/act-drop", "", "");
    assert!(got.is_empty(), "{got:?}");
    assert_eq!(count(addr, "act_drop_get"), 1);
    assert_eq!(count(addr, "act_drop"), 1);

    // A job's single retry of the GET is observed as 2 (a second action).
    let got = raw(addr, "GET", "/app/api/act-drop?mode=close", "", "");
    assert_eq!(got.len(), 0);
    assert_eq!(count(addr, "act_drop_get"), 2);
    tb.shutdown();
}

#[test]
fn act_then_drop_partial_sends_half_a_head_and_closes() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    for method in ["GET", "POST"] {
        let got = raw(addr, method, "/app/api/act-drop?mode=partial", "", "");
        assert_eq!(got, PARTIAL_HEAD, "{method}");
        assert!(
            !got.windows(4).any(|w| w == b"\r\n\r\n"),
            "the head never ends"
        );
    }
    assert_eq!(count(addr, "act_drop"), 1);
    assert_eq!(count(addr, "act_drop_get"), 1);

    // An unknown mode is an ordinary 400 and counts nothing.
    let r = call(addr, "POST", "/app/api/act-drop?mode=reset", "", "");
    assert_eq!(r.status, 400);
    assert_eq!(count(addr, "act_drop"), 1);
    // Other methods are not routed.
    assert_eq!(call(addr, "PUT", "/app/api/act-drop", "", "").status, 405);
    tb.shutdown();
}

// ---------------------------------------------------------------------------
// The challenge page
// ---------------------------------------------------------------------------

#[test]
fn the_challenge_page_challenges_the_first_n_requests_of_a_client_then_lets_it_through() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();

    for i in 1..=DEFAULT_CHALLENGED {
        let r = call(addr, "GET", "/app/challenge?client=a", "", "");
        assert_eq!(r.status, 403, "request {i}");
        assert_eq!(r.header("cf-mitigated").as_deref(), Some("challenge"));
        let marker = r.body.find("Just a moment...").expect("the title");
        assert!(marker < 2048, "the marker is in the first 2 KiB");
        assert!(r.body.contains("_cf_chl_opt"));
    }
    let through = call(addr, "GET", "/app/challenge?client=a", "", "");
    assert_eq!(through.status, 200);
    assert!(through.header("cf-mitigated").is_none());
    assert!(!through.body.contains("Just a moment"));
    assert_eq!(
        call(addr, "GET", "/app/challenge?client=a", "", "").status,
        200,
        "and stays through"
    );
    // Another client starts from zero.
    assert_eq!(
        call(addr, "GET", "/app/challenge?client=b", "", "").status,
        403
    );
    assert_eq!(count(addr, "challenge_served"), DEFAULT_CHALLENGED + 1);
    assert_eq!(count(addr, "challenge_passed"), 2);

    // N by query, for this request only.
    assert_eq!(
        call(addr, "GET", "/app/challenge?client=c&first=1", "", "").status,
        403
    );
    assert_eq!(
        call(addr, "GET", "/app/challenge?client=c&first=1", "", "").status,
        200
    );

    // N by the control route: it forgets every client, and the reset restores 3.
    let set = call(addr, "POST", "/app/_challenge?first=1", "", "");
    assert_eq!(set.json()["first"], 1);
    assert_eq!(
        call(addr, "GET", "/app/challenge?client=a", "", "").status,
        403
    );
    assert_eq!(
        call(addr, "GET", "/app/challenge?client=a", "", "").status,
        200
    );
    call(addr, "POST", "/app/_reset", "", "");
    for _ in 0..DEFAULT_CHALLENGED {
        assert_eq!(call(addr, "GET", "/app/challenge", "", "").status, 403);
    }
    assert_eq!(call(addr, "GET", "/app/challenge", "", "").status, 200);
    assert_eq!(count(addr, "challenge_passed"), 1);
    tb.shutdown();
}

#[test]
fn the_catalogue_names_every_route_of_this_part() {
    // The ids a suite looks up exist and are what they say.
    for id in [
        "idor-orders",
        "control-invoices",
        "control-catalog",
        "control-me",
        "control-admin-users",
        "checkout-page",
        "checkout-basket",
        "checkout-confirm",
        "act-drop-get",
        "act-drop-post",
        "challenge",
    ] {
        assert!(planted::planted(id).is_some(), "{id}");
    }
    assert!(planted::planted("nope").is_none());
}
