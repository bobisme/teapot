//! Login, logout, the authenticated area and rotating CSRF tokens over real
//! loopback sockets (bn-3gfk).
//!
//! The app state is per process, so the tests here take turns ([`turn`]). This
//! file is its own test binary, so other test files never see the state.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Barrier, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::Value;
use teapot_test_support::sock::bounded_within;
use teapot_testbed::endpoints::app::auth::{self, Access, LoggedOut};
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

    /// The `name=value` of the `Set-Cookie` that sets `name`.
    fn cookie(&self, name: &str) -> Option<String> {
        self.head
            .lines()
            .filter_map(|l| l.strip_prefix("Set-Cookie: "))
            .find(|c| c.starts_with(&format!("{name}=")))
            .map(str::to_owned)
    }

    /// The value of the hidden field or meta tag `csrf` in the body.
    fn token(&self) -> String {
        let at = self
            .body
            .find("name=\"csrf_token\" value=\"")
            .map(|i| i + "name=\"csrf_token\" value=\"".len())
            .or_else(|| {
                self.body
                    .find("name=\"csrf-token\" content=\"")
                    .map(|i| i + "name=\"csrf-token\" content=\"".len())
            })
            .expect("a token in the page");
        self.body[at..].split('"').next().expect("end").to_owned()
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
    let r = call(addr, "GET", "/app/_counters", "", "");
    serde_json::from_str::<Value>(&r.body).expect("json")["counters"].clone()
}

fn n(counters: &Value, name: &str) -> u64 {
    counters[name].as_u64().unwrap_or_else(|| panic!("{name}"))
}

/// Log in as `user` the way a browser does: fetch the form, post it. The cookie
/// as `sid=<token>`.
fn login(addr: SocketAddr, user: &str, password: &str) -> String {
    let form = call(addr, "GET", "/app/login", "", "");
    let body = format!(
        "csrf_token={}&username={user}&password={password}",
        form.token()
    );
    let r = call(addr, "POST", "/app/login", "", &body);
    assert_eq!(r.status, 302, "{}", r.body);
    let c = r.cookie("sid").expect("sid cookie");
    c.split(';').next().expect("pair").to_owned()
}

#[test]
fn every_user_logs_in_and_the_cookie_is_a_real_one() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    for (i, (user, pass)) in [
        ("admin", "admin-pass-1"),
        ("alice", "alice-pass-1"),
        ("bob", "bob-pass-1"),
    ]
    .into_iter()
    .enumerate()
    {
        let form = call(addr, "GET", "/app/login?next=%2Fapp%2Fprofile", "", "");
        assert_eq!(form.status, 200);
        assert!(form.body.contains("Please sign in"));
        assert!(form.body.contains("name=\"next\" value=\"/app/profile\""));
        let body = format!(
            "csrf_token={}&username={user}&password={pass}&next=%2Fapp%2Fprofile",
            form.token()
        );
        let r = call(addr, "POST", "/app/login", "", &body);
        assert_eq!(r.status, 302);
        assert_eq!(r.header("location").as_deref(), Some("/app/profile"));
        let set = r.cookie("sid").expect("cookie");
        assert_eq!(
            set,
            format!("sid=sess-{:04}; Path=/; HttpOnly; SameSite=Lax", i + 1)
        );
        let cookie = format!("Cookie: {}\r\n", set.split(';').next().expect("pair"));
        let me = call(addr, "GET", "/app/api/me", &cookie, "");
        assert_eq!(me.status, 200);
        let v: Value = serde_json::from_str(&me.body).expect("json");
        assert_eq!(v["user"], user);
        let acct = call(addr, "GET", "/app/account", &cookie, "");
        assert_eq!(acct.status, 200);
        assert!(acct.body.contains(&format!("Signed in as {user}")));
        // The link to the admin page is the admin's only.
        assert_eq!(acct.body.contains("/app/admin"), user == "admin");
        let admin = call(addr, "GET", "/app/admin", &cookie, "");
        assert_eq!(admin.status, if user == "admin" { 200 } else { 403 });
    }
    let c = counters(addr);
    assert_eq!(n(&c, "login_ok"), 3);
    assert_eq!(n(&c, "login_failed"), 0);
}

#[test]
fn bad_credentials_say_so_and_stale_or_missing_tokens_are_refused() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let form = call(addr, "GET", "/app/login", "", "");
    let t1 = form.token();
    assert_eq!(t1, "csrf-0001");
    let r = call(
        addr,
        "POST",
        "/app/login",
        "",
        &format!("csrf_token={t1}&username=alice&password=wrong"),
    );
    assert_eq!(r.status, 401);
    assert!(r.cookie("sid").is_none());
    assert!(r.body.contains("Invalid username or password"));
    // The token was used up; the page gave a new one.
    assert_eq!(r.token(), "csrf-0002");
    let replay = call(
        addr,
        "POST",
        "/app/login",
        "",
        &format!("csrf_token={t1}&username=alice&password=alice-pass-1"),
    );
    assert_eq!(replay.status, 403);
    assert!(replay.cookie("sid").is_none());
    // No token, and a made-up one.
    for body in [
        "username=alice&password=alice-pass-1",
        "csrf_token=&username=alice&password=alice-pass-1",
        "csrf_token=csrf-9999&username=alice&password=alice-pass-1",
        "",
        "%%%&&&===",
    ] {
        assert_eq!(
            call(addr, "POST", "/app/login", "", body).status,
            403,
            "{body}"
        );
    }
    // The header form of the token works too.
    let fresh = call(addr, "GET", "/app/login", "", "").token();
    let r = call(
        addr,
        "POST",
        "/app/login",
        &format!("X-CSRF-Token: {fresh}\r\n"),
        "username=bob&password=bob-pass-1",
    );
    assert_eq!(r.status, 302);
    let c = counters(addr);
    assert_eq!(n(&c, "login_failed"), 1);
    assert_eq!(n(&c, "csrf_refused"), 6);
    assert_eq!(n(&c, "login_ok"), 1);
}

#[test]
fn csrf_token_rotates_and_a_stale_one_is_refused() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let sid = login(addr, "alice", "alice-pass-1");
    let cookie = format!("Cookie: {sid}\r\n");
    let first = call(addr, "GET", "/app/profile", &cookie, "");
    let second = call(addr, "GET", "/app/profile", &cookie, "");
    let (t1, t2) = (first.token(), second.token());
    assert_ne!(t1, t2, "a new token on each render");
    // Delivered three ways, all the same token.
    assert_eq!(second.header("x-csrf-token").as_deref(), Some(t2.as_str()));
    assert!(
        second
            .body
            .contains(&format!("<meta name=\"csrf-token\" content=\"{t2}\">"))
    );
    assert!(
        second
            .body
            .contains(&format!("name=\"csrf_token\" value=\"{t2}\""))
    );
    let post = |token: &str| {
        call(
            addr,
            "POST",
            "/app/profile",
            &cookie,
            &format!("csrf_token={token}&display_name=Alice+A"),
        )
    };
    // Stale, missing, empty.
    assert_eq!(post(&t1).status, 403);
    assert_eq!(post("").status, 403);
    assert_eq!(
        call(addr, "POST", "/app/profile", &cookie, "display_name=x").status,
        403
    );
    let c = counters(addr);
    assert_eq!((n(&c, "csrf_refused"), n(&c, "profile_update")), (3, 0));
    // The current one works once.
    let ok = post(&t2);
    assert_eq!(ok.status, 303);
    assert_eq!(
        ok.header("location").as_deref(),
        Some("/app/profile?saved=1")
    );
    assert_eq!(post(&t2).status, 403, "a used token is stale");
    let c = counters(addr);
    assert_eq!((n(&c, "csrf_refused"), n(&c, "profile_update")), (4, 1));
    // The name was stored, and the page shows it escaped.
    let page = call(addr, "GET", "/app/profile?saved=1", &cookie, "");
    assert!(page.body.contains("Profile saved"));
    assert!(page.body.contains("value=\"Alice A\""));
    // The header form, with a token from the API.
    let api = call(addr, "GET", "/app/api/csrf", &cookie, "");
    assert_eq!(api.status, 200);
    let v: Value = serde_json::from_str(&api.body).expect("json");
    let t = v["csrf_token"].as_str().expect("token").to_owned();
    assert_eq!(api.header("x-csrf-token").as_deref(), Some(t.as_str()));
    let r = call(
        addr,
        "POST",
        "/app/profile",
        &format!("{cookie}X-CSRF-Token: {t}\r\n"),
        "display_name=%3Cb%3Ex",
    );
    assert_eq!(r.status, 303);
    let page = call(addr, "GET", "/app/profile", &cookie, "");
    assert!(page.body.contains("value=\"&lt;b&gt;x\""), "{}", page.body);
    // Another session's token is not this session's.
    let bob = login(addr, "bob", "bob-pass-1");
    let bob_cookie = format!("Cookie: {bob}\r\n");
    let other = call(addr, "GET", "/app/profile", &bob_cookie, "").token();
    let mine = call(addr, "GET", "/app/profile", &cookie, "").token();
    assert_ne!(other, mine);
    let r = call(
        addr,
        "POST",
        "/app/profile",
        &cookie,
        &format!("csrf_token={other}&display_name=mix"),
    );
    assert_eq!(r.status, 403);
}

#[test]
fn expiring_a_session_makes_the_next_request_logged_out_in_each_shape() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let sid = login(addr, "alice", "alice-pass-1");
    let cookie = format!("Cookie: {sid}\r\n");
    for path in ["/app/account", "/app/messages", "/app/api/me"] {
        assert_eq!(call(addr, "GET", path, &cookie, "").status, 200, "{path}");
    }
    let r = call(addr, "POST", "/app/_expire", &cookie, "");
    assert_eq!(r.status, 200);
    let v: Value = serde_json::from_str(&r.body).expect("json");
    assert_eq!(v["expired"], 1);
    // HTML page: 302 to the login page with the path asked for.
    let r = call(addr, "GET", "/app/profile?a=1&b=2", &cookie, "");
    assert_eq!(r.status, 302);
    assert_eq!(
        r.header("location").as_deref(),
        Some("/app/login?next=/app/profile%3Fa%3D1%26b%3D2")
    );
    // The profile POST too.
    assert_eq!(
        call(addr, "POST", "/app/profile", &cookie, "csrf_token=x").status,
        302
    );
    // API: 401 JSON.
    let r = call(addr, "GET", "/app/api/me", &cookie, "");
    assert_eq!(r.status, 401);
    assert_eq!(
        r.header("content-type").as_deref(),
        Some("application/json")
    );
    assert!(r.body.contains("unauthorized"));
    assert_eq!(call(addr, "GET", "/app/api/csrf", &cookie, "").status, 401);
    // Soft shape: 200 with the sign-in page.
    let r = call(addr, "GET", "/app/messages", &cookie, "");
    assert_eq!(r.status, 200);
    assert!(r.body.contains("Please sign in"));
    // The redirect target round-trips through the login form and back.
    let form = call(
        addr,
        "GET",
        "/app/login?next=/app/profile%3Fa%3D1%26b%3D2",
        "",
        "",
    );
    let r = call(
        addr,
        "POST",
        "/app/login",
        "",
        &format!(
            "csrf_token={}&username=alice&password=alice-pass-1&next=%2Fapp%2Fprofile%3Fa%3D1%26b%3D2",
            form.token()
        ),
    );
    assert_eq!(
        r.header("location").as_deref(),
        Some("/app/profile?a=1&b=2")
    );
    // `?sid=` and `?all=1` name what to expire.
    let new = login(addr, "bob", "bob-pass-1");
    let v: Value = serde_json::from_str(
        &call(
            addr,
            "POST",
            &format!("/app/_expire?sid={}", &new[4..]),
            "",
            "",
        )
        .body,
    )
    .expect("json");
    assert_eq!(v["expired"], 1);
    let _ = login(addr, "admin", "admin-pass-1");
    let _ = login(addr, "bob", "bob-pass-1");
    let v: Value =
        serde_json::from_str(&call(addr, "POST", "/app/_expire?all=1", "", "").body).expect("json");
    // The alice session of the round trip above, admin and the second bob.
    assert_eq!(v["expired"], 3);
    let c = counters(addr);
    // The profile page and POST, the two API calls and the soft messages page.
    assert_eq!(n(&c, "logged_out_responses"), 5);
    assert_eq!(n(&c, "session_expired"), 5);
    assert_eq!(state::with(|s| s.session_count()), 0);
}

#[test]
fn logout_and_delete_are_counted_exactly() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    // Logged out: nothing to count.
    let r = call(addr, "GET", "/app/logout", "", "");
    assert_eq!(r.status, 302);
    assert_eq!(call(addr, "GET", "/app/account/delete", "", "").status, 302);
    let c = counters(addr);
    assert_eq!((n(&c, "logout"), n(&c, "account_delete")), (0, 0));

    let sid = login(addr, "alice", "alice-pass-1");
    let cookie = format!("Cookie: {sid}\r\n");
    let r = call(addr, "GET", "/app/logout", &cookie, "");
    assert_eq!(r.status, 302);
    assert_eq!(r.header("location").as_deref(), Some("/app/login"));
    let set = r.cookie("sid").expect("cleared");
    assert!(
        set.contains("Max-Age=0") && set.contains("HttpOnly"),
        "{set}"
    );
    // The same cookie again: the session is gone, not counted twice.
    call(addr, "GET", "/app/logout", &cookie, "");
    assert_eq!(call(addr, "GET", "/app/account", &cookie, "").status, 302);
    let c = counters(addr);
    assert_eq!(n(&c, "logout"), 1);

    let sid = login(addr, "bob", "bob-pass-1");
    let cookie = format!("Cookie: {sid}\r\n");
    let r = call(addr, "GET", "/app/account/delete", &cookie, "");
    assert_eq!(r.status, 302);
    assert_eq!(call(addr, "GET", "/app/api/me", &cookie, "").status, 401);
    let c = counters(addr);
    assert_eq!((n(&c, "logout"), n(&c, "account_delete")), (1, 1));
    // The user still exists (the fixed users never go away).
    let _ = login(addr, "bob", "bob-pass-1");
}

#[test]
fn robots_and_sitemap() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let r = call(addr, "GET", "/robots.txt", "", "");
    assert_eq!(r.status, 200);
    assert!(r.body.contains("Disallow: /app/admin"));
    assert!(r.body.contains("Sitemap: http://testbed/sitemap.xml"));
    let r = call(addr, "GET", "/sitemap.xml", "", "");
    assert_eq!(r.status, 200);
    assert!(
        r.header("content-type")
            .expect("ct")
            .starts_with("application/xml")
    );
    for p in auth::sitemap_paths() {
        assert!(
            r.body.contains(&format!("<loc>http://testbed{p}</loc>")),
            "{p}"
        );
    }
    assert!(!r.body.contains("/app/account"));
    assert!(!r.body.contains("/app/admin"));
    // Not application requests.
    assert_eq!(n(&counters(addr), "app_requests"), 0);
    // The public pages are public, the others are not.
    for p in auth::pages_with(Access::Public).filter(|p| p.method == "GET") {
        let status = call(addr, "GET", p.path, "", "").status;
        let want = if p.path == "/app/logout" { 302 } else { 200 };
        assert_eq!(status, want, "{}", p.path);
    }
    for p in auth::CATALOGUE
        .iter()
        .filter(|p| p.method == "GET" && p.access == Access::Authenticated)
    {
        let r = call(addr, "GET", p.path, "", "");
        match p.logged_out {
            LoggedOut::Redirect => assert_eq!(r.status, 302, "{}", p.path),
            LoggedOut::Unauthorized => assert_eq!(r.status, 401, "{}", p.path),
            LoggedOut::LoginPage => {
                assert_eq!(r.status, 200, "{}", p.path);
                assert!(r.body.contains("Please sign in"));
            }
            LoggedOut::NotApplicable => panic!("{}", p.path),
        }
    }
}

#[test]
fn a_hostile_request_is_answered_not_fatal() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let junk = "%".repeat(40_000) + "&=&=%zz";
    for (m, p) in [
        ("POST", "/app/login"),
        ("POST", "/app/profile"),
        ("POST", "/app/_expire"),
    ] {
        let r = call(addr, m, p, "Cookie: sid=%00; sid; =; ;;\r\n", &junk);
        assert!(
            r.status == 403 || r.status == 302 || r.status == 200,
            "{p} {}",
            r.status
        );
    }
    let r = call(
        addr,
        "GET",
        "/app/login?next=%0d%0aSet-Cookie:%20x=1",
        "",
        "",
    );
    assert_eq!(r.status, 200);
    assert!(r.body.contains("value=\"/app/account\""));
}

#[test]
fn parallel_requests_with_one_token_act_once() {
    const N: usize = 16;
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let sid = login(addr, "alice", "alice-pass-1");
    let cookie = format!("Cookie: {sid}\r\n");
    let token = call(addr, "GET", "/app/profile", &cookie, "").token();
    let barrier = Arc::new(Barrier::new(N));
    // Every thread must be started before the first join.
    #[allow(clippy::needless_collect)]
    let handles: Vec<_> = (0..N)
        .map(|_| {
            let (b, cookie, token) = (barrier.clone(), cookie.clone(), token.clone());
            std::thread::spawn(move || {
                b.wait();
                call(
                    addr,
                    "POST",
                    "/app/profile",
                    &cookie,
                    &format!("csrf_token={token}&display_name=x"),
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
        statuses.iter().filter(|s| **s == 303).count(),
        1,
        "{statuses:?}"
    );
    assert_eq!(statuses.iter().filter(|s| **s == 403).count(), N - 1);
    let c = counters(addr);
    assert_eq!(n(&c, "profile_update"), 1);
    assert_eq!(n(&c, "csrf_refused"), u64::try_from(N - 1).expect("fits"));
}

#[test]
fn parallel_logins_and_logouts_count_exactly() {
    const N: usize = 12;
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let barrier = Arc::new(Barrier::new(N));
    #[allow(clippy::needless_collect)] // every thread must start before the first join
    let handles: Vec<_> = (0..N)
        .map(|i| {
            let b = barrier.clone();
            std::thread::spawn(move || {
                let (user, pass) = if i % 2 == 0 {
                    ("alice", "alice-pass-1")
                } else {
                    ("bob", "bob-pass-1")
                };
                b.wait();
                let sid = login(addr, user, pass);
                let cookie = format!("Cookie: {sid}\r\n");
                assert_eq!(call(addr, "GET", "/app/logout", &cookie, "").status, 302);
                // Same token twice: the second logout is not counted.
                call(addr, "GET", "/app/logout", &cookie, "");
            })
        })
        .collect();
    for h in handles {
        h.join().expect("join");
    }
    let c = counters(addr);
    assert_eq!(n(&c, "login_ok"), u64::try_from(N).expect("fits"));
    assert_eq!(n(&c, "logout"), u64::try_from(N).expect("fits"));
    assert_eq!(n(&c, "csrf_refused"), 0);
    assert_eq!(state::with(|s| s.session_count()), 0);
}

#[test]
fn reset_restarts_the_token_sequences() {
    let _g = turn();
    let tb = Testbed::start().expect("start");
    let addr = tb.http_addr();
    let sid = login(addr, "alice", "alice-pass-1");
    assert_eq!(sid, "sid=sess-0001");
    assert_eq!(call(addr, "POST", "/app/_reset", "", "").status, 200);
    assert_eq!(call(addr, "GET", "/app/login", "", "").token(), "csrf-0001");
    assert_eq!(login(addr, "alice", "alice-pass-1"), "sid=sess-0001");
}
