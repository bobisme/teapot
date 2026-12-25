//! CLI tests of the CSRF refresh from history (bn-3nsj): per copy for
//! `--times N`, the same refresh for `requests send` and macro replays, the
//! source page's `Set-Cookie` for the same origin only, the dry run's list,
//! a refusal that fails closed, and a token-shaped constant left alone.
//!
//! Against the testbed's `/app/csrf/` forms (`csrf_refresh.rs`): a
//! single-use `csrf_token` bound to the cookie `csrf_bind`, a constant
//! `form_build` that looks like a token, and a steady form whose token never
//! changes. Requests the peer read are counted from this test's own testbed
//! recorder; units from the pass's `requests` ceiling. The world is
//! `replay_csrf`'s.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde_json::{Value, json};
use teapot_core::flow::FlowId;
use teapot_store::record::MessageKind;
use teapot_testbed::endpoints::app::csrf_refresh::{FORM_BUILD, STEADY_TOKEN};

use crate::replay_csrf::{FORM, World, exchange, value_of};
use teapot_test_support::sock::bounded_within;

const PAGE: &str = "GET /app/csrf/form";
const POST: &str = "POST /app/csrf/submit";

/// A post of the rotating form as recorded.
struct Recorded {
    /// The page's flow.
    page: u64,
    /// The accepted post's flow.
    post: u64,
    /// The post's body (its token is used up now).
    body: String,
    /// The post's `Cookie` header line.
    cookie: String,
}

/// Records the rotating form at `query` and the post built from it, with
/// the page's token and cookie (accepted, so the token is used up).
fn record_form(w: &World, query: &str) -> Recorded {
    record_form_with(w, query, "")
}

/// [`record_form`], the post's `Cookie` header carrying `more` after the
/// page's cookie (`"; sid=wide; sid=narrow"`).
fn record_form_with(w: &World, query: &str, more: &str) -> Recorded {
    let (page, status) = w.record("GET", &format!("/app/csrf/form{query}"), &[]);
    assert_eq!(status, 200);
    let html = w.body(page, MessageKind::Response);
    let token = value_of(&html, "csrf_token");
    assert_eq!(value_of(&html, "form_build"), FORM_BUILD);
    let body = format!("csrf_token={token}&form_build={FORM_BUILD}&note=hi");
    let cookie = format!(
        "Cookie: csrf_bind={}{more}",
        token.replacen("rtok-", "bind-", 1)
    );
    let (post, status) = w.record(
        "POST",
        "/app/csrf/submit",
        &["--header", &cookie, "--header", FORM, "--body", &body],
    );
    assert_eq!(status, 200, "the recorded post was accepted");
    Recorded {
        page,
        post,
        body,
        cookie,
    }
}

/// The `name`s of a `csrf` list (`refreshed`, `checks`).
fn names(list: &Value) -> Vec<String> {
    list.as_array()
        .into_iter()
        .flatten()
        .map(|e| e["name"].as_str().expect("name").to_owned())
        .collect()
}

/// The `Cookie` header a stored flow's request carried.
fn cookie_of(w: &World, id: u64) -> String {
    let flow = w.reader().get(FlowId(id)).expect("read").expect("flow");
    String::from_utf8_lossy(flow.request.headers.get(b"cookie").expect("a cookie")).into_owned()
}

/// The tags of a stored flow.
fn tags_of(w: &World, id: u64) -> Vec<String> {
    let flow = w.reader().get(FlowId(id)).expect("read").expect("flow");
    flow.annotations.tags.into_iter().collect()
}

/// What the testbed peer read: for each form post, in order, its `Cookie`
/// pairs with a value under 64 bytes (`small`), and the count of all
/// (`pairs`).
fn peer_posts(w: &World) -> Vec<Value> {
    let at = w.addr();
    let answer = exchange(
        at,
        &format!("GET /app/csrf/seen HTTP/1.1\r\nHost: {at}\r\nConnection: close\r\n\r\n"),
    );
    let body = answer.split_once("\r\n\r\n").expect("a body").1;
    let value: Value = serde_json::from_str(body).expect("json");
    value["posts"].as_array().expect("posts").clone()
}

/// The `small` pairs of a peer post.
fn small(post: &Value) -> Vec<String> {
    post["small"]
        .as_array()
        .expect("small")
        .iter()
        .map(|p| p.as_str().expect("a pair").to_owned())
        .collect()
}

fn replay(w: &World, id: u64, extra: &[&str]) -> (i32, Value) {
    let id = id.to_string();
    let mut args = vec!["flows", "replay", id.as_str(), "--session", "none"];
    args.extend_from_slice(extra);
    w.json(&args)
}

/// Acceptance: `--times N` fetches the page again before each copy whose
/// token the copy before it used up, so every copy goes with a fresh token
/// and the page's fresh cookie. The copies and the GETs are debited from
/// the same ceiling: with exactly enough for them, nothing is left after.
#[test]
fn times_refreshes_before_each_copy_and_spends_what_it_sent() {
    // Recording takes two units; three copies and a GET before each, six.
    let w = World::with_ceiling(8);
    let r = record_form(&w, "");
    let (pages, posts) = (w.seen(PAGE), w.seen(POST));
    let (exit, value) = replay(&w, r.post, &["--times", "3"]);
    assert_eq!(exit, 0, "{value:#}");
    let flow = &value["flow"];
    let flows = flow["flows"].as_array().expect("flows");
    assert_eq!(flows.len(), 3, "{value:#}");
    for f in flows {
        assert_eq!(f["status"], 200, "every copy was accepted: {value:#}");
    }
    assert_eq!(w.seen(PAGE) - pages, 3, "one GET before each copy");
    assert_eq!(w.seen(POST) - posts, 3);
    let csrf = &flow["csrf"];
    assert_eq!(csrf["fetches"], 3, "{value:#}");
    assert_eq!(csrf["copies"], 3, "{value:#}");
    assert_eq!(names(&csrf["refreshed"]), ["csrf_token"], "{value:#}");
    assert_eq!(csrf["cookies"], json!(["csrf_bind"]), "{value:#}");
    assert_eq!(csrf["source_flow"], r.page, "{value:#}");
    let mut tokens = BTreeSet::new();
    for f in flows {
        let id = f["id"].as_u64().expect("a flow");
        let sent = w.body(id, MessageKind::Request);
        assert!(sent.contains(&format!("form_build={FORM_BUILD}")), "{sent}");
        tokens.insert(sent);
        let cookie = cookie_of(&w, id);
        assert!(cookie.starts_with("csrf_bind=bind-"), "{cookie}");
        assert!(
            !cookie.contains("stray") && !cookie.contains("other_path"),
            "{cookie}"
        );
        assert!(
            tags_of(&w, id).iter().any(|t| t == "csrf:form:csrf_token"),
            "{:?}",
            tags_of(&w, id)
        );
    }
    assert_eq!(tokens.len(), 3, "each copy its own token");
    let text = flow["text"].as_str().expect("text");
    assert!(
        text.contains("csrf  refreshed csrf_token (form) from http://")
            && text.contains("; 3 GETs for 3 copies; took cookie csrf_bind from its Set-Cookie"),
        "{text}"
    );
    // Eight units, eight requests: nothing is left for another.
    let (exit, value) = replay(&w, r.post, &["--no-refresh"]);
    assert_eq!(exit, 4, "the ceiling is spent: {value:#}");
    assert_eq!(w.seen(POST) - posts, 3);
}

/// A token the fetched page holds unchanged was not used up: the page is
/// fetched before the first copy only, every copy carries the same token,
/// and the units held for the GETs that were not needed go back.
#[test]
fn a_token_that_does_not_change_is_fetched_once() {
    // Recording takes two; the call holds six (three copies, a GET before
    // each) and spends four.
    let w = World::with_ceiling(8);
    let (page, status) = w.record("GET", "/app/csrf/steady", &[]);
    assert_eq!(status, 200);
    let body = format!("csrf_token={STEADY_TOKEN}&note=hi");
    let (post, status) = w.record(
        "POST",
        "/app/csrf/steady",
        &["--header", FORM, "--body", &body],
    );
    assert_eq!(status, 200);
    let (pages, posts) = (
        w.seen("GET /app/csrf/steady"),
        w.seen("POST /app/csrf/steady"),
    );
    let (exit, value) = replay(&w, post, &["--times", "3"]);
    assert_eq!(exit, 0, "{value:#}");
    let flow = &value["flow"];
    let flows = flow["flows"].as_array().expect("flows");
    assert_eq!(flows.len(), 3, "{value:#}");
    assert!(flows.iter().all(|f| f["status"] == 200), "{value:#}");
    assert_eq!(w.seen("GET /app/csrf/steady") - pages, 1, "fetched once");
    assert_eq!(w.seen("POST /app/csrf/steady") - posts, 3);
    let csrf = &flow["csrf"];
    assert_eq!(csrf["fetches"], 1, "{value:#}");
    assert_eq!(csrf["refreshed"], json!([]), "{value:#}");
    assert_eq!(csrf["source_flow"], page, "{value:#}");
    let text = flow["text"].as_str().expect("text");
    assert!(text.contains("csrf  checked from http://"), "{text}");
    assert!(text.contains("no token had changed"), "{text}");
    // Two units came back: two more sends go, a third does not.
    for _ in 0..2 {
        let (exit, value) = replay(&w, post, &["--no-refresh"]);
        assert_eq!(exit, 0, "{value:#}");
    }
    let (exit, value) = replay(&w, post, &["--no-refresh"]);
    assert_eq!(exit, 4, "the ceiling is spent: {value:#}");
}

/// Acceptance: the form's `form_build` has the shape of a token and the
/// recorded page held it, so the refresh looks at it; the page fetched
/// again holds the same value, so it is a control and is not replaced.
/// The post checks it, and is accepted.
#[test]
fn a_token_shaped_constant_is_not_replaced() {
    let w = World::new();
    let r = record_form(&w, "");
    let (exit, value) = replay(&w, r.post, &[]);
    assert_eq!(exit, 0, "{value:#}");
    let flow = &value["flow"];
    assert_eq!(flow["status"], 200, "{value:#}");
    assert_eq!(
        names(&flow["csrf"]["refreshed"]),
        ["csrf_token"],
        "{value:#}"
    );
    let id = flow["id"].as_u64().expect("a flow");
    let sent = w.body(id, MessageKind::Request);
    assert!(
        sent.contains(&format!("&form_build={FORM_BUILD}&")),
        "{sent}"
    );
    assert!(
        !tags_of(&w, id).iter().any(|t| t.contains("form_build")),
        "{:?}",
        tags_of(&w, id)
    );
}

/// Acceptance: the page's `Set-Cookie` goes into the replay for its own
/// origin. The page also sets a cookie for another domain and one for
/// another path, which a cookie jar would not send to the post: neither is
/// taken. (Another scheme, host or port: `history_refresh`'s unit tests;
/// the page is fetched only from the request's own origin.)
#[test]
fn only_the_cookies_a_jar_sends_to_the_replay_are_taken() {
    let w = World::new();
    let r = record_form(&w, "");
    let (exit, value) = replay(&w, r.post, &[]);
    assert_eq!(exit, 0, "{value:#}");
    let flow = &value["flow"];
    assert_eq!(
        flow["status"], 200,
        "the bound cookie came with the token: {value:#}"
    );
    assert_eq!(flow["csrf"]["cookies"], json!(["csrf_bind"]), "{value:#}");
    let cookie = cookie_of(&w, flow["id"].as_u64().expect("a flow"));
    assert_ne!(cookie, r.cookie["Cookie: ".len()..], "a new value");
    assert!(
        !cookie.contains("stray") && !cookie.contains("other_path"),
        "{cookie}"
    );
    assert!(
        !value.to_string().contains("bind-0"),
        "never a value: {value}"
    );
    // Without the refresh the stale token and cookie are refused.
    let (exit, value) = replay(&w, r.post, &["--no-refresh"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["flow"]["status"], 403, "{value:#}");
}

/// Review th-2t4wv0: the page sets 180 small cookies beside its token; the
/// post reaches the peer with the operator's `sid` and the page's cookies.
#[test]
fn page_cookies_never_displace_the_operators_cookie() {
    let w = World::new();
    let r = record_form(&w, "?cookies=many");
    let before = peer_posts(&w).len();
    let (exit, value) = replay(&w, r.post, &["--set", "cookie:sid=operator"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["flow"]["status"], 200, "{value:#}");
    let posts = peer_posts(&w);
    assert_eq!(posts.len(), before + 1);
    let pairs = small(&posts[before]);
    assert_eq!(pairs.iter().filter(|p| p.starts_with("sid=")).count(), 1);
    assert!(pairs.contains(&"sid=operator".to_owned()), "{pairs:?}");
    assert!(
        pairs.iter().any(|p| p.starts_with("csrf_bind=bind-")),
        "{pairs:?}"
    );
    assert!(
        posts[before]["pairs"].as_u64().expect("pairs") > 170,
        "{:#}",
        posts[before]
    );
}

/// A peer of this test's own for the cookie cap: the testbed reads request
/// heads up to 64 KiB, and the cap is 256 KiB. `GET /app/form` gives the
/// next single-use `csrf_token` (`rtok-NNNN`) and sets twenty 3000-byte
/// cookies for `/app`, new names each time; `POST /app/submit` takes the
/// newest token once. It reads heads up to 1 MiB, answers each request on
/// its own connection, and keeps the `Cookie` header of every post.
struct CapPeer {
    addr: std::net::SocketAddr,
    posts: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl CapPeer {
    fn start() -> Self {
        use std::io::{Read as _, Write as _};
        use std::sync::{Arc, Mutex};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let posts = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&posts);
        std::thread::spawn(move || {
            let mut issued = 0_u64;
            for stream in listener.incoming() {
                let Ok(stream) = stream else { break };
                let mut stream = bounded_within(stream, std::time::Duration::from_secs(30));
                let mut buf = Vec::new();
                let mut chunk = vec![0_u8; 65536];
                let end = loop {
                    if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break at + 4;
                    }
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break 0,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                    if buf.len() > 1 << 20 {
                        break 0;
                    }
                };
                if end == 0 {
                    continue;
                }
                let head = String::from_utf8_lossy(&buf[..end]).into_owned();
                let header = |name: &str| {
                    head.lines()
                        .find_map(|l| {
                            l.split_once(':')
                                .filter(|(n, _)| n.eq_ignore_ascii_case(name))
                                .map(|(_, v)| v.trim().to_owned())
                        })
                        .unwrap_or_default()
                };
                let length: usize = header("content-length").parse().unwrap_or(0);
                let mut body = buf[end..].to_vec();
                while body.len() < length {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => body.extend_from_slice(&chunk[..n]),
                    }
                }
                let (status, mut extra, text) = if head.starts_with("GET /app/form ") {
                    issued += 1;
                    let value = "b".repeat(3000);
                    let mut cookies = String::new();
                    for i in 0..20 {
                        let _ = write!(
                            cookies,
                            "Set-Cookie: big{issued:04}x{i:02}={value}; Path=/app\r\n"
                        );
                    }
                    let html = format!(
                        "<!doctype html><form method=post action=/app/submit><input type=hidden name=csrf_token value=rtok-{issued:04}></form>"
                    );
                    (200, cookies, html)
                } else if head.starts_with("POST /app/submit ") {
                    kept.lock().expect("posts").push(header("cookie"));
                    let want = format!("csrf_token=rtok-{issued:04}");
                    if String::from_utf8_lossy(&body).contains(&want) {
                        issued += 1;
                        (200, String::new(), "ok".to_owned())
                    } else {
                        (403, String::new(), "stale".to_owned())
                    }
                } else {
                    (404, String::new(), String::new())
                };
                extra.push_str("Content-Type: text/html\r\nConnection: close\r\n");
                let answer = format!(
                    "HTTP/1.1 {status} X\r\n{extra}Content-Length: {}\r\n\r\n{text}",
                    text.len()
                );
                let _ = stream.write_all(answer.as_bytes());
            }
        });
        Self { addr, posts }
    }

    fn posts(&self) -> Vec<String> {
        self.posts.lock().expect("posts").clone()
    }
}

/// Reviews th-2ya5kk and th-2t4wv0: five refreshes that each set twenty
/// 3000-byte cookies for `/app`, into one jar kept across the copies. Every
/// copy reaches the peer with the request's `pre` and the operator's `sid`
/// (last: `/` is the shorter path) and every big cookie so far; the copy
/// whose header would pass the cap is refused, never sent cut.
#[test]
fn a_cookie_header_over_the_cap_is_refused_never_cut() {
    let peer = CapPeer::start();
    let w = World::with_ports(1000, &[peer.addr.port()]);
    let url = |path: &str| format!("http://{}{path}", peer.addr);
    let send = |args: &[&str]| {
        let mut all = vec!["requests", "send"];
        all.extend_from_slice(args);
        all.extend_from_slice(&["--session", "none", "--no-refresh"]);
        let (exit, value) = w.json(&all);
        assert_eq!(exit, 0, "{value:#}");
        value["sent"]["flow"].as_u64().expect("a flow")
    };
    send(&["GET", &url("/app/form")]);
    let post = send(&[
        "POST",
        &url("/app/submit"),
        "--header",
        FORM,
        "--header",
        "Cookie: pre=1",
        "--body",
        "csrf_token=rtok-0001&note=hi",
    ]);
    assert_eq!(peer.posts().len(), 1);
    let (exit, value) = replay(&w, post, &["--set", "cookie:sid=operator", "--times", "5"]);
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(value["error"]["reason"], "csrf-not-refreshed", "{value:#}");
    let message = value["error"]["message"].as_str().expect("message");
    assert!(message.contains("over the 262144-byte cap"), "{message}");
    assert!(message.contains("copy 5 of 5 was not sent"), "{message}");
    let posts = peer.posts();
    assert_eq!(posts.len(), 5, "the recorded post and four copies");
    for (n, cookie) in posts.iter().skip(1).enumerate() {
        assert!(cookie.len() <= 262_144, "copy {}: {}", n + 1, cookie.len());
        let pairs: Vec<&str> = cookie.split("; ").collect();
        let (big, own) = pairs.split_at(pairs.len() - 2);
        assert_eq!(own, ["pre=1", "sid=operator"], "copy {}", n + 1);
        assert_eq!(big.len(), 20 * (n + 1), "copy {}", n + 1);
        assert!(big.iter().all(|p| p.starts_with("big")), "copy {}", n + 1);
    }
}

/// Review th-318iew: a request carrying one name twice, or a `__Host-`
/// cookie over http, keeps those pairs as written when the page sets an
/// unrelated cookie, and is sent. The page's `csrf_bind` (`Path=/app/csrf`)
/// leads, the recorded one (taken as `Path=/`) stays after it with the
/// pairs, and the page's `auxiliary` (`Path=/`, made last) ends it.
#[test]
fn the_requests_own_pairs_reach_the_peer_as_written() {
    let w = World::new();
    for (more, kept) in [
        (
            "; sid=wide; sid=narrow",
            ["sid=wide", "sid=narrow"].as_slice(),
        ),
        ("; __Host-h=1", &["__Host-h=1"]),
    ] {
        let r = record_form_with(&w, "?cookies=aux", more);
        let before = peer_posts(&w).len();
        let (exit, value) = replay(&w, r.post, &[]);
        assert_eq!(exit, 0, "{more}: {value:#}");
        assert_eq!(value["flow"]["status"], 200, "{more}: {value:#}");
        let posts = peer_posts(&w);
        assert_eq!(posts.len(), before + 1, "{more}");
        let pairs = small(&posts[before]);
        let recorded = r.cookie["Cookie: ".len()..]
            .split(';')
            .next()
            .expect("bind");
        assert!(pairs[0].starts_with("csrf_bind=bind-"), "{pairs:?}");
        assert_ne!(pairs[0], recorded);
        assert_eq!(pairs[1], recorded, "{more}: {pairs:?}");
        assert_eq!(&pairs[2..pairs.len() - 1], kept, "{more}: {pairs:?}");
        assert_eq!(pairs.last().map(String::as_str), Some("auxiliary=x"));
    }
}

/// The `sid` pairs of a peer post, in order.
fn sids(post: &Value) -> Vec<String> {
    small(post)
        .into_iter()
        .filter(|p| p.starts_with("sid="))
        .collect()
}

/// Replays the form post recorded with `; sid=wide` after its cookie, the
/// page answering `?cookies={mode}`, with `extra`; the `sid` pairs of each
/// post the peer read, the result's cookie names, and the result.
fn replay_with_sid(mode: &str, extra: &[&str]) -> (Vec<Vec<String>>, Value, Value) {
    replay_with_cookies(mode, "; sid=wide", extra)
}

/// [`replay_with_sid`], the recorded post carrying `carried` after its
/// cookie.
fn replay_with_cookies(
    mode: &str,
    carried: &str,
    extra: &[&str],
) -> (Vec<Vec<String>>, Value, Value) {
    let w = World::new();
    let r = record_form_with(&w, &format!("?cookies={mode}"), carried);
    let before = peer_posts(&w).len();
    let (exit, value) = replay(&w, r.post, extra);
    assert_eq!(exit, 0, "{mode}: {value:#}");
    let flows = value["flow"]["flows"]
        .as_array()
        .map_or_else(|| vec![value["flow"].clone()], Clone::clone);
    for f in &flows {
        assert_eq!(f["status"], 200, "{mode}: every copy accepted: {value:#}");
    }
    let posts = peer_posts(&w);
    assert_eq!(posts.len(), before + flows.len(), "{mode}: every copy sent");
    let seen = posts.iter().skip(before).map(sids).collect();
    (seen, value["flow"]["csrf"]["cookies"].clone(), value)
}

/// Review th-6mtn8j A: the request carries `sid=wide` (taken as host-only,
/// `Path=/`) and the page sets `sid=narrow; Path=/app`: another cookie. The
/// post carries both, the longer path first.
#[test]
fn a_page_cookie_on_another_path_goes_beside_the_requests() {
    let (seen, cookies, value) = replay_with_sid("narrow", &[]);
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].len(), 2, "{seen:?}");
    assert!(seen[0][0].starts_with("sid=narrow-"), "{seen:?}");
    assert_eq!(seen[0][1], "sid=wide", "{seen:?}");
    assert_eq!(cookies, json!(["csrf_bind", "sid"]), "{value:#}");
}

/// Review th-6mtn8j B: the page deletes `sid` on `Path=/app`, a cookie the
/// request does not carry: its `sid=wide` stays.
#[test]
fn a_deletion_on_another_path_leaves_the_requests_cookie() {
    let (seen, cookies, value) = replay_with_sid("narrow-gone", &[]);
    assert_eq!(seen, [["sid=wide"]], "{value:#}");
    assert_eq!(cookies, json!(["csrf_bind"]), "{value:#}");
}

/// Review th-6mtn8j C: with `--times 2` both copies are sent, each with
/// both `sid`s, from one jar kept across them: a page that sets `sid` on
/// `/app` only, and one that sets it on `/` and `/app` each time.
#[test]
fn every_copy_carries_both_paths() {
    let (seen, _, value) = replay_with_sid("narrow", &["--times", "2"]);
    assert_eq!(seen.len(), 2, "{value:#}");
    for copy in &seen {
        assert_eq!(copy.len(), 2, "{seen:?}");
        assert!(copy[0].starts_with("sid=narrow-"), "{seen:?}");
        assert_eq!(copy[1], "sid=wide", "{seen:?}");
    }
    assert_ne!(seen[0][0], seen[1][0], "each copy its page's: {seen:?}");
    let (seen, _, value) = replay_with_sid("both", &["--times", "2"]);
    assert_eq!(seen.len(), 2, "{value:#}");
    for copy in &seen {
        assert_eq!(copy.len(), 2, "{seen:?}");
        assert!(copy[0].starts_with("sid=narrow-"), "{seen:?}");
        assert!(copy[1].starts_with("sid=wide-"), "{seen:?}");
    }
    assert_ne!(seen[0], seen[1], "each copy its page's: {seen:?}");
}

/// The page sets or deletes `sid` on `Path=/`, host-only: the recorded
/// cookie's identity. A set replaces it, a deletion removes it.
#[test]
fn the_recorded_identity_is_replaced_or_removed() {
    let (seen, cookies, value) = replay_with_sid("sid", &[]);
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].len(), 1, "{seen:?}");
    assert!(seen[0][0].starts_with("sid=page-"), "{seen:?}");
    assert_eq!(cookies, json!(["csrf_bind", "sid"]), "{value:#}");
    let (seen, cookies, value) = replay_with_sid("sid-gone", &[]);
    assert_eq!(seen, [Vec::<String>::new()], "{value:#}");
    assert_eq!(cookies, json!(["csrf_bind", "sid"]), "{value:#}");
}

/// Review th-kxvyw9: the request carries `sid` twice and the page answers
/// `?cookies={mode}`, a `sid` on `/admin`, a path the post to
/// `/app/csrf/submit` is not on. That cookie never reaches the post, so the
/// copy is sent with the fresh token and both `sid` pairs as written.
fn out_of_scope_sid_keeps_both(mode: &str) {
    let (seen, cookies, value) = replay_with_cookies(mode, "; sid=wide; sid=narrow", &[]);
    assert_eq!(seen, [["sid=wide", "sid=narrow"]], "{mode}: {value:#}");
    assert_eq!(cookies, json!(["csrf_bind"]), "{mode}: {value:#}");
    assert_eq!(
        names(&value["flow"]["csrf"]["refreshed"]),
        ["csrf_token"],
        "{mode}: {value:#}"
    );
}

/// [`out_of_scope_sid_keeps_both`]: `Set-Cookie: sid=admin-NNNN; Path=/admin`.
#[test]
fn a_page_set_out_of_the_posts_scope_does_not_refuse_a_name_carried_twice() {
    out_of_scope_sid_keeps_both("admin");
}

/// [`out_of_scope_sid_keeps_both`]: `Set-Cookie: sid=; Max-Age=0; Path=/admin`.
#[test]
fn a_page_deletion_out_of_the_posts_scope_does_not_refuse_a_name_carried_twice() {
    out_of_scope_sid_keeps_both("admin-gone");
}

/// Review th-318iew: the page sets a name the request carries twice. Which
/// pair is the page's cookie is not known, so the copy is refused and the
/// peer reads no post.
#[test]
fn a_page_cookie_for_a_name_carried_twice_is_refused() {
    let w = World::new();
    let r = record_form_with(&w, "?cookies=sid", "; sid=wide; sid=narrow");
    let before = peer_posts(&w).len();
    let (exit, value) = replay(&w, r.post, &[]);
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(value["error"]["reason"], "csrf-not-refreshed", "{value:#}");
    let message = value["error"]["message"].as_str().expect("message");
    assert!(
        message.contains("the page sets the cookie sid, which the request carries 2 times"),
        "{message}"
    );
    assert_eq!(peer_posts(&w).len(), before, "no post sent");
}

/// A refresh GET that scope refuses fails closed: no copy is sent with the
/// stale token, and the error is the refusal's.
#[test]
fn a_refused_refresh_sends_no_copy() {
    let w = World::new();
    let r = record_form(&w, "");
    for args in [
        ["scope", "remove", "127.0.0.1"].as_slice(),
        &["scope", "add", "127.0.0.1", "--path", "/app/csrf/submit"],
    ] {
        let (exit, value) = w.json(args);
        assert_eq!(exit, 0, "{value:#}");
    }
    let (pages, posts) = (w.seen(PAGE), w.seen(POST));
    for extra in [[].as_slice(), &["--times", "3"]] {
        let (exit, value) = replay(&w, r.post, extra);
        assert_eq!(exit, 4, "{value:#}");
        assert_eq!(value["error"]["reason"], "out-of-scope", "{value:#}");
        let message = value["error"]["message"].as_str().expect("message");
        assert!(message.contains("CSRF source page"), "{message}");
        assert!(message.contains("as its token would be stale"), "{message}");
    }
    assert_eq!(w.seen(PAGE), pages, "nothing fetched");
    assert_eq!(w.seen(POST), posts, "no copy sent");
}

/// Review th-rs2cdl: a later copy whose page gives no usable token is not
/// sent, nor any after it; the copy before it was. Each way the page can
/// fail, past `?limit=` (`csrf_refresh::PAST_LIMIT`): an error status, a
/// 200 form without the token, with it empty, with it twice (unpairable),
/// as `text/plain`, a body that does not decode, a body cut short.
#[test]
fn a_copy_whose_page_gives_no_token_is_not_sent() {
    let w = World::new();
    let cases = [
        ("429", "answered 429"),
        ("missing", "with no usable value for csrf_token (form)"),
        ("empty", "with no usable value for csrf_token (form)"),
        (
            "twice",
            "holding csrf_token (form) a different number of times",
        ),
        ("text", "not an HTML or JSON page"),
        ("undecodable", "does not decode from its Content-Encoding"),
        ("cut", "gave no complete answer"),
    ];
    // Each case takes four tokens: the recorded page and its post, then the
    // first refresh and the first copy. The second refresh is past the limit.
    for (n, (mode, want)) in (0_u64..).zip(cases) {
        let r = record_form(&w, &format!("?limit={}&then={mode}", 4 * n + 4));
        let (pages, posts) = (w.seen(PAGE), w.seen(POST));
        let (exit, value) = replay(&w, r.post, &["--times", "3"]);
        assert_eq!(exit, 4, "{mode}: {value:#}");
        assert_eq!(
            value["error"]["reason"], "csrf-not-refreshed",
            "{mode}: {value:#}"
        );
        let message = value["error"]["message"].as_str().expect("message");
        assert!(message.contains("CSRF source page"), "{mode}: {message}");
        assert!(message.contains(want), "{mode}: {message}");
        assert!(
            message.contains("copy 2 of 3 was not sent, nor any after it"),
            "{mode}: {message}"
        );
        assert!(!message.contains("rtok-"), "never a value: {message}");
        assert_eq!(w.seen(PAGE) - pages, 2, "{mode}");
        assert_eq!(w.seen(POST) - posts, 1, "{mode}: only the first copy");
        let fix = value["error"]["fix"].as_str().expect("fix");
        assert!(fix.contains("--no-refresh"), "{mode}: {fix}");
    }
}

/// The first copy fails closed the same way: a page that answers without
/// the token sends no copy at all.
#[test]
fn a_first_copy_whose_page_gives_no_token_is_not_sent() {
    let w = World::new();
    // The recorded page and its post take two tokens: the refresh is past.
    let r = record_form(&w, "?limit=2&then=missing");
    let (pages, posts) = (w.seen(PAGE), w.seen(POST));
    let (exit, value) = replay(&w, r.post, &[]);
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(value["error"]["reason"], "csrf-not-refreshed", "{value:#}");
    let message = value["error"]["message"].as_str().expect("message");
    assert!(
        message.contains("with no usable value for csrf_token (form)"),
        "{message}"
    );
    assert_eq!(w.seen(PAGE) - pages, 1);
    assert_eq!(w.seen(POST), posts, "no copy sent");
}

/// Acceptance: a dry run lists the GET it would send (method, origin and
/// the history flow) and the fields it would look at, counts the GETs in
/// the units, and sends nothing; `requests send --dry-run` too.
#[test]
fn dry_run_lists_the_refresh_and_sends_nothing() {
    let w = World::new();
    let r = record_form(&w, "");
    let (pages, posts) = (w.seen(PAGE), w.seen(POST));
    let (exit, value) = replay(&w, r.post, &["--times", "3", "--dry-run"]);
    assert_eq!(exit, 0, "{value:#}");
    let flow = &value["flow"];
    let csrf = &flow["csrf"];
    assert_eq!(csrf["note"], "would-refresh", "{value:#}");
    assert_eq!(csrf["source_method"], "GET", "{value:#}");
    assert_eq!(csrf["source_flow"], r.page, "{value:#}");
    assert_eq!(
        names(&csrf["checks"]),
        ["csrf_token", "form_build"],
        "{value:#}"
    );
    assert_eq!(
        flow["plan"]["units_needed"], 6,
        "three copies, a GET before each"
    );
    let text = flow["text"].as_str().expect("text");
    assert!(
        text.contains(&format!(
            "csrf  would refresh tokens from http://{} (flow {}): GET first, looking at csrf_token (form), form_build (form), and again before each copy after one that used a token up (at most 3 GETs); nothing was sent",
            w.addr(),
            r.page
        )),
        "{text}"
    );
    let url = w.url("/app/csrf/submit");
    let (exit, value) = w.json(&[
        "requests",
        "send",
        "POST",
        &url,
        "--session",
        "none",
        "--header",
        &r.cookie,
        "--header",
        FORM,
        "--body",
        &r.body,
        "--dry-run",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let csrf = &value["sent"]["csrf"];
    assert_eq!(csrf["note"], "would-refresh", "{value:#}");
    assert_eq!(
        names(&csrf["checks"]),
        ["csrf_token", "form_build"],
        "{value:#}"
    );
    let text = value["sent"]["session_text"].as_str().expect("text");
    assert!(
        text.contains("csrf  would refresh tokens from http://"),
        "{text}"
    );
    assert_eq!(w.seen(PAGE), pages, "a dry run sends nothing");
    assert_eq!(w.seen(POST), posts);
}

/// Acceptance: `requests send` uses the same refresh. The body and cookie
/// of a post whose token is used up are sent again: the page is fetched,
/// the token and the cookie are fresh, and the post is accepted.
#[test]
fn requests_send_refreshes_from_history() {
    let w = World::new();
    let r = record_form(&w, "");
    let url = w.url("/app/csrf/submit");
    let post = |extra: &[&str]| {
        let mut args = vec![
            "requests",
            "send",
            "POST",
            &url,
            "--session",
            "none",
            "--header",
            &r.cookie,
            "--header",
            FORM,
            "--body",
            &r.body,
        ];
        args.extend_from_slice(extra);
        w.json(&args)
    };
    let pages = w.seen(PAGE);
    let (exit, value) = post(&[]);
    assert_eq!(exit, 0, "{value:#}");
    let sent = &value["sent"];
    assert_eq!(sent["status"], 200, "{value:#}");
    assert_eq!(
        names(&sent["csrf"]["refreshed"]),
        ["csrf_token"],
        "{value:#}"
    );
    assert_eq!(sent["csrf"]["cookies"], json!(["csrf_bind"]), "{value:#}");
    assert_eq!(sent["csrf"]["source_flow"], r.page, "{value:#}");
    assert_eq!(w.seen(PAGE) - pages, 1);
    let fetched = sent["csrf"]["fetched"].as_u64().expect("the page's flow");
    assert!(tags_of(&w, fetched).iter().any(|t| t == "csrf-source"));
    // As given, the used-up token is refused.
    let (exit, value) = post(&["--no-refresh"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["sent"]["status"], 403, "{value:#}");
    assert!(value["sent"]["csrf"].is_null(), "{value:#}");
    assert_eq!(w.seen(PAGE) - pages, 1, "--no-refresh fetches nothing");
}

/// Acceptance: a macro replay with no named session uses the same refresh,
/// inside its job: the step's literal token is used up, the page is
/// fetched again, and the step is accepted. (A macro holds no cookie value
/// and no value under a credential name, so this is the loose form.)
#[test]
fn a_macro_replay_refreshes_from_history() {
    let w = World::new();
    let (page, status) = w.record("GET", "/app/csrf/loose", &[]);
    assert_eq!(status, 200);
    let html = w.body(page, MessageKind::Response);
    let body = format!(
        "serial={}&form_build={FORM_BUILD}&note=hi",
        value_of(&html, "serial")
    );
    let (_, status) = w.record(
        "POST",
        "/app/csrf/loose",
        &["--header", FORM, "--body", &body],
    );
    assert_eq!(status, 200, "the token is used up now");
    let dir = w.project().join(".teapot/macros");
    std::fs::create_dir_all(&dir).expect("macros dir");
    let text = format!(
        "format = 1\n\n[[steps]]\nstate_changing = true\n\n[steps.request]\nmethod = \"POST\"\nurl = \"{}\"\nheaders = [\n    [\"Content-Type\", \"application/x-www-form-urlencoded\"],\n]\nbody = {{ text = \"{body}\" }}\n",
        w.url("/app/csrf/loose"),
    );
    std::fs::write(dir.join("post.toml"), text).expect("macro");
    let pages = w.seen("GET /app/csrf/loose");
    let replay = |extra: &[&str]| {
        let mut args = vec![
            "flows",
            "replay",
            "--macro",
            "post",
            "--step",
            "1",
            "--session",
            "none",
            "--yes",
        ];
        args.extend_from_slice(extra);
        w.json(&args)
    };
    let (exit, value) = replay(&[]);
    assert_eq!(exit, 0, "{value:#}");
    let flow = &value["flow"];
    assert_eq!(flow["macro_replay"]["replayed"]["status"], 200, "{value:#}");
    assert_eq!(names(&flow["csrf"]["refreshed"]), ["serial"], "{value:#}");
    assert_eq!(
        flow["csrf"]["refreshed"][0]["recognised"], "changed",
        "{value:#}"
    );
    assert_eq!(w.seen("GET /app/csrf/loose") - pages, 1);
    let fetched = flow["csrf"]["fetched"].as_u64().expect("the page's flow");
    assert!(tags_of(&w, fetched).iter().any(|t| t == "csrf-source"));
    let text = flow["text"].as_str().expect("text");
    assert!(text.contains("csrf  refreshed serial (form)"), "{text}");
    // As rendered, the used-up token is refused, and nothing is fetched.
    let (exit, value) = replay(&["--no-refresh"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(
        value["flow"]["macro_replay"]["replayed"]["status"], 403,
        "{value:#}"
    );
    assert_eq!(w.seen("GET /app/csrf/loose") - pages, 1);
}

/// A peer whose page `GET /slow` never ends: its head and a first tag come,
/// and the connection stays until the test is over. It answers any other
/// request with `ok`, and counts the posts.
#[allow(
    clippy::collection_is_never_read,
    reason = "it holds the open pages' connections"
)]
fn slow_peer() -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    use std::io::{Read as _, Write as _};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let posts = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&posts);
    std::thread::spawn(move || {
        let mut open = Vec::new();
        for stream in listener.incoming() {
            let Ok(stream) = stream else { break };
            let mut stream = bounded_within(stream, std::time::Duration::from_secs(30));
            let mut buf = Vec::new();
            let mut chunk = [0_u8; 4096];
            // Every post of the test ends in `&note=hi`.
            while !(buf.ends_with(b"note=hi")
                || buf.starts_with(b"GET ") && buf.ends_with(b"\r\n\r\n"))
            {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            if buf.starts_with(b"GET /slow ") {
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5000\r\n\r\n<html>",
                );
                open.push(stream);
                continue;
            }
            counted.fetch_add(usize::from(buf.starts_with(b"POST ")), Ordering::SeqCst);
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok",
            );
        }
    });
    (addr, posts)
}

/// bn-31z5n: while a page of the origin has not ended, it may hold the
/// request's token. Each command that would refresh from history sends the
/// request as recorded and says so; `--no-refresh` looks at no page.
#[test]
fn a_page_that_has_not_ended_is_said_and_the_request_still_goes() {
    use std::io::Write as _;
    use std::sync::atomic::Ordering;
    const BODY: &str = "serial=Zk3v9QpX7rT2mW8sLb4N&note=hi";
    let (peer, posts) = slow_peer();
    let w = World::with_ports(1000, &[peer.port()]);
    let url = format!("http://{peer}/submit");
    let send = |extra: &[&str]| {
        let mut args = vec!["requests", "send", "POST", &url, "--session", "none"];
        args.extend_from_slice(&["--header", FORM, "--body", BODY]);
        args.extend_from_slice(extra);
        let (exit, value) = w.json(&args);
        assert_eq!(exit, 0, "{value:#}");
        value
    };
    let said = |value: &Value| value.to_string().contains("had not ended");
    let first = send(&[]);
    assert!(!said(&first), "no page is open: {first:#}");
    let post = first["sent"]["flow"].as_u64().expect("a flow");

    let (_, status) = w.json(&["proxy", "status"]);
    let proxy = status["proxy"]["engine"]["listener"]
        .as_str()
        .expect("a listener");
    let mut client = std::net::TcpStream::connect(proxy).expect("the proxy");
    write!(
        client,
        "GET http://{peer}/slow HTTP/1.1\r\nHost: {peer}\r\n\r\n"
    )
    .expect("a request");
    // A hang guard, not a performance bound.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let (_, open) = w.json(&["flows", "list", "state:live status:200"]);
        if open["flows"].as_array().is_some_and(|f| f.len() == 1) {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "{open:#}");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    let dir = w.project().join(".teapot/macros");
    std::fs::create_dir_all(&dir).expect("macros dir");
    let text = format!(
        "format = 1\n\n[[steps]]\nstate_changing = true\n\n[steps.request]\nmethod = \"POST\"\nurl = \"{url}\"\nheaders = [\n    [\"Content-Type\", \"application/x-www-form-urlencoded\"],\n]\nbody = {{ text = \"{BODY}\" }}\n"
    );
    std::fs::write(dir.join("post.toml"), text).expect("macro");
    let macro_replay = |extra: &[&str]| {
        let mut args = vec!["flows", "replay", "--macro", "post", "--step", "1"];
        args.extend_from_slice(&["--session", "none", "--yes"]);
        args.extend_from_slice(extra);
        let (exit, value) = w.json(&args);
        assert_eq!(exit, 0, "{value:#}");
        value
    };
    let flow_replay = |extra: &[&str]| {
        let (exit, value) = replay(&w, post, extra);
        assert_eq!(exit, 0, "{value:#}");
        value
    };
    for (what, run) in [
        ("requests send", &send as &dyn Fn(&[&str]) -> Value),
        ("flows replay", &flow_replay),
        ("flows replay --macro", &macro_replay),
    ] {
        let before = posts.load(Ordering::SeqCst);
        let value = run(&[]);
        assert!(said(&value), "{what}: {value:#}");
        assert_eq!(posts.load(Ordering::SeqCst), before + 1, "{what}: sent");
        let value = run(&["--no-refresh"]);
        assert!(!said(&value), "{what}: {value:#}");
    }
    assert!(said(&send(&["--dry-run"])), "a dry run says it too");
    drop(client);
}
