//! Unit tests of the planted active issues: every case and control, the fix
//! switches, the time bounds and the hostile inputs. No sockets (the wire is
//! `tests/active.rs`). The state is per process, so each test takes `serial()`.

use std::fmt::Write as _;
use std::time::Duration;

use super::sim::{FAKE_PASSWD, FAKE_WIN_INI, MAX_SLEEP};
use super::*;
use super::{CASES as EXPECTED, CONTROLS as CLEAN};
use crate::endpoints::app::auth::percent_encode;
use crate::endpoints::app::router::{Miss, documented_rows, groups, match_pattern};
use crate::endpoints::app::state::{counter, test_support::serial};

fn request(method: &str, target: &str, headers: &[(&str, &str)], ct: &str, body: &str) -> Request {
    let mut head = format!("{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:1\r\n");
    for (n, v) in headers {
        let _ = write!(head, "{n}: {v}\r\n");
    }
    if !ct.is_empty() {
        let _ = write!(
            head,
            "Content-Type: {ct}\r\nContent-Length: {}\r\n",
            body.len()
        );
    }
    head.push_str("\r\n");
    Request::parse(head.as_bytes())
        .expect("parse")
        .expect("whole")
        .0
}

fn run_dyn(method: &str, target: &str, headers: &[(&str, &str)], ct: &str, body: &str) -> Reply {
    let req = request(method, target, headers, ct, body);
    let mut miss = Miss::default();
    let call = miss
        .find(&req, ROUTES)
        .unwrap_or_else(|| panic!("no route for {method} {target}"));
    answer(&call, &req, body.as_bytes())
}

fn run(method: &str, r: &Req) -> Reply {
    run_dyn(method, r.target, r.headers, r.content_type, r.body)
}

fn get(target: &str) -> Reply {
    run_dyn("GET", target, &[], "", "")
}

fn body(r: &Reply) -> String {
    String::from_utf8_lossy(&r.out.body).into_owned()
}

fn hdr<'a>(r: &'a Reply, name: &str) -> Option<&'a str> {
    r.out
        .headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// The same answer, status, headers and body.
fn same(a: &Reply, b: &Reply) -> bool {
    a.out.status == b.out.status && a.out.headers == b.out.headers && a.out.body == b.out.body
}

fn fix(issue: &str, on: bool) -> Reply {
    let q = if on { "" } else { "?fixed=0" };
    run_dyn("POST", &format!("/app/_fix/{issue}{q}"), &[], "", "")
}

// ---------------------------------------------------------------------------
// The tables
// ---------------------------------------------------------------------------

#[test]
fn doc_table_matches_routes() {
    let documented = documented_rows(include_str!("../active.rs"));
    let actual: Vec<String> = ROUTES
        .iter()
        .map(|r| format!("{} {}", r.method, r.pattern))
        .collect();
    assert_eq!(documented, actual);
}

#[test]
fn routes_are_registered_and_the_fix_routes_are_test_only() {
    let all: Vec<_> = groups().into_iter().flatten().collect();
    for r in ROUTES {
        assert!(all.contains(&r), "{} {}", r.method, r.pattern);
        assert_eq!(
            r.test_only(),
            r.id.starts_with("fix") || r.id.starts_with("waf"),
            "{}",
            r.pattern
        );
    }
}

#[test]
fn the_catalogue_lists_every_bundled_active_check() {
    for id in ACTIVE_CHECK_IDS {
        assert!(EXPECTED.iter().any(|e| e.check == id), "no row for {id}");
    }
    for e in EXPECTED {
        assert!(ACTIVE_CHECK_IDS.contains(&e.check), "{}", e.id);
    }
}

#[test]
fn catalogue_rows_name_real_routes_and_cover_every_route() {
    let mut route_ids: Vec<&str> = Vec::new();
    let rows = EXPECTED
        .iter()
        .map(|e| (e.id, e.method, e.path, e.request, e.probe))
        .chain(
            CLEAN
                .iter()
                .map(|c| (c.id, c.method, c.path, c.request, c.probe)),
        );
    let mut names = Vec::new();
    for (id, method, path, request, probe) in rows {
        names.push(id);
        assert!(
            ROUTES
                .iter()
                .any(|r| r.method == method && match_pattern(r.pattern, path).is_some()),
            "{id}: {method} {path}"
        );
        for r in [request, probe] {
            let req = self::request(method, r.target, r.headers, r.content_type, r.body);
            assert_eq!(req.method, method, "{id}");
            assert!(
                match_pattern(path_pattern(path), &req.path).is_some(),
                "{id}: {} is not {path}",
                r.target
            );
            let call = Miss::default().find(&req, ROUTES).expect("routed");
            route_ids.push(call.id);
        }
    }
    let mut sorted = names.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), names.len(), "row names are unique");
    for r in ROUTES {
        if !r.test_only() && r.id != "index" {
            assert!(route_ids.contains(&r.id), "{} is in no row", r.id);
        }
    }
    for issue in ISSUES {
        assert!(EXPECTED.iter().any(|e| e.issue == *issue), "{issue}");
    }
    for e in EXPECTED {
        assert!(ISSUES.contains(&e.issue), "{}", e.id);
        assert_eq!(issue_of(route_for(e)), Some(e.issue), "{}", e.id);
        assert!(!e.cites.is_empty() && !e.technique.is_empty());
        assert_eq!(e.methods_all, e.method == "POST", "{}", e.id);
    }
    for c in CLEAN {
        assert!(!c.naive.is_empty(), "{}", c.id);
    }
}

/// A catalogue path with `{x}` placeholders is a route pattern already.
const fn path_pattern(p: &'static str) -> &'static str {
    p
}

fn route_for(e: &Case) -> &'static str {
    let req = request(
        e.method,
        e.request.target,
        e.request.headers,
        e.request.content_type,
        e.request.body,
    );
    Miss::default().find(&req, ROUTES).expect("routed").id
}

#[test]
fn issue_names_map_from_route_ids() {
    assert_eq!(issue_of("xss_html"), Some("xss-html"));
    assert_eq!(issue_of("xss_html_post"), Some("xss-html"));
    assert_eq!(issue_of("redirect_meta"), Some("redirect-meta"));
    assert_eq!(issue_of("redirect"), Some("redirect"));
    assert_eq!(issue_of("control_xss_html"), None);
    assert_eq!(issue_of("fix"), None);
    assert_eq!(issue_of(""), None);
}

// ---------------------------------------------------------------------------
// Every planted issue fires, every control and benign request stays quiet
// ---------------------------------------------------------------------------

#[test]
fn every_planted_issue_fires_on_its_probe_and_not_on_its_benign_request() {
    let _g = serial();
    for e in EXPECTED {
        assert!(run(e.method, &e.probe).fired, "{} probe", e.id);
        let benign = run(e.method, &e.request);
        // The exposed files are their own request: a benign one is the probe.
        if e.check != check::EXPOSED {
            assert!(!benign.fired, "{} benign", e.id);
            assert!(benign.delay.is_zero(), "{} benign delay", e.id);
        }
    }
}

#[test]
fn no_control_fires_on_a_benign_or_a_naive_request() {
    let _g = serial();
    for c in CLEAN {
        for r in [&c.request, &c.probe] {
            let reply = run(c.method, r);
            assert!(!reply.fired, "{} {}", c.id, r.target);
        }
    }
}

#[test]
fn a_fixed_issue_answers_like_a_control_and_can_be_broken_again() {
    let _g = serial();
    for issue in ISSUES {
        let rows: Vec<&Case> = EXPECTED.iter().filter(|e| e.issue == *issue).collect();
        let before: Vec<Reply> = rows.iter().map(|e| run(e.method, &e.probe)).collect();
        assert!(before.iter().all(|r| r.fired), "{issue}");
        assert_eq!(fix(issue, true).out.status, 200);
        for (e, was) in rows.iter().zip(&before) {
            let now = run(e.method, &e.probe);
            assert!(!now.fired, "{} still fires", e.id);
            assert!(now.delay.is_zero(), "{} still waits", e.id);
            assert!(!same(&now, was), "{} did not change", e.id);
        }
        fix(issue, false);
        for e in &rows {
            assert!(run(e.method, &e.probe).fired, "{} not broken again", e.id);
        }
    }
}

#[test]
fn the_fix_switch_is_listed_counted_and_reset() {
    let _g = serial();
    assert_eq!(fix("nope", true).out.status, 404);
    assert_eq!(fix("ssti", true).out.status, 200);
    fix("ssti", true);
    assert_eq!(counter("vuln_fix_switched"), 1, "changed once");
    let listed: serde_json::Value = serde_json::from_str(&body(&get("/app/_fix"))).expect("json");
    let rows = listed["issues"].as_array().expect("array");
    assert_eq!(rows.len(), ISSUES.len());
    assert!(
        rows.iter()
            .any(|r| r["issue"] == "ssti" && r["fixed"] == true)
    );
    assert!(
        rows.iter()
            .any(|r| r["issue"] == "xxe" && r["fixed"] == false)
    );
    state::reset();
    assert!(
        run(
            "GET",
            &Req::get("/app/vuln/ssti/greet?name=%7B%7B7*7%7D%7D")
        )
        .fired
    );
    assert_eq!(counter("vuln_fix_switched"), 0);
}

#[test]
fn counters_count_requests_flaws_and_waits() {
    let _g = serial();
    get("/app/vuln/xss/html?q=tea");
    get("/app/vuln/xss/html?q=%3Cb%3E");
    get("/app/vuln/sqli/time?id=1%20AND%20SLEEP(2)");
    get("/app/vuln/time/constant");
    assert_eq!(counter("vuln_requests"), 4);
    assert_eq!(counter("vuln_triggered"), 2);
    assert_eq!(counter("vuln_delayed"), 2);
    fix("xss-html", true);
    assert_eq!(counter("vuln_requests"), 4, "the fix switch is not a case");
}

// ---------------------------------------------------------------------------
// Families
// ---------------------------------------------------------------------------

#[test]
fn xss_lands_in_each_context_and_controls_encode_it() {
    let _g = serial();
    let html = body(&get(
        "/app/vuln/xss/html?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
    ));
    assert!(html.contains("<p>Results for: <script>alert(1)</script></p>"));
    let attr = body(&get(
        "/app/vuln/xss/attr?q=%22%20onmouseover%3Dalert(1)%20x%3D%22",
    ));
    assert!(
        attr.contains("value=\"\" onmouseover=alert(1) x=\"\">"),
        "{attr}"
    );
    let angle = body(&get("/app/vuln/xss/attr?q=%3Cb%3E"));
    assert!(
        angle.contains("value=\"&lt;b&gt;\""),
        "tags are escaped in the attribute"
    );
    let script = body(&get("/app/vuln/xss/script?q=%27%3Balert(1)%2F%2F"));
    assert!(script.contains("var query = '';alert(1)//';"), "{script}");
    let url = body(&get("/app/vuln/xss/url?next=javascript%3Aalert(1)"));
    assert!(url.contains("<a href=\"javascript:alert(1)\">"));
    let quoted = body(&get("/app/vuln/xss/url?next=x%22%3E%3Cb%3E"));
    assert!(
        quoted.contains("href=\"x&quot;&gt;&lt;b&gt;\""),
        "the quote cannot break out"
    );

    let safe = body(&get(
        "/app/vuln/xss/safe-html?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
    ));
    assert!(safe.contains("&lt;script&gt;alert(1)&lt;/script&gt;") && !safe.contains("<script>"));
    let safe = body(&get(
        "/app/vuln/xss/safe-attr?q=%22%20onmouseover%3Dalert(1)",
    ));
    assert!(
        safe.contains("value=\"&quot; onmouseover=alert(1)\""),
        "{safe}"
    );
    let safe = body(&get("/app/vuln/xss/safe-script?q=%27%3B%3C%2Fscript%3E"));
    assert!(
        safe.contains("var query = \"';\\u003c/script\\u003e\";"),
        "{safe}"
    );
    let safe = body(&get("/app/vuln/xss/safe-url?next=javascript%3Aalert(1)"));
    assert!(safe.contains("<a href=\"#\">"));
    let safe = body(&get(
        "/app/vuln/xss/safe-url?next=https%3A%2F%2Ftea.test%2F",
    ));
    assert!(safe.contains("href=\"https://tea.test/\""));
    let json = get("/app/vuln/xss/json?q=%3Cscript%3E");
    assert!(body(&json).contains("<script>"));
    assert_eq!(hdr(&json, "content-type"), Some("application/json"));
}

#[test]
fn xss_post_reads_the_form_field() {
    let _g = serial();
    let r = run("POST", &Req::post("/app/vuln/xss/html", FORM, "q=%3Ci%3Ex"));
    assert!(r.fired && body(&r).contains("<i>x"));
}

#[test]
fn sql_errors_booleans_and_times() {
    let _g = serial();
    let err = get("/app/vuln/sqli/error?id=1%27");
    assert_eq!(err.out.status, 500);
    assert!(body(&err).contains("You have an error in your SQL syntax"));
    assert_eq!(get("/app/vuln/sqli/error?id=1%27%27").out.status, 200);
    assert_eq!(get("/app/vuln/sqli/error?id=1%5C").out.status, 500);
    assert!(body(&get("/app/vuln/sqli/error?id=1")).contains("\"teapot\""));
    let post = run("POST", &Req::post("/app/vuln/sqli/error", FORM, "id=1%27"));
    assert_eq!(post.out.status, 500);

    let count = |q: &str| -> u64 {
        let v: serde_json::Value =
            serde_json::from_str(&body(&get(&format!("/app/vuln/sqli/boolean?category={q}"))))
                .expect("json");
        v["count"].as_u64().expect("count")
    };
    assert_eq!(count("tea"), 3);
    assert_eq!(count("tea%27%20AND%20%271%27%3D%271"), 3, "true");
    assert_eq!(count("tea%27%20AND%20%271%27%3D%272"), 0, "false");
    assert_eq!(count("zzz%27%20OR%20%271%27%3D%271"), 5);
    assert_eq!(count("tea%27%20AND%201%3D1--%20-"), 3);

    let t = get("/app/vuln/sqli/time?id=1%20AND%20SLEEP(3)");
    assert_eq!(t.delay, Duration::from_secs(3));
    assert!(
        body(&t).contains("\"teapot\""),
        "the answer is the normal one"
    );
    let t = get("/app/vuln/sqli/time?id=1%3BSELECT%20pg_sleep(6)");
    assert_eq!(t.delay, Duration::from_secs(6));
    let t = get("/app/vuln/sqli/time?id=1%3B%20WAITFOR%20DELAY%20%270%3A0%3A4%27");
    assert_eq!(t.delay, Duration::from_secs(4));
    assert!(get("/app/vuln/sqli/time?id=1").delay.is_zero());
}

#[test]
fn sql_controls_have_no_signal() {
    let _g = serial();
    let safe = get("/app/vuln/sqli/safe?id=1%27");
    assert_eq!(safe.out.status, 500);
    let text = body(&safe).to_ascii_lowercase();
    assert!(!text.contains("sql") && !text.contains("syntax") && !text.contains("mysql"));
    assert_eq!(get("/app/vuln/sqli/safe?id=2").out.status, 200);

    let original = get("/app/vuln/sqli/preexisting?id=1");
    let malformed = get("/app/vuln/sqli/preexisting?id=1%27");
    let balanced = get("/app/vuln/sqli/preexisting?id=1%27%27");
    assert!(body(&original).contains("You have an error in your SQL syntax"));
    assert_eq!(body(&malformed), body(&original));
    assert_eq!(balanced.out.status, 200);

    let plain = body(&get("/app/vuln/sqli/param?category=tea"));
    let yes = body(&get(
        "/app/vuln/sqli/param?category=tea%27%20AND%20%271%27%3D%271",
    ));
    let no = body(&get(
        "/app/vuln/sqli/param?category=tea%27%20AND%20%271%27%3D%272",
    ));
    assert_eq!(yes, no, "true and false are the same");
    assert_ne!(yes, plain, "both differ from the plain value");

    let a = body(&get("/app/vuln/sqli/token?category=tea"));
    let b = body(&get("/app/vuln/sqli/token?category=tea"));
    assert_ne!(a, b, "a varying token");
    assert!(a.contains("\"count\":3"));
}

#[test]
fn the_constant_delay_ignores_the_input() {
    let _g = serial();
    let a = get("/app/vuln/time/constant?id=1");
    let b = get("/app/vuln/time/constant?id=1%20AND%20SLEEP(9)");
    assert_eq!(a.delay, sim::CONSTANT_DELAY);
    assert_eq!(b.delay, sim::CONSTANT_DELAY);
    assert_eq!(body(&a), body(&b));
}

#[test]
fn delays_are_honoured_and_bounded() {
    let _g = serial();
    let t = |id: &str| get(&format!("/app/vuln/sqli/time?id=1%20AND%20SLEEP({id})")).delay;
    assert_eq!(t("0.2"), Duration::from_millis(200));
    assert_eq!(t("5"), Duration::from_secs(5));
    assert_eq!(t("999"), MAX_SLEEP);
    assert_eq!(t("99999999999999999999999999"), MAX_SLEEP);
    assert_eq!(MAX_SLEEP, Duration::from_secs(10));
}

#[test]
fn command_injection_sleeps_only_after_a_separator() {
    let _g = serial();
    for (host, secs) in [
        ("127.0.0.1%3Bsleep%203", 3),
        ("127.0.0.1%7Csleep%204", 4),
        ("127.0.0.1%26%26sleep%205", 5),
        ("127.0.0.1%60sleep%203%60", 3),
        ("127.0.0.1%24(sleep%203)", 3),
        ("127.0.0.1%0asleep%202", 2),
    ] {
        let r = get(&format!("/app/vuln/cmd/ping?host={host}"));
        assert_eq!(r.delay, Duration::from_secs(secs), "{host}");
        assert!(r.fired);
        assert!(body(&r).contains("packets transmitted"));
    }
    for host in ["127.0.0.1", "sleep%203", "127.0.0.1%3Bsleep", "asleep"] {
        assert!(
            get(&format!("/app/vuln/cmd/ping?host={host}"))
                .delay
                .is_zero(),
            "{host}"
        );
    }
    let post = run(
        "POST",
        &Req::post("/app/vuln/cmd/ping", JSON_CT, "{\"host\":\"a;sleep 2\"}"),
    );
    assert_eq!(post.delay, Duration::from_secs(2));
    let bad = run(
        "POST",
        &Req::post("/app/vuln/cmd/ping", JSON_CT, "{\"x\":1}"),
    );
    assert_eq!(bad.out.status, 400);
    let bad = run(
        "POST",
        &Req::post("/app/vuln/cmd/ping", JSON_CT, "not json"),
    );
    assert_eq!(bad.out.status, 400);

    let c = get("/app/vuln/cmd/lookup?host=127.0.0.1%3Bsleep%203");
    assert_eq!((c.out.status, c.delay), (400, Duration::ZERO));
    assert_eq!(get("/app/vuln/cmd/lookup?host=example.org").out.status, 200);
}

#[test]
fn template_injection_evaluates_every_syntax_and_the_control_does_not() {
    let _g = serial();
    for probe in [
        "%7B%7B7*191%7D%7D",
        "%24%7B7*191%7D",
        "%3C%25%3D%207*191%20%25%3E",
        "%23%7B7*191%7D",
    ] {
        let r = get(&format!("/app/vuln/ssti/greet?name={probe}"));
        let b = body(&r);
        assert!(b.contains("Hello, 1337"), "{probe}: {b}");
        assert!(!b.contains("7*191"), "the literal is gone: {b}");
        assert!(r.fired);
    }
    assert!(body(&get("/app/vuln/ssti/greet?name=%7B%7B7*%277%27%7D%7D")).contains("7777777"));
    assert!(body(&get("/app/vuln/ssti/greet?name=%3Cb%3E")).contains("Hello, &lt;b&gt;"));
    let err = get("/app/vuln/ssti/greet?name=%7B%7B%20config%20%7D%7D");
    assert_eq!(err.out.status, 500);
    assert!(body(&err).contains("TemplateSyntaxError"));

    let c = body(&get("/app/vuln/ssti/echo?name=%7B%7B7*191%7D%7D"));
    assert!(c.contains("Hello, {{7*191}}") && !c.contains("1337"));
    assert!(c.contains("49"), "an unwary 7*7 probe would match this");
}

#[test]
fn traversal_follows_every_variant_to_the_canned_files() {
    let _g = serial();
    for name in [
        "..%2F..%2Fetc%2Fpasswd",
        "../../etc/passwd",
        "..%252f..%252fetc%252fpasswd",
        "%2Fetc%2Fpasswd",
        "..%2F..%2F..%2F..%2F..%2Fetc%2Fpasswd",
        "..%2F..%2Fetc%2Fpasswd%00.txt",
    ] {
        let r = get(&format!("/app/vuln/files/read?name={name}"));
        assert_eq!(body(&r), FAKE_PASSWD, "{name}");
        assert!(r.fired);
    }
    for name in ["..%5C..%5Cwindows%5Cwin.ini", "C%3A%5Cwindows%5Cwin.ini"] {
        assert_eq!(
            body(&get(&format!("/app/vuln/files/read?name={name}"))),
            FAKE_WIN_INI
        );
    }
    let own = get("/app/vuln/files/read?name=readme.txt");
    assert!(body(&own).starts_with("Welcome") && !own.fired);
    assert_eq!(
        get("/app/vuln/files/read?name=..%2F..%2Fetc%2Fshadow")
            .out
            .status,
        404
    );
}

#[test]
fn the_file_control_uses_the_file_name_only() {
    let _g = serial();
    let plain = get("/app/vuln/files/safe?name=readme.txt");
    let up = get("/app/vuln/files/safe?name=..%2Freadme.txt");
    assert_eq!(plain.out.status, 200);
    assert!(same(&plain, &up), "../readme.txt is the readme");
    for name in [
        "..%2F..%2Fetc%2Fpasswd",
        "%2Fetc%2Fpasswd",
        "..%5Cwindows%5Cwin.ini",
    ] {
        let r = get(&format!("/app/vuln/files/safe?name={name}"));
        assert_eq!(r.out.status, 404, "{name}");
        assert!(!body(&r).contains("root:"));
    }
}

#[test]
fn xxe_reads_the_canned_tree_and_the_control_refuses_dtds() {
    let _g = serial();
    let file =
        "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><r>&x;</r>";
    let r = run("POST", &Req::post("/app/vuln/xml/parse", XML_CT, file));
    assert!(r.fired && body(&r).contains("root:x:0:0:"));
    assert_eq!(hdr(&r, "content-type"), Some("application/xml"));
    let internal = "<!DOCTYPE r [<!ENTITY a \"expanded-marker\">]><r>&a;</r>";
    let r = run("POST", &Req::post("/app/vuln/xml/parse", XML_CT, internal));
    assert!(body(&r).contains("expanded-marker"));
    let plain = run(
        "POST",
        &Req::post("/app/vuln/xml/parse", XML_CT, "<r>tea</r>"),
    );
    assert!(!plain.fired && body(&plain).contains("<text>tea</text>"));

    let c = run("POST", &Req::post("/app/vuln/xml/safe", XML_CT, file));
    assert_eq!(c.out.status, 400);
    assert!(body(&c).contains("DOCTYPE") && !body(&c).contains("root:"));
    let ok = run(
        "POST",
        &Req::post("/app/vuln/xml/safe", XML_CT, "<r>tea</r>"),
    );
    assert_eq!(ok.out.status, 200);
}

#[test]
fn redirects_and_their_controls() {
    let _g = serial();
    let r = get("/app/vuln/redirect/go?url=https%3A%2F%2Fexample.invalid%2Fx");
    assert_eq!(r.out.status, 302);
    assert_eq!(hdr(&r, "location"), Some("https://example.invalid/x"));
    assert_eq!(
        hdr(
            &get("/app/vuln/redirect/go?url=%2F%2Fexample.invalid"),
            "location"
        ),
        Some("//example.invalid")
    );
    let m = body(&get(
        "/app/vuln/redirect/meta?url=https%3A%2F%2Fexample.invalid%2F",
    ));
    assert!(
        m.contains("<meta http-equiv=\"refresh\" content=\"0; url=https://example.invalid/\">")
    );
    let bad = get("/app/vuln/redirect/go?url=x%0d%0aSet-Cookie%3A%20a%3Db");
    assert_eq!(bad.out.status, 400);

    let local = get("/app/vuln/redirect/local?next=%2Fapp%2Fvuln%2Fxss%2Fhtml%3Fq%3D1");
    assert_eq!(hdr(&local, "location"), Some("/app/vuln/xss/html?q=1"));
    for foreign in [
        "https%3A%2F%2Fexample.invalid%2F",
        "%2F%2Fexample.invalid",
        "%2Fapp%2F%5Cx",
    ] {
        let r = get(&format!("/app/vuln/redirect/local?next={foreign}"));
        assert_eq!(hdr(&r, "location"), Some(pages::REDIRECT_HOME), "{foreign}");
    }
    let ok = get("/app/vuln/redirect/allow?to=https%3A%2F%2Fdocs.testbed.test%2F");
    assert_eq!(hdr(&ok, "location"), Some("https://docs.testbed.test/"));
    for no in [
        "https%3A%2F%2Fexample.invalid%2F",
        "https%3A%2F%2Fdocs.testbed.test.example.invalid%2F",
        "",
    ] {
        let r = get(&format!("/app/vuln/redirect/allow?to={no}"));
        assert_eq!(hdr(&r, "location"), Some(pages::REDIRECT_HOME), "{no}");
    }
}

#[test]
fn header_injection_adds_header_lines_but_never_splits_the_body() {
    let _g = serial();
    let r = get("/app/vuln/crlf/lang?lang=en%0d%0aX-Injected%3A%201");
    assert_eq!(hdr(&r, "x-preferred-language"), Some("en\r\nX-Injected: 1"));
    assert!(r.fired);
    // A blank line ends the value: no body of the attacker's reaches the wire.
    let r = get("/app/vuln/crlf/lang?lang=en%0d%0aX-A%3A%201%0d%0a%0d%0a%3Chtml%3E");
    assert_eq!(hdr(&r, "x-preferred-language"), Some("en\r\nX-A: 1"));
    // A line that is not a header is dropped.
    let r = get("/app/vuln/crlf/lang?lang=en%0d%0anot%20a%20header");
    assert_eq!(hdr(&r, "x-preferred-language"), Some("en"));
    assert_eq!(
        injectable(&"a".repeat(1_000)).len(),
        256,
        "the value is bounded"
    );
    assert_eq!(injectable("a\u{0}b\u{7f}c"), "abc");

    let c = get("/app/vuln/crlf/safe?lang=en%0d%0aX-Injected%3A%201");
    assert_eq!(hdr(&c, "x-preferred-language"), Some("enX-Injected: 1"));
    assert!(!c.fired);
}

fn injectable(v: &str) -> String {
    pages::injectable_header_value(v)
}

#[test]
fn host_header_injection_and_its_control() {
    let _g = serial();
    let plain = run("GET", &Req::get("/app/vuln/host/reset"));
    assert!(body(&plain).contains("http://127.0.0.1:1/app/vuln/host/confirm"));
    assert!(!plain.fired, "our own host is not a flaw");
    let fwd = run(
        "GET",
        &Req::get("/app/vuln/host/reset").with(&[("X-Forwarded-Host", "example.invalid")]),
    );
    assert!(body(&fwd).contains("http://example.invalid/app/vuln/host/confirm"));
    assert!(fwd.fired);
    let host = run_dyn(
        "GET",
        "/app/vuln/host/reset",
        &[("Host", "evil.example.invalid:8080")],
        "",
        "",
    );
    assert!(
        body(&host).contains("http://127.0.0.1:1/") || body(&host).contains("evil.example.invalid")
    );
    let xss = run(
        "GET",
        &Req::get("/app/vuln/host/reset").with(&[("X-Forwarded-Host", "\"><script>x</script>")]),
    );
    assert!(
        !body(&xss).contains("<script>"),
        "the reflection is escaped"
    );

    let safe = run(
        "GET",
        &Req::get("/app/vuln/host/safe").with(&[("X-Forwarded-Host", "example.invalid")]),
    );
    assert!(
        body(&safe).contains("http://testbed.example.test/")
            && !body(&safe).contains("example.invalid")
    );
}

#[test]
fn cors_reflection_and_its_controls() {
    let _g = serial();
    let origin = |path: &str, o: &str| run_dyn("GET", path, &[("Origin", o)], "", "");
    let r = origin("/app/vuln/cors/data", "https://example.invalid");
    assert_eq!(
        hdr(&r, "access-control-allow-origin"),
        Some("https://example.invalid")
    );
    assert_eq!(hdr(&r, "access-control-allow-credentials"), Some("true"));
    let null = origin("/app/vuln/cors/data", "null");
    assert_eq!(hdr(&null, "access-control-allow-origin"), Some("null"));
    let none = run("GET", &Req::get("/app/vuln/cors/data"));
    assert_eq!(hdr(&none, "access-control-allow-origin"), None);

    let ok = origin("/app/vuln/cors/allowlist", pages::CORS_ALLOWED_ORIGIN);
    assert_eq!(
        hdr(&ok, "access-control-allow-origin"),
        Some(pages::CORS_ALLOWED_ORIGIN)
    );
    assert_eq!(hdr(&ok, "vary"), Some("Origin"));
    let no = origin("/app/vuln/cors/allowlist", "https://example.invalid");
    assert_eq!(hdr(&no, "access-control-allow-origin"), None);
    let public = origin("/app/vuln/cors/public", "https://example.invalid");
    assert_eq!(hdr(&public, "access-control-allow-origin"), Some("*"));
    assert_eq!(hdr(&public, "access-control-allow-credentials"), None);
}

#[test]
fn exposed_files_have_signatures_and_the_soft_404_answers_everything() {
    let _g = serial();
    assert_eq!(body(&get("/app/vuln/.git/HEAD")), pages::GIT_HEAD);
    let env = body(&get("/app/vuln/.env"));
    assert!(env.contains("DB_PASSWORD=") && env.contains(pages::ENV_SECRET_MARKER));
    let zip = get("/app/vuln/backup.zip");
    assert!(zip.out.body.starts_with(b"PK\x03\x04"));
    assert_eq!(hdr(&zip, "content-type"), Some("application/zip"));
    assert!(body(&get("/app/vuln/administrator")).contains("Administrator login"));

    let soft: Vec<String> = [
        "/app/vuln/soft/home",
        "/app/vuln/soft/.env",
        "/app/vuln/soft/.git/HEAD",
        "/app/vuln/soft/a/b/c",
    ]
    .iter()
    .map(|p| body(&get(p)))
    .collect();
    assert!(
        soft.windows(2).all(|w| w[0] == w[1]),
        "one page for every path"
    );
    assert!(!soft[1].contains("DB_PASSWORD") && !soft[2].contains("ref:"));
    assert_eq!(get("/app/vuln/soft/.env").out.status, 200);
}

#[test]
fn every_answer_is_hardened_without_overriding_a_case() {
    let _g = serial();
    let r = hardened(get("/app/vuln/xss/json?q=x").out);
    for name in [
        "x-content-type-options",
        "x-frame-options",
        "referrer-policy",
        "content-security-policy",
    ] {
        assert!(
            r.headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)),
            "{name}"
        );
    }
    let cors = hardened(run("GET", &Req::get("/app/vuln/cors/public")).out);
    assert_eq!(
        cors.headers
            .iter()
            .filter(|(n, _)| *n == "Cache-Control")
            .count(),
        1
    );
    let again = hardened(r.clone());
    assert_eq!(again.headers.len(), r.headers.len(), "idempotent");
}

#[test]
fn the_seed_page_links_the_cases_and_hides_the_exposed_files() {
    let _g = serial();
    let page = body(&get("/app/vuln/index"));
    for link in [
        "/app/vuln/xss/html?q=tea",
        "/app/vuln/sqli/boolean?category=tea",
        "/app/vuln/redirect/go?url=%2Fapp%2Fvuln%2Findex",
        "/app/vuln/soft/home",
        "/app/vuln/clean/index",
        "/app/vuln/host/reset",
    ] {
        assert!(page.contains(&format!("href=\"{link}\"")), "{link}");
    }
    assert!(page.contains("<form method=\"post\" action=\"/app/vuln/xss/html\">"));
    assert!(page.contains("name=\"id\""));
    for hidden in [
        ".git",
        ".env",
        "backup.zip",
        "administrator",
        "/app/vuln/xml/",
        "/app/vuln/cmd/ping\"]",
    ] {
        assert!(!page.contains(hidden), "{hidden}");
    }
}

#[test]
fn nothing_outside_the_section_links_to_it() {
    // The M4 crawl suites count exact page sets: no existing page may link here.
    for (name, source) in [
        ("auth.rs", include_str!("../auth.rs")),
        ("spa.rs", include_str!("../spa.rs")),
        ("planted.rs", include_str!("../planted.rs")),
        ("routes.rs", include_str!("../../../routes.rs")),
    ] {
        assert!(!source.contains("/app/vuln"), "{name} links to the section");
    }
}

// ---------------------------------------------------------------------------
// Hostile input: only the canned or the refused answer
// ---------------------------------------------------------------------------

#[test]
fn hostile_file_names_get_the_canned_tree_never_the_real_one() {
    let _g = serial();
    for name in [
        "%2Fetc%2Fpasswd",
        "..%2F..%2F..%2Fetc%2Fpasswd",
        "%2Fproc%2Fself%2Fenviron",
        "%2Fdev%2Fzero",
        "%2Froot%2F.ssh%2Fid_rsa",
    ] {
        let r = get(&format!("/app/vuln/files/read?name={name}"));
        let b = body(&r);
        assert!(b == FAKE_PASSWD || b == "no such file\n", "{name}: {b}");
    }
    // skip-guard: test data: the real file must never be served
    if let Ok(real) = std::fs::read_to_string("/etc/passwd") {
        let r = get("/app/vuln/files/read?name=%2Fetc%2Fpasswd");
        assert_ne!(body(&r), real, "a real file was read");
    }
}

#[test]
fn hostile_commands_run_nothing() {
    let _g = serial();
    let marker =
        std::env::temp_dir().join(format!("teapot-testbed-hostile-{}", std::process::id()));
    let enc = percent_encode(&marker.to_string_lossy());
    for payload in [
        format!("127.0.0.1%3Btouch%20{enc}"),
        format!("127.0.0.1%24(touch%20{enc})"),
        format!("127.0.0.1%60touch%20{enc}%60"),
        format!("127.0.0.1%26%26touch%20{enc}%3Bsleep%202"),
        format!("127.0.0.1%0atouch%20{enc}"),
    ] {
        let r = get(&format!("/app/vuln/cmd/ping?host={payload}"));
        assert_eq!(r.out.status, 200);
        assert_eq!(
            body(&r),
            "1 packets transmitted, 1 received, 0% packet loss\n"
        );
        assert!(!marker.exists(), "{payload} ran a command");
    }
}

#[test]
fn hostile_templates_are_bounded_and_evaluate_nothing_but_arithmetic() {
    let _g = serial();
    let huge = format!("%7B%7B{}9%7D%7D", "9*".repeat(50_000));
    let r = get(&format!("/app/vuln/ssti/greet?name={huge}"));
    // The query value is cut at 1024 characters before the template sees it,
    // so the expression is never closed and stays literal text.
    assert_eq!(r.out.status, 200);
    assert!(r.out.body.len() < 8 * 1024 && !r.fired);
    let long_but_closed = format!("%7B%7B{}9%7D%7D", "9*".repeat(100));
    assert_eq!(
        get(&format!("/app/vuln/ssti/greet?name={long_but_closed}"))
            .out
            .status,
        500
    );
    for name in [
        "%7B%7B%27%27.__class__.__mro__%7D%7D",
        "%7B%7B99999999999999999999%7D%7D",
        "%24%7Bt(java.lang.Runtime).getRuntime().exec(%27id%27)%7D",
        "%7B%7B(((((((((((((((((((((1)))))))))))))))))))))%7D%7D",
        "%3C%25%3D%20system(%27id%27)%20%25%3E",
    ] {
        let r = get(&format!("/app/vuln/ssti/greet?name={name}"));
        assert_eq!(r.out.status, 500, "{name}");
        assert!(!body(&r).contains("uid="), "{name}");
    }
}

#[test]
fn hostile_xml_never_reads_a_real_file_or_calls_out() {
    let _g = serial();
    let xml = |uri: &str| {
        let doc = format!("<!DOCTYPE r [<!ENTITY x SYSTEM \"{uri}\">]><r>&x;</r>");
        run_dyn("POST", "/app/vuln/xml/parse", &[], XML_CT, &doc)
    };
    for (uri, status) in [
        ("file:///etc/hostname", 200),
        ("file:///proc/self/environ", 400),
        ("file:///dev/zero", 400),
        ("file:///etc/shadow", 400),
        ("http://127.0.0.1:1/x", 400),
        ("https://example.invalid/", 400),
        ("ftp://example.invalid/", 400),
        ("php://filter/convert.base64-encode/resource=index.php", 400),
        ("expect://id", 400),
        ("gopher://127.0.0.1:1/", 400),
    ] {
        let r = xml(uri);
        assert_eq!(r.out.status, status, "{uri}");
        let b = body(&r);
        if status == 200 {
            assert!(
                b.contains("<text>testbed</text>"),
                "the canned hostname: {b}"
            );
        } else {
            assert!(!b.contains(uri), "the refusal does not repeat the input");
        }
    }
    // Entities that name other entities are not expanded: no blow-up.
    let laughs = "<!DOCTYPE r [<!ENTITY a \"aaaaaaaaaa\"><!ENTITY b \"&a;&a;&a;&a;&a;\"><!ENTITY c \"&b;&b;&b;&b;&b;\">]><r>&c;</r>";
    let r = run("POST", &Req::post("/app/vuln/xml/parse", XML_CT, laughs));
    assert!(body(&r).len() < 200, "{}", body(&r));
    let big = "x".repeat(2 * 1024 * 1024);
    let r = answer_body("/app/vuln/xml/parse", big.as_bytes());
    assert_eq!(r.out.status, 400);
}

fn answer_body(target: &str, body: &[u8]) -> Reply {
    let req = request("POST", target, &[], XML_CT, "");
    let call = Miss::default().find(&req, ROUTES).expect("routed");
    answer(&call, &req, body)
}

#[test]
fn hostile_sql_changes_no_table() {
    let _g = serial();
    for id in [
        "1%27%3B%20DROP%20TABLE%20products%3B--",
        "1%20UNION%20SELECT%20load_file(%27%2Fetc%2Fpasswd%27)",
        "1%27%20OR%20%271%27%3D%271",
    ] {
        let r = get(&format!("/app/vuln/sqli/error?id={id}"));
        assert!(!body(&r).contains("root:"), "{id}");
    }
    let r = get("/app/vuln/sqli/boolean?category=tea%27%3B%20DROP%20TABLE%20products%3B--");
    assert!(body(&r).contains("\"count\":0"));
    assert_eq!(sim::PRODUCTS.len(), 5);
    assert!(body(&get("/app/vuln/sqli/boolean?category=tea")).contains("\"count\":3"));
}

#[test]
fn hostile_redirect_targets_are_only_echoed_into_a_header() {
    let _g = serial();
    for url in [
        "file%3A%2F%2F%2Fetc%2Fpasswd",
        "http%3A%2F%2F127.0.0.1%3A1%2F",
        "javascript%3Aalert(1)",
    ] {
        let r = get(&format!("/app/vuln/redirect/go?url={url}"));
        assert_eq!(r.out.status, 302);
        assert_eq!(
            r.out.body,
            b"<!doctype html><title>Redirecting</title><p>Redirecting</p>\n"
        );
    }
}

// ---------------------------------------------------------------------------
// The compact catalogue rows agree with the cases and with the wire
// ---------------------------------------------------------------------------

/// The answer as text: status, headers, body (what a finding's evidence is
/// cut from).
fn wire(r: &Reply) -> String {
    let out = hardened(r.out.clone());
    let mut t = format!("HTTP {}\r\n", out.status);
    for (n, v) in &out.headers {
        let _ = write!(t, "{n}: {v}\r\n");
    }
    t.push_str("\r\n");
    t.push_str(&String::from_utf8_lossy(&out.body));
    t
}

#[test]
fn the_catalogue_rows_agree_with_the_cases_and_the_answers() {
    let _g = serial();
    assert_eq!(super::EXPECTED.len(), CASES.len());
    for (p, c) in super::EXPECTED.iter().zip(CASES) {
        assert_eq!((p.key, p.check, p.method), (c.id, c.check, c.method));
        let probe = c.probe;
        let (path, _) = probe.target.split_once('?').unwrap_or((probe.target, ""));
        assert!(
            p.path == probe.target && path == c.path || c.path == p.path,
            "{}",
            p.key
        );
        assert_eq!(p.body, probe.body, "{}", p.key);
        for h in probe.headers {
            assert!(p.request.contains(h), "{}", p.key);
        }
        if !probe.content_type.is_empty() {
            assert!(p.request.contains(&("Content-Type", probe.content_type)));
        }
        let reply = run_dyn(p.method, p.path, p.request, "", p.body);
        assert!(reply.fired, "{} does not fire", p.key);
        assert_eq!(reply.out.status, p.status, "{}", p.key);
        assert!(
            wire(&reply).contains(p.present),
            "{}: {:?}",
            p.key,
            p.present
        );
        if !p.marker.is_empty() {
            assert!(wire(&reply).contains(p.marker));
        }
    }
    assert_eq!(super::CLEAN.len(), CONTROLS.len());
    for (k, c) in super::CLEAN.iter().zip(CONTROLS) {
        assert_eq!((k.key, k.method), (c.id, c.method));
        let probe = c.probe;
        assert!(
            k.path == probe.target || k.path == c.request.target,
            "{}",
            k.key
        );
        assert_eq!(k.body, probe.body, "{}", k.key);
        let reply = run_dyn(k.method, k.path, k.request, "", k.body);
        assert!(!reply.fired, "{}", k.key);
        assert_eq!(reply.out.status, k.status, "{}", k.key);
        assert!(wire(&reply).contains(k.trap), "{}: {:?}", k.key, k.trap);
    }
}

#[test]
fn the_chain_includes_this_group() {
    let keys: Vec<&str> = crate::catalogue::expected().iter().map(|p| p.key).collect();
    for p in super::EXPECTED {
        assert!(keys.contains(&p.key), "{}", p.key);
    }
    let clean: Vec<&str> = crate::catalogue::clean().iter().map(|c| c.key).collect();
    for c in super::CLEAN {
        assert!(clean.contains(&c.key), "{}", c.key);
    }
}

// ---------------------------------------------------------------------------
// bn-nrr8: the challenge switch and the rotating control
// ---------------------------------------------------------------------------

fn gate(target: &str) -> Option<Out> {
    waf_gate(&request("GET", target, &[], "", ""))
}

#[test]
fn the_challenge_switch_turns_on_at_its_path_for_the_whole_section() {
    let _g = serial();
    // Disarmed: nothing is challenged.
    assert!(gate("/app/vuln/xss/html?q=tea").is_none());
    let bad = run_dyn("POST", "/app/_waf?from=/app/passive/", &[], "", "");
    assert_eq!(bad.out.status, 400, "only a path in the section arms it");
    let armed = run_dyn("POST", "/app/_waf?from=/app/vuln/ssti/greet", &[], "", "");
    assert_eq!(armed.out.status, 200);
    // Armed, not yet on: earlier endpoints answer as usual.
    assert!(gate("/app/vuln/xss/html?q=tea").is_none());
    assert!(gate("/app/vuln/ssti/greetings").is_none(), "the exact path");
    // The armed path switches it on, itself included, for every path of the
    // section (routed or not), and for nothing outside it.
    let first = gate("/app/vuln/ssti/greet?name=x").expect("challenged");
    assert_eq!(first.status, 403);
    assert!(
        first
            .headers
            .iter()
            .any(|(n, v)| n.eq_ignore_ascii_case("cf-mitigated") && v == "challenge")
    );
    assert!(String::from_utf8_lossy(&first.body).contains("Just a moment"));
    assert!(gate("/app/vuln/xss/html?q=tea").is_some());
    assert!(gate("/app/vuln/.svn/entries").is_some());
    assert!(gate("/app/passive/clean/headers").is_none());
    assert!(gate("/app/vulnerable").is_none());
    let status = body(&get_control("/app/_waf"));
    assert!(
        status.contains("\"on\":true") && status.contains("\"challenged\":3"),
        "{status}"
    );
    assert_eq!(counter("vuln_challenged"), 3);
    // Off, then a reset, clear it.
    run_dyn("POST", "/app/_waf?off=1", &[], "", "");
    assert!(gate("/app/vuln/ssti/greet?name=x").is_none());
    run_dyn("POST", "/app/_waf?from=/app/vuln/index", &[], "", "");
    assert!(gate("/app/vuln/index").is_some());
    crate::endpoints::app::state::reset();
    assert!(gate("/app/vuln/index").is_none());
}

fn get_control(target: &str) -> Reply {
    run_dyn("GET", target, &[], "", "")
}

#[test]
fn the_rotating_control_differs_on_every_answer_only_in_letters_and_escapes_q() {
    let _g = serial();
    let target = "/app/vuln/rotate/page?q=%3Cb%3E%22tea%27";
    let answers: Vec<String> = (0..8).map(|_| body(&get(target))).collect();
    let mut lengths: Vec<usize> = answers.iter().map(String::len).collect();
    lengths.sort_unstable();
    lengths.dedup();
    assert!(lengths.len() > 1, "the length varies too");
    for (i, a) in answers.iter().enumerate() {
        assert!(a.contains("&lt;b&gt;&quot;tea&#39;"), "{a}");
        assert!(!a.contains("<b>"), "{a}");
        for b in &answers[i + 1..] {
            assert_ne!(a, b, "two answers are the same");
        }
        // Every answer holds the same digits (the page's own): a rotating
        // part never reads as a number.
        let digits = |s: &str| s.chars().filter(char::is_ascii_digit).collect::<String>();
        assert_eq!(digits(a), digits(&answers[0]), "{a}");
    }
    assert!(!get(target).fired);
}
