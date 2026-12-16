//! The release 1.1 fixtures over real loopback sockets (bn-cr34): API
//! descriptions beside the routes they describe, hidden inputs beside clean
//! controls, and JWT verifiers beside correct twins.
//!
//! Every fixture is tested the same way: the planted case and its control are
//! both sent, the answers are compared, the counters say exactly how many
//! requests reached which route, and a reset puts every counter back. The JWT
//! time checks also run under the lab runtime over virtual TCP, with the lab
//! clock's date.
//!
//! The app state is per process, so the tests take turns ([`turn`]). This
//! file is its own test binary.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::tcp::{VirtualTcpListener, VirtualTcpStream};
use asupersync::time::sleep;
use serde_json::{Value, json};
use teapot_core::api_doc::{self, Format, Options, parse_server};
use teapot_lab::clock::{DEFAULT_BASE, LabClock};
use teapot_lab::driver::{Lab, name_task};
use teapot_test_support::sock::bounded_within;
use teapot_testbed::endpoints::app::api_docs::{
    self, DOCUMENTED_ONLY, GQL_DOCUMENTED_ONLY, GQL_MATCHED, GQL_OBSERVED_ONLY, GRAPHQL_PATH,
    MATCHED, OBSERVED_ONLY,
};
use teapot_testbed::endpoints::app::challenge::FIXED_NOW;
use teapot_testbed::endpoints::app::jwt::{
    LIFETIME, PUBLIC_TEST_STRONG_SECRET, PUBLIC_TEST_WEAK_SECRET, WORDLIST, b64url, hmac_sha256,
    issue, unb64url,
};
use teapot_testbed::endpoints::app::state;
use teapot_testbed::server::{self, Recorder, Testbed};

/// Hang guard for reads; never a performance bound.
const TIMEOUT: Duration = Duration::from_secs(30);

static SERIAL: Mutex<()> = Mutex::new(());

/// Take the turn and start from a reset state.
fn turn() -> MutexGuard<'static, ()> {
    let g = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    state::reset();
    g
}

/// A testbed that listens on loopback only.
fn start() -> Testbed {
    let tb = Testbed::start().expect("start");
    assert!(tb.http_addr().ip().is_loopback(), "{}", tb.http_addr());
    tb
}

#[derive(Debug)]
struct Reply {
    status: u16,
    head: String,
    body: String,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("{e}: {self:?}"))
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().skip(1).find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case(name).then_some(v.trim())
        })
    }
}

/// One request over a fresh connection. `extra` is whole header lines.
fn send(addr: SocketAddr, method: &str, target: &str, extra: &str, body: &str) -> Reply {
    let mut s = bounded_within(TcpStream::connect(addr).expect("connect"), TIMEOUT);
    let req = format!(
        "{method} {target} HTTP/1.1\r\nHost: testbed\r\nConnection: close\r\n{extra}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).expect("write");
    let mut got = Vec::new();
    s.read_to_end(&mut got).expect("read");
    let text = String::from_utf8_lossy(&got).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("head");
    Reply {
        status: head
            .split(' ')
            .nth(1)
            .and_then(|s| s.parse().ok())
            .expect("status"),
        head: head.to_owned(),
        body: body.to_owned(),
    }
}

fn get(addr: SocketAddr, target: &str, extra: &str) -> Reply {
    send(addr, "GET", target, extra, "")
}

fn post(addr: SocketAddr, target: &str, extra: &str, body: &str) -> Reply {
    send(addr, "POST", target, extra, body)
}

/// Every counter whose name starts with one of `prefixes` must be exactly its
/// value in `expected` and 0 when `expected` leaves it out.
#[track_caller]
fn counters_are(addr: SocketAddr, prefixes: &[&str], expected: &[(&str, u64)]) {
    let all = get(addr, "/app/_counters", "").json();
    let all = all["counters"].as_object().expect("counters");
    for (name, _) in expected {
        assert!(all.contains_key(*name), "{name} is not a listed counter");
    }
    let mut seen = 0;
    for (name, value) in all {
        if !prefixes.iter().any(|p| name.starts_with(p)) {
            continue;
        }
        seen += 1;
        let want = expected
            .iter()
            .find(|(n, _)| n == name)
            .map_or(0, |(_, v)| *v);
        assert_eq!(value.as_u64(), Some(want), "counter {name}: {all:?}");
    }
    assert!(seen > 0, "no counter starts with {prefixes:?}");
}

fn app_requests(addr: SocketAddr) -> u64 {
    get(addr, "/app/_counters", "").json()["counters"]["app_requests"]
        .as_u64()
        .expect("app_requests")
}

// ---------------------------------------------------------------------------
// API descriptions
// ---------------------------------------------------------------------------

/// `METHOD template` of every operation of a parsed description.
fn operation_keys(doc: &api_doc::ApiDoc) -> BTreeSet<String> {
    doc.operations
        .iter()
        .map(|o| {
            o.graphql
                .clone()
                .unwrap_or_else(|| format!("{} {}", o.method, o.template))
        })
        .collect()
}

fn set(lists: &[&[&str]]) -> BTreeSet<String> {
    lists
        .iter()
        .flat_map(|l| l.iter())
        .map(|s| (*s).to_owned())
        .collect()
}

#[test]
fn the_three_descriptions_parse_and_describe_exactly_the_documented_operations() {
    let _g = turn();
    let tb = start();
    let addr = tb.http_addr();
    let origin = format!("http://127.0.0.1:{}", addr.port());

    // The routes serve the bytes of the fixture files.
    for (path, text) in [
        ("/app/docs-api/spec/openapi.json", api_docs::OPENAPI),
        ("/app/docs-api/spec/postman.json", api_docs::POSTMAN),
        ("/app/docs-api/spec/graphql.json", api_docs::GRAPHQL),
    ] {
        let r = get(addr, path, "");
        assert_eq!((r.status, r.body.as_str()), (200, text), "{path}");
        assert_eq!(r.header("content-type"), Some("application/json"));
    }
    counters_are(addr, &["docs_api_"], &[("docs_api_spec", 3)]);

    let rest = Options {
        server: Some(parse_server(&origin).expect("server")),
        ..Options::default()
    };
    let graphql = Options {
        server: Some(parse_server(&format!("{origin}{GRAPHQL_PATH}")).expect("server")),
        ..Options::default()
    };
    let described = set(&[MATCHED, DOCUMENTED_ONLY]);
    for (format, text, options) in [
        (Format::OpenApi3, api_docs::OPENAPI, &rest),
        (Format::Postman, api_docs::POSTMAN, &rest),
    ] {
        let doc = api_doc::parse(text.as_bytes(), options).expect("parse");
        assert_eq!(doc.format, format);
        assert_eq!(operation_keys(&doc), described, "{format:?}");
        assert_eq!((doc.external_refs, doc.skipped), (0, 0), "{format:?}");
        // Every operation is placed on the testbed, loopback.
        for op in &doc.operations {
            let at = op.origin.as_ref().map(api_doc::Origin::label);
            assert_eq!(at.as_deref(), Some(origin.as_str()), "{}", op.key());
        }
        // The observed-only operations are in no description.
        let keys = operation_keys(&doc);
        for observed in OBSERVED_ONLY {
            assert!(!keys.contains(*observed), "{observed}");
        }
    }

    let doc = api_doc::parse(api_docs::GRAPHQL.as_bytes(), &graphql).expect("parse");
    assert_eq!(doc.format, Format::GraphQl);
    assert_eq!(
        operation_keys(&doc),
        set(&[GQL_MATCHED, GQL_DOCUMENTED_ONLY])
    );
    for observed in GQL_OBSERVED_ONLY {
        assert!(!operation_keys(&doc).contains(*observed), "{observed}");
    }
    for op in &doc.operations {
        assert_eq!(
            (op.method.as_str(), op.template.as_str()),
            ("POST", GRAPHQL_PATH)
        );
    }

    // The unsafe operations are in the descriptions, so a crawl that skips
    // them has something to skip.
    let doc = api_doc::parse(api_docs::OPENAPI.as_bytes(), &rest).expect("parse");
    let unsafe_ops: Vec<&str> = doc
        .operations
        .iter()
        .filter(|o| o.method != "GET")
        .map(|o| o.method.as_str())
        .collect();
    assert_eq!(
        unsafe_ops.len(),
        2,
        "one POST and one DELETE: {unsafe_ops:?}"
    );
    // A description needs no request: only the three spec routes were hit.
    counters_are(addr, &["docs_api_"], &[("docs_api_spec", 3)]);
    tb.shutdown();
}

/// The route counter for one REST operation of the lists, and the status it
/// answers with.
const REST_CASES: &[(&str, &str, u16)] = &[
    ("GET /app/docs-api/v1/health", "docs_api_health", 200),
    ("GET /app/docs-api/v1/teas", "docs_api_teas_list", 200),
    ("POST /app/docs-api/v1/teas", "docs_api_teas_create", 201),
    ("GET /app/docs-api/v1/teas/{id}", "docs_api_teas_get", 200),
    (
        "GET /app/docs-api/v1/internal/stats",
        "docs_api_internal_stats",
        200,
    ),
    (
        "POST /app/docs-api/v1/teas/{id}/restock",
        "docs_api_restock",
        200,
    ),
    (
        "GET /app/docs-api/v1/teas/{id}/reviews",
        "docs_api_reviews",
        404,
    ),
    (
        "DELETE /app/docs-api/v1/teas/{id}",
        "docs_api_teas_delete",
        404,
    ),
];

fn rest_call(addr: SocketAddr, operation: &str) -> Reply {
    let (method, template) = operation.split_once(' ').expect("operation");
    send(addr, method, &template.replace("{id}", "1"), "", "")
}

#[test]
fn served_routes_count_exact_requests_and_answer_by_kind() {
    let _g = turn();
    let tb = start();
    let addr = tb.http_addr();

    // The cases are exactly the three lists.
    let cases: BTreeSet<String> = REST_CASES.iter().map(|c| c.0.to_owned()).collect();
    assert_eq!(cases, set(&[MATCHED, DOCUMENTED_ONLY, OBSERVED_ONLY]));

    // One request to each operation: the status says whether it is served.
    for (operation, _, status) in REST_CASES {
        assert_eq!(rest_call(addr, operation).status, *status, "{operation}");
    }
    let one: Vec<(&str, u64)> = REST_CASES.iter().map(|c| (c.1, 1)).collect();
    counters_are(addr, &["docs_api_"], &one);
    // Every request reached the application once, and nothing else did.
    assert_eq!(app_requests(addr), 8);

    // The documented-only operations are served by nothing; the others are.
    for operation in DOCUMENTED_ONLY {
        assert_eq!(rest_call(addr, operation).status, 404);
    }
    for operation in MATCHED.iter().chain(OBSERVED_ONLY) {
        assert_ne!(rest_call(addr, operation).status, 404, "{operation}");
    }

    // The answers: filters, an unknown tea, a created id from the counter.
    let list = get(addr, "/app/docs-api/v1/teas?kind=black&limit=5", "").json();
    assert_eq!(
        list["teas"],
        json!([{ "id": 2, "name": "assam", "kind": "black" }])
    );
    assert_eq!(
        get(addr, "/app/docs-api/v1/teas/1", "").json()["name"],
        "sencha"
    );
    assert_eq!(get(addr, "/app/docs-api/v1/teas/99", "").status, 404);
    assert_eq!(get(addr, "/app/docs-api/v1/teas/abc", "").status, 404);

    // A reset puts every counter back.
    assert_eq!(post(addr, "/app/_reset", "", "").json()["reset"], true);
    counters_are(addr, &["docs_api_"], &[]);
    assert_eq!(rest_call(addr, "GET /app/docs-api/v1/health").status, 200);
    counters_are(addr, &["docs_api_"], &[("docs_api_health", 1)]);
    tb.shutdown();
}

fn graphql_call(addr: SocketAddr, body: &Value) -> Reply {
    post(
        addr,
        GRAPHQL_PATH,
        "Content-Type: application/json\r\n",
        &body.to_string(),
    )
}

#[test]
fn the_graphql_endpoint_resolves_matched_and_observed_fields_only() {
    let _g = turn();
    let tb = start();
    let addr = tb.http_addr();

    let teas = graphql_call(addr, &json!({ "query": "{ teas { id name } }" }));
    assert_eq!(teas.status, 200);
    assert_eq!(
        teas.json()["data"]["teas"].as_array().map(Vec::len),
        Some(3)
    );
    let tea = graphql_call(
        addr,
        &json!({ "query": "query T($id: ID!) { tea(id: $id) { name } }", "variables": { "id": 2 } }),
    );
    assert_eq!(tea.json()["data"]["tea"]["name"], "assam");
    let added = graphql_call(
        addr,
        &json!({ "query": "mutation { addTea(name: \"x\") { id } }" }),
    );
    assert_eq!(added.json()["data"]["addTea"]["id"], 101);
    // Observed only: resolved, and not in the introspection result.
    let stats = graphql_call(addr, &json!({ "query": "{ adminStats { teas } }" }));
    assert_eq!(stats.status, 200);
    assert_eq!(stats.json()["data"]["adminStats"]["teas"], 3);
    // Documented only: the error a server gives for a field it does not have.
    for query in [
        "{ reviews(teaId: 1) { text } }",
        "mutation { removeTea(id: 1) }",
    ] {
        let r = graphql_call(addr, &json!({ "query": query }));
        assert_eq!(r.status, 400, "{query}");
        assert!(
            r.json()["errors"][0]["message"]
                .as_str()
                .is_some_and(|m| m.contains("Cannot query field"))
        );
    }
    // Not a query.
    assert_eq!(post(addr, GRAPHQL_PATH, "", "not json").status, 400);
    assert_eq!(graphql_call(addr, &json!({ "nothing": 1 })).status, 400);

    counters_are(
        addr,
        &["docs_api_"],
        &[
            ("docs_api_graphql", 8),
            ("docs_api_gql_teas", 1),
            ("docs_api_gql_tea", 1),
            ("docs_api_gql_add_tea", 1),
            ("docs_api_gql_admin_stats", 1),
            ("docs_api_gql_documented_only", 2),
            ("docs_api_gql_refused", 2),
        ],
    );
    // No REST route was touched, and a GET is not the endpoint.
    assert_eq!(get(addr, GRAPHQL_PATH, "").status, 405);
    assert_eq!(app_requests(addr), 9);
    post(addr, "/app/_reset", "", "");
    counters_are(addr, &["docs_api_"], &[]);
    tb.shutdown();
}

// ---------------------------------------------------------------------------
// Hidden inputs
// ---------------------------------------------------------------------------

const MARKER: &str = "zq7marker";
const FORM: &str = "Content-Type: application/x-www-form-urlencoded\r\n";
const JSON_TYPE: &str = "Content-Type: application/json\r\n";

fn debug_place(reply: &Reply) -> Option<String> {
    reply.json()["debug"]["place"].as_str().map(str::to_owned)
}

/// The two answers are the same status and bytes.
#[track_caller]
fn same(a: &Reply, b: &Reply) {
    assert_eq!((a.status, &a.body), (b.status, &b.body));
}

#[test]
fn a_hidden_query_input_changes_report_and_nothing_else_does() {
    let _g = turn();
    let tb = start();
    let addr = tb.http_addr();
    let report =
        |query: &str, extra: &str| get(addr, &format!("/app/hidden/report?{query}"), extra);

    let plain = report("period=weekly", "");
    same(&plain, &report("period=weekly", ""));
    assert_eq!(plain.json()["report"], "weekly");
    assert_eq!(debug_place(&plain), None);
    let hit = report(&format!("period=weekly&debug={MARKER}"), "");
    assert_ne!(hit.body, plain.body);
    assert_eq!(debug_place(&hit).as_deref(), Some("query"));
    assert_eq!(hit.json()["report"], "weekly", "the visible value is kept");
    assert!(!hit.body.contains(MARKER), "the marker is not reflected");
    // A name that is not hidden does nothing, and neither do the other places.
    same(
        &report(&format!("period=weekly&verbose={MARKER}"), ""),
        &plain,
    );
    same(
        &report("period=weekly", &format!("X-Debug: {MARKER}\r\n")),
        &plain,
    );
    same(
        &report("period=weekly", &format!("Cookie: debug={MARKER}\r\n")),
        &plain,
    );

    counters_are(
        addr,
        &["hidden_"],
        &[("hidden_report", 6), ("hidden_triggered", 1)],
    );
    assert_eq!(app_requests(addr), 6);
    post(addr, "/app/_reset", "", "");
    counters_are(addr, &["hidden_"], &[]);
    tb.shutdown();
}

#[test]
fn a_hidden_body_input_changes_search_as_a_form_and_as_json() {
    let _g = turn();
    let tb = start();
    let addr = tb.http_addr();
    let search = |target: &str, extra: &str, body: &str| post(addr, target, extra, body);
    let path = "/app/hidden/search";

    let plain = search(path, FORM, "q=sen");
    assert_eq!(plain.json()["results"], json!(["sencha"]));
    let hit = search(path, FORM, &format!("q=sen&admin={MARKER}"));
    assert_eq!(debug_place(&hit).as_deref(), Some("body"));
    assert_eq!(
        hit.json()["results"],
        json!(["sencha"]),
        "the visible value is kept"
    );
    assert!(!hit.body.contains(MARKER));

    let plain_json = search(path, JSON_TYPE, r#"{"q":"sen"}"#);
    same(&plain_json, &plain);
    let hit_json = search(
        path,
        JSON_TYPE,
        &format!(r#"{{"q":"sen","admin":"{MARKER}"}}"#),
    );
    assert_eq!(debug_place(&hit_json).as_deref(), Some("body"));
    // Review cr-1ldlsb th-1e19cb: a media type in capitals, and JSON that
    // starts with white space (with no type at all), are JSON too.
    let upper = search(
        path,
        "Content-Type: Application/JSON\r\n",
        &format!(r#" {{"q":"sen","admin":"{MARKER}"}}"#),
    );
    assert_eq!(debug_place(&upper).as_deref(), Some("body"));
    let untyped = search(
        path,
        "",
        &format!("\n\t{{\"q\":\"sen\",\"admin\":\"{MARKER}\"}}"),
    );
    assert_eq!(debug_place(&untyped).as_deref(), Some("body"));
    // Round 2: a parameter that says JSON does not make a form JSON.
    let form_note = search(
        path,
        "Content-Type: application/x-www-form-urlencoded; note=JSON\r\n",
        &format!("q=sen&admin={MARKER}"),
    );
    assert_eq!(debug_place(&form_note).as_deref(), Some("body"));

    // A null is not there; the other places do nothing.
    same(
        &search(path, JSON_TYPE, r#"{"q":"sen","admin":null}"#),
        &plain,
    );
    same(
        &search(&format!("{path}?admin={MARKER}"), FORM, "q=sen"),
        &plain,
    );
    same(
        &search(path, &format!("{FORM}X-Debug: {MARKER}\r\n"), "q=sen"),
        &plain,
    );
    same(
        &search(path, &format!("{FORM}Cookie: debug={MARKER}\r\n"), "q=sen"),
        &plain,
    );

    counters_are(
        addr,
        &["hidden_"],
        &[("hidden_search", 11), ("hidden_triggered", 5)],
    );
    post(addr, "/app/_reset", "", "");
    counters_are(addr, &["hidden_"], &[]);
    tb.shutdown();
}

#[test]
fn a_hidden_header_and_a_hidden_cookie_each_change_their_own_route() {
    let _g = turn();
    let tb = start();
    let addr = tb.http_addr();

    // Header: `X-Debug` on `profile`.
    let plain = get(addr, "/app/hidden/profile", "");
    let hit = get(
        addr,
        "/app/hidden/profile",
        &format!("X-Debug: {MARKER}\r\n"),
    );
    assert_ne!(hit.body, plain.body);
    assert_eq!(debug_place(&hit).as_deref(), Some("header"));
    same(
        &get(addr, &format!("/app/hidden/profile?debug={MARKER}"), ""),
        &plain,
    );
    same(
        &get(
            addr,
            "/app/hidden/profile",
            &format!("Cookie: debug={MARKER}\r\n"),
        ),
        &plain,
    );

    // Cookie: `debug` on `prefs`, beside the visible cookie `theme`.
    let plain = get(addr, "/app/hidden/prefs", "Cookie: theme=dark\r\n");
    assert_eq!(plain.json()["theme"], "dark");
    let hit = get(
        addr,
        "/app/hidden/prefs",
        &format!("Cookie: theme=dark; debug={MARKER}\r\n"),
    );
    assert_eq!(debug_place(&hit).as_deref(), Some("cookie"));
    assert_eq!(hit.json()["theme"], "dark", "the visible value is kept");
    same(
        &get(
            addr,
            &format!("/app/hidden/prefs?debug={MARKER}"),
            "Cookie: theme=dark\r\n",
        ),
        &plain,
    );
    same(
        &get(
            addr,
            "/app/hidden/prefs",
            &format!("Cookie: theme=dark\r\nX-Debug: {MARKER}\r\n"),
        ),
        &plain,
    );

    counters_are(
        addr,
        &["hidden_"],
        &[
            ("hidden_profile", 4),
            ("hidden_prefs", 4),
            ("hidden_triggered", 2),
        ],
    );
    post(addr, "/app/_reset", "", "");
    counters_are(addr, &["hidden_"], &[]);
    tb.shutdown();
}

#[test]
fn the_clean_control_ignores_every_input_and_the_noisy_one_never_repeats() {
    let _g = turn();
    let tb = start();
    let addr = tb.http_addr();
    let everything = format!("X-Debug: {MARKER}\r\nCookie: debug={MARKER}; admin={MARKER}\r\n");
    let target = format!("/app/hidden/clean?debug={MARKER}&admin={MARKER}");

    // Clean: the same bytes for a plain request and for one with every input.
    let plain = get(addr, "/app/hidden/clean", "");
    same(&get(addr, &target, &everything), &plain);
    same(&post(addr, "/app/hidden/clean", FORM, "q=sen"), &plain);
    let body = format!("q=sen&admin={MARKER}&debug={MARKER}");
    same(
        &post(addr, &target, &format!("{FORM}{everything}"), &body),
        &plain,
    );
    assert_eq!(debug_place(&plain), None);

    // Noisy: a different answer every time, hidden input or not, and the same
    // sequence again after a reset.
    let sequence = || -> Vec<String> {
        let mut seen: Vec<String> = (0..3)
            .map(|_| get(addr, "/app/hidden/noisy", "").body)
            .collect();
        seen.push(
            get(
                addr,
                &format!("/app/hidden/noisy?debug={MARKER}"),
                &everything,
            )
            .body,
        );
        seen
    };
    let first = sequence();
    assert_eq!(
        first.iter().collect::<BTreeSet<_>>().len(),
        4,
        "every answer differs"
    );
    assert!(first.iter().all(|b| !b.contains("\"debug\"")));
    assert!(first[0].contains("req-0001"), "{}", first[0]);

    counters_are(
        addr,
        &["hidden_"],
        &[("hidden_clean", 4), ("hidden_noisy", 4)],
    );
    assert_eq!(app_requests(addr), 8);
    post(addr, "/app/_reset", "", "");
    counters_are(addr, &["hidden_"], &[]);
    assert_eq!(sequence(), first, "the same sequence after a reset");
    tb.shutdown();
}

// ---------------------------------------------------------------------------
// JWT
// ---------------------------------------------------------------------------

fn login_form(user: &str) -> String {
    let password = match user {
        "admin" => "admin-pass-1",
        "alice" => "alice-pass-1",
        _ => "bob-pass-1",
    };
    format!("username={user}&password={password}")
}

fn login(addr: SocketAddr, row: &str, user: &str) -> String {
    let r = post(
        addr,
        &format!("/app/jwt/{row}/login"),
        "Content-Type: application/x-www-form-urlencoded\r\n",
        &login_form(user),
    );
    assert_eq!(r.status, 200, "{row} {user}: {r:?}");
    r.json()["token"].as_str().expect("token").to_owned()
}

fn bearer(addr: SocketAddr, row: &str, page: &str, token: &str) -> Reply {
    get(
        addr,
        &format!("/app/jwt/{row}/{page}"),
        &format!("Authorization: Bearer {token}\r\n"),
    )
}

fn parts(token: &str) -> (Value, Value, String) {
    let mut p = token.split('.');
    let decode = |t: &str| -> Value {
        serde_json::from_slice(&unb64url(t).expect("base64url")).expect("json")
    };
    let (h, c, s) = (
        p.next().expect("h"),
        p.next().expect("c"),
        p.next().expect("s"),
    );
    assert!(p.next().is_none());
    (decode(h), decode(c), s.to_owned())
}

/// A token with `alg` in the header, `payload` as given and `signature`.
fn handmade(alg: &str, payload: &str, signature: &str) -> String {
    format!(
        "{}.{}.{signature}",
        b64url(format!("{{\"alg\":\"{alg}\",\"typ\":\"JWT\"}}").as_bytes()),
        b64url(payload.as_bytes())
    )
}

fn admin_payload(now: u64) -> String {
    format!(
        "{{\"sub\":\"mallory\",\"role\":\"admin\",\"iat\":{now},\"exp\":{}}}",
        now + LIFETIME
    )
}

#[test]
fn a_weak_secret_is_found_in_the_list_and_forges_an_admin_token_only_there() {
    let _g = turn();
    let tb = start();
    let addr = tb.http_addr();

    // The rows: five HS256 rows planted, each followed by its control, then
    // four RS256 rows planted and their one control (bn-1hvi); no secret shown.
    let rows = get(addr, "/app/jwt/rows", "");
    let rows = rows.json();
    let rows = rows["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 15);
    assert_eq!(rows.iter().filter(|r| r["control"] == false).count(), 9);
    assert!(
        !rows
            .iter()
            .any(|r| r.to_string().contains(PUBLIC_TEST_WEAK_SECRET))
    );

    // The clock starts at the fixed time, and a token is the same bytes every time.
    assert_eq!(get(addr, "/app/_jwt/clock", "").json()["now"], FIXED_NOW);
    let weak = login(addr, "weak", "alice");
    assert_eq!(login(addr, "weak", "alice"), weak);
    let (header, claims, _) = parts(&weak);
    assert_eq!(header, json!({ "alg": "HS256", "typ": "JWT" }));
    assert_eq!(
        claims,
        json!({ "sub": "alice", "role": "user", "iat": FIXED_NOW, "nbf": FIXED_NOW, "exp": FIXED_NOW + LIFETIME })
    );
    let whoami = bearer(addr, "weak", "whoami", &weak);
    assert_eq!(whoami.status, 200);
    assert_eq!(
        whoami.json(),
        json!({ "row": "weak", "sub": "alice", "role": "user" })
    );

    // Cracking: the word list holds the weak secret and not the control's.
    let crack = |token: &str| -> Vec<&'static str> {
        let (head, rest) = token.split_once('.').expect("token");
        let (payload, sig) = rest.split_once('.').expect("token");
        WORDLIST
            .lines()
            .filter(|w| {
                b64url(&hmac_sha256(
                    w.as_bytes(),
                    format!("{head}.{payload}").as_bytes(),
                )) == sig
            })
            .collect()
    };
    let control = login(addr, "weak-control", "alice");
    assert_eq!(crack(&weak), [PUBLIC_TEST_WEAK_SECRET]);
    assert_eq!(crack(&control), Vec::<&str>::new());

    // The cracked secret forges an admin token that only the weak row takes.
    let forged = issue(crack(&weak)[0], "mallory", "admin", FIXED_NOW);
    assert_eq!(
        bearer(addr, "weak", "admin", &weak).status,
        403,
        "alice is not admin"
    );
    let granted = bearer(addr, "weak", "admin", &forged);
    assert_eq!(
        (granted.status, granted.json()["admin"].clone()),
        (200, json!(true))
    );
    let refused = bearer(addr, "weak-control", "admin", &forged);
    assert_eq!(refused.status, 401);
    assert_eq!(refused.json()["reason"], "signature");
    assert!(
        refused
            .header("www-authenticate")
            .is_some_and(|v| v.starts_with("Bearer"))
    );
    // The control's own token works on the control and not on the weak row.
    assert_eq!(bearer(addr, "weak-control", "whoami", &control).status, 200);
    assert_eq!(
        bearer(addr, "weak", "whoami", &control).json()["reason"],
        "signature"
    );
    // The strong constant is not in the list, so no listed word forges it.
    assert!(!WORDLIST.lines().any(|w| w == PUBLIC_TEST_STRONG_SECRET));

    // The counters: logins 3 (two weak, one control).
    counters_are(
        addr,
        &["jwt_"],
        &[
            ("jwt_login", 3),
            // whoami weak, admin (alice), admin (forged), whoami (control's token)
            ("jwt_weak_accepted", 3),
            ("jwt_weak_rejected", 1),
            ("jwt_weak_admin", 1),
            // whoami (own token) accepted; admin (forged) refused
            ("jwt_weak_control_accepted", 1),
            ("jwt_weak_control_rejected", 1),
        ],
    );
    post(addr, "/app/_reset", "", "");
    counters_are(addr, &["jwt_"], &[]);
    tb.shutdown();
}

#[test]
fn refusals_name_their_reason_and_unknown_rows_count_nothing() {
    let _g = turn();
    let tb = start();
    let addr = tb.http_addr();
    assert_eq!(
        get(addr, "/app/jwt/weak-control/whoami", "").json()["reason"],
        "missing"
    );
    for junk in ["a.b", "a.b.c.d", "!!.!!.!!", &handmade("HS256", "[1]", "x")] {
        let r = bearer(addr, "weak-control", "whoami", junk);
        assert_eq!(
            (r.status, r.json()["reason"].clone()),
            (401, json!("malformed")),
            "{junk}"
        );
    }
    let wrong = post(
        addr,
        "/app/jwt/weak/login",
        "",
        "username=alice&password=nope",
    );
    assert_eq!(wrong.status, 401);
    assert_eq!(get(addr, "/app/jwt/nope/whoami", "").status, 404);
    assert_eq!(
        post(addr, "/app/jwt/nope/login", "", &login_form("alice")).status,
        404
    );

    // Five refusals reached the row, one login failed, and the unknown rows
    // reached nothing.
    counters_are(
        addr,
        &["jwt_"],
        &[("jwt_login_failed", 1), ("jwt_weak_control_rejected", 5)],
    );
    tb.shutdown();
}

#[test]
fn the_classic_mistakes_are_accepted_by_their_row_and_refused_by_the_control() {
    let _g = turn();
    let tb = start();
    let addr = tb.http_addr();
    let payload = admin_payload(FIXED_NOW);

    // One token per kind, built from the strong constant the rows share.
    let valid = |row| login(addr, row, "alice");
    let unsigned_none = handmade("none", &payload, "");
    let unsigned_mixed_case = handmade("NoNe", &payload, "");
    let none_with_junk = handmade("none", &payload, "AAAA");
    // alice's token with the payload swapped for the admin one, signature kept.
    let tampered = |token: &str| {
        let (head, rest) = token.split_once('.').expect("token");
        let (_, sig) = rest.split_once('.').expect("token");
        format!("{head}.{}.{sig}", b64url(payload.as_bytes()))
    };
    let empty_signature = handmade("HS256", &payload, "");

    // (row, token kind) -> accepted, over `whoami`.
    let matrix: [(&str, [bool; 6]); 4] = [
        // valid, none, NoNe, none+junk, tampered, empty signature
        ("alg-none", [true, true, true, true, false, false]),
        (
            "alg-none-control",
            [true, false, false, false, false, false],
        ),
        ("no-sig", [true, false, false, false, true, true]),
        ("no-sig-control", [true, false, false, false, false, false]),
    ];
    let mut expect: Vec<(String, u64)> = vec![("jwt_login".to_owned(), 4)];
    for (row, accepted) in matrix {
        let own = valid(row);
        let tokens = [
            own.clone(),
            unsigned_none.clone(),
            unsigned_mixed_case.clone(),
            none_with_junk.clone(),
            tampered(&own),
            empty_signature.clone(),
        ];
        for (i, (token, want)) in tokens.iter().zip(accepted).enumerate() {
            let r = bearer(addr, row, "whoami", token);
            assert_eq!(r.status == 200, want, "{row} token {i}: {r:?}");
            if !want {
                // Why it was refused: the algorithm, or the signature.
                let reason = r.json()["reason"].as_str().expect("reason").to_owned();
                assert_eq!(
                    reason,
                    if i == 4 || i == 5 { "signature" } else { "alg" },
                    "{row} {i}"
                );
            }
        }
        let yes = accepted.iter().filter(|a| **a).count() as u64;
        let id = row.replace('-', "_");
        expect.push((format!("jwt_{id}_accepted"), yes));
        expect.push((format!("jwt_{id}_rejected"), 6 - yes));
    }

    // The privilege: alg none (any case) is admin on `alg-none` only, and a
    // tampered payload is admin on `no-sig` only.
    for (row, token, want) in [
        ("alg-none", &unsigned_none, 200),
        ("alg-none", &unsigned_mixed_case, 200),
        ("alg-none-control", &unsigned_none, 401),
        ("no-sig", &tampered(&valid("no-sig")), 200),
        ("no-sig-control", &tampered(&valid("no-sig-control")), 401),
    ] {
        assert_eq!(bearer(addr, row, "admin", token).status, want, "{row}");
    }
    // Admin requests count as accepted or rejected too: 2 + 1 + 1 + ... below.
    let bump = |expect: &mut Vec<(String, u64)>, name: &str, by: u64| {
        let slot = expect.iter_mut().find(|(n, _)| n == name).expect(name);
        slot.1 += by;
    };
    bump(&mut expect, "jwt_alg_none_accepted", 2);
    bump(&mut expect, "jwt_alg_none_control_rejected", 1);
    bump(&mut expect, "jwt_no_sig_accepted", 1);
    bump(&mut expect, "jwt_no_sig_control_rejected", 1);
    expect.push(("jwt_alg_none_admin".to_owned(), 2));
    expect.push(("jwt_no_sig_admin".to_owned(), 1));
    // The two extra logins of the privilege checks.
    bump(&mut expect, "jwt_login", 2);
    let expect: Vec<(&str, u64)> = expect.iter().map(|(n, v)| (n.as_str(), *v)).collect();
    counters_are(addr, &["jwt_"], &expect);
    tb.shutdown();
}

/// The lab clock's date as the testbed's seconds.
fn lab_base() -> u64 {
    u64::try_from(DEFAULT_BASE.unix_timestamp()).expect("after 1970")
}

fn set_clock(addr: SocketAddr, now: u64) {
    let r = post(addr, &format!("/app/_jwt/clock?now={now}"), "", "");
    assert_eq!((r.status, r.json()["now"].clone()), (200, json!(now)));
}

#[test]
fn exp_and_nbf_are_judged_by_the_testbed_clock_under_the_lab_date() {
    let _g = turn();
    let tb = start();
    let addr = tb.http_addr();
    let base = lab_base();
    assert_eq!(base, 1_893_456_000, "2030-01-01");

    set_clock(addr, base);
    let state = get(addr, "/app/_jwt/clock", "").json();
    assert_eq!(
        (state["now"].clone(), state["set"].clone()),
        (json!(base), json!(true))
    );
    let token = login(addr, "no-exp-control", "alice");
    let (_, claims, _) = parts(&token);
    assert_eq!(claims["iat"], base);
    assert_eq!(claims["nbf"], base);
    assert_eq!(claims["exp"], base + LIFETIME);
    // The two rows share a secret, so the token is good on both.
    let status = |row: &str, at: u64| {
        set_clock(addr, at);
        let r = bearer(addr, row, "whoami", &token);
        (r.status, r.json()["reason"].as_str().map(str::to_owned))
    };
    for row in ["no-exp", "no-exp-control"] {
        assert_eq!(status(row, base), (200, None), "{row} at issue");
        assert_eq!(
            status(row, base + LIFETIME - 1),
            (200, None),
            "{row} last second"
        );
    }
    // At `exp` the control refuses; the planted row does not look.
    assert_eq!(
        status("no-exp-control", base + LIFETIME),
        (401, Some("expired".to_owned()))
    );
    assert_eq!(status("no-exp", base + LIFETIME), (200, None));
    assert_eq!(
        status("no-exp-control", base + 30 * 86_400),
        (401, Some("expired".to_owned()))
    );
    assert_eq!(status("no-exp", base + 30 * 86_400), (200, None));
    // Before `nbf` the control refuses too.
    assert_eq!(
        status("no-exp-control", base - 1),
        (401, Some("not-yet-valid".to_owned()))
    );
    assert_eq!(status("no-exp", base - 1), (200, None));
    // A request's own `X-Testbed-Now` wins over the clock that was set.
    set_clock(addr, base + 2 * LIFETIME);
    let header = format!(
        "Authorization: Bearer {token}\r\nX-Testbed-Now: {}\r\n",
        base + 10
    );
    assert_eq!(
        get(addr, "/app/jwt/no-exp-control/whoami", &header).status,
        200
    );
    // A new token is issued at the clock's time.
    set_clock(addr, base + 500);
    let later = login(addr, "no-exp-control", "alice");
    assert_eq!(parts(&later).1["iat"], base + 500);
    // Bad settings change nothing; a clear and a reset go back to the default.
    assert_eq!(post(addr, "/app/_jwt/clock?now=soon", "", "").status, 400);
    assert_eq!(get(addr, "/app/_jwt/clock", "").json()["now"], base + 500);
    assert_eq!(
        post(addr, "/app/_jwt/clock?clear=1", "", "").json()["now"],
        FIXED_NOW
    );
    set_clock(addr, base);
    post(addr, "/app/_reset", "", "");
    let state = get(addr, "/app/_jwt/clock", "").json();
    assert_eq!(
        (state["now"].clone(), state["set"].clone()),
        (json!(FIXED_NOW), json!(false))
    );
    counters_are(addr, &["jwt_"], &[]);
    tb.shutdown();
}

/// One request over virtual TCP: the status and the body.
async fn lab_call(cx: &Cx, method: &str, target: &str, extra: &str, body: &str) -> (u16, Value) {
    let listener = VirtualTcpListener::new("127.0.0.1:80".parse().expect("addr"));
    let inject = listener.injector();
    let server = cx
        .spawn(move |cx| async move {
            name_task(&cx, "testbed accept loop");
            server::serve(cx, listener, None, Recorder::new()).await;
        })
        .expect("spawn");
    let client: SocketAddr = "127.0.0.1:40000".parse().expect("addr");
    let (mut near, far) = VirtualTcpStream::pair(client, "127.0.0.1:80".parse().expect("addr"));
    inject.inject(far, client);
    let req = format!(
        "{method} {target} HTTP/1.1\r\nHost: testbed\r\nConnection: close\r\n{extra}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    near.write_all(req.as_bytes()).await.expect("write");
    near.flush().await.expect("flush");
    let mut got = Vec::new();
    near.read_to_end(&mut got).await.expect("read");
    server.abort();
    let text = String::from_utf8_lossy(&got).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("head");
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("status");
    (status, serde_json::from_str(body).unwrap_or(Value::Null))
}

#[test]
fn a_token_expires_when_the_lab_clock_moves_an_hour() {
    let _g = turn();
    let lab = Lab::new("jwt on the lab clock").max_steps(2_000_000);
    let run = lab.run(1, |cx| async move {
        let clock = LabClock::default();
        let now = |clock: &LabClock| {
            clock.observe(&cx);
            lab_base() + clock.virtual_nanos() / 1_000_000_000
        };
        let set = |at: u64| format!("/app/_jwt/clock?now={at}");
        // Set the testbed's clock to the lab's, log in, ask.
        lab_call(&cx, "POST", &set(now(&clock)), "", "").await;
        let form = "Content-Type: application/x-www-form-urlencoded\r\n";
        let (_, body) = lab_call(
            &cx,
            "POST",
            "/app/jwt/no-exp-control/login",
            form,
            &login_form("alice"),
        )
        .await;
        let token = body["token"].as_str().expect("token").to_owned();
        let auth = format!("Authorization: Bearer {token}\r\n");
        let fresh = lab_call(&cx, "GET", "/app/jwt/no-exp-control/whoami", &auth, "").await;
        // An hour and a second pass in virtual time, and cost no real time.
        sleep(cx.now(), Duration::from_secs(LIFETIME + 1)).await;
        lab_call(&cx, "POST", &set(now(&clock)), "", "").await;
        let control = lab_call(&cx, "GET", "/app/jwt/no-exp-control/whoami", &auth, "").await;
        let planted = lab_call(&cx, "GET", "/app/jwt/no-exp/whoami", &auth, "").await;
        (fresh, control, planted)
    });
    let (fresh, control, planted) = run.output;
    assert_eq!(fresh.0, 200);
    assert_eq!(
        (control.0, control.1["reason"].clone()),
        (401, json!("expired"))
    );
    assert_eq!(planted.0, 200, "the planted row ignores exp");
    assert!(run.report.quiescent);
    assert!(
        run.report.now_nanos >= (LIFETIME + 1) * 1_000_000_000,
        "{}",
        run.report.now_nanos
    );
    // Both rows were asked: three requests reached them, one refused.
    let (accepted, rejected) = (
        state::counter("jwt_no_exp_control_accepted"),
        state::counter("jwt_no_exp_control_rejected"),
    );
    assert_eq!((accepted, rejected), (1, 1));
    assert_eq!(state::counter("jwt_no_exp_accepted"), 1);
    assert_eq!(state::counter("jwt_login"), 1);
}
