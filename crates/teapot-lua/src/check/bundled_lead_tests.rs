//! The bundled lead rules (`bundled/lead-rules.lua`; bn-1fcx) run on built
//! flows through the passive call of the check state, as the engine runs
//! them: what each rule raises, what it never raises, and that no value from
//! the wire reaches a lead.
//!
//! The testbed pages are covered end to end by `teapot-engine`'s
//! `lab/lead_rules.rs`; these tests reach what the testbed has no page for
//! (uploads, tokens, OAuth, GraphQL), the "does not fire" cases and hostile
//! input.

#![allow(
    clippy::assert_is_empty,
    reason = "a rule that stays silent is asserted by `is_empty()`; the failing case names its rule in the message"
)]

use std::sync::mpsc;
use std::time::Duration;

use teapot_core::flow::connection::Scheme;
use teapot_core::flow::{
    Annotations, Body, Completeness, ConnectionFacts, Destination, Flow, FlowId, FlowState,
    Headers, HttpVersion, Origin, Provenance, Request, RequestLine, Response, StatusLine, Timing,
    WireBytes,
};

use super::*;
use crate::api::lead::LeadOut;
use crate::handoff::{BodyState, FlowSnapshot};
use crate::loader::bundled::ALL;
use crate::loader::{Choice, Planned, ScriptFile, check_setup, commit, prepare};
use crate::ops::{Caller, CompletionFn, JobResult};
use crate::script::{Generation, ScriptId, Source};

/// Hang guard only (rule 11).
const HANG: Duration = Duration::from_secs(30);

/// Answers every operation with nothing: the rules read the flow only.
struct Quiet;

impl OpRunner for Quiet {
    fn start(&self, _job: JobId, _op: OpId, _request: OpRequest, done: CompletionFn) {
        done(Ok(OpValue::Json(serde_json::json!({}))));
    }

    fn cancel(&self, _job: JobId) {}
}

/// A value no lead may hold.
const MARKER: &str = "TESTMARKER-secret-value-7c1e";

const SCRIPT: &str = "lead-rules";

/// Every rule of the file: id and weight.
const RULES: &[(&str, u8)] = &[
    ("lead.object-id", 6),
    ("lead.file-param", 7),
    ("lead.redirect-param", 7),
    ("lead.url-param", 6),
    ("lead.reflection", 4),
    ("lead.admin-path", 5),
    ("lead.csrf", 4),
    ("lead.upload", 5),
    ("lead.verbose-error", 4),
    ("lead.graphql-introspection", 7),
    ("lead.jwt", 4),
];

/// The bundled scripts, loaded as the engine loads them.
fn pack() -> Setup {
    Box::new(|lua: &Lua| {
        check_setup(crate::loader::bundled::LIBRARY)(lua)?;
        let files: Vec<ScriptFile> = ALL
            .iter()
            .map(|b| {
                ScriptFile::new(
                    ScriptId::new(b.name, Source::Bundled, None),
                    b.text.as_bytes().to_vec(),
                )
            })
            .collect();
        let prepared = prepare(lua, Generation(1), &files, &|| {});
        for (p, f) in prepared.iter().zip(&files) {
            assert!(p.is_ok(), "{}: {p:?}", f.id.name);
        }
        let plan: Vec<Planned> = files
            .iter()
            .map(|f| Planned {
                name: f.id.name.clone(),
                choice: Choice::New,
            })
            .collect();
        commit(lua, Generation(1), &plan).map_err(|e| mlua::Error::runtime(format!("{e:?}")))?;
        Ok(())
    })
}

/// A flow to judge: `GET` of `target` on a shop, answered `200` with an
/// HTML page, unless a builder says otherwise.
#[derive(Clone)]
struct Case {
    host: &'static str,
    method: &'static str,
    target: String,
    request: Vec<(String, String)>,
    request_body: Vec<u8>,
    /// The completeness of a request body that is not whole.
    request_cut: Option<Completeness>,
    status: u16,
    response: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Case {
    fn get(target: &str) -> Self {
        Self {
            host: "shop.example.com",
            method: "GET",
            target: target.to_owned(),
            request: Vec::new(),
            request_body: Vec::new(),
            request_cut: None,
            status: 200,
            response: vec![(
                "Content-Type".to_owned(),
                "text/html; charset=utf-8".to_owned(),
            )],
            body: b"<html><body>hello</body></html>".to_vec(),
        }
    }

    fn post(target: &str, content_type: &str, body: &[u8]) -> Self {
        let mut c = Self::get(target);
        c.method = "POST";
        c.request
            .push(("Content-Type".to_owned(), content_type.to_owned()));
        c.request_body = body.to_vec();
        c
    }

    fn header(mut self, name: &str, value: &str) -> Self {
        self.request.push((name.to_owned(), value.to_owned()));
        self
    }

    fn status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }

    fn answer(mut self, content_type: &str, body: impl AsRef<[u8]>) -> Self {
        self.response = vec![("Content-Type".to_owned(), content_type.to_owned())];
        self.body = body.as_ref().to_vec();
        self
    }

    fn reply_header(mut self, name: &str, value: &str) -> Self {
        self.response.push((name.to_owned(), value.to_owned()));
        self
    }
}

fn snapshot(c: &Case) -> FlowSnapshot {
    let timing: Timing = serde_json::from_str(
        r#"{"start":"2026-11-19T10:00:00Z","headers_done":null,"body_done":null}"#,
    )
    .expect("timing");
    let headers = |list: &[(String, String)]| -> Headers {
        let mut h = Headers::default();
        for (n, v) in list {
            h.push(n.as_str(), v.as_bytes().to_vec());
        }
        h
    };
    FlowSnapshot {
        flow: Flow {
            http_version: None,
            h2_stream: None,
            id: FlowId(7),
            state: FlowState::Complete,
            origin: Origin::Proxy,
            parent: None,
            provenance: Provenance::Relayed,
            destination: Some(Destination {
                scheme: Scheme::Https,
                host: c.host.to_owned(),
                port: 443,
            }),
            connection: ConnectionFacts::default(),
            request: Request {
                line: Some(RequestLine {
                    method: c.method.into(),
                    target: c.target.as_str().into(),
                    version: HttpVersion::Http11,
                }),
                headers: headers(&c.request),
                body: c.request_cut.map(|completeness| {
                    let mut b = Body::complete_bytes(c.request_body.clone());
                    b.completeness = completeness;
                    b
                }),
                trailers: None,
                raw_head: WireBytes::default(),
                anomalies: vec![],
                timing: timing.clone(),
            },
            request_sent: None,
            response: Some(Response {
                line: Some(StatusLine {
                    version: HttpVersion::Http11,
                    status: c.status,
                    reason: "".into(),
                }),
                headers: headers(&c.response),
                body: None,
                trailers: None,
                raw_head: WireBytes::default(),
                anomalies: vec![],
                timing,
            }),
            response_sent: None,
            tunnel: None,
            websocket: None,
            error: None,
            annotations: Annotations::default(),
        },
        request_body: if c.request_body.is_empty() {
            BodyState::None
        } else {
            BodyState::Buffered {
                decoded: c.request_body.clone(),
                raw: None,
            }
        },
        response_body: if c.body.is_empty() {
            BodyState::None
        } else {
            BodyState::Buffered {
                decoded: c.body.clone(),
                raw: None,
            }
        },
        in_scope: true,
    }
}

/// What a rule returned for one flow.
type Raised = Vec<(String, LeadOut)>;

/// Runs every rule of the file on `case`, as passive calls.
fn judge(case: &Case) -> Raised {
    let host = CheckHost::start(Limits::default(), Arc::new(Quiet), pack()).expect("start");
    let flow = Arc::new(snapshot(case));
    let mut out = Vec::new();
    for (n, (rule, _)) in RULES.iter().enumerate() {
        let (tx, rx) = mpsc::channel::<(JobId, JobResult)>();
        let id = JobId(n as u64 + 1);
        host.submit(Job {
            id,
            kind: JobKind::Passive(Box::new(PassiveCall {
                script: SCRIPT.to_owned(),
                check: (*rule).to_owned(),
                flow: Arc::clone(&flow),
                instructions: 1_000_000,
                read_only_commands: Arc::from(Vec::<String>::new()),
                open: None,
            })),
            caller: Caller {
                script: Some(SCRIPT.to_owned()),
                depth: 0,
            },
            done: Box::new(move |r| {
                let _ = tx.send((id, r));
            }),
        })
        .expect("queued");
        let (_, result) = rx.recv_timeout(HANG).expect("done");
        let value = result.unwrap_or_else(|e| panic!("{rule}: {e:?}"));
        let list = value.as_array().cloned().unwrap_or_default();
        for item in &list {
            let lead = LeadOut::from_json(item).unwrap_or_else(|| panic!("{rule}: {item}"));
            out.push(((*rule).to_owned(), lead));
        }
    }
    host.stop();
    out
}

/// The rules that raised, in the order of [`RULES`], each once per lead.
fn fired(raised: &Raised) -> Vec<&str> {
    raised.iter().map(|(r, _)| r.as_str()).collect()
}

/// The leads of `rule`.
fn of<'a>(raised: &'a Raised, rule: &str) -> Vec<&'a LeadOut> {
    raised
        .iter()
        .filter(|(r, _)| r == rule)
        .map(|(_, l)| l)
        .collect()
}

fn points(raised: &Raised, rule: &str) -> Vec<String> {
    of(raised, rule)
        .iter()
        .map(|l| {
            l.point
                .as_ref()
                .map_or_else(String::new, ToString::to_string)
        })
        .collect()
}

/// Every word a follow-up may hold: nothing the shell would read as more.
fn shell_safe(command: &str) -> bool {
    command.starts_with("teapot ")
        && command
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " _./:@%+=,-'".contains(c))
}

#[test]
fn the_file_loads_and_registers_each_rule_once_with_a_weight() {
    let host = CheckHost::start(Limits::default(), Arc::new(Quiet), pack()).expect("start");
    host.stop();
    // The registrations as the loader reports them.
    let lua = Lua::new();
    check_setup(crate::loader::bundled::LIBRARY)(&lua).expect("setup");
    let file = ScriptFile::new(
        ScriptId::new(SCRIPT, Source::Bundled, None),
        ALL.iter()
            .find(|b| b.name == SCRIPT)
            .expect("bundled")
            .text
            .as_bytes()
            .to_vec(),
    );
    let regs = prepare(&lua, Generation(1), &[file], &|| {})
        .remove(0)
        .expect("loads")
        .leads;
    let mut seen: Vec<(&str, u8)> = regs.iter().map(|r| (r.id.as_str(), r.weight)).collect();
    seen.sort_unstable();
    let mut want = RULES.to_vec();
    want.sort_unstable();
    assert_eq!(seen, want);
    for r in &regs {
        assert!(r.title.len() <= 120 && !r.title.contains('\n'), "{}", r.id);
    }
    // The rarer, more telling signals weigh more than the common ones.
    let w = |id: &str| regs.iter().find(|r| r.id == id).expect(id).weight;
    for (rare, common) in [
        ("lead.file-param", "lead.reflection"),
        ("lead.redirect-param", "lead.reflection"),
        ("lead.redirect-param", "lead.csrf"),
        ("lead.graphql-introspection", "lead.verbose-error"),
        ("lead.object-id", "lead.reflection"),
    ] {
        assert!(w(rare) > w(common), "{rare} {common}");
    }
}

#[test]
fn an_ordinary_page_gives_no_lead() {
    for target in [
        "/",
        "/about",
        "/blog/2024/05/how-we-make-tea",
        "/products/green-tea",
        "/search?q=tea",
        "/list?page=2&limit=20&sort=price&order=asc",
        "/page/3",
        "/static/img/1.png",
        "/shop?sessionid=abc123def456&utm_source=news&lang=en",
    ] {
        let raised = judge(&Case::get(target));
        assert!(raised.is_empty(), "{target}: {:?}", fired(&raised));
    }
}

// ---- lead.object-id -------------------------------------------------------------------

#[test]
fn an_object_id_in_a_path_a_query_or_a_body_is_a_lead_that_shows_no_value() {
    let raised = judge(&Case::get("/orders/1001"));
    assert_eq!(fired(&raised), ["lead.object-id"]);
    let l = of(&raised, "lead.object-id")[0];
    assert_eq!(l.point.as_ref().expect("point").to_string(), "path:2");
    assert!(l.detail.contains("numeric object ID"), "{}", l.detail);
    assert!(!l.detail.contains("1001"), "{}", l.detail);
    assert_eq!(
        l.follow_up.as_deref(),
        Some("teapot authz compare host:shop.example.com path:/orders --sessions anon")
    );

    let raised = judge(&Case::get("/account/view?id=42&page=2&user=1001"));
    assert_eq!(
        points(&raised, "lead.object-id"),
        ["query:id", "query:user"]
    );
    // The path in the follow-up is words only: no ID, no token.
    let f = of(&raised, "lead.object-id")[0]
        .follow_up
        .clone()
        .expect("follow-up");
    assert_eq!(
        f,
        "teapot authz compare host:shop.example.com path:/account/view --sessions anon"
    );

    let raised = judge(&Case::get(
        "/files?ref=0f8fad5b-d9cb-469f-a165-70867728950e",
    ));
    assert_eq!(points(&raised, "lead.object-id"), ["query:ref"]);
    assert!(of(&raised, "lead.object-id")[0].detail.contains("UUID"));

    let raised = judge(&Case::get("/doc?docId=MTAwMQ=="));
    assert_eq!(points(&raised, "lead.object-id"), ["query:docId"]);
    assert!(of(&raised, "lead.object-id")[0].detail.contains("encoded"));

    let raised = judge(&Case::post(
        "/api/update",
        "application/x-www-form-urlencoded",
        b"customer_id=77&note=hello",
    ));
    assert_eq!(points(&raised, "lead.object-id"), ["body:customer_id"]);

    let raised = judge(&Case::post(
        "/api/update",
        "application/json",
        br#"{"user":{"id":5},"note":"hi"}"#,
    ));
    assert_eq!(points(&raised, "lead.object-id"), ["body:user.id"]);
    assert_eq!(
        of(&raised, "lead.object-id")[0].follow_up.as_deref(),
        Some("teapot authz compare host:shop.example.com path:/api/update --sessions anon")
    );
}

#[test]
fn a_number_that_is_not_an_object_reference_is_not_a_lead() {
    for target in [
        "/list?id=abc",
        "/list?id=1700000000",
        "/list?sessionid=12345",
        "/list?token=98765&csrf_id=12",
        "/list?offset=40&limit=10&size=20",
        "/blog/page/2",
        "/v2/orders",
        "/files/1.png",
        "/orders/1001.json",
    ] {
        let raised = judge(&Case::get(target));
        assert!(
            of(&raised, "lead.object-id").is_empty(),
            "{target}: {:?}",
            points(&raised, "lead.object-id")
        );
    }
    // An answer of "no such thing" says nothing about the ID.
    let raised = judge(&Case::get("/orders/1001").status(404));
    assert!(of(&raised, "lead.object-id").is_empty());
}

// ---- lead.file-param ------------------------------------------------------------------

#[test]
fn a_parameter_that_takes_a_file_name_is_a_lead_with_a_traversal_follow_up() {
    let raised = judge(&Case::get("/download?file=report.pdf"));
    assert_eq!(points(&raised, "lead.file-param"), ["query:file"]);
    assert_eq!(
        of(&raised, "lead.file-param")[0].follow_up.as_deref(),
        Some("teapot fuzz start 7 --at query:file --payloads list:traversal")
    );
    // Any name, once the value climbs out of a directory.
    let raised = judge(&Case::get("/x?q=..%2F..%2Fetc%2Fpasswd"));
    assert_eq!(points(&raised, "lead.file-param"), ["query:q"]);
    // `name` is a file only when the value says so.
    let raised = judge(&Case::get("/files/read?name=readme.txt"));
    assert_eq!(points(&raised, "lead.file-param"), ["query:name"]);
    let raised = judge(&Case::post(
        "/export",
        "application/x-www-form-urlencoded",
        b"template=invoice.html",
    ));
    assert_eq!(points(&raised, "lead.file-param"), ["body:template"]);
    assert_eq!(
        of(&raised, "lead.file-param")[0].follow_up.as_deref(),
        Some("teapot fuzz start 7 --at form:template --payloads list:traversal")
    );
}

#[test]
fn a_name_a_number_or_a_url_is_not_a_file() {
    for target in [
        "/x?name=john.smith",
        "/x?name=Alice",
        "/x?file=2",
        "/x?page=2",
        "/x?page=home",
        "/x?q=report.pdf",
        "/x?file=https%3A%2F%2Fexample.invalid%2Fa.png",
    ] {
        let raised = judge(&Case::get(target));
        assert!(
            of(&raised, "lead.file-param").is_empty(),
            "{target}: {:?}",
            points(&raised, "lead.file-param")
        );
    }
}

// ---- lead.redirect-param and lead.url-param ----------------------------------------------

#[test]
fn a_redirect_a_parameter_drives_is_a_lead_and_is_not_also_a_url_lead() {
    let go = Case::get("/go?url=https%3A%2F%2Fother.example%2Fx")
        .status(302)
        .reply_header("Location", "https://other.example/x");
    let raised = judge(&go);
    assert_eq!(points(&raised, "lead.redirect-param"), ["query:url"]);
    assert!(of(&raised, "lead.url-param").is_empty());
    assert_eq!(
        of(&raised, "lead.redirect-param")[0].follow_up.as_deref(),
        Some("teapot flows replay 7 --set query:url=https://example.invalid/")
    );
    // A path on the same site counts the same.
    let local = Case::get("/go?next=%2Fdashboard")
        .status(302)
        .reply_header("Location", "/dashboard");
    assert_eq!(
        points(&judge(&local), "lead.redirect-param"),
        ["query:next"]
    );
    // A fixed redirect, or the same parameter on a page that does not
    // redirect, is not driven by it.
    let fixed = Case::get("/go?next=%2Fdashboard")
        .status(302)
        .reply_header("Location", "/home"); // skip-guard: test data: a path given to the code under test, never looked up here
    assert!(of(&judge(&fixed), "lead.redirect-param").is_empty());
    let page = Case::get("/go?next=%2Fdashboard");
    assert!(of(&judge(&page), "lead.redirect-param").is_empty());
}

#[test]
fn a_parameter_that_takes_a_url_is_a_lead() {
    for (target, point) in [
        (
            "/fetch?url=http%3A%2F%2Fexample.invalid%2Ffeed",
            "query:url",
        ),
        ("/login?returnTo=%2Faccount%2Fhome", "query:returnTo"),
        ("/thumb?src=https%3A%2F%2Fimg.example%2Fa.png", "query:src"),
        ("/x?ref=https%3A%2F%2Fexample.invalid%2F", "query:ref"),
    ] {
        let raised = judge(&Case::get(target));
        assert_eq!(points(&raised, "lead.url-param"), [point], "{target}");
        assert!(
            of(&raised, "lead.url-param")[0]
                .follow_up
                .as_deref()
                .is_some_and(|f| f.starts_with("teapot flows replay 7 --set ")),
            "{target}"
        );
    }
    for target in [
        "/x?next=2",
        "/x?url=",
        "/x?q=a%2Fb",
        "/x?to=bob",
        "/x?host=shop",
    ] {
        let raised = judge(&Case::get(target));
        assert!(
            of(&raised, "lead.url-param").is_empty(),
            "{target}: {:?}",
            points(&raised, "lead.url-param")
        );
    }
}

// ---- lead.reflection --------------------------------------------------------------------

#[test]
fn an_echoed_value_is_a_lead_and_the_value_is_not_in_it() {
    let echo =
        Case::get("/search?q=teapotvalue").answer("text/html", "<p>Results for teapotvalue</p>");
    let raised = judge(&echo);
    assert_eq!(fired(&raised), ["lead.reflection"]);
    let l = of(&raised, "lead.reflection")[0];
    assert!(l.detail.contains("as sent"), "{}", l.detail);
    assert!(!l.detail.contains("teapotvalue"));
    assert_eq!(
        l.follow_up.as_deref(),
        Some("teapot scan start 7 --checks xss.reflected")
    );
    // Escaped is still echoed; the lead says so.
    let escaped = Case::get("/search?q=%3Cb%3Eteapot")
        .answer("text/html", "<p>Results for &lt;b&gt;teapot</p>");
    let raised = judge(&escaped);
    assert_eq!(points(&raised, "lead.reflection"), ["query:q"]);
    assert!(
        of(&raised, "lead.reflection")[0]
            .detail
            .contains("HTML-escaped")
    );
    // A JSON answer, and a form field.
    let json = Case::post(
        "/api/echo",
        "application/x-www-form-urlencoded",
        b"note=teapotvalue",
    )
    .answer("application/json", r#"{"note":"teapotvalue"}"#);
    assert_eq!(points(&judge(&json), "lead.reflection"), ["body:note"]);
}

#[test]
fn a_value_the_page_would_hold_anyway_is_not_a_reflection() {
    let page = |target: &str, body: &str| Case::get(target).answer("text/html", body);
    for (target, body) in [
        ("/search?q=tea", "<p>tea</p>"),
        ("/list?sort=desc", "<p>desc</p>"),
        ("/list?view=home", "<p>home</p>"),
        ("/list?year=2024", "<p>2024</p>"),
        ("/search?q=teapotvalue", "<p>nothing found</p>"),
        ("/x?next=true", "true true true"),
    ] {
        let raised = judge(&page(target, body));
        assert!(
            of(&raised, "lead.reflection").is_empty(),
            "{target}: {:?}",
            fired(&raised)
        );
    }
    // A redirect, a file and an empty answer are not pages that echo.
    let redirect = Case::get("/search?q=teapotvalue")
        .status(302)
        .reply_header("Location", "/search/teapotvalue");
    assert!(of(&judge(&redirect), "lead.reflection").is_empty());
    let image = Case::get("/search?q=teapotvalue").answer("image/png", "teapotvalue");
    assert!(of(&judge(&image), "lead.reflection").is_empty());
    // A value that is part of the address the page was fetched from.
    let path = Case::get("/teapotvalue?q=teapotvalue").answer("text/html", "teapotvalue");
    assert!(of(&judge(&path), "lead.reflection").is_empty());
}

// ---- lead.admin-path --------------------------------------------------------------------

#[test]
fn admin_debug_and_internal_paths_that_answer_are_leads() {
    for (target, status) in [
        ("/admin/users", 200),
        ("/administrator", 200),
        ("/app/admin/settings", 403),
        ("/debug/vars", 200),
        ("/actuator/env", 401),
        ("/internal/health", 200),
        ("/api/beta/orders", 200),
    ] {
        let raised = judge(&Case::get(target).status(status));
        assert_eq!(fired(&raised), ["lead.admin-path"], "{target} {status}");
        let f = of(&raised, "lead.admin-path")[0]
            .follow_up
            .clone()
            .expect("follow-up");
        assert!(
            f.starts_with("teapot authz compare host:shop.example.com path:/"),
            "{f}"
        );
        assert!(f.ends_with(" --sessions anon"), "{f}");
    }
    let raised = judge(&Case::get("/admin/users"));
    assert_eq!(
        of(&raised, "lead.admin-path")[0].follow_up.as_deref(),
        Some("teapot authz compare host:shop.example.com path:/admin --sessions anon")
    );
}

#[test]
fn a_path_that_only_sounds_like_admin_is_not_a_lead() {
    for (target, status) in [
        ("/admin/users", 404),
        ("/blog/administration-of-tea", 200),
        ("/products/administer", 200),
        ("/team/admins-guide", 200),
        ("/docs/debugging-tips", 200),
        ("/static/admin.css", 200),
        ("/api/orders", 200),
    ] {
        let raised = judge(&Case::get(target).status(status));
        assert!(
            of(&raised, "lead.admin-path").is_empty(),
            "{target} {status}"
        );
    }
}

// ---- lead.csrf --------------------------------------------------------------------------

#[test]
fn a_state_changing_form_post_with_a_cookie_and_no_token_is_a_lead() {
    let post = Case::post(
        "/account/email",
        "application/x-www-form-urlencoded",
        b"email=a%40b.example",
    )
    .header("Cookie", &format!("session={MARKER}"));
    let raised = judge(&post);
    assert_eq!(fired(&raised), ["lead.csrf"]);
    let l = of(&raised, "lead.csrf")[0];
    assert_eq!(
        l.follow_up.as_deref(),
        Some("teapot flows replay 7 --header 'Origin: https://attacker.invalid'")
    );
    assert!(!l.detail.contains(MARKER));
}

#[test]
fn a_post_with_a_defence_or_without_a_session_is_not_a_csrf_lead() {
    let base = || {
        Case::post(
            "/account/email",
            "application/x-www-form-urlencoded",
            b"email=a%40b.example",
        )
        .header("Cookie", "session=abc")
    };
    let cases: Vec<(&str, Case)> = vec![
        ("no cookie", {
            let mut c = base();
            c.request.retain(|(n, _)| n != "Cookie");
            c
        }),
        ("bearer token", base().header("Authorization", "Bearer abc.def.ghi")),
        ("csrf header", base().header("X-CSRF-Token", "t0k3n")),
        ("xsrf header", base().header("X-XSRF-TOKEN", "t0k3n")),
        ("requested-with", base().header("X-Requested-With", "XMLHttpRequest")),
        (
            "token in the form",
            Case::post(
                "/account/email",
                "application/x-www-form-urlencoded",
                b"email=a&csrf_token=zzz",
            )
            .header("Cookie", "session=abc"),
        ),
        (
            "token in a multipart body",
            Case::post(
                "/account/email",
                "multipart/form-data; boundary=x",
                b"--x\r\nContent-Disposition: form-data; name=\"authenticity_token\"\r\n\r\nzz\r\n--x--",
            )
            .header("Cookie", "session=abc"),
        ),
        (
            "json",
            Case::post("/api/email", "application/json", br#"{"email":"a@b.example"}"#)
                .header("Cookie", "session=abc"),
        ),
        ("login", {
            let mut c = base();
            c.target = "/login".to_owned();
            c
        }),
        ("refused", base().status(403)),
        ("a read", {
            let mut c = base();
            c.method = "GET";
            c
        }),
    ];
    for (what, case) in cases {
        let raised = judge(&case);
        assert!(of(&raised, "lead.csrf").is_empty(), "{what}");
    }
}

/// bn-1ijdw: that no defence is there shows only in a body read whole, and
/// what a field holds only when the field has ended.
#[test]
fn a_cut_form_says_nothing_of_a_token_or_of_its_last_field() {
    let post = |body: &str, cut| {
        let mut c = Case::post(
            "/account/email",
            "application/x-www-form-urlencoded",
            body.as_bytes(),
        )
        .header("Cookie", "session=abc");
        c.request_cut = cut;
        c
    };
    let raised = |body: &str, cut| {
        let leads = judge(&post(body, cut));
        fired(&leads)
            .iter()
            .map(|&r| r.to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        raised("a=1&order=1001", None),
        ["lead.object-id", "lead.csrf"]
    );
    assert!(raised("a=1&order=1001-draft-copy&csrf_token=zz", None).is_empty());
    for cut in [Completeness::Interrupted, Completeness::Truncated] {
        assert!(raised("a=1&order=1001", Some(cut)).is_empty(), "{cut:?}");
        // Further up it has ended.
        assert_eq!(
            raised("order=1001&a=1", Some(cut)),
            ["lead.object-id"],
            "{cut:?}"
        );
    }
}

/// bn-1ijdw: an upload is read by its bytes, and behind the first 64 KiB by
/// the heads of its parts.
#[test]
fn a_token_anywhere_in_an_upload_is_seen_and_a_body_not_read_whole_is_no_lead() {
    let part = |name: &str, value: &[u8]| {
        let mut p =
            format!("--x\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n").into_bytes();
        p.extend_from_slice(value);
        p.extend_from_slice(b"\r\n");
        p
    };
    let leads = |parts: &[Vec<u8>], ctype: &str| {
        let mut body = parts.concat();
        body.extend_from_slice(b"--x--\r\n");
        let c = Case::post("/profile/avatar", ctype, &body).header("Cookie", "session=abc");
        of(&judge(&c), "lead.csrf").len()
    };
    let form = "multipart/form-data; boundary=x";
    let (jpeg, large) = (
        b"\xff\xd8\xff\xe0\x00\x10JFIF".to_vec(),
        vec![b'y'; 100_000],
    );
    let token = || part("csrf_token", b"zz");
    for file in [&jpeg, &large] {
        assert_eq!(leads(&[token(), part("doc", file)], form), 0);
        assert_eq!(leads(&[part("doc", file), token()], form), 0);
        assert_eq!(leads(&[part("doc", file)], form), 1, "there is none");
    }
    // However many parts there are, and in any other body.
    let many = |n: usize| (0..n).map(|_| part("doc", b"y")).collect::<Vec<_>>();
    assert_eq!(leads(&many(64), form), 1);
    assert_eq!(leads(&many(65), form), 1);
    let field = [b"a=".to_vec(), large].concat();
    assert_eq!(leads(&[field], "application/x-www-form-urlencoded"), 1);
}

/// A multipart body with the boundary `x`: each part's head and content.
fn multipart(parts: &[(&str, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    for (head, content) in parts {
        body.extend_from_slice(b"--x\r\n");
        body.extend_from_slice(head.as_bytes());
        body.extend_from_slice(b"\r\n\r\n");
        body.extend_from_slice(content);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(b"--x--\r\n");
    body
}

/// The leads of `rule` on an upload with `body`, sent with a session.
fn on_upload(rule: &str, ctype: &str, body: &[u8]) -> Vec<LeadOut> {
    let c = Case::post("/profile/avatar", ctype, body).header("Cookie", "session=s");
    of(&judge(&c), rule).into_iter().cloned().collect()
}

const FORM: &str = "multipart/form-data; boundary=x";

/// th-gafkz2: only the name of a real part shows an anti-forgery field: not
/// what a file holds, whatever it looks like, nor what a file is called.
#[test]
fn nothing_but_a_fields_name_is_an_anti_forgery_field() {
    let photo = "Content-Disposition: form-data; name=\"photo\"; filename=\"a.jpg\"";
    let csrf = |parts: &[(&str, &[u8])]| on_upload("lead.csrf", FORM, &multipart(parts)).len();
    let far = vec![b'A'; 65_536];
    let line = b"\nContent-Disposition: form-data; name=\"csrf_token\"\n";
    let crlf = b"\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\n\r\nzz";
    let other = b"\nContent-Disposition: form-data; name=\"note\"\n".repeat(65);
    for (what, file) in [
        ("a line in it", [&far[..], line].concat()),
        ("a whole head in it", [&far[..], crlf].concat()),
        ("65 such lines", [&far[..], &other].concat()),
        ("the word, near the start", b"\xff a csrf note".to_vec()),
        ("a longer boundary", [&b"\r\n--xZ"[..], crlf].concat()),
        (
            "a boundary within a line",
            [&b"\r\nis --x"[..], crlf].concat(),
        ),
        (
            "a boundary behind a bare newline",
            [&b"\n--x"[..], crlf].concat(),
        ),
    ] {
        assert_eq!(csrf(&[(photo, &file)]), 1, "{what}");
        let token = "Content-Disposition: form-data; name=\"csrf_token\"";
        assert_eq!(
            csrf(&[(photo, &file), (token, b"zz")]),
            0,
            "{what}, and one"
        );
    }
    for (head, leads) in [
        (
            "Content-Disposition: form-data; name=\"avatar\"; filename=\"csrf.png\"",
            1,
        ),
        (
            "Content-Disposition: form-data; filename=\"a; name=csrf\"; name=\"avatar\"",
            1,
        ),
        (
            "Content-Disposition: form-data; filename=\"a\\\"; name=csrf\"; name=\"avatar\"",
            1,
        ),
        (
            "X-Note: csrf\r\nContent-Disposition: form-data; name=\"avatar\"",
            1,
        ),
        ("content-disposition: form-data; name=csrf_token", 0),
        (
            "Content-Type: text/plain\r\nContent-Disposition: form-data;\r\n\tname=\"csrf\"",
            0,
        ),
        ("Content-Disposition: form-data; name=\"user[_csrf]\"", 0),
        // As in a form that is not multipart.
        ("Content-Disposition: form-data; name=\"_token\"", 0),
    ] {
        assert_eq!(csrf(&[(photo, &far), (head, b"DATA")]), leads, "{head}");
    }
}

/// th-2491rn: only a real boundary counts, so nothing in a part hides the
/// parts behind it.
#[test]
fn an_upload_behind_anything_a_part_may_hold_is_a_lead() {
    let note = "Content-Disposition: form-data; name=\"note\"";
    let avatar = "Content-Disposition: form-data; name=\"avatar\"; filename=\"pic.jpg\"";
    let points = |ctype: &str, body: &[u8]| -> Vec<String> {
        on_upload("lead.upload", ctype, body)
            .iter()
            .map(|l| {
                l.point
                    .as_ref()
                    .map_or_else(String::new, ToString::to_string)
            })
            .collect()
    };
    let padded = |n: usize| format!("X-Pad: {}\r\n{avatar}", "p".repeat(n));
    let named = |name: &str| avatar.replace("pic.jpg", name);
    for (what, parts) in [
        (
            "63 longer ones",
            vec![
                (note.to_owned(), b"\n--xZ".repeat(63)),
                (avatar.to_owned(), vec![]),
            ],
        ),
        (
            "many more",
            vec![
                (note.to_owned(), b"\r\n--xZ\r\n--x-\r\na --x".repeat(5_000)),
                (avatar.to_owned(), vec![]),
            ],
        ),
        ("a head of 1,100 bytes", vec![(padded(1_100), vec![])]),
        (
            "a lone return in the head",
            vec![(format!("X-A: a\rb\r\n{avatar}"), vec![])],
        ),
        (
            "another in the value",
            vec![(avatar.replace("; filename", ";\rfilename"), vec![])],
        ),
        (
            "a file name of 85 characters",
            vec![(named(&format!("{}.jpg", "写".repeat(85))), vec![])],
        ),
        (
            "a quote in the file name",
            vec![(named("a\\\"b.jpg"), vec![])],
        ),
    ] {
        let parts: Vec<(&str, &[u8])> = parts
            .iter()
            .map(|(h, c)| (h.as_str(), c.as_slice()))
            .collect();
        assert_eq!(points(FORM, &multipart(&parts)), ["body:avatar"], "{what}");
    }
    // Behind the last boundary there is no part.
    let mut body = multipart(&[(note, b"hi")]);
    body.extend_from_slice(&multipart(&[(avatar, b"")]));
    assert!(points(FORM, &body).is_empty());
    // As other clients write it: blanks behind the boundary, text before the
    // first, bare newlines, a boundary that is a pattern.
    let body = String::from_utf8(multipart(&[(note, b"hi"), (avatar, b"DATA")])).expect("text");
    for (ctype, body) in [
        (FORM, body.replace("--x\r\n", "--x \t\r\n")),
        (FORM, format!("see --x\r\n{body}")),
        (FORM, body.replace('\r', "")),
        (
            "multipart/form-data; boundary=\"a+(b.c)?'\"",
            body.replace("--x", "--a+(b.c)?'"),
        ),
    ] {
        assert_eq!(
            points(ctype, body.as_bytes()),
            ["body:avatar"],
            "{ctype}: {body}"
        );
    }
}

/// th-3rflpz: a form is a form, whatever words a parameter of its type holds.
#[test]
fn a_form_with_another_type_in_a_parameter_is_still_a_form() {
    for ctype in [
        "application/x-www-form-urlencoded; note=\"multipart/form-data\"",
        "application/x-www-form-urlencoded; note=multipart/form-data",
        "application/x-www-form-urlencoded; note=\"application/json\"",
        "Application/X-WWW-Form-Urlencoded ; charset=utf-8",
    ] {
        let post = |body: &[u8]| {
            let c = Case::post("/profile/avatar", ctype, body).header("Cookie", "session=s");
            let raised = judge(&c);
            fired(&raised)
                .iter()
                .map(|&r| r.to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(post(b"amount=1"), ["lead.csrf"], "{ctype}");
        assert_eq!(post(b"order=1001&_token=zz"), ["lead.object-id"], "{ctype}");
    }
}

/// The same for the boundary: another parameter's text does not name it.
#[test]
fn a_boundary_within_another_parameter_is_not_the_boundary() {
    let avatar = "Content-Disposition: form-data; name=\"avatar\"; filename=\"pic.jpg\"";
    let token = "Content-Disposition: form-data; name=\"csrf\"";
    for ctype in [
        "multipart/form-data; a=\"; boundary=a\"; boundary=x",
        "multipart/form-data; a=\"\\\"; boundary=a\"; boundary=\"x\"",
        "Multipart/Form-Data;note=\"application/json\";BOUNDARY=x",
    ] {
        let raised =
            |rule, parts: &[(&str, &[u8])]| on_upload(rule, ctype, &multipart(parts)).len();
        assert_eq!(raised("lead.upload", &[(avatar, b"")]), 1, "{ctype}");
        assert_eq!(raised("lead.csrf", &[(avatar, b"")]), 1, "{ctype}");
        assert_eq!(
            raised("lead.csrf", &[(avatar, b""), (token, b"")]),
            0,
            "{ctype}"
        );
    }
    // No boundary at all: there is no part, so no file and no field.
    for ctype in [
        "multipart/form-data; a=\"; boundary=x\"",
        "multipart/form-data; boundary=",
    ] {
        let body = multipart(&[(avatar, b"")]);
        assert_eq!(on_upload("lead.csrf", ctype, &body).len(), 1, "{ctype}");
        assert!(on_upload("lead.upload", ctype, &body).is_empty(), "{ctype}");
    }
}

/// And for a response.
#[test]
fn a_response_is_read_by_its_media_type_alone() {
    let trace = "\tat com.example.shop.OrderService.total(OrderService.java:88)\n";
    let schema = r#"{"data":{"__schema":{"queryType":{"name":"Query"}}}}"#;
    for (kind, body, leads) in [
        ("text/html; note=json", trace, 1),
        ("image/png; note=\"text/html\"", trace, 0),
        ("application/octet-stream; name=\"a.json\"", schema, 0),
        (
            "Application/GraphQL-Response+JSON; charset=utf-8",
            schema,
            1,
        ),
    ] {
        let raised = judge(&Case::get("/x").answer(kind, body));
        assert_eq!(raised.len(), leads, "{kind}: {raised:?}");
    }
}

/// th-brec54: nothing a client sends in front of it hides a lead: whatever is
/// limited, these are past it.
#[test]
fn no_number_and_no_length_hides_a_lead() {
    let photo = "Content-Disposition: form-data; name=\"photo\"; filename=\"a.jpg\"";
    let note = "Content-Disposition: form-data; name=\"note\"";
    let token = "Content-Disposition: form-data; name=\"csrf_token\"";
    let quoted = |n: usize| " p=\"x\";".repeat(n);
    let padded = |head: &str| format!("X-Pad: {}\r\n{head}", "p".repeat(70_000));
    let boundary = "b".repeat(1_000);
    let is = |what: &str, ctype: &str, body: &[u8], csrf: usize, upload: usize| {
        let raised = (
            on_upload("lead.csrf", ctype, body).len(),
            on_upload("lead.upload", ctype, body).len(),
        );
        assert_eq!(raised, (csrf, upload), "{what}");
    };
    for n in [63, 64, 65, 9_000] {
        let ctype = format!("multipart/form-data;{} boundary=x", quoted(n));
        is(
            "parameters before it",
            &ctype,
            &multipart(&[(photo, b"DATA")]),
            1,
            1,
        );
        is(
            "and a token",
            &ctype,
            &multipart(&[(photo, b""), (token, b"")]),
            0,
            1,
        );
    }
    let many = |last: &str| {
        let mut parts = vec![(note, &b"y"[..]); 5_000];
        parts.push((last, b"DATA"));
        multipart(&parts)
    };
    is("5,000 parts before the file", FORM, &many(photo), 1, 1);
    is("5,000 parts before the token", FORM, &many(token), 0, 0);
    is(
        "a long head",
        FORM,
        &multipart(&[(&padded(photo), b"")]),
        1,
        1,
    );
    is(
        "a long head of the token",
        FORM,
        &multipart(&[(&padded(token), b"")]),
        0,
        0,
    );
    let long = |body: Vec<u8>| {
        let text = String::from_utf8(body).expect("text");
        text.replace("--x", &format!("--{boundary}")).into_bytes()
    };
    let ctype = format!("multipart/form-data; boundary={boundary}");
    is(
        "a long boundary",
        &ctype,
        &long(multipart(&[(photo, b"")])),
        1,
        1,
    );
    is(
        "and a token",
        &ctype,
        &long(multipart(&[(token, b"")])),
        0,
        0,
    );
    // Without its boundary nobody finds a field in it.
    let bare = "multipart/form-data";
    is("no boundary", bare, &multipart(&[(photo, b"")]), 1, 0);
    is("and the word", bare, &multipart(&[(token, b"")]), 0, 0);
    // A form, and a body of another kind.
    let form = "application/x-www-form-urlencoded";
    let large = "a=1&".repeat(20_000);
    for (last, csrf) in [
        ("b=2", 1),
        ("note=csrf", 1),
        ("user[csrf]=zz", 0),
        ("_token=zz", 0),
        ("my_token=zz", 1),
    ] {
        is(last, form, format!("{large}{last}").as_bytes(), csrf, 0);
    }
    // In a body of another kind only a mention at the start, as ever.
    let (behind, before) = (format!("{large}csrf=zz"), format!("csrf=zz{large}"));
    is("text", "text/plain", behind.as_bytes(), 1, 0);
    is("text with it", "text/plain", before.as_bytes(), 0, 0);
    // A name that ends in a backslash, as a browser sends it; a comma.
    let slash = photo.replace("photo", "photo\\");
    is("a backslash", FORM, &multipart(&[(&slash, b"DATA")]), 1, 1);
    let comma = "multipart/form-data, boundary=x";
    is("a comma", comma, &multipart(&[(photo, b"DATA")]), 1, 1);
}

/// What the client sends cannot make a rule run out of its budget: the runner
/// would count that against it.
#[test]
fn a_hostile_upload_is_read_in_bounds() {
    let mib = |unit: &[u8]| {
        unit.iter()
            .copied()
            .cycle()
            .take(1 << 20)
            .collect::<Vec<u8>>()
    };
    let head = b"--x\r\nContent-Disposition: form-data";
    let params = [&head[..], &b";name=".repeat(1_300), b"\r\n\r\n\r\n"].concat();
    for body in [
        mib(b"\r\n--xZ"),
        mib(b"\r\n--x\r\n"),
        mib(b"\r\n--x\r\nA: b\r\n\r\n"),
        mib(&params),
        mib(b"\r\n--x\r\nContent-Disposition: \"\r\n\t\""),
        mib(b"\r\n--x\r\nContent-Disposition: ; filename=\r\n\r\n"),
        [&b"--x\r\n"[..], &mib(b"a\r\n")].concat(),
        [&head[..], &mib(b"; name=\"\\\"")].concat(),
    ] {
        // Neither fails; what they say of such a body is no matter.
        on_upload("lead.csrf", FORM, &body);
    }
    // The largest head teapot takes is 64 KiB.
    let head = format!(
        "multipart/form-data{}; boundary=x",
        ";a=\"\"".repeat(13_000)
    );
    assert_eq!(on_upload("lead.csrf", &head, b"--x--").len(), 1);
    let long = format!("multipart/form-data; boundary={}", "+".repeat(60_000));
    assert_eq!(on_upload("lead.csrf", &long, b"--x--").len(), 1);
    // The longest boundary read, each character written as an escape.
    let line = "+".repeat(8_192);
    let body = multipart(&[("Content-Disposition: form-data; name=\"csrf\"", b"")]);
    let body = String::from_utf8(body)
        .expect("text")
        .replace("--x", &format!("--{line}"));
    let ctype = format!("multipart/form-data; boundary={line}");
    assert!(on_upload("lead.csrf", &ctype, body.as_bytes()).is_empty());
}

// ---- lead.upload ------------------------------------------------------------------------

#[test]
fn a_multipart_file_is_a_lead_naming_the_field_and_the_extension() {
    let body = b"--x\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhi\r\n--x\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"me.PHP\"\r\nContent-Type: image/png\r\n\r\nPNGDATA\r\n--x--";
    let raised = judge(&Case::post(
        "/profile/avatar",
        "multipart/form-data; boundary=x",
        body,
    ));
    assert_eq!(fired(&raised), ["lead.upload"]);
    let l = of(&raised, "lead.upload")[0];
    assert_eq!(l.point.as_ref().expect("point").to_string(), "body:avatar");
    assert!(l.detail.contains("php"), "{}", l.detail);
    assert!(!l.detail.contains("me.PHP"), "no file name: {}", l.detail);
    let text_only = judge(&Case::post(
        "/profile",
        "multipart/form-data; boundary=x",
        b"--x\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhi\r\n--x--",
    ));
    assert!(of(&text_only, "lead.upload").is_empty());
    let form = judge(&Case::post(
        "/profile",
        "application/x-www-form-urlencoded",
        b"filename=\"a\"",
    ));
    assert!(of(&form, "lead.upload").is_empty());
}

/// bn-1ijdw: most uploads are no UTF-8. What a file holds is never read as the
/// head of a part, whatever it looks like.
#[test]
fn an_uploaded_image_is_a_lead_and_no_byte_of_the_file_is_in_it() {
    let head =
        format!("Content-Disposition: form-data; name=\"{MARKER}\"; filename=\"{MARKER}.key\"");
    let mut image = b"\xff\xd8\xff\xe0\x00\x10JFIF\r\n".to_vec();
    // As a picture's comment, on a line of its own, and behind a boundary that
    // does not start its line.
    for text in [
        head.clone(),
        format!("\r\n{head}\r\n\r\n"),
        format!("--Up1\r\n{head}\r\n\r\n"),
    ] {
        image.extend_from_slice(b"\xfe");
        image.extend_from_slice(text.as_bytes());
    }
    let upload = |ctype: &str, name: &[u8]| {
        let mut body =
            b"--Up1\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhi\r\n--Up1\r\n\
            Content-Disposition: form-data; name=\"avatar\"; filename=\""
                .to_vec();
        body.extend_from_slice(name);
        body.extend_from_slice(b"\"\r\nContent-Type: image/jpeg\r\n\r\n");
        body.extend_from_slice(&image);
        body.extend_from_slice(b"\r\n--Up1--\r\n");
        judge(&Case::post("/profile/avatar", ctype, &body))
    };
    for (ctype, name) in [
        ("multipart/form-data; boundary=Up1", &b"me.JPG"[..]),
        (
            "multipart/form-data; charset=utf-8; Boundary=\"Up1\"",
            b"me.JPG",
        ),
        ("multipart/form-data; boundary=Up1", b"caf\xe9.JPG"),
    ] {
        let raised = upload(ctype, name);
        assert_eq!(fired(&raised), ["lead.upload"], "{ctype}");
        let l = of(&raised, "lead.upload")[0];
        assert_eq!(l.point.as_ref().expect("point").to_string(), "body:avatar");
        assert_eq!(
            l.detail,
            "multipart field avatar carries a file (extension: jpg). Check which types, names and \
             sizes the server accepts and where the file is served from."
        );
    }
}

/// bn-1ijdw: the same for what a response holds: a page in another charset, or
/// one cut inside a character, has the same ASCII in it.
#[test]
fn a_body_that_is_no_utf8_is_read_by_every_rule() {
    // An `é` as Windows-1252 writes it, and the first of its two bytes in UTF-8.
    let legacy = |text: &str| [text.as_bytes(), b" caf\xe9 "].concat();
    let cut = |text: &str| [text.as_bytes(), b" caf\xc3"].concat();
    let trace = "\tat com.example.shop.OrderService.total(OrderService.java:88)\n";
    let schema = r#"{"data":{"__schema":{"queryType":{"name":"Query"}}}}"#;
    // `{"alg":"none"}` and `{"sub":"1"}`.
    let token = r#"{"token":"eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0."}"#;
    for (rule, target, kind, text) in [
        ("lead.verbose-error", "/x", "text/html", trace),
        (
            "lead.reflection",
            "/x?q=needle-7c1e",
            "text/html",
            "you sent needle-7c1e",
        ),
        (
            "lead.graphql-introspection",
            "/x",
            "application/json",
            schema,
        ),
        ("lead.jwt", "/x", "application/json", token),
    ] {
        let whole = judge(&Case::get(target).answer(kind, text));
        assert_eq!(fired(&whole), [rule]);
        for (what, kind, body) in [
            (
                "another charset",
                format!("{kind}; charset=windows-1252"),
                legacy(text),
            ),
            ("undeclared", kind.to_owned(), legacy(text)),
            ("cut", format!("{kind}; charset=utf-8"), cut(text)),
        ] {
            let raised = judge(&Case::get(target).answer(&kind, body));
            assert_eq!(raised, whole, "{rule}: {what}");
        }
    }
}

/// bn-1ijdw: a byte that is no UTF-8 loses no lead (a result that cannot be
/// written as JSON is none) and is in none.
#[test]
fn a_lead_on_bytes_that_are_no_utf8_is_printable_text() {
    let upload = b"--x\r\nContent-Disposition: form-data; name=\"caf\xe9\"; filename=\"caf\xe9.jpg\"\r\n\r\n\xff\xd8\r\n--x--\r\n";
    let page = |target: &str, body: &[u8]| Case::get(target).answer("text/html", body);
    // `{"alg":"n\u{f6}ne"}` and `{"sub":"1"}`: the claims a token brings.
    let token = b"{\"t\":\"eyJhbGciOiJuw7ZuZSJ9.eyJzdWIiOiIxIn0.\"} \xe9";
    for (rule, case, says, point) in [
        (
            "lead.upload",
            Case::post("/avatar", "multipart/form-data; boundary=x", upload),
            "multipart field caf? carries a file (extension: jpg).",
            None,
        ),
        (
            "lead.verbose-error",
            page(
                "/x",
                b"Warning: caf\xe9 in /a.php on line 12\nORA-00933: caf\xe9",
            ),
            "the response holds a database error message",
            None,
        ),
        (
            "lead.reflection",
            page("/x?q=caf%E9-7c1e", b"you sent caf\xe9-7c1e"),
            "query parameter q is echoed in the response (as sent).",
            Some("query:q"),
        ),
        (
            "lead.jwt",
            Case::get("/x").answer("application/json", token),
            "it uses an unusual algorithm (n??ne)",
            None,
        ),
    ] {
        let raised = judge(&case);
        assert_eq!(fired(&raised), [rule]);
        let l = &raised[0].1;
        assert!(l.detail.contains(says), "{rule}: {}", l.detail);
        let at = l.point.as_ref().map(ToString::to_string);
        assert_eq!(at.as_deref(), point, "{rule}");
        for text in [Some(&l.title), Some(&l.detail), l.follow_up.as_ref()] {
            let text = text.map_or("", String::as_str);
            assert!(text.bytes().all(|b| (b' '..=b'~').contains(&b)), "{text:?}");
        }
    }
}

// ---- lead.verbose-error -----------------------------------------------------------------

#[test]
fn a_stack_trace_or_a_database_error_is_a_lead_and_prose_about_them_is_not() {
    let fires = [
        (
            "java",
            "java.lang.NullPointerException\n\tat com.example.shop.OrderService.total(OrderService.java:88)\n",
            "Java stack trace",
        ),
        (
            "python",
            "Traceback (most recent call last):\n  File \"/srv/shop/views.py\", line 42, in order_total\n",
            "Python traceback",
        ),
        (
            "mysql",
            "You have an error in your SQL syntax; check the manual",
            "database error",
        ),
        (
            "oracle",
            "ORA-00933: SQL command not properly ended",
            "database error",
        ),
        (
            "php",
            "Warning: Undefined variable in /var/www/html/index.php on line 12",
            "PHP error",
        ),
    ];
    for (what, text, expect) in fires {
        let raised = judge(&Case::get("/x").status(500).answer("text/html", text));
        assert_eq!(fired(&raised), ["lead.verbose-error"], "{what}");
        let d = &of(&raised, "lead.verbose-error")[0].detail;
        assert!(d.contains(expect), "{what}: {d}");
        assert!(
            !d.contains("OrderService") && !d.contains("views.py"),
            "{d}"
        );
    }
    for text in [
        "Something went wrong. Reference: 4F2A.",
        "<p>A NullPointerException happens when you call a method on null. A Traceback prints the stack.</p>",
        "Handling SQL errors: wrap the call in a try block.",
    ] {
        let raised = judge(&Case::get("/x").status(500).answer("text/html", text));
        assert!(of(&raised, "lead.verbose-error").is_empty(), "{text}");
    }
    let image = judge(
        &Case::get("/x")
            .status(500)
            .answer("image/png", "Traceback (most recent call last):"),
    );
    assert!(of(&image, "lead.verbose-error").is_empty());
}

/// bn-384g9: a path, an argument or a message in any charset; a limit counts
/// characters as before.
#[test]
fn an_error_with_a_name_in_any_charset_is_a_lead() {
    for (kind, error) in [
        (
            "a Python traceback",
            "File \"/srv/#/views.py\", line 42, in total",
        ),
        (
            "a PHP error",
            "Warning: no # here in /var/www/#/a.php on line 12",
        ),
        (
            "a .NET stack trace",
            "at Shop.Order.Total(String #) in C:\\src\\#\\Order.cs:line 42",
        ),
        ("a framework debug page", "Server Error in '/#' Application"),
        ("a framework debug page", "Django said # and DEBUG = True"),
    ] {
        let with = |name: &[u8]| {
            let parts: Vec<&[u8]> = error.split('#').map(str::as_bytes).collect();
            let page = Case::get("/x")
                .status(500)
                .answer("text/plain", parts.join(name));
            judge(&page)
        };
        // Latin-1, Shift-JIS, UTF-8.
        for name in [&b"caf\xe9"[..], b"\x83t\x83@", "café".as_bytes()] {
            let raised = with(name);
            assert_eq!(fired(&raised), ["lead.verbose-error"], "{error}: {name:?}");
            assert!(raised[0].1.detail.contains(kind), "{}", raised[0].1.detail);
        }
        if !error.contains("ango") && !error.contains("Server") {
            assert_eq!(with("é".repeat(180).as_bytes()).len(), 1, "{error}");
        }
    }
}

/// th-zpaok7: a name in the code itself. (In Shift-JIS a letter may end in an
/// ASCII byte like `@`, which no name in code has: not read.)
#[test]
fn an_error_with_a_name_in_its_code_in_any_charset_is_a_lead() {
    for (kind, error) in [
        (
            "a Java stack trace",
            "at shop.#Order.total#(Order#.java:42)",
        ),
        (
            "a .NET stack trace",
            "at Shop.#.Total#() in C:\\a.cs:line 42",
        ),
        ("a Python traceback", "File \"a.py\", line 42, in #_total"),
    ] {
        // Latin-1, EUC-JP, UTF-8, ASCII.
        for name in [&b"\xe9t\xe9"[..], b"\xa5\xd5", "été".as_bytes(), b"a_1"] {
            let parts: Vec<&[u8]> = error.split('#').map(str::as_bytes).collect();
            let page = Case::get("/x").status(500);
            let raised = judge(&page.answer("text/plain", parts.join(name)));
            assert_eq!(fired(&raised), ["lead.verbose-error"], "{error}: {name:?}");
            assert!(raised[0].1.detail.contains(kind), "{}", raised[0].1.detail);
        }
    }
}

/// th-3j441l: a page whose second type is HTML is a page.
#[test]
fn an_error_in_a_page_with_several_types_is_a_lead() {
    let error = "Traceback (most recent call last)";
    for (types, found) in [
        ("image/png, text/html", 1),
        ("image/png; a=\"b, text/html\"", 0),
    ] {
        let page = Case::get("/x").status(500).answer(types, error);
        assert_eq!(judge(&page).len(), found, "{types}");
    }
    let mut page = Case::get("/x").status(500).answer("image/png", error);
    let html = ("Content-Type".to_owned(), "text/html".to_owned());
    page.response.push(html);
    assert_eq!(fired(&judge(&page)), ["lead.verbose-error"]);
}

// ---- lead.graphql-introspection ----------------------------------------------------------

#[test]
fn an_introspection_answer_is_a_lead_and_an_ordinary_json_answer_is_not() {
    let schema =
        r#"{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"User"}]}}}"#;
    let raised = judge(
        &Case::post(
            "/graphql",
            "application/json",
            br#"{"query":"{__schema{types{name}}}"}"#,
        )
        .answer("application/json", schema),
    );
    assert_eq!(fired(&raised), ["lead.graphql-introspection"]);
    for text in [
        r#"{"data":{"user":{"name":"a"}}}"#,
        r#"{"errors":[{"message":"Cannot query field \"__schema\""}]}"#,
    ] {
        let raised = judge(&Case::get("/graphql?query=%7Bme%7D").answer("application/json", text));
        assert!(
            of(&raised, "lead.graphql-introspection").is_empty(),
            "{text}"
        );
    }
    let html = judge(&Case::get("/docs").answer("text/html", schema));
    assert!(of(&html, "lead.graphql-introspection").is_empty());
}

// ---- lead.jwt ---------------------------------------------------------------------------

/// Base64url without padding, written out here so the test needs no crate.
fn b64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, b)| acc | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

/// A token from header and payload JSON, with the signature `sig`.
fn token(header: &str, payload: &str, sig: &str) -> String {
    format!(
        "{}.{}.{sig}",
        b64url(header.as_bytes()),
        b64url(payload.as_bytes())
    )
}

#[test]
fn an_odd_token_in_a_request_or_an_issued_token_with_authority_is_a_lead() {
    let none = token(r#"{"alg":"none","typ":"JWT"}"#, r#"{"sub":"1"}"#, "");
    let raised = judge(&Case::get("/api/me").header("Authorization", &format!("Bearer {none}")));
    assert_eq!(fired(&raised), ["lead.jwt"]);
    let l = of(&raised, "lead.jwt")[0];
    assert_eq!(
        l.point.as_ref().expect("point").to_string(),
        "header:authorization"
    );
    assert!(l.detail.contains("alg none"), "{}", l.detail);
    assert!(!l.detail.contains(&none));

    let kid = token(
        r#"{"alg":"HS256","kid":"../../dev/null"}"#,
        r#"{"sub":"1"}"#,
        "c2ln",
    );
    let raised = judge(&Case::get("/api/me").header("Cookie", &format!("session={kid}")));
    assert_eq!(points(&raised, "lead.jwt"), ["cookie:session"]);
    assert!(of(&raised, "lead.jwt")[0].detail.contains("kid"));

    let odd = token(r#"{"alg":"HS1024"}"#, r#"{"sub":"1"}"#, "c2ln");
    let raised = judge(&Case::get("/api/me").header("Authorization", &format!("Bearer {odd}")));
    assert!(of(&raised, "lead.jwt")[0].detail.contains("HS1024"));

    // The token a login answer issues, with authority claims in it.
    let issued = token(
        r#"{"alg":"HS256","typ":"JWT"}"#,
        r#"{"sub":"1","role":"admin","is_admin":true}"#,
        "c2ln",
    );
    let login = Case::post("/api/login", "application/json", br#"{"u":"a"}"#).answer(
        "application/json",
        format!(r#"{{"access_token":"{issued}"}}"#),
    );
    let raised = judge(&login);
    assert_eq!(fired(&raised), ["lead.jwt"]);
    let d = &of(&raised, "lead.jwt")[0].detail;
    assert!(d.contains("is_admin") && d.contains("role"), "{d}");
    assert!(!d.contains(&issued));
}

/// bn-h6veh: `lead.jwt` finds a token by the one token search, so an odd
/// token behind base64 or a JSON escape is a lead in a Bearer header, a
/// cookie and an issued body, and no part of it is shown.
#[test]
fn an_odd_token_behind_an_encoding_is_a_lead() {
    let none = token(r#"{"alg":"none","typ":"JWT"}"#, r#"{"sub":"1"}"#, "");
    let blob = b64url(none.as_bytes());
    let escaped = none.replace('.', "\\u002e");
    let cases = [
        Case::get("/api/me").header("Authorization", &format!("Bearer {blob}")),
        Case::get("/api/me").header("Cookie", &format!("a=1; session={blob}")),
        Case::get("/x").answer("application/json", format!(r#"{{"t":"{escaped}"}}"#)),
        Case::get("/x").answer("application/json", format!(r#"{{"t":"{blob}"}}"#)),
    ];
    for case in cases {
        let raised = judge(&case);
        let leads = of(&raised, "lead.jwt");
        assert_eq!(leads.len(), 1, "{:?}", case.request);
        let d = &leads[0].detail;
        assert!(d.contains("alg none"), "{d}");
        assert!(!d.contains(&none) && !d.contains(&blob[..24]), "{d}");
    }
}

#[test]
fn an_ordinary_token_is_not_a_lead() {
    let good = token(
        r#"{"alg":"RS256","typ":"JWT"}"#,
        r#"{"sub":"1","exp":1900000000}"#,
        "c2ln",
    );
    // Every request of a signed-in client carries one: silent. Authority
    // claims count only in a token the server issues.
    let with_role = token(
        r#"{"alg":"HS256","typ":"JWT"}"#,
        r#"{"sub":"1","role":"user"}"#,
        "c2ln",
    );
    for case in [
        Case::get("/api/me").header("Authorization", &format!("Bearer {good}")),
        Case::get("/api/me").header("Authorization", &format!("Bearer {with_role}")),
        Case::get("/api/me").header("Cookie", &format!("session={with_role}")),
        Case::get("/x").answer("application/json", format!(r#"{{"t":"{good}"}}"#)),
        // An ordinary login: a token with the role "user".
        Case::get("/x").answer("application/json", format!(r#"{{"t":"{with_role}"}}"#)),
        Case::get("/x").header("Authorization", "Bearer not-a-jwt"),
        Case::get("/x").header("Cookie", "a=eyJbroken; b=eyJ.x.y"),
    ] {
        let raised = judge(&case);
        assert!(of(&raised, "lead.jwt").is_empty(), "{:?}", case.request);
    }
}

/// bn-1u5ys: a token with a key twice is refused by the token reader; that
/// is itself a lead (parsers disagree on which value wins), with the
/// reader's word and sentence and no byte of the token, in a header, a
/// cookie or an issued body. The same ordinary token with each key once is
/// no lead.
#[test]
fn a_refused_token_is_a_lead_with_the_readers_word() {
    let twice = token(
        r#"{"alg":"HS256","typ":"JWT"}"#,
        r#"{"sub":"alice","sub":"admin","exp":1900000000}"#,
        "c2ln",
    );
    let once = token(
        r#"{"alg":"HS256","typ":"JWT"}"#,
        r#"{"sub":"alice","exp":1900000000}"#,
        "c2ln",
    );
    let cases = |tok: &str| {
        [
            Case::get("/api/me").header("Authorization", &format!("Bearer {tok}")),
            Case::get("/api/me").header("Cookie", &format!("session={tok}")),
            Case::get("/x").answer("application/json", format!(r#"{{"t":"{tok}"}}"#)),
        ]
    };
    for case in cases(&twice) {
        let raised = judge(&case);
        let leads = of(&raised, "lead.jwt");
        assert_eq!(leads.len(), 1, "{:?}", case.request);
        let d = &leads[0].detail;
        assert!(
            d.contains(
                "the token reader refuses it (jwt-refused-duplicate-key: the token's payload has a duplicate key in an object)"
            ),
            "{d}"
        );
        assert!(!d.contains(&twice) && !d.contains("admin"), "{d}");
    }
    for case in cases(&once) {
        let raised = judge(&case);
        assert!(of(&raised, "lead.jwt").is_empty(), "{:?}", case.request);
    }
}

// ---- All rules ---------------------------------------------------------------------------

#[test]
fn no_value_from_the_wire_reaches_a_lead_and_every_follow_up_is_a_safe_command() {
    // A flow that trips most rules, every value of it the marker.
    let secret_token = token(
        r#"{"alg":"none"}"#,
        &format!(r#"{{"role":"admin","note":"{MARKER}"}}"#),
        "",
    );
    let body = format!(
        "--x\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"{MARKER}.php\"\r\n\r\n{MARKER}\r\n--x--"
    );
    let cases = [
        Case::get(&format!(
            "/admin/orders/1001?id=1001&file={MARKER}.pdf&url=https%3A%2F%2F{MARKER}.example%2F&q={MARKER}&ref=0f8fad5b-d9cb-469f-a165-70867728950e&response_type=code&client_id={MARKER}"
        ))
        .header("Authorization", &format!("Bearer {secret_token}"))
        .header("Cookie", &format!("session={MARKER}; jwt={secret_token}"))
        .answer(
            "text/html",
            format!("<p>{MARKER}</p> Traceback (most recent call last): ORA-00933: x"),
        ),
        Case::post("/up", "multipart/form-data; boundary=x", body.as_bytes())
            .header("Cookie", &format!("session={MARKER}")),
        Case::post(
            "/go",
            "application/x-www-form-urlencoded",
            format!("next=%2F{MARKER}&template={MARKER}.html&user_id=77").as_bytes(),
        )
        .header("Cookie", &format!("session={MARKER}"))
        .status(302)
        .reply_header("Location", &format!("/{MARKER}")),
    ];
    let mut any = 0;
    for case in &cases {
        for (rule, lead) in judge(case) {
            any += 1;
            let all = format!(
                "{} {} {:?} {:?}",
                lead.title, lead.detail, lead.point, lead.follow_up
            );
            assert!(!all.contains(MARKER), "{rule}: {all}");
            assert!(!all.contains(&secret_token), "{rule}: {all}");
            assert!(
                !all.contains("1001") || rule == "lead.admin-path",
                "{rule}: {all}"
            );
            assert!(
                lead.title.len() <= 120 && lead.detail.len() <= 2048,
                "{rule}"
            );
            assert!(
                lead.detail
                    .chars()
                    .all(|c| c == ' ' || c.is_ascii_graphic()),
                "{rule}: {}",
                lead.detail
            );
            if let Some(f) = &lead.follow_up {
                assert!(shell_safe(f), "{rule}: {f}");
            }
        }
    }
    assert!(any >= 8, "the flows were meant to trip many rules: {any}");
}

#[test]
fn hostile_input_is_bounded_and_never_a_panic() {
    // Thousands of parameters, names with control bytes, a huge value, a
    // body that is not text, and a response a megabyte long.
    let mut query = String::from("/x?");
    for i in 0..5000 {
        query.push_str(&["p", &i.to_string(), "=v", &i.to_string(), "&"].concat());
    }
    query.push_str("id=1&%00%01%02=3&file=%FF%FE.txt&url=%0d%0ahttp://a&q=");
    query.push_str(&"A".repeat(20_000));
    let big = "a".repeat(1_000_000);
    let raised = judge(&Case::get(&query).answer("text/html", &big));
    for (rule, _) in RULES {
        assert!(of(&raised, rule).len() <= 16, "{rule}");
    }
    for (rule, lead) in &raised {
        assert!(
            lead.detail
                .chars()
                .all(|c| c == ' ' || c.is_ascii_graphic()),
            "{rule}"
        );
        if let Some(p) = &lead.point {
            assert!(p.name.chars().all(|c| !c.is_control()), "{rule}");
        }
    }
    let bytes = Case::post("/x", "application/json", &[0xff, 0xfe, 0x00, b'{', b'"'])
        .header("Cookie", "a=eyJ\u{0}")
        .answer("application/json", "{\"__schema\":");
    let _ = judge(&bytes);
    let multipart = Case::post(
        "/x",
        "multipart/form-data; boundary=x",
        &b"name=\"a\"; filename=\"".repeat(5000),
    );
    assert!(of(&judge(&multipart), "lead.upload").len() <= 2);
}

#[test]
fn a_lead_rule_never_sends() {
    // Every rule of the file, run on a flow, asks the runner for nothing.
    struct Counting(std::sync::atomic::AtomicUsize);
    impl OpRunner for Counting {
        fn start(&self, _job: JobId, _op: OpId, _request: OpRequest, done: CompletionFn) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            done(Ok(OpValue::Json(serde_json::json!({}))));
        }
        fn cancel(&self, _job: JobId) {}
    }
    let runner = Arc::new(Counting(std::sync::atomic::AtomicUsize::new(0)));
    let host = CheckHost::start(Limits::default(), runner.clone(), pack()).expect("start");
    let flow = Arc::new(snapshot(&Case::get(
        "/admin/orders/1001?id=1&file=a.txt&url=http%3A%2F%2Fa&q=teapotvalue",
    )));
    for (n, (rule, _)) in RULES.iter().enumerate() {
        let (tx, rx) = mpsc::channel::<(JobId, JobResult)>();
        let id = JobId(n as u64 + 1);
        host.submit(Job {
            id,
            kind: JobKind::Passive(Box::new(PassiveCall {
                script: SCRIPT.to_owned(),
                check: (*rule).to_owned(),
                flow: Arc::clone(&flow),
                instructions: 1_000_000,
                read_only_commands: Arc::from(Vec::<String>::new()),
                open: None,
            })),
            caller: Caller {
                script: Some(SCRIPT.to_owned()),
                depth: 0,
            },
            done: Box::new(move |r| {
                let _ = tx.send((id, r));
            }),
        })
        .expect("queued");
        let (_, result) = rx.recv_timeout(HANG).expect("done");
        assert!(result.is_ok(), "{rule}: {result:?}");
    }
    host.stop();
    assert_eq!(runner.0.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// Base64url with its `=` padding.
fn padded(bytes: &[u8]) -> String {
    let mut text = b64url(bytes);
    while !text.len().is_multiple_of(4) {
        text.push('=');
    }
    text
}

/// bn-1u5ys (th-rlliq4): `lead.jwt` finds a token by the token reader's one
/// recognizer, not by an `eyJ` prefix: a header with white space before its
/// `{`, padded segments and a padded signature, refused for a claim twice,
/// are leads with the reader's word in a Bearer header, a cookie, a body's
/// JSON string and a form field; the same tokens read raise nothing.
#[test]
fn every_spelling_the_reader_refuses_is_a_lead_in_every_place() {
    let header = r#"{"alg":"HS256","typ":"JWT"}"#;
    let spellings = |claims: &str| {
        [
            token(&format!(" {header}"), claims, "c2ln"),
            format!(
                "{}.{}.c2ln",
                padded(header.as_bytes()),
                padded(claims.as_bytes())
            ),
            token(header, claims, &padded(b"sig!")),
        ]
    };
    let places = |tok: &str| {
        [
            Case::get("/api/me").header("Authorization", &format!("Bearer {tok}")),
            Case::get("/api/me").header("Cookie", &format!("a=1; session={tok}")),
            Case::get("/x").answer("application/json", format!(r#"{{"t":"{tok}"}}"#)),
            Case::get("/x").answer("text/plain", format!("grant=x&access_token={tok}&n=1")),
        ]
    };
    for tok in spellings(r#"{"sub":"alice","sub":"admin","exp":1900000000}"#) {
        assert!(!tok.starts_with("eyJ") || tok.contains('='), "{tok}");
        for case in places(&tok) {
            let raised = judge(&case);
            let leads = of(&raised, "lead.jwt");
            assert_eq!(leads.len(), 1, "{tok} {:?}", case.request);
            let d = &leads[0].detail;
            assert!(
                d.contains(
                    "the token reader refuses it (jwt-refused-duplicate-key: the token's payload has a duplicate key in an object)"
                ),
                "{d}"
            );
            assert!(!d.contains(&tok) && !d.contains("admin"), "{d}");
        }
    }
    for tok in spellings(r#"{"sub":"alice","exp":1900000000}"#) {
        for case in places(&tok) {
            assert!(
                of(&judge(&case), "lead.jwt").is_empty(),
                "{tok} {:?}",
                case.request
            );
        }
    }
    // A read token in those spellings is still judged: alg none is a lead.
    let none = format!(
        "{}.{}.",
        padded(br#" {"alg":"none"}"#),
        padded(br#"{"sub":"alice"}"#)
    );
    for case in places(&none) {
        let raised = judge(&case);
        let leads = of(&raised, "lead.jwt");
        assert_eq!(leads.len(), 1, "{:?}", case.request);
        assert!(
            leads[0].detail.contains("it is unsigned (alg none)"),
            "{}",
            leads[0].detail
        );
    }
}
