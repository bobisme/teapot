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
    Annotations, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
    Origin, Provenance, Request, RequestLine, Response, StatusLine, Timing, WireBytes,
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
    ("lead.oauth-no-state", 6),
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
    status: u16,
    response: Vec<(String, String)>,
    body: String,
}

impl Case {
    fn get(target: &str) -> Self {
        Self {
            host: "shop.example.com",
            method: "GET",
            target: target.to_owned(),
            request: Vec::new(),
            request_body: Vec::new(),
            status: 200,
            response: vec![(
                "Content-Type".to_owned(),
                "text/html; charset=utf-8".to_owned(),
            )],
            body: "<html><body>hello</body></html>".to_owned(),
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

    fn answer(mut self, content_type: &str, body: &str) -> Self {
        self.response = vec![("Content-Type".to_owned(), content_type.to_owned())];
        self.body = body.to_owned();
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
                body: None,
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
                decoded: c.body.as_bytes().to_vec(),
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
        ("lead.oauth-no-state", "lead.jwt"),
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
        &format!(r#"{{"access_token":"{issued}"}}"#),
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
        Case::get("/x").answer("application/json", &format!(r#"{{"t":"{escaped}"}}"#)),
        Case::get("/x").answer("application/json", &format!(r#"{{"t":"{blob}"}}"#)),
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
        Case::get("/x").answer("application/json", &format!(r#"{{"t":"{good}"}}"#)),
        // An ordinary login: a token with the role "user".
        Case::get("/x").answer("application/json", &format!(r#"{{"t":"{with_role}"}}"#)),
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
            Case::get("/x").answer("application/json", &format!(r#"{{"t":"{tok}"}}"#)),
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

// ---- lead.oauth-no-state ----------------------------------------------------------------

#[test]
fn an_oauth_flow_without_state_is_a_lead() {
    let raised = judge(&Case::get(
        "/oauth/authorize?response_type=code&client_id=app1&redirect_uri=https%3A%2F%2Fa.example%2Fcb",
    ));
    // The redirect_uri is also a parameter that takes a URL.
    assert_eq!(fired(&raised), ["lead.url-param", "lead.oauth-no-state"]);
    let l = of(&raised, "lead.oauth-no-state")[0];
    assert!(l.detail.contains("no state"), "{}", l.detail);
    assert!(!l.detail.contains("app1") && !l.detail.contains("a.example"));

    // The application's redirect to the authorization endpoint.
    let hop = Case::get("/login/github").status(302).reply_header(
        "Location",
        "https://idp.example/authorize?response_type=code&client_id=app1&scope=openid",
    );
    assert_eq!(fired(&judge(&hop)), ["lead.oauth-no-state"]);

    // The callback with a code and no state.
    let callback = Case::get("/auth/callback?code=abc123");
    assert_eq!(fired(&judge(&callback)), ["lead.oauth-no-state"]);
}

#[test]
fn an_oauth_flow_with_state_and_a_code_that_is_not_oauth_are_not_leads() {
    for case in [
        Case::get(
            "/oauth/authorize?response_type=code&client_id=app1&state=zz1&redirect_uri=https%3A%2F%2Fa.example%2Fcb",
        ),
        Case::get("/auth/callback?code=abc123&state=zz1"),
        // A promo code on a cart is not an authorization code.
        Case::get("/cart?code=SPRING24"),
        Case::get("/login?client_id=7"),
        Case::get("/login/github").status(302).reply_header(
            "Location",
            "https://idp.example/authorize?response_type=code&client_id=app1&state=zz1",
        ),
    ] {
        let raised = judge(&case);
        assert!(
            of(&raised, "lead.oauth-no-state").is_empty(),
            "{}",
            case.target
        );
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
            &format!("<p>{MARKER}</p> Traceback (most recent call last): ORA-00933: x"),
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
            Case::get("/x").answer("application/json", &format!(r#"{{"t":"{tok}"}}"#)),
            Case::get("/x").answer("text/plain", &format!("grant=x&access_token={tok}&n=1")),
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
