//! The bundled reflected-XSS check (`bundled/active-xss.lua`; bn-1yet) run
//! on built answers: a fake runner plays a page for each context, planted
//! and escaped, and keeps what the check sent and reported.
//!
//! The testbed's pages (`/app/vuln/xss/*`) are covered end to end through a
//! real scan by `teapot-engine`'s `lab/active_xss.rs`; these tests reach the
//! contexts the testbed does not plant, the "does not fire" rules (a
//! challenge, a refusal, a truncated body, an unstable page, a body that is
//! not HTML), the send counts against the per-profile ceilings, and hostile
//! bodies.

use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value as Json, json};
use teapot_core::findings::{Confidence, EvidenceRole};
use teapot_core::flow::connection::Scheme;
use teapot_core::flow::{
    Annotations, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
    Origin, Provenance, Request, RequestLine, Timing, WireBytes,
};
use teapot_core::points::{Options, points};

use super::*;
use crate::api::check_ctx::{
    ActiveCall, CheckOp, CheckResponse, CheckValue, GivenBaseline, ResponseClass,
};
use crate::handoff::{BodyState, FlowSnapshot};
use crate::loader::bundled::ALL;
use crate::loader::{Choice, Planned, ScriptFile, check_setup, commit, prepare};
use crate::ops::{Caller, CompletionFn, Job, JobKind};
use crate::script::{Generation, ScriptId, Source};

/// Hang guard only.
const HANG: Duration = Duration::from_secs(30);

/// The pages: what the fake answers with for the `n`th send of a run
/// (counting from 0) carrying `payload`.
type Page = Arc<dyn Fn(usize, &str) -> CheckResponse + Send + Sync>;

struct Fake {
    page: Page,
    /// Sends answered before the declared ceiling refuses (the profile).
    ceiling: usize,
    seen: Mutex<Vec<CheckOp>>,
    attempts: Mutex<Vec<String>>,
}

fn answer(ctype: Option<&str>, body: &str, flow: u64) -> CheckResponse {
    let mut headers = Headers::new();
    if let Some(c) = ctype {
        headers.push("Content-Type", c);
    }
    CheckResponse {
        class: ResponseClass::Answered,
        status: Some(200),
        headers,
        body: body.as_bytes().to_vec(),
        length: body.len() as u64,
        truncated: false,
        elapsed: Duration::from_millis(5),
        blocked: None,
        flow: Some(FlowId(flow)),
        refused: None,
        message: None,
    }
}

fn html(body: &str, flow: u64) -> CheckResponse {
    answer(Some("text/html; charset=utf-8"), body, flow)
}

impl OpRunner for Fake {
    fn start(&self, _job: JobId, _op: OpId, request: OpRequest, done: CompletionFn) {
        let OpRequest::Check(op) = request else {
            panic!("a check op");
        };
        let value = match &op {
            CheckOp::Send(edit) => {
                let payload = String::from_utf8_lossy(&edit.payload).into_owned();
                let n = {
                    let mut a = self.attempts.lock().expect("lock");
                    a.push(payload.clone());
                    a.len() - 1
                };
                if n >= self.ceiling {
                    CheckValue::Response(Box::new(CheckResponse::refused(
                        "payload-ceiling",
                        "the declared payloads are spent",
                    )))
                } else {
                    CheckValue::Response(Box::new((self.page)(n, &payload)))
                }
            }
            CheckOp::Baseline => {
                let sample = html("<p>hello</p>", 40);
                let baseline =
                    teapot_core::baseline::Baseline::of(&[sample.sample(), sample.sample()])
                        .expect("baseline");
                CheckValue::Given(GivenBaseline {
                    baseline: Arc::new(baseline),
                    flows: vec![FlowId(40), FlowId(41)],
                    blocked: false,
                })
            }
            CheckOp::Report(_) => CheckValue::Reported {
                finding: 5,
                new: true,
            },
            // bn-bgg0: the reflected-xss check never issues ctx:timing, so
            // this fake runner never receives a Timing op.
            // bn-3bhm added CheckOp::Readback; only stored checks issue it.
            CheckOp::Readback(_) => unreachable!("only a stored check uses ctx:readback"),
            CheckOp::Oob => unreachable!("only a blind check uses ctx:oob"),
            CheckOp::Timing(_) => unreachable!("the reflected-xss check does not use ctx:timing"),
        };
        self.seen.lock().expect("lock").push(op);
        done(Ok(OpValue::Check(value)));
    }

    fn cancel(&self, _job: JobId) {}
}

fn setup() -> Setup {
    Box::new(|lua: &Lua| {
        check_setup(crate::loader::bundled::LIBRARY)(lua)?;
        let bundled = ALL
            .iter()
            .find(|b| b.name == "active-xss")
            .expect("the bundled file");
        let file = ScriptFile::new(
            ScriptId::new(bundled.name, Source::Bundled, None),
            bundled.text.as_bytes().to_vec(),
        );
        let prepared = prepare(lua, Generation(1), &[file], &|| {});
        assert!(prepared[0].is_ok(), "{:?}", prepared[0]);
        commit(
            lua,
            Generation(1),
            &[Planned {
                name: bundled.name.to_owned(),
                choice: Choice::New,
            }],
        )
        .map_err(|e| mlua::Error::runtime(format!("{e:?}")))?;
        Ok(())
    })
}

fn snapshot() -> FlowSnapshot {
    let timing: Timing = serde_json::from_str(
        r#"{"start":"2026-11-19T10:00:00Z","headers_done":null,"body_done":null}"#,
    )
    .expect("timing");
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
                scheme: Scheme::Http,
                host: "shop.example.com".to_owned(),
                port: 80,
            }),
            connection: ConnectionFacts::default(),
            request: Request {
                line: Some(RequestLine {
                    method: "GET".into(),
                    target: "/search?q=tea".into(),
                    version: HttpVersion::Http11,
                }),
                headers: Headers::default(),
                body: None,
                trailers: None,
                raw_head: WireBytes::default(),
                anomalies: vec![],
                timing,
            },
            request_sent: None,
            response: None,
            response_sent: None,
            tunnel: None,
            websocket: None,
            error: None,
            annotations: Annotations::default(),
        },
        request_body: BodyState::None,
        response_body: BodyState::None,
        in_scope: true,
    }
}

/// The probe stage's table for a point: where it reflects and what came
/// back raw.
fn probe(reflects: &[&str], raw: &str) -> Json {
    let raw: Vec<String> = raw.chars().map(String::from).collect();
    json!({
        "point": "p1:query:q", "location": "query", "class": "query",
        "reflects": reflects, "unescaped": raw, "errors": false, "changes": false,
        "blocked": false, "sent": 3, "seen": [], "changed": [], "error_signs": [],
        "skipped": [], "flows": [],
    })
}

/// What one run did.
struct Outcome {
    /// Every report the check made.
    reports: Vec<crate::api::check_ctx::ReportRequest>,
    /// Every payload the check wrote, refused or not.
    attempts: Vec<String>,
    /// The ops that reached the runner, in order.
    seen: Vec<CheckOp>,
    /// What `run` returned.
    returned: Json,
}

fn run(page: Page, probe: Option<Json>, ceiling: usize) -> Outcome {
    let fake = Arc::new(Fake {
        page,
        ceiling,
        seen: Mutex::new(Vec::new()),
        attempts: Mutex::new(Vec::new()),
    });
    let runner: Arc<dyn OpRunner> = Arc::clone(&fake) as Arc<dyn OpRunner>;
    let host = CheckHost::start(Limits::default(), runner, setup()).expect("start");
    let (tx, rx) = mpsc::channel();
    let snap = snapshot();
    let point = points(&snap.flow.request, b"", &Options::default())
        .into_iter()
        .find(|p| p.name == "q")
        .expect("the query point");
    let id = JobId(1);
    host.submit(Job {
        id,
        kind: JobKind::Active(Box::new(ActiveCall {
            macro_target: false,
            nonce: String::new(),
            script: "active-xss".to_owned(),
            check: "xss.reflected".to_owned(),
            flow: Arc::new(snap),
            point: Some(point),
            probe,
        })),
        caller: Caller {
            script: Some("active-xss".to_owned()),
            depth: 0,
        },
        done: Box::new(move |r| {
            let _ = tx.send(r);
        }),
    })
    .expect("queued");
    let result = rx.recv_timeout(HANG).expect("done");
    let returned = result.unwrap_or_else(|e| panic!("the run ended: {e:?}"));
    let seen = std::mem::take(&mut *fake.seen.lock().expect("lock"));
    let reports = seen
        .iter()
        .filter_map(|op| match op {
            CheckOp::Report(r) => Some((**r).clone()),
            _ => None,
        })
        .collect();
    let attempts = std::mem::take(&mut *fake.attempts.lock().expect("lock"));
    Outcome {
        reports,
        attempts,
        seen,
        returned,
    }
}

// ---- The pages --------------------------------------------------------------------

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// A JavaScript string literal for `s` that cannot end a script element.
fn js_string(s: &str) -> String {
    serde_json::to_string(s)
        .expect("json")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
}

/// Template-literal text for `s`.
fn js_template(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('`', "\\`")
        .replace('$', "\\$")
        .replace('<', "\\x3c")
        .replace('>', "\\x3e")
}

fn shell(inner: &str) -> String {
    format!("<!doctype html><html><head><title>t</title></head><body>{inner}</body></html>")
}

/// One context: the probe's name for it, the planted page and its escaped
/// twin, and the characters the probe saw come back raw.
struct Context {
    name: &'static str,
    raw: &'static str,
    planted: fn(&str) -> String,
    twin: fn(&str) -> String,
}

/// Every context the check handles, with a page that writes the value raw
/// there and one that encodes it for the place.
fn contexts() -> Vec<Context> {
    vec![
        Context {
            name: "html-text",
            raw: "'\"<>",
            planted: |q| shell(&format!("<p>Results for: {q}</p>")),
            twin: |q| shell(&format!("<p>Results for: {}</p>", esc(q))),
        },
        Context {
            name: "html-rcdata",
            raw: "'\"<>",
            planted: |q| shell(&format!("<textarea>{q}</textarea>")),
            twin: |q| shell(&format!("<textarea>{}</textarea>", esc(q))),
        },
        Context {
            name: "html-comment",
            raw: "'\"<>",
            planted: |q| shell(&format!("<p>x</p><!-- {q} -->")),
            twin: |q| shell(&format!("<p>x</p><!-- {} -->", esc(q))),
        },
        Context {
            name: "html-tag",
            raw: "'\"<>",
            planted: |q| shell(&format!("<div {q}>x</div>")),
            twin: |q| shell(&format!("<div data-q=\"{}\">x</div>", esc(q))),
        },
        Context {
            name: "html-attr-double",
            raw: "'\"",
            planted: |q| {
                let v = q.replace('<', "&lt;").replace('>', "&gt;");
                shell(&format!("<input type=\"text\" name=\"q\" value=\"{v}\">"))
            },
            twin: |q| {
                shell(&format!(
                    "<input type=\"text\" name=\"q\" value=\"{}\">",
                    esc(q)
                ))
            },
        },
        Context {
            name: "html-attr-single",
            raw: "'\"",
            planted: |q| {
                let v = q.replace('<', "&lt;").replace('>', "&gt;");
                shell(&format!("<input type='text' name='q' value='{v}'>"))
            },
            twin: |q| shell(&format!("<input type='text' name='q' value='{}'>", esc(q))),
        },
        Context {
            name: "html-attr-unquoted",
            raw: "'\"<>",
            planted: |q| shell(&format!("<input type=text value={q}>")),
            twin: |q| shell(&format!("<input type=text value=\"{}\">", esc(q))),
        },
        Context {
            name: "html-attr-url",
            raw: "",
            planted: |q| shell(&format!("<a href=\"{}\">Continue</a>", esc(q))),
            twin: |q| {
                let lower = q.to_ascii_lowercase();
                let safe = lower.starts_with("http://")
                    || lower.starts_with("https://")
                    || (q.starts_with('/') && !q.starts_with("//"));
                let href = if safe { q } else { "#" };
                shell(&format!("<a href=\"{}\">Continue</a>", esc(href)))
            },
        },
        Context {
            name: "script",
            raw: "'\"<>",
            planted: |q| shell(&format!("<script>var a = {q};</script>")),
            twin: |q| shell(&format!("<script>var a = {};</script>", js_string(q))),
        },
        Context {
            name: "script-string-double",
            raw: "'\"<>",
            planted: |q| shell(&format!("<script>var a = \"{q}\";</script>")),
            twin: |q| shell(&format!("<script>var a = {};</script>", js_string(q))),
        },
        Context {
            name: "script-string-single",
            raw: "'\"",
            planted: |q| {
                let v = q.replace('<', "\\x3c").replace('>', "\\x3e");
                shell(&format!("<script>var a = '{v}';</script><p>Loaded.</p>"))
            },
            twin: |q| shell(&format!("<script>var a = {};</script>", js_string(q))),
        },
        Context {
            name: "script-template",
            raw: "'\"<>",
            planted: |q| shell(&format!("<script>var a = `{q}`;</script>")),
            twin: |q| shell(&format!("<script>var a = `{}`;</script>", js_template(q))),
        },
    ]
}

fn page_of(f: fn(&str) -> String) -> Page {
    Arc::new(move |n, payload| html(&f(payload), 100 + n as u64))
}

fn context(name: &str) -> Context {
    contexts()
        .into_iter()
        .find(|c| c.name == name)
        .expect("a context")
}

fn assert_no_report(out: &Outcome) {
    assert_eq!(out.reports.len(), 0, "{:?}", out.reports);
}

fn assert_nothing_sent(out: &Outcome) {
    assert_eq!(out.attempts.len(), 0, "{:?}", out.attempts);
}

fn only(out: &Outcome) -> &crate::api::check_ctx::ReportRequest {
    assert_eq!(out.reports.len(), 1, "{:?}", out.seen);
    &out.reports[0]
}

// ---- Each context: planted found, escaped silent ------------------------------------

#[test]
fn every_context_finds_its_planted_page_firm_with_the_context_named() {
    for c in contexts() {
        let out = run(
            page_of(c.planted),
            Some(probe(&[c.name], c.raw)),
            usize::MAX,
        );
        let r = only(&out);
        assert_eq!(r.confidence, Confidence::Firm, "{}: {r:?}", c.name);
        assert_eq!(r.detail["context"], c.name, "{}", c.name);
        assert!(
            r.title.as_deref().is_some_and(|t| t.contains("cross-site")),
            "{}: {:?}",
            c.name,
            r.title
        );
        // One payload that proves it, one that confirms it; the probe's
        // marker is not sent again.
        assert!(
            out.attempts.len() >= 2 && out.attempts.len() <= 3,
            "{}: {:?}",
            c.name,
            out.attempts
        );
        // The baseline is in the evidence beside the answers.
        let roles: Vec<EvidenceRole> = r.evidence.iter().map(|e| e.role).collect();
        assert!(roles.contains(&EvidenceRole::Baseline), "{}", c.name);
        assert!(roles.contains(&EvidenceRole::Evidence), "{}", c.name);
        // A retest rule, as the minimiser's `--keep` reads it.
        let verify = r.detail["verify"].as_str().expect("verify");
        assert!(verify.starts_with("res.body:\""), "{}: {verify}", c.name);
    }
}

#[test]
fn every_escaped_twin_is_silent_even_when_the_probe_claims_every_character_raw() {
    for c in contexts() {
        // The probe is made to lie (all four characters raw): the proof,
        // not the probe, keeps the finding out.
        let out = run(page_of(c.twin), Some(probe(&[c.name], "'\"<>")), usize::MAX);
        assert!(out.reports.is_empty(), "{}: {:?}", c.name, out.reports);
        assert!(
            out.attempts.len() <= 2,
            "{}: at most the two payloads of the context: {:?}",
            c.name,
            out.attempts
        );
    }
}

#[test]
fn the_planted_testbed_payload_shapes_are_the_ones_sent() {
    let out = run(
        page_of(context("html-attr-double").planted),
        Some(probe(&["html-attr-double"], "'\"")),
        usize::MAX,
    );
    // `<` and `>` came back encoded: the tag breakout is not even sent.
    assert_eq!(out.attempts[0], "\" tpxssa=1 x=\"");
    assert_eq!(out.attempts[1], "\" tpxssb=1 x=\"");
    let out = run(
        page_of(context("script-string-single").planted),
        Some(probe(&["script-string-single"], "'\"")),
        usize::MAX,
    );
    assert_eq!(out.attempts[0], "';tpxssa(1);//");
    let out = run(
        page_of(context("html-attr-url").planted),
        Some(probe(&["html-attr-url"], "")),
        usize::MAX,
    );
    assert_eq!(out.attempts[0], "javascript:tpxssa(1)");
}

#[test]
fn a_javascript_url_where_the_browser_never_runs_it_is_not_a_proof() {
    // DVWA's CSP page writes the value into `<script src>` (bn-g3fx, G9): a
    // `javascript:` URL does not run there, nor in `img src` or `link href`.
    fn echo_in(tag: &'static str) -> Page {
        Arc::new(move |n, payload| {
            let inner = match tag {
                "script" => format!("<script src=\"{}\"></script>", esc(payload)),
                "img" => format!("<img src=\"{}\">", esc(payload)),
                "link" => format!("<link rel=stylesheet href=\"{}\">", esc(payload)),
                "object" => format!("<object data=\"{}\"></object>", esc(payload)),
                "embed" => format!("<embed src=\"{}\">", esc(payload)),
                _ => unreachable!(),
            };
            html(&shell(&inner), 100 + n as u64)
        })
    }
    for tag in ["script", "img", "link", "object", "embed"] {
        let out = run(
            echo_in(tag),
            Some(probe(&["html-attr-url"], "")),
            usize::MAX,
        );
        assert!(!out.attempts.is_empty(), "{tag}: the payload was sent");
        assert_no_report(&out);
    }
}

#[test]
fn the_scheme_is_read_by_the_url_parser_rules_not_by_dropping_every_space() {
    // (rewrite of `javascript:`, runs in a browser)
    let cases: [(&str, bool); 9] = [
        ("java script:", false),
        ("java\u{c}script:", false),
        ("java\u{1}script:", false),
        ("javascri\u{440}t:", false),
        ("java\u{9}script:", true),
        ("java\u{a}script:", true),
        ("\u{1} javascript:", true),
        ("JAVASCRIPT:", true),
        ("jav\u{d}ascript:", true),
    ];
    for (scheme, runs) in cases {
        let fill: Page = Arc::new(move |n, payload| {
            let value = payload.replacen("javascript:", scheme, 1);
            html(
                &shell(&format!("<a href=\"{}\">go</a>", esc(&value))),
                100 + n as u64,
            )
        });
        let out = run(fill, Some(probe(&["html-attr-url"], "")), usize::MAX);
        if runs {
            assert_eq!(
                only(&out).confidence,
                teapot_core::findings::Confidence::Firm,
                "{scheme:?}"
            );
        } else {
            assert_no_report(&out);
        }
    }
}

#[test]
fn submit_state_follows_the_html_type_state_exactly() {
    // (control markup with `{}` for the payload, is a sink)
    let cases: [(&str, bool); 11] = [
        (
            "<template><div id=f></div></template><form id=f></form><button form=f formaction=\"{}\">go</button>",
            true,
        ),
        (
            "<template><form id=f></form></template><button form=f formaction=\"{}\">go</button>",
            false,
        ),
        (
            "<form><button type=\" reset \" formaction=\"{}\">go</button></form>",
            true,
        ),
        (
            "<form><input type=\" submit \" formaction=\"{}\"></form>",
            false,
        ),
        (
            "<form><input type=\"SUBMIT\" formaction=\"{}\"></form>",
            true,
        ),
        (
            "<form><button type=\"RESET\" formaction=\"{}\">go</button></form>",
            false,
        ),
        (
            "<form><button command=\"show-modal\" formaction=\"{}\">go</button></form>",
            false,
        ),
        (
            "<form><button commandfor=\"x\" formaction=\"{}\">go</button></form>",
            false,
        ),
        (
            "<form><select><button formaction=\"{}\">go</button></select></form>",
            false,
        ),
        (
            "<form><button type=\" submit \" formaction=\"{}\">go</button></form>",
            true,
        ),
        (
            "<form><button type=\"button\" formaction=\"{}\">go</button></form>",
            false,
        ),
    ];
    for (markup, sink) in cases {
        let fill: Page = Arc::new(move |n, payload| {
            html(&shell(&markup.replace("{}", &esc(payload))), 100 + n as u64)
        });
        let out = run(fill, Some(probe(&["html-attr-url"], "")), usize::MAX);
        if sink {
            assert_eq!(
                only(&out).confidence,
                teapot_core::findings::Confidence::Firm,
                "{markup}"
            );
        } else {
            assert_eq!(out.reports.len(), 0, "{markup}");
        }
    }
}

#[test]
fn a_javascript_url_in_an_element_that_runs_it_is_still_found_firm() {
    // The true positives that stay: anchor, form action, iframe src.
    for (name, page) in [
        ("a", "<a href=\"{}\">go</a>"),
        ("form", "<form action=\"{}\"><input></form>"),
        ("iframe", "<iframe src=\"{}\"></iframe>"),
    ] {
        let fill: Page = Arc::new(move |n, payload| {
            html(&shell(&page.replace("{}", &esc(payload))), 100 + n as u64)
        });
        let out = run(fill, Some(probe(&["html-attr-url"], "")), usize::MAX);
        let r = only(&out);
        assert_eq!(
            r.confidence,
            teapot_core::findings::Confidence::Firm,
            "{name}"
        );
    }
}

#[test]
fn formaction_and_other_stateful_pairs_prove_only_in_their_state() {
    let found = |page: &'static str| -> bool {
        let fill: Page = Arc::new(move |n, payload| {
            html(&shell(&page.replace("{}", &esc(payload))), 100 + n as u64)
        });
        let out = run(fill, Some(probe(&["html-attr-url"], "")), usize::MAX);
        assert!(!out.attempts.is_empty(), "{page}: the payload was sent");
        if out.reports.is_empty() {
            return false;
        }
        assert_eq!(
            out.reports[0].confidence,
            teapot_core::findings::Confidence::Firm,
            "{page}"
        );
        true
    };
    // A control that submits, in a form or linked to one: firm.
    for page in [
        "<form><button formaction=\"{}\">go</button></form>",
        "<form><button type=\"submit\" formaction=\"{}\">go</button></form>",
        "<form><button type=\"bogus\" formaction=\"{}\">go</button></form>",
        "<form><input type=\"submit\" formaction=\"{}\"></form>",
        "<form><input type=\"IMAGE\" formaction=\"{}\"></form>",
        "<form id=\"f\"></form><button form=\"f\" formaction=\"{}\">go</button>",
        "<form id=\"f\"><button form=\"f\" formaction=\"{}\">go</button></form>",
        "<map name=\"m\"><area href=\"{}\"></map>",
        // A misnested control outside the form's subtree is parser-owned.
        "<div><form action=\"/m\"></div><button formaction=\"{}\">go</button></form>",
        // The first element with the id is the form.
        "<form id=\"f\"></form><div id=\"f\"></div><button form=\"f\" formaction=\"{}\">go</button>",
        // An unrelated disabled fieldset beside an enabled owned submit.
        "<fieldset disabled><input></fieldset><form><button formaction=\"{}\">go</button></form>",
        // Identical markup is counted, not keyed: a disabled copy never taints an enabled one.
        "<form><fieldset disabled><button formaction=\"{}\">go</button></fieldset><button formaction=\"{}\">go</button></form>",
        "<form><fieldset disabled><button formaction=\"{}\">go</button><button formaction=\"{}\">go</button></fieldset><button formaction=\"{}\">go</button></form>",
        // Whatever comes before the first legend does not matter.
        "<form><fieldset disabled><span></span><legend><button formaction=\"{}\">go</button></legend></fieldset></form>",
        // The first legend of a disabled fieldset is not disabled.
        "<form><fieldset disabled><legend><button formaction=\"{}\">go</button></legend></fieldset></form>",
    ] {
        assert!(found(page), "{page}");
    }
    // A control that cannot submit, or has no form owner: no proof.
    for page in [
        "<form><input type=\"text\" formaction=\"{}\"></form>",
        "<form><input formaction=\"{}\"></form>",
        "<form><button type=\"button\" formaction=\"{}\">go</button></form>",
        "<form><button type=\"reset\" formaction=\"{}\">go</button></form>",
        "<form><button disabled formaction=\"{}\">go</button></form>",
        "<form><input type=\"submit\" disabled formaction=\"{}\"></form>",
        "<fieldset disabled><form><button formaction=\"{}\">go</button></form></fieldset>",
        "<form><fieldset disabled><button formaction=\"{}\">go</button></fieldset></form>",
        "<form><fieldset disabled><legend>x</legend><button formaction=\"{}\">go</button></fieldset></form>",
        "<form><fieldset disabled><button formaction=\"{}\">go</button><button formaction=\"{}\">go</button></fieldset></form>",
        // An inner disabled fieldset inside the exempting legend disables it.
        "<form><fieldset disabled><legend><fieldset disabled><button formaction=\"{}\">go</button></fieldset></legend></fieldset></form>",
        // A second legend is not exempt.
        "<form><fieldset disabled><legend>x</legend><legend><button formaction=\"{}\">go</button></legend></fieldset></form>",
        "<button formaction=\"{}\">go</button>",
        "<input type=\"submit\" formaction=\"{}\">",
        "<button form=\"nowhere\" formaction=\"{}\">go</button>",
        // An earlier non-form element with the id defeats `form=`.
        "<div id=\"f\"></div><form id=\"f\"></form><button form=\"f\" formaction=\"{}\">go</button>",
        "<form><button form=\"nowhere\" formaction=\"{}\">go</button></form>",
        "<area href=\"{}\">",
        "<frame src=\"{}\">",
    ] {
        assert!(!found(page), "{page}");
    }
}

#[test]
fn unrelated_nodes_cannot_starve_the_last_pair_of_the_document_budget() {
    // ~200,000 sibling <br> before the real sink: one selector list walks the
    // document once, so the owned formaction input is still reached.
    let fill: Page = Arc::new(|n, payload| {
        html(
            &shell(&format!(
                "{}<form><input type=\"submit\" formaction=\"{}\"></form>",
                "<br>".repeat(200_000),
                esc(payload)
            )),
            100 + n as u64,
        )
    });
    let out = run(fill, Some(probe(&["html-attr-url"], "")), usize::MAX);
    assert_eq!(
        only(&out).confidence,
        teapot_core::findings::Confidence::Firm
    );
}

#[test]
fn a_reflection_in_the_twentieth_script_is_still_proven() {
    // Every script the API returns is read: no cap of 16.
    let fill: Page = Arc::new(|n, payload| {
        let plain = "<script>var b = 1;</script>".repeat(19);
        let v = payload.replace('<', "\\x3c").replace('>', "\\x3e");
        html(
            &shell(&format!("{plain}<script>var a = '{v}';</script>")),
            100 + n as u64,
        )
    });
    let out = run(
        fill,
        Some(probe(&["script-string-single"], "'\"")),
        usize::MAX,
    );
    assert_eq!(
        only(&out).confidence,
        teapot_core::findings::Confidence::Firm
    );
}

#[test]
fn many_decoys_below_a_deep_shared_chain_never_use_up_the_document_budget() {
    // ~9,000 unowned submit buttons holding the probe under a 225-deep chain,
    // then one owned javascript: sink: the per-candidate decision is a table
    // read, so the budget is not spent before the real sink.
    let fill: Page = Arc::new(|n, payload| {
        let decoy = format!("<button formaction=\"/p?q={}\">x</button>", esc(payload));
        html(
            &shell(&format!(
                "{}{}{}<form><button formaction=\"{}\">go</button></form>",
                "<div>".repeat(225),
                decoy.repeat(9000),
                "</div>".repeat(225),
                esc(payload)
            )),
            100 + n as u64,
        )
    });
    let out = run(fill, Some(probe(&["html-attr-url"], "")), usize::MAX);
    assert_eq!(
        only(&out).confidence,
        teapot_core::findings::Confidence::Firm
    );
}

#[test]
fn decoys_never_use_up_the_budget_of_an_executable_pair() {
    // 32 `img src` decoys that hold the probe, then one anchor: firm.
    let fill: Page = Arc::new(|n, payload| {
        let decoys = format!("<img src=\"{}\">", esc(payload)).repeat(32);
        html(
            &shell(&format!("{decoys}<a href=\"{}\">go</a>", esc(payload))),
            100 + n as u64,
        )
    });
    let out = run(fill, Some(probe(&["html-attr-url"], "")), usize::MAX);
    assert_eq!(
        only(&out).confidence,
        teapot_core::findings::Confidence::Firm
    );
    // 40 anchors, only the last holds the probe: the selector sees only it.
    let fill: Page = Arc::new(|n, payload| {
        let plain = "<a href=\"/x\">x</a>".repeat(40);
        html(
            &shell(&format!("{plain}<a href=\"{}\">go</a>", esc(payload))),
            100 + n as u64,
        )
    });
    let out = run(fill, Some(probe(&["html-attr-url"], "")), usize::MAX);
    assert_eq!(
        only(&out).confidence,
        teapot_core::findings::Confidence::Firm
    );
    // About 1,990 unowned submit buttons holding the probe without running
    // it (half name no form, half sit outside any form), then one owned
    // button that runs it: the ownership lookup is amortized, so the
    // document budget is not spent before the real sink. Firm, no abort.
    let fill: Page = Arc::new(|n, payload| {
        let plain = format!("<button formaction=\"/p?q={}\">x</button>", esc(payload)).repeat(995);
        let named = format!(
            "<button form=\"nowhere\" formaction=\"/p?q={}\">x</button>",
            esc(payload)
        )
        .repeat(995);
        html(
            &shell(&format!(
                "{plain}{named}<form><button formaction=\"{}\">go</button></form>",
                esc(payload)
            )),
            100 + n as u64,
        )
    });
    let out = run(fill, Some(probe(&["html-attr-url"], "")), usize::MAX);
    assert_eq!(
        only(&out).confidence,
        teapot_core::findings::Confidence::Firm
    );
    // 40 anchors that all hold the probe but never run it, then one that does
    // (the 41st candidate of the pair): every candidate is looked at, firm.
    let fill: Page = Arc::new(|n, payload| {
        let junk = format!("<a href=\"/p?q={}\">x</a>", esc(payload)).repeat(40);
        html(
            &shell(&format!("{junk}<a href=\"{}\">go</a>", esc(payload))),
            100 + n as u64,
        )
    });
    let out = run(fill, Some(probe(&["html-attr-url"], "")), usize::MAX);
    assert_eq!(
        only(&out).confidence,
        teapot_core::findings::Confidence::Firm
    );
}

#[test]
fn a_payload_is_never_sent_where_the_probe_saw_its_characters_encoded() {
    // HTML text with everything encoded: nothing to send.
    let c = context("html-text");
    let out = run(page_of(c.twin), Some(probe(&["html-text"], "")), usize::MAX);
    assert!(out.attempts.is_empty(), "{:?}", out.attempts);
    // A double-quoted attribute with only `'` raw: no breakout can work.
    let c = context("html-attr-double");
    let out = run(
        page_of(c.twin),
        Some(probe(&["html-attr-double"], "'")),
        usize::MAX,
    );
    assert!(out.attempts.is_empty(), "{:?}", out.attempts);
}

/// bn-2dm1e: a probe cut short did not show which characters come back raw, so
/// the payloads left out for one were not ruled out, and the check says so.
#[test]
fn a_payload_left_out_because_the_probe_was_cut_short_is_told() {
    let page = || page_of(|v| shell(&format!("<p>{v}</p>")));
    let whole = run(page(), Some(probe(&["html-text"], "")), 15);
    assert_nothing_sent(&whole);
    assert_eq!(whole.returned["left_out"], Json::Null);
    let mut cut = probe(&["html-text"], "");
    cut["interrupted"] = json!({"kind": "refused", "reason": "backend-refused"});
    let cut = run(page(), Some(cut), 15);
    assert_nothing_sent(&cut);
    assert_eq!(cut.returned["left_out"], Json::Bool(true));
}

#[test]
fn a_point_the_probe_saw_silent_or_never_probed_sends_nothing() {
    let c = context("html-text");
    for p in [
        None,
        Some(probe(&[], "'\"<>")),
        Some(probe(&["json"], "'\"<>")),
    ] {
        let out = run(page_of(c.planted), p, usize::MAX);
        assert!(out.attempts.is_empty() && out.reports.is_empty());
    }
    // Header and text reflections are not script contexts either.
    let out = run(
        page_of(c.planted),
        Some(probe(&["header", "text"], "'\"<>")),
        usize::MAX,
    );
    assert_nothing_sent(&out);
    // A blocked probe concludes nothing.
    let mut blocked = probe(&["html-text"], "'\"<>");
    blocked["blocked"] = json!(true);
    let out = run(page_of(c.planted), Some(blocked), usize::MAX);
    assert_nothing_sent(&out);
}

// ---- What is not evidence -----------------------------------------------------------

#[test]
fn a_reflection_in_json_or_plain_text_is_not_markup() {
    for ctype in [
        "application/json",
        "text/plain",
        "application/javascript",
        // bn-384g9: a word in a parameter is no type, nor is it one behind a
        // comma in quoted text.
        "text/plain; note=\"text/html\"",
        "text/plain; note=\"a, text/html\"",
    ] {
        let page: Page = Arc::new(move |n, p| {
            answer(
                Some(ctype),
                &format!("{{\"q\":\"{p}\"}} <script>x</script>"),
                100 + n as u64,
            )
        });
        let out = run(page, Some(probe(&["html-text"], "'\"<>")), usize::MAX);
        assert!(out.reports.is_empty(), "{ctype}: {:?}", out.reports);
    }
}

/// th-3j441l: a browser goes by the last valid type of a list, or of several
/// fields, so a page is judged when any of them is HTML.
#[test]
fn a_page_with_several_types_is_judged_when_a_browser_may_render_it() {
    for types in [
        &["text/plain, text/html"][..],
        &["text/plain;charset=utf-8, text/html;charset=utf-8"],
        &["text/html, text/plain"],
        &["text/plain", "text/html"],
        &["application/json", "text/plain", "application/xhtml+xml"],
        &["text/plain; note=\"a, b\"", "Text/HTML"],
    ] {
        let c = context("html-text");
        let page: Page = Arc::new(move |n, p| {
            let mut answer = answer(None, &(c.planted)(p), 100 + n as u64);
            for value in types {
                answer.headers.push("Content-Type", *value);
            }
            answer
        });
        let out = run(page, Some(probe(&["html-text"], "'\"<>")), usize::MAX);
        assert_eq!(out.reports.len(), 1, "{types:?}");
        assert_eq!(only(&out).confidence, Confidence::Firm, "{types:?}");
    }
}

#[test]
fn a_page_with_no_content_type_is_only_tentative() {
    let c = context("html-text");
    let page: Page = Arc::new(move |n, p| answer(None, &(c.planted)(p), 100 + n as u64));
    let out = run(page, Some(probe(&["html-text"], "'\"<>")), usize::MAX);
    assert_eq!(only(&out).confidence, Confidence::Tentative);
}

#[test]
fn a_marker_in_a_script_string_comment_or_template_text_is_not_code() {
    // The probe says "script code", the page writes the value somewhere that
    // never runs it.
    let pages: [fn(&str) -> String; 4] = [
        |q| {
            shell(&format!(
                "<script>var a = \"{}\";</script>",
                q.replace('"', "x")
            ))
        },
        |q| shell(&format!("<script>// {q}\nvar b = 1;</script>")),
        |q| shell(&format!("<script>/* {q} */ var b = 1;</script>")),
        |q| shell(&format!("<script>var a = `{q}`;</script>")),
    ];
    for f in pages {
        let out = run(page_of(f), Some(probe(&["script"], "'\"<>")), usize::MAX);
        assert!(out.reports.is_empty(), "{:?}", out.reports);
    }
}

#[test]
fn a_template_expression_is_code_and_a_marker_after_it_still_counts() {
    let c = context("script-template");
    let out = run(
        page_of(c.planted),
        Some(probe(&["script-template"], "")),
        usize::MAX,
    );
    assert_eq!(out.attempts[0], "${tpxssa(1)}");
    assert_eq!(only(&out).detail["proof"], "code");
}

#[test]
fn a_challenge_ends_the_run_and_is_never_evidence() {
    let page: Page = Arc::new(|n, _| {
        let mut r = html("<p>Just a moment... <tpxssa></p>", 100 + n as u64);
        r.class = ResponseClass::Blocked;
        r.status = Some(403);
        r.blocked = Some("cloudflare/cloudflare-mitigated".to_owned());
        r
    });
    let out = run(
        page,
        Some(probe(&["html-text", "script"], "'\"<>")),
        usize::MAX,
    );
    assert_no_report(&out);
    assert_eq!(out.attempts.len(), 1, "{:?}", out.attempts);
}

#[test]
fn a_refusal_ends_the_run_and_is_not_retried() {
    let c = context("html-text");
    let out = run(
        page_of(c.planted),
        Some(probe(&["html-text", "script"], "'\"<>")),
        0,
    );
    assert_no_report(&out);
    assert_eq!(out.attempts.len(), 1, "one refused attempt, no loop");
}

#[test]
fn a_hit_the_second_payload_does_not_repeat_is_tentative() {
    // An unstable page: the raw reflection shows once.
    let page: Page = Arc::new(|n, p| {
        let body = if n == 0 {
            format!("<p>Results for: {p}</p>")
        } else {
            format!("<p>Results for: {}</p>", esc(p))
        };
        html(&body, 100 + n as u64)
    });
    let out = run(page, Some(probe(&["html-text"], "'\"<>")), usize::MAX);
    let r = only(&out);
    assert_eq!(r.confidence, Confidence::Tentative);
    assert_eq!(r.detail["confirmed"], false);
}

#[test]
fn a_hit_with_no_budget_for_the_confirmation_is_tentative() {
    let c = context("html-text");
    let out = run(page_of(c.planted), Some(probe(&["html-text"], "'\"<>")), 1);
    let r = only(&out);
    assert_eq!(r.confidence, Confidence::Tentative);
    assert_eq!(out.attempts.len(), 2, "the refused confirmation counts");
}

#[test]
fn a_page_that_changes_on_its_own_and_never_shows_the_marker_is_silent() {
    let page: Page =
        Arc::new(|n, _| html(&format!("<p>visitors today: {}</p>", n * 7), 100 + n as u64));
    let out = run(page, Some(probe(&["html-text"], "'\"<>")), usize::MAX);
    assert_no_report(&out);
}

#[test]
fn a_truncated_body_that_lacks_the_proof_is_silent() {
    // The reflection is past the cap: the answer is cut before it.
    let page: Page = Arc::new(|n, p| {
        let mut r = html(
            &format!("{}<p>{p}</p>", "<i>x</i>".repeat(10)),
            100 + n as u64,
        );
        r.body.truncate(40);
        r.truncated = true;
        r
    });
    let out = run(page, Some(probe(&["html-text"], "'\"<>")), usize::MAX);
    assert_no_report(&out);
}

#[test]
fn a_hostile_body_is_read_within_bounds() {
    // A megabyte of quotes in the script: the lexer gives up, no finding,
    // and the run ends.
    let page: Page = Arc::new(|n, p| {
        html(
            &format!("<script>{}{p}</script>", "''".repeat(500_000)),
            100 + n as u64,
        )
    });
    let out = run(page, Some(probe(&["script"], "'\"<>")), usize::MAX);
    assert_no_report(&out);
    // Nesting past the parser's depth cut hides the reflection (no finding,
    // the run ends); a deep but readable page is still read.
    let nested = |depth: usize| -> Page {
        Arc::new(move |n, p| {
            html(
                &format!(
                    "{}<p>{p}</p>{}",
                    "<div>".repeat(depth),
                    "</div>".repeat(depth)
                ),
                100 + n as u64,
            )
        })
    };
    let out = run(
        nested(5_000),
        Some(probe(&["html-text"], "'\"<>")),
        usize::MAX,
    );
    assert_no_report(&out);
    let out = run(
        nested(100),
        Some(probe(&["html-text"], "'\"<>")),
        usize::MAX,
    );
    assert_eq!(out.reports.len(), 1);
}

#[test]
fn a_hostile_word_in_the_page_never_reaches_the_finding() {
    // The page puts a credential-looking word and a long run next to the
    // reflection; the finding holds the punctuation only.
    let page: Page = Arc::new(|n, p| {
        html(
            &format!(
                "<p>token=SECRETVALUE12345 {}\u{7}<b>{p}</b></p>",
                "w".repeat(5_000)
            ),
            100 + n as u64,
        )
    });
    let out = run(page, Some(probe(&["html-text"], "'\"<>")), usize::MAX);
    let r = only(&out);
    let text = serde_json::to_string(&r.detail).expect("json");
    assert!(!text.contains("SECRETVALUE"), "{text}");
    assert!(!text.contains("wwww"), "{text}");
    let verify = r.detail["verify"].as_str().expect("verify");
    assert!(verify.len() < 64, "{verify}");
    assert!(!verify.chars().any(char::is_control), "{verify}");
}

#[test]
fn the_retest_rule_quotes_what_it_holds() {
    let c = context("html-attr-double");
    let out = run(
        page_of(c.planted),
        Some(probe(&["html-attr-double"], "'\"")),
        usize::MAX,
    );
    let verify = only(&out).detail["verify"].as_str().expect("verify");
    // The payload holds double quotes: they are escaped for the grammar.
    assert_eq!(verify, "res.body:\"=\\\"\\\" tpxssa=1 x=\\\"\"");
}

// ---- Counts against the profiles ----------------------------------------------------

#[test]
fn the_sends_stay_within_the_declared_payloads_of_each_profile() {
    // A point that reflects in three contexts, on a page that encodes all
    // of them: the worst case for the sends. The ceiling is the declared
    // payloads (2, 6, 15); the check never writes more than ceiling + the
    // one refused attempt that ends it.
    let page: Page = Arc::new(|n, p| {
        html(
            &format!(
                "<p>{}</p><input value=\"{}\"><script>var a = {};</script>",
                esc(p),
                esc(p),
                js_string(p)
            ),
            100 + n as u64,
        )
    });
    let contexts = ["html-text", "html-attr-double", "script-string-single"];
    for ceiling in [2usize, 6, 15] {
        let out = run(Arc::clone(&page), Some(probe(&contexts, "'\"<>")), ceiling);
        assert_no_report(&out);
        assert!(
            out.attempts.len() <= ceiling + 1,
            "ceiling {ceiling}: {:?}",
            out.attempts
        );
    }
    // With room, the three contexts take 2 + 2 + 2 payloads and no more.
    let out = run(page, Some(probe(&contexts, "'\"<>")), 15);
    assert_eq!(out.attempts.len(), 6, "{:?}", out.attempts);
}

#[test]
fn the_check_declares_what_the_planner_counts() {
    let regs = {
        let lua = Lua::new();
        (check_setup(crate::loader::bundled::LIBRARY))(&lua).expect("setup");
        let bundled = ALL
            .iter()
            .find(|b| b.name == "active-xss")
            .expect("the bundled file");
        let file = ScriptFile::new(
            ScriptId::new(bundled.name, Source::Bundled, None),
            bundled.text.as_bytes().to_vec(),
        );
        prepare(&lua, Generation(1), &[file], &|| {})
            .remove(0)
            .expect("loads")
            .checks
    };
    assert_eq!(regs.len(), 1);
    let reg = &regs[0];
    assert_eq!(reg.id, "xss.reflected");
    assert_eq!(
        (
            reg.payloads.quick,
            reg.payloads.standard,
            reg.payloads.thorough
        ),
        (2, 6, 15)
    );
    assert!(reg.needs_reaction);
    assert!(!reg.foreign_host);
}
