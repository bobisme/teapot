//! The bundled active check `ssti.arith` (`bundled/active-ssti.lua`; bn-4xv0)
//! run on built answers through a fake sender: the planted case in each
//! syntax, every control that must stay silent, and the ways an answer can
//! be no evidence (blocked, refused, cut, unstable). The same check against
//! the testbed through a real scan is `teapot-engine`'s
//! `lab/active_ssti.rs`.

use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use teapot_core::flow::connection::Scheme;
use teapot_core::flow::{
    Annotations, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
    Origin, Provenance, Request, RequestLine, Response, StatusLine, Timing, WireBytes,
};
use teapot_core::points::{Options, points};
use teapot_core::session::logged_out::CompiledRule;

use super::*;
use crate::api::check_ctx::{
    ActiveCall, CheckOp, CheckResponse, CheckValue, ReportRequest, ResponseClass,
};
use crate::handoff::{BodyState, FlowSnapshot, OpId};
use crate::loader::bundled::ALL;
use crate::loader::{Choice, Planned, ScriptFile, check_setup, commit, prepare};
use crate::ops::{Caller, CompletionFn, Job, JobId, JobKind, JobResult, OpRunner, OpValue};
use crate::script::{Generation, ScriptId, Source};

/// Hang guard only (rule 11).
const HANG: Duration = Duration::from_secs(30);

/// The check's id.
const CHECK: &str = "ssti.arith";

/// The four syntaxes, opening and closing, as the check writes them (the
/// inner text is trimmed by the page).
const SYNTAXES: [(&str, &str); 4] = [("{{", "}}"), ("${", "}"), ("<%=", "%>"), ("#{", "}")];

/// What a page makes of the payload written at the point.
type Site = Box<dyn Fn(&str) -> CheckResponse + Send + Sync>;

/// Answers each check op from a [`Site`] and keeps what the check did.
struct Fake {
    site: Site,
    sent: Mutex<Vec<String>>,
    reports: Mutex<Vec<ReportRequest>>,
}

fn answer(body: &[u8], flow: u64) -> CheckResponse {
    let mut headers = Headers::new();
    headers.push("Content-Type", "text/html");
    CheckResponse {
        class: ResponseClass::Answered,
        status: Some(200),
        headers,
        body: body.to_vec(),
        length: body.len() as u64,
        truncated: false,
        elapsed: Duration::from_millis(5),
        blocked: None,
        flow: Some(FlowId(flow)),
        refused: None,
        message: None,
    }
}

impl OpRunner for Fake {
    fn start(&self, _job: JobId, _op: OpId, request: OpRequest, done: CompletionFn) {
        let OpRequest::Check(op) = request else {
            panic!("only check ops are expected");
        };
        let value = match op {
            CheckOp::Send(edit) => {
                let payload = String::from_utf8_lossy(&edit.payload).into_owned();
                let count = {
                    let mut sent = self.sent.lock().expect("lock");
                    sent.push(payload.clone());
                    sent.len() as u64
                };
                let mut r = (self.site)(&payload);
                if r.flow.is_some() {
                    r.flow = Some(FlowId(100 + count));
                }
                CheckValue::Response(Box::new(r))
            }
            CheckOp::Baseline => {
                let mut one = (self.site)("tea");
                let mut two = (self.site)("tea");
                one.flow = Some(FlowId(10));
                two.flow = Some(FlowId(11));
                CheckValue::Baseline(vec![one, two])
            }
            CheckOp::Report(report) => {
                self.reports.lock().expect("lock").push(*report);
                CheckValue::Reported {
                    finding: 1,
                    new: true,
                }
            }
            // bn-3bhm added CheckOp::Readback; only stored checks issue it.
            CheckOp::Readback(_) => unreachable!("only a stored check uses ctx:readback"),
            CheckOp::Oob => unreachable!("only a blind check uses ctx:oob"),
            CheckOp::Timing(_) => unreachable!("the SSTI check does not use ctx:timing"),
        };
        done(Ok(OpValue::Check(value)));
    }

    fn cancel(&self, _job: JobId) {}
}

/// The bundled scripts, loaded as the engine loads them.
fn pack() -> crate::check::Setup {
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

/// The base flow: `GET /greet?name=tea` answered with `captured`.
fn snapshot(captured: &str) -> FlowSnapshot {
    let timing: Timing = serde_json::from_str(
        r#"{"start":"2026-11-19T10:00:00Z","headers_done":null,"body_done":null}"#,
    )
    .expect("timing");
    let mut headers = Headers::default();
    headers.push("Content-Type", b"text/html".to_vec());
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
                    target: "/greet?name=tea".into(),
                    version: HttpVersion::Http11,
                }),
                headers: Headers::default(),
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
                    status: 200,
                    reason: "".into(),
                }),
                headers,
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
        request_body: BodyState::None,
        response_body: BodyState::Buffered {
            decoded: captured.as_bytes().to_vec(),
            raw: None,
        },
        in_scope: true,
    }
}

/// What one run did.
struct Outcome {
    sent: Vec<String>,
    reports: Vec<ReportRequest>,
}

/// Runs the check once at `name` against `site`; the base flow was
/// answered with `captured`.
fn run_on(captured: &str, site: Site) -> Outcome {
    let fake = Arc::new(Fake {
        site,
        sent: Mutex::new(Vec::new()),
        reports: Mutex::new(Vec::new()),
    });
    let runner: Arc<dyn OpRunner> = Arc::clone(&fake) as Arc<dyn OpRunner>;
    let host = CheckHost::start(Limits::default(), runner, pack()).expect("start");
    let snap = snapshot(captured);
    let point = points(&snap.flow.request, b"", &Options::default())
        .into_iter()
        .find(|p| p.name == "name")
        .expect("the query point");
    let (tx, rx) = mpsc::channel::<(JobId, JobResult)>();
    host.submit(Job {
        id: JobId(1),
        kind: JobKind::Active(Box::new(ActiveCall {
            macro_target: false,
            nonce: String::new(),
            script: "active-ssti".to_owned(),
            check: CHECK.to_owned(),
            flow: Arc::new(snap),
            point: Some(point),
            probe: None,
        })),
        caller: Caller {
            script: Some("active-ssti".to_owned()),
            depth: 0,
        },
        done: Box::new(move |r| {
            let _ = tx.send((JobId(1), r));
        }),
    })
    .expect("queued");
    let (_, result) = rx.recv_timeout(HANG).expect("done");
    result.unwrap_or_else(|e| panic!("the run failed: {e:?}"));
    host.stop();
    let sent = fake.sent.lock().expect("lock").clone();
    let reports = fake.reports.lock().expect("lock").clone();
    Outcome { sent, reports }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// A page that runs `a*b` inside the delimiters of the syntaxes `enabled`
/// (indices into [`SYNTAXES`]) and echoes the rest. `extra` is static text.
fn engine(enabled: &'static [usize], extra: &'static str) -> Site {
    Box::new(move |input: &str| {
        let mut text = input.to_owned();
        for &i in enabled {
            let (open, close) = SYNTAXES[i];
            while let Some(start) = text.find(open) {
                let Some(len) = text[start + open.len()..].find(close) else {
                    break;
                };
                let inner = &text[start + open.len()..start + open.len() + len];
                let product: Option<i64> = inner.split_once('*').and_then(|(a, b)| {
                    Some(a.trim().parse::<i64>().ok()? * b.trim().parse::<i64>().ok()?)
                });
                let Some(product) = product else { break };
                text.replace_range(
                    start..start + open.len() + len + close.len(),
                    &product.to_string(),
                );
            }
        }
        answer(
            format!("<h1>Hello, {}</h1>{extra}", html_escape(&text)).as_bytes(),
            0,
        )
    })
}

/// A page that only echoes the input, HTML-escaped, beside `extra`.
fn echo(extra: &'static str) -> Site {
    Box::new(move |input: &str| {
        answer(
            format!("<h1>Hello, {}</h1>{extra}", html_escape(input)).as_bytes(),
            0,
        )
    })
}

fn silent(o: &Outcome) {
    assert!(o.reports.is_empty(), "no finding expected: {:?}", o.reports);
}

fn one(o: &Outcome) -> &ReportRequest {
    assert_eq!(o.reports.len(), 1, "one finding: {:?}", o.reports);
    &o.reports[0]
}

// ---- found ----------------------------------------------------------------

#[test]
fn the_planted_engine_is_found_in_each_syntax_and_named() {
    for (i, name) in ["{{ }}", "${ }", "<%= %>", "#{ }"].into_iter().enumerate() {
        let site: Site = match i {
            0 => engine(&[0], ""),
            1 => engine(&[1], ""),
            2 => engine(&[2], ""),
            _ => engine(&[3], ""),
        };
        let o = run_on("<h1>Hello, tea</h1>", site);
        let report = one(&o);
        assert_eq!(report.detail["syntax"], name, "{:?}", report.detail);
        assert_eq!(report.confidence, teapot_core::findings::Confidence::Firm);
        // The first expression of each syntax tried before it, then the
        // confirming second one in the matching syntax.
        assert_eq!(o.sent.len(), i + 2, "{:?}", o.sent);
        assert!(
            report.detail["point"]
                .as_str()
                .is_some_and(|p| p.ends_with("query:name")),
            "{:?}",
            report.detail
        );
        // Baseline, the answer and the confirmation are the evidence.
        assert_eq!(report.evidence.len(), 4, "{:?}", report.evidence);
    }
}

/// bn-384g9: a Latin-1 page has a pound sign or a hard space beside the number
/// as one byte that is no UTF-8. Another digit there still makes it another
/// number.
#[test]
fn a_number_beside_a_character_of_any_charset_is_a_whole_number() {
    let page = |beside: &'static [u8]| -> Site {
        let site = engine(&[0], "");
        Box::new(move |input| {
            let mut r = site(input);
            let text = String::from_utf8(r.body).expect("text");
            let (open, rest) = text.split_once("Hello, ").expect("the name");
            let (name, close) = rest.split_once("</h1>").expect("its end");
            r.body = [
                open.as_bytes(),
                beside,
                name.as_bytes(),
                beside,
                close.as_bytes(),
            ]
            .concat();
            r
        })
    };
    for beside in [&b"\xa3"[..], b"\xa0", "£".as_bytes()] {
        one(&run_on("", page(beside)));
    }
    silent(&run_on("", page(b"\xa37")));
}

#[test]
fn the_confirmation_is_a_second_different_expression() {
    let o = run_on("<h1>Hello, tea</h1>", engine(&[0], ""));
    assert_eq!(o.sent, ["{{7*191}}", "{{13*149}}"]);
}

#[test]
fn the_finding_carries_a_verify_rule_that_holds_for_the_planted_page_only() {
    let o = run_on("<h1>Hello, tea</h1>", engine(&[0], ""));
    let verify = one(&o).detail["verify"]
        .as_str()
        .expect("verify")
        .to_owned();
    let rule = CompiledRule::parse(&verify).expect("a response rule");
    let on = |body: &str| {
        let snap = snapshot(body);
        let response = snap.flow.response.expect("response");
        rule.matches(&response, body.as_bytes(), true)
    };
    // Both requests the check sent reproduce while the page evaluates them.
    assert!(on("<h1>Hello, 1337</h1>"));
    assert!(on("<h1>Hello, 1937</h1>"));
    // Fixed: the text is echoed, or nothing is.
    assert!(!on("<h1>Hello, {{7*191}}</h1><p>1337</p>"));
    assert!(!on("<h1>Hello, </h1>"));
}

#[test]
fn nothing_from_the_page_is_copied_into_the_finding() {
    let o = run_on(
        "<h1>Hello, tea</h1>",
        engine(&[0], "<p>secret-marker-8d41f</p>"),
    );
    let text = format!("{:?}", one(&o).detail);
    assert!(!text.contains("secret-marker"), "{text}");
}

// ---- silent ---------------------------------------------------------------

#[test]
fn a_page_that_only_reflects_the_input_is_silent() {
    let o = run_on(
        "<h1>Hello, tea</h1><p>Page 7 of 49</p>",
        echo("<p>Page 7 of 49</p>"),
    );
    silent(&o);
    // One try per syntax, nothing more.
    assert_eq!(o.sent.len(), 4, "{:?}", o.sent);
}

#[test]
fn a_page_that_reflects_the_input_unescaped_is_silent() {
    let site: Site = Box::new(|input: &str| answer(format!("<h1>{input}</h1>").as_bytes(), 0));
    silent(&run_on("<h1>tea</h1>", site));
}

#[test]
fn a_page_that_already_holds_the_number_is_silent() {
    // The number is in the captured answer and in every answer; the text is
    // echoed. Neither the baseline nor the product shows a change.
    let page = "<p>Order 1337 shipped</p><p>Ref 1937</p>";
    let o = run_on(&format!("<h1>Hello, tea</h1>{page}"), echo(page));
    silent(&o);
}

#[test]
fn a_page_whose_baseline_holds_the_product_is_silent_even_when_it_evaluates() {
    let page = "<p>Order 1337 shipped</p><p>Ref 1937</p>";
    let o = run_on(
        &format!("<h1>Hello, tea</h1>{page}"),
        engine(&[0, 1, 2, 3], page),
    );
    silent(&o);
}

#[test]
fn a_page_with_the_number_already_but_no_engine_is_silent_with_the_text_dropped() {
    // The input is not echoed at all; the number is a constant of the page.
    let site: Site = Box::new(|_: &str| answer(b"<p>Order 1337 shipped</p>", 0));
    silent(&run_on("<p>Order 1337 shipped</p>", site));
}

#[test]
fn a_page_that_prints_one_number_for_anything_is_not_confirmed() {
    // 1337 for any braces at all: the second expression disagrees.
    let site: Site = Box::new(|input: &str| {
        if input.contains("{{") {
            answer(b"<h1>Hello, 1337</h1>", 0)
        } else {
            answer(b"<h1>Hello, tea</h1>", 0)
        }
    });
    let o = run_on("<h1>Hello, tea</h1>", site);
    silent(&o);
    assert_eq!(o.sent.len(), 5, "one confirmation, then the other syntaxes");
}

#[test]
fn an_engine_that_keeps_the_literal_beside_the_result_is_silent() {
    // The control: the text of the expression is still in the page.
    let site: Site = Box::new(|input: &str| {
        answer(
            format!("<h1>{{{{1337}}}} from {}</h1>", html_escape(input)).as_bytes(),
            0,
        )
    });
    silent(&run_on("<h1>tea</h1>", site));
}

#[test]
fn a_blocked_answer_is_no_evidence_and_ends_the_run() {
    let site: Site = Box::new(|input: &str| {
        if input == "tea" {
            return answer(b"<h1>tea</h1>", 0);
        }
        let mut r = answer(b"Just a moment... 1337", 0);
        r.status = Some(403);
        r.class = ResponseClass::Blocked;
        r.blocked = Some("cloudflare/cloudflare-mitigated".to_owned());
        r
    });
    let o = run_on("<h1>tea</h1>", site);
    silent(&o);
    assert_eq!(o.sent.len(), 1, "a challenge is not retried or looped on");
}

#[test]
fn a_blocked_baseline_ends_the_run_before_any_send() {
    let site: Site = Box::new(|_: &str| {
        let mut r = answer(b"Just a moment...", 0);
        r.class = ResponseClass::Blocked;
        r.blocked = Some("egress-blocked".to_owned());
        r
    });
    let o = run_on("<h1>tea</h1>", site);
    silent(&o);
    assert!(o.sent.is_empty(), "{:?}", o.sent);
}

#[test]
fn a_refusal_is_data_and_ends_the_run() {
    let site: Site = Box::new(|input: &str| {
        if input == "tea" {
            return answer(b"<h1>tea</h1>", 0);
        }
        CheckResponse::refused("payload-ceiling", "enough")
    });
    let o = run_on("<h1>tea</h1>", site);
    silent(&o);
    assert_eq!(o.sent.len(), 1);
}

#[test]
fn an_unknown_outcome_is_no_evidence() {
    let site: Site = Box::new(|input: &str| {
        if input == "tea" {
            return answer(b"<h1>tea</h1>", 0);
        }
        let mut r = answer(b"", 0);
        r.class = ResponseClass::Unknown;
        r.status = None;
        r
    });
    silent(&run_on("<h1>tea</h1>", site));
}

#[test]
fn a_truncated_body_is_no_evidence() {
    let inner = engine(&[0], "");
    let site: Site = Box::new(move |input: &str| {
        let mut r = inner(input);
        r.truncated = true;
        r
    });
    silent(&run_on("<h1>tea</h1>", site));
}

#[test]
fn an_unstable_site_gives_no_finding() {
    // Every answer is different and none holds a product.
    let n = std::sync::atomic::AtomicU64::new(0);
    let site: Site = Box::new(move |_: &str| {
        let k = n.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        answer(
            format!("<p>visitor number {}</p>", 9000 + k * 7919).as_bytes(),
            0,
        )
    });
    silent(&run_on("<p>visitor number 1</p>", site));
}

#[test]
fn a_hostile_body_is_bounded_and_matched_in_linear_time() {
    // A megabyte of near-matches, the product far past the searched prefix.
    let site: Site = Box::new(|_: &str| {
        let mut body = "13371".repeat(200_000);
        body.push_str(" 1337 ");
        answer(body.as_bytes(), 0)
    });
    silent(&run_on("<p>tea</p>", site));
}

#[test]
fn the_check_declares_what_it_sends() {
    let text = crate::loader::bundled::ALL
        .iter()
        .find(|b| b.name == "active-ssti")
        .expect("registered")
        .text;
    assert!(text.contains("payloads = { quick = 4, standard = 8, thorough = 8 }"));
    assert!(text.contains("severity = \"high\""));
}
