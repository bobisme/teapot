//! The bundled active checks of open redirect and CRLF / header injection
//! (`bundled/active-redirect-crlf.lua`; bn-j2ux) in the real check state with
//! a fake site: what each sends, what each reports, and, as much, what each
//! never reports. The testbed's planted pages and their clean twins are
//! covered end to end by `teapot-engine`'s `lab/active_redirect.rs`; these
//! tests reach the cases a testbed page cannot make (a Location that holds
//! the target only in its query, a header that holds the marker only inside
//! its value, a challenge, a refusal, a site that changes by itself, hostile
//! sizes).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use teapot_core::findings::{Confidence, EvidenceRole};
use teapot_core::flow::connection::Scheme;
use teapot_core::flow::{
    Annotations, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
    Origin, Provenance, Request, RequestLine, Timing, WireBytes,
};
use teapot_core::points::{Options, points};

use crate::api::check_ctx::{
    ActiveCall, CheckOp, CheckResponse, CheckValue, ReportRequest, ResponseClass,
};
use crate::check::CheckHost;
use crate::handoff::{BodyState, FlowSnapshot, OpId};
use crate::limits::Limits;
use crate::loader::bundled::ALL;
use crate::loader::{Choice, Planned, ScriptFile, check_setup, commit, prepare};
use crate::ops::{
    Caller, CompletionFn, Job, JobId, JobKind, OpError, OpRequest, OpRunner, OpValue,
};
use crate::script::{Generation, ScriptId, Source};

/// Hang guard only (rule 11).
const HANG: Duration = Duration::from_secs(30);

const REDIRECT: &str = "redirect.open";
const CRLF: &str = "crlf.header";

/// The declared payload ceiling of each check, thorough profile (the most a
/// run may send: the lab test reads the same numbers from the scan).
const REDIRECT_CEILING: usize = 4;
/// The same, for a parameter whose value is an absolute URL (bn-35jk): the
/// three shapes, four allow-list shapes and the control.
const REDIRECT_URL_CEILING: usize = 8;
const CRLF_CEILING: usize = 4;

type Answer = Box<dyn Fn(&[u8], usize) -> CheckResponse + Send + Sync>;

/// A site: answers each send from the payload and the send's number, and
/// keeps what the check asked.
struct Site {
    answer: Answer,
    sends: Mutex<Vec<Vec<u8>>>,
    reports: Mutex<Vec<ReportRequest>>,
    baselines: AtomicU64,
    flows: AtomicU64,
}

impl OpRunner for Site {
    fn start(&self, _job: JobId, _op: OpId, request: OpRequest, done: CompletionFn) {
        let OpRequest::Check(op) = request else {
            done(Err(OpError {
                code: 1,
                reason: "unexpected".to_owned(),
                message: "not a check op".to_owned(),
                fix: None,
            }));
            return;
        };
        let next = |this: &Self| FlowId(100 + this.flows.fetch_add(1, Ordering::SeqCst));
        match op {
            CheckOp::Send(edit) => {
                let n = {
                    let mut sends = self.sends.lock().expect("lock");
                    sends.push(edit.payload.clone());
                    sends.len() - 1
                };
                let mut r = (self.answer)(&edit.payload, n);
                if r.class != ResponseClass::Refused && r.flow.is_none() {
                    r.flow = Some(next(self));
                }
                done(Ok(OpValue::Check(CheckValue::Response(Box::new(r)))));
            }
            CheckOp::Baseline => {
                self.baselines.fetch_add(1, Ordering::SeqCst);
                let mut a = answer(200, &[], "plain page");
                a.flow = Some(next(self));
                let mut b = answer(200, &[], "plain page");
                b.flow = Some(next(self));
                done(Ok(OpValue::Check(CheckValue::Baseline(vec![a, b]))));
            }
            CheckOp::Report(report) => {
                self.reports.lock().expect("lock").push(*report);
                done(Ok(OpValue::Check(CheckValue::Reported {
                    finding: 1,
                    new: true,
                })));
            }
            // bn-3bhm added CheckOp::Readback; only stored checks issue it.
            CheckOp::Readback(_) => unreachable!("only a stored check uses ctx:readback"),
            CheckOp::Oob => unreachable!("only a blind check uses ctx:oob"),
            CheckOp::Timing(_) => unreachable!("the redirect/CRLF checks do not use ctx:timing"),
        }
    }

    fn cancel(&self, _job: JobId) {}
}

/// An answered response.
fn answer(status: u16, headers: &[(&str, &str)], body: &str) -> CheckResponse {
    let mut h = Headers::new();
    for (n, v) in headers {
        h.push(*n, v.as_bytes().to_vec());
    }
    CheckResponse {
        class: ResponseClass::Answered,
        status: Some(status),
        headers: h,
        body: body.as_bytes().to_vec(),
        length: body.len() as u64,
        truncated: false,
        elapsed: Duration::from_millis(5),
        blocked: None,
        flow: None,
        refused: None,
        message: None,
    }
}

fn text(payload: &[u8]) -> String {
    String::from_utf8_lossy(payload).into_owned()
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
                scheme: Scheme::Https,
                host: "shop.example.com".to_owned(),
                port: 443,
            }),
            connection: ConnectionFacts::default(),
            request: Request {
                line: Some(RequestLine {
                    method: "GET".into(),
                    target: "/go?url=%2Fhome".into(),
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

fn loaded() -> crate::check::Setup {
    Box::new(|lua: &mlua::Lua| {
        check_setup(crate::loader::bundled::LIBRARY)(lua)?;
        let b = ALL
            .iter()
            .find(|b| b.name == "active-redirect-crlf")
            .expect("the bundled file");
        let file = ScriptFile::new(
            ScriptId::new(b.name, Source::Bundled, None),
            b.text.as_bytes().to_vec(),
        );
        let prepared = prepare(lua, Generation(1), &[file], &|| {});
        assert!(prepared[0].is_ok(), "{:?}", prepared[0]);
        commit(
            lua,
            Generation(1),
            &[Planned {
                name: b.name.to_owned(),
                choice: Choice::New,
            }],
        )
        .map_err(|e| mlua::Error::runtime(format!("{e:?}")))?;
        Ok(())
    })
}

/// What one run did.
struct Run {
    sends: Vec<String>,
    reports: Vec<ReportRequest>,
    baselines: u64,
}

impl Run {
    /// The one report, which every finding test needs.
    fn one(&self) -> &ReportRequest {
        assert_eq!(self.reports.len(), 1, "{:?}", self.reports);
        &self.reports[0]
    }
}

fn run(check: &str, answer: impl Fn(&[u8], usize) -> CheckResponse + Send + Sync + 'static) -> Run {
    run_at(check, "/go?url=%2Fhome", answer)
}

/// `run` at a captured request with the target `target`.
fn run_at(
    check: &str,
    target: &str,
    answer: impl Fn(&[u8], usize) -> CheckResponse + Send + Sync + 'static,
) -> Run {
    let site = Arc::new(Site {
        answer: Box::new(answer),
        sends: Mutex::new(Vec::new()),
        reports: Mutex::new(Vec::new()),
        baselines: AtomicU64::new(0),
        flows: AtomicU64::new(0),
    });
    let runner: Arc<dyn OpRunner> = Arc::clone(&site) as Arc<dyn OpRunner>;
    let host = CheckHost::start(Limits::default(), runner, loaded()).expect("start");
    let mut snap = snapshot();
    snap.flow.request.line = Some(RequestLine {
        method: "GET".into(),
        target: target.into(),
        version: HttpVersion::Http11,
    });
    let point = points(&snap.flow.request, b"", &Options::default())
        .into_iter()
        .find(|p| p.name == "url")
        .expect("the query point");
    let (tx, rx) = mpsc::channel();
    host.submit(Job {
        id: JobId(1),
        kind: JobKind::Active(Box::new(ActiveCall {
            macro_target: false,
            nonce: String::new(),
            script: "active-redirect-crlf".to_owned(),
            check: check.to_owned(),
            flow: Arc::new(snap),
            point: Some(point),
            probe: None,
        })),
        caller: Caller {
            script: Some("active-redirect-crlf".to_owned()),
            depth: 0,
        },
        done: Box::new(move |r| {
            let _ = tx.send(r);
        }),
    })
    .expect("queued");
    let result = rx.recv_timeout(HANG).expect("done");
    result.unwrap_or_else(|e| panic!("{check}: {e:?}"));
    host.stop();
    let sends = site
        .sends
        .lock()
        .expect("lock")
        .iter()
        .map(|p| text(p))
        .collect();
    let reports = std::mem::take(&mut *site.reports.lock().expect("lock"));
    Run {
        sends,
        reports,
        baselines: site.baselines.load(Ordering::SeqCst),
    }
}

fn silent(run: &Run) {
    assert!(run.reports.is_empty(), "{:?}", run.reports);
}

/// The roles of a report's evidence, in order.
fn roles(r: &ReportRequest) -> Vec<EvidenceRole> {
    r.evidence.iter().map(|e| e.role).collect()
}

/// The `verify` rule parses in the filter language the retest reads.
fn verify_parses(r: &ReportRequest) -> String {
    let rule = r.detail["verify"].as_str().expect("a verify rule");
    teapot_core::filter::parse(rule).unwrap_or_else(|e| panic!("{rule}: {e:?}"));
    rule.to_owned()
}

fn redirect_to(payload: &[u8]) -> CheckResponse {
    answer(302, &[("Location", &text(payload))], "")
}

// ---------------------------------------------------------------------------
// Open redirect
// ---------------------------------------------------------------------------

#[test]
fn a_location_to_the_payload_host_is_firm_with_a_control_and_the_rule() {
    let run = run(REDIRECT, |p, _| redirect_to(p));
    // The first shape found it; the second host is the control.
    assert_eq!(
        run.sends,
        [
            "https://example.invalid/",
            "https://check-b.example.invalid/"
        ]
    );
    let r = run.one();
    assert_eq!(r.confidence, Confidence::Firm);
    assert_eq!(r.detail["via"], "location");
    assert_eq!(r.detail["shape"], "absolute");
    assert_eq!(r.detail["confirmed"], true);
    assert_eq!(
        roles(r),
        [
            EvidenceRole::Baseline,
            EvidenceRole::Baseline,
            EvidenceRole::Evidence,
            EvidenceRole::Control
        ]
    );
    assert_eq!(
        verify_parses(r),
        "status:3xx res.header:location=example.invalid"
    );
}

#[test]
fn a_site_that_refuses_absolute_urls_but_not_scheme_relative_ones_is_found() {
    let run = run(REDIRECT, |p, _| {
        let s = text(p);
        if s.starts_with("//") {
            redirect_to(p)
        } else {
            redirect_to(b"/home")
        }
    });
    assert_eq!(run.sends.len(), 3, "{:?}", run.sends);
    assert!(run.sends.len() <= REDIRECT_CEILING);
    assert_eq!(run.one().detail["shape"], "scheme-relative");
    assert_eq!(run.one().confidence, Confidence::Firm);
}

#[test]
fn a_backslash_redirect_is_read_as_the_browser_reads_it() {
    let run = run(REDIRECT, |p, _| {
        let s = text(p);
        if s.starts_with("/\\") {
            redirect_to(p)
        } else {
            redirect_to(b"/home")
        }
    });
    assert_eq!(run.sends.len(), REDIRECT_CEILING, "{:?}", run.sends);
    assert_eq!(run.one().detail["shape"], "backslash");
}

#[test]
fn a_redirect_to_a_path_on_the_same_site_is_not_reported() {
    let run = run(REDIRECT, |_, _| redirect_to(b"/app/vuln/index"));
    silent(&run);
    // Every shape was tried once, nothing more, and no baseline was paid for.
    assert_eq!(run.sends.len(), 3);
    assert_eq!(run.baselines, 0);
}

#[test]
fn a_target_only_in_the_query_of_a_same_site_location_is_not_a_redirect_to_it() {
    let run = run(REDIRECT, |p, _| {
        redirect_to(format!("/login?next={}", text(p)).as_bytes())
    });
    silent(&run);
    // The same for an absolute same-site Location, a fragment, a user-info
    // part, a path and a longer host that only ends in the target.
    for location in [
        "https://shop.example.com/login?next=https://example.invalid/",
        "https://shop.example.com/#//example.invalid/",
        "https://example.invalid@shop.example.com/",
        "https://shop.example.com/example.invalid",
        "https://example.invalid.shop.example.com/",
        "https://notexample.invalid/",
        "https://shop.example.com:443/?u=//example.invalid",
        "ftp://example.invalid/",
        "https:example.invalid",
    ] {
        let run = self::run(REDIRECT, move |_, _| {
            answer(302, &[("Location", location)], "")
        });
        silent(&run);
    }
}

#[test]
fn a_user_info_part_does_not_hide_the_real_host() {
    // https://good.example@example.invalid/ goes to example.invalid.
    let run = run(REDIRECT, |p, _| {
        redirect_to(
            format!(
                "https://shop.example.com@{}",
                text(p).trim_start_matches("https://")
            )
            .as_bytes(),
        )
    });
    assert_eq!(run.one().confidence, Confidence::Firm);
}

/// bn-384g9: a byte that is no UTF-8 does not end the authority.
#[test]
fn a_location_with_any_byte_in_its_authority_is_read_whole() {
    let location = |of: fn(&str) -> String, utf8: bool| {
        run(REDIRECT, move |p, _| {
            let to = of(&text(p));
            let bytes = if utf8 {
                to.into_bytes()
            } else {
                to.chars()
                    .map(|c| u8::try_from(c).expect("Latin-1"))
                    .collect()
            };
            let mut r = answer(302, &[], "");
            r.headers.push("Location", bytes);
            r
        })
    };
    for utf8 in [false, true] {
        // Another host, though it begins like the one asked for.
        let other = |to: &str| to.replace(".invalid", ".invalidé.test");
        silent(&location(other, utf8));
        let user = |to: &str| to.replace("://", "://café@");
        assert_eq!(location(user, utf8).one().detail["via"], "location");
    }
}

#[test]
fn a_meta_refresh_to_the_payload_host_is_found() {
    let run = run(REDIRECT, |p, _| {
        answer(
            200,
            &[("Content-Type", "text/html")],
            &format!(
                "<html><head><meta http-equiv=\"refresh\" content=\"0; url={}\"></head></html>",
                text(p)
            ),
        )
    });
    let r = run.one();
    assert_eq!(r.confidence, Confidence::Firm);
    assert_eq!(r.detail["via"], "meta");
    assert_eq!(
        verify_parses(r),
        "status:2xx res.body:\"refresh\" res.body:\"example.invalid\""
    );
}

#[test]
fn text_that_only_looks_like_a_meta_refresh_is_not_one() {
    // Escaped markup, a page that shows the target, a refresh to the same
    // site and a refresh with no target.
    for body in [
        "&lt;meta http-equiv=\"refresh\" content=\"0; url=https://example.invalid/\"&gt;",
        "<p>You asked for https://example.invalid/ and we will not go there</p>",
        "<meta http-equiv=\"refresh\" content=\"0; url=/home?x=https://example.invalid/\">",
        "<meta http-equiv=\"refresh\" content=\"30\">",
        "<meta name=\"description\" content=\"0; url=https://example.invalid/\">",
        "<script>var u = '<meta http-equiv=\"refresh\" content=\"0; url=https://example.invalid/\">';</script>",
    ] {
        silent(&run(REDIRECT, move |_, _| answer(200, &[], body)));
    }
}

#[test]
fn a_meta_refresh_in_a_cut_body_gives_no_finding() {
    let run = run(REDIRECT, |_, _| {
        let mut r = answer(
            200,
            &[],
            "<html><head><meta http-equiv=\"refresh\" content=\"0; url=https://exa",
        );
        r.truncated = true;
        r
    });
    silent(&run);
}

#[test]
fn a_hit_the_control_does_not_repeat_is_a_single_odd_answer() {
    // A site that answers the first request with a redirect and then behaves.
    let run = run(REDIRECT, |p, n| {
        if n == 0 {
            redirect_to(p)
        } else {
            answer(200, &[], "ok")
        }
    });
    assert_eq!(run.sends.len(), 2);
    silent(&run);
    // And one that redirects the second host somewhere else.
    let run = self::run(REDIRECT, |p, n| {
        if n == 0 {
            redirect_to(p)
        } else {
            redirect_to(b"/home")
        }
    });
    silent(&run);
}

#[test]
fn a_control_that_could_not_be_sent_leaves_the_finding_tentative() {
    let run = run(REDIRECT, |p, n| {
        if n == 0 {
            redirect_to(p)
        } else {
            CheckResponse::refused("payload-ceiling", "the run sent its payloads")
        }
    });
    let r = run.one();
    assert_eq!(r.confidence, Confidence::Tentative);
    assert_eq!(r.detail["confirmed"], false);
    assert_eq!(
        roles(r),
        [
            EvidenceRole::Baseline,
            EvidenceRole::Baseline,
            EvidenceRole::Evidence
        ]
    );
}

#[test]
fn a_challenge_a_refusal_and_an_unknown_outcome_stop_the_run_with_no_finding() {
    for kind in 0..3 {
        let run = run(REDIRECT, move |p, _| match kind {
            0 => {
                let mut r = redirect_to(p);
                r.class = ResponseClass::Blocked;
                r.blocked = Some("cloudflare/cloudflare-mitigated".to_owned());
                r
            }
            1 => CheckResponse::refused("out-of-scope", "not in scope"),
            _ => {
                let mut r = redirect_to(p);
                r.class = ResponseClass::Unknown;
                r
            }
        });
        silent(&run);
        assert_eq!(run.sends.len(), 1, "no second attempt after kind {kind}");
    }
}

#[test]
fn a_parameter_that_already_holds_the_reserved_name_is_left_alone() {
    // The captured request carries it: the redirect proves nothing.
    let site = Arc::new(Site {
        answer: Box::new(|p, _| redirect_to(p)),
        sends: Mutex::new(Vec::new()),
        reports: Mutex::new(Vec::new()),
        baselines: AtomicU64::new(0),
        flows: AtomicU64::new(0),
    });
    let runner: Arc<dyn OpRunner> = Arc::clone(&site) as Arc<dyn OpRunner>;
    let host = CheckHost::start(Limits::default(), runner, loaded()).expect("start");
    let mut snap = snapshot();
    snap.flow.request.line = Some(RequestLine {
        method: "GET".into(),
        target: "/go?url=https%3A%2F%2Fexample.invalid%2F".into(),
        version: HttpVersion::Http11,
    });
    let point = points(&snap.flow.request, b"", &Options::default())
        .into_iter()
        .find(|p| p.name == "url")
        .expect("the query point");
    let (tx, rx) = mpsc::channel();
    host.submit(Job {
        id: JobId(1),
        kind: JobKind::Active(Box::new(ActiveCall {
            macro_target: false,
            nonce: String::new(),
            script: "active-redirect-crlf".to_owned(),
            check: REDIRECT.to_owned(),
            flow: Arc::new(snap),
            point: Some(point),
            probe: None,
        })),
        caller: Caller {
            script: Some("active-redirect-crlf".to_owned()),
            depth: 0,
        },
        done: Box::new(move |r| {
            let _ = tx.send(r);
        }),
    })
    .expect("queued");
    rx.recv_timeout(HANG).expect("done").expect("ran");
    host.stop();
    assert!(site.sends.lock().expect("lock").is_empty());
}

#[test]
fn hostile_locations_and_pages_are_bounded_and_silent() {
    let huge_slashes = format!("{}example.invalid", "/".repeat(8000));
    let huge_at = format!("https://{}example.invalid", "a@".repeat(4000));
    let huge_page = format!("{}{}", "<meta ".repeat(100_000), "<p>x</p>");
    let nested = "<div>".repeat(5000);
    for location in [
        huge_slashes.as_str(),
        huge_at.as_str(),
        "https://[[[[[[[[[[",
        "//",
        "https://",
        "https:///",
    ] {
        let location = location.to_owned();
        let run = run(REDIRECT, move |_, _| {
            answer(302, &[("Location", &location)], "")
        });
        silent(&run);
    }
    for body in [huge_page.as_str(), nested.as_str(), "\u{0}\u{1}<meta"] {
        let body = body.to_owned();
        silent(&run(REDIRECT, move |_, _| answer(200, &[], &body)));
    }
}

// ---------------------------------------------------------------------------
// CRLF and header injection
// ---------------------------------------------------------------------------

/// A site that writes the value into a header and splits it at `splits`.
fn splitting(payload: &[u8], splits: &[&str]) -> CheckResponse {
    let value = text(payload);
    let mut pieces = vec![value];
    for s in splits {
        pieces = pieces
            .iter()
            .flat_map(|p| p.split(s).map(str::to_owned).collect::<Vec<_>>())
            .collect();
    }
    let mut r = answer(200, &[], "{\"saved\":true}");
    for (i, piece) in pieces.iter().enumerate() {
        if i == 0 {
            r.headers
                .push("X-Preferred-Language", piece.as_bytes().to_vec());
        } else if let Some((n, v)) = piece.split_once(':') {
            r.headers
                .push(n.as_bytes().to_vec(), v.trim_start().as_bytes().to_vec());
        }
    }
    r
}

#[test]
fn an_injected_header_field_is_firm_with_a_second_marker_as_the_control() {
    let run = run(CRLF, |p, _| splitting(p, &["\r\n"]));
    assert_eq!(
        run.sends,
        [
            "tptcrlf\r\nX-Tpt-Crlf-A7k2: tpt0a7",
            "tptcrlf\r\nX-Tpt-Crlf-B9m4: tpt0b9"
        ]
    );
    let r = run.one();
    assert_eq!(r.confidence, Confidence::Firm);
    assert_eq!(r.detail["breaks"], "crlf");
    assert_eq!(r.detail["confirmed"], true);
    assert_eq!(roles(r).last(), Some(&EvidenceRole::Control));
    assert_eq!(verify_parses(r), "res.header:x-tpt-crlf-a7k2=tpt0a7");
}

#[test]
fn a_site_that_splits_only_on_a_bare_cr_is_found_within_the_ceiling() {
    let run = run(CRLF, |p, _| {
        // Splits at a lone CR (not CRLF, not LF).
        let s = text(p);
        if s.contains('\n') {
            answer(200, &[("X-Preferred-Language", "tptcrlf")], "{}")
        } else {
            splitting(p, &["\r"])
        }
    });
    assert_eq!(run.sends.len(), CRLF_CEILING, "{:?}", run.sends);
    assert_eq!(run.one().detail["breaks"], "cr");
}

#[test]
fn the_marker_inside_a_header_value_or_the_body_is_not_an_injection() {
    // Escaped in the value, in the value as text, in the body, in a cookie.
    for kind in 0..5 {
        let run = run(CRLF, move |p, _| {
            let s = text(p);
            let escaped = s.replace('\r', "%0D").replace('\n', "%0A");
            match kind {
                0 => answer(200, &[("X-Preferred-Language", &escaped)], "{}"),
                1 => answer(
                    200,
                    &[("X-Preferred-Language", &s.replace(['\r', '\n'], " "))],
                    "{}",
                ),
                2 => answer(200, &[], &format!("{{\"lang\":\"{escaped}\"}}")),
                3 => answer(200, &[("Set-Cookie", &format!("lang={escaped}"))], "{}"),
                _ => answer(200, &[("Link", &format!("<{escaped}>"))], &s),
            }
        });
        silent(&run);
        assert!(run.sends.len() <= CRLF_CEILING, "kind {kind}");
    }
}

#[test]
fn a_header_of_the_marker_name_with_another_value_is_not_the_marker() {
    let run = run(CRLF, |_, _| {
        answer(200, &[("X-Tpt-Crlf-A7k2", "something-else")], "{}")
    });
    silent(&run);
}

#[test]
fn a_site_that_adds_the_marker_to_every_answer_is_no_finding() {
    // The first answer shows the marker; the control shows the first marker
    // again: it did not come from the payload.
    let run = run(CRLF, |_, _| {
        answer(200, &[("X-Tpt-Crlf-A7k2", "tpt0a7")], "{}")
    });
    assert_eq!(run.sends.len(), 2);
    silent(&run);
    // An unstable site: a field once, then nothing.
    let run = self::run(CRLF, |p, n| {
        if n == 0 {
            splitting(p, &["\r\n"])
        } else {
            answer(200, &[], "{}")
        }
    });
    silent(&run);
}

#[test]
fn a_control_that_could_not_be_sent_leaves_the_header_finding_tentative() {
    let run = run(CRLF, |p, n| {
        if n == 0 {
            splitting(p, &["\r\n"])
        } else {
            CheckResponse::refused("payload-ceiling", "the run sent its payloads")
        }
    });
    assert_eq!(run.one().confidence, Confidence::Tentative);
}

#[test]
fn a_refused_write_stops_the_run_and_is_never_retried() {
    // What the payload writer does at a header or cookie point: it refuses a
    // payload with a line break (unwritable-bytes). The check sends once.
    let run = run(CRLF, |_, _| {
        CheckResponse::refused("unwritable-bytes", "a header cannot carry a line break")
    });
    silent(&run);
    assert_eq!(run.sends.len(), 1);
    let run = self::run(CRLF, |p, _| {
        let mut r = splitting(p, &["\r\n"]);
        r.class = ResponseClass::Blocked;
        r.blocked = Some("egress-blocked".to_owned());
        r
    });
    silent(&run);
    assert_eq!(run.sends.len(), 1);
}

#[test]
fn hostile_header_names_and_values_are_bounded_and_silent() {
    let run = run(CRLF, |_, _| {
        let mut r = answer(200, &[], &"\u{0}x".repeat(100_000));
        for n in 0..100 {
            r.headers.push(format!("x-{n}"), vec![b'\r'; 8192]);
        }
        r.headers.push("x-tpt-crlf-a7k2", vec![b'a'; 8192]);
        r
    });
    silent(&run);
}

#[test]
fn what_a_run_declares_is_what_it_may_send() {
    // The thorough ceilings the scan reads from the registration.
    let source = ALL
        .iter()
        .find(|b| b.name == "active-redirect-crlf")
        .expect("bundled")
        .text;
    assert!(source.contains("payloads = { quick = 2, standard = 8, thorough = 8 }"));
    assert!(source.contains("payloads = { quick = 2, standard = 3, thorough = 4 }"));
}

// ---------------------------------------------------------------------------
// Allow-list bypass shapes (bn-35jk)
// ---------------------------------------------------------------------------

/// What a weak allow-list accepts.
type Accept = fn(&str) -> bool;

const ALLOWED: &str = "https://github.com/juice-shop/juice-shop";
const ALLOWED_TARGET: &str = "/go?url=https%3A%2F%2Fgithub.com%2Fjuice-shop%2Fjuice-shop";

/// A site that sends the visitor on when the value CONTAINS an allowed URL
/// (Juice Shop's check), and answers 406 otherwise.
fn contains_allowed(payload: &[u8]) -> CheckResponse {
    if text(payload).contains(ALLOWED) {
        redirect_to(payload)
    } else {
        answer(406, &[], "Unrecognized target URL for redirect")
    }
}

#[test]
fn a_contains_check_on_an_allowed_url_is_beaten_by_the_url_kept_in_the_query() {
    let run = run_at(REDIRECT, ALLOWED_TARGET, |p, _| contains_allowed(p));
    assert_eq!(
        run.sends,
        [
            "https://example.invalid/",
            "//example.invalid/",
            "/\\example.invalid/",
            "https://example.invalid/?x=https://github.com/juice-shop/juice-shop",
            "https://check-b.example.invalid/?x=https://github.com/juice-shop/juice-shop",
        ],
        "three plain shapes, then the first allow-list shape, then its control"
    );
    let r = run.one();
    assert_eq!(r.confidence, Confidence::Firm);
    assert_eq!(r.detail["shape"], "allowlist-query");
    assert_eq!(r.detail["confirmed"], true);
    verify_parses(r);
}

#[test]
fn each_allow_list_shape_is_found_where_its_check_is_weak() {
    // (name, what the site accepts, the shape that must win)
    let cases: [(&str, Accept); 3] = [
        // Only the fragment form: a check that looks for the URL after `#`.
        ("allowlist-fragment", |s| {
            s.starts_with("https://") && s.contains("/#https://github.com/")
        }),
        // A prefix check: the value starts with the allowed host's name.
        ("allowlist-subdomain", |s| {
            s.starts_with("https://github.com.")
        }),
        // A check that reads the user-info part as the host.
        ("allowlist-userinfo", |s| {
            s.starts_with("https://github.com@")
        }),
    ];
    for (shape, accept) in cases {
        let run = run_at(REDIRECT, ALLOWED_TARGET, move |p, _| {
            if accept(&text(p)) {
                redirect_to(p)
            } else {
                answer(406, &[], "no")
            }
        });
        let r = run.one();
        assert_eq!(r.detail["shape"], shape, "{:?}", run.sends);
        assert_eq!(r.confidence, Confidence::Firm, "{shape}");
        assert!(run.sends.len() <= REDIRECT_URL_CEILING, "{:?}", run.sends);
    }
}

#[test]
fn the_subdomain_shape_judges_the_redirect_by_the_host_it_wrote() {
    // A site that redirects to the allowed host itself, whatever it is sent,
    // is no finding: the Location host is not the one teapot wrote.
    let run = run_at(REDIRECT, ALLOWED_TARGET, |_, _| {
        answer(302, &[("Location", ALLOWED)], "")
    });
    silent(&run);
    assert_eq!(
        run.sends.len(),
        7,
        "every shape once, no control: {:?}",
        run.sends
    );
    assert!(run.sends.len() <= REDIRECT_URL_CEILING);
}

#[test]
fn a_strict_allow_list_is_silent_after_every_shape() {
    let run = run_at(REDIRECT, ALLOWED_TARGET, |p, _| {
        if text(p) == ALLOWED {
            redirect_to(p)
        } else {
            answer(406, &[], "Unrecognized target URL for redirect")
        }
    });
    silent(&run);
    assert_eq!(run.sends.len(), 7);
}

#[test]
fn a_parameter_that_is_not_an_absolute_url_gets_no_allow_list_shapes() {
    for target in [
        "/go?url=%2Fhome",
        "/go?url=home",
        "/go?url=ftp%3A%2F%2Fgithub.com%2Fx",
        "/go?url=",
    ] {
        let run = run_at(REDIRECT, target, |_, _| answer(200, &[], "ok"));
        silent(&run);
        assert_eq!(run.sends.len(), 3, "{target}: {:?}", run.sends);
    }
}

#[test]
fn an_allow_list_hit_the_control_does_not_repeat_is_a_single_odd_answer() {
    let run = run_at(REDIRECT, ALLOWED_TARGET, |p, n| {
        // Only the one send of the first allow-list shape redirects.
        if n == 3 {
            redirect_to(p)
        } else {
            answer(406, &[], "no")
        }
    });
    silent(&run);
}

#[test]
fn the_finding_detail_holds_a_template_never_the_captured_original() {
    let target = "/go?url=https%3A%2F%2Fgithub.com%2FPATHMARK-9f2c1%2Fx%3Fzq%3DQRYMARK-7c1d4";
    let cases: [(&str, &str, Accept); 4] = [
        (
            "allowlist-query",
            "https://<reserved-host>/?x=<original>",
            |s| s.contains("/?x=https://github.com/PATHMARK-9f2c1"),
        ),
        (
            "allowlist-fragment",
            "https://<reserved-host>/#<original>",
            |s| s.contains("/#https://github.com/PATHMARK"),
        ),
        (
            "allowlist-subdomain",
            "https://<original-host>.<reserved-host>/",
            |s| s.starts_with("https://github.com."),
        ),
        (
            "allowlist-userinfo",
            "https://<original-host>@<reserved-host>/",
            |s| s.starts_with("https://github.com@"),
        ),
    ];
    for (shape, template, accept) in cases {
        let run = run_at(REDIRECT, target, move |p, _| {
            if accept(&text(p)) {
                redirect_to(p)
            } else {
                answer(406, &[], "no")
            }
        });
        assert_eq!(run.reports.len(), 1, "{shape}: {:?}", run.sends);
        let r = run.one();
        assert_eq!(r.detail["shape"], shape);
        assert_eq!(r.detail["payload"], template);
        assert_eq!(r.detail["reserved_host"], "example.invalid");
        let all = r.detail.to_string();
        for marker in ["PATHMARK", "QRYMARK", "github.com"] {
            assert!(!all.contains(marker), "{shape}: {all}");
        }
    }
}
