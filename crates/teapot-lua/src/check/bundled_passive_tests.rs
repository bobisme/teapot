//! The bundled passive pack of security headers, cookies and CORS
//! (`bundled/passive-{headers,cookies,cors}.lua`; bn-3j26) run on built
//! flows: what each check reports, and, as much, what it never does.
//!
//! The testbed pages (`teapot_testbed::endpoints::app::passive`) are
//! covered end to end by `teapot-engine`'s `lab/passive_pack.rs`; these tests
//! reach what the plain-http testbed cannot (https, HSTS), the "does not
//! fire" rules, hostile bytes, and the rule that no finding names a cookie's
//! value.

use std::sync::mpsc;
use std::time::Duration;

use serde_json::Value as Json;
use teapot_core::flow::connection::Scheme;
use teapot_core::flow::{
    Annotations, Body, Completeness, ConnectionFacts, Destination, Flow, FlowId, FlowState,
    Headers, HttpVersion, Origin, Provenance, Request, RequestLine, Response, StatusLine, Timing,
    WireBytes,
};

use super::*;
use crate::handoff::{BodyState, FlowSnapshot};
use crate::loader::bundled::ALL;
use crate::loader::{Choice, Planned, ScriptFile, check_setup, commit, prepare};
use crate::ops::{Caller, CompletionFn, JobResult};
use crate::script::{Generation, ScriptId, Source};

/// Hang guard only (rule 11).
const HANG: Duration = Duration::from_secs(30);

/// Answers every operation with nothing: the pack reads the flow only.
struct Quiet;

impl OpRunner for Quiet {
    fn start(&self, _job: JobId, _op: OpId, _request: OpRequest, done: CompletionFn) {
        done(Ok(OpValue::Json(serde_json::json!({}))));
    }

    fn cancel(&self, _job: JobId) {}
}

/// A cookie value no finding may hold.
const MARKER: &str = "TESTMARKER-cookie-value-9f3a";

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

/// Every check of the pack: id and the script that holds it.
const CHECKS: &[(&str, &str)] = &[
    ("headers.csp-missing", "passive-headers"),
    ("headers.csp-weak", "passive-headers"),
    ("headers.hsts-missing", "passive-headers"),
    ("headers.hsts-weak", "passive-headers"),
    ("headers.content-type-options-missing", "passive-headers"),
    ("headers.content-type-options-invalid", "passive-headers"),
    ("headers.framing-missing", "passive-headers"),
    ("headers.referrer-policy-missing", "passive-headers"),
    ("headers.referrer-policy-weak", "passive-headers"),
    ("headers.permissions-policy-missing", "passive-headers"),
    ("cookies.no-secure", "passive-cookies"),
    ("cookies.no-httponly", "passive-cookies"),
    ("cookies.no-samesite", "passive-cookies"),
    ("cookies.host-prefix", "passive-cookies"),
    ("cookies.secure-prefix", "passive-cookies"),
    ("cookies.session-in-url", "passive-cookies"),
    ("cors.wildcard-credentials", "passive-cors"),
    ("cors.null-origin", "passive-cors"),
    ("cors.origin-reflection", "passive-cors"),
    ("cors.broad-policy", "passive-cors"),
];

/// A flow to judge: built with the request line and the response, nothing
/// else (the pack reads nothing else).
struct Case {
    https: bool,
    host: &'static str,
    method: &'static str,
    target: &'static str,
    request: Vec<(&'static str, String)>,
    status: u16,
    response: Vec<(&'static str, String)>,
    body: &'static str,
    /// The response body is there but not handed over (`body_state`
    /// `too_large`: past the reader's limit).
    unread: bool,
    /// A buffered response body of zero bytes with this completeness (an
    /// interrupted answer the engine cut to nothing, or a complete empty one).
    empty: Option<Completeness>,
}

/// A page the header checks judge: https, `GET /`, `200`, HTML with a body.
fn page(headers: &[(&'static str, &str)]) -> Case {
    let mut response = vec![("Content-Type", "text/html; charset=utf-8".to_owned())];
    response.extend(headers.iter().map(|(n, v)| (*n, (*v).to_owned())));
    Case {
        https: true,
        host: "shop.example.com",
        method: "GET",
        target: "/",
        request: Vec::new(),
        status: 200,
        response,
        body: "<html><body>hello</body></html>",
        unread: false,
        empty: None,
    }
}

/// The headers of a hardened page.
const GOOD: &[(&str, &str)] = &[
    (
        "Content-Security-Policy",
        "default-src 'self'; frame-ancestors 'none'",
    ),
    (
        "Strict-Transport-Security",
        "max-age=63072000; includeSubDomains",
    ),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=()"),
];

fn snapshot(c: &Case) -> FlowSnapshot {
    let timing: Timing = serde_json::from_str(
        r#"{"start":"2026-11-19T10:00:00Z","headers_done":null,"body_done":null}"#,
    )
    .expect("timing");
    let headers = |list: &[(&'static str, String)]| -> Headers {
        let mut h = Headers::default();
        for (n, v) in list {
            h.push(*n, v.as_bytes().to_vec());
        }
        h
    };
    FlowSnapshot {
        flow: Flow {
            http_version: None,
            h2_stream: None,
            id: FlowId(1),
            state: FlowState::Complete,
            origin: Origin::Proxy,
            parent: None,
            provenance: Provenance::Relayed,
            destination: Some(Destination {
                scheme: if c.https { Scheme::Https } else { Scheme::Http },
                host: c.host.to_owned(),
                port: if c.https { 443 } else { 80 },
            }),
            connection: ConnectionFacts::default(),
            request: Request {
                line: Some(RequestLine {
                    method: c.method.into(),
                    target: c.target.into(),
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
                body: c.empty.map(|completeness| {
                    let mut b = Body::complete_bytes(Vec::new());
                    b.completeness = completeness;
                    b
                }),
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
        response_body: if c.unread {
            BodyState::TooLarge
        } else if c.empty.is_some() {
            BodyState::Buffered {
                decoded: Vec::new(),
                raw: None,
            }
        } else if c.body.is_empty() {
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

/// Runs every check of the pack on `case`; the reports by check id (only
/// the checks that reported).
fn judge(case: &Case) -> Vec<(String, Json)> {
    let mut out = judge_raw(case);
    out.retain(|(_, r)| r.get("coverage").is_none());
    out
}

/// The coverage records (check id, reasons) of `case`.
fn coverage_of(case: &Case) -> Vec<(String, Vec<String>)> {
    judge_raw(case)
        .into_iter()
        .filter_map(|(id, r)| {
            let words = r.get("coverage")?.as_array()?;
            Some((
                id,
                words
                    .iter()
                    .filter_map(|w| w.as_str().map(str::to_owned))
                    .collect(),
            ))
        })
        .collect()
}

fn judge_raw(case: &Case) -> Vec<(String, Json)> {
    let host = CheckHost::start(Limits::default(), Arc::new(Quiet), pack()).expect("start");
    let flow = Arc::new(snapshot(case));
    let mut out = Vec::new();
    for (n, (check, script)) in CHECKS.iter().enumerate() {
        let (tx, rx) = mpsc::channel::<(JobId, JobResult)>();
        let id = JobId(n as u64 + 1);
        host.submit(Job {
            id,
            kind: JobKind::Passive(Box::new(PassiveCall {
                script: (*script).to_owned(),
                check: (*check).to_owned(),
                flow: Arc::clone(&flow),
                instructions: 1_000_000,
                read_only_commands: Arc::from(Vec::<String>::new()),
                open: None,
            })),
            caller: Caller {
                script: Some((*script).to_owned()),
                depth: 0,
            },
            done: Box::new(move |r| {
                let _ = tx.send((id, r));
            }),
        })
        .expect("queued");
        let (_, result) = rx.recv_timeout(HANG).expect("done");
        let value = result.unwrap_or_else(|e| panic!("{check}: {e:?}"));
        // One report, or a list of them: each becomes an entry.
        match value {
            Json::Null => {}
            Json::Array(list) => out.extend(list.into_iter().map(|r| ((*check).to_owned(), r))),
            Json::Object(m) if m.is_empty() => {}
            other => out.push(((*check).to_owned(), other)),
        }
    }
    host.stop();
    out
}

/// Nothing was reported.
fn silent<T: std::fmt::Debug>(reports: &[T]) {
    assert_eq!(reports.len(), 0, "{reports:?}");
}

fn ids(reports: &[(String, Json)]) -> Vec<&str> {
    reports.iter().map(|(id, _)| id.as_str()).collect()
}

/// The one report of `check`.
fn report<'a>(reports: &'a [(String, Json)], check: &str) -> &'a Json {
    let (_, v) = reports
        .iter()
        .find(|(id, _)| id == check)
        .unwrap_or_else(|| panic!("{check} did not report: {:?}", ids(reports)));
    v
}

fn headers_only(reports: &[(String, Json)]) -> Vec<&str> {
    ids(reports)
        .into_iter()
        .filter(|id| id.starts_with("headers."))
        .collect()
}

#[test]
fn the_pack_loads_and_registers_every_check() {
    // A load failure or a duplicate id would panic inside `pack()`; every
    // id must also be callable (an unknown id answers an error).
    let reports = judge(&page(GOOD));
    assert!(reports.is_empty(), "{reports:?}");
}

#[test]
fn a_bare_https_page_is_missing_every_header_once_per_host() {
    let reports = judge(&page(&[]));
    assert_eq!(
        headers_only(&reports),
        [
            "headers.csp-missing",
            "headers.hsts-missing",
            "headers.content-type-options-missing",
            "headers.framing-missing",
            "headers.referrer-policy-missing",
            "headers.permissions-policy-missing",
        ]
    );
    for (id, r) in &reports {
        assert_eq!(r["scope"], "host", "{id}");
        assert!(
            r["point"]
                .as_str()
                .is_some_and(|p| p.starts_with("response-header:")),
            "{id}"
        );
        assert_eq!(r["detail"]["problem"], "missing", "{id}");
    }
    assert_eq!(
        report(&reports, "headers.framing-missing")["point"],
        "response-header:x-frame-options"
    );
}

#[test]
fn a_hardened_page_reports_nothing_and_so_does_each_accepted_variant() {
    silent(&judge(&page(GOOD)));
    // Framing by X-Frame-Options alone, a CSP with no frame-ancestors.
    let xfo = page(&[
        (
            "Content-Security-Policy",
            "default-src 'self'; object-src 'none'",
        ),
        ("Strict-Transport-Security", "max-age=31536000"),
        ("X-Content-Type-Options", "NoSniff"),
        ("Referrer-Policy", "same-origin"),
        ("Permissions-Policy", "camera=()"),
        ("X-Frame-Options", "SAMEORIGIN"),
    ]);
    silent(&judge(&xfo));
    // Referrer-Policy by <meta>; Feature-Policy instead of Permissions-Policy;
    // a CSP of nonces beside 'unsafe-inline' (browsers ignore it then).
    let mut meta = page(&[
        (
            "Content-Security-Policy",
            "script-src 'nonce-abc' 'unsafe-inline'; frame-ancestors 'self'",
        ),
        ("Strict-Transport-Security", "max-age=31536000"),
        ("X-Content-Type-Options", "nosniff"),
        ("Feature-Policy", "camera 'none'"),
    ]);
    meta.body = "<html><head><meta name=\"referrer\" content=\"no-referrer\"></head></html>";
    silent(&judge(&meta));
}

#[test]
fn hsts_is_judged_on_https_only() {
    let mut http = page(&[]);
    http.https = false;
    let reports = judge(&http);
    assert!(
        !ids(&reports).contains(&"headers.hsts-missing"),
        "{reports:?}"
    );
    assert!(
        ids(&reports).contains(&"headers.csp-missing"),
        "the rest still is"
    );
    // A weak HSTS on plain http is ignored too.
    let mut weak_http = page(&[("Strict-Transport-Security", "max-age=300")]);
    weak_http.https = false;
    assert!(!ids(&judge(&weak_http)).contains(&"headers.hsts-weak"));
    // On https: short, missing max-age and zero are weak; a year is not.
    for (value, weak) in [
        ("max-age=300", true),
        ("includeSubDomains", true),
        ("max-age=0", true),
        ("max-age=15552000", false),
        ("max-age=\"31536000\"; includeSubDomains; preload", false),
    ] {
        let reports = judge(&page(&[("Strict-Transport-Security", value)]));
        assert_eq!(
            ids(&reports).contains(&"headers.hsts-weak"),
            weak,
            "{value}"
        );
        assert!(!ids(&reports).contains(&"headers.hsts-missing"), "{value}");
    }
}

#[test]
fn framing_protection_accepts_either_header_and_rejects_neither() {
    let framing = |headers: &[(&'static str, &str)]| {
        ids(&judge(&page(headers))).contains(&"headers.framing-missing")
    };
    assert!(!framing(&[("X-Frame-Options", "DENY")]));
    assert!(!framing(&[("X-Frame-Options", "sameorigin")]));
    assert!(!framing(&[(
        "Content-Security-Policy",
        "frame-ancestors 'self'"
    )]));
    assert!(!framing(&[(
        "Content-Security-Policy",
        "default-src 'self'; frame-ancestors https://partner.example",
    )]));
    // Neither, `*`, or the obsolete ALLOW-FROM that browsers ignore.
    assert!(framing(&[]));
    assert!(framing(&[("Content-Security-Policy", "frame-ancestors *")]));
    assert!(framing(&[(
        "X-Frame-Options",
        "ALLOW-FROM https://a.example"
    )]));
    assert!(framing(&[(
        "Content-Security-Policy",
        "default-src 'self'"
    )]));
}

#[test]
fn csp_is_weak_only_when_every_policy_is_and_missing_only_without_an_enforcing_one() {
    let weak = |csp: &str| {
        ids(&judge(&page(&[("Content-Security-Policy", csp)]))).contains(&"headers.csp-weak")
    };
    assert!(weak("default-src * 'unsafe-inline' 'unsafe-eval'"));
    assert!(weak("script-src 'self' 'unsafe-inline'"));
    assert!(weak("script-src 'self' 'unsafe-eval'"));
    assert!(weak(
        "default-src 'self'; script-src https://a.example data:"
    ));
    assert!(weak("script-src * "));
    // Not weak: strict, nonce beside unsafe-inline, strict-dynamic, nothing
    // about scripts at all, style-src's unsafe-inline.
    assert!(!weak("default-src 'self'"));
    assert!(!weak("script-src 'self' 'sha256-abc' 'unsafe-inline'"));
    assert!(!weak(
        "script-src 'strict-dynamic' 'nonce-x' 'unsafe-inline' https:"
    ));
    assert!(!weak("frame-ancestors 'none'"));
    assert!(!weak(
        "default-src 'self'; style-src 'self' 'unsafe-inline'"
    ));
    // Two policies: the sound one is enough.
    assert!(!weak("script-src *, script-src 'self'"));
    // Report-only is not enforcing.
    let reports = judge(&page(&[(
        "Content-Security-Policy-Report-Only",
        "default-src 'self'",
    )]));
    assert_eq!(
        report(&reports, "headers.csp-missing")["detail"]["report_only"],
        true
    );
    let weak_report = report(
        &judge(&page(&[(
            "Content-Security-Policy",
            "default-src * 'unsafe-eval'",
        )])),
        "headers.csp-weak",
    )
    .clone();
    assert_eq!(
        weak_report["detail"]["reasons"],
        serde_json::json!(["any source (*)", "'unsafe-eval'"])
    );
}

#[test]
fn nosniff_and_referrer_policy_values_are_judged() {
    let reports = judge(&page(&[
        ("X-Content-Type-Options", "sniff"),
        ("Referrer-Policy", "unsafe-url"),
    ]));
    let found = headers_only(&reports);
    assert!(
        found.contains(&"headers.content-type-options-invalid"),
        "{found:?}"
    );
    assert!(found.contains(&"headers.referrer-policy-weak"), "{found:?}");
    assert!(!found.contains(&"headers.content-type-options-missing"));
    assert!(!found.contains(&"headers.referrer-policy-missing"));
    // The last recognised token wins in a browser.
    let policy = |v: &str| {
        ids(&judge(&page(&[("Referrer-Policy", v)]))).contains(&"headers.referrer-policy-weak")
    };
    assert!(!policy("unsafe-url, strict-origin"));
    assert!(policy("strict-origin, no-referrer-when-downgrade"));
}

#[test]
fn only_documents_are_judged_for_headers() {
    let mut cases: Vec<(&str, Case)> = Vec::new();
    let mut redirect = page(&[]);
    redirect.status = 302;
    redirect.response.push(("Location", "/login".to_owned()));
    redirect.body = "";
    cases.push(("redirect", redirect));
    let mut not_modified = page(&[]);
    not_modified.status = 304;
    not_modified.body = "";
    cases.push(("304", not_modified));
    let mut json = page(&[]);
    json.response[0].1 = "application/json".to_owned();
    cases.push(("json", json));
    let mut script = page(&[]);
    script.response[0].1 = "text/javascript".to_owned();
    cases.push(("script", script));
    let mut error = page(&[]);
    error.status = 404;
    cases.push(("404", error));
    let mut head = page(&[]);
    head.method = "HEAD";
    head.body = "";
    cases.push(("HEAD", head));
    let mut empty = page(&[]);
    empty.body = "";
    cases.push(("empty body", empty));
    let mut download = page(&[("Content-Disposition", "attachment; filename=a.html")]);
    download.body = "<html></html>";
    cases.push(("attachment", download));
    let mut no_type = page(&[]);
    no_type.response.clear();
    cases.push(("no content type", no_type));
    for (what, case) in &cases {
        let reports = judge(case);
        assert!(headers_only(&reports).is_empty(), "{what}: {reports:?}");
    }
    // The control: the same page as a 200 document is judged.
    assert_eq!(headers_only(&judge(&page(&[]))).len(), 6);
}

#[test]
fn hostile_header_bytes_never_break_a_report() {
    let mut weak = page(&[]);
    weak.response.push((
        "Content-Security-Policy",
        format!("default-src * \u{1}\u{7f}\u{e9} {}", "x".repeat(5000)),
    ));
    let reports = judge(&weak);
    let r = report(&reports, "headers.csp-weak");
    let value = r["detail"]["value"].as_str().expect("value");
    assert!(value.len() <= 300, "{}", value.len());
    assert!(value.chars().all(|c| (' '..='~').contains(&c)), "{value:?}");
}

/// th-3j441l: a browser goes by the last valid type of a list, or of several
/// fields, so the headers are judged when any of them is HTML.
#[test]
fn a_page_with_several_types_is_judged_when_a_browser_may_render_it() {
    let missing = headers_only(&judge(&page(&[]))).len();
    for (types, judged) in [
        (&["text/plain, text/html"][..], true),
        (&["text/plain", "application/xhtml+xml"], true),
        (&["text/plain; note=\"a, text/html\""], false),
        (&["text/plain", "application/json"], false),
    ] {
        let mut c = page(&[]);
        c.response = types
            .iter()
            .map(|v| ("Content-Type", (*v).to_owned()))
            .collect();
        let found = headers_only(&judge(&c)).len();
        assert_eq!(found, if judged { missing } else { 0 }, "{types:?}");
    }
}

// ---- cookies ------------------------------------------------------------

/// A response that sets `cookies`, on https or plain http.
fn setting(https: bool, cookies: &[&str]) -> Case {
    let mut c = page(GOOD);
    c.https = https;
    c.response
        .extend(cookies.iter().map(|l| ("Set-Cookie", (*l).to_owned())));
    c
}

fn cookie_ids(reports: &[(String, Json)]) -> Vec<&str> {
    ids(reports)
        .into_iter()
        .filter(|i| i.starts_with("cookies."))
        .collect()
}

#[test]
fn a_session_cookie_without_flags_is_three_findings_that_name_it_and_not_its_value() {
    let line = format!("session={MARKER}; Path=/");
    let reports = judge(&setting(true, &[&line]));
    assert_eq!(
        cookie_ids(&reports),
        [
            "cookies.no-secure",
            "cookies.no-httponly",
            "cookies.no-samesite"
        ]
    );
    for (id, r) in &reports {
        assert_eq!(r["scope"], "host", "{id}");
        assert_eq!(r["point"], "response-cookie:session", "{id}");
        assert_eq!(r["detail"]["cookie"], "session", "{id}");
        assert!(
            !r.to_string().contains(MARKER),
            "{id}: the value leaked: {r}"
        );
    }
    assert!(
        report(&reports, "cookies.no-secure")
            .get("confidence")
            .is_none(),
        "firm on https"
    );
}

#[test]
fn secure_is_tentative_over_plain_http_and_flags_silence_each_check() {
    let line = format!("sid={MARKER}; Path=/");
    let reports = judge(&setting(false, &[&line]));
    assert_eq!(
        report(&reports, "cookies.no-secure")["confidence"],
        "tentative"
    );
    let all = format!("sid={MARKER}; Path=/; Secure; HttpOnly; SameSite=Strict");
    silent(&cookie_ids(&judge(&setting(true, &[&all]))));
    let lax = format!("PHPSESSID={MARKER}; secure; httponly; samesite=lax");
    silent(&cookie_ids(&judge(&setting(true, &[&lax]))));
    let none = format!("connect.sid={MARKER}; Secure; HttpOnly; SameSite=None");
    silent(&cookie_ids(&judge(&setting(true, &[&none]))));
    let bad = format!("sid={MARKER}; Secure; HttpOnly; SameSite=Sideways");
    assert_eq!(
        cookie_ids(&judge(&setting(true, &[&bad]))),
        ["cookies.no-samesite"]
    );
}

#[test]
fn public_and_deleting_cookies_are_left_alone() {
    let lines = [
        format!("theme={MARKER}"),
        format!("XSRF-TOKEN={MARKER}; Path=/"),
        format!("csrftoken={MARKER}"),
        format!("cookie_consent_token={MARKER}"),
        format!("lang={MARKER}"),
        "session=; Path=/; Max-Age=0".to_owned(),
        format!("sid={MARKER}; Expires=Thu, 01 Jan 1970 00:00:00 GMT"),
        format!("sid={MARKER}; Max-Age=-1"),
        format!("author_name={MARKER}"),
    ];
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let reports = judge(&setting(true, &refs));
    assert!(cookie_ids(&reports).is_empty(), "{reports:?}");
}

#[test]
fn a_cookie_that_breaks_its_prefix_is_found_and_a_correct_one_is_not() {
    let host =
        format!("__Host-sid={MARKER}; Path=/app; Domain=shop.example.com; HttpOnly; SameSite=Lax");
    let secure = format!("__Secure-tok={MARKER}; Path=/; HttpOnly; SameSite=Lax");
    let reports = judge(&setting(true, &[&host, &secure]));
    let ids = cookie_ids(&reports);
    assert!(ids.contains(&"cookies.host-prefix"), "{ids:?}");
    assert!(ids.contains(&"cookies.secure-prefix"), "{ids:?}");
    let broken = &report(&reports, "cookies.host-prefix")["detail"]["broken"];
    assert_eq!(
        *broken,
        serde_json::json!(["no Secure", "Path is not /", "has a Domain"])
    );
    assert_eq!(
        report(&reports, "cookies.host-prefix")["point"],
        "response-cookie:__host-sid"
    );
    assert_eq!(
        report(&reports, "cookies.secure-prefix")["point"],
        "response-cookie:__secure-tok"
    );
    assert!(!reports.iter().any(|(_, r)| r.to_string().contains(MARKER)));
    let good_host = format!("__Host-id={MARKER}; Path=/; Secure; HttpOnly; SameSite=Lax");
    let good_secure = format!("__Secure-id={MARKER}; Secure; HttpOnly; SameSite=Lax");
    silent(&cookie_ids(&judge(&setting(
        true,
        &[&good_host, &good_secure],
    ))));
}

#[test]
fn a_hostile_cookie_name_is_clean_in_the_finding() {
    let line = format!("sess\u{1}\u{e9}{}={MARKER}", "n".repeat(500));
    let reports = judge(&setting(true, &[&line]));
    let r = report(&reports, "cookies.no-secure");
    let name = r["detail"]["cookie"].as_str().expect("name");
    assert!(
        name.len() <= 100 && name.chars().all(|c| (' '..='~').contains(&c)),
        "{name:?}"
    );
    assert!(!r.to_string().contains(MARKER));
}

#[test]
fn a_session_token_in_the_url_is_found_by_name_and_never_by_value() {
    let mut c = page(GOOD);
    c.target = "/account?sessionid=TESTMARKER-url-token-0001&page=2";
    let reports = judge(&c);
    let r = report(&reports, "cookies.session-in-url");
    assert_eq!(r["point"], "request-query:sessionid");
    assert_eq!(r["detail"]["parameter"], "sessionid");
    assert!(!r.to_string().contains("TESTMARKER-url-token"), "{r}");
    // A short value, an unrelated parameter and a plain page are not.
    for target in [
        "/a?sid=1",
        "/a?page=2&q=TESTMARKER-url-token-0001",
        "/a?token=short",
        "/",
    ] {
        c.target = target;
        assert!(
            !ids(&judge(&c)).contains(&"cookies.session-in-url"),
            "{target}"
        );
    }
    c.target = "/a;jsessionid=ABCDEF0123456789ABCDEF";
    let reports = judge(&c);
    assert_eq!(
        report(&reports, "cookies.session-in-url")["point"],
        "request-path:jsessionid"
    );
    c.target = "/a?access_token=ABCDEF0123456789ABCDEF";
    let reports = judge(&c);
    assert_eq!(
        report(&reports, "cookies.session-in-url")["confidence"],
        "tentative"
    );
}

#[test]
fn the_socket_io_transport_id_is_not_a_session_in_the_url() {
    // Engine.IO writes its connection id as `sid` in the query (bn-g3fx).
    let mut c = page(GOOD);
    for target in [
        "/socket.io/?EIO=4&transport=polling&sid=AbCdEfGhIjKlMnOpQrSt",
        "/engine.io/?EIO=3&transport=websocket&sid=AbCdEfGhIjKlMnOpQrSt",
    ] {
        c.target = target;
        assert!(
            !ids(&judge(&c)).contains(&"cookies.session-in-url"),
            "{target}"
        );
    }
    // A real session id in an ordinary query still fires, and so does
    // another session parameter next to a transport one.
    for target in [
        "/account?sid=AbCdEfGhIjKlMnOpQrSt",
        "/account?transport=car&sid=AbCdEfGhIjKlMnOpQrSt",
        "/account?EIO=4&sid=AbCdEfGhIjKlMnOpQrSt",
        "/account?EIO=4&transport=websocket&sid=AbCdEfGhIjKlMnOpQrSt",
        "/sock/x?EIO=3&transport=websocket&sid=AbCdEfGhIjKlMnOpQrSt",
        "/socket.io/?EIO=999&transport=websocket&sid=AbCdEfGhIjKlMnOpQrSt",
        "/socket.io/?sid=AbCdEfGhIjKlMnOpQrSt",
        "/socket.io/?EIO=4&transport=webtransport&sid=AbCdEfGhIjKlMnOpQrSt",
        "/account?EIO=x&transport=polling&sid=AbCdEfGhIjKlMnOpQrSt",
        "/socket.io/?EIO=4&transport=polling&PHPSESSID=AbCdEfGhIjKlMnOpQrSt",
        // Not one coherent tuple: a duplicate sid, EIO or transport, or a path
        // that is not the endpoint itself.
        "/socket.io/?EIO=4&transport=polling&sid=AbCdEfGhIjKlMnOpQrSt&sid=ZyXwVuTsRqPoNmLkJiHg",
        "/socket.io/?EIO=4&EIO=3&transport=polling&sid=AbCdEfGhIjKlMnOpQrSt",
        "/socket.io/?EIO=4&transport=polling&transport=websocket&sid=AbCdEfGhIjKlMnOpQrSt",
        "/socket.io/account?EIO=4&transport=polling&sid=AbCdEfGhIjKlMnOpQrSt",
        "/account/session?EIO=4&transport=polling&sid=AbCdEfGhIjKlMnOpQrSt",
    ] {
        c.target = target;
        assert!(
            ids(&judge(&c)).contains(&"cookies.session-in-url"),
            "{target}"
        );
    }
}

// ---- CORS ---------------------------------------------------------------

fn cors(origin: Option<&str>, headers: &[(&'static str, &str)]) -> Case {
    let mut c = page(&[]);
    c.response = vec![("Content-Type", "application/json".to_owned())];
    c.response
        .extend(headers.iter().map(|(n, v)| (*n, (*v).to_owned())));
    c.target = "/api/me";
    c.host = "api.shop.example";
    if let Some(o) = origin {
        c.request.push(("Origin", o.to_owned()));
    }
    c.body = "{}";
    c
}

fn cors_ids(reports: &[(String, Json)]) -> Vec<&str> {
    ids(reports)
        .into_iter()
        .filter(|i| i.starts_with("cors."))
        .collect()
}

#[test]
fn wildcard_and_null_origins_with_credentials_are_found_from_the_headers_alone() {
    let reports = judge(&cors(
        None,
        &[
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Credentials", "true"),
        ],
    ));
    assert_eq!(cors_ids(&reports), ["cors.wildcard-credentials"]);
    assert_eq!(
        report(&reports, "cors.wildcard-credentials")["point"],
        "response-header:access-control-allow-origin"
    );
    let reports = judge(&cors(
        None,
        &[
            ("Access-Control-Allow-Origin", "null"),
            ("Access-Control-Allow-Credentials", "TRUE"),
        ],
    ));
    assert_eq!(cors_ids(&reports), ["cors.null-origin"]);
}

#[test]
fn a_public_wildcard_null_without_credentials_and_one_echo_are_silent() {
    let public: [&[(&'static str, &str)]; 5] = [
        &[("Access-Control-Allow-Origin", "*")],
        &[
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Credentials", "false"),
        ],
        &[("Access-Control-Allow-Origin", "null")],
        &[
            ("Access-Control-Allow-Methods", "GET, POST"),
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Headers", "content-type"),
        ],
        &[],
    ];
    for headers in public {
        assert!(
            cors_ids(&judge(&cors(None, headers))).is_empty(),
            "{headers:?}"
        );
    }
    // One cross-site origin echoed with credentials: an allowlist looks
    // the same, so a single capture reports nothing.
    let one = cors(
        Some("https://partner.example"),
        &[
            ("Access-Control-Allow-Origin", "https://partner.example"),
            ("Access-Control-Allow-Credentials", "true"),
        ],
    );
    silent(&cors_ids(&judge(&one)));
}

#[test]
fn a_same_site_origin_is_never_broad() {
    let same = cors(
        Some("https://app.shop.example"),
        &[
            ("Access-Control-Allow-Origin", "https://app.shop.example"),
            ("Access-Control-Allow-Credentials", "true"),
            ("Access-Control-Allow-Methods", "GET, PUT, DELETE"),
        ],
    );
    silent(&cors_ids(&judge(&same)));
}

#[test]
fn write_methods_for_other_sites_are_a_tentative_hint() {
    let reports = judge(&cors(
        None,
        &[
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Methods", "GET, PUT, DELETE, PATCH"),
        ],
    ));
    assert_eq!(cors_ids(&reports), ["cors.broad-policy"]);
    let r = report(&reports, "cors.broad-policy");
    assert_eq!(
        r["detail"]["methods"],
        serde_json::json!(["PUT", "DELETE", "PATCH"])
    );
    let wild = judge(&cors(
        None,
        &[
            ("Access-Control-Allow-Origin", "https://partner.example"),
            ("Access-Control-Allow-Methods", "*"),
        ],
    ));
    assert_eq!(cors_ids(&wild), ["cors.broad-policy"]);
}

#[test]
fn a_cookie_is_judged_as_the_last_line_of_its_identity_leaves_it() {
    // bn-g3fx: a later line of the same identity (name, Domain, Path) wins in
    // a browser. A correction leaves one protected cookie; a deletion leaves
    // none: neither reports the earlier line.
    let corrected = setting(
        true,
        &[
            "sid=real; Path=/",
            "sid=real; Path=/; Secure; HttpOnly; SameSite=Lax",
        ],
    );
    assert!(
        cookie_ids(&judge(&corrected)).is_empty(),
        "{:?}",
        judge(&corrected)
    );
    let deleted = setting(true, &["sid=real; Path=/", "sid=; Max-Age=0; Path=/"]);
    assert!(
        cookie_ids(&judge(&deleted)).is_empty(),
        "{:?}",
        judge(&deleted)
    );
    // The other order: the bare line is the one left, so it reports.
    let worsened = setting(
        true,
        &[
            "sid=real; Path=/; Secure; HttpOnly; SameSite=Lax",
            "sid=real; Path=/",
        ],
    );
    let reports = judge(&worsened);
    let mut got = cookie_ids(&reports);
    got.sort_unstable();
    assert_eq!(
        got,
        [
            "cookies.no-httponly",
            "cookies.no-samesite",
            "cookies.no-secure"
        ]
    );
    // Another Path is another cookie: the bare one is still judged.
    let two = setting(
        true,
        &[
            "sid=a; Path=/",
            "sid=b; Path=/x; Secure; HttpOnly; SameSite=Lax",
        ],
    );
    assert!(cookie_ids(&judge(&two)).contains(&"cookies.no-secure"));
}

#[test]
fn a_default_path_or_a_host_only_domain_is_the_same_cookie_as_the_explicit_one() {
    // bn-g3fx: the identity is the one a browser stores (RFC 6265 5.3): no
    // Path means the request's default path, and no Domain means the request
    // host. On /app/page, `Path=/app` and no Path are one cookie, and so are
    // host-only and `Domain=<the host>`: a later line of either corrects or
    // deletes the earlier.
    let on_app = |lines: &[&str]| {
        let mut c = setting(true, lines);
        c.target = "/app/page?x=1";
        c
    };
    for (first, last) in [
        ("sid=real; Path=/app", "sid=; Max-Age=0"),
        ("sid=real", "sid=; Max-Age=0; Path=/app"),
        (
            "sid=real; Path=/app",
            "sid=real; Secure; HttpOnly; SameSite=Lax",
        ),
        ("sid=real; Path=nope", "sid=; Max-Age=0; Path=/app"),
        (
            "sid=real; Path=/",
            "sid=; Max-Age=0; Path=/; Domain=shop.example.com",
        ),
        (
            "sid=real; Path=/; Domain=.SHOP.example.com",
            "sid=; Max-Age=0; Path=/",
        ),
        (
            "sid=real; Path=/",
            "sid=real; Path=/; Domain=shop.example.com; Secure; HttpOnly; SameSite=Lax",
        ),
    ] {
        let reports = judge(&on_app(&[first, last]));
        assert!(
            cookie_ids(&reports).is_empty(),
            "{first} / {last}: {reports:?}"
        );
    }
    // Controls: the default path of /app/page is /app, not /app/page or /,
    // and a parent Domain is another cookie: the bare first line is judged.
    for (first, last) in [
        ("sid=real", "sid=; Max-Age=0; Path=/"),
        ("sid=real", "sid=; Max-Age=0; Path=/app/page"),
        (
            "sid=real; Path=/",
            "sid=; Max-Age=0; Path=/; Domain=example.com",
        ),
    ] {
        let reports = judge(&on_app(&[first, last]));
        assert!(
            cookie_ids(&reports).contains(&"cookies.no-secure"),
            "{first} / {last}: {reports:?}"
        );
    }
}

#[test]
fn header_and_cookie_bounds_are_coverage_never_a_finding() {
    // More than 16 CSP policies: a sound one may be among the unread, so the
    // weak verdict is withheld and said.
    let weak = "script-src *";
    let mut c = page(&[]);
    for _ in 0..17 {
        c.response
            .push(("Content-Security-Policy", weak.to_owned()));
    }
    assert!(!ids(&judge(&c)).contains(&"headers.csp-weak"));
    assert!(
        coverage_of(&c)
            .iter()
            .any(|(id, w)| id == "headers.csp-weak" && w.contains(&"policy-cap".to_owned()))
    );
    // At the cap (16) the verdict is made.
    let mut c = page(&[]);
    for _ in 0..16 {
        c.response
            .push(("Content-Security-Policy", weak.to_owned()));
    }
    assert!(ids(&judge(&c)).contains(&"headers.csp-weak"));
    // 65 session cookies set: the 65th is unread, so none is judged and it is said.
    let mut c = page(&[]);
    for i in 0..65 {
        c.response
            .push(("Set-Cookie", format!("sess{i}=abcdef; Path=/")));
    }
    // Absence evidence: a later duplicate may carry the flag, so no finding.
    assert!(!ids(&judge(&c)).contains(&"cookies.no-httponly"));
    assert!(
        coverage_of(&c)
            .iter()
            .any(|(id, w)| id == "cookies.no-httponly" && w.contains(&"cookie-cap".to_owned()))
    );
    let mut c = page(&[]);
    for i in 0..64 {
        c.response
            .push(("Set-Cookie", format!("sess{i}=abcdef; Path=/")));
    }
    // At the cap every cookie is judged (no `cookie-cap`); the reports past
    // 16 per check are findings not made, said as `report-cap` (bn-oyg7).
    let cov = coverage_of(&c);
    assert_eq!(cov.len(), 3, "{cov:?}");
    assert!(
        cov.iter().all(|(_, w)| w == &vec!["report-cap".to_owned()]),
        "{cov:?}"
    );
}

#[test]
fn cookie_reports_past_the_report_cap_are_coverage_never_silent() {
    // bn-oyg7: each cookie check keeps 16 reports per response. A 17th
    // cookie used to be dropped without a word; it is `report-cap` coverage
    // beside the 16 kept, and never a report of its own.
    let lines = |n: usize, line: fn(usize) -> String| {
        let mut c = page(GOOD);
        c.response.extend((0..n).map(|i| ("Set-Cookie", line(i))));
        c
    };
    let session = |i: usize| format!("sess{i}=abcdef; Path=/; Secure; SameSite=Lax");
    let host = |i: usize| format!("__Host-k{i}=abcdef; Path=/; HttpOnly; SameSite=Lax");
    let secure = |i: usize| format!("__Secure-k{i}=abcdef; Path=/; HttpOnly; SameSite=Lax");
    for (line, check, past) in [
        (
            session as fn(usize) -> String,
            "cookies.no-httponly",
            "sess16",
        ),
        (host, "cookies.host-prefix", "__host-k16"),
        (secure, "cookies.secure-prefix", "__secure-k16"),
    ] {
        let said = |c: &Case| -> Vec<Vec<String>> {
            coverage_of(c)
                .into_iter()
                .filter(|(id, _)| id == check)
                .map(|(_, w)| w)
                .collect()
        };
        let points = |c: &Case| -> Vec<String> {
            judge(c)
                .into_iter()
                .filter(|(id, _)| id == check)
                .map(|(_, r)| r["point"].as_str().unwrap_or("").to_owned())
                .collect()
        };
        // 16 cookies: 16 reports, nothing said.
        let c = lines(16, line);
        assert_eq!(points(&c).len(), 16, "{check}");
        assert_eq!(said(&c), Vec::<Vec<String>>::new(), "{check}");
        // 17: the 17th is not reported, and that is said.
        let c = lines(17, line);
        let kept = points(&c);
        assert_eq!(kept.len(), 16, "{check}");
        assert!(
            !kept.contains(&format!("response-cookie:{past}")),
            "{check}: {kept:?}"
        );
        assert_eq!(said(&c), vec![vec!["report-cap".to_owned()]], "{check}");
    }
    // A report past the cap of a point already kept (a second identity of a
    // kept name) loses nothing: not said.
    let mut c = lines(16, session);
    c.response.push((
        "Set-Cookie",
        "sess0=abcdef; Path=/other; Secure; SameSite=Lax".to_owned(),
    ));
    assert!(
        !coverage_of(&c)
            .iter()
            .any(|(id, _)| id == "cookies.no-httponly"),
        "{:?}",
        coverage_of(&c)
    );
    // A 17th cookie whose finding point collides with a kept one is still a
    // cookie not reported (the point is lower-cased and cut to 100 bytes):
    // said. `Sess0` kept, `sess0` past the cap; and two long names that
    // share their first 100 bytes.
    let said_cap = |c: &Case| {
        coverage_of(c)
            .into_iter()
            .any(|(id, w)| id == "cookies.no-httponly" && w == ["report-cap"])
    };
    let mut c = lines(16, |i| {
        let name = if i == 0 {
            "Sess0".to_owned()
        } else {
            format!("sess{i}")
        };
        format!("{name}=abcdef; Path=/; Secure; SameSite=Lax")
    });
    c.response.push((
        "Set-Cookie",
        "sess0=abcdef; Path=/; Secure; SameSite=Lax".to_owned(),
    ));
    assert!(said_cap(&c), "{:?}", coverage_of(&c));
    let long = "sess".repeat(30);
    let mut c = lines(16, |i| {
        let name = if i == 0 {
            format!("{}a", "sess".repeat(30))
        } else {
            format!("sess{i}")
        };
        format!("{name}=abcdef; Path=/; Secure; SameSite=Lax")
    });
    c.response.push((
        "Set-Cookie",
        format!("{long}b=abcdef; Path=/; Secure; SameSite=Lax"),
    ));
    assert!(said_cap(&c), "{:?}", coverage_of(&c));
}

#[test]
fn a_referrer_meta_in_a_body_not_handed_over_is_coverage_never_missing() {
    // bn-oyg7: Referrer-Policy may be set by a <meta> in the body. A body that
    // is there but not handed over (`body_state` too_large) used to read as
    // "no meta" and report the policy missing; it is `body-unread` coverage.
    let said = |c: &Case| -> Vec<Vec<String>> {
        coverage_of(c)
            .into_iter()
            .filter(|(id, _)| id == "headers.referrer-policy-missing")
            .map(|(_, w)| w)
            .collect()
    };
    let missing = |c: &Case| ids(&judge(c)).contains(&"headers.referrer-policy-missing");
    let mut meta = page(&[]);
    meta.body = "<html><head><meta name=\"referrer\" content=\"no-referrer\"></head></html>";
    assert!(!missing(&meta));
    assert_eq!(said(&meta), Vec::<Vec<String>>::new());
    meta.unread = true;
    assert!(!missing(&meta));
    assert_eq!(said(&meta), vec![vec!["body-unread".to_owned()]]);
    // A header-only check still judges the page.
    assert!(ids(&judge(&meta)).contains(&"headers.csp-missing"));
    // A short page read whole with no meta: missing, nothing said.
    let bare = page(&[]);
    assert!(missing(&bare));
    assert_eq!(said(&bare), Vec::<Vec<String>>::new());
    assert_eq!(coverage_of(&bare).len(), 0, "{:?}", coverage_of(&bare));
}

#[test]
fn a_referrer_meta_in_a_body_the_engine_cut_to_nothing_is_coverage() {
    // bn-oyg7: an interrupted answer can leave a buffered body of zero bytes
    // with `body_complete` false. The page reader stopped at the empty body:
    // a clean pass. Referrer-Policy may sit in a <meta> of the lost body, so
    // it is `body-cut-by-engine` coverage; an empty COMPLETE body is nothing.
    let said = |c: &Case| -> Vec<Vec<String>> {
        coverage_of(c)
            .into_iter()
            .filter(|(id, _)| id == "headers.referrer-policy-missing")
            .map(|(_, w)| w)
            .collect()
    };
    let mut cut = page(&[]);
    cut.body = "";
    cut.empty = Some(Completeness::Interrupted);
    assert!(!ids(&judge(&cut)).contains(&"headers.referrer-policy-missing"));
    assert_eq!(said(&cut), vec![vec!["body-cut-by-engine".to_owned()]]);
    // A Referrer-Policy header decides without the body: nothing to say.
    cut.response
        .push(("Referrer-Policy", "no-referrer".to_owned()));
    assert_eq!(said(&cut), Vec::<Vec<String>>::new());
    let mut whole = page(&[]);
    whole.body = "";
    whole.empty = Some(Completeness::Complete);
    assert_eq!(said(&whole), Vec::<Vec<String>>::new());
    assert_eq!(coverage_of(&whole), Vec::new());
}

#[test]
fn repeated_url_parameters_never_crowd_out_a_distinct_session_point() {
    // bn-oyg7: query_pairs() keeps duplicates. Sixteen `sid` parameters used
    // to fill the report cap, so a later `access_token` or a path jsessionid
    // was dropped without a word. One report per point: both are found.
    let decoys: Vec<String> = (0..20).map(|i| format!("sid=AbCdEfGhIjKl{i:04}")).collect();
    let target = format!(
        "/account;jsessionid=AbCdEfGhIjKlMnOp?{}&access_token=AbCdEfGhIjKlMnOp",
        decoys.join("&")
    );
    let mut c = page(GOOD);
    c.target = String::leak(target);
    let reports = judge(&c);
    let mut points: Vec<&str> = reports
        .iter()
        .filter(|(id, _)| id == "cookies.session-in-url")
        .map(|(_, r)| r["point"].as_str().unwrap_or(""))
        .collect();
    points.sort_unstable();
    assert_eq!(
        points,
        [
            "request-path:jsessionid",
            "request-query:access_token",
            "request-query:sid"
        ]
    );
    // Every distinct point was kept: nothing to say.
    assert!(
        !coverage_of(&c)
            .iter()
            .any(|(id, _)| id == "cookies.session-in-url"),
        "{:?}",
        coverage_of(&c)
    );
}
