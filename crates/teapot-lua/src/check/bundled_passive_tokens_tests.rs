//! The bundled passive checks for JWTs and anti-forgery tokens
//! (`bundled/passive-{jwt,csrf}.lua`; bn-zuh1) run on built flows: what each
//! reports, what it stays silent on, hostile bytes, and the rule that no
//! finding holds a token, a signature or a claim value.
//!
//! The testbed pages are covered end to end by `teapot-engine`'s
//! `lab/passive_tokens.rs`.

use std::sync::mpsc;
use std::time::Duration;

use serde_json::Value as Json;
use teapot_core::flow::connection::Scheme;
use teapot_core::flow::{
    Annotations, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
    Origin, Provenance, Request, RequestLine, Response, StatusLine, Timing, WireBytes,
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

/// A claim value no finding may hold.
const MARKER: &str = "TESTMARKER-claim-7c1d";
/// A signature no finding may hold.
const SIGNATURE: &[u8] = b"TESTMARKER-signature-5e22-and-some-more-bytes";
/// A cookie value no finding may hold.
const COOKIE: &str = "TESTMARKER-cookie-value-31ab";

/// The bundled scripts, loaded as the engine loads them.
fn pack() -> Setup {
    Box::new(|lua: &Lua| {
        check_setup(&[])(lua)?;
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

/// Every check of this pack: id and the script that holds it.
const CHECKS: &[(&str, &str)] = &[
    ("jwt.alg-none", "passive-jwt"),
    ("jwt.long-expiry", "passive-jwt"),
    ("jwt.no-expiry", "passive-jwt"),
    ("jwt.sensitive-claims", "passive-jwt"),
    ("csrf.form-no-token", "passive-csrf"),
];

#[derive(Clone)]
struct Case {
    host: &'static str,
    method: &'static str,
    target: String,
    request: Vec<(&'static str, String)>,
    status: u16,
    response: Vec<(&'static str, String)>,
    body: String,
}

/// An HTML page with `body`.
fn html(body: &str) -> Case {
    Case {
        host: "shop.example.com",
        method: "GET",
        target: "/".to_owned(),
        request: Vec::new(),
        status: 200,
        response: vec![("Content-Type", "text/html; charset=utf-8".to_owned())],
        body: body.to_owned(),
    }
}

/// A JSON answer with `body`.
fn json_page(body: &str) -> Case {
    let mut c = html(body);
    c.response = vec![("Content-Type", "application/json".to_owned())];
    c
}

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
        request_body: BodyState::None,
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

/// Runs every check of the pack on each case in order, on ONE host (so the
/// checks' memory in `t.store` carries over); the reports of each case by
/// check id.
fn judge_seq(cases: &[Case]) -> Vec<Vec<(String, Json)>> {
    let host = CheckHost::start(Limits::default(), Arc::new(Quiet), pack()).expect("start");
    let mut all = Vec::new();
    let mut n = 0u64;
    for case in cases {
        let flow = Arc::new(snapshot(case));
        let mut out = Vec::new();
        for (check, script) in CHECKS {
            n += 1;
            let (tx, rx) = mpsc::channel::<(JobId, JobResult)>();
            let id = JobId(n);
            host.submit(Job {
                id,
                kind: JobKind::Passive(Box::new(PassiveCall {
                    script: (*script).to_owned(),
                    check: (*check).to_owned(),
                    flow: Arc::clone(&flow),
                    instructions: 1_000_000,
                    read_only_commands: Arc::from(Vec::<String>::new()),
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
            match value {
                Json::Null => {}
                Json::Array(list) => {
                    out.extend(list.into_iter().map(|r| ((*check).to_owned(), r)));
                }
                Json::Object(m) if m.is_empty() => {}
                other => out.push(((*check).to_owned(), other)),
            }
        }
        all.push(out);
    }
    host.stop();
    all
}

fn judge(case: Case) -> Vec<(String, Json)> {
    judge_seq(&[case]).remove(0)
}

fn ids(reports: &[(String, Json)]) -> Vec<&str> {
    reports.iter().map(|(id, _)| id.as_str()).collect()
}

fn silent(reports: &[(String, Json)]) {
    assert!(reports.is_empty(), "{reports:?}");
}

fn report<'a>(reports: &'a [(String, Json)], check: &str) -> &'a Json {
    let (_, v) = reports
        .iter()
        .find(|(id, _)| id == check)
        .unwrap_or_else(|| panic!("{check} did not report: {:?}", ids(reports)));
    v
}

/// The confidence a check declares (the report itself does not carry it).
fn declared(script: &str, id: &str) -> (String, String) {
    let text = ALL
        .iter()
        .find(|b| b.name == script)
        .expect("bundled script")
        .text;
    let at = text.find(&format!("id = \"{id}\"")).expect("check id");
    let block = &text[at..];
    let field = |name: &str| -> String {
        let key = format!("{name} = \"");
        let start = block.find(&key).expect(name) + key.len();
        block[start..block[start..].find('"').expect("end") + start].to_owned()
    };
    (field("severity"), field("confidence"))
}

#[test]
fn nothing_a_passive_check_cannot_see_is_declared_firm() {
    let firm = |s: (String, String)| s.1 == "firm";
    // The token declares it, or its claims name it: firm.
    assert!(firm(declared("passive-jwt", "jwt.alg-none")));
    assert!(firm(declared("passive-jwt", "jwt.sensitive-claims")));
    // The server may bound or protect it another way: tentative.
    assert!(!firm(declared("passive-jwt", "jwt.long-expiry")));
    assert!(!firm(declared("passive-jwt", "jwt.no-expiry")));
    assert!(!firm(declared("passive-csrf", "csrf.form-no-token")));
}

// ---- tokens -------------------------------------------------------------

fn b64url(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, b)| acc | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

fn token(header: &str, claims: &str, signature: &[u8]) -> String {
    format!(
        "{}.{}.{}",
        b64url(header.as_bytes()),
        b64url(claims.as_bytes()),
        b64url(signature)
    )
}

fn hs256(claims: &str) -> String {
    token(r#"{"alg":"HS256","typ":"JWT"}"#, claims, SIGNATURE)
}

fn in_json(token: &str) -> Case {
    json_page(&format!(
        r#"{{"access_token": "{token}", "token_type": "Bearer"}}"#
    ))
}

const IAT: u64 = 1_700_000_000;

/// The text of every report with the token, its signature and the markers
/// checked out of it.
fn assert_no_secret(reports: &[(String, Json)], token: &str) {
    let text = serde_json::to_string(reports).expect("json");
    for secret in [token, MARKER, COOKIE, &b64url(SIGNATURE)] {
        assert!(!text.contains(secret), "{secret} leaked: {text}");
    }
    // A token's own segments, too.
    for part in token.split('.').filter(|p| p.len() > 8) {
        assert!(
            !text.contains(part),
            "a segment of the token leaked: {text}"
        );
    }
}

#[test]
fn an_unsigned_token_is_found_with_its_algorithm_and_not_the_token() {
    let tok = token(
        r#"{"alg":"none","typ":"JWT"}"#,
        &format!(r#"{{"sub":"{MARKER}","iat":{IAT},"exp":{}}}"#, IAT + 900),
        b"",
    );
    let reports = judge(in_json(&tok));
    assert_eq!(ids(&reports), ["jwt.alg-none"]);
    let r = report(&reports, "jwt.alg-none");
    // Issued in this page's body: the page's path is what the reader fixes
    // (bn-3v5w), whatever its query.
    assert_eq!(r["scope"], "path");
    assert_eq!(r["point"], "response-body:access_token");
    assert_eq!(r["detail"]["algorithm"], "none");
    assert_eq!(r["detail"]["signature_bytes"], 0);
    let have: Vec<&str> = r["detail"]["registered_claims"]
        .as_array()
        .expect("list")
        .iter()
        .filter_map(Json::as_str)
        .collect();
    assert_eq!(have, ["sub", "exp", "iat"]);
    assert!(
        r["detail"]["missing_claims"]
            .as_array()
            .expect("list")
            .iter()
            .any(|c| c == "iss")
    );
    assert_no_secret(&reports, &tok);
}

#[test]
fn every_spelling_of_none_and_a_header_with_no_alg_is_found() {
    for header in [
        r#"{"alg":"None"}"#,
        r#"{"alg":"NONE"}"#,
        r#"{"alg":" none "}"#,
    ] {
        let tok = token(header, r#"{"sub":"a","exp":1}"#, b"");
        assert_eq!(ids(&judge(in_json(&tok))), ["jwt.alg-none"], "{header}");
    }
    let tok = token(r#"{"typ":"JWT"}"#, r#"{"sub":"a","exp":1}"#, b"x");
    let reports = judge(in_json(&tok));
    assert_eq!(ids(&reports), ["jwt.alg-none"]);
    assert_eq!(
        report(&reports, "jwt.alg-none")["detail"]["problem"],
        "the header has no alg"
    );
}

#[test]
fn a_long_lifetime_is_found_as_numbers_and_is_tentative() {
    let tok = hs256(&format!(
        r#"{{"sub":"{MARKER}","iat":{IAT},"exp":{}}}"#,
        IAT + 315_360_000
    ));
    let reports = judge(in_json(&tok));
    assert_eq!(ids(&reports), ["jwt.long-expiry"]);
    let r = report(&reports, "jwt.long-expiry");
    assert_eq!(r["detail"]["lifetime_seconds"], 315_360_000);
    assert_eq!(r["detail"]["lifetime_days"], 3650);
    assert_eq!(r["detail"]["algorithm"], "HS256");
    assert_no_secret(&reports, &tok);
}

#[test]
fn a_lifetime_of_a_year_or_less_or_with_no_start_is_not_long() {
    for claims in [
        // Exactly a year, a day, minutes.
        format!(r#"{{"sub":"a","iat":{IAT},"exp":{}}}"#, IAT + 365 * 86_400),
        format!(r#"{{"sub":"a","iat":{IAT},"exp":{}}}"#, IAT + 86_400),
        format!(r#"{{"sub":"a","iat":{IAT},"exp":{}}}"#, IAT + 900),
        // exp alone: no start, no lifetime to judge, and there is an exp.
        r#"{"sub":"a","exp":4102444800}"#.to_owned(),
        // Not numbers.
        r#"{"sub":"a","iat":"x","exp":"y"}"#.to_owned(),
        // Milliseconds both: a day.
        format!(
            r#"{{"sub":"a","iat":{}000,"exp":{}000}}"#,
            IAT,
            IAT + 86_400
        ),
    ] {
        silent(&judge(in_json(&hs256(&claims))));
    }
    // With nbf in place of iat it is judged.
    let tok = hs256(&format!(
        r#"{{"sub":"a","nbf":{IAT},"exp":{}}}"#,
        IAT + 400 * 86_400
    ));
    assert_eq!(ids(&judge(in_json(&tok))), ["jwt.long-expiry"]);
}

#[test]
fn a_token_with_no_expiry_is_found_and_an_empty_one_is_not() {
    let tok = hs256(&format!(r#"{{"sub":"{MARKER}","iat":{IAT}}}"#));
    let reports = judge(in_json(&tok));
    assert_eq!(ids(&reports), ["jwt.no-expiry"]);
    let r = report(&reports, "jwt.no-expiry");
    assert!(
        r["detail"]["missing_claims"]
            .as_array()
            .expect("list")
            .iter()
            .any(|c| c == "exp")
    );
    assert_no_secret(&reports, &tok);
    silent(&judge(in_json(&hs256("{}"))));
}

#[test]
fn credential_claims_are_reported_by_category_never_by_name_or_value() {
    let tok = hs256(&format!(
        r#"{{"sub":"a","exp":{},"password":"{MARKER}","ssn":"000-00-0000","Client_Secret":"x","password_hunter2":"y"}}"#,
        IAT + 900
    ));
    let reports = judge(in_json(&tok));
    assert_eq!(ids(&reports), ["jwt.sensitive-claims"]);
    let r = report(&reports, "jwt.sensitive-claims");
    assert_eq!(
        r["detail"]["categories"],
        serde_json::json!(["password", "secret", "ssn"])
    );
    assert_eq!(r["detail"]["claim_count"], 4);
    assert_no_secret(&reports, &tok);
    let text = r.to_string();
    for name in ["hunter2", "Client_Secret", "000-00-0000"] {
        assert!(!text.contains(name), "{name}: {text}");
    }
}

#[test]
fn ordinary_claims_and_flags_are_not_sensitive() {
    // A boolean, an empty value, and names that merely sound alike.
    let tok = hs256(&format!(
        r#"{{"sub":"a","role":"user","exp":{},"password_required":false,"secretary":"","pwned":"no","passport_country":"NL","session_id":"s1"}}"#,
        IAT + 900
    ));
    let reports = judge(in_json(&tok));
    assert!(
        !ids(&reports).contains(&"jwt.sensitive-claims"),
        "{reports:?}"
    );
}

#[test]
fn a_good_token_in_every_place_reports_nothing() {
    let tok = hs256(&format!(
        r#"{{"sub":"a","role":"user","iat":{IAT},"exp":{}}}"#,
        IAT + 900
    ));
    silent(&judge(in_json(&tok)));
    let mut c = html("<p>ok</p>");
    c.response
        .push(("Set-Cookie", format!("jwt={tok}; Path=/; Secure")));
    c.request.push(("Authorization", format!("Bearer {tok}")));
    silent(&judge(c));
}

#[test]
fn a_token_is_found_in_a_cookie_and_in_a_bearer_header() {
    let tok = token(r#"{"alg":"none"}"#, r#"{"sub":"a","exp":1}"#, b"");
    let mut c = html("<p>ok</p>");
    c.response
        .push(("Set-Cookie", format!("Auth={tok}; Path=/")));
    let reports = judge(c);
    let r = report(&reports, "jwt.alg-none");
    assert_eq!(r["point"], "response-cookie:auth");
    // Set by a Set-Cookie: once per host and cookie name, as cookies.* are.
    assert_eq!(r["scope"], "host");
    assert_no_secret(&reports, &tok);

    let mut c = html("<p>ok</p>");
    c.request.push(("Authorization", format!("Bearer {tok}")));
    let reports = judge(c);
    let r = report(&reports, "jwt.alg-none");
    assert_eq!(r["point"], "request-header:authorization");
    // Only carried to this page: not evidence about it, one per host.
    assert_eq!(r["scope"], "host");
    assert_no_secret(&reports, &tok);
}

/// bn-3v5w: a session cookie re-set by every page (a sliding session) is one
/// thing to fix. Two pages that set the same JWT cookie report the same
/// identity: host scope (the engine reports it at the host's `GET /`) and the
/// cookie's point, so the engine records one finding per check. The testbed
/// has no page that sets a JWT cookie, so this is pinned here only.
#[test]
fn the_same_jwt_cookie_set_by_two_pages_is_one_identity() {
    let tok = token(r#"{"alg":"none"}"#, r#"{"sub":"a","iat":1}"#, b"");
    let mut seen = Vec::new();
    for target in ["/account", "/orders?page=2"] {
        let mut c = html("<p>ok</p>");
        c.target = target.to_owned();
        c.response
            .push(("Set-Cookie", format!("session={tok}; Path=/")));
        let reports = judge(c);
        assert_eq!(ids(&reports), ["jwt.alg-none", "jwt.no-expiry"], "{target}");
        for (id, r) in &reports {
            assert_eq!(r["scope"], "host", "{target} {id}");
            assert_eq!(r["point"], "response-cookie:session", "{target} {id}");
            seen.push((id.clone(), r["scope"].clone(), r["point"].clone()));
        }
        assert_no_secret(&reports, &tok);
    }
    seen.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(seen[0], seen[1]);
    assert_eq!(seen[2], seen[3]);
}

#[test]
fn a_token_in_prose_or_a_sample_is_not_a_field_of_the_site() {
    let tok = token(r#"{"alg":"none"}"#, r#"{"sub":"a"}"#, b"");
    for body in [
        format!("<p>Here is a sample: {tok}</p>"),
        format!("<pre><code>{tok}</code></pre>"),
        format!("[\"{tok}\"]"),
        format!("see {tok}."),
        "<p>Never accept a token whose header is <code>{\"alg\":\"none\"}</code>.</p>".to_owned(),
    ] {
        silent(&judge(html(&body)));
    }
}

#[test]
fn malformed_and_oversized_tokens_are_ignored_without_a_panic() {
    let good = hs256(r#"{"sub":"a"}"#);
    let deep = format!(r#"{{"a":{}1{}}}"#, "[".repeat(2000), "]".repeat(2000));
    let cases = [
        // Not base64url, truncated, a fourth segment, standard alphabet.
        "eyJ!!!.eyJ!!!.xx".to_owned(),
        "eyJhbGciOiJub25lIn0".to_owned(),
        "eyJhbGciOiJub25lIn0.".to_owned(),
        format!("{good}.extra"),
        "eyJhbGciOiJub25lIn0.e30+/.".to_owned(),
        // Not JSON objects.
        token("[1,2]", "{}", b""),
        token(r#"{"alg":"none"}"#, "7", b""),
        // Far too deep.
        token(r#"{"alg":"none"}"#, &deep, b""),
        // Too long for a token.
        format!(
            "eyJ{}.{}.{}",
            "A".repeat(5000),
            "B".repeat(10),
            "C".repeat(10)
        ),
    ];
    for tok in &cases {
        silent(&judge(in_json(tok)));
    }
    // A body of nothing but candidates: bounded work, no failure.
    let mut c = json_page(&format!(r#"{{"k": "{}"}}"#, "eyJ".repeat(100_000)));
    silent(&judge(c.clone()));
    c.body = format!("\"token\": \"{}\"", "eyJ.".repeat(50_000));
    silent(&judge(c));
    // Binary junk in a field name.
    let c = json_page(&format!("\u{1}\u{2}\"tok\u{3}en\": \"{good}\""));
    let reports = judge(c);
    for (_, r) in &reports {
        let point = r["point"].as_str().expect("point");
        assert!(point.chars().all(|c| (' '..='~').contains(&c)), "{point:?}");
    }
}

#[test]
fn a_page_of_tokens_is_reported_for_at_most_three() {
    let fields: Vec<String> = (0..40)
        .map(|i| {
            let tok = token(
                r#"{"alg":"none"}"#,
                &format!(r#"{{"sub":"u{i}","exp":1}}"#),
                b"",
            );
            format!("\"t{i}\": \"{tok}\"")
        })
        .collect();
    let body = format!("{{{}, \"end\": 1}}", fields.join(","));
    let reports = judge(json_page(&body));
    assert_eq!(ids(&reports), ["jwt.alg-none"; 3]);
}

// ---- CSRF ---------------------------------------------------------------

const FORM: &str = "<form method=\"post\" action=\"/transfer?next=TESTMARKER-query-9\"><input name=\"to\"><input name=\"amount\"><button>Send</button></form>";

fn with_cookie(mut c: Case, line: &str) -> Case {
    c.response.push(("Set-Cookie", line.to_owned()));
    c
}

#[test]
fn a_post_form_with_no_token_next_to_an_uncovered_session_cookie_is_a_hint() {
    let c = with_cookie(
        html(FORM),
        &format!("sid={COOKIE}; Path=/; Secure; HttpOnly"),
    );
    let reports = judge(c);
    assert_eq!(ids(&reports), ["csrf.form-no-token"]);
    let r = report(&reports, "csrf.form-no-token");
    assert_eq!(r["point"], "response-body:form");
    assert_eq!(r["detail"]["forms_without_token"], 1);
    assert_eq!(r["detail"]["forms"][0]["action_path"], "/transfer");
    let text = r.to_string();
    assert!(
        !text.contains(COOKIE) && !text.contains("TESTMARKER-query"),
        "{text}"
    );
    // SameSite=None is no cover either.
    let c = with_cookie(html(FORM), "sid=1; Path=/; SameSite=None; Secure");
    assert_eq!(ids(&judge(c)), ["csrf.form-no-token"]);
}

#[test]
fn a_token_or_samesite_cover_is_not_reported() {
    let cookie = "sid=1; Path=/";
    for token_form in [
        "<form method=\"post\" action=\"/t\"><input name=\"a\"><input type=\"hidden\" name=\"csrf_token\" value=\"x\"></form>",
        "<form method=\"post\" action=\"/t\"><input name=\"a\"><input type=\"hidden\" name=\"authenticity_token\" value=\"x\"></form>",
        "<form method=\"post\" action=\"/t\"><input name=\"a\"><input type=\"hidden\" name=\"__RequestVerificationToken\" value=\"x\"></form>",
        "<form method=\"post\" action=\"/t\"><input name=\"a\"><input type=\"hidden\" name=\"_wpnonce\" value=\"x\"></form>",
        "<form method=\"post\" action=\"/t\"><input name=\"a\"><input type=\"hidden\" name=\"form_token\" value=\"x\"></form>",
        "<head><meta name=\"csrf-token\" content=\"x\"></head><form method=\"post\" action=\"/t\"><input name=\"a\"></form>",
    ] {
        silent(&judge(with_cookie(html(token_form), cookie)));
    }
    // A response header that a script sends back.
    let mut c = with_cookie(html(FORM), cookie);
    c.response.push(("X-CSRF-Token", "abc".to_owned()));
    silent(&judge(c));
    for same in ["Lax", "Strict", "lax"] {
        let c = with_cookie(html(FORM), &format!("sid=1; Path=/; SameSite={same}"));
        silent(&judge(c));
    }
}

#[test]
fn forms_that_are_not_state_changing_here_are_not_reported() {
    let cookie = "sid=1; Path=/";
    for form in [
        // GET, search, login, no fields, another site's form, javascript:.
        "<form action=\"/s\"><input name=\"a\"></form>",
        "<form method=\"get\" action=\"/s\"><input name=\"a\"></form>",
        "<form method=\"post\" action=\"/search\"><input name=\"a\"></form>",
        "<form method=\"post\" action=\"/x\" role=\"search\" id=\"site-search\"><input name=\"a\"></form>",
        "<form method=\"post\" action=\"/x\"><input name=\"q\"></form>",
        "<form method=\"post\" action=\"/login\"><input name=\"user\"><input type=\"password\" name=\"pass\"></form>",
        "<form method=\"post\" action=\"/x\"></form>",
        "<form method=\"post\" action=\"https://pay.example.net/x\"><input name=\"a\"></form>",
        "<form method=\"post\" action=\"javascript:void(0)\"><input name=\"a\"></form>",
        "<form method=\"dialog\"><input name=\"a\"></form>",
    ] {
        silent(&judge(with_cookie(html(form), cookie)));
    }
    // A form that changes a password has two password fields: judged.
    let change = "<form method=\"post\" action=\"/pw\"><input type=\"password\" name=\"a\"><input type=\"password\" name=\"b\"></form>";
    assert_eq!(
        ids(&judge(with_cookie(html(change), cookie))),
        ["csrf.form-no-token"]
    );
}

#[test]
fn without_a_cookie_session_there_is_nothing_to_forge() {
    // No Cookie sent, no cookie set.
    silent(&judge(html(FORM)));
    // A cookie that is not a session (a theme) or that is being deleted.
    silent(&judge(with_cookie(html(FORM), "theme=dark; Path=/")));
    silent(&judge(with_cookie(html(FORM), "sid=; Max-Age=0; Path=/")));
    // A Cookie the check has never seen set is not guessed about.
    let mut c = html(FORM);
    c.request.push(("Cookie", format!("sid={COOKIE}")));
    silent(&judge(c));
}

#[test]
fn the_cookie_of_the_response_itself_decides() {
    // What the host remembers lives in t.store, which needs a real engine:
    // `lab/passive_tokens.rs` covers it. Here: the cookie of the response
    // itself is what counts, whatever an earlier response said.
    let out = judge_seq(&[
        with_cookie(html("<p>hi</p>"), "sid=1; SameSite=Lax"),
        with_cookie(html(FORM), "sid=2; Path=/"),
    ]);
    assert_eq!(ids(&out[1]), ["csrf.form-no-token"]);
}

#[test]
fn only_documents_are_judged_for_forms() {
    let cookie = "sid=1; Path=/";
    // JSON that contains the markup, a redirect, an error, a HEAD answer.
    silent(&judge(with_cookie(json_page(FORM), cookie)));
    let mut c = with_cookie(html(FORM), cookie);
    c.status = 302;
    silent(&judge(c));
    let mut c = with_cookie(html(FORM), cookie);
    c.status = 404;
    silent(&judge(c));
    let mut c = with_cookie(html(FORM), cookie);
    c.method = "HEAD";
    silent(&judge(c));
}

#[test]
fn hostile_pages_are_bounded_and_clean() {
    let cookie = "sid=1; Path=/";
    // A thousand forms: at most five are listed, all counted up to the cap.
    let many = FORM.repeat(1000);
    let reports = judge(with_cookie(html(&many), cookie));
    let r = report(&reports, "csrf.form-no-token");
    assert_eq!(r["detail"]["forms"].as_array().expect("list").len(), 5);
    assert!(r["detail"]["forms_without_token"].as_u64().expect("n") <= 20);
    // A hostile action path and unterminated markup.
    let evil = format!(
        "<form method=\"post\" action=\"/{}\u{1}\u{e9}\"><input name=\"a\">",
        "x".repeat(5000)
    );
    let reports = judge(with_cookie(html(&evil), cookie));
    let path = report(&reports, "csrf.form-no-token")["detail"]["forms"][0]["action_path"]
        .as_str()
        .expect("path")
        .to_owned();
    assert!(
        path.len() <= 120 && path.chars().all(|c| (' '..='~').contains(&c)),
        "{path:?}"
    );
    // A very large page is cut, not refused.
    let big = format!("{}{FORM}", "<p>x</p>".repeat(200_000));
    judge(with_cookie(html(&big), cookie));
    // Nested garbage.
    judge(with_cookie(html(&"<form><div>".repeat(5000)), cookie));
}
