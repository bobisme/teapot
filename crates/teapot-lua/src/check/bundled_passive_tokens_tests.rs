//! The bundled passive checks for JWTs and anti-forgery tokens
//! (`bundled/passive-{jwt,csrf}.lua`; bn-zuh1) run on built flows: what each
//! reports, what it stays silent on, hostile bytes, and the rule that no
//! finding holds a token, a signature or a claim value.
//!
//! The testbed pages are covered end to end by `teapot-engine`'s
//! `lab/passive_tokens.rs`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError, mpsc};
use std::time::Duration;

use serde_json::Value as Json;
use teapot_core::flow::connection::Scheme;
use teapot_core::flow::{
    Annotations, Body, Completeness, ConnectionFacts, Destination, Flow, FlowId, FlowState,
    Headers, HttpVersion, Origin, Provenance, Request, RequestLine, Response, StatusLine, Timing,
    WireBytes,
};

use super::*;
use crate::access::{EngineAccess, LogLevel, ScopeView, ScriptLog, ScriptStore, StoreError};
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

/// An in-memory `t.store` whose writes can be made to fail.
struct MemStore {
    map: Mutex<BTreeMap<String, serde_json::Value>>,
    /// Writes that still succeed; `usize::MAX` for all of them.
    sets_left: AtomicUsize,
}

impl Default for MemStore {
    fn default() -> Self {
        Self {
            map: Mutex::default(),
            sets_left: AtomicUsize::new(usize::MAX),
        }
    }
}

impl ScriptStore for MemStore {
    fn get(&self, script: &str, key: &str) -> Option<serde_json::Value> {
        let map = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        map.get(&format!("{script}/{key}")).cloned()
    }
    fn set(&self, script: &str, key: &str, value: serde_json::Value) -> Result<(), StoreError> {
        let left = self.sets_left.load(Ordering::SeqCst);
        if left == 0 {
            return Err(StoreError::ScriptFull { size: 2, cap: 1 });
        }
        if left != usize::MAX {
            self.sets_left.store(left - 1, Ordering::SeqCst);
        }
        self.map
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(format!("{script}/{key}"), value);
        Ok(())
    }
    fn delete(&self, script: &str, key: &str) -> bool {
        let mut map = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        map.remove(&format!("{script}/{key}")).is_some()
    }
    fn keys(&self, _: &str) -> Vec<String> {
        Vec::new()
    }
}

struct AnyScope;
impl ScopeView for AnyScope {
    fn contains(&self, _: &str) -> bool {
        true
    }
    fn list(&self) -> Vec<String> {
        Vec::new()
    }
}

struct NoLog;
impl ScriptLog for NoLog {
    fn log(&self, _: &str, _: LogLevel, _: &[u8]) {}
}

/// The bundled scripts, loaded as the engine loads them, with `store` as
/// `t.store`.
fn pack(store: &Arc<MemStore>) -> Setup {
    let store = Arc::clone(store);
    Box::new(move |lua: &Lua| {
        crate::access::attach(
            lua,
            EngineAccess {
                store: Arc::clone(&store) as Arc<dyn ScriptStore>,
                scope: Arc::new(AnyScope),
                log: Arc::new(NoLog),
                sessions: None,
            },
        );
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
    /// The exchange went over plain http.
    http: bool,
    /// The port, when not the scheme's default.
    port: Option<u16>,
    /// The engine cut the body (`response.body_complete` is false).
    cut: bool,
    /// The body is there but not handed over (`body_state` `too_large`: past
    /// the reader's limit).
    unread: bool,
    /// The flow id (ids only grow with capture order).
    flow: u64,
    /// The time of the exchange (RFC 3339, seconds).
    at: &'static str,
    /// When the response head was complete (`timing.response.headers_done`,
    /// what orders Set-Cookie, bn-g3fx): `None` derives it from `at` plus
    /// the case's place in its sequence (so cases run in order complete in
    /// order); `Some("")` leaves it missing.
    done: Option<&'static str>,
}

/// An HTML page with `body`.
fn html(body: &str) -> Case {
    Case {
        host: "shop.example.com",
        method: "GET",
        target: "/transfer".to_owned(),
        request: Vec::new(),
        status: 200,
        response: vec![("Content-Type", "text/html; charset=utf-8".to_owned())],
        body: body.to_owned(),
        http: false,
        port: None,
        cut: false,
        unread: false,
        flow: 1,
        at: "2026-11-19T10:00:00Z",
        done: None,
    }
}

/// A JSON answer with `body`.
fn json_page(body: &str) -> Case {
    let mut c = html(body);
    c.response = vec![("Content-Type", "application/json".to_owned())];
    c
}

/// `at` with `seq` microseconds added after its own milliseconds:
/// `2026-11-19T10:00:01.500Z`, 7 -> `...01.500007Z`. (Microseconds, not
/// nanoseconds: the check reads the stamp as a Lua double, which at epoch
/// scale resolves about a quarter of a microsecond.)
fn after(at: &str, seq: u64) -> String {
    assert!(seq < 1000, "{seq}");
    let base = at.trim_end_matches('Z');
    let (secs, frac) = base.split_once('.').unwrap_or((base, ""));
    format!("{secs}.{frac:0<3}{seq:03}Z")
}

fn snapshot(c: &Case, seq: u64) -> FlowSnapshot {
    let done = match c.done {
        None => format!("\"{}\"", after(c.at, seq)),
        Some("") => "null".to_owned(),
        Some(t) => format!("\"{t}\""),
    };
    let timing: Timing = serde_json::from_str(&format!(
        r#"{{"start":"{}","headers_done":{done},"body_done":null}}"#,
        c.at
    ))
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
            id: FlowId(c.flow),
            state: FlowState::Complete,
            origin: Origin::Proxy,
            parent: None,
            provenance: Provenance::Relayed,
            destination: Some(Destination {
                scheme: if c.http { Scheme::Http } else { Scheme::Https },
                host: c.host.to_owned(),
                port: c.port.unwrap_or(if c.http { 80 } else { 443 }),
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
                // A cut empty body is an interrupted answer of zero bytes.
                body: c.cut.then(|| {
                    let mut b = Body::complete_bytes(c.body.as_bytes().to_vec());
                    b.completeness = if c.body.is_empty() {
                        Completeness::Interrupted
                    } else {
                        Completeness::Truncated
                    };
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
        } else if c.body.is_empty() && !c.cut {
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
    judge_seq_in(cases, &Arc::new(MemStore::default()))
}

/// The same over the given store. The engine takes coverage records out of a
/// result before findings are recorded; so does this.
fn judge_seq_in(cases: &[Case], store: &Arc<MemStore>) -> Vec<Vec<(String, Json)>> {
    let mut all = judge_seq_raw(cases, store);
    for out in &mut all {
        out.retain(|(_, r)| r.get("coverage").is_none());
    }
    all
}

/// The coverage records (check id, reason words) of one case.
fn coverage_of(case: Case) -> Vec<(String, Vec<String>)> {
    judge_seq_raw(&[case], &Arc::new(MemStore::default()))
        .remove(0)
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

/// Like `judge_seq`, with a csrf `cookie-bound` coverage shown as a marker
/// `csrf.bound` (a bound the cookie memory hit: no finding, coverage) and a
/// `cookie-unproven` one as `csrf.unproven` (cover cannot be shown from what
/// the check saw of the jar: no finding, coverage).
fn judge_seq_b(cases: &[Case]) -> Vec<Vec<(String, Json)>> {
    judge_seq_in_b(cases, &Arc::new(MemStore::default()))
}

fn judge_seq_in_b(cases: &[Case], store: &Arc<MemStore>) -> Vec<Vec<(String, Json)>> {
    let mut all = judge_seq_raw(cases, store);
    for out in &mut all {
        let bound = out.iter().any(|(id, r)| {
            id.starts_with("csrf.")
                && r.get("coverage")
                    .and_then(Json::as_array)
                    .is_some_and(|w| w.iter().any(|x| x == "cookie-bound"))
        });
        let unproven = out.iter().any(|(id, r)| {
            id.starts_with("csrf.")
                && r.get("coverage")
                    .and_then(Json::as_array)
                    .is_some_and(|w| w.iter().any(|x| x == "cookie-unproven"))
        });
        out.retain(|(_, r)| r.get("coverage").is_none());
        if bound {
            out.push(("csrf.bound".to_owned(), Json::Null));
        }
        if unproven {
            out.push(("csrf.unproven".to_owned(), Json::Null));
        }
    }
    all
}

const BOUND: [&str; 1] = ["csrf.bound"];
const UNPROVEN: [&str; 1] = ["csrf.unproven"];

fn judge_seq_raw(cases: &[Case], store: &Arc<MemStore>) -> Vec<Vec<(String, Json)>> {
    let host = CheckHost::start(Limits::default(), Arc::new(Quiet), pack(store)).expect("start");
    let mut all = Vec::new();
    let mut n = 0u64;
    for (seq, case) in (1u64..).zip(cases) {
        let flow = Arc::new(snapshot(case, seq));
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

/// `judge` with the csrf cookie coverage markers of `judge_seq_b`.
fn judge_b(case: Case) -> Vec<(String, Json)> {
    judge_seq_b(&[case]).remove(0)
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
fn credential_claims_nested_in_an_object_or_a_list_are_found_by_category_only() {
    // Juice Shop: the claim `data` holds the password hash and the TOTP secret (bn-g3fx, G10).
    let tok = hs256(&format!(
        r#"{{"sub":"a","exp":{},"data":{{"email":"x@y.z","password":"{MARKER}","totpSecret":"s3"}},"extra":[{{"apiKey":"k1"}}]}}"#,
        IAT + 900
    ));
    let reports = judge(in_json(&tok));
    assert_eq!(ids(&reports), ["jwt.sensitive-claims"]);
    let r = report(&reports, "jwt.sensitive-claims");
    assert_eq!(
        r["detail"]["categories"],
        serde_json::json!(["api key", "password", "secret"])
    );
    assert_eq!(r["detail"]["claim_count"], 3);
    assert_no_secret(&reports, &tok);
    let text = r.to_string();
    for name in ["totpSecret", "apiKey", "s3"] {
        assert!(!text.contains(name), "{name}: {text}");
    }
}

#[test]
fn a_sensitive_root_claim_is_found_beside_a_lot_of_nested_filler() {
    let filler: Vec<String> = (0..230).map(|i| format!("\"k{i}\":1")).collect();
    let tok = hs256(&format!(
        r#"{{"a_data":{{{}}},"password":"{MARKER}","exp":{}}}"#,
        filler.join(","),
        IAT + 900
    ));
    let reports = judge(in_json(&tok));
    assert!(
        ids(&reports).contains(&"jwt.sensitive-claims"),
        "{reports:?}"
    );
}

#[test]
fn nested_ordinary_claims_and_a_too_deep_credential_are_not_sensitive() {
    let tok = hs256(&format!(
        r#"{{"sub":"a","exp":{},"data":{{"email":"x@y.z","role":"user","profile":{{"name":"n"}}}}}}"#,
        IAT + 900
    ));
    let reports = judge(in_json(&tok));
    assert!(
        !ids(&reports).contains(&"jwt.sensitive-claims"),
        "{reports:?}"
    );
    // Past the depth bound the walk stops: five levels down is not read, and
    // that is said (coverage), never an all-clear and never a finding.
    let deep = hs256(&format!(
        r#"{{"sub":"a","exp":{},"a":{{"b":{{"c":{{"d":{{"password":"x"}}}}}}}}}}"#,
        IAT + 900
    ));
    let reports = judge(in_json(&deep));
    assert!(
        !ids(&reports).contains(&"jwt.sensitive-claims"),
        "{reports:?}"
    );
    let cov = coverage_of(in_json(&deep));
    assert!(
        cov.iter()
            .any(|(id, w)| id == "jwt.sensitive-claims" && w.contains(&"claim-depth".to_owned())),
        "{cov:?}"
    );
}

/// A token with `fillers` short benign root claims, then `extra`.
fn crowded_root(fillers: usize, extra: &str) -> String {
    let mut claims = String::new();
    for i in 0..fillers {
        let _ = write!(claims, r#""f{i}":1,"#);
    }
    hs256(&format!(
        r#"{{{claims}"sub":"a","exp":{},{extra}}}"#,
        IAT + 900
    ))
}

#[test]
fn a_sensitive_root_claim_among_hundreds_of_root_claims_is_found() {
    // More than 200 benign root claims (the old root budget), then an apiKey:
    // table order is no security order, so every root name is read.
    let tok = crowded_root(300, r#""apiKey":"k""#);
    let reports = judge(in_json(&tok));
    let text = format!("{reports:?}");
    assert!(ids(&reports).contains(&"jwt.sensitive-claims"), "{text}");
    assert!(text.contains("api key"), "{text}");
    assert!(!text.contains("incomplete"), "{text}");
}

#[test]
fn a_spent_descendant_budget_without_a_finding_is_coverage_not_clean() {
    let nested: Vec<String> = (0..5)
        .map(|n| {
            let inner: Vec<String> = (0..45).map(|i| format!(r#""k{i}":1"#)).collect();
            format!(r#""n{n}":{{{}}}"#, inner.join(","))
        })
        .collect();
    let tok = hs256(&format!(
        r#"{{"sub":"a","exp":{},{}}}"#,
        IAT + 900,
        nested.join(",")
    ));
    // Claims left unexamined are coverage, never a finding.
    let reports = judge(in_json(&tok));
    assert!(
        !ids(&reports).contains(&"jwt.sensitive-claims"),
        "{reports:?}"
    );
    let cov = coverage_of(in_json(&tok));
    assert!(
        cov.iter()
            .any(|(id, w)| id == "jwt.sensitive-claims" && w.contains(&"claim-budget".to_owned())),
        "{cov:?}"
    );
}

#[test]
fn a_cut_body_is_coverage_never_a_finding_and_never_a_tokens_claims() {
    let clean_tok = hs256(&format!(
        r#"{{"sub":"a","role":"user","iat":{IAT},"exp":{}}}"#,
        IAT + 900
    ));
    let jwt_findings = |c: Case| -> usize {
        judge(c)
            .into_iter()
            .filter(|(id, _)| id.starts_with("jwt."))
            .count()
    };
    let jwt_cov = |c: Case| -> Vec<Vec<String>> {
        coverage_of(c)
            .into_iter()
            .filter(|(id, _)| id.starts_with("jwt."))
            .map(|(_, w)| w)
            .collect()
    };
    let said = |c: Case| {
        assert_eq!(jwt_findings(c.clone()), 0);
        let cov = jwt_cov(c);
        assert_eq!(cov.len(), 4, "every jwt check says it: {cov:?}");
        assert!(cov[0].contains(&"body-cut-by-engine".to_owned()), "{cov:?}");
    };
    let mut c = html("<p>ok</p>");
    c.cut = true;
    c.request
        .push(("Authorization", format!("Bearer {clean_tok}")));
    said(c);
    let mut c = html("<p>ok</p>");
    c.cut = true;
    c.response
        .push(("Set-Cookie", format!("jwt={clean_tok}; Path=/; Secure")));
    said(c);
    let mut c = in_json(&clean_tok);
    c.cut = true;
    said(c);
    // A cut body with no token at all is coverage too, never a finding.
    let mut c = html("<p>no token</p>");
    c.cut = true;
    said(c);
    // The same body whole: silent, no coverage.
    assert_eq!(jwt_findings(in_json(&clean_tok)), 0);
    assert_eq!(jwt_cov(in_json(&clean_tok)).len(), 0);
    // A sensitive claim in a cut body is reported at the token with no
    // incomplete flag on it; the cut is coverage beside it.
    let bad = hs256(&format!(
        r#"{{"sub":"a","iat":{IAT},"exp":{},"password":"{MARKER}"}}"#,
        IAT + 900
    ));
    let mut c = in_json(&bad);
    c.cut = true;
    let rs: Vec<_> = judge(c.clone())
        .into_iter()
        .filter(|(id, _)| id.starts_with("jwt."))
        .collect();
    assert_eq!(rs.len(), 1, "{rs:?}");
    assert_eq!(rs[0].1["point"], "response-body:access_token");
    assert!(rs[0].1["detail"].get("incomplete").is_none(), "{rs:?}");
    assert_eq!(jwt_cov(c).len(), 4);
}

#[test]
fn a_valid_jwt_over_the_size_bound_is_coverage_for_every_check() {
    let big = hs256(&format!(r#"{{"sub":"a","pad":"{}"}}"#, "x".repeat(4000)));
    assert!(big.len() > 4096);
    let page = in_json(&big);
    assert!(
        judge(page.clone())
            .iter()
            .all(|(id, _)| !id.starts_with("jwt."))
    );
    let cov: Vec<_> = coverage_of(page)
        .into_iter()
        .filter(|(id, _)| id.starts_with("jwt."))
        .collect();
    assert_eq!(cov.len(), 4, "{cov:?}");
    assert!(
        cov.iter()
            .all(|(_, w)| w.contains(&"token-size".to_owned()))
    );
    // A string that only looks like a token and is not one is not said.
    let junk = format!("eyJ!{}", "x".repeat(5000));
    assert_eq!(coverage_of(in_json(&junk)).len(), 0);
}

#[test]
fn every_jwt_check_says_a_cap_reached() {
    // 4 clean tokens: the fourth is past the per-source cap.
    let parts: Vec<String> = (0..4)
        .map(|i| format!("\"t{i}\": \"{}\"", clean_tok(i)))
        .collect();
    let page = json_page(&format!("{{{}}}", parts.join(", ")));
    let cov: Vec<_> = coverage_of(page)
        .into_iter()
        .filter(|(id, _)| id.starts_with("jwt."))
        .collect();
    assert_eq!(cov.len(), 4, "{cov:?}");
    assert!(
        cov.iter()
            .all(|(_, w)| w.contains(&"body-token-cap".to_owned()))
    );
}

#[test]
fn a_form_before_a_cut_is_coverage_only_when_a_token_may_follow_the_cut() {
    // Absence evidence: the page-level token may sit past the cut.
    let form =
        "<form action=\"#\" method=\"GET\"><input type=\"password\" name=\"password_new\"></form>";
    // Engine cut.
    let mut c = with_cookie(html(form), "PHPSESSID=abc; Path=/");
    c.cut = true;
    assert_eq!(report_count(&judge(c.clone()), "csrf.form-no-token"), 0);
    assert_ne!(coverage_of(c).len(), 0);
    // Local cut: the form first, the meta token after 512 KiB.
    let page = format!(
        "{form}{}<meta name=\"csrf-token\" content=\"t\">",
        "<p>x</p>".repeat(80_000)
    );
    let c = with_cookie(html(&page), "PHPSESSID=abc; Path=/");
    assert_eq!(report_count(&judge(c.clone()), "csrf.form-no-token"), 0);
    assert_ne!(coverage_of(c).len(), 0);
}

#[test]
fn a_body_not_handed_over_is_coverage_for_the_jwt_and_csrf_checks() {
    // bn-oyg7: a body past the reader's limit (`body_state` too_large) used
    // to end both packs silently, as a clean pass. It is `body-unread`
    // coverage; what the headers prove is still judged.
    let said = |c: Case, prefix: &str| -> Vec<Vec<String>> {
        coverage_of(c)
            .into_iter()
            .filter(|(id, _)| id.starts_with(prefix))
            .map(|(_, w)| w)
            .collect()
    };
    let unread = vec![vec!["body-unread".to_owned()]];
    // A sensitive token in the body: found when read, said when not.
    let page = in_json(&sensitive_tok());
    assert_eq!(
        report_count(&judge(page.clone()), "jwt.sensitive-claims"),
        1
    );
    assert_eq!(said(page.clone(), "jwt."), Vec::<Vec<String>>::new());
    let mut c = page;
    c.unread = true;
    assert_eq!(report_count(&judge(c.clone()), "jwt.sensitive-claims"), 0);
    assert_eq!(said(c, "jwt."), vec![unread[0].clone(); 4]);
    // A tokenless form next to an uncovered session cookie: found when read,
    // said when not.
    let page = with_cookie(
        html(FORM),
        &format!("sid={COOKIE}; Path=/; Secure; HttpOnly"),
    );
    assert_eq!(report_count(&judge(page.clone()), "csrf.form-no-token"), 1);
    assert_eq!(said(page.clone(), "csrf."), Vec::<Vec<String>>::new());
    let mut c = page;
    c.unread = true;
    assert_eq!(report_count(&judge(c.clone()), "csrf.form-no-token"), 0);
    assert_eq!(said(c.clone(), "csrf."), unread);
    // A token header decides without the body: nothing to say.
    c.response.push(("X-CSRF-Token", "t".to_owned()));
    assert_eq!(said(c, "csrf."), Vec::<Vec<String>>::new());
    // A short clean page: no finding and no coverage.
    let clean = html("<p>hello</p>");
    assert_eq!(judge(clean.clone()), Vec::new());
    assert_eq!(coverage_of(clean), Vec::new());
}

#[test]
fn an_empty_body_the_engine_cut_is_coverage_for_the_jwt_and_csrf_checks() {
    // bn-oyg7: an interrupted answer can leave a buffered body of zero bytes
    // with `body_complete` false. The CSRF page reader stopped at the empty
    // body: a clean pass. Both packs say `body-cut-by-engine`.
    let said = |c: Case, prefix: &str| -> Vec<Vec<String>> {
        coverage_of(c)
            .into_iter()
            .filter(|(id, _)| id.starts_with(prefix))
            .map(|(_, w)| w)
            .collect()
    };
    let cut_word = vec!["body-cut-by-engine".to_owned()];
    let mut c = with_cookie(html(""), &format!("sid={COOKIE}; Path=/; Secure; HttpOnly"));
    c.cut = true;
    assert_eq!(report_count(&judge(c.clone()), "csrf.form-no-token"), 0);
    assert_eq!(said(c.clone(), "csrf."), vec![cut_word.clone()]);
    assert_eq!(said(c.clone(), "jwt."), vec![cut_word; 4]);
    // A token header decides without the body: nothing to say.
    c.response.push(("X-CSRF-Token", "t".to_owned()));
    assert_eq!(said(c, "csrf."), Vec::<Vec<String>>::new());
    // The same answer with no body at all: nothing judged, nothing said.
    let c = with_cookie(html(""), &format!("sid={COOKIE}; Path=/; Secure; HttpOnly"));
    assert_eq!(said(c, "csrf."), Vec::<Vec<String>>::new());
}

#[test]
fn the_jwt_read_limit_is_said_as_read_cut_as_in_every_other_check() {
    // bn-oyg7: the 256 KiB cut of the JWT checks is the same bound as the
    // 1 MiB cut of the disclosure checks and the 512 KiB cut of the CSRF
    // check, so it says the same word (`docs/limits.md`).
    let tail = format!("\"access_token\": \"{}\"", sensitive_tok());
    let page = json_page(&format!("{}{tail}", " ".repeat(262_144)));
    assert_eq!(
        report_count(&judge(page.clone()), "jwt.sensitive-claims"),
        0
    );
    let cov: Vec<_> = coverage_of(page)
        .into_iter()
        .filter(|(id, _)| id.starts_with("jwt."))
        .map(|(_, w)| w)
        .collect();
    assert_eq!(cov, vec![vec!["read-cut".to_owned()]; 4]);
}

fn report_count(reports: &[(String, Json)], id: &str) -> usize {
    reports.iter().filter(|(i, _)| i == id).count()
}

/// The jwt results of `c`: (token-level findings, coverage records of the
/// jwt checks). A bound is never a finding: it is coverage.
fn jwt_results(c: Case) -> (usize, usize) {
    let found = judge(c.clone())
        .iter()
        .filter(|(id, _)| id == "jwt.sensitive-claims")
        .count();
    let covered = coverage_of(c)
        .iter()
        .filter(|(id, _)| id.starts_with("jwt."))
        .count();
    // Every jwt check carries the discovery coverage: all four or none.
    assert!(covered == 0 || covered == 4, "{covered}");
    (found, usize::from(covered > 0))
}

fn sensitive_tok() -> String {
    hs256(&format!(
        r#"{{"sub":"a","iat":{IAT},"exp":{},"apiKey":"{MARKER}"}}"#,
        IAT + 900
    ))
}

fn clean_tok(i: usize) -> String {
    hs256(&format!(
        r#"{{"sub":"u{i}","role":"user","iat":{IAT},"exp":{}}}"#,
        IAT + 900
    ))
}

#[test]
fn every_discovery_bound_is_exactly_at_or_one_past_never_silent() {
    let sens = sensitive_tok();
    // The body read cap (262144 bytes), a COMPLETE body: the sensitive token
    // sits in the last bytes.
    let tail = format!("\"access_token\": \"{sens}\"");
    let page = |pad: usize| {
        let mut c = json_page(&format!("{}{tail}", " ".repeat(pad)));
        c.cut = false;
        c
    };
    // Exactly at the cap: the whole body is read and the token found.
    let at = 262_144 - tail.len();
    assert_eq!(page(at).body.len(), 262_144);
    assert_eq!(jwt_results(page(at)), (1, 0));
    // One past: the token starts inside the read but is cut, or lies beyond:
    // never silent.
    let (tokens, discovery) = jwt_results(page(at + 1));
    assert_eq!(discovery, 1, "one past the body cap");
    assert!(tokens <= 1);
    let (tokens, discovery) = jwt_results(page(at + 5000));
    assert_eq!((tokens, discovery), (0, 1), "a token wholly past the cap");
    // The candidate cap (64 windows of three segments whose header opens a
    // JSON object and that the token reader still turns down: the recognizer
    // reads those, bn-1u5ys), then the sensitive token.
    let invalid = |n: usize| -> String {
        let mut out = String::new();
        for i in 0..n {
            let _ = write!(out, "\"k{i}\": \"e30.bm90.{i}\", ");
        }
        out
    };
    let with = |n: usize| json_page(&format!("{{{}\"access_token\": \"{sens}\"}}", invalid(n)));
    // 63 invalid windows + the token = 64 candidates: found, nothing unread.
    assert_eq!(jwt_results(with(63)), (1, 0));
    // 64 invalid + the token = the 65th candidate: said, never silent.
    assert_eq!(jwt_results(with(64)), (0, 1));
    assert_eq!(jwt_results(with(65)), (0, 1));
    // The token cap (3 per source): two clean tokens, then the sensitive one.
    let body_tokens = |n: usize| {
        let mut parts: Vec<String> = (0..n)
            .map(|i| format!("\"t{i}\": \"{}\"", clean_tok(i)))
            .collect();
        parts.push(format!("\"access_token\": \"{sens}\""));
        json_page(&format!("{{{}}}", parts.join(", ")))
    };
    assert_eq!(jwt_results(body_tokens(2)), (1, 0));
    // Three clean ones: the sensitive one is the fourth, which is said.
    assert_eq!(jwt_results(body_tokens(3)), (0, 1));
    assert_eq!(jwt_results(body_tokens(4)), (0, 1));
    // Own budgets: three clean Set-Cookie tokens and a body full of clean
    // ones never starve the sensitive Authorization token.
    let mut c = html("<p>ok</p>");
    for i in 0..3 {
        c.response.push((
            "Set-Cookie",
            format!("c{i}={}; Path=/; Secure", clean_tok(i)),
        ));
    }
    c.request.push(("Authorization", format!("Bearer {sens}")));
    assert_eq!(jwt_results(c), (1, 0));
    // A fourth Set-Cookie token is said.
    let mut c = html("<p>ok</p>");
    for i in 0..4 {
        c.response.push((
            "Set-Cookie",
            format!("c{i}={}; Path=/; Secure", clean_tok(i)),
        ));
    }
    assert_eq!(jwt_results(c), (0, 1));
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

/// bn-h6veh: the JWT checks find a token by the one token search
/// (`t.util.jwt.find`), so a token behind base64 or a JSON escape is found
/// in a body field, a Set-Cookie and a Bearer header, at the field that
/// holds it, and no part of it, encoded or not, is shown.
#[test]
fn a_token_behind_an_encoding_is_found_where_it_stands() {
    let tok = token(
        r#"{"alg":"none","typ":"JWT"}"#,
        &format!(r#"{{"sub":"{MARKER}","iat":{IAT},"exp":{}}}"#, IAT + 900),
        b"",
    );
    let blob = b64url(tok.as_bytes());
    let escaped = tok.replace('.', "\\u002e");
    for body in [
        format!(r#"{{"access_token": "{blob}", "token_type": "Bearer"}}"#),
        format!(r#"{{"access_token": "{escaped}", "token_type": "Bearer"}}"#),
    ] {
        let reports = judge(json_page(&body));
        assert_eq!(ids(&reports), ["jwt.alg-none"], "{body}");
        let r = report(&reports, "jwt.alg-none");
        assert_eq!(r["point"], "response-body:access_token");
        assert_eq!(r["detail"]["algorithm"], "none");
        assert_no_secret(&reports, &tok);
        let text = serde_json::to_string(&reports).expect("json");
        assert!(!text.contains(&blob[..24]) && !text.contains(&escaped[..24]));
    }
    let mut c = html("<p>ok</p>");
    c.response
        .push(("Set-Cookie", format!("Auth={blob}; Path=/")));
    let reports = judge(c);
    assert_eq!(
        report(&reports, "jwt.alg-none")["point"],
        "response-cookie:auth"
    );
    let mut c = html("<p>ok</p>");
    c.request.push(("Authorization", format!("Bearer {blob}")));
    let reports = judge(c);
    assert_eq!(
        report(&reports, "jwt.alg-none")["point"],
        "request-header:authorization"
    );
    assert_no_secret(&reports, &tok);
}

/// Review cr-1ys756: a token behind an encoding is judged at the field
/// whose value holds its exact bytes. th-39cvfw: percent-encoded dots in a
/// form or JSON body (the percent run is the whole body). th-3jll1i: the
/// same encoded token earlier in prose does not hide the named copy.
#[test]
fn an_encoded_token_is_judged_at_its_own_field() {
    for body in [
        "access_token=e30%2Ee30%2Ec2ln".to_owned(),
        r#"{"access_token":"e30%2Ee30%2Ec2ln"}"#.to_owned(),
        "sample! ZTMwLmUzMC5jMmxu; access_token=ZTMwLmUzMC5jMmxu".to_owned(),
    ] {
        let mut c = json_page(&body);
        if !body.starts_with('{') {
            c.response = vec![("Content-Type", "text/plain".to_owned())];
        }
        let reports = judge(c);
        let r = report(&reports, "jwt.alg-none");
        assert_eq!(r["point"], "response-body:access_token", "{body}");
        assert_eq!(r["detail"]["problem"], "the header has no alg", "{body}");
    }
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
    // A token followed by a dot and more is still that token, as `token
    // select` reads it (one recognizer, bn-1u5ys): judged, not passed over.
    let judged = |body: &str| {
        ids(&judge(in_json(body)))
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert_eq!(judged(&format!("{good}.extra")), judged(&good));
    assert_ne!(judged(&good), Vec::<String>::new());
    // A body of nothing but candidates: bounded work, no failure.
    let mut c = json_page(&format!(r#"{{"k": "{}"}}"#, "eyJ".repeat(100_000)));
    // ... is said to be unexamined (coverage), and nothing else.
    let only_coverage = |c: Case| {
        let reports = judge(c.clone());
        assert!(ids(&reports).is_empty(), "{reports:?}");
        assert_ne!(coverage_of(c).len(), 0);
    };
    only_coverage(c.clone());
    // One 200 KB run is ONE candidate, read whole and too long for a token:
    // nothing is left unexamined.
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
    // Three reported; the rest are said to be unexamined (coverage), once.
    let alg_none = ids(&reports)
        .iter()
        .filter(|i| **i == "jwt.alg-none")
        .count();
    assert_eq!(alg_none, 3, "{reports:?}");
    assert_eq!(
        ids(&reports)
            .iter()
            .filter(|i| **i == "jwt.sensitive-claims")
            .count(),
        0,
        "{reports:?}"
    );
    let cov = coverage_of(json_page(&body));
    assert!(
        cov.iter().any(|(id, w)| id == "jwt.sensitive-claims"
            && w.contains(&"body-token-cap".to_owned())),
        "{cov:?}"
    );
}

// ---- CSRF ---------------------------------------------------------------

const FORM: &str = "<form method=\"post\" action=\"/transfer?next=TESTMARKER-query-9\"><input name=\"to\"><input name=\"amount\"><button>Send</button></form>";

fn with_cookie(mut c: Case, line: &str) -> Case {
    c.response.push(("Set-Cookie", line.to_owned()));
    c
}

#[test]
fn a_page_level_token_anywhere_within_the_html_bound_is_a_defense() {
    let cookie = format!("sid={COOKIE}; Path=/; Secure; HttpOnly");
    let page = |before: usize, token: bool| {
        let metas = "<meta name=\"viewport\" content=\"x\">".repeat(before);
        let tok = if token {
            "<meta name=\"csrf-token\" content=\"t\">"
        } else {
            ""
        };
        with_cookie(html(&format!("{metas}{tok}{FORM}")), &cookie)
    };
    let csrf = |c: Case| {
        judge(c)
            .into_iter()
            .filter(|(id, _)| id.starts_with("csrf."))
            .count()
    };
    for before in [49, 50, 51, 200] {
        assert_eq!(csrf(page(before, true)), 0, "token after {before} metas");
    }
    // No token at all still reports.
    assert_eq!(csrf(page(200, false)), 1);
}

#[test]
fn a_page_of_more_metas_than_the_html_bound_is_coverage_never_a_finding() {
    let cookie = format!("sid={COOKIE}; Path=/; Secure; HttpOnly");
    let metas = "<meta name=\"a\">".repeat(10_001);
    let c = with_cookie(
        html(&format!("{metas}<meta name=\"csrf-token\">{FORM}")),
        &cookie,
    );
    let found = judge(c.clone())
        .into_iter()
        .filter(|(id, _)| id.starts_with("csrf."))
        .count();
    assert_eq!(found, 0);
    let cov: Vec<_> = coverage_of(c)
        .into_iter()
        .filter(|(id, _)| id.starts_with("csrf."))
        .collect();
    assert_eq!(cov.len(), 1, "{cov:?}");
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
    assert_eq!(ids(&judge(c.clone())), ["csrf.form-no-token"]);
    // th-3j441l: of several types a browser takes the last valid one.
    for (types, found) in [
        (&["text/plain, text/html"][..], 1),
        (&["text/plain", "text/html"], 1),
        (&["text/plain; note=\"a, text/html\""], 0),
    ] {
        let mut c = c.clone();
        c.response.retain(|(name, _)| *name != "Content-Type");
        for value in types {
            c.response.push(("Content-Type", (*value).to_owned()));
        }
        assert_eq!(judge(c).len(), found, "{types:?}");
    }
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
        "<form action=\"/search\"><input name=\"a\"></form>",
        "<form action=\"/x\" id=\"site-search\"><input name=\"a\"></form>",
        "<form action=\"/x\"><input name=\"q\"></form>",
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
fn a_search_skip_needs_structure_not_a_bare_word() {
    let cookie = "sid=1; Path=/; SameSite=None; Secure";
    let reports = |form: &str| ids(&judge(with_cookie(html(form), cookie))) == REPORTS;
    // A POST form is judged however it is named (bn-35az).
    assert!(reports(
        "<form method=\"post\" action=\"/settings\"><input name=\"s\"></form>"
    ));
    assert!(reports(
        "<form method=\"post\" action=\"/search\"><input name=\"a\"></form>"
    ));
    assert!(reports(
        "<form method=\"post\" action=\"/x\" id=\"site-search\"><input name=\"q\"></form>"
    ));
    // The word is a whole token of the last path segment, not a substring.
    assert!(reports(
        "<form method=\"post\" action=\"/admin/search-settings/save\"><input name=\"a\"></form>"
    ));
    assert!(reports(
        "<form method=\"post\" action=\"/research\"><input name=\"a\"></form>"
    ));
    // A GET search form with one search field stays quiet, so does one
    // named by a whole token of its last segment, id or name.
    for form in [
        "<form action=\"/find\"><input name=\"q\"></form>",
        "<form action=\"/find\"><input type=\"search\" name=\"s\"><input type=\"submit\"></form>",
        "<form action=\"/a/site-search.php\"><input name=\"a\"><input name=\"b\"></form>",
        "<form action=\"/a/search/\"><input name=\"a\"></form>",
        "<form action=\"/x\" name=\"search_form\"><input name=\"a\"></form>",
    ] {
        silent(&judge(with_cookie(html(form), cookie)));
    }
    // A GET form that changes a password is judged though a field is named
    // q, or its action says search: the skip needs a lone text field.
    let pw = "<input type=\"password\" name=\"p1\"><input type=\"password\" name=\"p2\">";
    assert!(reports(&format!(
        "<form action=\"/pw\"><input name=\"q\">{pw}</form>"
    )));
    // No word skip either (bn-35az): a GET form that sets a password is
    // judged whatever its action, id or name says.
    for form in [
        format!("<form action=\"/search\"><input name=\"q\">{pw}</form>"),
        format!("<form action=\"/a/site-search.php\"><input name=\"a\">{pw}</form>"),
        format!("<form action=\"/x\" id=\"search\"><input name=\"a\">{pw}</form>"),
    ] {
        assert!(reports(&form), "{form}");
    }
    // q beside another text field is no search form either way: judged by
    // the GET rule, which stays quiet for a form with no password pair.
    silent(&judge(with_cookie(
        html("<form action=\"/find\"><input name=\"q\"><input name=\"b\"></form>"),
        cookie,
    )));
}

#[test]
fn a_get_form_that_changes_a_password_is_a_hint_and_other_get_forms_are_not() {
    // DVWA's CSRF page (bn-g3fx, G12): a GET form with two password fields.
    let cookie = "PHPSESSID=abc; Path=/";
    let dvwa = "<form action=\"#\" method=\"GET\">New password:<br><input type=\"password\" name=\"password_new\"><br>Confirm new password:<br><input type=\"password\" name=\"password_conf\"><br><input type=\"submit\" value=\"Change\" name=\"Change\"></form>";
    let reports = judge(with_cookie(html(dvwa), cookie));
    assert_eq!(ids(&reports), ["csrf.form-no-token"]);
    let r = report(&reports, "csrf.form-no-token");
    assert_eq!(r["detail"]["get_forms"], 1);
    assert!(
        r["detail"]["problem"]
            .as_str()
            .is_some_and(|p| p.contains("GET form")),
        "{r}"
    );
    // The same form with a token, or with a SameSite cover, is quiet.
    let token = dvwa.replace(
        "</form>",
        "<input type=\"hidden\" name=\"user_token\" value=\"x\"></form>",
    );
    silent(&judge(with_cookie(html(&token), cookie)));
    // Strict covers a GET form; Lax does not (it rides on a cross-site GET).
    silent(&judge(with_cookie(
        html(dvwa),
        "PHPSESSID=abc; SameSite=Strict",
    )));
    assert_eq!(
        ids(&judge(with_cookie(
            html(dvwa),
            "PHPSESSID=abc; SameSite=Lax"
        ))),
        ["csrf.form-no-token"]
    );
    // One covered cookie does not mask an uncovered session cookie.
    let mut mixed = html(dvwa);
    mixed
        .response
        .push(("Set-Cookie", "PHPSESSID=abc; SameSite=Strict".to_owned()));
    mixed
        .response
        .push(("Set-Cookie", "auth_token=zzz; SameSite=Lax".to_owned()));
    assert_eq!(ids(&judge(mixed)), ["csrf.form-no-token"]);
    // The same for a POST form: Lax covers, but not beside an uncovered one.
    let mut mixed_post = html(FORM);
    mixed_post
        .response
        .push(("Set-Cookie", "sid=abc; SameSite=Lax".to_owned()));
    mixed_post
        .response
        .push(("Set-Cookie", "auth_token=zzz; SameSite=None".to_owned()));
    assert_eq!(ids(&judge(mixed_post)), ["csrf.form-no-token"]);
    // A GET login form (one password), a search and a plain filter are not.
    for form in [
        "<form method=\"get\" action=\"/login\"><input name=\"u\"><input type=\"password\" name=\"p\"></form>",
        "<form method=\"get\" action=\"/find\"><input name=\"name\"></form>",
        "<form action=\"/s\"><input name=\"a\"><input name=\"b\"></form>",
    ] {
        silent(&judge(with_cookie(html(form), cookie)));
    }
}

#[test]
fn samesite_cover_is_judged_per_cookie_identity_and_never_by_name_alone() {
    let dvwa = "<form action=\"#\" method=\"GET\"><input type=\"password\" name=\"password_new\"><input type=\"password\" name=\"password_conf\"></form>";
    let set = |c: &mut Case, line: &str| c.response.push(("Set-Cookie", line.to_owned()));
    let reports = |c: Case| ids(&judge(c)) == ["csrf.form-no-token"];
    // Cover that cannot be shown from what was seen is coverage, never a
    // finding (bn-g3fx): only a cookie provably in use and uncovered reports.
    let unproven = |c: Case| ids(&judge_b(c)) == UNPROVEN;
    // A Strict cookie of another path does not cover the real one (None, Path=/).
    let mut c = html(dvwa);
    set(&mut c, "sid=abc; Path=/; SameSite=None");
    set(&mut c, "sid=decoy; Path=/assets; SameSite=Strict");
    assert!(reports(c));
    // A decoy path cannot cover a real cookie the request sends.
    let mut c = html(FORM);
    set(&mut c, "sid=decoy; Path=/assets; SameSite=Strict");
    c.request.push(("Cookie", "sid=real".to_owned()));
    // Seen only through this response, so the sent cookie is unknown.
    assert!(unproven(c));
    // A host-only line and `Domain=<the host>` are one stored cookie (RFC
    // 6265 5.3 step 11): the later line replaces the earlier, so the Strict
    // one left covers and the None one left reports (bn-g3fx).
    let mut c = html(dvwa);
    set(&mut c, "sid=a; Path=/; SameSite=None");
    set(
        &mut c,
        "sid=b; Path=/; Domain=shop.example.com; SameSite=Strict",
    );
    silent(&judge(c));
    let mut c = html(dvwa);
    set(
        &mut c,
        "sid=b; Path=/; Domain=shop.example.com; SameSite=Strict",
    );
    set(&mut c, "sid=a; Path=/; SameSite=None");
    assert!(reports(c));
    // A deletion beside a sent cookie of that name covers nothing.
    let mut c = html(FORM);
    set(&mut c, "sid=; Max-Age=0; Path=/; SameSite=Strict");
    c.request.push(("Cookie", "sid=real".to_owned()));
    assert!(unproven(c));
    // A cookie for a domain the host is not under is rejected by the browser.
    let mut c = html(FORM);
    set(&mut c, "sid=abc; Domain=evil.example; SameSite=Strict");
    assert!(unproven(c));
    // A fresh exact replacement is the cookie the form submits: the request's
    // old value is not compared against it. Without cover it still reports.
    let mut c = html(FORM);
    set(&mut c, "sid=new; Path=/; SameSite=Strict");
    c.request.push(("Cookie", "sid=old".to_owned()));
    silent(&judge(c));
    let mut c = html(FORM);
    set(&mut c, "sid=new; Path=/; SameSite=None");
    c.request.push(("Cookie", "sid=old".to_owned()));
    assert!(reports(c));
    // One Strict identity still covers a GET form, and one Lax a POST form.
    let mut c = html(dvwa);
    set(&mut c, "sid=abc; Path=/; SameSite=Strict");
    silent(&judge(c));
    let mut c = html(FORM);
    set(&mut c, "sid=abc; Path=/; SameSite=Lax");
    silent(&judge(c));
}

#[test]
fn a_secure_cookie_from_an_http_response_is_never_a_cover() {
    // A browser ignores a Secure cookie received over plain http (RFC 6265bis
    // 5.7), so beside an https form it must not hide a vulnerable form: the
    // sent cookie stays one this check never saw set, which is coverage.
    let forms = [
        "<form method=\"post\" action=\"https://shop.example.com/transfer\"><input name=\"to\"><input name=\"amount\"></form>",
        "<form method=\"post\" action=\"//shop.example.com/transfer\"><input name=\"to\"><input name=\"amount\"></form>",
        FORM,
    ];
    for form in forms {
        for set in [
            "sid=decoy; Secure; Path=/; SameSite=Strict",
            "__Host-sid=decoy; Secure; Path=/; SameSite=Strict",
            "__Secure-sid=decoy; Secure; Path=/; SameSite=Strict",
        ] {
            let name = set.split('=').next().unwrap_or("sid");
            let mut c = html(form);
            c.http = true;
            c.response.push(("Set-Cookie", set.to_owned()));
            c.request.push(("Cookie", format!("{name}=real")));
            assert_eq!(ids(&judge_b(c)), UNPROVEN, "{form} {set}");
        }
    }
    // The same cookie over https still covers an https form.
    let mut c = html(forms[0]);
    c.response.push((
        "Set-Cookie",
        "sid=real; Secure; Path=/; SameSite=Strict".to_owned(),
    ));
    c.request.push(("Cookie", "sid=real".to_owned()));
    assert_eq!(judge(c).len(), 0);
}

/// A form page that sets each of `cookies` and sends `sent`.
fn form_with(cookies: &[String], sent: Option<&str>) -> Case {
    let mut c = html(FORM);
    for line in cookies {
        c.response.push(("Set-Cookie", line.clone()));
    }
    if let Some(sent) = sent {
        c.request.push(("Cookie", sent.to_owned()));
    }
    c
}

/// `n` covered decoys with distinct session-like names.
fn decoys(n: usize) -> Vec<String> {
    (1..=n)
        .map(|i| format!("sid{i}=v{i}; Path=/; SameSite=Strict"))
        .collect()
}

const COVERED: &str = "sid=real; Path=/; SameSite=Strict";
const UNCOVERED: &str = "sid=real; Path=/; SameSite=None";
const REPORTS: &[&str] = &["csrf.form-no-token"];

#[test]
fn more_set_cookie_fields_than_are_read_give_no_cover() {
    // 32 covered decoys (four names, each under eight paths that do not
    // reach the form), then the real, unprotected cookie as the 33rd: the
    // reader stops there, and nothing may be said about the one it dropped.
    let mut over: Vec<String> = (0..32)
        .map(|i| format!("sid{}=v{i}; Path=/p{i}; SameSite=Strict", 1 + i % 4))
        .collect();
    over.push(UNCOVERED.to_owned());
    let out = judge_seq_b(&[form_with(&over, Some("sid=real"))]);
    assert_eq!(ids(&out[0]), BOUND);
    // Within the caps, a decoy sent as set stays covered.
    let out = judge_seq_b(&[form_with(&decoys(16), Some("sid1=v1"))]);
    assert!(out[0].is_empty(), "{:?}", ids(&out[0]));
    // A hostile number of non-session fields is bounded too.
    let mut many: Vec<String> = (0..200).map(|i| format!("theme{i}=x")).collect();
    many.push(COVERED.to_owned());
    let out = judge_seq_b(&[form_with(&many, Some("sid=real"))]);
    // (More than 128 fields also gets the jwt check's own discovery result.)
    let csrf: Vec<&str> = ids(&out[0])
        .into_iter()
        .filter(|i| i.starts_with("csrf."))
        .collect();
    assert_eq!(csrf, BOUND);
}

#[test]
fn an_overflowing_response_forgets_what_the_host_remembered() {
    let mut over = decoys(32);
    over.push(UNCOVERED.to_owned());
    let out = judge_seq_b(&[
        form_with(&[COVERED.to_owned()], None),
        form_with(&over, Some("sid=real")),
        // A later form with the old cookie: the covered identity is gone.
        form_with(&[], Some("sid=real")),
    ]);
    assert_eq!(ids(&out[1]), BOUND);
    // Later the cookie is simply one this check never saw set: cover cannot
    // be shown, and nothing shows it uncovered either. Coverage.
    assert_eq!(ids(&out[2]), UNPROVEN);
}

#[test]
fn too_many_cookie_names_stop_the_host_being_covered() {
    let names: Vec<String> = (1..=16)
        .map(|i| format!("tok{i}=v; Path=/; SameSite=Strict"))
        .collect();
    let store = Arc::new(MemStore::default());
    let out = judge_seq_in_b(
        &[
            // A covered identity is remembered.
            form_with(&[COVERED.to_owned()], Some("sid=real")),
            // Sixteen more names: past the cap.
            form_with(&names, None),
            // The covered identity becomes uncovered: this response sets it,
            // so it is in the jar whatever the host's state.
            form_with(&[UNCOVERED.to_owned()], Some("sid=real")),
            // Later, with no Set-Cookie at all.
            form_with(&[], Some("sid=real")),
        ],
        &store,
    );
    assert!(out[0].is_empty(), "{:?}", ids(&out[0]));
    assert_eq!(ids(&out[2]), REPORTS);
    assert_eq!(ids(&out[3]), BOUND);
    // The value stays small: it is a marker, not the names.
    let size: usize = store
        .map
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .values()
        .map(|v| v.to_string().len())
        .sum();
    assert!(size < 200, "{size}");
}

#[test]
fn a_failed_state_write_is_no_cover_and_never_leaves_the_old_cover() {
    // One write succeeds (the covered identity), the next fails (it becomes
    // uncovered): the old cover must not survive, now or on a later form.
    let store = Arc::new(MemStore::default());
    store.sets_left.store(1, Ordering::SeqCst);
    let out = judge_seq_in_b(
        &[
            form_with(&[COVERED.to_owned()], Some("sid=real")),
            form_with(&[UNCOVERED.to_owned()], Some("sid=real")),
            form_with(&[], Some("sid=real")),
        ],
        &store,
    );
    assert!(out[0].is_empty(), "{:?}", ids(&out[0]));
    // The failing response itself sets the uncovered cookie: a finding.
    assert_eq!(ids(&out[1]), REPORTS);
    // Later the host's state is unknown: coverage, and never the old cover.
    assert_eq!(ids(&out[2]), UNPROVEN);
}

/// `n` identities of the name `sid`: the first covers the form (Path=/), the
/// others sit at paths that never reach it.
fn same_name_identities(n: usize) -> Vec<String> {
    let mut out = vec![COVERED.to_owned()];
    out.extend((1..n).map(|i| format!("sid=v{i}; Path=/p{i}; SameSite=Strict")));
    out
}

/// A second identity of `sid` that applies to the `/transfer` form beside the
/// `Path=/` one: another path. (`Domain=<the host>` is not one: a browser
/// stores it as the host-only cookie of that path, so it replaces it.)
const SCOPED_NONE: &str = "sid=new; Path=/transfer; SameSite=None";

#[test]
fn an_identity_that_cannot_be_tracked_gives_no_cover() {
    // 32 identities are tracked and the covered one still covers (the
    // boundary), the 33rd (an uncovered identity of another path that the browser
    // would send beside the old one) overflows the host.
    let out = judge_seq_b(&[
        form_with(&same_name_identities(32), None),
        form_with(&[], Some("sid=real")),
    ]);
    assert!(out[0].is_empty() && out[1].is_empty(), "{out:?}");
    let out = judge_seq_b(&[
        form_with(&same_name_identities(32), None),
        form_with(&[SCOPED_NONE.to_owned()], Some("sid=real")),
        // Later, with no Set-Cookie: the host stays off.
        form_with(&[], Some("sid=real")),
    ]);
    // The response that overflows the host sets the uncovered identity
    // itself: in the jar whatever the host's state, so a finding.
    assert_eq!(ids(&out[1]), REPORTS);
    assert_eq!(ids(&out[2]), BOUND);
    // 31 identities leave room for it: a tracked uncovered identity of the
    // same name and path scope reports too (two apply).
    let out = judge_seq_b(&[
        form_with(&same_name_identities(31), None),
        form_with(&[SCOPED_NONE.to_owned()], Some("sid=real")),
    ]);
    assert_eq!(ids(&out[1]), REPORTS);
}

#[test]
fn a_live_cookie_that_cannot_be_tracked_never_hides_behind_the_known_one() {
    // Its Expires does not parse, so it is not tracked, yet a browser may keep
    // it and send it beside the covered one: no cover, but not shown in use
    // either, so coverage.
    let out = judge_seq_b(&[
        form_with(&[COVERED.to_owned()], None),
        form_with(
            &["sid=new; Path=/; Expires=sometime; SameSite=None".to_owned()],
            Some("sid=real"),
        ),
    ]);
    assert_eq!(ids(&out[1]), UNPROVEN);
}

#[test]
fn a_sent_session_cookie_never_seen_set_is_not_covered_by_the_others() {
    // Its SameSite mode is unknown: never covered, never a finding (bn-g3fx),
    // so coverage.
    let out = judge_seq_b(&[
        form_with(&[COVERED.to_owned()], None),
        form_with(&[], Some("sid=real; auth=zzz")),
    ]);
    assert_eq!(ids(&out[1]), UNPROVEN);
    // Alone, a session cookie the check never saw set is not left unjudged
    // (it may have been set through another port, or before this check ran).
    let out = judge_seq_b(&[form_with(&[], Some("auth=zzz"))]);
    assert_eq!(ids(&out[0]), UNPROVEN);
}

/// `c` as flow number `n`.
fn flow_no(mut c: Case, n: u64) -> Case {
    c.flow = n;
    c
}

#[test]
fn an_older_flow_replayed_never_restores_cover_a_newer_one_removed() {
    // live newer None, replayed older Strict, then a live tokenless POST.
    let out = judge_seq_in(
        &[
            flow_no(form_with(&[UNCOVERED.to_owned()], None), 5),
            flow_no(form_with(&[COVERED.to_owned()], None), 2),
            flow_no(form_with(&[], Some("sid=real")), 6),
        ],
        &Arc::new(MemStore::default()),
    );
    assert_eq!(ids(&out[2]), REPORTS);
    // The rejected write is counted as coverage on the replayed flow.
    let raw = judge_seq_raw(
        &[
            flow_no(form_with(&[UNCOVERED.to_owned()], None), 5),
            flow_no(form_with(&[COVERED.to_owned()], None), 2),
        ],
        &Arc::new(MemStore::default()),
    );
    let stale = raw[1].iter().any(|(_, r)| {
        r.get("coverage")
            .and_then(Json::as_array)
            .is_some_and(|w| w.iter().any(|x| x == "stale-cookie-state"))
    });
    assert!(stale, "{:?}", raw[1]);
}

#[test]
fn an_old_deletion_replayed_after_a_newer_set_does_not_delete() {
    let gone = "sid=real; Path=/; Max-Age=0";
    let out = judge_seq_in(
        &[
            flow_no(form_with(&[COVERED.to_owned()], None), 5),
            flow_no(form_with(&[gone.to_owned()], None), 2),
            flow_no(form_with(&[], Some("sid=real")), 6),
        ],
        &Arc::new(MemStore::default()),
    );
    assert_eq!(ids(&out[2]), Vec::<&str>::new());
}

#[test]
fn a_newer_policy_for_the_same_value_replaces_the_older_one() {
    let out = judge_seq_in(
        &[
            flow_no(form_with(&[COVERED.to_owned()], None), 3),
            flow_no(form_with(&[UNCOVERED.to_owned()], None), 4),
            flow_no(form_with(&[], Some("sid=real")), 5),
        ],
        &Arc::new(MemStore::default()),
    );
    assert_eq!(ids(&out[2]), REPORTS);
}

#[test]
fn the_order_holds_across_a_restart_with_the_persisted_store() {
    let store = Arc::new(MemStore::default());
    judge_seq_in(
        &[flow_no(form_with(&[UNCOVERED.to_owned()], None), 5)],
        &store,
    );
    let out = judge_seq_in(
        &[
            flow_no(form_with(&[COVERED.to_owned()], None), 2),
            flow_no(form_with(&[], Some("sid=real")), 6),
        ],
        &store,
    );
    assert_eq!(ids(&out[1]), REPORTS);
}

#[test]
fn a_replayed_flow_below_the_high_water_mark_changes_nothing_even_for_an_unseen_identity() {
    // A live newer flow on an unrelated identity (hw 100), a replayed flow 2
    // that sets an unseen sid=real Strict, then live flow 101: tokenless POST.
    let out = judge_seq_in_b(
        &[
            flow_no(
                form_with(&["sess2=1; Path=/; SameSite=None".to_owned()], None),
                100,
            ),
            flow_no(form_with(&[COVERED.to_owned()], None), 2),
            flow_no(form_with(&[], Some("sid=real")), 101),
        ],
        &Arc::new(MemStore::default()),
    );
    // The replay restored nothing, so the sent cookie stays unseen: coverage.
    assert_eq!(ids(&out[2]), UNPROVEN);
}

#[test]
fn expiry_then_an_intermediate_replay_does_not_restore_cover() {
    let at = |mut c: Case, when: &'static str| {
        c.at = when;
        c
    };
    let out = judge_seq_in_b(
        &[
            flow_no(
                form_with(
                    &["sid=real; Path=/; SameSite=Strict; Max-Age=60".to_owned()],
                    None,
                ),
                10,
            ),
            // The expiry (a later time) prunes sid and advances hw to 50.
            at(
                flow_no(
                    form_with(&["x=1; Path=/; SameSite=None".to_owned()], None),
                    50,
                ),
                "2026-11-19T10:05:00Z",
            ),
            // An intermediate replay (flow 20) sets it again: rejected.
            flow_no(form_with(&[COVERED.to_owned()], None), 20),
            at(
                flow_no(form_with(&[], Some("sid=real")), 60),
                "2026-11-19T10:06:00Z",
            ),
        ],
        &Arc::new(MemStore::default()),
    );
    // Expired and not restored: the sent cookie is not covered (coverage).
    assert_eq!(ids(&out[3]), UNPROVEN);
}

#[test]
fn an_overflow_clear_then_a_replay_does_not_restore_cover() {
    let mut over: Vec<String> = (0..33)
        .map(|i| format!("pad{i}=v; Path=/p{i}; SameSite=Strict"))
        .collect();
    over.push(UNCOVERED.to_owned());
    let out = judge_seq_in(
        &[
            flow_no(form_with(&[COVERED.to_owned()], None), 5),
            flow_no(form_with(&over, None), 30),
            flow_no(form_with(&[COVERED.to_owned()], None), 10),
            flow_no(form_with(&[], Some("sid=real")), 40),
        ],
        &Arc::new(MemStore::default()),
    );
    assert_eq!(ids(&out[3]), REPORTS);
}

#[test]
fn the_high_water_mark_survives_a_restart() {
    let store = Arc::new(MemStore::default());
    judge_seq_in(
        &[flow_no(
            form_with(&["sess2=1; Path=/; SameSite=None".to_owned()], None),
            100,
        )],
        &store,
    );
    let out = judge_seq_in_b(
        &[
            flow_no(form_with(&[COVERED.to_owned()], None), 2),
            flow_no(form_with(&[], Some("sid=real")), 101),
        ],
        &store,
    );
    assert_eq!(ids(&out[1]), UNPROVEN);
}

#[test]
fn a_replayed_form_below_the_high_water_mark_is_coverage_never_a_finding_or_a_pass() {
    let raw = judge_seq_raw(
        &[
            flow_no(
                form_with(&["sess2=1; Path=/; SameSite=None".to_owned()], None),
                100,
            ),
            flow_no(form_with(&[], Some("sid=real")), 2),
        ],
        &Arc::new(MemStore::default()),
    );
    let mine: Vec<_> = raw[1].iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(mine, ["csrf.form-no-token"]);
    let coverage = &raw[1][0].1["coverage"];
    assert!(
        coverage
            .as_array()
            .is_some_and(|w| w.iter().any(|x| x == "stale-cookie-state")),
        "{:?}",
        raw[1]
    );
    assert!(raw[1][0].1.get("detail").is_none(), "{:?}", raw[1]);
}

#[test]
fn responses_that_crossed_in_flight_never_apply_in_id_order() {
    // Flow 5 (arrived last) set None; flow 6 (higher id, arrived earlier)
    // set Strict. The browser's cookie is None: the form is open. The crossed
    // flow is rejected as unordered, not applied after flow 5.
    let at = |mut c: Case, when: &'static str| {
        c.at = when;
        c
    };
    let out = judge_seq_in(
        &[
            at(
                flow_no(form_with(&[UNCOVERED.to_owned()], None), 5),
                "2026-11-19T10:00:01.500Z",
            ),
            at(
                flow_no(form_with(&[COVERED.to_owned()], None), 6),
                "2026-11-19T10:00:01.100Z",
            ),
            at(
                flow_no(form_with(&[], Some("sid=real")), 7),
                "2026-11-19T10:00:02.000Z",
            ),
        ],
        &Arc::new(MemStore::default()),
    );
    assert_eq!(ids(&out[2]), REPORTS);
}

/// `c` whose response started at `start` and whose head completed at `done`
/// (`""`: no completion time).
fn timed(mut c: Case, start: &'static str, done: &'static str) -> Case {
    c.at = start;
    c.done = Some(done);
    c
}

#[test]
fn cookies_are_ordered_by_when_the_response_head_completed_never_its_first_byte() {
    // bn-g3fx round review: flow 5 started first but its head completed last
    // (None); flow 6 started later, completed first (Strict). A browser
    // applied Strict, then None: the live cookie is None, the form is open.
    // Ordered by first byte, Strict would be kept and the finding lost.
    let out = judge_seq_in(
        &[
            timed(
                flow_no(form_with(&[UNCOVERED.to_owned()], None), 5),
                "2026-11-19T10:00:01.000Z",
                "2026-11-19T10:00:01.900Z",
            ),
            timed(
                flow_no(form_with(&[COVERED.to_owned()], None), 6),
                "2026-11-19T10:00:01.200Z",
                "2026-11-19T10:00:01.300Z",
            ),
            timed(
                flow_no(form_with(&[], Some("sid=real")), 7),
                "2026-11-19T10:00:02.000Z",
                "2026-11-19T10:00:02.100Z",
            ),
        ],
        &Arc::new(MemStore::default()),
    );
    assert_eq!(ids(&out[2]), REPORTS);
}

#[test]
fn a_cookie_life_starts_when_the_response_head_completed() {
    // A slow head: it started at 10:00:00 and completed at 10:00:10 with
    // Max-Age=5, so the browser keeps the cookie until 10:00:15. A form at
    // 10:00:12 sending it is open (None). Counted from the first byte the
    // cookie would be gone at 10:00:05 and the finding lost.
    let out = judge_seq_in(
        &[
            timed(
                flow_no(
                    form_with(
                        &["sid=real; Path=/; SameSite=None; Max-Age=5".to_owned()],
                        None,
                    ),
                    5,
                ),
                "2026-11-19T10:00:00Z",
                "2026-11-19T10:00:10Z",
            ),
            timed(
                flow_no(form_with(&[], Some("sid=real")), 6),
                "2026-11-19T10:00:11.900Z",
                "2026-11-19T10:00:12Z",
            ),
        ],
        &Arc::new(MemStore::default()),
    );
    assert_eq!(ids(&out[1]), REPORTS);
}

#[test]
fn head_completion_stamps_compare_as_instants_whatever_their_offset() {
    // Flow 5 (None) completed at 11:00:01+02:00 = 09:00:01Z; flow 6
    // (Strict) at 10:00:00Z, an hour later: Strict was applied last, so the
    // form is covered. Read without the offset, flow 5 would look later and
    // flow 6 unordered, keeping None (a false finding); the other way round
    // a stale Strict would hide a live None.
    let out = judge_seq_in(
        &[
            timed(
                flow_no(form_with(&[UNCOVERED.to_owned()], None), 5),
                "2026-11-19T11:00:00+02:00",
                "2026-11-19T11:00:01+02:00",
            ),
            timed(
                flow_no(form_with(&[COVERED.to_owned()], None), 6),
                "2026-11-19T09:59:59Z",
                "2026-11-19T10:00:00Z",
            ),
            // After both, however the stamps are read, so the form itself is
            // in order either way.
            timed(
                flow_no(form_with(&[], Some("sid=real")), 7),
                "2026-11-19T11:59:59Z",
                "2026-11-19T12:00:00Z",
            ),
        ],
        &Arc::new(MemStore::default()),
    );
    assert!(out[2].is_empty(), "{:?}", ids(&out[2]));
}

#[test]
fn an_equal_or_missing_head_completion_time_is_unordered() {
    // Two heads completed at the same instant: which cookie a browser
    // applied last is unknowable, so the later id never overrides (None
    // stays, and the form reports). A head with no completion time cannot be
    // placed at all: the same.
    for second in ["2026-11-19T10:00:01.500Z", ""] {
        let out = judge_seq_in(
            &[
                timed(
                    flow_no(form_with(&[UNCOVERED.to_owned()], None), 5),
                    "2026-11-19T10:00:01.000Z",
                    "2026-11-19T10:00:01.500Z",
                ),
                timed(
                    flow_no(form_with(&[COVERED.to_owned()], None), 6),
                    "2026-11-19T10:00:01.100Z",
                    second,
                ),
                timed(
                    flow_no(form_with(&[], Some("sid=real")), 7),
                    "2026-11-19T10:00:02.000Z",
                    "2026-11-19T10:00:02.100Z",
                ),
            ],
            &Arc::new(MemStore::default()),
        );
        assert_eq!(ids(&out[2]), REPORTS, "second head {second:?}");
    }
}

/// A form page of flow `n`, whose head was complete `n` seconds after ten.
fn page_at(n: u64, cookies: &[&str], sent: Option<&str>) -> Case {
    const DONE: [&str; 10] = [
        "2026-11-19T10:00:00.250Z",
        "2026-11-19T10:00:01.250Z",
        "2026-11-19T10:00:02.250Z",
        "2026-11-19T10:00:03.250Z",
        "2026-11-19T10:00:04.250Z",
        "2026-11-19T10:00:05.123456Z",
        "2026-11-19T10:00:06.250Z",
        "2026-11-19T10:00:07.250Z",
        "2026-11-19T10:00:08.250Z",
        "2026-11-19T10:00:09.250Z",
    ];
    let lines: Vec<String> = cookies.iter().map(|&c| c.to_owned()).collect();
    let done = DONE[usize::try_from(n).expect("small")];
    timed(flow_no(form_with(&lines, sent), n), done, done)
}

#[test]
fn a_page_judged_again_when_its_body_ended_is_judged_the_same() {
    // bn-3k31k: the runner calls the check on a page once its head is in and
    // again when its body ended. The newest change to the host's cookies is
    // then this page's own, by id and by time: that is no crossed response.
    for (cookie, expected) in [(UNCOVERED, REPORTS), (COVERED, &[][..])] {
        let store = Arc::new(MemStore::default());
        let page = || page_at(5, &[cookie], Some("sid=real"));
        assert_eq!(ids(&judge_seq_raw(&[page()], &store)[0]), expected);
        // The store writes its values as text.
        for value in store.map.lock().expect("map").values_mut() {
            *value = serde_json::from_str(&value.to_string()).expect("a round trip");
        }
        // Neither coverage nor another verdict.
        let again = judge_seq_raw(&[page(), page()], &store);
        assert_eq!(
            (ids(&again[0]), ids(&again[1])),
            (expected.to_vec(), expected.to_vec())
        );
    }
    // The same time alone is not the same flow: which came last is unknown.
    let store = Arc::new(MemStore::default());
    let mut other = page_at(5, &[UNCOVERED], Some("sid=real"));
    judge_seq_raw(&[page_at(5, &[COVERED], None)], &store);
    other.flow = 6;
    assert_eq!(ids(&judge_seq_in_b(&[other], &store)[0]), UNPROVEN);
}

#[test]
fn a_page_judged_late_counts_only_later_changes_to_its_own_cookies() {
    // bn-3k31k: page 5 sends the cookie page 3 set, its body takes long, and
    // page 9 changes the host's cookies before page 5 is judged.
    let late = |later: &[&str], first: &str| {
        judge_seq_raw(
            &[
                page_at(3, &[first], None),
                page_at(9, later, None),
                page_at(5, &[], Some("sid=real")),
                // Judging it changed nothing: a second time is the same.
                page_at(5, &[], Some("sid=real")),
            ],
            &Arc::new(MemStore::default()),
        )
    };
    let other = "sess2=1; Path=/; SameSite=None";
    for n in [2, 3] {
        // Another cookie's change says nothing about this page's own.
        assert_eq!(ids(&late(&[other], UNCOVERED)[n]), REPORTS);
    }
    // Unsure is coverage, never a finding: page 9 set the page's own cookie
    // again, deleted it, or set more than are read.
    let many: Vec<String> = (0..33)
        .map(|i| format!("session{i}=v; Path=/p{i}"))
        .collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    for later in [
        &[UNCOVERED][..],
        &["sid=; Max-Age=0; Path=/"],
        &["sid=other; Path=/elsewhere; SameSite=None"],
        &many,
    ] {
        let out = late(later, UNCOVERED);
        assert!(
            out[2][0].1.get("coverage").is_some(),
            "{later:?}: {:?}",
            out[2]
        );
        assert!(
            out[2][0].1.get("detail").is_none(),
            "{later:?}: {:?}",
            out[2]
        );
        assert!(
            out[2][0].1["coverage"]
                .as_array()
                .is_some_and(|w| w.iter().any(|x| x == "stale-cookie-state")),
            "{later:?}: {:?}",
            out[2]
        );
    }
    // A cookie whose life ended before page 9 is dropped with page 9's
    // stamp: what it was at page 5 is no longer known.
    let short = "sid=real; Path=/; SameSite=None; Max-Age=4";
    let out = late(&[other], short);
    assert!(out[2][0].1.get("coverage").is_some(), "{:?}", out[2]);
}

#[test]
fn an_uncovered_cookie_read_before_the_set_cookie_cap_is_never_a_finding() {
    // An uncovered sid in the part that was read, then a covering
    // replacement (or a deletion) past the cap: a browser's final cookie is
    // covered or gone. The read prefix proves nothing: a bound, coverage.
    for last in [COVERED, "sid=; Max-Age=0; Path=/"] {
        let mut lines = vec![UNCOVERED.to_owned()];
        lines.extend((1..=31).map(|i| format!("sid{i}=v{i}; Path=/p{i}; SameSite=Strict")));
        lines.push(last.to_owned());
        let out = judge_seq_b(&[form_with(&lines, Some("sid=real"))]);
        assert_eq!(ids(&out[0]), BOUND, "{last}");
    }
}

#[test]
fn a_tokenless_form_on_a_site_with_no_session_cookie_is_not_judged() {
    // No cookie sent, set or remembered: nothing rides along with a forged
    // request. The form posts to a child path, which is no cover question.
    let out = judge_seq_raw(
        &[page_posting_to("/index", "/search/run", &[], None)],
        &Arc::new(MemStore::default()),
    );
    assert_eq!(out[0].len(), 0, "{:?}", out[0]);
}

#[test]
fn a_damaged_state_is_unknown_not_empty() {
    let store = Arc::new(MemStore::default());
    let key = "passive-csrf/csrf-samesite-v13:951623a26f8b3388802aa74907be0916ccafb0be58696a01d4c8d7b9876ea44e".to_owned();
    store
        .map
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(key, serde_json::json!("junk"));
    // Unknown is not empty: the Strict cookie this response sets is never
    // taken as the whole jar, so no pass. Nothing shows an uncovered cookie
    // in use either, so no finding: coverage (bn-g3fx).
    let out = judge_seq_in_b(
        &[form_with(&[COVERED.to_owned()], Some("sid=real"))],
        &store,
    );
    assert_eq!(ids(&out[0]), UNPROVEN);
    // An uncovered cookie this response sets is a finding whatever the
    // host's state.
    let out = judge_seq_in_b(
        &[form_with(&[UNCOVERED.to_owned()], Some("sid=real"))],
        &store,
    );
    assert_eq!(ids(&out[0]), REPORTS);
}

/// A page at `target` with a tokenless POST form to `action`, setting
/// `cookies` and sent `sent`.
fn page_posting_to(target: &str, action: &str, cookies: &[&str], sent: Option<&str>) -> Case {
    let body = format!(
        "<form method=\"post\" action=\"{action}\"><input name=\"to\"><input name=\"amount\"></form>"
    );
    let mut c = html(&body);
    c.target = target.to_owned();
    for line in cookies {
        c.response.push(("Set-Cookie", (*line).to_owned()));
    }
    if let Some(sent) = sent {
        c.request.push(("Cookie", sent.to_owned()));
    }
    c
}

#[test]
fn cover_is_considered_only_for_an_action_the_page_request_proves() {
    let strict = "sid=real; Path=/; SameSite=Strict";
    let covers = |target: &str, action: &str, sent: Option<&str>| {
        judge(page_posting_to(target, action, &[strict], sent)).is_empty()
    };
    // Posting to itself, or to an ancestor directory of the page, with the
    // request's cookie proven: covered.
    assert!(covers("/pay", "/pay", Some("sid=real")));
    assert!(covers("/pay", "", Some("sid=real")));
    assert!(covers("/pay/confirm", "/pay", Some("sid=real")));
    assert!(covers("/pay/confirm", "/pay/", Some("sid=real")));
    assert!(covers("/pay/confirm", "/", Some("sid=real")));
    assert!(covers("/pay/confirm", "../pay", Some("sid=real")));
    assert!(covers(
        "/pay",
        "https://shop.example.com/pay",
        Some("sid=real")
    ));
    assert!(covers(
        "/pay",
        "//shop.example.com/pay?x=1#f",
        Some("sid=real")
    ));
    // The reviewer's repro: a decoy set on /form, the form posts to /pay, where
    // an action-scoped cookie the page request never carried would ride along.
    for action in [
        "/pay",
        "pay",
        "/pay/confirm",
        "/form/x",
        "/formal",
        "../pay",
    ] {
        // No pass, and no finding either: nothing shows an uncovered cookie
        // in use (bn-g3fx). Coverage.
        let r = judge_b(page_posting_to("/form", action, &[strict], None));
        assert_eq!(ids(&r), UNPROVEN, "{action}");
        // An uncovered cookie this response sets for the action's path is in
        // use there: a finding, whatever else may ride along.
        let none = "sid=real; Path=/; SameSite=None";
        let r = judge(page_posting_to("/form", action, &[none], None));
        assert_eq!(ids(&r), REPORTS, "{action}");
    }
    // A child path of the page is not an ancestor.
    assert_eq!(
        ids(&judge_b(page_posting_to(
            "/pay",
            "/pay/confirm",
            &[strict],
            Some("sid=real")
        ))),
        UNPROVEN
    );
    // Another port or scheme is another origin.
    for action in [
        "https://shop.example.com:8443/pay",
        "http://shop.example.com/pay",
    ] {
        let r = judge_b(page_posting_to("/pay", action, &[strict], Some("sid=real")));
        assert_eq!(ids(&r), UNPROVEN, "{action}");
    }
}

#[test]
fn cookie_names_are_case_sensitive_so_sid_and_upper_sid_are_two_cookies() {
    let none = "sid=real; Secure; Path=/; SameSite=None";
    let strict = "SID=decoy; Secure; Path=/; SameSite=Strict";
    let run = |cookies: &[&str]| {
        ids(&judge(page_posting_to(
            "/transfer",
            "/transfer",
            cookies,
            None,
        )))
        .join(",")
    };
    // Both orders: the uncovered `sid` is not replaced by the Strict `SID`.
    assert_eq!(run(&[none, strict]), "csrf.form-no-token");
    assert_eq!(run(&[strict, none]), "csrf.form-no-token");
    // Remembered across pages too: the Strict one set earlier, the uncovered
    // one later, a form that sends `sid=real`.
    let out = judge_seq(&[
        page_posting_to("/transfer", "/transfer", &[strict], None),
        page_posting_to(
            "/transfer",
            "/transfer",
            &[none],
            Some("sid=real; SID=decoy"),
        ),
    ]);
    assert_eq!(ids(&out[1]), REPORTS);
    // The same case twice is one cookie: the later Set-Cookie replaces the
    // earlier one, as in a browser.
    let strict_lower = "sid=real; Secure; Path=/; SameSite=Strict";
    assert_eq!(run(&[none, strict_lower]), "");
    assert_eq!(run(&[strict_lower, none]), "csrf.form-no-token");
}

#[test]
fn a_cookie_header_with_unread_pairs_never_gives_cover() {
    // `auth` is known and Strict; the neutral pairs come first. At the cap
    // (64 pairs) the header is read whole; one more pair is unread.
    let strict = "auth=real; Path=/; SameSite=Strict";
    let header = |neutral: usize| {
        let mut pairs: Vec<String> = (0..neutral).map(|i| format!("n{i}=1")).collect();
        pairs.push("auth=real".to_owned());
        pairs.join("; ")
    };
    let run = |neutral: usize| {
        let out = judge_seq_b(&[
            form_with(&[strict.to_owned()], None),
            form_with(&[], Some(&header(neutral))),
        ]);
        ids(&out[1]).join(",")
    };
    // 63 neutral + auth = 64 pairs: judged normally, covered.
    assert_eq!(run(63), "");
    // 64 neutral + auth = 65 pairs: the last one is unread: no cover.
    assert_eq!(run(64), "csrf.bound");
    assert_eq!(run(200), "csrf.bound");
    // The reviewer's repro: a fresh Strict `sid` in the response, and an
    // `auth` cookie never seen set that sits after 64 neutral pairs.
    let out = judge_seq_b(&[form_with(
        &["sid=decoy; Path=/; SameSite=Strict".to_owned()],
        Some(&header(64)),
    )]);
    assert_eq!(ids(&out[0]), BOUND);
    // The same pairs split over several Cookie fields count together.
    let mut c = form_with(&[strict.to_owned()], None);
    for _ in 0..3 {
        let pairs: Vec<String> = (0..25).map(|i| format!("m{i}=1")).collect();
        c.request.push(("Cookie", pairs.join("; ")));
    }
    c.request.push(("Cookie", "auth=real".to_owned()));
    let out = judge_seq_b(&[form_with(&[strict.to_owned()], None), c]);
    assert_eq!(ids(&out[1]), BOUND);
    // A POST form with a Lax cookie is covered at the cap and not past it.
    let lax = "auth=real; Path=/; SameSite=Lax";
    let post = |neutral: usize| {
        let out = judge_seq_b(&[
            form_with(&[lax.to_owned()], None),
            form_with(&[], Some(&header(neutral))),
        ]);
        ids(&out[1]).join(",")
    };
    assert_eq!(post(63), "");
    assert_eq!(post(64), "csrf.bound");
}

#[test]
fn two_long_hosts_with_one_prefix_never_share_a_jar() {
    // Teapot takes hosts up to 255 bytes; both share their first 240.
    let prefix = "a".repeat(240);
    let host_a: &'static str = Box::leak(format!("{prefix}.example").into_boxed_str());
    let host_b: &'static str = Box::leak(format!("{prefix}.exampl2").into_boxed_str());
    let on = |host: &'static str, cookies: &[&str], sent: Option<&str>| {
        let mut c = page_posting_to("/transfer", "/transfer", cookies, sent);
        c.host = host;
        c
    };
    let strict = "sid=real; Path=/; SameSite=Strict";
    // The same host: the remembered Strict cookie covers the form.
    let out = judge_seq(&[
        on(host_a, &[strict], None),
        on(host_a, &[], Some("sid=real")),
    ]);
    assert_eq!(out[1].len(), 0);
    // The other host never saw that cookie set: no cover there (coverage).
    let out = judge_seq_b(&[
        on(host_a, &[strict], None),
        on(host_b, &[], Some("sid=real")),
    ]);
    assert_eq!(ids(&out[1]), UNPROVEN);
}

#[test]
fn the_cookie_jar_is_per_host_never_per_port() {
    let none = "sid=real; Secure; Path=/; SameSite=None";
    let strict = "sid=real; Secure; Path=/; SameSite=Strict";
    let on = |port: u16, cookies: &[&str], sent: Option<&str>| {
        let mut c = page_posting_to("/transfer", "/transfer", cookies, sent);
        c.port = Some(port);
        c
    };
    // An uncovered cookie set through :8443 is sent to the form on :443.
    let out = judge_seq(&[on(8443, &[none], None), on(443, &[], Some("sid=real"))]);
    assert_eq!(ids(&out[1]), REPORTS);
    // The Strict control stays silent across ports.
    let out = judge_seq(&[on(8443, &[strict], None), on(443, &[], Some("sid=real"))]);
    assert_eq!(out[1].len(), 0);
    // Replacement: a Strict identity set on :443 is replaced through :8443.
    let out = judge_seq(&[
        on(443, &[strict], None),
        on(8443, &[none], None),
        on(443, &[], Some("sid=real")),
    ]);
    assert_eq!(ids(&out[2]), REPORTS);
    // Deletion: a Strict identity deleted through :8443 no longer covers.
    let out = judge_seq_b(&[
        on(443, &[strict], None),
        on(8443, &["sid=; Secure; Max-Age=0; Path=/"], None),
        on(443, &[], Some("sid=real")),
    ]);
    assert_eq!(ids(&out[2]), UNPROVEN);
}

#[test]
fn forms_beyond_the_read_limit_or_the_form_cap_are_coverage_never_a_finding() {
    let csrf_cov = |c: Case| -> Vec<Vec<String>> {
        coverage_of(c)
            .into_iter()
            .filter(|(id, _)| id.starts_with("csrf."))
            .map(|(_, w)| w)
            .collect()
    };
    let csrf = |c: Case| -> Vec<(String, Json)> {
        judge(c)
            .into_iter()
            .filter(|(id, _)| id.starts_with("csrf."))
            .collect()
    };
    // A tokenless form after the 512 KiB cut: not seen, so not reported.
    let filler = "<p>x</p>".repeat(70_000);
    assert!(filler.len() > 524_288);
    let page = html(&format!("{filler}{FORM}"));
    assert_eq!(csrf(page.clone()).len(), 0);
    assert!(csrf_cov(page)[0].contains(&"read-cut".to_owned()));
    // More forms than are examined, the first ones all protected.
    let protected = "<form method=\"post\" action=\"/transfer\"><input name=\"csrf_token\" type=\"hidden\" value=\"t\"><input name=\"a\"></form>";
    let many = html(&format!("{}{FORM}", protected.repeat(25)));
    assert_eq!(csrf_cov(many.clone()).len(), 1);
    // The 21st form is past the cap: if it is reported at all it is a real
    // observed form, and the cap is said as coverage beside it.
    let _ = csrf(many);
    // A form that opens just before the cut with its fields after it is
    // judged from an empty shell: coverage says so.
    let open = "<form method=\"post\" action=\"/transfer\">";
    let pad = "<p>x</p>".repeat((524_288 - open.len()) / 8);
    let spanning = format!(
        "{pad}{}{open}<input name=\"to\"><input name=\"amount\"></form>",
        " ".repeat(524_288 - open.len() - pad.len())
    );
    assert!(spanning.find("<form").unwrap_or(0) + open.len() <= 524_288);
    assert_eq!(csrf_cov(html(&spanning)).len(), 1);
    assert!(
        csrf(html(&spanning)).is_empty(),
        "a form cut open is never judged"
    );
    // A page past the cut with no form at all: coverage, never a finding.
    let page = html(&"<p>x</p>".repeat(70_000));
    assert_eq!(csrf(page.clone()).len(), 0);
    assert_eq!(csrf_cov(page).len(), 1);
    // A small page with only protected forms stays silent, with no coverage.
    assert_eq!(csrf(html(protected)).len(), 0);
    assert_eq!(csrf_cov(html(protected)).len(), 0);
}

/// A form with `neutral` plain inputs, then `tail` (more inputs).
fn crowded_form(method: &str, neutral: usize, tail: &str) -> String {
    let mut f = format!("<form method=\"{method}\" action=\"/transfer\">");
    for i in 0..neutral {
        let _ = write!(f, "<input name=\"n{i}\">");
    }
    f.push_str(tail);
    f.push_str("</form>");
    f
}

const TWO_PASSWORDS: &str =
    "<input type=\"password\" name=\"p1\"><input type=\"password\" name=\"p2\">";

fn report_text(body: &str) -> String {
    format!(
        "{:?}",
        judge(with_cookie(html(body), "PHPSESSID=abc; Path=/"))
    )
}

#[test]
fn a_form_is_never_judged_from_a_partial_field_set() {
    // Control: inside the cap the GET password change is a finding, whole.
    let whole = report_text(&crowded_form("get", 198, TWO_PASSWORDS));
    assert!(whole.contains("csrf.form-no-token"), "{whole}");
    assert!(whole.contains("get_forms\": Number(1)"), "{whole}");
    assert!(!whole.contains("incomplete"), "{whole}");
    // 200 neutral fields, then two passwords: past the cap the form is never
    // classified (not skipped as harmless) and never a finding: coverage.
    // The same for the passwords split on both sides of the cap, and for a
    // form the parser itself cut (1,000 fields).
    let csrf_cov = |body: &str| -> Vec<Vec<String>> {
        coverage_of(with_cookie(html(body), "PHPSESSID=abc; Path=/"))
            .into_iter()
            .filter(|(id, _)| id.starts_with("csrf."))
            .map(|(_, w)| w)
            .collect()
    };
    for (neutral, tail) in [
        (200, TWO_PASSWORDS),
        (
            199,
            "<input type=\"password\" name=\"p1\"><input type=\"password\" name=\"p2\">",
        ),
        (1005, TWO_PASSWORDS),
    ] {
        let page = crowded_form("get", neutral, tail);
        let text = report_text(&page);
        assert!(!text.contains("csrf."), "{neutral}: {text}");
        assert!(!csrf_cov(&page).is_empty(), "{neutral}");
    }
    // A token field past the cap proves nothing: the form is neither
    // reported nor taken as protected; the gap is coverage.
    let late_token = "<input type=\"hidden\" name=\"csrf_token\" value=\"t\">";
    let page = crowded_form("post", 250, late_token);
    assert!(!report_text(&page).contains("csrf."));
    assert_ne!(csrf_cov(&page).len(), 0);
    // A POST form whose fields fit the cap and carry a token stays clean.
    assert_eq!(judge(html(&crowded_form("post", 100, late_token))).len(), 0);
}

#[test]
fn a_sent_cookie_is_matched_by_value_and_must_be_the_only_pair_of_its_name() {
    let run = |sent: &str, set: &str| {
        let mut c = html(FORM);
        c.response.push(("Set-Cookie", set.to_owned()));
        c.request.push(("Cookie", sent.to_owned()));
        ids(&judge_b(c)).join(",")
    };
    let set = "sid=real; Path=/; SameSite=Strict";
    assert_eq!(run("sid=real", set), "");
    // The response replaces the single sent pair of that name; the name twice
    // is not provably one cookie.
    assert_eq!(run("sid=other", set), "");
    for sent in ["sid=real; sid=other", "sid=other; sid=real"] {
        assert_eq!(run(sent, set), "csrf.unproven", "{sent}");
    }
}

#[test]
fn only_a_provable_host_only_cookie_gives_samesite_cover() {
    // Fail closed (bn-g3fx): a cookie that cannot be shown to be accepted and
    // live covers nothing, so the form beside a sent `sid=real` is never a
    // pass. The sent cookie is not shown uncovered either: coverage.
    let form_http = "<form method=\"post\" action=\"http://shop.example.com/transfer\"><input name=\"to\"><input name=\"amount\"></form>";
    let report_with = |body: &str, set: &str| {
        let mut c = html(body);
        c.response.push(("Set-Cookie", set.to_owned()));
        c.request.push(("Cookie", "sid=real".to_owned()));
        ids(&judge_b(c)) == UNPROVEN
    };
    let covers = |body: &str, set: &str| {
        let mut c = html(body);
        c.response.push(("Set-Cookie", set.to_owned()));
        c.request.push(("Cookie", "sid=real".to_owned()));
        judge(c).is_empty()
    };
    for decoy in [
        // A public suffix (and any other parent domain) is not trusted.
        "sid=decoy; Domain=com; Path=/; SameSite=Strict",
        "sid=decoy; Domain=example.com; Path=/; SameSite=Strict",
        // Expired one day before the flow (2026-11-19), RFC 6265 dates.
        "sid=decoy; Expires=Wed, 18 Nov 2026 10:00:00 GMT; Path=/; SameSite=Strict",
        "sid=decoy; Expires=Wed, 18-Nov-26 10:00:00 GMT; Path=/; SameSite=Strict",
        // An Expires that does not parse, or two that may conflict.
        "sid=decoy; Expires=tomorrow-ish; Path=/; SameSite=Strict",
        "sid=decoy; Expires=Fri, 20 Nov 2026 10:00:00 GMT; Expires=Wed, 18 Nov 2026 10:00:00 GMT; SameSite=Strict",
        // Max-Age wins over Expires and ends it.
        "sid=decoy; Max-Age=0; Expires=Fri, 20 Nov 2026 10:00:00 GMT; SameSite=Strict",
        // Prefix rules broken.
        "sid=decoy; Domain=shop.example.com; SameSite=Strict; Secure; Path=/; Max-Age=10; Domain=x.com",
    ] {
        assert!(report_with(FORM, decoy), "{decoy}");
    }
    // Secure over an http form covers nothing; over https it does.
    assert!(report_with(
        form_http,
        "sid=decoy; Secure; Path=/; SameSite=Strict"
    ));
    assert!(covers(FORM, "sid=real; Secure; Path=/; SameSite=Strict"));
    // A __Secure- cookie without Secure and a broken __Host- cookie.
    for decoy in [
        "__Secure-sid=x; Path=/; SameSite=Strict",
        "__Host-sid=x; Secure; Path=/app; SameSite=Strict",
    ] {
        let mut c = html(FORM);
        c.response.push(("Set-Cookie", decoy.to_owned()));
        c.request.push((
            "Cookie",
            format!("{}=real", decoy.split('=').next().unwrap_or("")),
        ));
        assert_eq!(ids(&judge_b(c)), UNPROVEN, "{decoy}");
    }
    // The provable cases still cover.
    for ok in [
        "sid=real; Path=/; SameSite=Strict",
        "sid=real; Domain=shop.example.com; Path=/; SameSite=Strict",
        "sid=real; Domain=.SHOP.example.com; Path=/; SameSite=Strict",
        "sid=real; Max-Age=3600; Path=/; SameSite=Strict",
        "sid=real; Expires=Fri, 20 Nov 2026 10:00:00 GMT; Path=/; SameSite=Strict",
    ] {
        assert!(covers(FORM, ok), "{ok}");
    }
}

#[test]
fn a_rejected_domain_cookie_is_never_a_cover_for_a_sent_cookie() {
    // The decoy's Domain is another site's: the browser stores nothing, so
    // the real sid the request sends is not covered (bn-g3fx), and not shown
    // uncovered either: coverage. That nothing
    // is remembered across flows is covered by the code path (the store is
    // not available to these unit tests).
    let mut c = html(FORM);
    c.response.push((
        "Set-Cookie",
        "sid=decoy; Domain=evil.example; Path=/; SameSite=Strict".to_owned(),
    ));
    c.request.push(("Cookie", "sid=real".to_owned()));
    assert_eq!(ids(&judge_b(c)), UNPROVEN);
}

#[test]
fn without_a_cookie_session_there_is_nothing_to_forge() {
    // No Cookie sent, no cookie set.
    silent(&judge(html(FORM)));
    // A cookie that is not a session (a theme) or that is being deleted.
    silent(&judge(with_cookie(html(FORM), "theme=dark; Path=/")));
    silent(&judge(with_cookie(html(FORM), "sid=; Max-Age=0; Path=/")));
    // A session cookie the check has never seen set is never covered, and
    // never a finding: coverage.
    let mut c = html(FORM);
    c.request.push(("Cookie", format!("sid={COOKIE}")));
    assert_eq!(ids(&judge_b(c)), UNPROVEN);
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
    // Twelve forms: at most five are listed.
    let reports = judge(with_cookie(html(&FORM.repeat(12)), cookie));
    let r = report(&reports, "csrf.form-no-token");
    assert_eq!(r["detail"]["forms"].as_array().expect("list").len(), 5);
    // A thousand forms pass the form cap: coverage only, never the finding.
    let many = FORM.repeat(1000);
    let out = judge(with_cookie(html(&many), cookie));
    assert_eq!(
        out.iter()
            .filter(|(id, _)| id == "csrf.form-no-token")
            .count(),
        0
    );
    // A hostile action path and unterminated markup.
    let evil = format!(
        "<form method=\"post\" action=\"/{}\u{1}\u{e9}\"><input name=\"a\">",
        "x".repeat(1500)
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

#[test]
fn a_form_action_past_the_size_bound_is_coverage_never_a_finding() {
    let long = "a".repeat(3000);
    let form = format!(
        "<form method=\"post\" action=\"/{long}\"><input name=\"to\"><input name=\"amount\"></form>"
    );
    let c = with_cookie(html(&form), "sid=abc; Path=/; Secure; HttpOnly");
    let out = judge_seq_b(&[c]);
    assert_eq!(ids(&out[0]), BOUND);
}

/// bn-1u5ys: a token with a key twice (an unsigned one, a server reading
/// either `sub`) is refused by the token reader, so no `jwt.*` check judges
/// it; each says so in its coverage with the reader's word
/// (`jwt-refused-duplicate-key`), in a body and in a Bearer header, never a
/// clean pass. The same token with each key once is the `alg none` finding
/// and has no such coverage.
#[test]
fn a_refused_token_is_coverage_with_the_readers_word_never_a_clean_pass() {
    let claims = |twice: bool| {
        let dup = if twice { r#","sub":"admin""# } else { "" };
        format!(
            r#"{{"sub":"{MARKER}"{dup},"iat":{IAT},"exp":{}}}"#,
            IAT + 900
        )
    };
    let header = r#"{"alg":"none","typ":"JWT"}"#;
    let refused = token(header, &claims(true), b"");
    let read = token(header, &claims(false), b"");
    let bearer = |tok: &str| {
        let mut c = json_page("{}");
        c.request.push(("Authorization", format!("Bearer {tok}")));
        c
    };
    let word = "jwt-refused-duplicate-key".to_owned();
    let jwt_checks: Vec<&str> = CHECKS
        .iter()
        .filter(|(id, _)| id.starts_with("jwt."))
        .map(|(id, _)| *id)
        .collect();
    for (place, case) in [("body", in_json(&refused)), ("bearer", bearer(&refused))] {
        let reports = judge(case.clone());
        assert!(ids(&reports).is_empty(), "{place}: {reports:?}");
        let cov = coverage_of(case);
        for id in &jwt_checks {
            assert!(
                cov.iter().any(|(c, w)| c == id && w.contains(&word)),
                "{place} {id}: {cov:?}"
            );
        }
        assert!(!format!("{cov:?}").contains(MARKER), "{place}: {cov:?}");
    }
    for (place, case) in [("body", in_json(&read)), ("bearer", bearer(&read))] {
        let reports = judge(case.clone());
        assert!(
            ids(&reports).contains(&"jwt.alg-none"),
            "{place}: {reports:?}"
        );
        let cov = coverage_of(case);
        assert!(
            !format!("{cov:?}").contains("jwt-refused"),
            "{place}: {cov:?}"
        );
    }
}

/// Base64url with its `=` padding, as some issuers write a segment.
fn padded(bytes: &[u8]) -> String {
    let mut text = b64url(bytes);
    while !text.len().is_multiple_of(4) {
        text.push('=');
    }
    text
}

/// Review cr-2weoxo (th-rlliq4): the three spellings no `eyJ` prefix or
/// unpadded shape finds (a header with white space before its `{`, padded
/// segments, a padded signature), each refused (a claim twice) or read.
fn spellings(twice: bool) -> Vec<(&'static str, String)> {
    let dup = if twice { r#","sub":"admin""# } else { "" };
    let claims = format!(
        r#"{{"sub":"{MARKER}"{dup},"iat":{IAT},"exp":{}}}"#,
        IAT + 900
    );
    let none = r#"{"alg":"none","typ":"JWT"}"#;
    vec![
        ("white space", token(&format!(" {none}"), &claims, b"")),
        (
            "padded",
            format!("{}.{}.", padded(none.as_bytes()), padded(claims.as_bytes())),
        ),
        (
            "padded signature",
            format!(
                "{}.{}.{}",
                b64url(none.as_bytes()),
                b64url(claims.as_bytes()),
                padded(b"sig!")
            ),
        ),
    ]
}

/// Each place a token is looked for: a body's JSON string and form field,
/// a Set-Cookie, a Bearer header.
fn places(tok: &str) -> Vec<(&'static str, Case)> {
    let mut form = json_page(&format!("grant=x&access_token={tok}&n=1"));
    form.response = vec![(
        "Content-Type",
        "application/x-www-form-urlencoded".to_owned(),
    )];
    let mut cookie = json_page("{}");
    cookie
        .response
        .push(("Set-Cookie", format!("session={tok}; Path=/; Secure")));
    let mut bearer = json_page("{}");
    bearer
        .request
        .push(("Authorization", format!("Bearer {tok}")));
    vec![
        ("body json", in_json(tok)),
        ("body form", form),
        ("set-cookie", cookie),
        ("bearer", bearer),
    ]
}

/// bn-1u5ys (th-rlliq4): the bundled `jwt.*` checks find a token by the
/// token reader's one recognizer, not by an `eyJ` prefix: every spelling
/// the reader refuses is coverage with its word in every place, for all
/// four checks, never a clean pass; the same spelling read is judged.
#[test]
fn every_spelling_the_reader_refuses_is_coverage_in_every_place() {
    let word = "jwt-refused-duplicate-key";
    let jwt_checks: Vec<&str> = CHECKS
        .iter()
        .filter(|(id, _)| id.starts_with("jwt."))
        .map(|(id, _)| *id)
        .collect();
    assert_eq!(jwt_checks.len(), 4);
    for (spelling, tok) in spellings(true) {
        assert!(!tok.starts_with("eyJ") || tok.contains('='), "{spelling}");
        for (place, case) in places(&tok) {
            let reports = judge(case.clone());
            assert!(ids(&reports).is_empty(), "{spelling} {place}: {reports:?}");
            let cov = coverage_of(case);
            for id in &jwt_checks {
                assert!(
                    cov.iter()
                        .any(|(c, w)| c == id && w.iter().any(|w| w == word)),
                    "{spelling} {place} {id}: {cov:?}"
                );
            }
            assert!(!format!("{cov:?}").contains(MARKER), "{spelling} {place}");
        }
    }
    // The same spellings, read: judged (alg none), and no refusal said.
    for (spelling, tok) in spellings(false) {
        for (place, case) in places(&tok) {
            let reports = judge(case.clone());
            assert!(
                ids(&reports).contains(&"jwt.alg-none"),
                "{spelling} {place}: {reports:?}"
            );
            assert_no_secret(&reports, &tok);
            let cov = coverage_of(case);
            assert!(
                !format!("{cov:?}").contains("jwt-refused"),
                "{spelling} {place}: {cov:?}"
            );
        }
    }
}
