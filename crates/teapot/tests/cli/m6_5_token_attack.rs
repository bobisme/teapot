//! CLI tests of `token attack` (bn-1hvi, M6.5, notes/m6-5-layout.md, plan
//! 9.14), and its `SURFACE` (`crate::m6_surface`): every refusal before a
//! send, the plan, a real run on each of the testbed's planted JWT mistakes
//! and on the correct verifiers, the findings and their flow evidence, an
//! off-scope key URL and a redirect never followed, a hostile path escaped,
//! and one run over an engine logging at `trace` after which no token, key
//! or secret is in any file under the test's root.
//!
//! The engine and the testbed run in this test's process (nextest runs each
//! test in its own), so the testbed's counters are this test's alone. The
//! reference flows are imported from HAR files, so no token is ever on a
//! command line; the tokens are the testbed's own (`jwt::issue`).

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};

use serde_json::{Value, json};
use teapot_core::token::attack::{self, Material};
use teapot_testbed::endpoints::app::challenge::FIXED_NOW;
use teapot_testbed::endpoints::app::jwt::{
    self, OPERATOR_JWKS, OPERATOR_X5U, PUBLIC_TEST_STRONG_SECRET,
};
use teapot_testbed::endpoints::app::state;

use crate::exit_codes::{code, stderr, stdout};
use crate::m5_surface::{Case, Surface};
use crate::m6_5_token::{assert_not_stored, files_under};
use crate::macros_run::World;

/// What the shared CLI checks need from `token attack`.
pub const SURFACE: Surface = Surface {
    bone: "bn-1hvi",
    commands: &["token.attack"],
    structural_only: &[(
        "token.attack",
        "needs a running engine, a recorded flow and a target that answers; m6_5_token_attack.rs checks every run's real output against this schema",
    )],
    example_exits: &[
        ("teapot token attack 412 --accept-status 200 --plan", 2),
        (
            "teapot token attack 412 --accept-body '\"sub\":\"alice\"'",
            2,
        ),
        (
            "teapot token attack 412 --oracle reference --public-key @server.pub.pem --key @secret.txt --own-key @mine.pem --jku https://app.example.test/uploads/jwks.json --json",
            2,
        ),
    ],
    shows_captured: &["token.attack"],
    escape_tested_in: &[(
        "token.attack",
        "m6_5_token_attack.rs: a_hostile_path_is_escaped_in_text",
    )],
    real_output: no_offline_output,
    printed_templates: &[
        (
            "teapot findings show {}",
            "teapot/tests/cli/m6_5_token_attack.rs",
        ),
        (
            "teapot token attack {} --accept-status 200 --methods all --yes",
            "teapot/tests/cli/m6_5_token_attack.rs",
        ),
    ],
    ..Surface::EMPTY
};

/// Offline the command only says it needs an engine (exit 2), which the
/// error schema covers; its real output is checked here, against the
/// testbed.
const fn no_offline_output(_case: &mut Case<'_>) {}

/// Every case, in order.
const ALL: &[&str] = &[
    "alg:none",
    "alg:None",
    "alg:NONE",
    "alg:nOnE",
    "signature-removed",
    "key-confusion",
    "key-confusion:newline",
    "kid:traversal",
    "kid:empty",
    "exp:expired",
    "jwk",
    "jku",
    "x5u",
];

/// A public test key's path.
fn key_file(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../teapot-core/tests/token_keys")
        .join(name)
}

pub fn key_arg(name: &str) -> String {
    format!("@{}", key_file(name).display())
}

fn read_key(name: &str) -> String {
    String::from_utf8(std::fs::read(key_file(name)).expect("fixture")).expect("utf-8")
}

/// The token a row issues for an admin at the testbed's clock, its `sub`
/// the row's: a token once attacked is masked for the engine's life, so a
/// later flow carrying the same one would be stored without it.
fn token_of(row: &str) -> String {
    let sub = format!("alice-{row}");
    if row.starts_with("rs-") {
        jwt::issue_rs256(&sub, "admin", FIXED_NOW)
    } else {
        jwt::issue(PUBLIC_TEST_STRONG_SECRET, &sub, "admin", FIXED_NOW)
    }
}

fn reason(value: &Value) -> &str {
    value["error"]["reason"].as_str().unwrap_or_default()
}

/// Imports one flow from a HAR: `method url` with `headers` and `body`,
/// answered `200` with `answer`. Its ID.
pub fn import(
    w: &World,
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
    answer: &str,
) -> u64 {
    let headers: Vec<Value> = headers
        .iter()
        .map(|(n, v)| json!({"name": n, "value": v}))
        .collect();
    let mut request = json!({"method": method, "url": url, "httpVersion": "HTTP/1.1",
        "headers": headers, "bodySize": body.map_or(0, str::len)});
    if let Some(b) = body {
        request["postData"] = json!({"mimeType": "application/x-www-form-urlencoded", "text": b});
    }
    let har = json!({"log": {"version": "1.2", "creator": {"name": "test"}, "entries": [{
        "startedDateTime": "2026-11-19T10:00:00Z",
        "request": request,
        "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1", "headers": [],
            "bodySize": answer.len(), "content": {"size": answer.len(), "text": answer}}
    }]}});
    let dir = w.root().join("har");
    std::fs::create_dir_all(&dir).expect("har dir");
    let n = std::fs::read_dir(&dir).expect("har dir").count();
    let path = dir.join(format!("{n}.har"));
    std::fs::write(&path, har.to_string()).expect("har");
    let (exit, imported) = w.json(&["flows", "import", path.to_str().expect("utf-8")]);
    assert_eq!(exit, 0, "{imported}");
    imported["import"]["first_flow"]
        .as_u64()
        .expect("first flow")
}

/// A flow of `GET /app/jwt/{row}/{route}` carrying `token` as a bearer.
pub fn reference(w: &World, row: &str, route: &str, token: &str) -> u64 {
    let url = format!("{}/app/jwt/{row}/{route}", w.tb_origin());
    let bearer = format!("Bearer {token}");
    import(w, "GET", &url, &[("Authorization", &bearer)], None, "{}")
}

/// `token attack FLOW <extra>`, checked against the published schema.
fn attack(w: &World, flow: u64, extra: &[&str]) -> (i32, Value) {
    let flow = flow.to_string();
    let mut args = vec!["token", "attack", flow.as_str()];
    args.extend_from_slice(extra);
    w.checked(&args)
}

/// The `name outcome` of every case row.
fn outcomes(v: &Value) -> Vec<(String, String)> {
    v["attacked"]["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .map(|c| {
            (
                c["name"].as_str().unwrap_or_default().to_owned(),
                c["outcome"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect()
}

fn named<'a>(v: &'a Value, outcome: &str) -> Vec<&'a str> {
    v["attacked"]["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .filter(|c| c["outcome"] == outcome)
        .map(|c| c["name"].as_str().unwrap_or_default())
        .collect()
}

/// Requests the testbed read for `prefix` (`GET /app/jwt/...`).
pub fn seen(w: &World, prefix: &str) -> usize {
    w.testbed_targets()
        .iter()
        .filter(|t| t.starts_with(prefix))
        .count()
}

/// The URL of a testbed route.
pub fn tb(w: &World, path: &str) -> String {
    format!("{}{path}", w.tb_origin())
}

/// No route a run must never reach was reached.
fn nothing_fetched_or_followed() {
    for never in ["jwt_landing", "jwt_operator_jwks", "jwt_operator_x5u"] {
        assert_eq!(state::counter(never), 0, "{never}");
    }
}

/// bn-2tajq: `flow`, a POST with the token `t`, is asked about unless its host is out of
/// scope, and `both`, with the token in its body too, never.
fn only_what_could_be_sent_is_to_be_confirmed(w: &World, flow: u64, both: u64, t: &str) {
    let all = ["--accept-status", "200", "--methods", "all"];
    for yes in [&[][..], &["--yes"]] {
        let (exit, value) = attack(w, both, &[&all[..], yes].concat());
        assert_eq!((exit, reason(&value)), (1, "token-in-body"), "{value:#}");
    }
    let (exit, value) = attack(w, flow, &all);
    let asked = (1, "confirmation-required");
    assert_eq!((exit, reason(&value)), asked, "{value:#}");
    for (change, expected) in [("remove", (4, "out-of-scope")), ("add", asked)] {
        let (exit, value) = w.json(&["scope", change, "127.0.0.1"]);
        assert_eq!(exit, 0, "{value:#}");
        let (exit, value) = attack(w, flow, &all);
        assert_eq!((exit, reason(&value)), expected, "{value:#}");
        assert!(!value.to_string().contains(t), "{value:#}");
    }
}

#[test]
fn the_checks_before_a_send_refuse_with_reasons_and_send_nothing() {
    let w = World::new(&[]);
    let t = token_of("alg-none");
    let flow = reference(&w, "alg-none", "whoami", &t);
    // Every flow is imported before the first run: a run registers the
    // token with the masker, so a flow imported later is stored without it.
    let bearer = format!("Bearer {t}");
    let post = import(
        &w,
        "POST",
        &tb(&w, "/app/jwt/alg-none/whoami"),
        &[("Authorization", &bearer)],
        Some("a=1"),
        "{}",
    );
    let in_body = format!("t={t}");
    let both = import(
        &w,
        "POST",
        &tb(&w, "/app/jwt/alg-none/whoami"),
        &[("Authorization", &bearer)],
        Some(&in_body),
        "{}",
    );
    let answer = json!({"token": t}).to_string();
    let answered = import(&w, "GET", &tb(&w, "/app/jwt/rows"), &[], None, &answer);
    let private = key_arg("rsa2048-pkcs8.pem");
    for (extra, want) in [
        (&[][..], "no-oracle"),
        (
            &["--oracle", "reference", "--accept-status", "200"],
            "oracle-conflict",
        ),
        (&["--accept-status", "99"], "bad-oracle"),
        (&["--accept-status", "200,abc"], "bad-oracle"),
        (&["--accept-header", ": x"], "bad-oracle"),
        (&["--oracle", "guess"], "bad-oracle"),
        (
            &["--accept-status", "200", "--jku", "ftp://h.test/k"],
            "bad-key-url",
        ),
        (
            &["--accept-status", "200", "--x5u", "h.test/k"],
            "bad-key-url",
        ),
        (
            &["--accept-status", "200", "--key", "short"],
            "unmaskable-secret",
        ),
        (
            &["--accept-status", "200", "--key", "words of short text"],
            "unmaskable-secret",
        ),
        // A private key is never a public key, and never echoed.
        (
            &["--accept-status", "200", "--public-key", private.as_str()],
            "key-mismatch",
        ),
    ] {
        let (exit, value) = attack(&w, flow, extra);
        assert_eq!((exit, reason(&value)), (1, want), "{extra:?}: {value:#}");
        // bn-2tajq: the same before --yes is asked for.
        let (exit, value) = attack(&w, flow, &[extra, &["--methods", "all"]].concat());
        assert_eq!((exit, reason(&value)), (1, want), "{extra:?}: {value:#}");
        assert!(
            value["error"]["fix"].is_string() || want != "no-oracle",
            "{value:#}"
        );
    }
    let (exit, value) = attack(&w, flow, &[]);
    assert_eq!(exit, 1);
    assert!(
        value["error"]["fix"]
            .as_str()
            .is_some_and(|f| f.starts_with("teapot token attack @last --accept-status 200 --plan")),
        "{value:#}"
    );

    // A POST is refused without --methods all; with it, a token also in
    // the body is refused.
    let (exit, value) = attack(&w, post, &["--accept-status", "200"]);
    assert_eq!((exit, reason(&value)), (1, "state-changing"), "{value:#}");
    let fix = format!("teapot token attack {post} --accept-status 200 --methods all --yes");
    assert!(
        value["error"]["fix"]
            .as_str()
            .is_some_and(|f| f.starts_with(&fix)),
        "{value:#}"
    );
    only_what_could_be_sent_is_to_be_confirmed(&w, post, both, &t);

    // The token only in the answer.
    let (exit, value) = attack(&w, answered, &["--accept-status", "200"]);
    assert_eq!(
        (exit, reason(&value)),
        (1, "token-not-in-request"),
        "{value:#}"
    );

    // A public key that is not a key, and a token the case builder refuses.
    let not_a_key = w.root().join("not-a-key.pem");
    // One run of characters, so the masker holds it and the key check is
    // the one that refuses it.
    std::fs::write(&not_a_key, "this-is-plainly-not-a-public-key-at-all").expect("file");
    let arg = format!("@{}", not_a_key.display());
    let (exit, value) = attack(&w, flow, &["--accept-status", "200", "--public-key", &arg]);
    assert_eq!((exit, reason(&value)), (1, "key-mismatch"), "{value:#}");

    assert_eq!(seen(&w, "GET /app/jwt"), 0, "nothing was sent");
    assert_eq!(seen(&w, "POST /app/jwt"), 0, "nothing was sent");
    assert!(w.jobs().iter().all(|j| j.kind != "token-attack"));
}

#[test]
fn the_plan_lists_every_case_and_sends_nothing() {
    let w = World::new(&[]);
    let flow = reference(&w, "rs-jku", "whoami", &token_of("rs-jku"));
    let jku = tb(&w, OPERATOR_JWKS);
    let off = format!("http://other.example.test{OPERATOR_X5U}");
    let pubkey = key_arg("rsa2048-public.pem");
    let own = key_arg("p256-pkcs8.pem");
    let extra = [
        "--accept-status",
        "200",
        "--public-key",
        pubkey.as_str(),
        "--own-key",
        own.as_str(),
        "--jku",
        jku.as_str(),
        "--x5u",
        off.as_str(),
        "--plan",
    ];
    let (exit, value) = attack(&w, flow, &extra);
    assert_eq!(exit, 0, "{value:#}");
    let a = &value["attacked"];
    assert_eq!(a["plan"], true);
    assert_eq!(a["state"], "planned");
    assert_eq!(a["job"], Value::Null);
    assert_eq!(a["sent"], 0);
    assert_eq!(a["alg"], "RS256");
    assert_eq!(a["location"], "request header authorization");
    let names: Vec<String> = outcomes(&value).into_iter().map(|(n, _)| n).collect();
    let mut want: Vec<&str> = ALL.to_vec();
    want.retain(|n| *n != "exp:expired");
    assert_eq!(
        names, want,
        "every case but the one needing --key, in order"
    );
    assert_eq!(named(&value, "blocked"), ["x5u"], "an off-scope URL");
    assert_eq!(
        a["skipped"],
        json!([{"name": "exp:expired", "reason": "needs-key"}])
    );
    assert_eq!(
        a["estimate"],
        9 + 11,
        "the three control sets and every case but the blocked one"
    );
    let rows = a["cases"].as_array().expect("cases");
    let x5u = rows.iter().find(|c| c["name"] == "x5u").expect("x5u");
    assert_eq!(x5u["reason"], "off-scope");
    // In text, every case by name and the count of sends.
    let out = w.run(&[&["token", "attack", &flow.to_string()][..], &extra[..]].concat());
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text}{}", stderr(&out));
    for name in &want {
        assert!(text.contains(name), "{name}: {text}");
    }
    assert!(text.contains("20"), "{text}");
    assert_eq!(seen(&w, "GET /app/jwt"), 0, "a plan sends nothing");
    nothing_fetched_or_followed();
}

/// One row's run, with every piece of material that row's cases can use.
struct RowRun {
    row: &'static str,
    accepted: &'static [&'static str],
}

const ROWS: &[RowRun] = &[
    RowRun {
        row: "alg-none",
        accepted: &["alg:none", "alg:None", "alg:NONE", "alg:nOnE"],
    },
    RowRun {
        row: "alg-none-control",
        accepted: &[],
    },
    RowRun {
        row: "kid",
        accepted: &["kid:traversal", "kid:empty"],
    },
    RowRun {
        row: "kid-control",
        accepted: &[],
    },
    RowRun {
        row: "no-exp",
        accepted: &["exp:expired"],
    },
    RowRun {
        row: "no-exp-control",
        accepted: &[],
    },
    RowRun {
        row: "rs-confusion",
        accepted: &["key-confusion:newline"],
    },
    RowRun {
        row: "rs-jwk",
        accepted: &["jwk"],
    },
    RowRun {
        row: "rs-jku",
        accepted: &["jku"],
    },
    RowRun {
        row: "rs-x5u",
        accepted: &["x5u"],
    },
    RowRun {
        row: "rs-control",
        accepted: &[],
    },
];

/// cr-6ova8z th-1s6l6y: a server that knows its key and ignores `exp`, and that repeats one
/// segment of what it was sent: the claims of a token it takes, the signature of another.
/// Alone they look like nothing, and only the attack knows that they are of its tokens, so
/// it has them masked in what is stored.
#[test]
fn a_part_of_a_forged_token_that_a_server_repeats_is_not_stored() {
    use teapot_core::flow::FlowId;
    use teapot_store::query::{BodyRead, FlowReader};
    use teapot_store::record::MessageKind;

    fn bearer(request: &str) -> &str {
        let line = request.lines().find_map(|l| l.split_once("Bearer "));
        line.map_or("", |(_, token)| token.trim())
    }

    let w = World::with_config(&[], &[("jobs.rate", "1000")]);
    w.secret_file("strong-secret", PUBLIC_TEST_STRONG_SECRET);
    let key = format!("@{}", w.root().join("strong-secret").display());
    let t = jwt::issue(PUBLIC_TEST_STRONG_SECRET, "judy-6ova8z", "user", FIXED_NOW);
    let url = format!("http://{}/who", w.authority_a());
    let headers = [("Authorization", &*format!("Bearer {t}"))];
    let flow = import(&w, "GET", &url, &headers, None, "{}");
    let run = ["--accept-status", "200", "--key", &key];
    let (exit, plan) = attack(&w, flow, &[&run[..], &["--plan"]].concat());
    assert_eq!(exit, 0, "{plan:#}");
    let estimate = plan["attacked"]["estimate"].as_u64().expect("an estimate");

    let count = usize::try_from(estimate).expect("small");
    let server = crate::macros_run::serve_by(&w.a, count, |request| {
        let token = bearer(request);
        let (signed, signature) = token.rsplit_once('.').unwrap_or((token, ""));
        let mac = jwt::hmac_sha256(PUBLIC_TEST_STRONG_SECRET.as_bytes(), signed.as_bytes());
        let (status, part) = if jwt::b64url(&mac) == signature {
            ("200 OK", signed.split('.').nth(1).unwrap_or_default())
        } else {
            ("401 Unauthorized", signature)
        };
        format!(
            "HTTP/1.1 {status}\r\nX-Part: {part}\r\nContent-Type: text/plain\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{part}",
            part.len()
        )
    });
    let (exit, value) = attack(&w, flow, &run);
    let a = &value["attacked"];
    assert_eq!((exit, a["sent"].as_u64()), (0, Some(estimate)), "{value:#}");
    assert_eq!(named(&value, "accepted"), ["exp:expired"], "{value:#}");
    let requests = server.join().expect("the server");

    let mut flows: Vec<u64> = ["valid", "invalid", "non_token"]
        .iter()
        .flat_map(|kind| a["controls"][kind].as_array().expect("flows"))
        .filter_map(Value::as_u64)
        .collect();
    let cases = a["cases"].as_array().expect("cases");
    flows.extend(cases.iter().filter_map(|case| case["flow"].as_u64()));
    assert_eq!(flows.len(), count, "{value:#}");
    let dir = teapot_store::project::ProjectDir::new(w.project());
    let reader = FlowReader::open(&dir).expect("open");
    let stored: Vec<String> = flows
        .into_iter()
        .map(|id| {
            let id = FlowId::from_rowid(i64::try_from(id).expect("an id")).expect("an id");
            let flow = reader.get(id).expect("read").expect("there");
            let read = BodyRead {
                decode: false,
                max_bytes: 1 << 16,
            };
            let body = reader.read_body(id, MessageKind::Response, read);
            let body = body.expect("read").map_or_else(Vec::new, |body| body.bytes);
            format!("{:?} {}", flow.response, String::from_utf8_lossy(&body))
        })
        .collect();
    let mut looked_for = std::collections::BTreeSet::new();
    for token in requests.iter().map(|request| bearer(request)) {
        // The control that is no token has no segment.
        for part in token.split('.').skip(1).filter(|part| part.len() >= 16) {
            looked_for.insert(part);
        }
    }
    // The claims and the changed ones; the signature, the inverted one, that of the case
    // and those of the two with an empty key.
    assert_eq!(looked_for.len(), 7, "{looked_for:#?}");
    let is_stored = |part: &&str| stored.iter().any(|stored| stored.contains(part));
    let leaked: Vec<&str> = looked_for.into_iter().filter(is_stored).collect();
    assert_eq!(leaked, [""; 0], "{stored:#?}");
    let masked = stored
        .iter()
        .filter(|stored| stored.contains("[REDACTED--"));
    assert_eq!(masked.count(), 3 + 3 + 3, "{stored:#?}");
}

/// The instrumented check: an engine logging at `trace`; a run on every
/// planted row and on each correct verifier, with every key; then the
/// findings, the peer's counters, and every file under the test's root.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one engine: every row, then every surface"
)]
fn every_planted_mistake_is_found_and_nothing_secret_is_written_anywhere() {
    // `jobs.rate` lifted before the engine starts: the default pace would
    // spend most of the test waiting.
    let w = World::with_log_and_config(&[], Some("trace"), &[("jobs.rate", "1000")]);
    w.secret_file("strong-secret", PUBLIC_TEST_STRONG_SECRET);
    let key = format!("@{}", w.root().join("strong-secret").display());
    let pubkey = key_arg("rsa2048-public.pem");
    let own = key_arg("p256-pkcs8.pem");
    let jku = tb(&w, OPERATOR_JWKS);
    let x5u = tb(&w, OPERATOR_X5U);
    let mut outputs: Vec<(String, Output)> = Vec::new();
    let mut replies: Vec<String> = Vec::new();
    let mut tokens = Vec::new();
    for r in ROWS {
        let t = token_of(r.row);
        let flow = reference(&w, r.row, "whoami", &t);
        let id = flow.to_string();
        let mut args = vec![
            "token",
            "attack",
            id.as_str(),
            "--accept-status",
            "200",
            "--public-key",
            pubkey.as_str(),
            "--own-key",
            own.as_str(),
            "--jku",
            jku.as_str(),
            "--x5u",
            x5u.as_str(),
        ];
        if !r.row.starts_with("rs-") {
            args.extend(["--key", key.as_str()]);
        }
        let before = state::counter(&format!("jwt_{}_accepted", r.row.replace('-', "_")))
            + state::counter(&format!("jwt_{}_rejected", r.row.replace('-', "_")));
        assert_eq!(before, 0);
        let (exit, value) = w.checked(&args);
        replies.push(value.to_string());
        assert_eq!(exit, 0, "{}: {value:#}", r.row);
        let a = &value["attacked"];
        assert_eq!(a["state"], "completed", "{}", r.row);
        assert_eq!(a["controls"]["verdict"], "agree", "{}", r.row);
        assert_eq!(a["controls"]["valid_accepted"], 3);
        assert_eq!(a["controls"]["invalid_accepted"], 0);
        assert_eq!(a["controls"]["non_token_accepted"], 0);
        assert_eq!(named(&value, "accepted"), r.accepted, "{}", r.row);
        let sent = a["sent"].as_u64().expect("sent");
        assert_eq!(sent, a["estimate"].as_u64().expect("estimate"));
        let id_ = r.row.replace('-', "_");
        assert_eq!(
            state::counter(&format!("jwt_{id_}_accepted"))
                + state::counter(&format!("jwt_{id_}_rejected")),
            sent,
            "{}: at the peer, one request per send",
            r.row
        );
        assert_eq!(
            state::counter(&format!("jwt_{id_}_accepted")),
            3 + r.accepted.len() as u64,
            "{}: the valid controls and the accepted cases",
            r.row
        );
        // Each accepted case is a finding with its own flow as evidence.
        for c in a["cases"].as_array().expect("cases") {
            let flow = c["flow"].as_u64().expect("every case was sent");
            if c["outcome"] == "accepted" {
                let finding = c["finding"].as_u64().expect("a finding");
                let (exit, shown) = w.json(&["findings", "show", &finding.to_string()]);
                assert_eq!(exit, 0, "{shown:#}");
                let text = shown.to_string();
                assert!(text.contains(c["check"].as_str().expect("check")), "{text}");
                let evidence: Vec<u64> = crate::macros_run::find(&shown, "evidence")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|e| e["flow"].as_u64())
                    .collect();
                assert!(evidence.contains(&flow), "{evidence:?} {text}");
            } else {
                assert_eq!(c["finding"], Value::Null);
            }
        }
        // The text form of the same run is printed too (no secret in it).
        let out = w.run(&[&args[..], &["--format", "text"]].concat());
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        outputs.push((
            format!("{} json", r.row),
            w.run(&[&args[..], &["--json", "--plan"]].concat()),
        ));
        outputs.push((format!("{} text", r.row), out));
        tokens.push((r.row, t));
    }
    // The row that never compares the signature takes the invalid control
    // and refuses the non-token: one finding, signature-not-verified, with
    // the control flows as evidence, and no case sent.
    let t = token_of("no-sig");
    let flow = reference(&w, "no-sig", "whoami", &t);
    let (exit, value) = attack(&w, flow, &["--accept-status", "200", "--key", &key]);
    assert_eq!(exit, 0, "{value:#}");
    let c = &value["attacked"]["controls"];
    assert_eq!(c["verdict"], "signature-not-verified", "{value:#}");
    assert_eq!(c["invalid_accepted"], 3);
    assert_eq!(c["non_token_accepted"], 0);
    assert_eq!(value["attacked"]["sent"], 9);
    assert_eq!(named(&value, "inconclusive").len(), outcomes(&value).len());
    let finding = c["finding"].as_u64().expect("a finding");
    let (exit, shown) = w.json(&["findings", "show", &finding.to_string()]);
    assert_eq!(exit, 0, "{shown:#}");
    assert!(
        shown.to_string().contains("token.signature-not-verified"),
        "{shown:#}"
    );
    let evidence: Vec<u64> = crate::macros_run::find(&shown, "evidence")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|e| e["flow"].as_u64())
        .collect();
    for set in ["valid", "invalid", "non_token"] {
        for f in c[set].as_array().expect("control flows") {
            let f = f.as_u64().expect("flow");
            assert!(evidence.contains(&f), "{set} {f}: {evidence:?}");
        }
    }
    assert_eq!(
        state::counter("jwt_no_sig_accepted"),
        6,
        "valid and invalid"
    );
    tokens.push(("no-sig", t));
    nothing_fetched_or_followed();

    // What must never be written: the keys (every body line of the PEM
    // files and the secret), each forged token that can be made again here
    // (the HMAC and unsigned ones), and the head of each ES256 one.
    let mut never: Vec<String> = vec![PUBLIC_TEST_STRONG_SECRET.to_owned()];
    for pem in ["rsa2048-public.pem", "p256-pkcs8.pem"] {
        never.extend(
            read_key(pem)
                .lines()
                .filter(|l| !l.starts_with("-----") && l.len() >= 16)
                .map(str::to_owned),
        );
    }
    let public = read_key("rsa2048-public.pem");
    let public = public.strip_suffix('\n').unwrap_or(&public).to_owned();
    let own_pem = read_key("p256-pkcs8.pem");
    let own_pem = own_pem.strip_suffix('\n').unwrap_or(&own_pem).to_owned();
    for (row, t) in &tokens {
        let material = Material {
            public_key: Some(&public),
            key: (!row.starts_with("rs-")).then_some(PUBLIC_TEST_STRONG_SECRET),
            own_key: Some(&own_pem),
            jku: Some(&jku),
            x5u: Some(&x5u),
        };
        let (built, _) = attack::cases(t, &material).expect("cases");
        for case in built {
            if matches!(case.info.name, "jwk" | "jku" | "x5u") {
                // Signed with a fresh nonce: its head is still the same.
                let head = case.token.split('.').next().expect("head").to_owned();
                never.push(head);
            } else {
                never.push(case.token);
            }
        }
        never.push(attack::invalid_control(t).expect("invalid"));
    }
    for reply in &replies {
        for s in &never {
            assert!(
                !reply.contains(s.as_str()),
                "a reply holds a secret: {reply}"
            );
        }
        for (_, t) in &tokens {
            assert!(
                !reply.contains(t.as_str()),
                "a reply holds the token: {reply}"
            );
        }
    }
    for (what, out) in &outputs {
        let (so, se) = (stdout(out), stderr(out));
        for s in &never {
            assert!(
                !so.contains(s.as_str()) && !se.contains(s.as_str()),
                "{what}: {s}"
            );
        }
        for (_, t) in &tokens {
            assert!(
                !so.contains(t.as_str()) && !se.contains(t.as_str()),
                "{what}: the token"
            );
        }
    }
    // The reference tokens were captured before the run: the store holds
    // them in the imported flows (that a grep sees stored headers at all),
    // and nothing written since does.
    let skip = [w.root().join("har"), w.root().join("strong-secret")];
    let files: Vec<PathBuf> = files_under(w.root())
        .into_iter()
        .filter(|p| !skip.iter().any(|s| p.starts_with(s)))
        .collect();
    // A case that is a piece of the reference token (`signature-removed` is
    // its `header.payload.`) is in the imported flow by design: the logs and
    // the audit log are checked for it below.
    let in_files: Vec<&String> = never
        .iter()
        .filter(|s| !tokens.iter().any(|(_, t)| t.contains(s.as_str())))
        .collect();
    assert!(in_files.len() > never.len() / 2, "most are checked here");
    let mut seen_reference = false;
    for path in &files {
        let bytes = std::fs::read(path).unwrap_or_default();
        let text = String::from_utf8_lossy(&bytes);
        for s in &in_files {
            assert!(!text.contains(s.as_str()), "{} holds {s}", path.display());
        }
        seen_reference |= tokens.iter().any(|(_, t)| text.contains(t.as_str()));
    }
    assert!(seen_reference, "a grep of the store sees a stored header");
    let mut marks: Vec<&str> = never.iter().map(String::as_str).collect();
    marks.extend(tokens.iter().map(|(_, t)| t.as_str()));
    assert_not_stored(&w, &marks);
    // One job per run (the text runs too), none of them holding a token.
    let jobs = w.jobs_of("token-attack", ROWS.len() + 1);
    assert!(jobs.len() > ROWS.len(), "{jobs:?}");
}

#[test]
fn a_redirect_is_never_followed_and_an_off_scope_key_url_is_never_sent() {
    let w = World::with_config(&[], &[("jobs.rate", "1000")]);
    // An accepted token gets a 302 to the landing route, never asked.
    let flow = reference(&w, "alg-none", "redirect", &token_of("alg-none"));
    let (exit, value) = attack(&w, flow, &["--accept-status", "302"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(
        named(&value, "accepted"),
        ["alg:none", "alg:None", "alg:NONE", "alg:nOnE"]
    );
    assert_eq!(
        state::counter("jwt_landing"),
        0,
        "the redirect was not followed"
    );
    assert_eq!(seen(&w, "GET /app/_jwt/landing"), 0);

    // A jku off scope: blocked, never sent; the rest run.
    let flow = reference(&w, "rs-jku", "whoami", &token_of("rs-jku"));
    let own = key_arg("p256-pkcs8.pem");
    let off = format!("http://other.example.test{OPERATOR_JWKS}");
    let before = seen(&w, "GET /app/jwt/rs-jku");
    let (exit, value) = attack(
        &w,
        flow,
        &["--accept-status", "200", "--own-key", &own, "--jku", &off],
    );
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(named(&value, "blocked"), ["jku"]);
    assert!(named(&value, "accepted").is_empty(), "{value:#}");
    let a = &value["attacked"];
    let jku = a["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|c| c["name"] == "jku")
        .expect("jku");
    assert_eq!(jku["flow"], Value::Null);
    let sent = a["sent"].as_u64().expect("sent");
    assert_eq!(
        seen(&w, "GET /app/jwt/rs-jku") - before,
        usize::try_from(sent).expect("n")
    );
    nothing_fetched_or_followed();
}

#[test]
fn a_hostile_path_is_escaped_in_text() {
    let w = World::new(&[]);
    let evil = '\u{202e}';
    let t = token_of("alg-none");
    let url = tb(&w, &format!("/app/jwt/alg-none/whoami?{evil}gnp=1"));
    let bearer = format!("Bearer {t}");
    let flow = import(&w, "GET", &url, &[("Authorization", &bearer)], None, "{}");
    let id = flow.to_string();
    let out = w.run(&["token", "attack", &id, "--accept-status", "200", "--plan"]);
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text}{}", stderr(&out));
    assert!(!text.contains(evil), "{text:?}");
    let (exit, value) = attack(&w, flow, &["--accept-status", "200", "--plan"]);
    assert_eq!(exit, 0, "{value:#}");
    assert!(
        value["attacked"]["path"]
            .as_str()
            .is_some_and(|p| p.contains("gnp")),
        "{value:#}"
    );
}

/// Input the same command reads from standard input: one key at most.
#[test]
fn a_key_is_read_from_standard_input_once() {
    let w = World::new(&[]);
    let flow = reference(&w, "no-exp", "whoami", &token_of("no-exp")).to_string();
    let mut cmd = w.command(&[
        "token",
        "attack",
        &flow,
        "--accept-status",
        "200",
        "--key",
        "-",
        "--plan",
        "--json",
    ]);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn");
    child
        .stdin
        .take()
        .expect("piped")
        .write_all(PUBLIC_TEST_STRONG_SECRET.as_bytes())
        .expect("write");
    let out = child.wait_with_output().expect("wait");
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let v: Value = serde_json::from_str(stdout(&out).trim()).expect("json");
    let names: Vec<String> = outcomes(&v).into_iter().map(|(n, _)| n).collect();
    assert!(names.iter().any(|n| n == "exp:expired"), "{names:?}");
    assert!(!stdout(&out).contains(PUBLIC_TEST_STRONG_SECRET));
    let out = w.run(&[
        "token",
        "attack",
        &flow,
        "--accept-status",
        "200",
        "--key",
        "-",
        "--own-key",
        "-",
        "--plan",
    ]);
    assert_eq!(code(&out), 1, "{}{}", stdout(&out), stderr(&out));
}

/// Whether `text` holds the claims or signature of any of `tokens` (the
/// parts that name a user and prove the token; the header is shared).
fn shows_any(text: &str, tokens: &[&str]) -> bool {
    tokens
        .iter()
        .any(|t| t.split('.').skip(1).any(|part| text.contains(part)))
}

/// A token for a plan-time test: `header` as written (escapes and all),
/// claims of `sub`, a made-up signature. Its signature is never checked:
/// nothing that carries it is sent.
fn token_with(header: &str, sub: &str) -> String {
    let b64 = |b: &[u8]| teapot_core::codec_text::b64::encode(b, true, 1 << 16).expect("small");
    format!(
        "{}.{}.{}",
        b64(header.as_bytes()),
        b64(format!(r#"{{"sub":"{sub}","role":"admin","exp":4102444800}}"#).as_bytes()),
        b64(b"a made-up signature of 32 bytes!")
    )
}

/// bn-1hvi review cr-1z5my4 (th-2n811x): once the copies the attack
/// replaces are replaced, the search `--from` uses finds no other copy in
/// any view, and a part it cannot read is never taken as clean. Each is
/// refused before a send, naming the part, never the token.
#[test]
fn a_copy_left_in_any_view_or_an_unreadable_part_is_refused_before_a_send() {
    let w = World::new(&[]);
    let t = token_of("alg-none");
    let bearer = format!("Bearer {t}");
    let dotted = t.replace('.', "%2E");
    let escaped = t.replace('.', "\\u002e");
    let url = tb(&w, "/app/jwt/alg-none/whoami");
    let post = |body: &str, extra: &[(&str, &str)]| {
        let mut headers = vec![("Authorization", bearer.as_str())];
        headers.extend_from_slice(extra);
        import(&w, "POST", &url, &headers, Some(body), "{}")
    };
    // Every flow first: a run registers the token with the masker.
    let rows = [
        // The reviewer's form body, its dots percent-encoded.
        (
            post(&format!("t={dotted}"), &[]),
            "token-in-body",
            "request body field t",
            false,
        ),
        // A JSON body with its dots escaped.
        (
            post(&format!("{{\"t\":\"{escaped}\"}}"), &[]),
            "token-in-body",
            "request body json t",
            false,
        ),
        // A copy with encoded dots in a path segment.
        (
            import(
                &w,
                "GET",
                &format!("{url}/{dotted}"),
                &[("Authorization", &bearer)],
                None,
                "{}",
            ),
            "token-elsewhere",
            "request path",
            false,
        ),
        // The token as a header's name.
        (
            import(
                &w,
                "GET",
                &url,
                &[("Authorization", &bearer), (&t, "1")],
                None,
                "{}",
            ),
            "token-elsewhere",
            "request header name",
            false,
        ),
        // A body that starts like JSON and does not parse: its strings are
        // not read unescaped, so it may hold one. (A body cut when captured
        // is refused before this, as `body-incomplete`; a HAR carries
        // bodies decoded, so a coding not undone cannot be imported. Both
        // are gaps of the same search.)
        (
            post("{\"note\": \"not closed", &[]),
            "token-unchecked-part",
            "does not parse",
            true,
        ),
    ];
    for (flow, want, part, pick) in rows {
        let mut extra = vec!["--accept-status", "200", "--methods", "all", "--yes"];
        if pick {
            // `--from` takes nothing by itself from a search that is not
            // whole; the attack's own check is under test.
            extra.extend(["--occurrence", "1"]);
        }
        let (exit, value) = attack(&w, flow, &extra);
        assert_eq!((exit, reason(&value)), (1, want), "{part}: {value:#}");
        let message = value["error"]["message"].as_str().expect("message");
        assert!(message.contains(part), "{message}");
        assert!(!shows_any(&value.to_string(), &[&t]), "{value:#}");
    }
    assert_eq!(seen(&w, "GET /app/jwt"), 0, "nothing was sent");
    assert_eq!(seen(&w, "POST /app/jwt"), 0, "nothing was sent");
    assert!(w.jobs().iter().all(|j| j.kind != "token-attack"));
}

/// bn-1hvi review cr-1z5my4 (th-2czv8t): a `jku` or `x5u` of the token's
/// own header, escaped or not, that is not in scope refuses the run before
/// any send, naming the field and never the URL. One in scope does not.
#[test]
fn a_tokens_own_off_scope_key_url_refuses_the_run_naming_only_the_field() {
    let w = World::new(&[]);
    let jku_out = token_with(
        r#"{"alg":"RS256","jku":"https://outside.example/keys.json"}"#,
        "alice-jku-out",
    );
    let x5u_out = token_with(
        r#"{"alg":"RS256","x5u":"https:\/\/outside.example\/cert.pem"}"#,
        "alice-x5u-out",
    );
    let jku_in = token_with(
        &format!(r#"{{"alg":"RS256","jku":"{}"}}"#, tb(&w, OPERATOR_JWKS)),
        "alice-jku-in",
    );
    let flows: Vec<u64> = [&jku_out, &x5u_out, &jku_in]
        .iter()
        .map(|t| reference(&w, "rs-control", "whoami", t))
        .collect();
    for (flow, field) in [(flows[0], "jku"), (flows[1], "x5u")] {
        for plan in [true, false] {
            let mut extra = vec!["--accept-status", "200"];
            if plan {
                extra.push("--plan");
            }
            let (exit, value) = attack(&w, flow, &extra);
            assert_eq!(
                (exit, reason(&value)),
                (1, "inherited-key-url-off-scope"),
                "{value:#}"
            );
            let message = value["error"]["message"].as_str().expect("message");
            assert!(message.contains(&format!("a {field} that")), "{message}");
            assert!(!value.to_string().contains("outside.example"), "{value:#}");
        }
    }
    let (exit, value) = attack(&w, flows[2], &["--accept-status", "200", "--plan"]);
    assert_eq!(exit, 0, "{value:#}");
    assert!(named(&value, "blocked").is_empty(), "{value:#}");
    assert_eq!(seen(&w, "GET /app/jwt"), 0, "nothing was sent");
    assert!(w.jobs().iter().all(|j| j.kind != "token-attack"));
}

/// bn-1hvi review cr-1z5my4 (th-3u5h83): no token leaves in a field shown,
/// in any view. The reviewer's reproducer (the chosen token's own copy,
/// its dots `%2E`, in a path segment) is refused, naming the part; a path
/// segment holding another token and a `--jku` holding one are shown as
/// `(token)` in the plan, the run and the job's stored result.
#[test]
fn no_token_leaves_in_a_field_shown_in_any_view() {
    let w = World::with_config(&[], &[("jobs.rate", "1000")]);
    let t = token_of("alg-none-control");
    let chosen = token_of("alg-none-control-2");
    let other = jwt::issue(PUBLIC_TEST_STRONG_SECRET, "bob-in-path", "user", FIXED_NOW);
    let url = tb(&w, "/app/jwt/alg-none-control/whoami");
    let own_copy = import(
        &w,
        "GET",
        &format!("{url}/{}", t.replace('.', "%2E")),
        &[("Authorization", &format!("Bearer {t}"))],
        None,
        "{}",
    );
    let in_path = import(
        &w,
        "GET",
        &format!("{url}/{}", other.replace('.', "%2E")),
        &[("Authorization", &format!("Bearer {chosen}"))],
        None,
        "{}",
    );
    let tokens = [t.as_str(), chosen.as_str(), other.as_str()];
    let quiet = |out: &Output| {
        let text = format!("{}{}", stdout(out), stderr(out));
        assert!(!shows_any(&text, &tokens), "{text}");
    };
    // The reproducer: refused before a send, in JSON and in text.
    for plan in [true, false] {
        let mut extra = vec!["--occurrence", "1", "--accept-status", "200"];
        if plan {
            extra.push("--plan");
        }
        let (exit, value) = attack(&w, own_copy, &extra);
        assert_eq!((exit, reason(&value)), (1, "token-elsewhere"), "{value:#}");
        assert!(!shows_any(&value.to_string(), &tokens), "{value:#}");
        let id = own_copy.to_string();
        quiet(&w.run(&[&["token", "attack", &id][..], &extra[..]].concat()));
    }
    // Another token in a path segment, and one in the key URL given.
    let jku = tb(&w, &format!("/keys/{}", other.replace('.', "%2E")));
    let own = key_arg("p256-pkcs8.pem");
    let extra = [
        "--occurrence",
        "1",
        "--accept-status",
        "200",
        "--own-key",
        own.as_str(),
        "--jku",
        jku.as_str(),
    ];
    let (exit, plan) = attack(&w, in_path, &[&extra[..], &["--plan"]].concat());
    assert_eq!(exit, 0, "{plan:#}");
    let (exit, ran) = attack(&w, in_path, &extra);
    assert!(matches!(exit, 0 | 3), "{ran:#}");
    for value in [&plan, &ran] {
        let a = &value["attacked"];
        assert!(!shows_any(&value.to_string(), &tokens), "{value:#}");
        assert_eq!(
            a["path"], "/app/jwt/alg-none-control/whoami/(token)",
            "{value:#}"
        );
        let jku_row = a["cases"]
            .as_array()
            .expect("cases")
            .iter()
            .find(|c| c["name"] == "jku")
            .expect("the jku case");
        assert_eq!(
            jku_row["key_url"],
            tb(&w, "/keys/(token)").as_str(),
            "{value:#}"
        );
    }
    let job = ran["attacked"]["job"].as_u64().expect("a job ran");
    let (exit, shown) = w.json(&["jobs", "show", &job.to_string()]);
    assert_eq!(exit, 0, "{shown:#}");
    assert!(!shows_any(&shown.to_string(), &tokens), "{shown:#}");
    let id = in_path.to_string();
    quiet(&w.run(&[&["token", "attack", &id][..], &extra[..], &["--plan"]].concat()));
    quiet(&w.run(&["jobs", "show", &job.to_string()]));
}
