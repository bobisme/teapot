//! bn-1645: process tests of `teapot token decode`: a supplied token with no
//! project, `--from` over flows written by the real store writer with no
//! engine, and one run over a live engine logging at `trace` that plants
//! markers in a token's claims and signature and looks for them in every
//! surface (the instrumented log check).
//!
//! Local fixtures only: tokens are made here, flows are written to a
//! temporary project or imported from a HAR written here.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use teapot_core::flow::{Body, Flow, WireBytes};

use crate::exit_codes::{code, stderr, stdout, teapot};
use crate::flows::{flow, spec, store_flows};
use crate::m6_surface::Surface;

pub const SURFACE: Surface = Surface {
    bone: "bn-1645",
    commands: &["token.decode"],
    example_exits: &[
        // A scratch project's flows carry no token.
        ("teapot token decode --from @last", 1),
        ("teapot token decode --from 412 --occurrence 2 --json", 1),
        ("teapot token decode --from 77 --saml", 1),
    ],
    shows_captured: &["token.decode"],
    escape_tested_in: &[(
        "token.decode",
        "m6_5_token.rs: claims_from_the_wire_are_escaped_in_text",
    )],
    real_output: |case| {
        case(
            &[
                "token",
                "decode",
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl",
            ],
            &[0],
        );
        case(&["token", "decode", "--from", "@last"], &[1]);
    },
    printed_as_is: &[("teapot guide tokens", 0)],
    printed_templates: &[
        (
            "teapot token decode --from {} --occurrence 1",
            "crates/teapot/tests/cli/m6_5_token.rs",
        ),
        (
            "teapot token decode --from {} --occurrence {}",
            "crates/teapot/tests/cli/m6_5_token.rs",
        ),
        (
            "teapot token decode --from {} --saml --occurrence 1",
            "crates/teapot/tests/cli/m6_5_token.rs",
        ),
        (
            "teapot token decode --from {} --saml",
            "crates/teapot/tests/cli/m6_5_token.rs",
        ),
        (
            "teapot flows show {}",
            "crates/teapot/tests/cli/m6_5_token.rs",
        ),
    ],
    not_printed: &[],
    ..Surface::EMPTY
};

/// base64url, no padding.
pub fn b64(bytes: &[u8]) -> String {
    teapot_core::codec_text::b64::encode(bytes, true, 1 << 20).expect("small")
}

/// A signed-looking token: `header` and `claims` as JSON, `sig` raw.
pub fn token(header: &Value, claims: &Value, sig: &[u8]) -> String {
    format!(
        "{}.{}.{}",
        b64(header.to_string().as_bytes()),
        b64(claims.to_string().as_bytes()),
        b64(sig)
    )
}

fn hs256(claims: &Value, sig: &[u8]) -> String {
    token(&json!({"alg": "HS256", "typ": "JWT"}), claims, sig)
}

/// `teapot <args>` in `dir`, with private XDG directories and `input` on
/// standard input.
pub fn run_in(dir: &Path, args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_teapot"))
        .args(args)
        .current_dir(dir)
        .env("HOME", dir)
        .env("XDG_RUNTIME_DIR", dir.join("run"))
        .env("XDG_DATA_HOME", dir.join("data"))
        .env("XDG_STATE_HOME", dir.join("state"))
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env_remove("TEAPOT_FORMAT")
        .env_remove("FORMAT")
        .env("NO_COLOR", "1")
        .env("TERM", "xterm")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn teapot");
    child
        .stdin
        .take()
        .expect("piped")
        .write_all(input)
        .expect("write");
    child.wait_with_output().expect("wait")
}

pub fn ok_json(out: &Output) -> Value {
    assert_eq!(code(out), 0, "{}{}", stdout(out), stderr(out));
    serde_json::from_str(stdout(out).trim()).expect("one JSON object")
}

pub fn error_json(out: &Output, exit: i32) -> Value {
    assert_eq!(code(out), exit, "{}{}", stdout(out), stderr(out));
    let v: Value = serde_json::from_str(stderr(out).trim()).expect("JSON error");
    v["error"].clone()
}

#[test]
fn help_says_unverified_and_how_to_pick_a_token() {
    let out = teapot(&["token", "decode", "--help"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let help = stdout(&out);
    for word in [
        "UNVERIFIED",
        "--occurrence",
        "--from",
        "TOKEN|-|@FILE",
        "64 KiB",
    ] {
        assert!(help.contains(word), "{word}: {help}");
    }
    let guide = teapot(&["guide", "tokens"]);
    assert_eq!(code(&guide), 0, "{}", stderr(&guide));
    assert!(stdout(&guide).contains("token decode --from @last --occurrence 2"));
}

#[test]
fn a_supplied_token_decodes_unverified_with_no_project() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sig = b"signature-bytes-1645";
    let t = hs256(
        &json!({"sub": "alice", "exp": 1_700_000_000, "iat": 1_600_000_000}),
        sig,
    );
    let v = ok_json(&run_in(tmp.path(), &["token", "decode", &t, "--json"], b""));
    let d = &v["token"];
    assert_eq!(d["verified"], false);
    assert!(
        d["trust"]
            .as_str()
            .expect("trust")
            .starts_with("UNVERIFIED")
    );
    assert_eq!(d["source"], "supplied");
    assert_eq!(d["alg"], "HS256");
    assert_eq!(d["claims"]["sub"], "alice");
    assert_eq!(d["expires_at"], "2023-11-14T22:13:20Z");
    assert_eq!(d["signature_bytes"], sig.len());
    assert!(d.get("flow").is_none() && d.get("candidates").is_none());
    assert_eq!(v["advice"][0]["type"], "unverified");
    // Neither the token nor its signature is echoed.
    let all = v.to_string();
    assert!(!all.contains(&t) && !all.contains(&b64(sig)), "{all}");

    // Text output says it too.
    let out = run_in(tmp.path(), &["token", "decode", &t], b"");
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(stdout(&out).contains("UNVERIFIED"), "{}", stdout(&out));
    assert!(
        stdout(&out).contains("verified         false"),
        "{}",
        stdout(&out)
    );

    // `-` and `@FILE` read the same token, a trailing newline dropped.
    let v = ok_json(&run_in(
        tmp.path(),
        &["token", "decode", "-", "--json"],
        format!("{t}\n").as_bytes(),
    ));
    assert_eq!(v["token"]["claims"]["sub"], "alice");
    std::fs::write(tmp.path().join("tok.txt"), format!("{t}\r\n")).expect("write");
    let v = ok_json(&run_in(
        tmp.path(),
        &["token", "decode", "@tok.txt", "--json"],
        b"",
    ));
    assert_eq!(v["token"]["claims"]["sub"], "alice");
}

#[test]
fn malformed_and_oversized_tokens_fail_cleanly_without_echo() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let marker = "TESTMARKER1645bad";
    let good = hs256(&json!({"m": marker}), marker.as_bytes());
    let (h, rest) = good.split_once('.').expect("dot");
    let (p, s) = rest.split_once('.').expect("dot");
    let cases: Vec<(String, &str, &str)> = vec![
        (format!("{h}.{p}"), "bad-token", "2 segments"),
        (format!("{good}.{marker}"), "bad-token", "4 segments"),
        (format!("{h}.{p}.{s}.{marker}.x"), "bad-token", "encrypted"),
        (
            format!("{h}.{marker}.{s}"),
            "bad-token",
            "payload segment is not base64url",
        ),
        (
            format!("{h}.bm90anNvbg.{s}"),
            "bad-token",
            "payload is not a JSON object",
        ),
        (
            format!("{marker}!.{p}.{s}"),
            "bad-token",
            "header segment is not base64url",
        ),
        (
            format!("{h}.{p}.{marker}+/"),
            "bad-token",
            "signature segment",
        ),
        (format!("Bearer {good}"), "bad-token", "white space"),
        (
            format!("{}.{p}.{s}", "A".repeat(40_000)),
            "bad-token",
            "decodes to more than 16384 bytes",
        ),
        (
            format!("{good}{}", "A".repeat(64 * 1024)),
            "token-too-large",
            "limit of 65536 bytes",
        ),
    ];
    for (text, reason, says) in &cases {
        for (args, input) in [
            (vec!["token", "decode", text.as_str(), "--json"], &b""[..]),
            (vec!["token", "decode", "-", "--json"], text.as_bytes()),
        ] {
            let out = run_in(tmp.path(), &args, input);
            let e = error_json(&out, 1);
            assert_eq!(e["reason"], *reason, "{says}: {e}");
            let message = e["message"].as_str().expect("message");
            assert!(message.contains(says), "{says}: {message}");
            let all = format!("{}{}", stdout(&out), stderr(&out));
            assert!(!all.contains(marker), "{says}: echoed {all}");
            assert!(!all.contains(&good[..20]), "{says}: echoed the token");
        }
    }
    // Not UTF-8, and nothing given at all.
    let e = error_json(
        &run_in(
            tmp.path(),
            &["token", "decode", "-", "--json"],
            &[0xff, 0xfe],
        ),
        1,
    );
    assert_eq!(e["reason"], "input-not-utf8");
    let e = error_json(&run_in(tmp.path(), &["token", "decode", "--json"], b""), 1);
    assert_eq!(e["reason"], "invalid-arguments");
    assert_eq!(e["fix"], "teapot token decode --from @last");
}

/// The tokens of the flows test: one plain, several in one flow, none.
struct Tokens {
    alice: String,
    cookie: String,
    query: String,
    form: String,
    access: String,
}

fn tokens() -> Tokens {
    let t = |name: &str, alg: &str| {
        token(
            &json!({"alg": alg}),
            &json!({"sub": name, "exp": 1_000}),
            format!("sig-{name}").as_bytes(),
        )
    };
    Tokens {
        alice: t("alice", "HS256"),
        cookie: t("cookie", "RS256"),
        query: t("query", "ES256"),
        form: t("form", "HS512"),
        access: t("access", "PS256"),
    }
}

/// Flow 1: a bearer token. Flow 2: five different tokens in every place.
/// Flow 3: none.
fn token_flows(t: &Tokens) -> Vec<Flow> {
    let one = flow(crate::flows::Spec {
        request_headers: vec![
            (b"host".to_vec(), b"api.example.com".to_vec()),
            (
                b"Authorization".to_vec(),
                format!("Bearer {}", t.alice).into_bytes(),
            ),
        ],
        ..spec("/me")
    });
    let mut two = flow(crate::flows::Spec {
        method: b"POST",
        path: format!("/login?next=/&access_token={}", t.query).into_bytes(),
        request_headers: vec![
            (b"host".to_vec(), b"api.example.com".to_vec()),
            (
                b"Authorization".to_vec(),
                format!("Bearer {}", t.alice).into_bytes(),
            ),
            (
                b"Cookie".to_vec(),
                format!("a=1; sid={}", t.cookie).into_bytes(),
            ),
        ],
        content_type: b"application/json",
        body: format!(r#"{{"access_token":"{}","token_type":"bearer"}}"#, t.access).into_bytes(),
        ..spec("/")
    });
    two.request.body = Some(Body::complete_bytes(
        format!("grant=x&assertion={}", t.form).into_bytes(),
    ));
    let three = flow(spec("/plain"));
    vec![one, two, three]
}

pub fn project_run(root: &Path, args: &[&str]) -> Output {
    let mut all = args.to_vec();
    all.extend(["--project", root.to_str().expect("utf-8"), "--json"]);
    run_in(root.parent().expect("parent"), &all, b"")
}

#[test]
fn a_flows_tokens_are_numbered_and_picked_by_occurrence() {
    let t = tokens();
    let (_tmp, root) = store_flows(&token_flows(&t));
    // One token: taken without --occurrence.
    let v = ok_json(&project_run(&root, &["token", "decode", "--from", "1"]));
    let d = &v["token"];
    assert_eq!(
        (&d["source"], &d["flow"], &d["location"], &d["occurrence"]),
        (
            &json!("flow"),
            &json!(1),
            &json!("request header authorization"),
            &json!(1)
        )
    );
    assert_eq!(d["claims"]["sub"], "alice");
    assert_eq!(d["verified"], false);
    // exp 1000 is long before the flow was sent.
    assert_eq!(d["expired_when_sent"], true);

    // Several different tokens: refused, listed by number and place only.
    let e = error_json(&project_run(&root, &["token", "decode", "--from", "2"]), 1);
    assert_eq!(e["reason"], "ambiguous-token", "{e}");
    assert!(
        e["fix"]
            .as_str()
            .expect("fix")
            .starts_with("teapot token decode --from 2 --occurrence 1 "),
        "{e}"
    );
    let message = e["message"].as_str().expect("message");
    for place in [
        "1 request header authorization (HS256,",
        "2 request cookie sid (RS256,",
        "3 request query access_token (ES256,",
        "4 request body field assertion (HS512,",
        "5 response body json access_token (PS256,",
    ] {
        assert!(message.contains(place), "{place}: {message}");
    }
    for text in [&t.alice, &t.cookie, &t.query, &t.form, &t.access] {
        assert!(!e.to_string().contains(&text[text.len() - 10..]), "{e}");
    }

    // --occurrence picks one; the candidates list them all, without text.
    let v = ok_json(&project_run(
        &root,
        &["token", "decode", "--from", "2", "--occurrence", "4"],
    ));
    let d = &v["token"];
    assert_eq!(d["location"], "request body field assertion");
    assert_eq!(d["claims"]["sub"], "form");
    let candidates = d["candidates"].as_array().expect("candidates");
    assert_eq!(candidates.len(), 5);
    assert_eq!(candidates[3]["selected"], true);
    assert_eq!(candidates[4]["location"], "response body json access_token");
    assert!(!v.to_string().contains(&t.form), "{v}");
    let more = v["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "more-tokens")
        .expect("more-tokens advice");
    assert!(
        more["command"]
            .as_str()
            .expect("command")
            .starts_with("teapot token decode --from 2 --occurrence 1 "),
        "{more}"
    );
    let v = ok_json(&project_run(
        &root,
        &["token", "decode", "--from", "2", "--occurrence", "1"],
    ));
    let more = v["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "more-tokens")
        .expect("more-tokens advice");
    assert!(
        more["command"]
            .as_str()
            .expect("command")
            .starts_with("teapot token decode --from 2 --occurrence 2 "),
        "{more}"
    );
}

#[test]
fn a_flow_without_the_token_asked_for_fails_with_a_fix() {
    let t = tokens();
    let (_tmp, root) = store_flows(&token_flows(&t));
    // Past the end, no token at all, a flow that does not exist.
    let e = error_json(
        &project_run(
            &root,
            &["token", "decode", "--from", "2", "--occurrence", "9"],
        ),
        1,
    );
    assert_eq!(e["reason"], "no-such-occurrence", "{e}");
    let e = error_json(&project_run(&root, &["token", "decode", "--from", "3"]), 1);
    assert_eq!(e["reason"], "no-token", "{e}");
    assert!(
        e["fix"]
            .as_str()
            .expect("fix")
            .starts_with("teapot flows show 3 "),
        "{e}"
    );
    let e = error_json(&project_run(&root, &["token", "decode", "--from", "99"]), 1);
    assert_eq!(e["reason"], "no-such-flow", "{e}");

    // Both ways, or --occurrence with a supplied token.
    let e = error_json(
        &project_run(&root, &["token", "decode", &t.alice, "--from", "1"]),
        1,
    );
    assert_eq!(e["reason"], "invalid-arguments");
    assert!(!e.to_string().contains(&t.alice));
    let e = error_json(
        &project_run(&root, &["token", "decode", &t.alice, "--occurrence", "1"]),
        1,
    );
    assert_eq!(e["reason"], "invalid-arguments");
}

#[test]
fn claims_from_the_wire_are_escaped_in_text() {
    let evil = "\u{1b}]0;pwned\u{7}\u{1b}[2J";
    let t = hs256(&json!({"sub": evil}), b"s");
    let mut one = flow(spec("/"));
    one.request.headers.push(
        b"Authorization".to_vec(),
        format!("Bearer {t}").into_bytes(),
    );
    one.request.line.as_mut().expect("line").target = WireBytes(b"/x".to_vec());
    let (_tmp, root) = store_flows(&[one]);
    let parent = root.parent().expect("parent");
    let out = run_in(
        parent,
        &[
            "token",
            "decode",
            "--from",
            "1",
            "--project",
            root.to_str().expect("utf-8"),
            "--format",
            "text",
        ],
        b"",
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        !text.contains('\u{1b}') && !text.contains('\u{7}'),
        "{text:?}"
    );
    assert!(text.contains("pwned"), "{text}");
}

/// Every file under `dir`, recursively.
pub fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() && !path.is_symlink() {
            out.extend(files_under(&path));
        } else if path.is_file() {
            out.push(path);
        }
    }
    out
}

/// Imports a flow carrying `t` (as a bearer token) and `other` (in the
/// query) from a local HAR; its ID.
pub fn import_tokens(world: &crate::macros_run::World, t: &str, other: &str) -> String {
    let har = json!({"log": {"version": "1.2", "creator": {"name": "test"}, "entries": [{
        "startedDateTime": "2026-11-19T10:00:00Z",
        "request": {"method": "GET", "url": format!("{}/me?id_token={other}", world.tb_origin()),
            "httpVersion": "HTTP/1.1",
            "headers": [{"name": "Authorization", "value": format!("Bearer {t}")}], "bodySize": 0},
        "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1", "headers": [],
            "bodySize": 2, "content": {"size": 2, "text": "ok"}}
    }]}});
    let har_path = world.root().join("tokens.har");
    std::fs::write(&har_path, har.to_string()).expect("har");
    let (exit, imported) = world.json(&["flows", "import", har_path.to_str().expect("utf-8")]);
    assert_eq!(exit, 0, "{imported}");
    imported["import"]["first_flow"]
        .as_u64()
        .expect("first flow")
        .to_string()
}

/// None of `marks` is in the audit log or the engine's logs, and the logs
/// were written at `trace`.
pub fn assert_not_stored(world: &crate::macros_run::World, marks: &[&str]) {
    let audit = format!(
        "{:?}",
        teapot_store::audit::recent(&world.store(), 1000).expect("rows")
    );
    crate::engine_log::settled(|| world.json(&["proxy", "status"]).1);
    let logs: Vec<PathBuf> = files_under(&world.root().join("state/teapot/logs"));
    assert!(!logs.is_empty(), "the engine wrote no log");
    let mut logged = String::new();
    for path in &logs {
        logged.push_str(&String::from_utf8_lossy(&std::fs::read(path).expect("log")));
    }
    assert!(
        logged.contains("TRACE") || logged.contains("trace"),
        "the log is not at trace"
    );
    for s in marks {
        assert!(!audit.contains(s), "the audit log holds {s}: {audit}");
        assert!(!logged.contains(s), "the engine log holds {s}");
    }
}

/// The instrumented check: an engine logging at `trace`, a token whose
/// claims and signature carry markers, every way of giving it (argv,
/// standard input, a file, a flow), the errors, and then the logs, the
/// audit log and every output. The claims marker may appear only in the
/// decoded claims of a successful call's standard output.
#[test]
fn a_token_never_reaches_the_logs_the_audit_log_or_an_error() {
    let world = crate::macros_run::World::with_log(&[], Some("trace"));
    let claim = "TESTMARKER1645claim";
    let sig = "TESTMARKER1645signature";
    let t = hs256(&json!({"sub": claim}), sig.as_bytes());
    let other = hs256(&json!({"sub": format!("{claim}-2")}), sig.as_bytes());
    let sig_text = b64(sig.as_bytes());
    // Everything that must never appear outside a decoded result.
    let secrets = [t.as_str(), sig, sig_text.as_str()];

    let id = import_tokens(&world, &t, &other);
    std::fs::write(world.root().join("tok.txt"), &t).expect("token file");
    let file = format!("@{}", world.root().join("tok.txt").display());
    let bad = format!("{t}.{sig}");

    let mut outputs = Vec::new();
    let mut call = |args: &[&str], input: &[u8], want: i32| {
        let mut cmd = world.command(args);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn");
        child
            .stdin
            .take()
            .expect("piped")
            .write_all(input)
            .expect("write");
        let out = child.wait_with_output().expect("wait");
        assert_eq!(
            code(&out),
            want,
            "{args:?}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        outputs.push((args.join(" "), out));
    };
    for format in ["--json", "--format=text"] {
        call(&["token", "decode", &t, format], b"", 0);
        call(&["token", "decode", "-", format], t.as_bytes(), 0);
        call(&["token", "decode", &file, format], b"", 0);
        call(
            &[
                "token",
                "decode",
                "--from",
                &id,
                "--occurrence",
                "1",
                format,
            ],
            b"",
            0,
        );
        call(&["token", "decode", "--from", &id, format], b"", 1);
        call(&["token", "decode", &bad, format], b"", 1);
        call(&["token", "decode", "-", format], bad.as_bytes(), 1);
        call(&["token", "decode", &t, "--from", &id, format], b"", 1);
    }

    for (args, out) in &outputs {
        let (so, se) = (stdout(out), stderr(out));
        for s in secrets {
            assert!(
                !so.contains(s) && !se.contains(s),
                "{args}: holds a secret:\n{so}\n{se}"
            );
        }
        assert!(!se.contains(claim), "{args}: the claim in stderr: {se}");
        if code(out) == 0 {
            assert!(
                so.contains(claim),
                "{args}: the claims are the output: {so}"
            );
        } else {
            assert!(!so.contains(claim), "{args}: {so}");
        }
    }

    assert_not_stored(&world, &[&t, sig, &sig_text, claim]);
}

// Review cr-2k9x6g (bn-1645 round 1).

/// A flow with these request headers (and `host`), `path`, request body and
/// JSON response body.
fn carrying(headers: &[(&str, &str)], path: &str, request: Option<&str>, response: &str) -> Flow {
    let mut request_headers = vec![(b"host".to_vec(), b"api.example.com".to_vec())];
    request_headers.extend(
        headers
            .iter()
            .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec())),
    );
    let mut f = flow(crate::flows::Spec {
        method: b"POST",
        path: path.as_bytes().to_vec(),
        request_headers,
        content_type: b"application/json",
        body: response.as_bytes().to_vec(),
        ..spec("/")
    });
    if let Some(body) = request {
        f.request.body = Some(Body::complete_bytes(body.as_bytes().to_vec()));
    }
    f
}

fn advice<'a>(v: &'a Value, kind: &str) -> Option<&'a Value> {
    v["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == kind)
}

/// th-17uwuf: a search that dropped something (the 33rd token, a body past
/// 1 MiB, a body cut when captured) never takes a token by itself, even
/// when every token it saw is the same; `--occurrence` still works and says
/// the search was incomplete.
#[test]
fn an_incomplete_search_never_picks_a_token_by_itself() {
    let a = hs256(&json!({"sub": "a"}), b"A");
    let b = hs256(&json!({"sub": "b"}), b"B");
    let bearer = format!("Bearer {a}");
    let names: Vec<String> = (0..32).map(|i| format!("X-T-{i}")).collect();
    let mut many: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), a.as_str())).collect();
    many.push(("X-Last", &b));
    let past = format!("{} {b}", "x".repeat(1024 * 1024));
    let mut cut = carrying(&[("Authorization", &bearer)], "/", None, &b);
    let body = cut
        .response
        .as_mut()
        .and_then(|r| r.body.as_mut())
        .expect("a body");
    body.completeness = teapot_core::flow::Completeness::Truncated;
    body.observed_len = Some(body.captured_len + 100);
    let (_tmp, root) = store_flows(&[
        carrying(&many, "/", None, "ok"),
        carrying(&[("Authorization", &bearer)], "/", None, &past),
        cut,
        carrying(&[("Authorization", &bearer)], "/", None, "ok"),
    ]);
    // Flow 1 (33 tokens) is refused whole: `a_flow_past_the_cap_is_refused_whole`.
    for (id, why) in [
        ("2", "the response body was not read whole"),
        ("3", "the response body was not read whole"),
    ] {
        let e = error_json(&project_run(&root, &["token", "decode", "--from", id]), 1);
        assert_eq!(e["reason"], "token-search-incomplete", "{id}: {e}");
        let message = e["message"].as_str().expect("message");
        for says in [why, "not every token", "could be checked", "--occurrence N"] {
            assert!(message.contains(says), "{id}: {says}: {message}");
        }
        let fix = format!("teapot token decode --from {id} --occurrence 1 ");
        assert!(e["fix"].as_str().expect("fix").starts_with(&fix), "{e}");
        assert!(!e.to_string().contains(&a) && !e.to_string().contains(&b));

        let v = ok_json(&project_run(
            &root,
            &["token", "decode", "--from", id, "--occurrence", "1"],
        ));
        assert_eq!(v["token"]["claims"]["sub"], "a", "{id}");
        assert_eq!(v["token"]["search_complete"], false, "{id}");
        let gaps = v["token"]["search_gaps"].to_string();
        assert!(gaps.contains(why), "{id}: {gaps}");
        assert!(advice(&v, "search-incomplete").is_some(), "{id}: {v}");
    }
    // An occurrence past what an incomplete search read may exist beyond it
    // (review cr-jco7cx round 2): not "no such occurrence".
    let e = error_json(
        &project_run(
            &root,
            &["token", "decode", "--from", "2", "--occurrence", "2"],
        ),
        1,
    );
    assert_eq!(e["reason"], "token-search-incomplete", "{e}");
    assert!(
        e["message"]
            .as_str()
            .expect("message")
            .contains("at least 1"),
        "{e}"
    );
    let e = error_json(
        &project_run(
            &root,
            &["token", "decode", "--from", "4", "--occurrence", "2"],
        ),
        1,
    );
    assert_eq!(e["reason"], "no-such-occurrence", "{e}");
    // A complete search says so.
    let v = ok_json(&project_run(&root, &["token", "decode", "--from", "4"]));
    assert_eq!(v["token"]["search_complete"], true);
    assert!(v["token"].get("search_gaps").is_none() && advice(&v, "search-incomplete").is_none());
}

/// A token whose header and claims are the JSON text given, as written (a
/// key twice stays twice), and whose signature is `sig`.
fn raw_token(header: &str, claims: &str, sig: &[u8]) -> String {
    format!(
        "{}.{}.{}",
        b64(header.as_bytes()),
        b64(claims.as_bytes()),
        b64(sig)
    )
}

const DUP_MARKER: &str = "TESTMARKER7tob";

/// The refused tokens: a name, and the token (a key twice in the header's
/// `b64`, `crit` or `alg`, or in the claims; a marker in the claims and the
/// signature, so an echo would show).
fn duplicate_tokens() -> Vec<(&'static str, String)> {
    let sig = format!("{DUP_MARKER}-sig");
    let claims = format!(r#"{{"m":"{DUP_MARKER}","sub":"a"}}"#);
    let twice = format!(r#"{{"m":"{DUP_MARKER}","sub":"a","sub":"admin"}}"#);
    [
        ("b64", r#"{"alg":"HS256","b64":false,"b64":true}"#, &claims),
        (
            "crit",
            r#"{"alg":"HS256","crit":["exp"],"crit":[]}"#,
            &claims,
        ),
        ("alg", r#"{"alg":"none","alg":"HS256"}"#, &claims),
        ("claim", r#"{"alg":"HS256"}"#, &twice),
    ]
    .into_iter()
    .map(|(name, header, claims)| (name, raw_token(header, claims, sig.as_bytes())))
    .collect()
}

/// A failed run that refused `text` for a duplicate key, said so and held
/// no byte of the token.
fn assert_refused(out: &Output, what: &str, text: &str) {
    let e = error_json(out, 1);
    assert_eq!(e["reason"], "duplicate-key", "{what}: {e}");
    let message = e["message"].as_str().expect("message");
    assert!(message.contains("a duplicate key"), "{what}: {message}");
    assert!(
        e["fix"].as_str().is_some_and(|f| f.starts_with("teapot ")),
        "{what}: {e}"
    );
    let all = format!("{}{}", stdout(out), stderr(out));
    let sig_text = b64(format!("{DUP_MARKER}-sig").as_bytes());
    for secret in [DUP_MARKER, text, sig_text.as_str()] {
        assert!(!all.contains(secret), "{what}: echoed {all}");
    }
}

/// bn-7tob: a key twice in the header or the claims is refused by `token
/// decode` as `token edit` and `token sign` refuse it: one reason,
/// `duplicate-key`, whether the token is given as text or on standard
/// input, and no byte of the token in the error. Before, the last of two
/// `b64`, `crit` or `alg` won and a header with `b64` false then true
/// passed the unsupported-header check.
#[test]
fn a_duplicate_key_refuses_decode_of_a_supplied_token() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for (name, text) in duplicate_tokens() {
        let by_text = run_in(tmp.path(), &["token", "decode", &text, "--json"], b"");
        assert_refused(&by_text, name, &text);
        let args = ["token", "decode", "-", "--json"];
        assert_refused(&run_in(tmp.path(), &args, text.as_bytes()), name, &text);
    }
}

/// bn-7tob: the same tokens found in a flow (a bearer token, a JSON
/// response body) are refused for the same reason; beside a good token the
/// search is incomplete and says why.
#[test]
fn a_duplicate_key_refuses_decode_from_a_flow() {
    let bad = duplicate_tokens();
    let good = hs256(&json!({"sub": "good"}), b"G");
    let bearer = |t: &str| format!("Bearer {t}");
    let mut flows: Vec<Flow> = bad
        .iter()
        .map(|(_, t)| carrying(&[("Authorization", &bearer(t))], "/", None, "ok"))
        .collect();
    let body = format!(r#"{{"id_token":"{}"}}"#, bad[0].1);
    flows.push(carrying(&[], "/", None, &body));
    let cookie = format!("sid={}", bad[2].1);
    flows.push(carrying(
        &[("Authorization", &bearer(&good)), ("Cookie", &cookie)],
        "/",
        None,
        "ok",
    ));
    let (_tmp, root) = store_flows(&flows);
    for (i, (name, text)) in bad.iter().enumerate() {
        let id = (i + 1).to_string();
        for extra in [&[][..], &["--occurrence", "1"][..]] {
            let mut args = vec!["token", "decode", "--from", id.as_str()];
            args.extend(extra);
            let out = project_run(&root, &args);
            assert_refused(&out, &format!("{name} from flow {id} {extra:?}"), text);
            let said = e_message(&out);
            assert!(said.contains("not decodable"), "{name}: {said}");
        }
    }
    let out = project_run(&root, &["token", "decode", "--from", "5"]);
    assert_refused(&out, "a response body", &bad[0].1);

    // Beside a good token: none is taken by itself; `--occurrence 1` is
    // the good one, and the output says the search was not complete.
    let e = error_json(&project_run(&root, &["token", "decode", "--from", "6"]), 1);
    assert_eq!(e["reason"], "token-search-incomplete", "{e}");
    let message = e["message"].as_str().expect("message");
    for says in ["not decodable", "duplicate-key", "--occurrence N"] {
        assert!(message.contains(says), "{says}: {message}");
    }
    assert!(!e.to_string().contains(DUP_MARKER) && !e.to_string().contains(&good));
    let args = ["token", "decode", "--from", "6", "--occurrence", "1"];
    let v = ok_json(&project_run(&root, &args));
    assert_eq!(v["token"]["claims"]["sub"], "good");
    assert_eq!(v["token"]["search_complete"], false);
    let gaps = v["token"]["search_gaps"].to_string();
    assert!(gaps.contains("duplicate-key"), "{v}");
    assert!(advice(&v, "search-incomplete").is_some(), "{v}");
}

const WITHHELD: &str = "(withheld: may hold a token)";

/// th-c0pee9 and th-3gd0gh (bn-7tob round 1): text that decodes only part
/// way is no token and never blocks a valid one; a token the decoder
/// refuses is still a credential, withheld from the chosen token's decoded
/// fields by `decode` and by `edit`.
#[test]
fn a_refused_token_neither_blocks_a_good_one_nor_leaks() {
    let good = hs256(&json!({"sub": "good"}), b"G");
    // Duplicate header, then a signature that is not base64.
    let junk = format!(
        "{}.{}.a",
        b64(br#"{"alg":"HS256","alg":"HS256"}"#),
        b64(b"{}")
    );
    // A whole token that is refused (duplicate header), and one that
    // holds its text in a claim and as a key.
    let refused = raw_token(r#"{"alg":"HS256","alg":"HS256"}"#, "{}", b"sig");
    let holder = hs256(&json!({"act": refused, refused.clone(): 1}), b"A");
    let bearer = |t: &str| format!("Bearer {t}");
    let cookie = format!("sid={junk}");
    let both = format!("sid={refused}");
    let (_tmp, root) = store_flows(&[
        carrying(
            &[("Authorization", &bearer(&good)), ("Cookie", &cookie)],
            "/",
            None,
            "ok",
        ),
        carrying(
            &[("Authorization", &bearer(&holder)), ("Cookie", &both)],
            "/",
            None,
            "ok",
        ),
    ]);
    // Junk is not a token: the good one is taken by itself, search complete.
    let v = ok_json(&project_run(&root, &["token", "decode", "--from", "1"]));
    assert_eq!(v["token"]["claims"]["sub"], "good");
    assert_eq!(v["token"]["search_complete"], true, "{v}");
    assert!(advice(&v, "search-incomplete").is_none(), "{v}");

    // The refused token is not taken by itself, nor listed, and its text
    // never shows in the chosen token's fields.
    let e = error_json(&project_run(&root, &["token", "decode", "--from", "2"]), 1);
    assert_eq!(e["reason"], "token-search-incomplete", "{e}");
    assert!(!e.to_string().contains(&refused), "{e}");
    let out = project_run(
        &root,
        &["token", "decode", "--from", "2", "--occurrence", "1"],
    );
    let said = format!("{}{}", stdout(&out), stderr(&out));
    let v = ok_json(&out);
    assert_eq!(v["token"]["claims"]["act"], WITHHELD, "{v}");
    assert!(v["token"]["claims"].get(refused.as_str()).is_none(), "{v}");
    assert!(!said.contains(&refused), "decode leaked the refused token");
    let args = [
        "token",
        "edit",
        "--from",
        "2",
        "--occurrence",
        "1",
        "--set",
        "/x=1",
    ];
    let out = project_run(&root, &args);
    let said = format!("{}{}", stdout(&out), stderr(&out));
    let v = ok_json(&out);
    assert_eq!(v["token"]["claims"]["act"], WITHHELD, "{v}");
    assert!(!said.contains(&refused), "edit leaked the refused token");
}

/// th-x4dw2z: nesting past 32 levels is `bad-token` (not `duplicate-key`)
/// as text and in a flow.
#[test]
fn nesting_past_the_bound_is_a_bad_token() {
    let deep = |n: usize| format!("{}1{}", r#"{"a":"#.repeat(n), "}".repeat(n));
    let fits = raw_token(r#"{"alg":"HS256"}"#, &deep(32), b"s");
    let past = raw_token(r#"{"alg":"HS256"}"#, &deep(33), b"s");
    let tmp = tempfile::tempdir().expect("tempdir");
    let ok = run_in(tmp.path(), &["token", "decode", &fits, "--json"], b"");
    assert_eq!(code(&ok), 0, "{}", stderr(&ok));
    let e = error_json(
        &run_in(tmp.path(), &["token", "decode", &past, "--json"], b""),
        1,
    );
    assert_eq!(e["reason"], "bad-token", "{e}");
    assert!(!e.to_string().contains(&past), "{e}");
    let flow = carrying(
        &[("Authorization", &format!("Bearer {past}"))],
        "/",
        None,
        "ok",
    );
    let (_tmp, root) = store_flows(&[flow]);
    let e = error_json(&project_run(&root, &["token", "decode", "--from", "1"]), 1);
    assert_eq!(e["reason"], "bad-token", "{e}");
    assert!(
        e["message"]
            .as_str()
            .is_some_and(|m| m.contains("nested too deep"))
    );
    assert!(!e.to_string().contains(&past), "{e}");
}

/// A refused token (a duplicate `alg`), distinct for each `n`.
fn refused_n(n: usize) -> String {
    raw_token(
        &format!(r#"{{"alg":"HS256","alg":"HS256","kid":"{n}"}}"#),
        "{}",
        b"sig",
    )
}

/// th-3gd0gh (bn-7tob round 2): a list of texts to withhold that is cut at
/// a cap must fail closed. A flow with more than 32 tokens, valid or
/// refused, is refused whole (decode, with or without `--occurrence`, and
/// edit) so the 33rd cannot show in a chosen token's fields; exactly 32
/// still works, and withholds every one.
#[test]
fn a_flow_past_the_cap_is_refused_whole() {
    let distinct = |n: usize| hs256(&json!({"sub": n}), b"s");
    let names: Vec<String> = (0..33).map(|i| format!("X-T-{i}")).collect();
    let valid: Vec<String> = (0..33).map(distinct).collect();
    let pairs = |count: usize| -> Vec<(&str, &str)> {
        names
            .iter()
            .zip(&valid)
            .take(count)
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect()
    };
    let cookies = |from: usize, to: usize| {
        (from..to)
            .map(|i| format!("c{i}={}", refused_n(i)))
            .collect::<Vec<_>>()
            .join("; ")
    };
    // The holder's claims hold the text of the last refused token.
    let holder = |last: usize| hs256(&json!({"act": refused_n(last)}), b"A");
    let bearer = |t: &str| format!("Bearer {t}");
    let (h33, h32) = (holder(32), holder(31));
    let (c33, c32) = (cookies(0, 33), cookies(0, 32));
    let (_tmp, root) = store_flows(&[
        carrying(&pairs(33), "/", None, "ok"),
        carrying(&pairs(32), "/", None, "ok"),
        carrying(
            &[("Authorization", &bearer(&h33)), ("Cookie", &c33)],
            "/",
            None,
            "ok",
        ),
        carrying(
            &[("Authorization", &bearer(&h32)), ("Cookie", &c32)],
            "/",
            None,
            "ok",
        ),
    ]);
    let refused_whole = |id: &str, extra: &[&str], leak: &str| {
        for command in ["decode", "edit"] {
            let mut args = vec!["token", command, "--from", id];
            args.extend(extra);
            if command == "edit" {
                args.extend(["--set", "/x=1"]);
            }
            let out = project_run(&root, &args);
            let e = error_json(&out, 1);
            assert_eq!(e["reason"], "token-search-incomplete", "{id} {args:?}: {e}");
            let message = e["message"].as_str().expect("message");
            assert!(
                message.contains("too many tokens to withhold safely"),
                "{message}"
            );
            let said = format!("{}{}", stdout(&out), stderr(&out));
            assert!(!said.contains(leak), "{id} {args:?}: leaked");
        }
    };
    // 33 valid tokens, 33 refused ones: refused whole, picked or not.
    refused_whole("1", &[], &valid[0]);
    refused_whole("1", &["--occurrence", "1"], &valid[32]);
    refused_whole("3", &["--occurrence", "1"], &refused_n(32));
    refused_whole("3", &[], &refused_n(32));

    // Exactly 32 of each: still works, every other token withheld.
    let v = ok_json(&project_run(
        &root,
        &["token", "decode", "--from", "2", "--occurrence", "1"],
    ));
    assert_eq!(v["token"]["claims"]["sub"], 0);
    assert_eq!(v["token"]["search_complete"], true, "{v}");
    let out = project_run(
        &root,
        &["token", "decode", "--from", "4", "--occurrence", "1"],
    );
    let said = format!("{}{}", stdout(&out), stderr(&out));
    let v = ok_json(&out);
    assert_eq!(v["token"]["claims"]["act"], WITHHELD, "{v}");
    assert!(
        !said.contains(&refused_n(31)),
        "leaked the 32nd refused token"
    );
}

/// The message of a failed run's JSON error.
fn e_message(out: &Output) -> String {
    let v: Value = serde_json::from_str(stderr(out).trim()).expect("JSON error");
    v["error"]["message"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// `header.claims.signature` with each segment padded to a whole group.
fn padded(header: &[u8], claims: &[u8], sig: &[u8]) -> String {
    let pad = |b: &[u8]| {
        let text = b64(b);
        let n = (4 - text.len() % 4) % 4;
        text + &"=".repeat(n)
    };
    format!("{}.{}.{}", pad(header), pad(claims), pad(sig))
}

/// th-1ehk6m: every spelling `token decode` accepts is found next to a
/// bearer token, so the two make the call ambiguous rather than the bearer
/// token being taken alone.
#[test]
fn every_spelling_the_decoder_accepts_is_found() {
    let a = hs256(&json!({"sub": "a"}), b"A");
    let bearer = format!("Bearer {a}");
    let b = hs256(&json!({"sub": "b"}), b"B");
    let pad = padded(br#"{"alg":"HS256"}"#, br#"{"sub":"b"}"#, b"B");
    assert!(pad.contains("=.") && pad.ends_with("=="));
    let big = hs256(&json!({"sub": "b", "pad": "A".repeat(6200)}), b"B");
    assert!(big.len() > 8 * 1024);
    let spaced = format!(
        "{}.{}.{}",
        b64(br#"{ "alg": "HS256" }"#),
        b64(br#"{"sub":"b"}"#),
        b64(b"B")
    );
    assert!(spaced.starts_with("eyAi"));
    let pct = b.replace('.', "%2E");
    let cases: Vec<(Flow, &str)> = vec![
        (
            carrying(
                &[("Authorization", &bearer)],
                &format!("/?t={pad}"),
                None,
                "ok",
            ),
            "request query t",
        ),
        (
            carrying(
                &[("Authorization", &bearer)],
                &format!("/?t={pct}"),
                None,
                "ok",
            ),
            "request query t",
        ),
        (
            carrying(
                &[("Authorization", &bearer)],
                "/",
                Some(&format!("t={pct}")),
                "ok",
            ),
            "request body field t",
        ),
        (
            carrying(
                &[("Authorization", &bearer)],
                "/",
                None,
                &format!(r#"{{"t":"{}"}}"#, b.replace('.', "\\u002e")),
            ),
            "response body json t",
        ),
        (
            carrying(
                &[("Authorization", &bearer), ("X-Big", &big)],
                "/",
                None,
                "ok",
            ),
            "request header x-big",
        ),
        (
            carrying(
                &[("Authorization", &bearer), ("X-Sp", &spaced)],
                "/",
                None,
                "ok",
            ),
            "request header x-sp",
        ),
    ];
    let (places, flows): (Vec<&str>, Vec<Flow>) = cases.into_iter().map(|(f, p)| (p, f)).unzip();
    let (_tmp, root) = store_flows(&flows);
    for (i, place) in places.iter().enumerate() {
        let id = (i + 1).to_string();
        let e = error_json(&project_run(&root, &["token", "decode", "--from", &id]), 1);
        assert_eq!(e["reason"], "ambiguous-token", "{place}: {e}");
        let message = e["message"].as_str().expect("message");
        assert!(
            message.contains(&format!("2 {place} (")),
            "{place}: {message}"
        );
        let v = ok_json(&project_run(
            &root,
            &["token", "decode", "--from", &id, "--occurrence", "2"],
        ));
        assert_eq!(v["token"]["claims"]["sub"], "b", "{place}");
        assert_eq!(v["token"]["search_complete"], true, "{place}");
    }
}

/// th-2tk66f: a successful call shows no wire text but the chosen token's
/// own header and claims. Token A is the bearer token; B's `alg` is A's
/// text; A is a cookie name, a query name and a JSON key next to B. A's
/// text appears in no output of `--occurrence 1` (A itself) or of
/// `--occurrence N` for B.
#[test]
fn no_other_tokens_text_reaches_a_successful_output() {
    let a = hs256(&json!({"sub": "a"}), b"A-signature");
    let b = hs256(&json!({"sub": "b"}), b"B");
    let b_alg = token(&json!({"alg": a, "typ": a}), &json!({"sub": "b"}), b"B");
    let bearer = format!("Bearer {a}");
    let pair = format!("{a}={b}");
    let (_tmp, root) = store_flows(&[
        carrying(
            &[("Authorization", &bearer), ("X-Other", &b_alg)],
            "/",
            None,
            "ok",
        ),
        carrying(
            &[("Authorization", &bearer), ("Cookie", &pair)],
            "/",
            None,
            "ok",
        ),
        carrying(
            &[("Authorization", &bearer)],
            &format!("/?{pair}"),
            Some(&pair),
            &format!(r#"{{"{a}": "{b}"}}"#),
        ),
    ]);
    let (_, rest) = a.split_once('.').expect("dot");
    let (claims, sig) = rest.split_once('.').expect("dot");
    let parent = root.parent().expect("parent");
    let project = root.to_str().expect("utf-8");
    for id in ["1", "2", "3"] {
        let v = ok_json(&project_run(
            &root,
            &["token", "decode", "--from", id, "--occurrence", "1"],
        ));
        let count = v["token"]["candidates"]
            .as_array()
            .expect("candidates")
            .len();
        for n in 1..=count {
            let n = n.to_string();
            for format in ["json", "text"] {
                let args = [
                    "token",
                    "decode",
                    "--from",
                    id,
                    "--occurrence",
                    &n,
                    "--project",
                    project,
                    "--format",
                    format,
                ];
                let out = run_in(parent, &args, b"");
                assert_eq!(code(&out), 0, "{args:?}: {}", stderr(&out));
                let all = format!("{}{}", stdout(&out), stderr(&out));
                for s in [a.as_str(), claims, sig] {
                    assert!(
                        !all.contains(s),
                        "flow {id} #{n} {format}: holds A's text:\n{all}"
                    );
                }
            }
        }
    }
    let v = ok_json(&project_run(
        &root,
        &["token", "decode", "--from", "1", "--occurrence", "2"],
    ));
    assert_eq!(
        (&v["token"]["alg"], &v["token"]["candidates"][1]["alg"]),
        (&json!("other"), &json!("other"))
    );
    assert_eq!(v["token"]["typ"], "(withheld: may hold a token)");
    // B's own header holds A, another candidate: withheld there too.
    assert_eq!(v["token"]["header"]["alg"], "(withheld: may hold a token)");
    assert_eq!(v["token"]["header"]["typ"], "(withheld: may hold a token)");
    let v = ok_json(&project_run(
        &root,
        &["token", "decode", "--from", "2", "--occurrence", "1"],
    ));
    let at: Vec<&str> = v["token"]["candidates"]
        .as_array()
        .expect("candidates")
        .iter()
        .map(|c| c["location"].as_str().expect("location"))
        .collect();
    assert!(
        at.contains(&"request cookie (withheld: may hold a token)"),
        "{at:?}"
    );
}

/// th-3hbqlt: the documented trailing newline is dropped before the size
/// check, so a token of exactly 64 KiB is read from `-` and `@FILE` with
/// one; a byte more is still refused.
#[test]
fn the_largest_token_is_read_with_its_newline() {
    let tmp = tempfile::tempdir().expect("tempdir");
    // 16384 + 16384 + 16381 bytes: 21846 + 21846 + 21842 characters.
    let t = token(
        &json!({"alg": "HS256", "pad": "A".repeat(16_360)}),
        &json!({"pad": "B".repeat(16_374)}),
        &[7; 16_381],
    );
    assert_eq!(t.len(), 64 * 1024);
    let file = tmp.path().join("big.txt");
    for end in ["\n", "\r\n"] {
        std::fs::write(&file, format!("{t}{end}")).expect("write");
        for (args, input) in [
            (["token", "decode", "-", "--json"], format!("{t}{end}")),
            (["token", "decode", "@big.txt", "--json"], String::new()),
        ] {
            let v = ok_json(&run_in(tmp.path(), &args, input.as_bytes()));
            assert_eq!(v["token"]["signature_bytes"], 16_381, "{args:?}");
        }
    }
    let over = format!("{t}A\n");
    let e = error_json(
        &run_in(
            tmp.path(),
            &["token", "decode", "-", "--json"],
            over.as_bytes(),
        ),
        1,
    );
    assert_eq!(e["reason"], "token-too-large", "{e}");
}

// Review cr-2k9x6g round 2. A = e30.e30.cw and B = e30.e30.dA are the
// reviewer's tokens ({} header, {} claims, a 1-byte signature).
const A: &str = "e30.e30.cw";

/// th-1ehk6m: a body that is a bare JSON string (with escaped dots, and
/// with leading white space) is read unescaped, on either side.
#[test]
fn a_json_string_body_is_read_unescaped() {
    let bearer = format!("Bearer {A}");
    let mut flows = Vec::new();
    for body in [r#""e30\u002ee30\u002edA""#, " \n\"e30\\u002ee30\\u002edA\""] {
        flows.push(carrying(
            &[("Authorization", &bearer)],
            "/",
            Some(body),
            "ok",
        ));
        flows.push(carrying(&[("Authorization", &bearer)], "/", None, body));
    }
    let (_tmp, root) = store_flows(&flows);
    for (id, place) in [
        ("1", "request body json"),
        ("2", "response body json"),
        ("3", "request body json"),
        ("4", "response body json"),
    ] {
        let e = error_json(&project_run(&root, &["token", "decode", "--from", id]), 1);
        assert_eq!(e["reason"], "ambiguous-token", "{id}: {e}");
        let message = e["message"].as_str().expect("message");
        assert!(message.contains(&format!("2 {place} (")), "{id}: {message}");
    }
}

/// th-2tk66f: a label is withheld by a plain textual test, so A with one
/// base64url character glued before or after it never shows, in a query,
/// cookie or form name, a JSON key or `typ`.
#[test]
fn a_token_glued_to_a_name_never_shows() {
    let bearer = format!("Bearer {A}");
    let typ = token(
        &json!({"alg": "HS256", "typ": format!("x{A}y")}),
        &json!({}),
        b"T",
    );
    let (_tmp, root) = store_flows(&[
        // The reviewer's input.
        carrying(
            &[("Authorization", &bearer)],
            "/?xe30.e30.cw=e30.e30.dA",
            None,
            "ok",
        ),
        carrying(
            &[
                ("Authorization", &bearer),
                ("Cookie", "xe30.e30.cw=e30.e30.dA; e30.e30.cwz=e30.e30.dB"),
            ],
            "/",
            Some("xe30.e30.cw=e30.e30.dC&e30.e30.cwz=e30.e30.dD"),
            r#"{"xe30.e30.cw": "e30.e30.dE", "e30.e30.cwz": "e30.e30.dF"}"#,
        ),
        carrying(
            &[("Authorization", &bearer), ("X-Typ", &typ)],
            "/",
            None,
            "ok",
        ),
    ]);
    let parent = root.parent().expect("parent");
    let project = root.to_str().expect("utf-8");
    for id in ["1", "2", "3"] {
        let v = ok_json(&project_run(
            &root,
            &["token", "decode", "--from", id, "--occurrence", "1"],
        ));
        let count = v["token"]["candidates"]
            .as_array()
            .expect("candidates")
            .len();
        assert!(count >= 2, "{v}");
        for n in 1..=count {
            let n = n.to_string();
            for format in ["json", "text"] {
                let args = [
                    "token",
                    "decode",
                    "--from",
                    id,
                    "--occurrence",
                    &n,
                    "--project",
                    project,
                    "--format",
                    format,
                ];
                let out = run_in(parent, &args, b"");
                assert_eq!(code(&out), 0, "{args:?}: {}", stderr(&out));
                let all = format!("{}{}", stdout(&out), stderr(&out));
                assert!(!all.contains(A), "flow {id} #{n} {format}: shows A:\n{all}");
            }
        }
    }
    let v = ok_json(&project_run(
        &root,
        &["token", "decode", "--from", "1", "--occurrence", "2"],
    ));
    assert_eq!(
        v["token"]["location"],
        "request query (withheld: may hold a token)"
    );
    let v = ok_json(&project_run(
        &root,
        &["token", "decode", "--from", "3", "--occurrence", "2"],
    ));
    assert_eq!(v["token"]["typ"], "(withheld: may hold a token)");
    assert_eq!(v["token"]["header"]["typ"], "(withheld: may hold a token)");
}

/// th-3s60yx: the same token in two cookies is two occurrences, so
/// `--occurrence 2` is the second cookie, not the response's token.
#[test]
fn the_same_token_in_two_cookies_is_two_occurrences() {
    let cookie = format!("first={A}; second={A}");
    let (_tmp, root) = store_flows(&[carrying(&[("Cookie", &cookie)], "/", None, "e30.e30.dA")]);
    let v = ok_json(&project_run(
        &root,
        &["token", "decode", "--from", "1", "--occurrence", "2"],
    ));
    assert_eq!(v["token"]["location"], "request cookie second", "{v}");
    let at: Vec<&str> = v["token"]["candidates"]
        .as_array()
        .expect("candidates")
        .iter()
        .map(|c| c["location"].as_str().expect("location"))
        .collect();
    assert_eq!(
        at,
        [
            "request cookie first",
            "request cookie second",
            "response body"
        ]
    );
}

/// bn-1d8ix: the listing reads every view the search reads, so a token
/// behind base64 is a candidate. It is numbered after the tokens the
/// percent views show (an older version's number still names the same
/// token), and its text, behind base64 too, is withheld from the chosen
/// token's claims as another candidate's.
#[test]
fn a_token_behind_base64_is_a_candidate_numbered_last() {
    let hidden = hs256(&json!({"sub": "hidden"}), b"H");
    let wrapped = b64(hidden.as_bytes());
    let t = hs256(&json!({"sub": "alice", "ref": wrapped}), b"S");
    let (_tmp, root) = store_flows(&[carrying(
        &[
            ("X-Blob", &wrapped),
            ("Authorization", &format!("Bearer {t}")),
        ],
        "/",
        None,
        A,
    )]);
    let out = project_run(
        &root,
        &["token", "decode", "--from", "1", "--occurrence", "1"],
    );
    let v = ok_json(&out);
    let at: Vec<&str> = v["token"]["candidates"]
        .as_array()
        .expect("candidates")
        .iter()
        .map(|c| c["location"].as_str().expect("location"))
        .collect();
    assert_eq!(
        at,
        [
            "request header authorization",
            "response body",
            "request header x-blob, encoded",
        ]
    );
    assert_eq!(v["token"]["location"], "request header authorization");
    assert_eq!(v["token"]["claims"]["sub"], "alice");
    assert_eq!(v["token"]["claims"]["ref"], "(withheld: may hold a token)");
    let shown = String::from_utf8_lossy(&out.stdout);
    assert!(
        !shown.contains(&hidden) && !shown.contains(&wrapped),
        "{shown}"
    );
    // The one behind base64 is taken by its number.
    let v = ok_json(&project_run(
        &root,
        &["token", "decode", "--from", "1", "--occurrence", "3"],
    ));
    assert_eq!(v["token"]["claims"]["sub"], "hidden");
    assert_eq!(v["token"]["location"], "request header x-blob, encoded");
}

/// Lead ruling before round 3: the chosen token's own claims are shown as
/// decoded (a URL issuer, a host audience, an address, a token nested in
/// them that is not a candidate), supplied or taken from a flow beside
/// another token; only another candidate's text is withheld.
#[test]
fn the_chosen_tokens_own_claims_are_shown_as_decoded() {
    let nested = hs256(&json!({"sub": "inner"}), b"N");
    let claims = json!({
        "iss": "https://auth.example.com/",
        "aud": "api.example.com",
        "email": "alice@example.com",
        "act": nested,
    });
    let t = hs256(&claims, b"S");
    let tmp = tempfile::tempdir().expect("tempdir");
    let v = ok_json(&run_in(tmp.path(), &["token", "decode", &t, "--json"], b""));
    assert_eq!(v["token"]["claims"], claims, "supplied");
    let (_tmp, root) = store_flows(&[carrying(
        &[("Authorization", &format!("Bearer {t}"))],
        "/",
        None,
        A,
    )]);
    let v = ok_json(&project_run(
        &root,
        &["token", "decode", "--from", "1", "--occurrence", "1"],
    ));
    assert_eq!(v["token"]["claims"], claims, "from a flow");
    assert_eq!(v["token"]["candidates"].as_array().map(Vec::len), Some(2));
}

/// Review cr-2k9x6g round 3 (th-3qbymz): the reviewer's complete flow whose
/// plain response body is `e30.e30.cw ` 95,325 times (about 1 MiB) is
/// refused as incomplete at the 33rd token, promptly. The decode count is
/// bounded in `teapot_core::token::select`'s
/// `a_body_of_one_token_repeated_stops_at_the_cap`.
#[test]
fn a_body_of_one_token_repeated_is_refused_promptly() {
    let body = "e30.e30.cw ".repeat(95_325);
    let (_tmp, root) = store_flows(&[carrying(&[], "/", None, &body)]);
    let started = std::time::Instant::now();
    let out = project_run(&root, &["token", "decode", "--from", "1"]);
    let took = started.elapsed();
    let e = error_json(&out, 1);
    assert_eq!(e["reason"], "token-search-incomplete", "{e}");
    assert!(
        e["message"]
            .as_str()
            .expect("message")
            .contains("more than 32 tokens"),
        "{e}"
    );
    // The whole process, start-up included; the search itself is timed
    // under 1 s in the core test.
    assert!(took < std::time::Duration::from_secs(5), "{took:?}");
}

// bn-1hm9b: SAML messages in `token decode --from`.

const SAML_NS: &str = "xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"";

fn saml_response(name: &str) -> String {
    format!(
        "<samlp:Response {SAML_NS} ID=\"r1\" Destination=\"https://sp.test/acs\">\
         <saml:Issuer>https://idp.test</saml:Issuer>\
         <saml:Assertion ID=\"a1\"><ds:Signature><ds:SignedInfo><ds:Reference URI=\"#a1\"/></ds:SignedInfo><ds:SignatureValue>SIGSECRET</ds:SignatureValue></ds:Signature>\
         <saml:Subject><saml:NameID>{name}</saml:NameID></saml:Subject>\
         <saml:Conditions NotOnOrAfter=\"2026-12-01T10:05:00Z\"><saml:AudienceRestriction><saml:Audience>https://sp.test</saml:Audience></saml:AudienceRestriction></saml:Conditions>\
         </saml:Assertion></samlp:Response>"
    )
}

fn url_b64(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .encode(bytes)
        .bytes()
        .map(|b| match b {
            b'+' => "%2B".to_owned(),
            b'/' => "%2F".to_owned(),
            b'=' => "%3D".to_owned(),
            b => char::from(b).to_string(),
        })
        .collect()
}

fn deflated(xml: &str) -> Vec<u8> {
    let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    e.write_all(xml.as_bytes()).expect("write");
    e.finish().expect("finish")
}

/// Flow 1: redirect binding in the query. Flow 2: POST binding in a form.
/// Flow 3: a bearer JWT and a SAML form. Flow 4: a DOCTYPE bomb.
fn saml_flows() -> Vec<Flow> {
    let redirect = flow(crate::flows::Spec {
        path: format!(
            "/sso?SAMLResponse={}&RelayState=r",
            url_b64(&deflated(&saml_response("alice")))
        )
        .into_bytes(),
        ..spec("/")
    });
    let mut post = flow(crate::flows::Spec {
        method: b"POST",
        ..spec("/acs")
    });
    post.request.headers.push(
        b"Content-Type".to_vec(),
        b"application/x-www-form-urlencoded".to_vec(),
    );
    post.request.body = Some(Body::complete_bytes(
        format!("SAMLResponse={}", url_b64(saml_response("bob").as_bytes())).into_bytes(),
    ));
    let jwt = hs256(&json!({"sub": "carol"}), b"S");
    let mut both = flow(crate::flows::Spec {
        method: b"POST",
        request_headers: vec![
            (b"host".to_vec(), b"api.example.com".to_vec()),
            (
                b"Authorization".to_vec(),
                format!("Bearer {jwt}").into_bytes(),
            ),
            (
                b"Content-Type".to_vec(),
                b"application/x-www-form-urlencoded".to_vec(),
            ),
        ],
        ..spec("/acs")
    });
    both.request.body = Some(Body::complete_bytes(
        format!("SAMLResponse={}", url_b64(saml_response("dave").as_bytes())).into_bytes(),
    ));
    let bomb =
        "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><r>&x;</r>";
    let hostile = flow(crate::flows::Spec {
        path: format!("/sso?SAMLRequest={}", url_b64(&deflated(bomb))).into_bytes(),
        ..spec("/")
    });
    vec![redirect, post, both, hostile]
}

#[test]
fn a_flows_saml_message_is_decoded_in_both_bindings_and_hostile_ones_are_refused() {
    let (_tmp, root) = store_flows(&saml_flows());
    for (id, binding, name, deflated) in [
        ("1", "redirect", "alice", true),
        ("2", "post", "bob", false),
    ] {
        let v = ok_json(&project_run(&root, &["token", "decode", "--from", id]));
        let d = &v["token"];
        assert_eq!(d["verified"], false);
        assert_eq!(d["claims"], Value::Null);
        let s = &d["saml"];
        assert_eq!(s["binding"], binding, "{v}");
        assert_eq!(s["deflated"], deflated);
        assert_eq!(s["signed"], true);
        assert_eq!(s["message"]["message_type"], "Response");
        let a = &s["message"]["assertions"][0];
        assert_eq!(a["name_id"], name);
        assert_eq!(a["audiences"][0], "https://sp.test");
        assert_eq!(a["not_on_or_after"], "2026-12-01T10:05:00Z");
        assert!(!v.to_string().contains("SIGSECRET"), "{v}");
    }
    // A JWT wins without --saml, and says so; --saml shows the message.
    let v = ok_json(&project_run(&root, &["token", "decode", "--from", "3"]));
    assert_eq!(v["token"]["claims"]["sub"], "carol", "{v}");
    assert!(advice(&v, "also-saml").is_some(), "{v}");
    let v = ok_json(&project_run(
        &root,
        &["token", "decode", "--from", "3", "--saml"],
    ));
    assert_eq!(
        v["token"]["saml"]["message"]["assertions"][0]["name_id"],
        "dave"
    );
    // No message: refused with a fix.
    let e = error_json(
        &project_run(
            &root,
            &[
                "token",
                "decode",
                "--from",
                "3",
                "--saml",
                "--occurrence",
                "2",
            ],
        ),
        1,
    );
    assert_eq!(e["reason"], "no-such-occurrence", "{e}");
    // A DOCTYPE is refused, and the error does not echo the document.
    let e = error_json(&project_run(&root, &["token", "decode", "--from", "4"]), 1);
    assert_eq!(e["reason"], "bad-saml", "{e}");
    assert!(!e.to_string().contains("passwd"), "{e}");
}

/// Review cr-jco7cx round 2 (th-knto3p): with the search cut at the cap,
/// message 9 is not "no such occurrence"; with eight it is.
#[test]
fn a_cut_saml_search_never_says_a_message_is_absent() {
    let message = |i: usize| url_b64(saml_response(&format!("user{i}")).as_bytes());
    let query = |n: usize| {
        (0..n)
            .map(|i| format!("SAMLResponse={}", message(i)))
            .collect::<Vec<_>>()
            .join("&")
    };
    let nine = flow(crate::flows::Spec {
        path: format!("/sso?{}", query(9)).into_bytes(),
        ..spec("/")
    });
    let eight = flow(crate::flows::Spec {
        path: format!("/sso?{}", query(8)).into_bytes(),
        ..spec("/")
    });
    let (_tmp, root) = store_flows(&[nine, eight]);
    let run = |id: &str, n: &str| {
        project_run(
            &root,
            &["token", "decode", "--from", id, "--saml", "--occurrence", n],
        )
    };
    let e = error_json(&run("1", "9"), 1);
    assert_eq!(e["reason"], "token-search-incomplete", "{e}");
    let m = e["message"].as_str().expect("message");
    assert!(m.contains("at least 8") && m.contains("at most 8"), "{m}");
    let v = ok_json(&run("1", "8"));
    assert_eq!(v["token"]["search_complete"], false, "{v}");
    let e = error_json(
        &project_run(&root, &["token", "decode", "--from", "1", "--saml"]),
        1,
    );
    assert_eq!(e["reason"], "ambiguous-saml");
    assert!(
        e["message"]
            .as_str()
            .expect("message")
            .contains("at least 8"),
        "{e}"
    );
    // Eight is the whole flow: a ninth is absent, and the search is complete.
    let e = error_json(&run("2", "9"), 1);
    assert_eq!(e["reason"], "no-such-occurrence", "{e}");
    let v = ok_json(&run("2", "8"));
    assert_eq!(v["token"]["search_complete"], true, "{v}");
}
