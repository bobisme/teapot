//! CLI tests of `teapot decode` and `teapot encode`.
//!
//! Owner: bn-3g0.
//!
//! Both read no project, so every test runs the real binary in a scratch
//! directory with no engine. Text and JSON output of each command are
//! snapshotted; `-` and `@file` are checked end to end.

use std::io::Write as _;
use std::process::{Command, Stdio};

use serde_json::Value;

use crate::exit_codes::{code, stderr, stdout, teapot};

fn json(args: &[&str]) -> Value {
    let mut args = args.to_vec();
    args.push("--json");
    let out = teapot(&args);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    serde_json::from_str(stdout(&out).trim()).expect("one JSON object")
}

/// Runs `teapot <args>` with `input` on standard input, in `dir`.
fn with_stdin(dir: &std::path::Path, args: &[&str], input: &[u8]) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_teapot"))
        .args(args)
        .current_dir(dir)
        .env("NO_COLOR", "1")
        // Private XDG directories: never reach the user's real project (bn-3n0s).
        .env("XDG_RUNTIME_DIR", dir)
        .env("XDG_DATA_HOME", dir)
        .env("XDG_STATE_HOME", dir)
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

const TOKEN: &str =
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI0MiIsImV4cCI6MTcwMDAwMDAwMH0.c2lnbmF0dXJl";

#[cfg(target_os = "linux")]
#[test]
fn literal_encode_and_decode_exit_on_a_real_terminal() {
    let tmp = tempfile::tempdir().expect("private project lookup");
    for (args, expected) in [
        ("encode --as hex hello", "68656c6c6f"),
        ("decode --as hex 68656c6c6f", "hello"),
    ] {
        let command = format!(r#"exec timeout --kill-after=1s 5s "$TEAPOT_TEST_BIN" {args}"#);
        let out = Command::new("script")
            .args(["-qec", &command, "/dev/null"])
            .env("TEAPOT_TEST_BIN", env!("CARGO_BIN_EXE_teapot"))
            .env("NO_COLOR", "1")
            .env("XDG_DATA_HOME", tmp.path())
            .env("XDG_STATE_HOME", tmp.path())
            .env("XDG_RUNTIME_DIR", tmp.path())
            .current_dir(tmp.path())
            .stdin(Stdio::null())
            .output()
            .expect("run in a PTY");
        assert_eq!(code(&out), 0, "{args}: {} {}", stdout(&out), stderr(&out));
        assert!(stdout(&out).contains(expected), "{args}: {}", stdout(&out));
    }
}

#[test]
fn text_output_of_a_detection() {
    let out = teapot(&["decode", "eyJ1c2VyIjoiYWxpY2UiLCJhZG1pbiI6ZmFsc2V9"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    insta::assert_snapshot!("decode_text_json_in_base64", stdout(&out));
}

#[test]
fn json_output_of_a_detection() {
    let v = json(&["decode", "eyJ1c2VyIjoiYWxpY2UiLCJhZG1pbiI6ZmFsc2V9"]);
    insta::assert_snapshot!(
        "decode_json_json_in_base64",
        serde_json::to_string_pretty(&v).expect("json")
    );
    assert_eq!(v["decoded"][0]["kind"], "json");
}

#[test]
fn a_jwt_is_detected_and_shown_unverified() {
    let v = json(&["decode", TOKEN]);
    let first = &v["decoded"][0];
    assert_eq!(first["chain"][0], "jwt");
    assert_eq!(first["jwt"]["alg"], "HS256");
    assert_eq!(first["jwt"]["expires_at"], "2023-11-14T22:13:20Z");
    assert_eq!(first["jwt"]["verified"], false);
    insta::assert_snapshot!(
        "decode_json_jwt",
        serde_json::to_string_pretty(&v).expect("json")
    );
    let out = teapot(&["decode", TOKEN, "--as", "jwt"]);
    assert_eq!(code(&out), 0);
    insta::assert_snapshot!("decode_text_jwt", stdout(&out));
}

/// bn-1yzh: `decode --as jwt` refuses a key twice in the header or the
/// claims as `token decode` does: reason `duplicate-key`, the same words,
/// exit 1, no value shown. Detection says the same as a warning and lists
/// no JWT. Before, the last of two keys won.
#[test]
fn a_jwt_with_a_duplicate_key_is_refused_as_token_decode_refuses_it() {
    let marker = "TESTMARKER1yzh";
    let claims = format!(r#"{{"m":"{marker}","sub":"alice"}}"#);
    let twice = format!(r#"{{"m":"{marker}","sub":"alice","sub":"admin"}}"#);
    for (what, header, claims, part) in [
        ("claim", r#"{"alg":"HS256"}"#, twice.as_str(), "payload"),
        (
            "header",
            r#"{"alg":"none","alg":"HS256"}"#,
            claims.as_str(),
            "header",
        ),
    ] {
        let text = format!(
            "{}.{}.{}",
            base64url(header),
            base64url(claims),
            base64url("sig")
        );
        let words = format!("the token's {part} has a duplicate key in an object");
        // `token decode`'s refusal, for comparison.
        let token = teapot(&["token", "decode", &text, "--json"]);
        let token: Value = serde_json::from_str(stderr(&token).trim()).expect("JSON error");
        assert_eq!(token["error"]["reason"], "duplicate-key", "{what}: {token}");
        assert_eq!(token["error"]["message"], words.as_str(), "{what}: {token}");
        let out = teapot(&["decode", &text, "--as", "jwt", "--json"]);
        assert_eq!(code(&out), 1, "{what}: {}", stdout(&out));
        let e: Value = serde_json::from_str(stderr(&out).trim()).expect("JSON error");
        assert_eq!(
            e["error"]["reason"], token["error"]["reason"],
            "{what}: {e}"
        );
        assert_eq!(
            e["error"]["message"], token["error"]["message"],
            "{what}: {e}"
        );
        assert!(!stderr(&out).contains(marker), "{what}: {}", stderr(&out));
        // Text output says the same.
        let out = teapot(&["decode", &text, "--as", "jwt"]);
        assert_eq!(code(&out), 1);
        assert!(stderr(&out).contains(&words), "{what}: {}", stderr(&out));
        // Detection lists no JWT and says why.
        let v = json(&["decode", &text]);
        let decoded = v["decoded"].as_array().expect("list");
        assert!(
            decoded.iter().all(|d| d["chain"][0] != "jwt"),
            "{what}: {v}"
        );
        assert!(!v.to_string().contains(marker), "{what}: {v}");
        let advice = &v["advice"][0];
        assert_eq!(advice["type"], "duplicate-key", "{what}: {v}");
        assert!(
            advice["message"]
                .as_str()
                .is_some_and(|m| m.contains(&words)),
            "{what}: {v}"
        );
    }
}

/// bn-1u5ys: detection says a refused JWT inside another layer too (base64
/// of the token, percent-encoding of it), with the reader's word
/// `jwt-refused-duplicate-key`, never a clean reading. The same token with
/// each key once is read through the layer as a JWT, with no warning.
#[test]
fn a_refused_jwt_inside_another_layer_is_said_with_the_readers_word() {
    use base64::Engine as _;
    let marker = "TESTMARKER1u5ys";
    let token = |claims: &str| {
        format!(
            "{}.{}.{}",
            base64url(r#"{"alg":"HS256"}"#),
            base64url(claims),
            base64url("sig")
        )
    };
    let twice = token(&format!(
        r#"{{"m":"{marker}","sub":"alice","sub":"admin"}}"#
    ));
    let once = token(&format!(r#"{{"m":"{marker}","sub":"alice"}}"#));
    let base64 = |t: &str| base64::engine::general_purpose::STANDARD.encode(t);
    let url = |t: &str| t.replace('.', "%2E");
    for layer in ["base64", "url"] {
        let wrap = |t: &str| if layer == "base64" { base64(t) } else { url(t) };
        let v = json(&["decode", &wrap(&twice)]);
        let warned: Vec<&Value> = v["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .filter(|a| a["type"] == "duplicate-key")
            .collect();
        assert_eq!(warned.len(), 1, "{layer}: {v}");
        let message = warned[0]["message"].as_str().expect("message");
        assert!(
            message.contains("(jwt-refused-duplicate-key)")
                && message.contains("the token's payload has a duplicate key in an object"),
            "{layer}: {message}"
        );
        let decoded = v["decoded"].as_array().expect("list");
        assert!(
            decoded.iter().all(|d| d["chain"]
                .as_array()
                .is_some_and(|c| !c.iter().any(|f| f == "jwt"))),
            "{layer}: {v}"
        );
        assert!(!v.to_string().contains(marker), "{layer}: {v}");
        // The same token with each key once: read as a JWT, no warning.
        let v = json(&["decode", &wrap(&once)]);
        assert!(
            v["decoded"]
                .as_array()
                .expect("list")
                .iter()
                .any(|d| d["chain"]
                    .as_array()
                    .is_some_and(|c| c.iter().any(|f| f == "jwt"))),
            "{layer}: {v}"
        );
        assert!(!v.to_string().contains("jwt-refused"), "{layer}: {v}");
    }
}

/// bn-1u5ys: a JWT nested past 32 levels fails `decode --as jwt` with the
/// reason `token decode` gives (`bad-token`, not `undecodable`) and its
/// words; detection warns with the reader's word `jwt-refused-too-deep`.
/// A token nested 30 levels decodes.
#[test]
fn a_too_deep_jwt_fails_decode_with_token_decodes_reason() {
    let nest = |levels: usize| {
        let claims = format!("{}1{}", r#"{"a":"#.repeat(levels), "}".repeat(levels));
        format!(
            "{}.{}.{}",
            base64url(r#"{"alg":"HS256"}"#),
            base64url(&claims),
            base64url("sig")
        )
    };
    let deep = nest(40);
    let token = teapot(&["token", "decode", &deep, "--json"]);
    let token: Value = serde_json::from_str(stderr(&token).trim()).expect("JSON error");
    assert_eq!(token["error"]["reason"], "bad-token", "{token}");
    let out = teapot(&["decode", &deep, "--as", "jwt", "--json"]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    let e: Value = serde_json::from_str(stderr(&out).trim()).expect("JSON error");
    assert_eq!(e["error"]["reason"], "bad-token", "{e}");
    assert_eq!(e["error"]["message"], token["error"]["message"], "{e}");
    let v = json(&["decode", &deep]);
    let advice = &v["advice"][0];
    assert_eq!(advice["type"], "bad-token", "{v}");
    assert!(
        advice["message"]
            .as_str()
            .is_some_and(|m| m.contains("(jwt-refused-too-deep)")),
        "{v}"
    );
    // Within the bound: decoded, no warning.
    let v = json(&["decode", &nest(30), "--as", "jwt"]);
    assert_eq!(v["decoded"][0]["chain"][0], "jwt", "{v}");
    assert!(!v.to_string().contains("jwt-refused"), "{v}");
}

fn base64url(text: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text)
}

#[test]
fn nested_layers_are_peeled_and_a_bomb_stops_at_three() {
    let v = json(&["decode", "ZXlKaElqb3hmUT09"]);
    assert_eq!(v["decoded"][0]["chain"].as_array().expect("list").len(), 2);
    // Eight layers around one word: three are peeled, and the output says so.
    let mut text = "hello world".to_owned();
    for _ in 0..8 {
        text = base64_of(&text);
    }
    let v = json(&["decode", &text]);
    let first = &v["decoded"][0];
    assert_eq!(first["chain"].as_array().expect("list").len(), 3);
    assert_eq!(first["stopped"], "depth-limit");
    assert_eq!(v["advice"][0]["type"], "limit-reached");
}

fn base64_of(text: &str) -> String {
    let out = teapot(&["encode", text, "--as", "base64", "--json"]);
    let v: Value = serde_json::from_str(stdout(&out).trim()).expect("json");
    v["encoded"]["output"].as_str().expect("string").to_owned()
}

#[test]
fn encode_prints_the_result_alone_and_json_describes_it() {
    let out = teapot(&["encode", "a b&c", "--as", "url"]);
    assert_eq!((code(&out), stdout(&out).as_str()), (0, "a%20b%26c"));
    let v = json(&["encode", "<b>", "--as", "html"]);
    insta::assert_snapshot!(
        "encode_json_html",
        serde_json::to_string_pretty(&v).expect("json")
    );
    for (format, want) in [("base64", "aGk/"), ("base64url", "aGk_"), ("hex", "68693f")] {
        assert_eq!(
            json(&["encode", "hi?", "--as", format])["encoded"]["output"],
            want
        );
    }
}

#[test]
fn a_jwt_is_never_encoded() {
    let out = teapot(&["encode", "{}", "--as", "jwt", "--json"]);
    assert_eq!(code(&out), 1);
    assert!(stderr(&out).contains("not-supported"), "{}", stderr(&out));
}

#[test]
fn undecodable_text_is_a_usage_error_and_plain_text_decodes_to_nothing() {
    let out = teapot(&["decode", "zz", "--as", "hex", "--json"]);
    assert_eq!(code(&out), 1);
    assert!(stderr(&out).contains("undecodable"));
    let v = json(&["decode", "hello world"]);
    assert_eq!(v["decoded"].as_array().expect("list").len(), 0);
    assert_eq!(v["advice"][0]["type"], "nothing-detected");
}

#[test]
fn standard_input_and_files_are_read() {
    let dir = std::env::temp_dir().join(format!("teapot-decode-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(dir.join("v.txt"), "a%20b\n").expect("file");

    let out = with_stdin(&dir, &["decode", "-", "--json"], b"SGVsbG8=\n");
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let v: Value = serde_json::from_str(stdout(&out).trim()).expect("json");
    assert_eq!(v["decoded"][0]["output"], "Hello");

    let out = with_stdin(&dir, &["decode", "@v.txt", "--json"], b"");
    let v: Value = serde_json::from_str(stdout(&out).trim()).expect("json");
    assert_eq!(v["decoded"][0]["output"], "a b");

    let out = with_stdin(&dir, &["encode", "@@at", "--as", "hex"], b"");
    assert_eq!(stdout(&out), "406174");

    let out = with_stdin(&dir, &["decode", "@missing.txt"], b"");
    assert_eq!(code(&out), 1);
    assert!(stderr(&out).contains("input-unreadable"));

    let out = with_stdin(&dir, &["decode", "-"], &[0xff, 0xfe]);
    assert_eq!(code(&out), 1);
    assert!(stderr(&out).contains("input-not-utf8"));
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[test]
fn decoded_control_bytes_are_escaped_unless_raw() {
    // base64 of "\x1b[31mred".
    let out = teapot(&["decode", "G1szMW1yZWQ=", "--as", "base64"]);
    assert_eq!(code(&out), 0);
    assert!(!stdout(&out).contains('\u{1b}'), "{:?}", stdout(&out));
    let out = teapot(&["decode", "G1szMW1yZWQ=", "--as", "base64", "--raw"]);
    assert!(stdout(&out).contains('\u{1b}'));
}
