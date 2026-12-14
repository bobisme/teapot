//! bn-1r3d: process tests of `teapot token crack`: planted HS256, HS384 and
//! HS512 secrets found at the first, a middle and the last line and checked
//! again by ring and by `token sign`, the word-list rules (CRLF, bytes that
//! are not UTF-8, blank and long lines), the three bounds, every refusal,
//! `--from` over flows written by the real store writer, and one run over a
//! live engine logging at `trace` that marks every word of the list and
//! looks for the marks in every surface.
//!
//! Local fixtures only: tokens are signed here with ring, word lists are
//! written to temporary directories.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};

use serde_json::{Value, json};

use crate::exit_codes::{code, stderr, stdout};
use crate::flows::{flow, spec, store_flows};
use crate::m6_5_token::{
    assert_not_stored, b64, error_json, import_tokens, ok_json, project_run, run_in, token,
};
use crate::m6_surface::Surface;

/// The example token of `token crack --help`: HS256 with the secret
/// `secret`.
const EXAMPLE: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSJ9.c3brGQkxoiCgrl5LGiV0go9qgN0MtrdnDBCCfJ45f_Q";

/// A file every scratch project can read and whose words sign nothing.
const ANY_FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");

pub const SURFACE: Surface = Surface {
    bone: "bn-1r3d",
    commands: &["token.crack"],
    example_exits: &[
        // No words.txt in a scratch project.
        (
            "teapot token crack eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSJ9.c3brGQkxoiCgrl5LGiV0go9qgN0MtrdnDBCCfJ45f_Q --wordlist words.txt",
            1,
        ),
        // A scratch project's flows carry no token.
        (
            "teapot token crack --from @last --wordlist words.txt --show-secret",
            1,
        ),
        (
            "teapot token crack --from 412 --wordlist words.txt --max-words 1000000 --max-time 60 --json",
            1,
        ),
    ],
    shows_captured: &["token.crack"],
    escape_tested_in: &[(
        "token.crack",
        "m6_5_token_crack.rs: a_location_from_the_wire_is_escaped_in_text",
    )],
    real_output: |case| {
        case(&["token", "crack", EXAMPLE, "--wordlist", ANY_FILE], &[0]);
        case(
            &[
                "token",
                "crack",
                EXAMPLE,
                "--wordlist",
                ANY_FILE,
                "--max-words",
                "1",
            ],
            &[0],
        );
        case(
            &["token", "crack", "--from", "@last", "--wordlist", ANY_FILE],
            &[1],
        );
    },
    printed_as_is: &[
        ("teapot token crack --help", 0),
        ("teapot token decode --help", 0),
    ],
    not_printed: &[(
        "teapot token crack --from @last --wordlist /absolute/path/to/words.txt",
        "the fix of absolute-path-needed, shown only by an engine (whose directory is not the caller's), with a placeholder path",
    )],
    ..Surface::EMPTY
};

const ALGS: [(&str, ring::hmac::Algorithm); 3] = [
    ("HS256", ring::hmac::HMAC_SHA256),
    ("HS384", ring::hmac::HMAC_SHA384),
    ("HS512", ring::hmac::HMAC_SHA512),
];

/// A token of `alg` signed by ring with `secret`.
fn signed(alg: &str, secret: &[u8]) -> String {
    let algorithm = ALGS.iter().find(|a| a.0 == alg).expect("an HS alg").1;
    let input = format!(
        "{}.{}",
        b64(json!({"alg": alg, "typ": "JWT"}).to_string().as_bytes()),
        b64(br#"{"sub":"alice","role":"user"}"#)
    );
    let tag = ring::hmac::sign(&ring::hmac::Key::new(algorithm, secret), input.as_bytes());
    format!("{input}.{}", b64(tag.as_ref()))
}

/// Whether `secret` signs `text`, checked by ring alone.
fn verifies(text: &str, secret: &[u8]) -> bool {
    let (input, sig) = text.rsplit_once('.').expect("dots");
    let sig = teapot_core::codec_text::b64::decode(sig, 1 << 10)
        .expect("base64url")
        .0;
    let alg = serde_json::from_slice::<Value>(
        &teapot_core::codec_text::b64::decode(input.split('.').next().expect("header"), 1 << 10)
            .expect("header")
            .0,
    )
    .expect("json")["alg"]
        .as_str()
        .expect("alg")
        .to_owned();
    let algorithm = ALGS.iter().find(|a| a.0 == alg).expect("an HS alg").1;
    ring::hmac::verify(
        &ring::hmac::Key::new(algorithm, secret),
        input.as_bytes(),
        &sig,
    )
    .is_ok()
}

/// A directory with `words` written to `words.txt`; its path.
fn list(words: &[u8]) -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("words.txt");
    std::fs::write(&path, words).expect("words");
    (tmp, path)
}

fn crack_in(dir: &Path, args: &[&str]) -> Output {
    let mut all = vec!["token", "crack"];
    all.extend(args);
    run_in(dir, &all, b"")
}

/// `token crack TOKEN --wordlist PATH ARGS... --json`, exit 0; the result.
fn crack_ok(t: &str, path: &Path, args: &[&str]) -> Value {
    let p = path.to_str().expect("utf-8");
    let mut all = vec![t, "--wordlist", p];
    all.extend(args);
    all.push("--json");
    ok_json(&crack_in(path.parent().expect("dir"), &all))["token"].clone()
}

fn crack_err(t: &str, path: &Path, args: &[&str], exit: i32) -> Value {
    let p = path.to_str().expect("utf-8");
    let mut all = vec![t, "--wordlist", p];
    all.extend(args);
    all.push("--json");
    error_json(&crack_in(path.parent().expect("dir"), &all), exit)
}

#[test]
fn help_says_offline_redacted_and_bounded() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let out = run_in(tmp.path(), &["token", "crack", "--help"], b"");
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    // Help wraps its lines: compare with the white space collapsed.
    let help = stdout(&out)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for word in [
        "--wordlist",
        "--max-words",
        "--max-bytes",
        "--max-time",
        "--show-secret",
        "TOKEN|-|@FILE",
        "HS256",
        "alg-not-hmac",
        "blank line is skipped",
        "1024 bytes",
        "is ever printed",
        "Nothing is sent",
    ] {
        assert!(help.contains(word), "{word}: {help}");
    }
}

#[test]
fn each_hs_secret_is_found_at_the_first_a_middle_and_the_last_line() {
    let secret = "PUBLIC-TEST-1r3d-planted";
    for (alg, _) in ALGS {
        let t = signed(alg, secret.as_bytes());
        for (at, of) in [(1u64, 5u64), (3, 5), (5, 5)] {
            let mut words = String::new();
            for n in 1..=of {
                if n == at {
                    words.push_str(secret);
                } else {
                    words.push_str("PUBLIC-TEST-1r3d-wrong-");
                    words.push_str(&n.to_string());
                }
                words.push('\n');
            }
            let (_tmp, path) = list(words.as_bytes());
            let v = crack_ok(&t, &path, &["--show-secret"]);
            assert_eq!(v["outcome"], "found", "{alg} {at}: {v}");
            assert_eq!(v["found"], true);
            assert_eq!(v["alg"], alg);
            assert_eq!(v["line"], at, "{alg} {at}");
            assert_eq!(v["words_tried"], at);
            assert_eq!(v["secret"], secret);
            assert_eq!(v["secret_bytes"], secret.len());
            // The secret found signs the token, checked by ring alone.
            assert!(verifies(&t, v["secret"].as_str().expect("text").as_bytes()));
        }
    }
}

/// The testbed's planted weak-secret row (its own HMAC, its own list): the
/// weak token's secret is found at its line of the list and the row
/// accepts a token signed with it; the strong control's is not found.
#[test]
fn the_testbeds_weak_secret_is_found_and_its_control_is_not() {
    use teapot_testbed::endpoints::app::jwt;
    let now = 1_800_000_000;
    let (_tmp, path) = list(jwt::WORDLIST.as_bytes());
    let line = jwt::WORDLIST
        .lines()
        .position(|w| w.trim_end_matches('\r') == jwt::PUBLIC_TEST_WEAK_SECRET)
        .expect("planted")
        + 1;
    let weak = jwt::issue(jwt::PUBLIC_TEST_WEAK_SECRET, "alice", "user", now);
    let v = crack_ok(&weak, &path, &["--show-secret"]);
    assert_eq!(v["outcome"], "found", "{v}");
    assert_eq!(v["line"], line);
    let found = v["secret"].as_str().expect("shown");
    let forged = jwt::issue(found, "alice", "admin", now);
    let row = jwt::row("weak").expect("row");
    assert!(jwt::verify(row, &forged, now).is_ok());
    let strong = jwt::issue(jwt::PUBLIC_TEST_STRONG_SECRET, "alice", "user", now);
    let v = crack_ok(&strong, &path, &[]);
    assert_eq!(v["outcome"], "not-found", "{v}");
}

/// The secret found, given to `token sign` with no change, makes the same
/// token byte for byte: a second, independent check.
#[test]
fn the_secret_found_signs_the_same_token_again() {
    let secret = "PUBLIC-TEST-1r3d-resign";
    let t = signed("HS384", secret.as_bytes());
    let (tmp, path) = list(format!("a\n{secret}\nz\n").as_bytes());
    let v = crack_ok(&t, &path, &["--show-secret"]);
    let found = v["secret"].as_str().expect("shown");
    let key = tmp.path().join("found.txt");
    std::fs::write(&key, found).expect("key");
    let key_arg = format!("@{}", key.display());
    let out = run_in(
        tmp.path(),
        &["token", "sign", &t, "--key", &key_arg, "--json"],
        b"",
    );
    assert_eq!(ok_json(&out)["token"]["token"], t.as_str());
}

#[test]
fn a_list_without_the_secret_is_read_whole_and_counted() {
    let t = signed("HS256", b"PUBLIC-TEST-1r3d-absent");
    let words = b"one\ntwo\n\nthree\r\nfour";
    let (_tmp, path) = list(words);
    let v = crack_ok(&t, &path, &[]);
    assert_eq!(v["outcome"], "not-found", "{v}");
    assert_eq!(v["found"], false);
    assert_eq!(v["line"], Value::Null);
    assert_eq!(v["stopped_by"], Value::Null);
    assert_eq!(v["words_tried"], 4);
    assert_eq!(v["lines_read"], 5);
    assert_eq!(v["blank_lines"], 1);
    assert_eq!(v["bytes_read"], words.len());
    assert_eq!(v["secret"], Value::Null);
}

#[test]
fn crlf_lines_lose_their_line_end_and_nothing_else() {
    let secret = b"PUBLIC-TEST-1r3d crlf";
    let t = signed("HS512", secret);
    let (_tmp, path) = list(b"x\r\n PUBLIC-TEST-1r3d crlf\r\nPUBLIC-TEST-1r3d crlf\r\ny\r\n");
    let v = crack_ok(&t, &path, &[]);
    // Line 2 has a leading space: another word.
    assert_eq!(
        (v["outcome"].clone(), v["line"].clone()),
        (json!("found"), json!(3)),
        "{v}"
    );
}

#[test]
fn a_secret_that_is_not_utf8_is_found_and_shown_in_hex_only() {
    let secret = b"\xffPUBLIC-TEST-1r3d\x00\x9b[2J";
    let t = signed("HS256", secret);
    let mut words = b"PUBLIC-TEST-1r3d-a\n".to_vec();
    words.extend_from_slice(secret);
    words.extend_from_slice(b"\n");
    let (_tmp, path) = list(&words);
    let v = crack_ok(&t, &path, &["--show-secret"]);
    assert_eq!(v["line"], 2, "{v}");
    assert_eq!(v["secret"], Value::Null);
    let hex: String = secret
        .iter()
        .flat_map(|b| [b >> 4, b & 15])
        .map(|n| char::from_digit(u32::from(n), 16).expect("a digit"))
        .collect();
    assert_eq!(v["secret_hex"], hex.as_str());
    // A UTF-8 secret with a control character is shown in hex only too.
    let secret = "PUBLIC-TEST-1r3d\u{1b}]0;x\u{7}";
    let t = signed("HS256", secret.as_bytes());
    let (_tmp, path) = list(format!("{secret}\n").as_bytes());
    let v = crack_ok(&t, &path, &["--show-secret"]);
    assert_eq!(
        (v["found"].clone(), v["secret"].clone()),
        (json!(true), Value::Null)
    );
}

#[test]
fn blank_lines_are_skipped_and_the_empty_secret_is_not_tried() {
    let t = signed("HS256", b"");
    let (_tmp, path) = list(b"\n\r\nPUBLIC-TEST-1r3d-x\n\n");
    let v = crack_ok(&t, &path, &[]);
    assert_eq!(v["outcome"], "not-found", "{v}");
    assert_eq!(
        (v["blank_lines"].clone(), v["words_tried"].clone()),
        (json!(3), json!(1))
    );
    // Blank lines keep their numbers.
    let t = signed("HS256", b"PUBLIC-TEST-1r3d-after");
    let (_tmp, path) = list(b"\n\n\nPUBLIC-TEST-1r3d-after\n");
    assert_eq!(crack_ok(&t, &path, &[])["line"], 4);
}

#[test]
fn a_line_over_1024_bytes_is_skipped_counted_and_never_cut() {
    let fits = "f".repeat(1024);
    let long = "g".repeat(1025);
    for secret in [&long[..1024], long.as_str()] {
        let t = signed("HS256", secret.as_bytes());
        let (_tmp, path) = list(format!("a\n{long}\r\nb\n").as_bytes());
        let v = crack_ok(&t, &path, &[]);
        assert_eq!(v["outcome"], "not-found", "{v}");
        assert_eq!(v["long_lines"], 1);
        assert_eq!(v["first_long_line"], 2);
        assert_eq!(v["words_tried"], 2);
        assert_eq!(v["limits"]["max_word_bytes"], 1024);
    }
    let t = signed("HS256", fits.as_bytes());
    let (_tmp, path) = list(format!("{long}\n{fits}\r\n").as_bytes());
    let v = crack_ok(&t, &path, &[]);
    assert_eq!(
        (v["line"].clone(), v["long_lines"].clone()),
        (json!(2), json!(1)),
        "{v}"
    );
}

#[test]
fn each_bound_stops_the_run_and_names_where() {
    let t = signed("HS256", b"PUBLIC-TEST-1r3d-last");
    let words = b"PUBLIC-TEST-1r3d-a\nPUBLIC-TEST-1r3d-b\nPUBLIC-TEST-1r3d-last\n";
    let (_tmp, path) = list(words);
    let v = crack_ok(&t, &path, &["--max-words", "2"]);
    assert_eq!(v["outcome"], "stopped", "{v}");
    assert_eq!(v["stopped_by"], "max-words");
    assert_eq!(v["line"], 3);
    assert_eq!(v["words_tried"], 2);
    assert_eq!(v["limits"]["max_words"], 2);
    assert_eq!(
        crack_ok(&t, &path, &["--max-words", "3"])["outcome"],
        "found"
    );

    // The byte cap cuts the third line: it is not tried.
    let cut = (words.len() - 3).to_string();
    let v = crack_ok(&t, &path, &["--max-bytes", &cut]);
    assert_eq!(v["stopped_by"], "max-bytes", "{v}");
    assert_eq!(v["line"], 3);
    assert_eq!(v["bytes_read"], words.len() - 3);
    assert_eq!(v["words_tried"], 2);
    let whole = words.len().to_string();
    assert_eq!(
        crack_ok(&t, &path, &["--max-bytes", &whole])["outcome"],
        "found"
    );

    // A deadline of 0 has passed before the first word: the token and the
    // file are checked and nothing is tried.
    let out = crack_in(
        path.parent().expect("dir"),
        &[
            &t,
            "--wordlist",
            path.to_str().expect("utf-8"),
            "--max-time",
            "0",
        ],
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains("max-time") && text.contains("stopped"),
        "{text}"
    );
    let v = crack_ok(&t, &path, &["--max-time", "0"]);
    assert_eq!(
        (
            v["stopped_by"].clone(),
            v["line"].clone(),
            v["words_tried"].clone()
        ),
        (json!("max-time"), json!(1), json!(0)),
        "{v}"
    );

    for (flag, value) in [
        ("--max-words", "0"),
        ("--max-words", "1000000001"),
        ("--max-bytes", "0"),
        ("--max-time", "86401"),
    ] {
        let e = crack_err(&t, &path, &[flag, value], 1);
        assert_eq!(e["reason"], "invalid-arguments", "{flag} {value}: {e}");
    }
}

#[test]
fn tokens_that_cannot_be_cracked_are_refused_each_with_its_reason() {
    let (_tmp, path) = list(b"PUBLIC-TEST-1r3d\n");
    let sig32 = [7u8; 32];
    let cases: Vec<(String, &str)> = vec![
        (
            token(&json!({"alg": "none"}), &json!({"sub": "a"}), b""),
            "alg-not-hmac",
        ),
        (
            token(&json!({"alg": "RS256"}), &json!({}), &[1; 256]),
            "alg-not-hmac",
        ),
        (
            token(&json!({"alg": "ES256"}), &json!({}), &[1; 64]),
            "alg-not-hmac",
        ),
        (
            token(&json!({"alg": "PS512"}), &json!({}), &[1; 256]),
            "alg-not-hmac",
        ),
        (
            token(&json!({"typ": "JWT"}), &json!({}), &sig32),
            "alg-not-hmac",
        ),
        (
            token(&json!({"alg": "HS256x"}), &json!({}), &sig32),
            "alg-not-hmac",
        ),
        (
            token(&json!({"alg": "HS512"}), &json!({}), &sig32),
            "signature-size",
        ),
        (
            token(
                &json!({"alg": "HS256", "crit": ["exp"]}),
                &json!({}),
                &sig32,
            ),
            "unsupported-header",
        ),
        (
            token(&json!({"alg": "HS256", "b64": false}), &json!({}), &sig32),
            "unsupported-header",
        ),
        ("not.a-token".to_owned(), "bad-token"),
        ("eyJ.e30".to_owned(), "bad-token"),
    ];
    for (t, reason) in &cases {
        let e = crack_err(t, &path, &[], 1);
        assert_eq!(e["reason"], *reason, "{e}");
        let message = e["message"].as_str().expect("message");
        assert!(!message.contains("PUBLIC-TEST"), "{message}");
    }
    // none, RS256 and an unknown alg each say why, with a fix.
    let none = crack_err(&cases[0].0, &path, &[], 1);
    assert!(
        none["message"]
            .as_str()
            .expect("m")
            .contains("no signature"),
        "{none}"
    );
    let rs = crack_err(&cases[1].0, &path, &[], 1);
    assert!(
        rs["message"].as_str().expect("m").contains("private key"),
        "{rs}"
    );
    for e in [none, rs] {
        assert!(
            e["fix"].as_str().is_some_and(|f| f.starts_with("teapot ")),
            "{e}"
        );
    }
    // The token is refused before the word list is looked at.
    let missing = path.with_file_name("missing.txt");
    let e = crack_err(&cases[0].0, &missing, &[], 1);
    assert_eq!(e["reason"], "alg-not-hmac", "{e}");
}

#[test]
fn a_word_list_that_is_not_a_readable_regular_file_is_refused() {
    let t = signed("HS256", b"PUBLIC-TEST-1r3d");
    let tmp = tempfile::tempdir().expect("tempdir");
    let missing = tmp.path().join("missing.txt");
    let e = crack_err(&t, &missing, &[], 1);
    assert_eq!(e["reason"], "wordlist-unreadable", "{e}");
    // A directory.
    let dir = tmp.path().join("dir");
    std::fs::create_dir(&dir).expect("dir");
    let e = crack_err(&t, &dir.join("."), &[], 1);
    assert_eq!(e["reason"], "wordlist-unreadable", "{e}");
    // A FIFO is refused without waiting for a writer.
    let fifo = tmp.path().join("pipe.txt");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo")
            .success()
    );
    let e = crack_err(&t, &fifo, &[], 1);
    assert_eq!(e["reason"], "wordlist-unreadable", "{e}");
    assert!(
        e["message"]
            .as_str()
            .expect("m")
            .contains("not a regular file"),
        "{e}"
    );
    // Inside a project's .teapot directory, by its path or through a link.
    let secrets = tmp.path().join("p/.teapot");
    std::fs::create_dir_all(&secrets).expect("dir");
    let inside = secrets.join("words.txt");
    std::fs::write(&inside, "PUBLIC-TEST-1r3d\n").expect("write");
    let link = tmp.path().join("link.txt");
    std::os::unix::fs::symlink(&inside, &link).expect("link");
    for path in [&inside, &link] {
        let e = crack_err(&t, path, &[], 1);
        assert_eq!(e["reason"], "wordlist-unreadable", "{e}");
        assert!(e["message"].as_str().expect("m").contains(".teapot"), "{e}");
    }
    // A relative path is the caller's directory's.
    std::fs::write(tmp.path().join("rel.txt"), "PUBLIC-TEST-1r3d\n").expect("write");
    let out = crack_in(tmp.path(), &[&t, "--wordlist", "rel.txt", "--json"]);
    assert_eq!(ok_json(&out)["token"]["outcome"], "found");
}

#[test]
fn the_token_of_a_stored_flow_is_cracked_with_from() {
    let secret = b"PUBLIC-TEST-1r3d-flow";
    let tok = signed("HS256", secret);
    let mut one = flow(spec("/me"));
    one.request.headers.push(
        b"Authorization".to_vec(),
        format!("Bearer {tok}").into_bytes(),
    );
    let (_tmp, root) = store_flows(&[one]);
    let words = root.parent().expect("parent").join("words.txt");
    std::fs::write(&words, b"PUBLIC-TEST-1r3d-no\nPUBLIC-TEST-1r3d-flow\n").expect("words");
    let wl = words.to_str().expect("utf-8");
    let v = ok_json(&project_run(
        &root,
        &["token", "crack", "--from", "1", "--wordlist", wl],
    ));
    let c = &v["token"];
    assert_eq!(c["outcome"], "found", "{c}");
    assert_eq!(c["line"], 2);
    assert_eq!(c["source"], "flow");
    assert_eq!(c["flow"], 1);
    assert_eq!(c["occurrence"], 1);
    assert_eq!(c["location"], "request header authorization");
    assert_eq!(c["secret"], Value::Null);
    // A flow with no token: refused as decode refuses it.
    let e = error_json(
        &run_in(
            root.parent().expect("parent"),
            &[
                "token",
                "crack",
                "--from",
                "1",
                "--occurrence",
                "2",
                "--wordlist",
                wl,
                "--project",
                root.to_str().expect("utf-8"),
                "--json",
            ],
            b"",
        ),
        1,
    );
    assert_eq!(e["reason"], "no-such-occurrence", "{e}");
}

#[test]
fn a_location_from_the_wire_is_escaped_in_text() {
    let t = signed("HS256", b"PUBLIC-TEST-1r3d");
    let mut one = flow(spec("/"));
    one.request.headers.push(
        b"Cookie".to_vec(),
        format!("\u{1b}]0;pwned\u{7}={t}").into_bytes(),
    );
    let (_tmp, root) = store_flows(&[one]);
    let words = root.parent().expect("parent").join("words.txt");
    std::fs::write(&words, b"PUBLIC-TEST-1r3d\n").expect("words");
    let out = run_in(
        root.parent().expect("parent"),
        &[
            "token",
            "crack",
            "--from",
            "1",
            "--wordlist",
            words.to_str().expect("utf-8"),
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
    assert!(text.contains("found"), "{text}");
}

/// The instrumented check: an engine logging at `trace`, a word list whose
/// every word carries a marker, every outcome and refusal in JSON and text,
/// then the logs, the audit log and every output. No word tried appears
/// anywhere; the secret found appears only on standard output, and only
/// with --show-secret.
#[test]
fn no_word_tried_reaches_an_output_a_log_or_the_audit_log() {
    let world = crate::macros_run::World::with_log(&[], Some("trace"));
    let root = world.root().to_owned();
    let secret = "TESTMARKER1r3dsecret";
    let tried: Vec<String> = (1..=6).map(|n| format!("TESTMARKER1r3dword{n}")).collect();
    let mut words = String::new();
    for (n, w) in tried.iter().enumerate() {
        words.push_str(w);
        words.push_str(if n % 2 == 0 { "\n" } else { "\r\n" });
        if n == 3 {
            words.push_str(secret);
            words.push('\n');
        }
    }
    let path = root.join("words.txt");
    std::fs::write(&path, &words).expect("words");
    let w = path.to_str().expect("utf-8");
    let t = signed("HS256", secret.as_bytes());
    let unknown = signed("HS256", b"TESTMARKER1r3dnot-in-the-list");
    let other = signed("HS512", b"x");
    let id = import_tokens(&world, &t, &other);
    let none = token(&json!({"alg": "none"}), &json!({}), b"");

    let mut outputs: Vec<(String, Output, bool)> = Vec::new();
    let mut call = |args: &[&str], want: i32, shows: bool| {
        let mut all = vec!["token", "crack"];
        all.extend(args);
        let mut cmd = world.command(&all);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn");
        child
            .stdin
            .take()
            .expect("piped")
            .write_all(b"")
            .expect("write");
        let out = child.wait_with_output().expect("wait");
        assert_eq!(
            code(&out),
            want,
            "{args:?}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        outputs.push((all.join(" "), out, shows));
    };
    for format in ["--json", "--format=text"] {
        call(&[&t, "--wordlist", w, format], 0, false);
        call(&[&t, "--wordlist", w, "--show-secret", format], 0, true);
        call(
            &["--from", &id, "--occurrence", "1", "--wordlist", w, format],
            0,
            false,
        );
        call(
            &[&unknown, "--wordlist", w, "--show-secret", format],
            0,
            false,
        );
        call(&[&t, "--wordlist", w, "--max-words", "2", format], 0, false);
        call(
            &[&t, "--wordlist", w, "--max-bytes", "30", format],
            0,
            false,
        );
        call(&[&t, "--wordlist", w, "--max-time", "0", format], 0, false);
        call(&[&none, "--wordlist", w, format], 1, false);
        call(
            &[&t, "--wordlist", "/nonexistent/words.txt", format],
            1,
            false,
        );
    }
    for (args, out, shows) in &outputs {
        let (so, se) = (stdout(out), stderr(out));
        for word in &tried {
            assert!(
                !so.contains(word) && !se.contains(word),
                "{args}: a word tried:\n{so}\n{se}"
            );
        }
        assert!(!se.contains(secret), "{args}: the secret in stderr: {se}");
        assert_eq!(so.contains(secret), *shows, "{args}: {so}");
        assert!(!so.contains(&t) && !se.contains(&t), "{args}: the token");
    }
    let mut marks: Vec<&str> = tried.iter().map(String::as_str).collect();
    marks.extend([secret, t.as_str(), "TESTMARKER1r3dnot"]);
    assert_not_stored(&world, &marks);
}
