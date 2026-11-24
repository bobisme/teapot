//! CLI tests of `teapot flows diff`, including escaping of captured bytes.
//!
//! Owner: bn-1w9.
//!
//! The built binary with no engine, over a project whose flows went in through
//! the real store writer (`crate::flows::project`). The writer stores the
//! request head and the response body, so the cases differ in the request
//! target and headers and in the response status, headers and body.

use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::Value;

use crate::exit_codes::{code, stderr, stdout};
use crate::flows::{Spec, flow, project, spec, store_flows};

fn run(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_teapot"))
        .args(args)
        .arg("--project")
        .arg(root)
        .env("HOME", root)
        .env_remove("XDG_DATA_HOME")
        .env_remove("TEAPOT_FORMAT")
        .env("TERM", "xterm")
        .env("NO_COLOR", "1")
        .current_dir(root)
        .stdin(Stdio::null())
        .output()
        .expect("teapot runs")
}

fn json(out: &Output) -> Value {
    serde_json::from_str(stdout(out).trim()).unwrap_or_else(|e| panic!("{e}: {}", stdout(out)))
}

/// No byte that a terminal acts on, other than line feed.
fn assert_inert(text: &str) {
    for (i, c) in text.char_indices() {
        assert!(
            !(c.is_control() && c != '\n'),
            "control {c:?} at {i} in {text:?}"
        );
    }
}

/// The plan 7.3 pair: an order and its replay with `qty` set to -1, which
/// the server answers with a 500 and a similar body.
fn replay_pair() -> Vec<Spec> {
    vec![
        Spec {
            method: b"POST",
            path: b"/v1/orders".to_vec(),
            content_type: b"application/json",
            body: br#"{"id":7,"items":[{"sku":"a1","qty":2}],"note":"ok"}"#.to_vec(),
            ..spec("/v1/orders")
        },
        Spec {
            method: b"POST",
            path: b"/v1/orders".to_vec(),
            status: 500,
            content_type: b"application/json",
            body: br#"{"id":7,"items":[{"sku":"a1","qty":-1}],"note":"ok"}"#.to_vec(),
            ..spec("/v1/orders")
        },
    ]
}

/// Acceptance: after the 7.3 replay, `flows diff` shows the changed `qty`
/// and the status line.
#[test]
fn diff_of_a_replay_shows_the_changed_qty_and_the_status_line() {
    let (_tmp, root) = project(replay_pair());
    let out = run(&root, &["flows", "diff", "1", "2"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("status  200 -> 500"), "{text}");
    assert!(text.contains("$.items[0].qty  2 -> -1"), "{text}");
    assert!(text.contains("Next: teapot flows show 2"), "{text}");
    insta::assert_snapshot!("replay_text", text);
}

#[test]
fn json_is_the_whole_structured_diff() {
    let (_tmp, root) = project(replay_pair());
    let out = run(&root, &["flows", "diff", "@-2", "@last", "--json"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let value = json(&out);
    let diff = &value["diff"];
    assert_eq!((diff["a"].as_u64(), diff["b"].as_u64()), (Some(1), Some(2)));
    assert_eq!(diff["summary"]["status"], "changed");
    assert_eq!(diff["summary"]["status_code"]["b"], 500);
    assert_eq!(diff["summary"]["identical"], false);
    assert_eq!(diff["response"]["presence"], "both");
    let changes = &diff["response"]["diff"]["body"]["detail"]["changes"];
    assert_eq!(changes[0]["path"], "$.items[0].qty");
    assert_eq!(changes[0]["before"], "2");
    assert_eq!(changes[0]["after"], "-1");
    assert!(diff["request"]["headers"].is_object());
    insta::assert_json_snapshot!("replay_json", value);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one matrix keeps every clearance provenance and diff view paired"
)]
fn clearance_bound_identity_is_masked_in_every_diff_mode_and_ordinary_ua_remains() {
    const COOKIE_A: &str = "DIFF-clearance-cookie-a";
    const COOKIE_B: &str = "DIFF-clearance-cookie-b";
    const AGENT_A: &str = "DIFF-clearance-agent-a";
    const AGENT_B: &str = "DIFF-clearance-agent-b";
    const HINT_A: &str = "DIFF-clearance-hint-a";
    const HINT_B: &str = "DIFF-clearance-hint-b";
    const ORDINARY_A: &str = "DIFF-ordinary-client-a";
    const ORDINARY_B: &str = "DIFF-ordinary-client-b";

    let clearance = |cookie: &str, agent: &str, hint: &str| {
        let mut flow = flow(Spec {
            request_headers: vec![
                (b"host".to_vec(), b"api.example.com".to_vec()),
                (
                    b"cookie".to_vec(),
                    format!("cf_clearance={cookie}").into_bytes(),
                ),
                (b"user-agent".to_vec(), agent.as_bytes().to_vec()),
                (b"sec-ch-ua".to_vec(), hint.as_bytes().to_vec()),
            ],
            ..spec("/clearance-diff")
        });
        flow.request_sent = Some(flow.request.clone());
        flow.provenance = teapot_core::flow::Provenance::Clearance;
        flow.annotations.tags.insert("edited-content".to_owned());
        flow
    };
    let flows = [
        clearance(COOKIE_A, AGENT_A, HINT_A),
        clearance(COOKIE_B, AGENT_B, HINT_B),
    ];
    let (_tmp, root) = store_flows(&flows);
    let clearance_markers = [COOKIE_A, COOKIE_B, AGENT_A, AGENT_B, HINT_A, HINT_B];

    for args in [
        &["flows", "diff", "1", "2"][..],
        &["flows", "diff", "1", "2", "--json"],
        &["flows", "diff", "1", "2", "--raw"],
        &["flows", "diff", "1", "2", "--part", "headers"],
    ] {
        let out = run(&root, args);
        assert_eq!(code(&out), 0, "{args:?}: {}", stderr(&out));
        let shown = stdout(&out);
        for marker in clearance_markers {
            assert!(!shown.contains(marker), "{args:?}: {shown}");
        }
    }

    for args in [
        &["flows", "diff", "1", "2", "--original"][..],
        &["flows", "diff", "1", "2", "--original", "--json"],
    ] {
        let out = run(&root, args);
        assert_eq!(code(&out), 0, "{args:?}: {}", stderr(&out));
        let shown = stdout(&out);
        for marker in clearance_markers {
            assert!(!shown.contains(marker), "{args:?}: {shown}");
        }
    }

    let pipeline = |client: &str, cookie: &str, agent: &str, hint: &str| {
        let mut flow = flow(Spec {
            request_headers: vec![
                (b"host".to_vec(), b"api.example.com".to_vec()),
                (b"cookie".to_vec(), b"ordinary=value".to_vec()),
                (b"user-agent".to_vec(), client.as_bytes().to_vec()),
            ],
            ..spec("/pipeline-clearance-diff")
        });
        let mut sent = flow.request.clone();
        sent.headers
            .set(b"cookie", format!("cf_clearance={cookie}").into_bytes());
        sent.headers.set(b"user-agent", agent.as_bytes().to_vec());
        sent.headers.set(b"sec-ch-ua", hint.as_bytes().to_vec());
        flow.request_sent = Some(sent);
        flow.provenance = teapot_core::flow::Provenance::ClearanceSent;
        flow.annotations.tags.insert("edited-content".to_owned());
        flow
    };
    let (_tmp, root) = store_flows(&[
        pipeline(ORDINARY_A, COOKIE_A, AGENT_A, HINT_A),
        pipeline(ORDINARY_B, COOKIE_B, AGENT_B, HINT_B),
    ]);
    for args in [
        &["flows", "diff", "1", "2"][..],
        &["flows", "diff", "1", "2", "--json"],
    ] {
        let shown = stdout(&run(&root, args));
        for marker in clearance_markers {
            assert!(!shown.contains(marker), "{args:?}: {shown}");
        }
    }
    for args in [
        &["flows", "diff", "1", "2", "--original"][..],
        &["flows", "diff", "1", "2", "--original", "--json"],
    ] {
        let shown = stdout(&run(&root, args));
        assert!(shown.contains(ORDINARY_A), "{args:?}: {shown}");
        assert!(shown.contains(ORDINARY_B), "{args:?}: {shown}");
        assert!(!shown.contains("ordinary=value"), "{args:?}: {shown}");
    }

    let ordinary = |agent: &str| {
        let mut flow = flow(Spec {
            request_headers: vec![
                (b"host".to_vec(), b"api.example.com".to_vec()),
                (b"user-agent".to_vec(), agent.as_bytes().to_vec()),
            ],
            ..spec("/ordinary-diff")
        });
        flow.request_sent = Some(flow.request.clone());
        flow.annotations.tags.insert("edited-content".to_owned());
        flow
    };
    let (_tmp, root) = store_flows(&[ordinary(ORDINARY_A), ordinary(ORDINARY_B)]);
    for args in [
        &["flows", "diff", "1", "2", "--original"][..],
        &["flows", "diff", "1", "2", "--original", "--json"],
    ] {
        let shown = stdout(&run(&root, args));
        assert!(shown.contains(ORDINARY_A), "{args:?}: {shown}");
        assert!(shown.contains(ORDINARY_B), "{args:?}: {shown}");
    }
}

#[test]
fn a_flow_compared_with_itself_is_identical() {
    let (_tmp, root) = project(replay_pair());
    let out = run(&root, &["flows", "diff", "1", "1", "--json"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(json(&out)["diff"]["summary"]["identical"], true);
    let text = stdout(&run(&root, &["flows", "diff", "1", "1"]));
    assert!(text.contains("identical  yes"), "{text}");
}

#[test]
fn part_limits_what_text_shows_and_json_stays_whole() {
    let (_tmp, root) = project(replay_pair());
    let body = stdout(&run(&root, &["flows", "diff", "1", "2", "--part", "body"]));
    assert!(body.contains("$.items[0].qty"), "{body}");
    let headers = stdout(&run(
        &root,
        &["flows", "diff", "1", "2", "--part", "headers"],
    ));
    assert!(!headers.contains("$.items[0].qty"), "{headers}");
    let request = stdout(&run(
        &root,
        &["flows", "diff", "1", "2", "--part", "request"],
    ));
    assert!(!request.contains("== response =="), "{request}");
    let response = stdout(&run(
        &root,
        &["flows", "diff", "1", "2", "--part", "response"],
    ));
    assert!(!response.contains("== request =="), "{response}");
    let whole = json(&run(
        &root,
        &["flows", "diff", "1", "2", "--part", "headers", "--json"],
    ));
    assert!(whole["diff"]["response"]["diff"]["body"]["detail"]["changes"][0].is_object());
}

#[test]
fn text_bodies_come_with_context_lines() {
    let lines = |n: &str| format!("one\ntwo\nthree\n{n}\nfive\nsix\nseven\n").into_bytes();
    let (_tmp, root) = project(vec![
        Spec {
            body: lines("four"),
            ..spec("/t")
        },
        Spec {
            body: lines("FOUR"),
            ..spec("/t")
        },
    ]);
    let text = stdout(&run(&root, &["flows", "diff", "1", "2", "--context", "2"]));
    assert!(text.contains("@@ -2,5 +2,5 @@"), "{text}");
    assert!(
        text.contains(" two\n three\n-four\n+FOUR\n five\n six\n"),
        "{text}"
    );
    let none = stdout(&run(&root, &["flows", "diff", "1", "2", "--context", "0"]));
    assert!(none.contains("@@ -4,1 +4,1 @@"), "{none}");
    assert!(!none.contains("three"), "{none}");
    insta::assert_snapshot!("text_context", text);
}

/// Acceptance: a control sequence inside a body (and a header, and the
/// target) is escaped in text output, and `--raw` is the explicit opt-out.
#[test]
fn control_sequences_in_captured_bytes_are_escaped_in_text_output() {
    let evil = b"\x1b]0;pwned\x07\x1b[2J\r\x00".to_vec();
    let body = |tail: &[u8]| [&b"first\nsecond \x1b[31mred\n"[..], tail, b"\n"].concat();
    let (_tmp, root) = project(vec![
        Spec {
            body: body(b"same"),
            ..spec("/a")
        },
        Spec {
            path: b"/\x1b[2Jb".to_vec(),
            request_headers: vec![(b"x-evil".to_vec(), evil.clone())],
            body: body(&evil),
            ..spec("/a")
        },
    ]);
    for format in ["text", "pretty"] {
        let out = run(&root, &["flows", "diff", "1", "2", "--format", format]);
        assert_eq!(code(&out), 0, "{format}: {}", stderr(&out));
        let text = stdout(&out);
        assert_inert(&text);
        assert_inert(&stderr(&out));
        // The change is still reported, with the sequences visible as text.
        assert!(text.contains("x-evil"), "{text}");
        assert!(
            text.contains("\\x1b") || text.contains("\\u{1b}") || text.contains("^["),
            "{text}"
        );
    }
    let raw = stdout(&run(&root, &["flows", "diff", "1", "2", "--raw"]));
    assert!(raw.contains('\u{1b}'), "--raw leaves the bytes as they are");
    // In JSON the bytes are JSON-escaped, never raw.
    let out = run(&root, &["flows", "diff", "1", "2", "--json"]);
    assert!(!stdout(&out).contains('\u{1b}'));
}

#[test]
fn bad_input_is_a_usage_error_with_a_fix() {
    let (_tmp, root) = project(replay_pair());
    for args in [
        &["flows", "diff", "1", "99"][..],
        &["flows", "diff", "nope", "1"],
        &["flows", "diff", "1", "2", "--context", "101"],
        &["flows", "diff", "@-9", "1"],
    ] {
        let out = run(&root, args);
        assert_eq!(code(&out), 1, "{args:?}: {}", stderr(&out));
        assert!(
            stderr(&out).contains("Fix: teapot "),
            "{args:?}: {}",
            stderr(&out)
        );
    }
}
