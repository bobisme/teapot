//! bn-2c0uw: process tests of `teapot templates list` over templates written
//! here: the rows and counts, hostile texts in every place that is shown, a
//! relative directory, and no project or engine. What is counted and never read
//! is tested in `teapot-engine/src/commands/templates/tests.rs`.

use std::path::Path;
use std::process::Output;

use crate::exit_codes::{code, stderr, stdout};
use crate::m6_5_token::{error_json, ok_json, run_in};
use crate::m6_surface::Surface;

/// Templates written for these tests.
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/cli/templates_fixtures");

pub const SURFACE: Surface = Surface {
    bone: "bn-2c0uw",
    commands: &["templates.list"],
    // A scratch project holds no checkout.
    example_exits: &[
        ("teapot templates list ./nuclei-templates", 1),
        (
            "teapot templates list ./nuclei-templates --unsupported --limit 1000",
            1,
        ),
        (
            "teapot templates list ./nuclei-templates --tags exposure,config --severity medium,high --json",
            1,
        ),
    ],
    no_captured: &[(
        "templates.list",
        "it prints texts of the files the user names, which templates.rs shows are escaped, and nothing a peer sent",
    )],
    real_output: |case| {
        case(&["templates", "list", FIXTURES], &[0]);
        case(&["templates", "list", FIXTURES, "--unsupported"], &[0]);
        case(
            &["templates", "list", FIXTURES, "--severity", "worst"],
            &[1],
        );
    },
    printed_as_is: &[("teapot templates list --help", 0)],
    not_printed: &[(
        "teapot templates list /absolute/path/to/nuclei-templates",
        "the fix of absolute-path-needed, shown only by an engine (whose directory is not the caller's), with a placeholder path",
    )],
    ..Surface::EMPTY
};

fn list(dir: &Path, args: &[&str]) -> Output {
    let mut all = vec!["templates", "list"];
    all.extend(args);
    run_in(dir, &all, b"")
}

/// The fixtures, from a directory without a project.
#[test]
fn templates_list_shows_what_is_supported_and_why_the_rest_is_not() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let v = ok_json(&list(tmp.path(), &[FIXTURES, "--json"]));
    let all = &v["templates"];
    assert_eq!(
        [&all["files"], &all["supported"], &all["unsupported"]],
        [6, 3, 3],
        "{all}"
    );
    let rows = all["rows"].as_array().expect("rows");
    let checks: Vec<&str> = rows.iter().filter_map(|r| r["check"].as_str()).collect();
    assert_eq!(
        checks,
        [
            "nuclei.lab-backup-file",
            "nuclei.lab-login",
            "nuclei.lab-callback"
        ]
    );
    assert_eq!(rows[1]["needs"], serde_json::json!(["methods-all"]));
    assert_eq!(rows[1]["requests"], 2);
    assert_eq!(rows[2]["needs"], serde_json::json!(["oob"]));
    let advice = v["advice"].as_array().expect("advice");
    assert!(
        advice.iter().any(|a| a["type"] == "templates-not-runnable"),
        "{advice:?}"
    );

    let out = list(tmp.path(), &[FIXTURES, "--unsupported"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    for part in [
        "lab-dns",
        "other-protocol",
        "lab-slow",
        "timing",
        "a matcher on `duration`",
        "lab-helper",
        "the function `generate_java_gadget`",
    ] {
        assert!(text.contains(part), "{part}\n{text}");
    }
    assert!(!text.contains("lab-login"), "{text}");
    let shown = format!("{text}{}", stderr(&out));
    assert!(shown.contains("cannot run them yet"), "{shown}");
}

/// A template's texts are somebody else's: no control character of them reaches a
/// terminal, whichever field it is in.
#[test]
fn texts_of_a_template_are_escaped() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let hostile = "\u{1b}]0;x\u{7}\u{202e}\r\nError: x";
    let write = |name: &str, text: String| {
        std::fs::write(tmp.path().join(name), text).expect("template");
    };
    // In YAML's double quotes every escape is possible.
    let quoted = r#""\e]0;x\a\u202e\r\nError: x""#;
    write(
        "good.yaml",
        format!(
            "id: good\ninfo:\n  name: {quoted}\n  tags: [{quoted}]\nhttp:\n  - path: ['{{{{BaseURL}}}}/']\n"
        ),
    );
    write(
        "bad.yaml",
        format!(
            "id: bad\ninfo:\n  name: {quoted}\nhttp:\n  - {quoted}: 1\n    path: ['{{{{BaseURL}}}}/']\n"
        ),
    );
    write(
        &format!("{}.yaml", hostile.replace('/', "")),
        "a: [".to_owned(),
    );
    for args in [
        &["."][..],
        &[".", "--unsupported"],
        &[".", "--fields", "id,name,tags,path,detail"],
    ] {
        let out = list(tmp.path(), args);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        let text = format!("{}{}", stdout(&out), stderr(&out));
        let raw = |c: char| (c.is_control() && c != '\n') || c == '\u{202e}';
        assert!(!text.contains(raw), "{args:?}: {text:?}");
        assert!(
            !text.lines().any(|line| line.starts_with("Error: x")),
            "{text}"
        );
    }
    let v = ok_json(&list(tmp.path(), &[".", "--json"]));
    assert_eq!(v["templates"]["rows"][0]["name"], hostile);
    assert_eq!(v["templates"]["files"], 3);
}

#[test]
fn a_directory_that_cannot_be_read_is_an_error() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let e = error_json(&list(tmp.path(), &["./nowhere", "--json"]), 1);
    assert_eq!(e["reason"], "templates-unreadable", "{e}");
    let v = ok_json(&list(tmp.path(), &[".", "--json"]));
    assert_eq!(v["templates"]["files"], 0);
    let advice = v["advice"].to_string();
    assert!(advice.contains("no-templates"), "{advice}");
}
