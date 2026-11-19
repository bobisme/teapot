//! Snapshots of the CLI front end through the hidden `debug` noun (bn-1qi):
//! root and command `--help`, text and JSON output, and errors with their fix.
//!
//! bn-2nv snapshots every real command's help and schema in `snapshots.rs`;
//! these pin the shape the generator gives every command.

use crate::exit_codes::{code, stderr, stdout, teapot};

#[test]
fn root_help() {
    let out = teapot(&["--help"]);
    assert_eq!(code(&out), 0);
    insta::assert_snapshot!(stdout(&out));
}

#[test]
fn command_help_has_examples_workflow_and_json() {
    let out = teapot(&["debug", "echo", "--help"]);
    assert_eq!(code(&out), 0);
    let help = stdout(&out);
    assert!(help.contains("Examples:\n  # Echo two words\n  teapot debug echo hello world"));
    assert!(help.contains("Agent workflow:"));
    assert!(help.contains("--json"));
    insta::assert_snapshot!(help);
}

#[test]
fn streaming_command_help() {
    insta::assert_snapshot!(stdout(&teapot(&["debug", "tail", "--help"])));
}

#[test]
fn text_output() {
    insta::assert_snapshot!(stdout(&teapot(&[
        "debug",
        "echo",
        "GET",
        "/v1/orders",
        "x"
    ])));
}

#[test]
fn pretty_output() {
    insta::assert_snapshot!(stdout(&teapot(&[
        "debug",
        "echo",
        "GET",
        "/v1/orders",
        "--format",
        "pretty"
    ])));
}

#[test]
fn one_object_output() {
    insta::assert_snapshot!(stdout(&teapot(&["debug", "echo", "GET", "--one"])));
}

#[test]
fn json_output() {
    insta::assert_snapshot!(stdout(&teapot(&["debug", "echo", "GET", "--json"])));
}

#[test]
fn error_with_its_fix() {
    let out = teapot(&["debug", "echo", "x", "--fail", "refused"]);
    insta::assert_snapshot!(stderr(&out));
    let out = teapot(&["debug", "echo", "x", "--fail", "refused", "--json"]);
    insta::assert_snapshot!(stderr(&out));
}

#[test]
fn unknown_command_suggests_the_nearest() {
    let out = teapot(&["echo", "debug"]);
    assert_eq!(code(&out), 1);
    insta::assert_snapshot!(stderr(&out));
    let out = teapot(&["debug", "ecko", "--json"]);
    insta::assert_snapshot!(stderr(&out));
}

#[test]
fn unknown_flag_suggests_the_nearest() {
    let out = teapot(&["debug", "echo", "--levle", "2"]);
    assert_eq!(code(&out), 1);
    insta::assert_snapshot!(stderr(&out));
}
