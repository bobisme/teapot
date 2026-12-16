//! bn-2c6hk: a summary fact fits 80 terminal columns whatever it holds: a
//! string with line breaks, wide characters, combining marks, a long path.
//! The CLI and the TUI's `:` line render a summary with the same text
//! renderer; `cases` and the two envelopes are shared with the TUI's test
//! (`tui::result_text`), so both are held to one table.

use std::borrow::Cow;

use serde_json::json;
use teapot_api::registry::{Envelope, Exit};
use teapot_tui::render_backend::{Span, text_area::graphemes};

use super::{Format, Style, status_summary, text};

/// The columns a line takes on a terminal: a character as the TUI measures
/// it, a tab to the next eight-column stop (bn-3sxnn). Independent of the
/// renderer's own measure, which takes a tab as the most a stop can advance.
pub fn cols(line: &str) -> usize {
    graphemes(line).fold(0, |col, g| {
        if g == "\t" {
            (col / 8 + 1) * 8
        } else {
            col + Span::raw(g).width()
        }
    })
}

/// Kinds of input a summary fact can hold, each far past 80 columns.
pub fn cases() -> Vec<(&'static str, String)> {
    vec![
        ("newline block", format!("x\n{}", "a".repeat(100))),
        (
            "newline block of wide characters",
            format!("x\n{}", "界".repeat(60)),
        ),
        (
            "indented block lines",
            format!("  {} \n\n  tail", "b".repeat(90)),
        ),
        ("tabs", format!("x\n{}", "\t".repeat(11))),
        ("tabs between words", format!("x\n{}", "ab\tcd ".repeat(20))),
        ("wide characters", "界".repeat(40)),
        ("wide words", "界界 ".repeat(30)),
        ("combining marks", "e\u{301}".repeat(90)),
        ("flags and emoji presentation", "🇯🇵❤\u{fe0f}".repeat(30)),
        ("long path", format!("/{}", "d".repeat(200))),
        (
            "long path with slashes",
            format!("/home/{}/.local/state/teapot/engine.log", "界x/".repeat(30)),
        ),
        (
            "mixed",
            format!(
                "log=/tmp/界/e\u{301}e\u{301}/x {}\nsecond {}\n\n  {}",
                "ab界c ".repeat(12),
                "界".repeat(50),
                "z".repeat(85)
            ),
        ),
    ]
}

fn envelope(value: serde_json::Value) -> Envelope {
    Envelope {
        key: Cow::Borrowed("status"),
        value,
        advice: Vec::new(),
        exit: Exit::Success,
    }
}

/// `teapot proxy status` holding `v` in the fields a user or a path sets.
pub fn proxy_status(v: &str) -> Envelope {
    envelope(json!({
        "running": true,
        "project": v,
        "engine": {"listener": v},
        "health": {"log": {"file": {"path": v}}},
    }))
}

/// `teapot scan status` holding `v` in a value, and in two check errors (the
/// block `summary_rest` joins with line breaks).
pub fn scan_status(v: &str) -> Envelope {
    envelope(json!({
        "job": 7,
        "state": "done",
        "reason": v,
        "waiting": {"on": v},
        "check_error_details": [
            {"check": v, "reason": v, "runs": 3},
            {"check": "second", "reason": v, "runs": 1},
        ],
    }))
}

/// What a viewer sees of `out` is all there: the printable characters of
/// `value` in order inside `out`, whatever the folding added or took (spaces
/// and line ends). The problem, if any.
pub fn check_all_there(label: &str, value: &str, out: &str) -> Option<String> {
    let squeeze = |s: &str| -> String { s.chars().filter(|c| !c.is_whitespace()).collect() };
    let (out, value) = (squeeze(out), squeeze(value));
    (!out.contains(&value)).then(|| format!("{label}: lost text"))
}

/// The problems of `out`: a line wider than 80 columns, or one that begins
/// with a combining mark (a cut inside a grapheme cluster).
pub fn check_fits(label: &str, out: &str) -> Vec<String> {
    let mut problems = Vec::new();
    for line in out.lines() {
        if cols(line) > 80 {
            problems.push(format!("{label}: {} columns: {line:?}", cols(line)));
        }
        if line.trim_start().starts_with('\u{301}') {
            problems.push(format!("{label}: a cluster is cut: {line:?}"));
        }
    }
    problems
}

/// Every kind of input in both summaries, rendered by `render`: all the
/// problems found, so a failure names every kind that overflows.
pub fn problems(prefix: &str, render: impl Fn(&str, Envelope) -> String) -> Vec<String> {
    let mut problems = Vec::new();
    for (name, value) in cases() {
        for (command, env) in [
            ("proxy.status", proxy_status(&value)),
            ("scan.status", scan_status(&value)),
        ] {
            let label = format!("{prefix}{command} / {name}");
            let out = render(command, env);
            problems.extend(check_fits(&label, &out).into_iter().take(1));
            problems.extend(check_all_there(&label, &value, &out));
        }
    }
    problems
}

fn fold_style() -> Style {
    Style {
        format: Format::Text,
        color: false,
        quiet: false,
        raw: false,
        fields: Vec::new(),
        blocks: false,
        ascii: false,
        header: true,
        bool_words: &[],
        null_words: &[],
        rows_field: None,
        facts: false,
        omit_empty: false,
        fields_given: false,
        fold_long: true,
    }
}

#[test]
fn every_line_of_a_cli_summary_fits_80_columns() {
    let found = problems("", |command, env| {
        let summary = status_summary(command, &env).expect("a summary");
        text::envelope(&summary, &fold_style())
    });
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn a_summary_without_fold_long_keeps_a_block_line_whole() {
    // Not a summary (a body, a head): its lines are the data, never folded.
    let env = envelope(json!({"body": format!("x\n{}", "a".repeat(100))}));
    let style = Style {
        fold_long: false,
        ..fold_style()
    };
    let out = text::envelope(&env, &style);
    assert!(out.lines().any(|l| cols(l) > 80), "{out}");
}
