//! bn-12nr: every command teapot prints for a person to paste is quoted by
//! `teapot_core::shell::word`, and it reads back as the words it was made
//! from in sh, bash, zsh and fish. This is the one table: each row prints a
//! real command from one site with a hostile value (a flow ID, a host from a
//! captured flow, a name, a lead's text) in the slot a captured value takes,
//! and the shells must read the intended words and run nothing else.
//!
//! The sites that are out of the engine's reach have the same row in their
//! own crate (`teapot-tui`, `teapot`); `crates/teapot/tests/cli/quoting.rs`
//! fails on a quote helper written anywhere but in `shell`.

use teapot_api::commands::flows::RequestRepresentation;
use teapot_api::commands::flows_diff::FlowsDiffArgs;
use teapot_api::registry::{ArgClass, CommandLine};
use teapot_core::flow::FlowId;
use teapot_core::points::PointClass;
use teapot_core::scope::ScopeEntry;
use teapot_lua::api::lead::{LeadContext, LeadPoint, expand};
use teapot_store::export::shell::{CommandLine as Export, printf_command};
use teapot_test_support::printed::{HOSTILE, assert_output, assert_words, command_in};

/// A hostile `value` makes the printed command `words`.
fn reads(text: &str, words: &[&str]) {
    assert_words(&command_in(text), words);
}

// The lead template names `{flow}`, `{host}` and `{point}`: not format args.
#[allow(clippy::literal_string_with_formatting_args)]
#[test]
fn every_printed_command_reads_back_in_every_shell() {
    for &v in HOSTILE {
        // The registry's command lines: fix lines, `next` hints, reproduction
        // commands (`CommandLine::with_classed`, `with_tail_classed`).
        let line = CommandLine::with_classed(
            "teapot sessions show {} --label {}",
            &[(ArgClass::Kept, &v), (ArgClass::Kept, &"x y")],
        )
        .with_tail_classed("--also {}", &[(ArgClass::Kept, &v)]);
        assert_words(
            line.as_str(),
            &["sessions", "show", v, "--label", "x y", "--also", v],
        );

        // The entry hint: `teapot scope add HOST --path GLOB` (a glob with a
        // blank, `?` or `#` is refused before it is printed).
        let path = format!("/{v}");
        if let Ok(entry) = ScopeEntry::parse("example.com").and_then(|e| e.with_path(&path)) {
            let mut want = vec!["scope", "add", "example.com"];
            // The path every entry has by default is not printed.
            if path != "/*" {
                want.extend(["--path", &path]);
            }
            assert_words(&entry.add_command(), &want);
        }

        // The lead hint: a template filled with the flow's host and the
        // lead's point. A control character is refused, never printed.
        let ctx = LeadContext {
            flow: FlowId(7),
            host: v.to_owned(),
        };
        let point = LeadPoint {
            class: PointClass::Query,
            name: v.to_owned(),
        };
        match expand(
            "teapot leads show {flow} --host {host} --point {point}",
            &ctx,
            Some(&point),
        ) {
            Ok(text) => assert_words(
                &text,
                &[
                    "leads",
                    "show",
                    "7",
                    "--host",
                    v,
                    "--point",
                    &format!("query:{v}"),
                ],
            ),
            Err(why) => assert!(
                v.chars().any(char::is_control),
                "{v:?} was refused without a control character: {why}"
            ),
        }

        // The exported curl command: every word of it.
        let mut export = Export::new("printf '%s\\0'");
        assert!(export.arg(v.as_bytes()));
        assert!(export.opt("-H", v.as_bytes()));
        let script = String::from_utf8(export.finish()).expect("utf-8");
        let mut want = Vec::new();
        for w in [v, "-H", v] {
            want.extend_from_slice(w.as_bytes());
            want.push(0);
        }
        assert_output(&script, &want, false);
        // The body written by `printf`: the bytes come back whole.
        assert_output(
            &String::from_utf8(printf_command(v.as_bytes())).expect("utf-8"),
            v.as_bytes(),
            false,
        );

        // The hint to pin a name that does not resolve.
        reads(
            &crate::upstream::egress::pin_hint(v),
            &["hosts", "add", &format!("{v}=ADDR")],
        );

        // The stored browser clearance and how to drop it.
        reads(
            &crate::clearance::capture::Notice::for_host(v).line(),
            &["clearances", "drop", v],
        );

        // The hint that compares two flows (a flow argument as typed).
        let args: FlowsDiffArgs =
            serde_json::from_value(serde_json::json!({"a": v, "b": "2"})).expect("args");
        let note = crate::commands::flows_diff::request_note(
            &args,
            [
                (FlowId(1), true, RequestRepresentation::Unknown),
                (FlowId(2), false, RequestRepresentation::Unknown),
            ],
        )
        .expect("an edited flow gets a note");
        reads(&note, &["flows", "diff", v, "2", "--original"]);

        // The note about a session with no logged-out rule: the command in
        // the text and the command the advice carries.
        let advice = crate::commands::crawl::logged_out::undetected(
            Some(v),
            crate::commands::crawl::logged_out::NOT_CONFIGURED,
        )
        .expect("advice");
        reads(&advice.message, &["sessions", "check", v, "--save"]);
        // A name that recording changes is left out of the command (the
        // message carries it with a note); otherwise it is printed.
        if let Some(command) = advice.command {
            assert_words(command.as_str(), &["sessions", "check", v, "--save"]);
        }

        // A paused session's error.
        let paused = crate::sessions::SessionSendError::Paused {
            name: v.to_owned(),
            reason: "r".to_owned(),
            evidence: Vec::new(),
        };
        reads(&paused.to_string(), &["sessions", "show", v]);

        // The script that is not trusted yet.
        let message = crate::lua::trust::untrusted_message(v, true);
        let at = message.find("teapot scripts trust").expect("a command");
        let command = message[at..].split(", then ").next().expect("a command");
        assert_words(command, &["scripts", "trust", v, "--dry-run"]);
    }
}
