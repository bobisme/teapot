//! Simulator tests of the five small things the M4 exit session found in the
//! TUI (S-A1 to S-A5). Owner: bn-29ty.
//!
//! S-A1, the session a macro run is sent as, is tested with the Sessions view
//! (`sessions_view.rs`, which has the stand-in engine for it). Here:
//!
//! - S-A4: a confirm reached from the `:` line says what the command will
//!   send (the registry's `will-do` words) and as which session;
//! - S-A5: the `next:` of a failed command prints its command once;
//! - S-A3: a crawl's result is one summary line, the whole result on Enter;
//! - S-A2: `sessions capture --wait` says it is waiting, and for whom.
//!
//! Every stand-in reply is built from the real `teapot-api` types and
//! serialised through serde, so a change of shape stops this file compiling.
//! Each is checked at 80x24 and 160x48.

use std::borrow::Cow;
use teapot_api::registry::CommandLine;

use serde_json::{Value, json};
use teapot_api::commands::crawl::{CrawlCut, CrawlReport, CrawlSettings};
use teapot_api::commands::macros_verify::MacrosVerifyArgs;
use teapot_api::commands::sessions::{SessionSource, SessionUsed};
use teapot_api::commands::sessions_capture::SessionsCaptureArgs;
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, Confirmation, Envelope, Exit, WILL_DO, reason,
};
use teapot_tui::app::client::Call;
use teapot_tui::app::{App, Msg};
use teapot_tui::overlays::command_line::Request;
use teapot_tui::overlays::result::waiting;
use teapot_tui::render_backend::{Key, KeyCode, Screen, Simulator};

use super::support::{FakeClient, LARGE, SMALL, app_with, assert_snapshot};

/// A hang guard, not a performance bound (bn-f6h6: a wait's own thread).
const GUARD: std::time::Duration = std::time::Duration::from_secs(20);

/// Types `line` on a `:` line and presses Enter.
fn run_line(sim: &mut Simulator<App>, line: &str) {
    sim.key(Key::char(':'));
    sim.type_text(line);
    sim.key(Key::new(KeyCode::Enter));
}

/// The screen's text with box borders gone and runs of blanks as one, so a
/// sentence a dialog wrapped reads whole.
fn flat(screen: &Screen) -> String {
    screen
        .text()
        .replace(['│', '┃', '║'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn no_control(text: &str) {
    for c in ['\u{1b}', '\u{7}', '\u{202e}', '\u{200f}'] {
        assert!(!text.contains(c), "{c:?} in {text}");
    }
}

const fn envelope(key: &'static str, value: Value, advice: Vec<Advice>) -> Envelope {
    Envelope {
        key: Cow::Borrowed(key),
        value,
        advice,
        exit: Exit::Success,
    }
}

// ---- S-A4: the confirm names what is sent ---------------------------------------

/// What the registry's `confirm_detail` of `macros verify` says, in its words.
const VERIFY_WILL_DO: &str = "macro `checkout` will run 2 times in one job (3 requests each \
    run, 6 requests in all); steps 2, 3 change state on the target and are sent 2 times (4 \
    state-changing sends)";

/// The refusal the registry gives a level 2 command with no yes.
fn needs_yes(detail: &str, fix: &str) -> CommandError {
    CommandError::usage(
        reason::CONFIRMATION_REQUIRED,
        format!("teapot macros verify is destructive; confirm it with --yes: {detail}"),
    )
    .with_advice(Advice::new(AdviceLevel::Info, WILL_DO, detail))
    .with_fix(CommandLine::stored(fix).expect("a line"))
}

#[test]
fn a_verify_started_from_the_command_line_says_what_it_sends_and_as_whom() {
    let client = FakeClient::new();
    client.reply(Err(needs_yes(
        VERIFY_WILL_DO,
        "teapot macros verify checkout --session alice --yes",
    )));
    let mut sim = app_with(&client);
    run_line(&mut sim, "macros verify checkout --session alice");
    assert_eq!(sim.model().overlays().top(), Some("confirm"));
    assert_eq!(client.calls().len(), 1, "nothing is sent before the yes");
    for (w, h) in [SMALL, LARGE] {
        let text = flat(&sim.screen(w, h));
        assert!(text.contains("Run `macros verify`"), "{text}");
        assert!(text.contains("will run 2 times"), "{text}");
        assert!(text.contains("4 state-changing sends"), "{text}");
        assert!(text.contains("Sent as session alice."), "{text}");
    }
    assert_snapshot("small_verify_confirm_80x24", &sim.screen(SMALL.0, SMALL.1));
    assert_snapshot("small_verify_confirm_160x48", &sim.screen(LARGE.0, LARGE.1));
    // The yes sends the same call with the confirmation, once.
    sim.key(Key::char('y'));
    let calls = client.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1].confirmation, Confirmation::Yes);
    assert_eq!(calls[1].args, calls[0].args);
    assert_eq!(calls[1].args["session"], "alice");
}

#[test]
fn a_verify_with_no_session_named_says_which_one_applies_and_no_sends_nothing() {
    let client = FakeClient::new();
    client.reply(Err(needs_yes(
        VERIFY_WILL_DO,
        "teapot macros verify checkout --yes",
    )));
    let mut sim = app_with(&client);
    run_line(&mut sim, "macros verify checkout");
    for (w, h) in [SMALL, LARGE] {
        let text = flat(&sim.screen(w, h));
        assert!(text.contains("will run 2 times"), "{text}");
        assert!(
            text.contains("Sent as the project default session"),
            "{text}"
        );
    }
    sim.key(Key::char('n'));
    assert_eq!(client.calls().len(), 1, "no sends nothing");
    assert_eq!(sim.model().overlays().top(), None);
}

#[test]
fn the_words_and_the_session_in_a_confirm_are_escaped_and_cut() {
    let client = FakeClient::new();
    let hostile = format!("macro \u{1b}[2J\u{202e}x{} \u{7}", "y".repeat(2_000));
    client.reply(Err(needs_yes(&hostile, "teapot macros verify m --yes")));
    let mut sim = app_with(&client);
    let args = MacrosVerifyArgs {
        name: "m".to_owned(),
        session: Some(format!("s\u{1b}]0;pwn\u{7}\u{200f}{}", "z".repeat(500))),
        dry_run: false,
    };
    let call = Call::new(
        "macros.verify",
        serde_json::to_value(&args).expect("args serialise"),
    );
    sim.send(teapot_tui::app::Msg::Line(Request::Run(call)));
    assert_eq!(sim.model().overlays().top(), Some("confirm"));
    for (w, h) in [SMALL, LARGE] {
        let text = sim.screen(w, h).text();
        no_control(&text);
        assert!(!text.contains(&"y".repeat(450)), "an unbounded detail");
        assert!(!text.contains(&"z".repeat(100)), "an unbounded session");
    }
}

// ---- S-A5: the next step is printed once ----------------------------------------

/// The refusal `requests send` gives a request whose connection dropped.
fn outcome_unknown() -> CommandError {
    CommandError::system(
        "outcome-unknown",
        "the outcome is unknown: the connection closed; the server may have acted on the \
         request, so it was not sent again (flow 198, 106 bytes written, state interrupted)",
    )
    .with_advice(teapot_engine::commands::flows::outcome_unknown_advice(198))
    .with_advice(Advice::next("teapot flows show 198"))
}

#[test]
fn the_next_step_of_a_failed_command_is_printed_once() {
    let client = FakeClient::new();
    client.reply(Err(outcome_unknown()));
    let mut sim = app_with(&client);
    run_line(&mut sim, "requests send GET http://127.0.0.1:9/act-drop");
    assert_eq!(sim.model().overlays().top(), Some("result"));
    for (w, h) in [SMALL, LARGE] {
        let text = sim.screen(w, h).text();
        assert_eq!(
            text.matches("teapot flows show 198").count(),
            1,
            "the command is printed once:\n{text}"
        );
        assert!(text.contains("next:"), "{text}");
    }
    assert_snapshot("small_next_once_80x24", &sim.screen(SMALL.0, SMALL.1));
    assert_snapshot("small_next_once_160x48", &sim.screen(LARGE.0, LARGE.1));
    // Enter still takes the next step to the line.
    sim.key(Key::new(KeyCode::Enter));
    assert_eq!(sim.model().overlays().top(), Some("command"));
    assert!(sim.screen(SMALL.0, SMALL.1).contains(":flows show 198"));
}

// ---- S-A3: a crawl's result is a summary line -----------------------------------

/// A crawl report, as `crawl start` answers: running, as alice, nothing found
/// yet; the seeds are target text.
fn crawl_report() -> CrawlReport {
    CrawlReport {
        job: Some(7),
        state: "running".to_owned(),
        reason: None,
        session: SessionUsed {
            name: Some("alice".to_owned()),
            source: SessionSource::Flag,
        },
        seeds: vec!["http://127.0.0.1:9/app/account\u{1b}[2J".to_owned()],
        settings: CrawlSettings {
            mode: "http".to_owned(),
            max_requests: 200,
            max_time_secs: 600,
            depth: 5,
            max_pages: 500,
            rate: None,
            forms: "get".to_owned(),
            robots: "list".to_owned(),
            include_destructive: false,
        },
        pages: 12,
        failed: 1,
        blocked: 0,
        frontier: 3,
        queued: 20,
        shapes: 9,
        state_changing: 0,
        refused_by_reason: Vec::new(),
        refused_total: 2,
        backend_refused: Vec::new(),
        avoided: Vec::new(),
        avoided_count: 0,
        skipped: Vec::new(),
        cut: CrawlCut::default(),
        redirects: 0,
        login_redirects: Vec::new(),
        blocked_hosts: Vec::new(),
        units: 137,
        units_left: Some(463),
        logged_out: None,
        logged_out_detection: None,
        withheld: None,
        // bn-29ty: bn-3pp4 added a header-session auth field to CrawlReport;
        // this stand-in crawl has a cookie session, so it authenticates with
        // nothing to report here.
        auth: None,
        started: Some("2026-11-21T10:00:00Z".to_owned()),
        ended: None,
        sitemap: Some(CommandLine::fixed("teapot sitemap show 127.0.0.1")),
        retries: None,
        browser: None,
        mode_guess: None,
        evidence_version: 2,
        legacy_evidence_withheld: 0,
        api: None,
    }
}

#[test]
fn a_crawl_started_from_the_line_shows_a_summary_and_the_whole_result_on_enter() {
    let client = FakeClient::new();
    client.reply(Ok(envelope(
        "crawl",
        serde_json::to_value(crawl_report()).expect("a report serialises"),
        vec![Advice::next("teapot crawl status")],
    )));
    let mut sim = app_with(&client);
    run_line(
        &mut sim,
        "crawl start http://127.0.0.1:9/app/account --mode http",
    );
    assert_eq!(sim.model().overlays().top(), Some("result"));
    for (w, h) in [SMALL, LARGE] {
        let text = flat(&sim.screen(w, h));
        assert!(
            text.contains(
                "crawl job 7: running, http, as alice, 12 pages, 1 failed, 2 refused, 137 units"
            ),
            "{text}"
        );
        assert!(!text.contains("\"pages\""), "no raw JSON yet: {text}");
        assert!(!text.contains("max_requests"), "{text}");
        assert!(text.contains("Enter full result"), "{text}");
        no_control(&text);
    }
    assert_snapshot("small_crawl_summary_80x24", &sim.screen(SMALL.0, SMALL.1));
    assert_snapshot("small_crawl_summary_160x48", &sim.screen(LARGE.0, LARGE.1));
    // Enter shows the whole result.
    sim.key(Key::new(KeyCode::Enter));
    assert_eq!(sim.model().overlays().top(), Some("result"));
    for (w, h) in [SMALL, LARGE] {
        let text = flat(&sim.screen(w, h));
        assert!(text.contains("\"avoided_count\": 0"), "{text}");
        assert!(text.contains("crawl: {"), "{text}");
        no_control(&text);
    }
    assert_snapshot("small_crawl_full_160x48", &sim.screen(LARGE.0, LARGE.1));
    // The next Enter is the next step again.
    sim.key(Key::new(KeyCode::Enter));
    assert_eq!(sim.model().overlays().top(), Some("command"));
    assert!(sim.screen(SMALL.0, SMALL.1).contains(":crawl status"));
}

#[test]
fn a_summary_never_shows_a_seed_or_an_unescaped_session() {
    let client = FakeClient::new();
    let mut report = crawl_report();
    report.session.name = Some(format!("a\u{1b}[2J\u{202e}{}", "w".repeat(300)));
    report.reason = Some("budget-requests".to_owned());
    report.state = "budget".to_owned();
    client.reply(Ok(envelope(
        "crawl",
        serde_json::to_value(report).expect("a report serialises"),
        Vec::new(),
    )));
    let mut sim = app_with(&client);
    run_line(&mut sim, "crawl status");
    for (w, h) in [SMALL, LARGE] {
        let text = sim.screen(w, h).text();
        no_control(&text);
        assert!(!text.contains(&"w".repeat(100)), "an unbounded name");
        assert!(!text.contains("127.0.0.1:9"), "a seed in the summary");
        assert!(text.contains("budget (budget-requests)"), "{text}");
    }
}

// ---- S-A2: a capture that waits says so -----------------------------------------

#[test]
fn a_capture_that_waits_says_for_whom_and_for_how_long_and_esc_stops_the_waiting() {
    let args = SessionsCaptureArgs {
        name: "alice".to_owned(),
        wait: true,
        timeout: Some(90),
        ..SessionsCaptureArgs::default()
    };
    let call = Call::new(
        "sessions.capture",
        serde_json::to_value(&args).expect("args serialise"),
    );
    // bn-f6h6: the stand-in answers at once, on the wait's own thread; the
    // answer is taken in on the next tick, so the note is up until then.
    let mut sim = app_with(&FakeClient::new());
    sim.send(Msg::Line(Request::Run(call)));
    assert_eq!(sim.model().overlays().top(), Some("waiting"));
    for (w, h) in [SMALL, LARGE] {
        let text = flat(&sim.screen(w, h));
        assert!(text.contains("waiting for a login as alice"), "{text}");
        assert!(text.contains("90 s"), "{text}");
        assert!(text.contains("Esc"), "{text}");
    }
    assert_snapshot("small_capture_wait_80x24", &sim.screen(SMALL.0, SMALL.1));
    assert_snapshot("small_capture_wait_160x48", &sim.screen(LARGE.0, LARGE.1));
    // Other keys do nothing; Esc ends the wait (bn-f6h6: and what that
    // means is said once it has ended).
    sim.key(Key::char('x'));
    assert_eq!(sim.model().overlays().top(), Some("waiting"));
    sim.key(Key::new(KeyCode::Esc));
    assert_eq!(sim.model().overlays().top(), None);
    assert!(sim.model().waits().settle(GUARD), "the wait ended");
}

#[test]
fn only_a_capture_that_waits_has_a_note() {
    let plain = SessionsCaptureArgs {
        name: "alice".to_owned(),
        from: Some("@last".to_owned()),
        ..SessionsCaptureArgs::default()
    };
    let call = |args: &SessionsCaptureArgs| {
        Call::new(
            "sessions.capture",
            serde_json::to_value(args).expect("args serialise"),
        )
    };
    assert!(waiting::describe(&call(&plain)).is_none());
    let other = Call::new("sessions.list", json!({"wait": true}));
    assert!(waiting::describe(&other).is_none());
}

#[test]
fn the_note_ends_when_the_capture_answers_and_the_answer_is_shown() {
    let client = FakeClient::new();
    client.reply(Err(CommandError::system(
        "capture-timed-out",
        "no login was seen on the main listener within 120 seconds",
    )
    .with_fix("teapot sessions capture alice --wait --timeout 240")));
    let mut sim = app_with(&client);
    run_line(&mut sim, "sessions capture alice --wait");
    // bn-f6h6: the answer comes on the wait's own thread, in on the tick.
    assert!(sim.model().waits().settle(GUARD), "the capture answered");
    sim.advance(sim.tick_period().expect("the app ticks"));
    // The tick's own reads (the status, the scope) are not the capture.
    let calls: Vec<Call> = client
        .calls()
        .into_iter()
        .filter(|c| c.command == "sessions.capture")
        .collect();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].args["wait"], json!(true));
    // The answer is on top and the note is not left under it.
    assert_eq!(sim.model().overlays().top(), Some("result"));
    let text = flat(&sim.screen(LARGE.0, LARGE.1));
    assert!(text.contains("no login was seen"), "{text}");
    sim.key(Key::new(KeyCode::Esc));
    assert_eq!(sim.model().overlays().top(), None, "no note left behind");
}

#[test]
fn a_hostile_session_name_in_the_note_is_escaped_and_cut() {
    let args = SessionsCaptureArgs {
        name: format!("a\u{1b}]0;pwn\u{7}\u{202e}{}", "q".repeat(400)),
        wait: true,
        ..SessionsCaptureArgs::default()
    };
    let call = Call::new(
        "sessions.capture",
        serde_json::to_value(&args).expect("args serialise"),
    );
    let mut sim = app_with(&FakeClient::new());
    sim.send(Msg::Line(Request::Run(call)));
    assert_eq!(sim.model().overlays().top(), Some("waiting"));
    for (w, h) in [SMALL, LARGE] {
        let text = sim.screen(w, h).text();
        no_control(&text);
        assert!(!text.contains(&"q".repeat(100)), "an unbounded name");
        assert!(text.contains("120 s"), "the default time limit: {text}");
    }
}
