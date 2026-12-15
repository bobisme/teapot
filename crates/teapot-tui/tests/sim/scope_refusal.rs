//! A send refused for scope opens "Add <host> to scope and send?" from any
//! action, not only the editors (bn-e3up): quick replay, the `:` line, the
//! scan dialog; what the dialog resends, and what it never adds.
//!
//! The command client is a recording stand-in, so the tests read what was
//! sent and how often.

use std::sync::{Arc, Mutex};

use serde_json::json;
use teapot_api::commands::flows::FlowRow;
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, Confirmation, REQUESTS_SENT, reason,
};
use teapot_tui::app::client::Call;
use teapot_tui::app::{App, Msg};
use teapot_tui::bridge::{Bridge, Feed};
use teapot_tui::overlays::scope::{RetryFn, offer_retry};
use teapot_tui::render_backend::{Cmd, Event, Key, KeyCode, LogBuffer, Simulator};

use super::support::{FakeClient, done, small};

fn flow(id: u64, host: &str) -> FlowRow {
    serde_json::from_value(json!({
        "id": id, "state": "complete", "started_at": "2026-11-20T10:00:00Z",
        "websocket": false, "method": "GET", "scheme": "https", "host": host,
        "port": 443, "path": "/", "status": 200, "size": "1.2kb",
        "length": 1234, "type": "json", "time": "83ms", "time_ms": 83,
    }))
    .expect("a flow row")
}

/// The app with two flows in the table and the first selected.
fn app_with(client: &FakeClient) -> (Simulator<App>, Feed) {
    let (bridge, feed) = Bridge::new(100);
    let app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(client.handle());
    let mut sim = Simulator::new(app);
    feed.commit(vec![flow(1, "a.example.com"), flow(2, "b.example.com")]);
    sim.event(&Event::Dirty);
    (sim, feed)
}

fn out_of_scope(host: &str) -> CommandError {
    CommandError::refused(
        "out-of-scope",
        format!("{host} is out of scope, so the request was not sent."),
    )
    .with_fix(teapot_api::registry::CommandLine::with_classed(
        "teapot scope add {}",
        &[(teapot_api::registry::ArgClass::Filter, &host)],
    ))
}

/// The commands sent, without the reads the table and its message pane make.
/// The engine's pre-flight refusal of a scan: nothing was sent.
fn refused_before_sending(host: &str) -> CommandError {
    out_of_scope(host).with_advice(Advice::new(AdviceLevel::Info, REQUESTS_SENT, "0"))
}

fn commands(client: &FakeClient) -> Vec<String> {
    names(&client.calls())
}

fn names(calls: &[Call]) -> Vec<String> {
    calls
        .iter()
        .map(|c| c.command.clone())
        .filter(|c| !matches!(c.as_str(), "flows.show" | "flows.list"))
        .collect()
}

/// The sends only, as a test reads them.
fn sent(client: &FakeClient) -> Vec<Call> {
    client
        .calls()
        .into_iter()
        .filter(|c| !matches!(c.command.as_str(), "flows.show" | "flows.list"))
        .collect()
}

fn top(sim: &Simulator<App>) -> Option<&'static str> {
    sim.model().overlays().top()
}

fn esc(sim: &mut Simulator<App>) {
    sim.key(Key::new(KeyCode::Esc));
}

fn enter(sim: &mut Simulator<App>) {
    sim.key(Key::new(KeyCode::Enter));
}

fn run_line(sim: &mut Simulator<App>, line: &str) {
    sim.key(Key::char(':'));
    sim.type_text(line);
    enter(sim);
}

#[test]
fn a_refused_quick_replay_asks_and_enter_adds_the_exact_host_and_replays_once() {
    let client = FakeClient::new();
    let (mut sim, _feed) = app_with(&client);
    client.reply(Err(refused_before_sending("api.example.com")));
    sim.key(Key::char('r'));
    assert_eq!(top(&sim), Some("scope"));
    let screen = small(&mut sim).text();
    assert!(
        screen.contains("Add api.example.com to scope and send?"),
        "{screen}"
    );
    assert!(
        screen.contains("is out of scope"),
        "the refusal still shows: {screen}"
    );
    assert_eq!(commands(&client), ["flows.replay"], "nothing more yet");

    enter(&mut sim);
    let calls = sent(&client);
    assert_eq!(
        commands(&client),
        ["flows.replay", "scope.add", "scope.list", "flows.replay"],
        "{calls:#?}"
    );
    assert_eq!(calls[1].args["target"], "api.example.com");
    assert_eq!(calls[1].args["subdomains"], json!(false), "never wider");
    assert_eq!(calls[3].args["flow"], "2", "the flow, not the selector");
    assert_eq!(top(&sim), None);
}

#[test]
fn the_replay_after_the_add_sends_the_flow_that_was_refused_not_the_selection_now() {
    let client = FakeClient::new();
    let (mut sim, _feed) = app_with(&client);
    client.reply(Err(refused_before_sending("api.example.com")));
    sim.key(Key::char('r'));
    // The first call already names the flow (`@sel` is read once, here), so
    // an engine that resolves it late cannot pick another.
    assert_eq!(sent(&client)[0].args["flow"], "2");
    assert_eq!(top(&sim), Some("scope"));
    // The selection moves to flow 1 while the dialog is open.
    sim.send(Msg::Action("flows.up"));
    assert_eq!(sim.model().selected_flow(), Some(1));
    enter(&mut sim);
    let calls = sent(&client);
    let last = calls.last().expect("a call");
    assert_eq!(last.command, "flows.replay");
    assert_eq!(last.args["flow"], "2", "{calls:#?}");
}

/// A replay that asks for a yes after the scope add is confirmed as the call
/// that was refused, not as the action rebuilt from the selection (bn-e3up).
#[test]
fn the_confirmation_of_a_replay_after_the_add_sends_the_flow_that_was_refused() {
    let client = FakeClient::new();
    let (mut sim, _feed) = app_with(&client);
    client.reply(Err(refused_before_sending("api.example.com")));
    sim.key(Key::char('r'));
    assert_eq!(top(&sim), Some("scope"));
    // scope.add, scope.list, then the retry asks for its yes.
    client.reply(Ok(done()));
    client.reply(Ok(done()));
    client.reply(Err(needs_yes()));
    enter(&mut sim);
    assert_eq!(top(&sim), Some("confirm"));
    // The selection moves to flow 1 before the answer.
    sim.send(Msg::Action("flows.up"));
    assert_eq!(sim.model().selected_flow(), Some(1));
    sim.key(Key::char('y'));
    let calls = sent(&client);
    let last = calls.last().expect("a call");
    assert_eq!(last.command, "flows.replay", "{calls:#?}");
    assert_eq!(last.confirmation, Confirmation::Yes);
    assert_eq!(last.args["flow"], "2", "{calls:#?}");
}

/// bn-e3up: the first call and the retry name the same flow, for a key and
/// for the `:` line, even when the cursor moves before the answer.
#[test]
fn the_first_call_and_the_retry_name_the_same_flow_whatever_the_cursor_does() {
    for line in [None, Some("flows replay @sel")] {
        let client = FakeClient::new();
        let (mut sim, _feed) = app_with(&client);
        client.reply(Err(refused_before_sending("api.example.com")));
        match line {
            None => sim.key(Key::char('r')),
            Some(text) => run_line(&mut sim, text),
        }
        assert_eq!(top(&sim), Some("scope"), "{line:?}");
        sim.send(Msg::Action("flows.up"));
        assert_eq!(sim.model().selected_flow(), Some(1));
        enter(&mut sim);
        let replays: Vec<_> = sent(&client)
            .into_iter()
            .filter(|c| c.command == "flows.replay")
            .collect();
        assert_eq!(replays.len(), 2, "{line:?}: {replays:#?}");
        assert_eq!(replays[0].args["flow"], replays[1].args["flow"], "{line:?}");
        assert_eq!(replays[0].args["flow"], "2", "{line:?}");
    }
}

#[test]
fn a_selector_that_cannot_be_frozen_only_adds_the_host() {
    let client = FakeClient::new();
    let (mut sim, _feed) = app_with(&client);
    client.reply(Err(out_of_scope("shop.example.com")));
    run_line(&mut sim, "flows replay @last");
    assert_eq!(top(&sim), Some("scope"));
    let screen = small(&mut sim).text();
    assert!(
        screen.contains("Add shop.example.com to scope? It is not sent again"),
        "{screen}"
    );
    enter(&mut sim);
    assert_eq!(
        commands(&client),
        ["flows.replay", "scope.add", "scope.list"],
        "nothing is sent again"
    );
}

#[test]
fn escape_leaves_a_refused_quick_replay_as_it_was() {
    let client = FakeClient::new();
    let (mut sim, _feed) = app_with(&client);
    client.reply(Err(out_of_scope("api.example.com")));
    sim.key(Key::char('r'));
    assert_eq!(top(&sim), Some("scope"));
    esc(&mut sim);
    assert_eq!(top(&sim), None);
    assert_eq!(commands(&client), ["flows.replay"], "nothing added or sent");
    let screen = small(&mut sim).text();
    assert!(
        screen.contains("api.example.com is out of scope"),
        "{screen}"
    );
}

#[test]
fn a_command_typed_on_the_line_and_refused_for_scope_asks_the_same_question() {
    let client = FakeClient::new();
    let (mut sim, _feed) = app_with(&client);
    client.reply(Err(refused_before_sending("shop.example.com")));
    run_line(&mut sim, "flows replay @sel");
    assert_eq!(top(&sim), Some("scope"));
    let screen = small(&mut sim).text();
    assert!(
        screen.contains("Add shop.example.com to scope and send?"),
        "{screen}"
    );
    esc(&mut sim);
    assert_eq!(commands(&client), ["flows.replay"], "Escape adds nothing");
    assert_eq!(top(&sim), Some("result"), "the refusal is left showing");
    esc(&mut sim);

    client.reply(Err(refused_before_sending("shop.example.com")));
    run_line(&mut sim, "flows replay @sel");
    assert_eq!(top(&sim), Some("scope"));
    enter(&mut sim);
    let calls = sent(&client);
    assert_eq!(
        commands(&client),
        [
            "flows.replay",
            "flows.replay",
            "scope.add",
            "scope.list",
            "flows.replay"
        ],
        "{calls:#?}"
    );
    assert_eq!(calls[2].args["target"], "shop.example.com");
    assert_eq!(calls[4].args["flow"], "2", "the line, sent once more");
}

#[test]
fn a_refusal_that_is_not_about_scope_opens_no_dialog() {
    for reason in ["pass-stop", "stopped", "window-closed", "host-disagrees"] {
        let client = FakeClient::new();
        let (mut sim, _feed) = app_with(&client);
        client.reply(Err(CommandError::refused(
            reason,
            "not sent for another reason",
        )
        .with_fix("teapot scope add api.example.com")));
        sim.key(Key::char('r'));
        assert_eq!(top(&sim), None, "{reason}");
        let screen = small(&mut sim).text();
        assert!(
            screen.contains("not sent for another reason"),
            "{reason}: {screen}"
        );
        assert_eq!(commands(&client), ["flows.replay"], "{reason}");
    }
}

#[test]
fn a_fix_that_is_not_one_exact_host_opens_no_dialog() {
    for fix in [
        "teapot scope add https://api.example.com --path /v1/*",
        "teapot scope add *.example.com",
        "teapot scope add .example.com",
        "teapot scope add api.example.com:8443",
        "teapot scope add api.example.com --subdomains",
        "teapot scope add https://api.example.com",
    ] {
        let client = FakeClient::new();
        let (mut sim, _feed) = app_with(&client);
        client.reply(Err(
            CommandError::refused("out-of-scope", "out of scope").with_fix(fix)
        ));
        sim.key(Key::char('r'));
        assert_eq!(top(&sim), None, "{fix}");
        assert_eq!(commands(&client), ["flows.replay"], "{fix}");
    }
}

/// Two dialogs: only the one confirmed runs its own action, once; the one
/// cancelled never does (bn-e3up).
#[test]
fn a_cancelled_dialogs_action_never_runs_when_another_is_confirmed() {
    let client = FakeClient::new();
    let (mut sim, _feed) = app_with(&client);
    let ran = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    for (host, name) in [("a.example.com", "first"), ("b.example.com", "second")] {
        let ran = Arc::clone(&ran);
        let run: RetryFn = Box::new(move |_| {
            ran.lock().expect("lock").push(name);
            Cmd::None
        });
        assert!(offer_retry(sim.model_mut(), &out_of_scope(host), Some(run)));
    }
    // The second dialog is on top: cancel it, confirm the first.
    let screen = small(&mut sim).text();
    assert!(screen.contains("b.example.com"), "{screen}");
    esc(&mut sim);
    let screen = small(&mut sim).text();
    assert!(screen.contains("a.example.com"), "{screen}");
    enter(&mut sim);
    assert_eq!(*ran.lock().expect("lock"), ["first"]);
    assert_eq!(sent(&client)[0].args["target"], "a.example.com");
}

/// The scan the refused call named is the scan that runs, not the one a
/// second scan dialog holds by then.
#[test]
fn a_refused_scan_resends_its_own_flow_not_a_second_dialogs() {
    let client = FakeClient::new();
    let (mut sim, _feed) = app_with(&client);
    sim.key(Key::char('a'));
    assert_eq!(top(&sim), Some("scan.dialog"));
    client.reply(Err(refused_before_sending("a.example.com")));
    sim.send(Msg::Action("scan.start"));
    assert_eq!(top(&sim), Some("scope"));
    let first = client
        .calls()
        .iter()
        .rev()
        .find(|c| c.command == "scan.start" && c.args["dry_run"] == json!(false))
        .expect("the scan call")
        .args["target"]
        .clone();
    assert_eq!(first, "2");
    // Meanwhile a second scan dialog opens on flow 1.
    sim.send(Msg::Action("flows.up"));
    sim.send(Msg::Action("scan.open"));
    assert_eq!(sim.model().scan_dialog().args()["target"], "1");
    esc(&mut sim);
    assert_eq!(top(&sim), Some("scope"));
    enter(&mut sim);
    let sends: Vec<_> = client
        .calls()
        .into_iter()
        .filter(|c| c.command == "scan.start" && c.args["dry_run"] == json!(false))
        .collect();
    assert_eq!(sends.len(), 2, "{sends:#?}");
    assert_eq!(sends[1].args["target"], "2");
}

/// bn-e3up: the first confirmation of a command typed on the `:` line asks
/// about the flow the line named, and its yes sends that flow, even when the
/// selection moves while the prompt is open.
#[test]
fn the_first_confirmation_of_a_typed_command_sends_the_flow_it_named() {
    let client = FakeClient::new();
    let (mut sim, _feed) = app_with(&client);
    assert_eq!(sim.model().selected_flow(), Some(2));
    client.reply(Err(CommandError::usage(
        reason::CONFIRMATION_REQUIRED,
        "flows replay asks for a confirmation",
    )));
    run_line(&mut sim, "flows replay @sel");
    assert_eq!(top(&sim), Some("confirm"));
    sim.send(Msg::Action("flows.up"));
    assert_eq!(sim.model().selected_flow(), Some(1));
    sim.key(Key::char('y'));
    let replays: Vec<_> = sent(&client)
        .into_iter()
        .filter(|c| c.command == "flows.replay")
        .collect();
    assert_eq!(replays.len(), 2, "{replays:#?}");
    assert_eq!(replays[0].args["flow"], "2", "{replays:#?}");
    assert_eq!(replays[1].args["flow"], "2", "{replays:#?}");
    assert_eq!(replays[1].confirmation, Confirmation::Yes);
}

/// bn-e3up: a destructive confirmation as the engine sends it, with the
/// flows its selectors named: `(argument, place in a list, typed, id)`.
fn asks_about(replaced: &[(&str, Option<usize>, &str, u64)]) -> CommandError {
    let list: Vec<_> = replaced
        .iter()
        .map(|(arg, part, typed, id)| teapot_api::registry::Replacement {
            arg: (*arg).into(),
            item: None,
            part: *part,
            typed: (*typed).into(),
            id: *id,
        })
        .collect();
    CommandError::usage(
        reason::CONFIRMATION_REQUIRED,
        "flows delete asks for a confirmation",
    )
    .with_advice(Advice::new(
        AdviceLevel::Info,
        teapot_api::registry::RESOLVED_CALL,
        teapot_api::registry::resolved_call_text(&list).expect("text"),
    ))
}

fn deletes(client: &FakeClient) -> Vec<Call> {
    sent(client)
        .into_iter()
        .filter(|c| c.command == "flows.delete")
        .collect()
}

/// bn-e3up: a named client's selector and `@last` are resolved by the
/// engine when the question is asked; the yes sends those ids, whatever the
/// other client selects or whatever flow arrives while the prompt is open.
#[test]
fn a_confirmation_sends_the_ids_the_engine_resolved_when_it_asked() {
    for (line, typed) in [
        ("flows delete @sel:tui-2", "@sel:tui-2"),
        ("flows delete @last", "@last"),
    ] {
        let client = FakeClient::new();
        let (mut sim, feed) = app_with(&client);
        client.reply(Err(asks_about(&[("target", None, typed, 2)])));
        run_line(&mut sim, line);
        assert_eq!(top(&sim), Some("confirm"), "{line}");
        // The other client's selection moves, and a new flow arrives.
        feed.commit(vec![flow(3, "c.example.com")]);
        sim.event(&Event::Dirty);
        sim.key(Key::char('y'));
        let calls = deletes(&client);
        assert_eq!(calls.len(), 2, "{line}: {calls:#?}");
        assert_eq!(calls[1].args["target"], "2", "{line}: {calls:#?}");
        assert_eq!(calls[1].confirmation, Confirmation::Yes, "{line}");
    }
}

/// bn-e3up: a confirmation that does not say what its selector resolved to
/// has no yes: the call would name something that moves.
#[test]
fn a_confirmation_of_a_moving_selector_without_the_resolved_call_has_no_yes() {
    for line in [
        "flows delete @last",
        "flows delete @-2",
        "flows delete @sel:tui-2",
    ] {
        let client = FakeClient::new();
        let (mut sim, _feed) = app_with(&client);
        client.reply(Err(needs_yes()));
        run_line(&mut sim, line);
        assert_ne!(top(&sim), Some("confirm"), "{line}");
        let text = sim.screen(160, 48).text();
        assert!(text.contains("moving selector"), "{line}: {text}");
        sim.key(Key::char('y'));
        assert_eq!(deletes(&client).len(), 1, "{line}: nothing was sent again");
    }
}

/// bn-e3up: request content and prose that says `@last`, `@-1` or `@sel` is
/// not a selector: it goes out as typed, from the first call to the yes,
/// while the flow argument is frozen. bn-1n7m: `--body @last` and
/// `--set x=@last` name the file `last`, which the engine reads, so the line
/// makes it absolute once, as for every file argument; it is no selector.
#[test]
fn selector_words_in_request_content_survive_a_confirmation() {
    let file = at_file("last");
    let line = "flows replay @sel --macro m --step 1 --body @last --set x=@last --header X:@-1";
    let client = FakeClient::new();
    let (mut sim, _feed) = app_with(&client);
    assert_eq!(sim.model().selected_flow(), Some(2));
    client.reply(Err(needs_yes()));
    run_line(&mut sim, line);
    assert_eq!(
        top(&sim),
        Some("confirm"),
        "content is not a moving selector"
    );
    sim.send(Msg::Action("flows.up"));
    sim.key(Key::char('y'));
    let replays: Vec<_> = sent(&client)
        .into_iter()
        .filter(|c| c.command == "flows.replay")
        .collect();
    assert_eq!(replays.len(), 2, "{replays:#?}");
    for call in &replays {
        assert_eq!(call.args["flow"], "2", "{call:#?}");
        assert_eq!(call.args["body"], json!(file), "{call:#?}");
        assert_eq!(call.args["set"], json!([format!("x={file}")]), "{call:#?}");
        assert_eq!(call.args["header"], json!(["X:@-1"]), "{call:#?}");
    }
    assert_eq!(replays[1].confirmation, Confirmation::Yes);
}

/// bn-e3up: with the engine's resolved call, the yes sends it, content
/// included as it was typed (a file made absolute, bn-1n7m); a real `@last`
/// flow argument without one has no yes.
#[test]
fn a_resolved_call_keeps_the_content_and_a_moving_flow_argument_has_no_yes() {
    let file = at_file("last");
    let line = "flows replay @last --macro m --step 1 --body @last --set x=@last";
    let client = FakeClient::new();
    let (mut sim, _feed) = app_with(&client);
    client.reply(Err(asks_about(&[("flow", None, "@last", 2)])));
    run_line(&mut sim, line);
    assert_eq!(top(&sim), Some("confirm"));
    sim.key(Key::char('y'));
    let replays: Vec<_> = sent(&client)
        .into_iter()
        .filter(|c| c.command == "flows.replay")
        .collect();
    assert_eq!(replays.len(), 2, "{replays:#?}");
    assert_eq!(replays[1].args["flow"], "2");
    assert_eq!(replays[1].args["body"], json!(file));
    assert_eq!(replays[1].args["set"], json!([format!("x={file}")]));

    let client = FakeClient::new();
    let (mut sim, _feed) = app_with(&client);
    client.reply(Err(needs_yes()));
    run_line(&mut sim, line);
    assert_ne!(top(&sim), Some("confirm"), "the flow argument moves");
}

/// bn-e3up: only declared selector arguments, at a place that holds the
/// selector as typed, take a replacement; a tampered or stale entry gives no
/// yes, and a list is replaced part by part.
#[test]
fn a_replacement_for_anything_but_a_typed_selector_gives_no_yes() {
    let line = "flows replay @last --macro m --step 1 --body @last";
    for (what, bad) in [
        ("body is content", ("body", None, "@last", 2)),
        (
            "an argument the call does not hold",
            ("target", None, "@last", 2),
        ),
        ("not what was typed", ("flow", None, "@-2", 2)),
        ("not a flow id", ("flow", None, "@last", 0)),
        (
            "a list place in a single value",
            ("flow", Some(1), "@last", 2),
        ),
    ] {
        let client = FakeClient::new();
        let (mut sim, _feed) = app_with(&client);
        client.reply(Err(asks_about(&[bad])));
        run_line(&mut sim, line);
        assert_ne!(top(&sim), Some("confirm"), "{what}");
        sim.key(Key::char('y'));
        let replays = sent(&client)
            .into_iter()
            .filter(|c| c.command == "flows.replay")
            .count();
        assert_eq!(replays, 1, "{what}: nothing was sent again");
    }
    // A list: the part is replaced, the rest of the call is as typed.
    let client = FakeClient::new();
    let (mut sim, _feed) = app_with(&client);
    client.reply(Err(asks_about(&[("target", Some(1), "@last", 2)])));
    run_line(&mut sim, "flows tag 3,@last todo");
    assert_eq!(top(&sim), Some("confirm"));
    sim.key(Key::char('y'));
    let tags: Vec<_> = sent(&client)
        .into_iter()
        .filter(|c| c.command == "flows.tag")
        .collect();
    assert_eq!(tags.len(), 2, "{tags:#?}");
    assert_eq!(tags[1].args["target"], "3,2", "{tags:#?}");
    assert_eq!(tags[1].args["tags"], json!(["todo"]), "{tags:#?}");
}

fn needs_yes() -> CommandError {
    CommandError::usage(
        reason::CONFIRMATION_REQUIRED,
        "scan start asks for a confirmation",
    )
}

fn scan_sends(client: &FakeClient) -> Vec<Call> {
    client
        .calls()
        .into_iter()
        .filter(|c| c.command == "scan.start" && c.args["dry_run"] == json!(false))
        .collect()
}

/// After the scope add, the confirmation names the scan that was refused and
/// its Scan button sends that call, even when another scan dialog was opened
/// meanwhile (bn-e3up).
#[test]
fn the_scans_confirmation_after_a_scope_retry_shows_and_sends_its_own_scan() {
    let client = FakeClient::new();
    let (mut sim, _feed) = app_with(&client);
    sim.key(Key::char('a'));
    client.reply(Err(refused_before_sending("b.example.com")));
    sim.send(Msg::Action("scan.start"));
    assert_eq!(top(&sim), Some("scope"));
    // Scan B: another flow, its dialog open now.
    sim.send(Msg::Action("flows.up"));
    sim.send(Msg::Action("scan.open"));
    assert_eq!(sim.model().scan_dialog().args()["target"], "1");
    esc(&mut sim);
    assert_eq!(top(&sim), Some("scope"));
    client.reply(Ok(done()));
    client.reply(Ok(done()));
    client.reply(Err(needs_yes()));
    enter(&mut sim);
    assert_eq!(top(&sim), Some("confirm"));
    let screen = sim.screen(160, 48).text();
    assert!(screen.contains("Scan GET b.example.com"), "{screen}");
    assert!(!screen.contains("Scan GET a.example.com"), "{screen}");
    sim.key(Key::char('y'));
    let sends = scan_sends(&client);
    let last = sends.last().expect("a scan call");
    assert_eq!(last.confirmation, Confirmation::Yes);
    assert_eq!(last.args["target"], "2", "{sends:#?}");
}

/// Two confirmations open: cancelling the top one drops its scan only, and
/// the other's yes sends its own scan, once.
#[test]
fn cancelling_one_scan_confirmation_leaves_the_other_with_its_own_call() {
    let client = FakeClient::new();
    let (mut sim, _feed) = app_with(&client);
    sim.key(Key::char('a'));
    client.reply(Err(needs_yes()));
    sim.send(Msg::Action("scan.start"));
    assert_eq!(top(&sim), Some("confirm"), "scan of flow 2 asks");
    sim.send(Msg::Action("flows.up"));
    sim.send(Msg::Action("scan.open"));
    client.reply(Err(needs_yes()));
    sim.send(Msg::Action("scan.start"));
    assert_eq!(top(&sim), Some("confirm"), "scan of flow 1 asks");
    let screen = sim.screen(160, 48).text();
    assert!(screen.contains("Scan GET a.example.com"), "{screen}");
    esc(&mut sim);
    assert_eq!(top(&sim), Some("scan.dialog"));
    esc(&mut sim);
    assert_eq!(top(&sim), Some("confirm"));
    let screen = sim.screen(160, 48).text();
    assert!(screen.contains("Scan GET b.example.com"), "{screen}");
    sim.key(Key::char('y'));
    let confirmed: Vec<_> = scan_sends(&client)
        .into_iter()
        .filter(|c| c.confirmation == Confirmation::Yes)
        .collect();
    assert_eq!(confirmed.len(), 1, "{confirmed:#?}");
    assert_eq!(confirmed[0].args["target"], "2");
}

/// The mechanism every confirm (scan, verify, macro, compare, resume) uses:
/// each prompt runs its own action; No on one never runs or leaves it for
/// another.
#[test]
fn overlapping_confirms_each_run_only_their_own_action() {
    let client = FakeClient::new();
    let (mut sim, _feed) = app_with(&client);
    let ran = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    for name in ["first", "second", "third"] {
        let ran = Arc::clone(&ran);
        sim.model_mut()
            .confirm_then(name, format!("run {name}?"), ("Run", "Cancel"), move |_| {
                ran.lock().expect("lock").push(name);
                Cmd::None
            });
    }
    // Top is "third": cancel it; then answer "second" no and "first" yes.
    esc(&mut sim);
    assert!(small(&mut sim).text().contains("run second?"));
    sim.key(Key::char('n'));
    assert!(small(&mut sim).text().contains("run first?"));
    sim.key(Key::char('y'));
    assert_eq!(*ran.lock().expect("lock"), ["first"]);
    assert_eq!(top(&sim), None);
}

/// A refusal that does not say nothing was sent is never run again: the
/// dialog adds the host and says so (bn-e3up).
#[test]
fn a_scan_refused_without_a_zero_count_only_adds_the_host() {
    let client = FakeClient::new();
    let (mut sim, _feed) = app_with(&client);
    sim.key(Key::char('a'));
    client.reply(Err(out_of_scope("b.example.com")));
    sim.send(Msg::Action("scan.start"));
    assert_eq!(top(&sim), Some("scope"));
    let screen = small(&mut sim).text();
    assert!(screen.contains("It is not sent again"), "{screen}");
    enter(&mut sim);
    assert_eq!(scan_sends(&client).len(), 1, "no second scan call");
    assert_eq!(client.calls().last().expect("a call").command, "scope.list");
}

/// Nothing is guessed from the command's name: a quick replay refused with
/// no `requests-sent` advice only adds the host (bn-e3up).
#[test]
fn a_replay_refused_without_a_count_only_adds_the_host() {
    let client = FakeClient::new();
    let (mut sim, _feed) = app_with(&client);
    client.reply(Err(out_of_scope("api.example.com")));
    sim.key(Key::char('r'));
    assert_eq!(top(&sim), Some("scope"));
    let screen = small(&mut sim).text();
    assert!(screen.contains("It is not sent again"), "{screen}");
    enter(&mut sim);
    assert_eq!(
        commands(&client),
        ["flows.replay", "scope.add", "scope.list"],
        "the flow is not replayed again"
    );
}

/// A count above zero is the same: some requests went out already.
#[test]
fn a_refusal_that_sent_requests_never_offers_the_resend() {
    let client = FakeClient::new();
    let (mut sim, _feed) = app_with(&client);
    client.reply(Err(out_of_scope("b.example.com").with_advice(Advice::new(
        AdviceLevel::Info,
        REQUESTS_SENT,
        "3",
    ))));
    run_line(
        &mut sim,
        "authz compare 'host:b.example.com' --sessions a,b",
    );
    assert_eq!(top(&sim), Some("scope"));
    let screen = small(&mut sim).text();
    assert!(screen.contains("It is not sent again"), "{screen}");
    enter(&mut sim);
    assert_eq!(
        sent(&client)
            .iter()
            .filter(|c| c.command == "authz.compare")
            .count(),
        1
    );
}

/// `@NAME` made absolute against the TUI process's working directory, as the
/// command line does for a file the engine reads.
fn at_file(name: &str) -> String {
    let cwd = std::env::current_dir().expect("cwd");
    format!("@{}", cwd.join(name).to_string_lossy())
}
