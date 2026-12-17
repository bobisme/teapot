//! Tests of default bindings, a user keymap, and audit entries from keys.
//!
//! Owner: bn-1vd.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use serde_json::json;
use teapot_api::registry::{
    Client, ClientKind, CollectItems, CommandError, Confirmation, Request, reason,
};
use teapot_engine::commands::{Offline, offline_registry};
use teapot_store::audit;
use teapot_store::open;
use teapot_store::project::ProjectDir;
use teapot_tui::app::actions::{ACTIONS, ActionDef, GLOBAL};
use teapot_tui::app::client::{Call, RegistryClient, SharedClient};
use teapot_tui::app::keymap::{Keymap, KeymapError, MAX_FILE_BYTES};
use teapot_tui::app::{App, actions};
use teapot_tui::render_backend::{Key, KeyCode, LogBuffer, Simulator};
use time::macros::datetime;

use super::support::{FakeClient, app_with};

fn replay_call() -> Call {
    Call::new("flows.replay", json!({"flow": "@sel"}))
}

// ---- the default keys -----------------------------------------------------------

#[test]
fn r_sends_replay_with_the_selection_and_the_reply_is_kept() {
    let client = FakeClient::new();
    let mut sim = app_with(&client);
    sim.key(Key::char('r'));
    assert_eq!(client.calls(), [replay_call()]);
    let done = sim.model_mut().take_command().expect("a reply");
    assert_eq!(done.action, "flows.replay");
    assert!(done.result.is_ok());
    assert!(sim.model_mut().take_command().is_none(), "taken once");
}

#[test]
fn the_stop_key_sends_stop_and_q_and_ctrl_c_quit() {
    let client = FakeClient::new();
    let mut sim = app_with(&client);
    sim.key(Key::ctrl('x'));
    assert_eq!(client.calls(), [Call::new("stop", json!({}))]);
    assert!(sim.is_running());
    sim.key(Key::char('q'));
    assert!(!sim.is_running());

    let mut sim = app_with(&client);
    sim.key(Key::ctrl('c'));
    assert!(!sim.is_running());
}

#[test]
fn a_key_for_an_action_another_bone_has_not_built_is_taken_and_does_nothing() {
    let client = FakeClient::new();
    let mut sim = app_with(&client);
    // bn-13v built `f` and `/` (the filter bar opens), bn-fh0 `:` and
    // Ctrl-P, bn-317 `i` (it opens the queue and reads it): no longer
    // pending. `e` with nothing selected only says so.
    sim.key(Key::char('e'));
    assert_eq!(client.calls(), Vec::<Call>::new());
    assert!(sim.is_running());
    assert!(sim.model().overlays().is_empty());
}

#[test]
fn a_key_nothing_is_bound_to_is_left_for_the_view() {
    let client = FakeClient::new();
    let mut sim = app_with(&client);
    sim.key(Key::new(KeyCode::Down));
    sim.key(Key::char('z'));
    assert_eq!(client.calls(), Vec::<Call>::new());
    assert!(sim.is_running());
}

#[test]
fn flow_keys_work_only_while_the_flow_table_has_the_focus() {
    let client = FakeClient::new();
    let mut sim = app_with(&client);
    sim.model_mut().set_context("help");
    sim.key(Key::char('r'));
    assert_eq!(client.calls(), Vec::<Call>::new(), "r is a flows key");
    sim.key(Key::char('q'));
    assert!(!sim.is_running(), "q works everywhere");
}

#[test]
fn without_an_engine_a_command_key_reports_why() {
    let mut sim = Simulator::new(App::new(LogBuffer::default()));
    sim.key(Key::char('r'));
    let done = sim.model_mut().take_command().expect("a reply");
    let error = done.result.expect_err("no client");
    assert_eq!((error.exit().code(), error.reason()), (2, "no-engine"));
    assert_eq!(error.fix(), Some("teapot proxy start"));
}

#[test]
fn a_command_that_asks_for_a_yes_is_asked_again_with_a_confirm_dialog() {
    let client = FakeClient::new();
    client.reply(Err(CommandError::usage(
        reason::CONFIRMATION_REQUIRED,
        "this deletes flows",
    )
    .with_advice(teapot_api::registry::Advice::new(
        teapot_api::registry::AdviceLevel::Info,
        teapot_api::registry::RESOLVED_CALL,
        teapot_api::registry::resolved_call_text(&[teapot_api::registry::Replacement {
            arg: "flow".into(),
            item: None,
            part: None,
            typed: "@sel".into(),
            id: 7,
        }])
        .expect("text"),
    ))));
    let mut sim = app_with(&client);
    sim.key(Key::char('r'));
    assert_eq!(sim.model().overlays().depth(), 1, "the dialog is open");
    assert!(sim.model_mut().take_command().is_none());
    sim.key(Key::char('y'));
    let calls = client.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].confirmation, Confirmation::None);
    // The yes sends what the question was asked about (the engine's resolved call).
    assert_eq!(
        calls[1],
        Call::new("flows.replay", json!({"flow": "7"})).confirmed()
    );
    assert!(
        sim.model_mut()
            .take_command()
            .expect("reply")
            .result
            .is_ok()
    );
}

#[test]
fn a_refusal_is_kept_with_its_exit_code_and_reason() {
    let client = FakeClient::new();
    client.reply(Err(CommandError::refused("scope-empty", "no scope")));
    let mut sim = app_with(&client);
    sim.key(Key::char('r'));
    let error = sim
        .model_mut()
        .take_command()
        .expect("reply")
        .result
        .expect_err("refused");
    assert_eq!((error.exit().code(), error.reason()), (4, "scope-empty"));
}

// ---- the user's keymap ------------------------------------------------------------

#[test]
fn a_user_keymap_rebinding_r_takes_effect() {
    let client = FakeClient::new();
    let keymap = Keymap::with_user(ACTIONS, "[global]\nr = \"stop\"\n").expect("valid");
    let mut sim = Simulator::new(
        App::new(LogBuffer::default())
            .with_keymap(keymap)
            .with_client(client.handle()),
    );
    sim.key(Key::char('r'));
    // The default `r` lives in the flows context; a global rebinding means
    // "everywhere", so it replaces that one too.
    assert_eq!(client.calls(), [Call::new("stop", json!({}))]);
}

#[test]
fn a_context_rebinding_moves_only_that_context_and_none_removes_a_key() {
    let client = FakeClient::new();
    let text = "[flows]\nx = \"flows.replay\"\nr = \"none\"\n[global]\nq = \"none\"\n";
    let keymap = Keymap::with_user(ACTIONS, text).expect("valid");
    let mut sim = Simulator::new(
        App::new(LogBuffer::default())
            .with_keymap(keymap)
            .with_client(client.handle()),
    );
    sim.key(Key::char('r'));
    assert_eq!(client.calls(), Vec::<Call>::new(), "r was removed");
    sim.key(Key::char('x'));
    assert_eq!(client.calls(), [replay_call()]);
    sim.key(Key::char('q'));
    assert!(sim.is_running(), "q was removed");
    sim.key(Key::ctrl('c'));
    assert!(!sim.is_running(), "Ctrl-C was not");
}

#[test]
fn a_chord_of_two_keys_can_be_bound() {
    let client = FakeClient::new();
    let keymap = Keymap::with_user(ACTIONS, "[flows]\n\"g g\" = \"flows.replay\"\n").expect("ok");
    let mut sim = Simulator::new(
        App::new(LogBuffer::default())
            .with_keymap(keymap)
            .with_client(client.handle()),
    );
    sim.key(Key::char('g'));
    assert_eq!(
        client.calls(),
        Vec::<Call>::new(),
        "waiting for the second key"
    );
    sim.key(Key::char('g'));
    assert_eq!(client.calls(), [replay_call()]);
}

#[test]
fn an_invalid_user_keymap_is_rejected_whole_with_every_problem_named() {
    let text = "[flows]\n\"Hyper+x\" = \"flows.replay\"\nz = \"no.such.action\"\n\
                [nowhere]\nq = \"stop\"\n[global]\nq = 5\n";
    let error = Keymap::with_user(ACTIONS, text)
        .map(|_| ())
        .expect_err("invalid");
    let KeymapError::Invalid(problems) = &error else {
        panic!("{error:?}");
    };
    assert_eq!(problems.len(), 4, "{problems:#?}");
    let said = error.to_string();
    for needle in ["Hyper", "no.such.action", "[nowhere]", "must be a string"] {
        assert!(said.contains(needle), "{needle} not in {said}");
    }
    assert!(matches!(
        Keymap::with_user(ACTIONS, "[flows\nr = ").map(|_| ()),
        Err(KeymapError::Syntax(_))
    ));
}

#[test]
fn an_invalid_file_is_reported_and_the_defaults_are_used() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("keymap.toml");
    std::fs::write(&path, "[flows]\nr = \"no.such.action\"\n").expect("write");
    let keymap = Keymap::load(ACTIONS, &path);
    let (where_, error) = keymap.problem().expect("reported");
    assert_eq!(where_, Some(path.as_path()));
    assert!(error.to_string().contains("no.such.action"));

    let client = FakeClient::new();
    let mut sim = Simulator::new(
        App::new(LogBuffer::default())
            .with_keymap(keymap)
            .with_client(client.handle()),
    );
    let shown = sim.model().keymap_problem().expect("the shell can show it");
    assert!(shown.contains("keymap.toml") && shown.contains("no.such.action"));
    sim.key(Key::char('r'));
    assert_eq!(client.calls(), [replay_call()], "the default r still works");
}

#[test]
fn no_file_is_not_a_problem_and_a_huge_file_is_refused_unread() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("keymap.toml");
    assert!(Keymap::load(ACTIONS, &path).problem().is_none());
    let big = "#".repeat(usize::try_from(MAX_FILE_BYTES).expect("small") + 1);
    std::fs::write(&path, big).expect("write");
    let keymap = Keymap::load(ACTIONS, &path);
    assert!(matches!(
        keymap.problem(),
        Some((_, KeymapError::TooLarge { .. }))
    ));
}

#[test]
fn the_user_file_is_found_under_xdg_config_home_then_home() {
    use teapot_core::dirs::Env;
    use teapot_tui::app::keymap::user_path;
    let home = Env::new().with("HOME", "/home/u"); // skip-guard: test data: a path given to the code under test, never looked up here
    assert_eq!(
        user_path(&home).as_deref(),
        // skip-guard: test data: a path given to the code under test, never looked up here
        Some(std::path::Path::new("/home/u/.config/teapot/keymap.toml"))
    );
    let xdg = home.clone().with("XDG_CONFIG_HOME", "/x");
    assert_eq!(
        user_path(&xdg).as_deref(),
        Some(std::path::Path::new("/x/teapot/keymap.toml"))
    );
    let relative = home.with("XDG_CONFIG_HOME", "rel");
    // skip-guard: test data: a path given to the code under test, never looked up here
    assert!(user_path(&relative).is_some_and(|p| p.starts_with("/home/u")));
    assert_eq!(user_path(&Env::new()), None);
}

// ---- help and the footer ----------------------------------------------------------

#[test]
fn the_footer_and_help_list_what_works_in_the_focused_view_with_labels() {
    let keymap = Keymap::defaults(ACTIONS);
    let footer = keymap.footer(&["flows"]);
    let find = |chord: &str| footer.iter().find(|k| k.chord == chord).map(|k| k.hint);
    assert_eq!(find("r"), Some("replay"));
    assert_eq!(find("Ctrl+x"), Some("stop"));
    assert_eq!(find("q"), Some("quit"));
    let elsewhere = keymap.footer(&["help"]);
    assert!(elsewhere.iter().all(|k| k.chord != "r"));
    assert!(elsewhere.iter().any(|k| k.chord == "q"));
    let help = keymap.help(&["flows"]);
    assert!(
        help.iter().all(|h| !h.help.is_empty()),
        "every binding has a label"
    );
    assert!(
        help.iter()
            .any(|h| h.action == "flows.replay" && h.chord == "r")
    );
}

#[test]
fn a_context_key_hides_the_global_key_on_the_same_chord_in_the_footer() {
    let keymap = Keymap::with_user(ACTIONS, "[flows]\nq = \"stop\"\n").expect("ok");
    let q: Vec<_> = keymap
        .footer(&["flows"])
        .into_iter()
        .filter(|k| k.chord == "q")
        .collect();
    assert_eq!(q.len(), 1);
    assert_eq!(q[0].hint, "stop");
}

#[test]
fn an_overlay_resolves_its_own_keys_through_the_keymap() {
    let sim = Simulator::new(App::new(LogBuffer::default()));
    let keymap = sim.model().keymap();
    assert_eq!(
        keymap.resolve("flows", Key::char('r')),
        Some("flows.replay")
    );
    assert_eq!(keymap.resolve("help", Key::char('r')), None);
    assert_eq!(keymap.resolve("help", Key::char('q')), Some("app.quit"));
}

// ---- the audit entry ----------------------------------------------------------------

/// A mutating command that runs offline, bound to `b`.
const AUDITED: &[ActionDef] = &[ActionDef::command(
    "test.log-level",
    "config.set",
    r#"{"key":"log.level","value":"warn"}"#,
)
.keys(&[(GLOBAL, "b")])
.hint("level")
.help("Set the log level")];

/// Handlers of the commands used here finish without waiting.
fn block_on<F: Future>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match pin!(future).poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("a handler waited"),
    }
}

#[test]
fn a_command_run_from_a_key_writes_the_audit_entry_the_cli_writes() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("acme");
    let registry = || offline_registry(Some(dir.clone())).expect("registry");
    let context = || Offline::new(Some(dir.clone()));
    let at = datetime!(2026-11-20 12:00 UTC);
    let args = json!({"key": "log.level", "value": "warn"});

    // The CLI's path: the same registry, as a `cli` client.
    let run_as = |kind: ClientKind, args: serde_json::Value| {
        let request = Request::new("projects.init", args, Client::new(kind), at);
        block_on(registry().invoke(&context(), &request, &mut CollectItems::default()))
            .expect("init")
    };
    run_as(ClientKind::Cli, json!({}));
    let cli = Request::new("config.set", args, Client::new(ClientKind::Cli), at);
    block_on(registry().invoke(&context(), &cli, &mut CollectItems::default())).expect("cli set");

    // The TUI's path: a key press, through the app's client.
    let client = RegistryClient::new(registry(), context(), Box::new(move || at));
    let keymap = Keymap::defaults(AUDITED);
    let mut sim = Simulator::new(
        App::new(LogBuffer::default())
            .with_keymap(keymap)
            .with_client(SharedClient::new(client)),
    );
    sim.key(Key::char('b'));
    let done = sim.model_mut().take_command().expect("a reply");
    assert!(done.result.is_ok(), "{:?}", done.result);

    let conn = open::open_read(&ProjectDir::new(&dir)).expect("open");
    let rows = audit::recent(&conn, 100).expect("events");
    let sets: Vec<_> = rows.iter().filter(|e| e.command == "config.set").collect();
    assert_eq!(sets.len(), 2, "{rows:#?}");
    let of = |client: &str| {
        sets.iter()
            .find(|e| e.client == client)
            .copied()
            .cloned()
            .unwrap_or_else(|| panic!("no {client} row in {rows:#?}"))
    };
    let (tui, cli) = (of("tui"), of("cli"));
    // Everything but who asked is the same.
    assert_eq!(
        audit::Event {
            client: "cli".to_owned(),
            ..tui.clone()
        },
        cli
    );
    assert_eq!((tui.exit_code, tui.reason.clone()), (0, None));
    assert_eq!(tui.destructive, 1);
    // The secret-marked value is a reference, not the text.
    assert!(!tui.args.contains("warn"), "{}", tui.args);
}

/// A mutating command with a typo in its key, bound to `b`.
const BAD: &[ActionDef] = &[ActionDef::command(
    "test.typo",
    "config.set",
    r#"{"key":"log.levl","value":"warn"}"#,
)
.keys(&[(GLOBAL, "b")])
.hint("typo")
.help("A typo")];

#[test]
fn a_key_command_the_policy_refuses_is_refused_and_audited_like_the_cli() {
    // Refusals are written by the same middleware for every client; here a
    // command that fails in its handler shows the failed row has the same
    // shape from a key.
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("acme");
    let at = datetime!(2026-11-20 12:00 UTC);
    let registry = offline_registry(Some(dir.clone())).expect("registry");
    let init = Request::new("projects.init", json!({}), Client::new(ClientKind::Cli), at);
    block_on(registry.invoke(
        &Offline::new(Some(dir.clone())),
        &init,
        &mut CollectItems::default(),
    ))
    .expect("init");

    let client = RegistryClient::new(
        offline_registry(Some(dir.clone())).expect("registry"),
        Offline::new(Some(dir.clone())),
        Box::new(move || at),
    );
    let mut sim = Simulator::new(
        App::new(LogBuffer::default())
            .with_keymap(Keymap::defaults(BAD))
            .with_client(SharedClient::new(client)),
    );
    sim.key(Key::char('b'));
    let error = sim
        .model_mut()
        .take_command()
        .expect("reply")
        .result
        .expect_err("a typo");
    let conn = open::open_read(&ProjectDir::new(&dir)).expect("open");
    let rows = audit::recent(&conn, 100).expect("events");
    let row = rows
        .iter()
        .find(|e| e.command == "config.set")
        .expect("audited");
    assert_eq!(
        (row.client.as_str(), row.exit_code, row.reason.as_deref()),
        ("tui", error.exit().code(), Some(error.reason()))
    );
}

#[test]
fn the_real_table_is_what_the_app_starts_with() {
    let sim = Simulator::new(App::new(LogBuffer::default()));
    assert_eq!(sim.model().keymap().table().len(), actions::ACTIONS.len());
}

// ---- the stop key works over overlays ------------------------------------------------

/// A text-entry overlay: it consumes every key, as the filter bar does.
struct TextEntry;

impl teapot_tui::render_backend::Modal<teapot_tui::app::Msg> for TextEntry {
    fn name(&self) -> &'static str {
        "text-entry"
    }
    fn handle(
        &mut self,
        _event: &teapot_tui::render_backend::Event,
    ) -> teapot_tui::render_backend::Handled<teapot_tui::app::Msg> {
        teapot_tui::render_backend::Handled::Consumed
    }
    fn view(
        &self,
        _surface: &mut teapot_tui::render_backend::Surface<'_, '_>,
        _screen: teapot_tui::render_backend::Rect,
    ) {
    }
}

#[test]
fn the_stop_key_sends_stop_over_a_confirm_dialog_and_leaves_it_open() {
    let client = FakeClient::new();
    let mut sim = app_with(&client);
    sim.model_mut()
        .confirm(teapot_tui::render_backend::Confirm::new(
            "Delete",
            "Delete 3 flows?",
            teapot_tui::app::Msg::Quit,
        ));
    sim.key(Key::ctrl('x'));
    assert_eq!(client.calls(), [Call::new("stop", json!({}))]);
    assert_eq!(sim.model().overlays().top(), Some("confirm"));
    // Other keys still belong to the dialog: `r` replays nothing.
    sim.key(Key::char('r'));
    assert_eq!(client.calls().len(), 1);
}

#[test]
fn the_stop_key_sends_stop_over_a_text_entry_overlay_and_leaves_it_open() {
    let client = FakeClient::new();
    let mut sim = app_with(&client);
    sim.model_mut().open(TextEntry);
    sim.type_text("rq");
    assert_eq!(
        client.calls(),
        Vec::<Call>::new(),
        "typing is the overlay's"
    );
    sim.key(Key::ctrl('x'));
    assert_eq!(client.calls(), [Call::new("stop", json!({}))]);
    assert_eq!(sim.model().overlays().top(), Some("text-entry"));
    assert!(sim.is_running());
}

#[test]
fn only_the_stop_action_is_global_over_overlays() {
    let client = FakeClient::new();
    let mut sim = app_with(&client);
    sim.model_mut().open(TextEntry);
    sim.key(Key::ctrl('c'));
    assert!(sim.is_running(), "quit does not get through an overlay");
}
