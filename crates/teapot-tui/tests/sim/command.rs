//! The `:` command line, the palette and the result overlay.
//!
//! Owner: bn-fh0.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use serde_json::json;
use teapot_api::registry::{
    Advice, AdviceLevel, Client, ClientKind, CollectItems, CommandError, Confirmation, Envelope,
    Exit, Request, reason,
};
use teapot_engine::commands::{Offline, offline_registry};
use teapot_store::audit;
use teapot_store::open;
use teapot_store::project::ProjectDir;
use teapot_tui::app::actions::ActionDef;
use teapot_tui::app::client::{Call, RegistryClient, SharedClient};
use teapot_tui::app::keymap::Keymap;
use teapot_tui::app::{App, Msg};
use teapot_tui::overlays::{command_line, palette};
use teapot_tui::render_backend::{Cmd, Key, KeyCode, LogBuffer, Simulator};
use time::macros::datetime;

use super::support::{FakeClient, app_with, assert_snapshot, small};

const fn enter() -> Key {
    Key::new(KeyCode::Enter)
}

/// Types `line` on a `:` line and presses Enter.
fn run_line(sim: &mut Simulator<App>, line: &str) {
    sim.key(Key::char(':'));
    sim.type_text(line);
    sim.key(enter());
}

// ---- the palette ------------------------------------------------------------------

/// bn-1zi2: an empty query lists the view's keys first and then the command
/// groups in a fixed order, not the toolkit's shortest-title-first.
#[test]
fn the_palette_with_an_empty_query_is_in_a_deliberate_order() {
    let mut sim = Simulator::new(App::new(LogBuffer::default()));
    sim.key(Key::ctrl('p'));
    let screen = small(&mut sim);
    let text = screen.text();
    assert!(!text.contains('\u{200b}'), "{text}");
    let rows: Vec<&str> = text.lines().filter(|l| l.contains("] ")).collect();
    assert!(rows.len() >= 8, "{text}");
    // The keys lead; no command row comes before the last key row.
    let first_cmd = rows.iter().position(|r| r.contains("[cmd]"));
    let last_key = rows.iter().rposition(|r| r.contains("[key]"));
    if let (Some(cmd), Some(key)) = (first_cmd, last_key) {
        assert!(key < cmd, "{text}");
    }
    // Not sorted by title length.
    let widths: Vec<usize> = rows.iter().map(|r| r.trim_end().chars().count()).collect();
    assert!(
        widths.windows(2).any(|w| w[0] > w[1]) || rows.iter().all(|r| r.contains("[key]")),
        "{text}"
    );
}

#[test]
fn the_palette_lists_every_registry_command_and_the_built_actions() {
    let registered: BTreeSet<String> = teapot_api::commands::ALL
        .iter()
        .map(|describe| describe().expect("describes itself").name().to_owned())
        .collect();
    let sim = Simulator::new(App::new(LogBuffer::default()));
    let items = palette::items(command_line::catalog(), sim.model());
    let listed: BTreeSet<String> = items
        .iter()
        .filter_map(|i| i.id.strip_prefix(palette::COMMAND).map(str::to_owned))
        .collect();
    assert_eq!(listed, registered);
    // The engine's own registry has nothing the palette lacks (debug
    // commands aside, which the CLI hides too).
    let offline = offline_registry(None).expect("registry");
    for info in offline.commands() {
        assert!(
            listed.contains(info.name()) || info.name().starts_with("debug."),
            "{} is registered but not in the palette",
            info.name()
        );
    }
    let ui: Vec<&str> = items
        .iter()
        .filter_map(|i| i.id.strip_prefix(palette::ACTION))
        .collect();
    assert!(
        ui.contains(&"help.open") && ui.contains(&"filter.open"),
        "{ui:?}"
    );
    assert!(!ui.contains(&"palette.open"), "not itself");
    assert!(!items.iter().any(|i| i.title.starts_with("Take in the ")));
    assert!(ui.contains(&"intercept.open"), "built by bn-317");
}

#[test]
fn a_command_chosen_in_the_palette_is_typed_on_the_command_line() {
    let client = FakeClient::new();
    let mut sim = app_with(&client);
    sim.key(Key::ctrl('p'));
    assert_eq!(sim.model().overlays().top(), Some("palette"));
    sim.type_text("scope list");
    sim.key(enter());
    assert_eq!(sim.model().overlays().top(), Some("command"));
    assert!(small(&mut sim).contains(":scope list"));
    sim.key(enter());
    assert_eq!(client.calls(), [Call::new("scope.list", json!({}))]);
}

#[test]
fn an_action_chosen_in_the_palette_runs() {
    let mut sim = Simulator::new(App::new(LogBuffer::default()));
    sim.key(Key::ctrl('p'));
    sim.type_text("show the keys");
    sim.key(enter());
    assert_eq!(sim.model().overlays().top(), Some("help"));
    sim.key(Key::new(KeyCode::Esc));
    sim.key(Key::ctrl('p'));
    sim.key(Key::new(KeyCode::Esc));
    assert!(sim.model().overlays().is_empty(), "Escape closes it");
}

/// bn-191: the palette snapshot's own small table, so the snapshot does not
/// move when another bone adds an action (it broke four merges when it
/// showed the real table's fuzzy matches).
const fn noop(_: &mut App) -> Cmd<Msg> {
    Cmd::None
}

static FIXTURE: &[ActionDef] = &[
    ActionDef::ui("palette.open", palette::open)
        .keys(&[("", "Ctrl+p")])
        .hint("palette")
        .help("Open the command palette"),
    ActionDef::ui("app.quit", noop)
        .keys(&[("", "q")])
        .hint("quit")
        .help("Quit teapot"),
    ActionDef::ui("fixture.sort", noop)
        .keys(&[("flows", "z")])
        .hint("sort")
        .help("Zebra quokka: sort the flows"),
    ActionDef::ui("fixture.mark", noop)
        .keys(&[("flows", "Z")])
        .hint("mark")
        .help("Zebra quokka: mark the flow"),
    ActionDef::ui("fixture.keyless", noop).help("Zebra quokka: an action with no key"),
];

#[test]
fn snapshot_of_the_palette() {
    let mut sim =
        Simulator::new(App::new(LogBuffer::default()).with_keymap(Keymap::defaults(FIXTURE)));
    sim.key(Key::ctrl('p'));
    // A query only the fixture's actions match: no registry command has
    // these words, so only the two actions with keys appear.
    sim.type_text("zebra quokka");
    let screen = small(&mut sim);
    assert!(!screen.contains("[cmd]"), "{}", screen.text());
    assert!(
        screen.contains("Zebra quokka: sort the flows"),
        "{}",
        screen.text()
    );
    assert!(
        !screen.contains("Zebra quokka: an action with no key"),
        "{}",
        screen.text()
    );
    assert_snapshot("command_palette_fixture_80x24", &screen);
}

#[test]
fn the_palette_finds_the_scope_commands_by_name() {
    // The real table, asserted by content: what other bones add may join
    // the list, but these stay in it.
    let mut sim = Simulator::new(App::new(LogBuffer::default()));
    sim.key(Key::ctrl('p'));
    sim.type_text("scope");
    let screen = small(&mut sim);
    for row in [
        "[cmd] scope add",
        "[cmd] scope list",
        "[cmd] scope clear",
        "[cmd] scope remove",
    ] {
        assert!(screen.contains(row), "{row}: {}", screen.text());
    }
}

// ---- the command line ---------------------------------------------------------------

#[test]
fn a_line_is_parsed_like_the_shell_and_sent_through_the_client() {
    let client = FakeClient::new();
    let mut sim = app_with(&client);
    run_line(&mut sim, "flows tag @sel 'needs review' todo");
    assert_eq!(
        client.calls(),
        [Call::new(
            "flows.tag",
            json!({"target": "@sel", "tags": ["needs review", "todo"]})
        )]
    );
    let done = sim.model_mut().take_command().expect("a reply");
    assert_eq!(done.action, "command.run");
    assert_eq!(sim.model().overlays().top(), Some("result"));
}

/// bn-3mhv: the engine refuses a relative path, so the line resolves one
/// against the TUI process's working directory, by the rule the CLI uses.
#[test]
fn a_relative_file_argument_is_made_absolute_against_the_working_directory() {
    let cwd = std::env::current_dir().expect("cwd");
    let at = |name: &str| cwd.join(name).to_string_lossy().into_owned();
    let sent = |line: &str| {
        let client = FakeClient::new();
        let mut sim = app_with(&client);
        run_line(&mut sim, line);
        client.calls().remove(0).args
    };
    let output = sent("findings export --as markdown --output report.md");
    assert_eq!(output["output"], json!(at("report.md")));
    let import = sent("flows import capture.har");
    assert_eq!(import["file"], json!(at("capture.har")));
    let absolute = sent("findings export --output /abs/findings.json");
    assert_eq!(absolute["output"], json!("/abs/findings.json"));
}

#[test]
fn an_unknown_command_suggests_the_nearest_and_the_line_stays() {
    let client = FakeClient::new();
    let mut sim = app_with(&client);
    run_line(&mut sim, "flows lst status:5xx");
    assert_eq!(client.calls(), Vec::<Call>::new());
    assert_eq!(sim.model().overlays().top(), Some("command"));
    let screen = small(&mut sim);
    assert!(
        screen.contains("no command `flows lst`"),
        "{}",
        screen.text()
    );
    assert!(
        screen.contains("did you mean `flows list`?"),
        "{}",
        screen.text()
    );
    assert!(screen.contains("^^^"), "the word is marked");
    assert_snapshot("command_line_unknown_80x24", &screen);
}

/// bn-13yf: the command line's own error repeats a typed value as an error
/// message records it: no URL user information, no secret-formatted value.
/// (The line typed stays in the input, where the person typed it.)
#[test]
fn a_bad_value_error_never_repeats_a_typed_credential() {
    let client = FakeClient::new();
    let mut sim = app_with(&client);
    run_line(
        &mut sim,
        "flows list --limit http://T13u:T13p@h/?r=AKIA13YFTUIXQ7Z3X9W2",
    );
    assert_eq!(client.calls(), Vec::<Call>::new());
    // Wide enough for the error beside the marked word.
    let screen = sim.screen(200, 24);
    let text = screen.text();
    let error: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("whole number"))
        .collect();
    assert!(!error.is_empty(), "the error is shown: {text}");
    for line in error {
        // bn-3ih89: no colon after the flag's name.
        let named = "the value of --limit is not valid:";
        assert!(line.contains(named), "the flag is named: {line}");
        // The error is the text after the marked word; the typed line is
        // above it, where the person typed it.
        let shown = line.rsplit_once(named).map_or(line, |(_, e)| e);
        for marker in ["T13u", "T13p", "AKIA13YFTUIXQ7Z3X9W2"] {
            assert!(!shown.contains(marker), "{marker} in {line}");
        }
    }
}

/// bn-13yf: an extra word that is a credential header pair written as
/// JSON with a space before the colon, a Digest or `SigV4` value in it: the
/// status line's error keeps the scheme and withholds every parameter
/// (TESTMARKER-13yf-tui-header-pair).
#[test]
fn an_extra_word_error_withholds_a_credential_header_pair() {
    for (word, markers) in [
        (
            r#"'{"Authorization" : "Digest username=T1u, realm=T2r, nonce=T3n, response=T4p"}'"#,
            ["T1u", "T2r", "T3n", "T4p"],
        ),
        (
            r#"'{"Proxy-Authorization": "AWS4-HMAC-SHA256 Credential=T5k/x, SignedHeaders=host, Signature=T6s", "a": "T7a T8b"}'"#,
            ["T5k", "T6s", "host,", "Signature"],
        ),
    ] {
        let client = FakeClient::new();
        let mut sim = app_with(&client);
        run_line(&mut sim, &format!("flows show 1 {word}"));
        assert_eq!(client.calls(), Vec::<Call>::new());
        let screen = sim.screen(200, 24);
        let text = screen.text();
        let error: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("unexpected word"))
            .collect();
        assert!(!error.is_empty(), "the error is shown: {text}");
        for line in error {
            let shown = line.rsplit_once("unexpected word").map_or(line, |(_, e)| e);
            assert!(
                shown.contains("Authorization"),
                "the header is named: {line}"
            );
            for marker in markers {
                assert!(!shown.contains(marker), "{marker} in {line}");
            }
        }
    }
}

/// bn-13yf: an extra word whose header name is written with a JSON escape,
/// and a Digest answer with no header name: the status line's error
/// withholds every parameter (TESTMARKER-13yf-tui-escaped-name).
#[test]
fn an_extra_word_error_withholds_an_escaped_name_and_bare_digest_parameters() {
    for word in [
        r#"'{"Authorization" : "Digest username=U1u, realm=U2r, nonce=U3n, response=U4p"}'"#,
        r#"'Digest username="U1u", realm="U2r", nonce="U3n", response="U4p"'"#,
    ] {
        let client = FakeClient::new();
        let mut sim = app_with(&client);
        run_line(&mut sim, &format!("flows show 1 {word}"));
        assert_eq!(client.calls(), Vec::<Call>::new());
        let screen = sim.screen(200, 24);
        let text = screen.text();
        let error: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("unexpected word"))
            .collect();
        assert!(!error.is_empty(), "the error is shown: {text}");
        for line in error {
            let shown = line.rsplit_once("unexpected word").map_or(line, |(_, e)| e);
            for marker in ["U1u", "U2r", "U3n", "U4p"] {
                assert!(!shown.contains(marker), "{marker} in {line}");
            }
        }
    }
}

/// bn-13yf: a filter value the parser refuses, with the `@` of its user
/// information past the parser's cut: the status line's error shows no
/// prefix of the user information (TESTMARKER-13yf-tui-filter-cut).
#[test]
fn a_filter_error_never_shows_a_cut_user_information() {
    let client = FakeClient::new();
    let mut sim = app_with(&client);
    let user = format!("F13user{}", "x".repeat(60));
    run_line(
        &mut sim,
        &format!("flows list status:http://{user}:F13pass@h/"),
    );
    let screen = sim.screen(200, 24);
    let text = screen.text();
    let error: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("status") && !l.contains("flows list status:"))
        .collect();
    assert!(!error.is_empty(), "the error is shown: {text}");
    for line in error {
        for marker in ["F13user", "F13pass", "xxxxxxxxxx"] {
            assert!(!line.contains(marker), "{marker} in {line}");
        }
    }
}

#[test]
fn tab_completes_command_words_and_flags() {
    let mut sim = Simulator::new(App::new(LogBuffer::default()));
    sim.key(Key::char(':'));
    sim.type_text("flo");
    sim.key(Key::new(KeyCode::Tab));
    sim.type_text("li");
    sim.key(Key::new(KeyCode::Tab));
    sim.type_text("--li");
    sim.key(Key::new(KeyCode::Tab));
    let screen = small(&mut sim);
    assert!(screen.contains(":flows list --limit "), "{}", screen.text());
    assert!(
        screen.contains("flows list [FILTER]..."),
        "the usage: {}",
        screen.text()
    );
}

#[test]
fn flows_list_with_a_filter_filters_the_flow_table() {
    let client = FakeClient::new();
    let count = |n: u64| {
        Ok(Envelope {
            key: Cow::Borrowed("flows"),
            value: json!({"matched": n, "at_most": n, "complete": true}),
            advice: Vec::new(),
            exit: Exit::Success,
        })
    };
    client.reply(count(0));
    client.reply(count(4));
    client.reply(Ok(Envelope {
        key: Cow::Borrowed("flows"),
        value: json!([]),
        advice: Vec::new(),
        exit: Exit::Success,
    }));
    // Noise hiding (bn-2dne) adds a term; this test is about the line.
    let mut sim = Simulator::new(
        App::new(LogBuffer::default())
            .with_client(client.handle())
            .with_noise_hidden(false),
    );
    run_line(&mut sim, "flows list host:api status:5xx");
    let calls = client.calls();
    assert_ne!(calls.len(), 0);
    assert!(
        calls.iter().all(|c| c.command == "flows.list"
            && (c.args["filter"] == json!(["host:api status:5xx"])
                || c.args["filter"] == json!([]))),
        "{calls:#?}"
    );
    let applied = sim.model().filter().applied().expect("applied");
    assert_eq!(applied.text, "host:api status:5xx");
    assert!(sim.model().overlays().is_empty(), "no result overlay");
    // A list with other flags is a command: its result is shown.
    let mut sim = app_with(&FakeClient::new());
    run_line(&mut sim, "flows list --count");
    assert_eq!(sim.model().overlays().top(), Some("result"));
}

#[test]
fn a_filter_that_does_not_parse_stays_on_the_line() {
    let client = FakeClient::new();
    let mut sim = app_with(&client);
    run_line(&mut sim, "flows list stauts:5xx");
    assert_eq!(client.calls(), Vec::<Call>::new());
    let screen = small(&mut sim);
    assert!(
        screen.contains("did you mean `status`?"),
        "{}",
        screen.text()
    );
}

#[test]
fn streaming_commands_other_than_tail_are_refused() {
    let client = FakeClient::new();
    let mut sim = app_with(&client);
    run_line(&mut sim, "proxy start");
    assert_eq!(client.calls(), Vec::<Call>::new());
    assert!(small(&mut sim).contains("streams until stopped"));
}

#[test]
fn up_recalls_the_lines_run_before() {
    let client = FakeClient::new();
    let mut sim = app_with(&client);
    run_line(&mut sim, "scope list");
    sim.key(Key::new(KeyCode::Esc));
    sim.key(Key::char(':'));
    sim.key(Key::new(KeyCode::Up));
    assert!(small(&mut sim).contains(":scope list"));
}

#[test]
fn a_destructive_command_asks_first_and_sends_the_yes() {
    let client = FakeClient::new();
    client.reply(Err(CommandError::usage(
        reason::CONFIRMATION_REQUIRED,
        "this deletes 1 flow",
    )));
    let mut sim = app_with(&client);
    run_line(&mut sim, "flows delete 3");
    assert_eq!(sim.model().overlays().top(), Some("confirm"));
    sim.key(Key::char('y'));
    let calls = client.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].confirmation, Confirmation::None);
    assert_eq!(calls[1].confirmation, Confirmation::Yes);
    assert_eq!(calls[1].args, calls[0].args);
    assert_eq!(sim.model().overlays().top(), Some("result"));

    // No sends nothing, and nothing is left to send.
    client.reply(Err(CommandError::usage(
        reason::CONFIRMATION_REQUIRED,
        "this deletes 1 flow",
    )));
    let mut sim = app_with(&client);
    run_line(&mut sim, "flows delete 3");
    sim.key(Key::char('n'));
    sim.send(teapot_tui::app::Msg::Action("command.run"));
    assert_eq!(client.calls().len(), 3);
}

// ---- the result overlay -------------------------------------------------------------

#[test]
fn the_result_shows_the_envelope_and_enter_takes_the_advice() {
    let client = FakeClient::new();
    client.reply(Ok(Envelope {
        key: Cow::Borrowed("config"),
        value: json!({"key": "log.level", "value": "warn", "scope": "project"}),
        advice: vec![
            Advice::new(AdviceLevel::Info, "next", "Read it back")
                .with_command("teapot config get log.level"),
        ],
        exit: Exit::Success,
    }));
    let mut sim = app_with(&client);
    run_line(&mut sim, "config set log.level warn");
    let screen = small(&mut sim);
    assert_snapshot("command_result_80x24", &screen);
    assert!(screen.contains("\"value\": \"warn\""));
    assert!(screen.contains("teapot config get log.level"));
    sim.key(enter());
    assert_eq!(sim.model().overlays().top(), Some("command"));
    assert!(small(&mut sim).contains(":config get log.level"));
}

/// bn-wg0a: the `macros stop` overlay. An Info advice with a command comes
/// before the `next` (as `unexplained-values` did); Enter is the `next`,
/// the check, and the advice's own command is shown, not the default.
#[test]
fn enter_after_macros_stop_is_the_next_not_an_earlier_advice_command() {
    let client = FakeClient::new();
    client.reply(Ok(Envelope {
        key: Cow::Borrowed("macro"),
        value: json!({"name": "checkout", "written": true}),
        advice: vec![
            Advice::new(
                AdviceLevel::Info,
                "unexplained-values",
                "a value is unexplained (checkout_token)",
            )
            .with_command("teapot macros record checkout --session alice"),
            Advice::next("teapot macros check checkout --flows 3,4,5"),
        ],
        exit: Exit::Success,
    }));
    let mut sim = app_with(&client);
    run_line(&mut sim, "macros stop");
    let screen = small(&mut sim);
    assert!(
        screen.contains("Enter :macros check checkout --flows 3,4,5"),
        "{}",
        screen.text()
    );
    assert!(screen.contains("teapot macros record checkout --session alice"));
    sim.key(enter());
    assert_eq!(sim.model().overlays().top(), Some("command"));
    assert!(small(&mut sim).contains(":macros check checkout --flows 3,4,5"));
}

/// bn-wg0a: the same rule for an error: `flows replay`'s outcome-unknown
/// error has the advice that sends again (Warn, with its command) before
/// the `next` (`flows show`); Enter is the `flows show`, never the resend.
#[test]
fn enter_after_an_unknown_outcome_is_the_show_not_the_resend() {
    let client = FakeClient::new();
    client.reply(Err(CommandError::usage(
        "outcome-unknown",
        "flow 7's outcome is unknown",
    )
    .with_advice(
        Advice::new(
            AdviceLevel::Warn,
            "outcome-unknown",
            "look at the target first",
        )
        .with_command("teapot flows replay 7"),
    )
    .with_advice(Advice::next("teapot flows show 7"))));
    let mut sim = app_with(&client);
    run_line(&mut sim, "flows replay 7");
    let screen = small(&mut sim);
    assert!(screen.contains("Enter :flows show 7"), "{}", screen.text());
    assert!(screen.contains("teapot flows replay 7"));
}

#[test]
fn a_failed_command_shows_the_error_and_its_fix() {
    let mut sim = Simulator::new(App::new(LogBuffer::default()));
    run_line(&mut sim, "scope list");
    let screen = small(&mut sim);
    assert!(
        screen.contains("failed: no engine is connected"),
        "{}",
        screen.text()
    );
    assert!(screen.contains("fix: teapot proxy start"));
    assert_snapshot("command_result_error_80x24", &screen);
}

// ---- the audit entry ----------------------------------------------------------------

/// Handlers of the commands used here finish without waiting.
fn block_on<F: Future>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match pin!(future).poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("a handler waited"),
    }
}

#[test]
fn a_line_writes_the_audit_entry_and_gets_the_result_the_cli_gets() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("acme");
    let registry = || offline_registry(Some(dir.clone())).expect("registry");
    let context = || Offline::new(Some(dir.clone()));
    let at = datetime!(2026-11-20 12:00 UTC);
    let init = Request::new("projects.init", json!({}), Client::new(ClientKind::Cli), at);
    block_on(registry().invoke(&context(), &init, &mut CollectItems::default())).expect("init");

    // `teapot config set log.level warn`: what the CLI's parser gives.
    let args = json!({"key": "log.level", "value": "warn"});
    let cli = Request::new("config.set", args, Client::new(ClientKind::Cli), at);
    block_on(registry().invoke(&context(), &cli, &mut CollectItems::default())).expect("cli set");

    let client = RegistryClient::new(registry(), context(), Box::new(move || at));
    let mut sim = Simulator::new(
        App::new(LogBuffer::default())
            .with_keymap(Keymap::defaults(teapot_tui::app::actions::ACTIONS))
            .with_client(SharedClient::new(client)),
    );
    run_line(&mut sim, "config set log.level warn");
    let done = sim.model_mut().take_command().expect("a reply");
    assert!(done.result.is_ok(), "{:?}", done.result);

    // The same result: `config get log.level` from both.
    let get = Request::new(
        "config.get",
        json!({"key": "log.level"}),
        Client::new(ClientKind::Cli),
        at,
    );
    let cli_result = block_on(registry().invoke(&context(), &get, &mut CollectItems::default()))
        .expect("cli get");
    sim.key(Key::new(KeyCode::Esc));
    run_line(&mut sim, "config get log.level");
    let done = sim.model_mut().take_command().expect("a reply");
    assert_eq!(
        done.result.as_ref().ok(),
        Some(&cli_result),
        "the same envelope"
    );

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
    assert_eq!(
        audit::Event {
            client: "cli".to_owned(),
            ..tui
        },
        cli,
        "everything but who asked is the same"
    );
}

/// bn-13yf round 8: an extra word that is a bare `name: value` of a name only
/// the Redactor's full list calls sensitive: the status line withholds the
/// value (TESTMARKER-13yf-tui-colon-name).
#[test]
fn an_extra_word_error_withholds_a_bare_colon_pair() {
    for word in ["'access_key: T9ak'", "'sid: T9ak'", "'session: T9ak'"] {
        let client = FakeClient::new();
        let mut sim = app_with(&client);
        run_line(&mut sim, &format!("flows show 1 {word}"));
        assert_eq!(client.calls(), Vec::<Call>::new());
        let text = sim.screen(200, 24).text();
        // The command line holds what was typed; the error never does.
        let error: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("unexpected word"))
            .collect();
        assert!(!error.is_empty(), "the error is shown: {text}");
        for line in error {
            assert!(!line.contains("T9ak"), "{word}: {line}");
        }
    }
}

/// bn-13yf round 9: an extra word holding a quoted key with white space
/// around its separator, or a key over the cap: the status line withholds the
/// value (TESTMARKER-13yf-tui-wide-key).
#[test]
fn an_extra_word_error_withholds_a_key_across_white_space_or_over_the_cap() {
    let long_plain = "plain".repeat(60);
    for word in [
        "'{\"password\"\t:\t\"T8val\"}'".to_owned(),
        "'{\"token\" :  \"T8val\"}'".to_owned(),
        format!("'{{\"password{}\": \"T8val\"}}'", "x".repeat(300)),
        format!("'{{\"{long_plain}\": \"T8val\"}}'"),
    ] {
        let client = FakeClient::new();
        let mut sim = app_with(&client);
        run_line(&mut sim, &format!("flows show 1 {word}"));
        assert_eq!(client.calls(), Vec::<Call>::new());
        let text = sim.screen(400, 24).text();
        let error: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("unexpected word"))
            .collect();
        assert!(!error.is_empty(), "the error is shown: {text}");
        for line in error {
            assert!(!line.contains("T8val"), "{word}: {line}");
        }
    }
}
