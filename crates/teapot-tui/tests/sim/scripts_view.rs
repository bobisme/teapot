//! Simulator tests of bn-1904 (M3, notes/m3-layout.md).
//!
//! The Scripts view, script commands in the palette, the changed-script
//! toast. The command client is a stand-in for the engine: it answers
//! `scripts list`, `commands list`, `scripts reload` and the script command
//! `orders.dump` from a scenario the test changes, and records every call.

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use teapot_api::registry::{CommandError, Confirmation, Envelope, Exit, ItemSink, reason};
use teapot_tui::app::App;
use teapot_tui::app::client::{Call, CommandClient, SharedClient};
use teapot_tui::render_backend::{Event, Key, KeyCode, LogBuffer, Simulator};
use teapot_tui::views::View;

use crate::support::{LARGE, SMALL, assert_snapshot};

fn script(name: &str, source: &str, state: &str) -> Value {
    json!({
        "name": name, "source": source, "state": state, "file": null, "generation": 3,
        "hooks": [], "commands": [], "error": null, "error_line": null,
        "error_kind": null, "previous_running": false, "overridden_by": null, "note": null, "fix": null,
    })
}

fn running() -> Value {
    let mut s = script("orders", "user", "running");
    s["file"] = json!("/home/u/.config/teapot/scripts/orders.lua"); // skip-guard: test data: a path given to the code under test, never looked up here
    s["hooks"] =
        json!([{"event": "response", "filter": null, "line": 4, "text": "response (line 4)"}]);
    s["commands"] = json!(["orders.dump"]);
    s
}

fn untrusted() -> Value {
    let mut s = script("probe", "project", "untrusted");
    s["file"] = json!("/work/.teapot/scripts/probe.lua");
    s["note"] = json!("not trusted, so nothing of it runs");
    s["fix"] = json!("teapot scripts trust probe");
    s
}

fn failing() -> Value {
    let mut s = script("broken", "user", "error");
    s["file"] = json!("/home/u/.config/teapot/scripts/broken.lua"); // skip-guard: test data: a path given to the code under test, never looked up here
    s["error"] = json!("broken.lua:7: attempt to call a nil value (field 'nope')");
    s["error_line"] = json!(7);
    s["error_kind"] = json!("runtime");
    s
}

fn dump() -> Value {
    json!({
        "name": "orders.dump", "summary": "List order IDs seen", "script": "orders",
        "line": 12, "mutates": false, "level": 1,
        "args": [{"name": "limit", "type": "integer", "required": false,
                  "positional": false, "help": "At most this many"}],
    })
}

#[derive(Default)]
struct Scenario {
    scripts: Vec<Value>,
    commands: Vec<Value>,
    /// What `scripts reload` switches to.
    after_reload: Option<(Vec<Value>, Vec<Value>)>,
    calls: Vec<Call>,
    dump_error: Option<String>,
    /// Runs of `orders.dump` that were carried out (not refused for a yes).
    ran: usize,
    /// The `lua-host` advice `scripts list` carries (bn-240q).
    host: Option<String>,
}

#[derive(Clone, Default)]
struct Engine(Arc<Mutex<Scenario>>);

impl Engine {
    fn set(&self, scripts: Vec<Value>, commands: Vec<Value>) {
        let mut s = self.0.lock().expect("lock");
        s.scripts = scripts;
        s.commands = commands;
    }

    fn calls(&self) -> Vec<Call> {
        self.0.lock().expect("lock").calls.clone()
    }
}

fn envelope(key: &'static str, value: Value) -> Envelope {
    Envelope {
        key: key.into(),
        value,
        advice: vec![],
        exit: Exit::Success,
    }
}

impl CommandClient for Engine {
    fn invoke(
        &mut self,
        call: &Call,
        _items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        let mut s = self.0.lock().expect("lock");
        s.calls.push(call.clone());
        if let Some(count) = super::support::noise_count_reply(call) {
            return Ok(count);
        }
        match call.command.as_str() {
            "scripts.list" => {
                let mut list = envelope("scripts", Value::Array(s.scripts.clone()));
                if let Some(why) = &s.host {
                    list.advice.push(teapot_api::registry::Advice::new(
                        teapot_api::registry::AdviceLevel::Warn,
                        "lua-host",
                        why.clone(),
                    ));
                }
                Ok(list)
            }
            "commands.list" => Ok(envelope("commands", Value::Array(s.commands.clone()))),
            "scripts.reload" => {
                if let Some((scripts, commands)) = s.after_reload.take() {
                    s.scripts = scripts;
                    s.commands = commands;
                }
                Ok(envelope("reload", json!({"generation": 4})))
            }
            "orders.dump"
                if call.confirmation == Confirmation::None
                    && s.commands.iter().any(|c| c["level"] == 2) =>
            {
                Err(CommandError::usage(
                    reason::CONFIRMATION_REQUIRED,
                    "orders.dump changes state: it needs a yes",
                ))
            }
            "orders.dump" => {
                s.ran += 1;
                s.dump_error.as_ref().map_or_else(
                    || Ok(envelope("result", json!(["o-1", "o-2"]))),
                    |why| Err(CommandError::system("script-error", why.clone())),
                )
            }
            other => Err(CommandError::usage("unknown", format!("not here: {other}"))),
        }
    }
}

fn rig(scripts: Vec<Value>, commands: Vec<Value>) -> (Simulator<App>, Engine) {
    let engine = Engine::default();
    engine.set(scripts, commands);
    let app = App::new(LogBuffer::default()).with_client(SharedClient::new(engine.clone()));
    app.scripts().set_poll_every(std::time::Duration::ZERO);
    let mut sim = Simulator::new(app);
    sim.event(&Event::Tick);
    (sim, engine)
}

fn palette_titles(sim: &mut Simulator<App>, query: &str) -> String {
    sim.key(Key::ctrl('p'));
    sim.type_text(query);
    let text = sim.screen(LARGE.0, LARGE.1).text();
    sim.key(Key::new(KeyCode::Esc));
    text
}

#[test]
fn the_view_lists_a_running_an_untrusted_and_a_failing_script() {
    let (mut sim, _) = rig(vec![running(), untrusted(), failing()], vec![dump()]);
    sim.key(Key::char('2'));
    assert_eq!(sim.model().shell().view(), View::Scripts);
    for (size, name) in [(SMALL, "scripts_view_small"), (LARGE, "scripts_view_large")] {
        let screen = sim.screen(size.0, size.1);
        for needle in ["orders", "probe", "broken", "running", "untrusted", "error"] {
            assert!(screen.contains(needle), "{needle}: {}", screen.text());
        }
        assert_snapshot(name, &screen);
    }
    // The failing script's error shows with file and line.
    sim.key(Key::char('j'));
    sim.key(Key::char('j'));
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("broken.lua:7"), "{}", screen.text());
    assert_snapshot("scripts_view_failing_selected", &screen);
}

#[test]
fn an_untrusted_script_shows_the_exact_trust_command_and_the_tui_never_runs_it() {
    let (mut sim, engine) = rig(vec![running(), untrusted()], vec![]);
    sim.key(Key::char('2'));
    sim.key(Key::char('j'));
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(
        screen.contains("teapot scripts trust probe"),
        "{}",
        screen.text()
    );
    sim.key(Key::char('t'));
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(
        screen.contains("teapot scripts trust probe"),
        "{}",
        screen.text()
    );
    super::support::assert_narrow_modal_gutters(&screen, " trust a script ");
    assert_snapshot("scripts_trust_small", &screen);
    sim.key(Key::new(KeyCode::Esc));
    assert!(
        engine.calls().iter().all(|c| !c.command.contains("trust")),
        "{:?}",
        engine.calls()
    );
}

#[test]
fn a_script_command_appears_in_the_palette_and_disappears_after_a_reload_that_removes_it() {
    let (mut sim, engine) = rig(vec![running()], vec![dump()]);
    assert!(
        palette_titles(&mut sim, "orders").contains("orders dump"),
        "listed after the load"
    );
    engine.0.lock().expect("lock").after_reload = Some((vec![], vec![]));
    sim.key(Key::char('2'));
    sim.key(Key::char('r'));
    assert!(
        engine.calls().iter().any(|c| c.command == "scripts.reload"),
        "{:?}",
        engine.calls()
    );
    let text = palette_titles(&mut sim, "orders");
    assert!(!text.contains("orders dump"), "{text}");
}

#[test]
fn running_a_script_command_from_the_palette_shows_the_result_overlay() {
    let (mut sim, engine) = rig(vec![running()], vec![dump()]);
    sim.key(Key::ctrl('p'));
    sim.type_text("orders");
    sim.key(Key::new(KeyCode::Enter));
    // The line opens with the command typed; its argument is optional.
    sim.type_text("--limit 2");
    sim.key(Key::new(KeyCode::Enter));
    let call = engine
        .calls()
        .into_iter()
        .find(|c| c.command == "orders.dump")
        .expect("the command ran");
    assert_eq!(call.args, json!({"limit": 2}));
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("o-1"), "{}", screen.text());
    assert_snapshot("scripts_command_result", &screen);
}

#[test]
fn a_script_error_shows_with_script_and_line_and_is_escaped() {
    let (mut sim, engine) = rig(vec![running()], vec![dump()]);
    engine.0.lock().expect("lock").dump_error =
        Some("orders.lua:12: boom \u{1b}[31mred\u{7}".to_owned());
    sim.key(Key::char(':'));
    sim.type_text("orders dump");
    sim.key(Key::new(KeyCode::Enter));
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("orders.lua:12"), "{}", screen.text());
    assert!(
        !screen.text().contains('\u{1b}'),
        "no escape reaches the screen"
    );
}

#[test]
fn hostile_script_names_and_errors_are_escaped_in_the_view() {
    let mut hostile = failing();
    hostile["name"] = json!("evil\u{1b}[2J");
    hostile["error"] = json!("x.lua:1: \u{1b}]0;pwned\u{7} bad");
    let (mut sim, _) = rig(vec![hostile], vec![]);
    sim.key(Key::char('2'));
    let screen = sim.screen(LARGE.0, LARGE.1);
    let text = screen.text();
    assert!(
        !text.contains('\u{1b}') && !text.contains('\u{7}'),
        "{text}"
    );
    assert!(text.contains("u{1b}"), "shown as an escape: {text}");
}

#[test]
fn a_script_disabled_for_changing_raises_one_toast() {
    let (mut sim, engine) = rig(vec![running()], vec![dump()]);
    assert_eq!(sim.model().shell().toasts().items(), []);
    // Its file changed since it was trusted: the engine now lists it untrusted.
    let mut changed = untrusted();
    changed["name"] = json!("orders");
    changed["fix"] = json!("teapot scripts trust orders");
    engine.set(vec![changed], vec![]);
    sim.event(&Event::Tick);
    sim.event(&Event::Tick);
    sim.event(&Event::Tick);
    let toasts = sim.model().shell().toasts().items().to_vec();
    assert_eq!(toasts.len(), 1, "{toasts:?}");
    assert!(toasts[0].text.contains("orders"), "{toasts:?}");
    assert!(
        toasts[0].text.contains("teapot scripts trust orders"),
        "{toasts:?}"
    );
}

#[test]
fn the_view_says_so_when_there_is_no_engine() {
    let mut sim = Simulator::new(App::new(LogBuffer::default()));
    sim.event(&Event::Tick);
    sim.key(Key::char('2'));
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(screen.contains("could not be read"), "{}", screen.text());
}

fn level_two() -> Value {
    let mut c = dump();
    c["level"] = json!(2);
    c["mutates"] = json!(true);
    c
}

fn palette_run(sim: &mut Simulator<App>) {
    sim.key(Key::ctrl('p'));
    sim.type_text("orders");
    sim.key(Key::new(KeyCode::Enter));
    sim.key(Key::new(KeyCode::Enter));
}

#[test]
fn a_level_2_script_command_asks_first_and_declining_runs_nothing() {
    let (mut sim, engine) = rig(vec![running()], vec![level_two()]);
    palette_run(&mut sim);
    assert_eq!(sim.model().overlays().top(), Some("confirm"));
    assert_eq!(
        engine.0.lock().expect("lock").ran,
        0,
        "not run before the yes"
    );
    sim.key(Key::char('n'));
    assert_eq!(
        engine.0.lock().expect("lock").ran,
        0,
        "declined: nothing ran"
    );
    assert_ne!(sim.model().overlays().top(), Some("result"));

    palette_run(&mut sim);
    sim.key(Key::char('y'));
    assert_eq!(
        engine.0.lock().expect("lock").ran,
        1,
        "run once, after the yes"
    );
    let calls: Vec<_> = engine
        .calls()
        .into_iter()
        .filter(|c| c.command == "orders.dump")
        .collect();
    assert_eq!(calls.last().expect("call").confirmation, Confirmation::Yes);
    assert_eq!(sim.model().overlays().top(), Some("result"));
}

#[test]
fn the_rows_own_fix_is_the_command_shown() {
    let mut odd = untrusted();
    odd["fix"] = json!("teapot scripts trust probe --engine-said-so");
    let (mut sim, _) = rig(vec![odd], vec![]);
    sim.key(Key::char('2'));
    assert!(sim.screen(LARGE.0, LARGE.1).contains("--engine-said-so"));
    sim.key(Key::char('t'));
    assert!(sim.screen(LARGE.0, LARGE.1).contains("--engine-said-so"));
}

/// A script the engine stopped calling after repeated hook failures
/// (bn-30oe): state `disabled`, with the error, the last failure and the fix.
fn disabled() -> Value {
    let mut s = script("flaky", "user", "disabled");
    s["file"] = json!("/home/u/.config/teapot/scripts/flaky.lua"); // skip-guard: test data: a path given to the code under test, never looked up here
    s["hooks"] =
        json!([{"event": "request", "filter": null, "line": 2, "text": "request (line 2)"}]);
    // skip-guard: test data: a path given to the code under test, never looked up here
    s["error"] = json!("/home/u/.config/teapot/scripts/flaky.lua:3: boom\u{1b}[31m");
    s["error_line"] = json!(3);
    s["error_kind"] = json!("error");
    s["fix"] = json!("teapot scripts reload");
    s["note"] = json!("disabled after 20 failed hook calls in a row");
    s["calls"] = json!(20);
    s["errors"] = json!(20);
    s["last_failure"] = json!("request hook, line 3: boom");
    s
}

#[test]
fn a_disabled_script_shows_its_state_error_fix_and_raises_one_toast() {
    let (mut sim, engine) = rig(vec![running()], vec![dump()]);
    let mut now = disabled();
    now["name"] = json!("orders");
    engine.set(vec![now], vec![]);
    sim.event(&Event::Tick);
    sim.event(&Event::Tick);
    sim.event(&Event::Tick);
    let toasts = sim.model().shell().toasts().items().to_vec();
    assert_eq!(toasts.len(), 1, "{toasts:?}");
    assert!(toasts[0].text.contains("orders"), "{toasts:?}");
    assert!(
        toasts[0].text.contains("teapot scripts reload"),
        "{toasts:?}"
    );
    sim.key(Key::char('2'));
    let screen = sim.screen(LARGE.0, LARGE.1);
    for needle in [
        "disabled",
        "flaky.lua:3: boom",
        "teapot scripts reload",
        "request hook, line 3: boom",
    ] {
        assert!(screen.contains(needle), "{needle}: {}", screen.text());
    }
    assert!(!screen.text().contains('\u{1b}'), "escaped");
}

/// bn-240q: a script the watchdog disabled reads like one health disabled,
/// and the Lua host's problem shows on the view's top line, escaped.
#[test]
fn a_replaced_lua_state_shows_on_the_top_line_and_its_script_as_disabled() {
    let mut stuck = disabled();
    stuck["name"] = json!("sticky");
    stuck["error_kind"] = json!("stuck");
    // skip-guard: test data: a path given to the code under test, never looked up here
    stuck["error"] = json!("/home/u/.config/teapot/scripts/sticky.lua: it ran more than 1200 ms");
    stuck["note"] = json!(
        "disabled: held the hook thread past its limits; state replaced (1 of 3); its hooks are not called"
    );
    let (mut sim, engine) = rig(vec![running(), stuck], vec![]);
    engine.0.lock().expect("lock").host = Some(
        "the Lua hook state was replaced 1 time(s) of 3 after script `sticky\u{1b}[2J` got stuck"
            .to_owned(),
    );
    sim.event(&Event::Tick);
    sim.event(&Event::Tick);
    sim.key(Key::char('2'));
    sim.key(Key::char('j'));
    let screen = sim.screen(LARGE.0, LARGE.1);
    for needle in [
        "Lua: the Lua hook state was replaced 1 time(s) of 3",
        "sticky",
        "disabled",
        "state replaced (1 of 3)",
        "teapot scripts reload",
    ] {
        assert!(screen.contains(needle), "{needle}: {}", screen.text());
    }
    assert!(!screen.text().contains('\u{1b}'), "escaped");
    assert!(sim.model().scripts().host_problem().is_some());
    // Gone from the top line once the engine no longer says so.
    engine.0.lock().expect("lock").host = None;
    sim.event(&Event::Tick);
    sim.event(&Event::Tick);
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(!screen.contains("Lua: the Lua hook"), "{}", screen.text());
}

// ---- bn-2m82: a toast keeps its reason ---------------------------------------

/// A file path longer than any toast line (the scratch directory of the M3
/// exit run was this long).
const LONG_FILE: &str =
    // skip-guard: test data: a path given to the code under test, never looked up here
    "/home/u/.local/share/teapot/projects/a-rather-long-project-name/scripts/orders.lua";

/// The watcher's toast: the file changed since it was trusted.
fn watcher_toast(sim_rig: &mut (Simulator<App>, Engine)) {
    let (sim, engine) = sim_rig;
    let mut changed = untrusted();
    changed["name"] = json!("orders");
    changed["file"] = json!(LONG_FILE);
    changed["fix"] = json!("teapot scripts trust orders");
    engine.set(vec![changed], vec![]);
    for _ in 0..3 {
        sim.event(&Event::Tick);
    }
}

/// Health's toast: twenty failures in a row.
fn health_toast(sim_rig: &mut (Simulator<App>, Engine)) {
    let (sim, engine) = sim_rig;
    let mut now = disabled();
    now["name"] = json!("orders");
    now["file"] = json!(LONG_FILE);
    now["error"] = json!(format!(
        "{LONG_FILE}:5: attempt to index a nil value (local 'missing')"
    ));
    engine.set(vec![now], vec![]);
    for _ in 0..3 {
        sim.event(&Event::Tick);
    }
}

fn running_rig() -> (Simulator<App>, Engine) {
    let mut running = running();
    running["file"] = json!(LONG_FILE);
    rig(vec![running], vec![dump()])
}

/// Checks the one toast on screen at `size`: every line of its layout is on
/// screen, the words of its reason are all there in order, and the path (the
/// only thing shortened) comes last and still ends with the file name.
fn check_toast(sim: &mut Simulator<App>, size: (u16, u16), reason: &[&str]) {
    let toasts = sim.model().shell().toasts().items().to_vec();
    assert_eq!(toasts.len(), 1, "{toasts:?}");
    let toast = &toasts[0];
    let screen = sim.screen(size.0, size.1);
    let inner = usize::from(size.0.min(teapot_tui::shell::TOAST_WIDTH)) - 2;
    let lines = teapot_tui::shell::toasts::layout(&toast.text, toast.path.as_deref(), inner);
    assert!(lines.len() <= 3, "{lines:?}");
    for line in &lines {
        assert!(
            screen.contains(line),
            "{line:?} missing from\n{}",
            screen.text()
        );
        assert!(
            teapot_tui::render_backend::Span::raw(line.as_str()).width() <= inner,
            "{line:?} is wider than {inner}"
        );
    }
    let words: Vec<&str> = lines.iter().flat_map(|l| l.split_whitespace()).collect();
    let head: Vec<&str> = toast.text.split_whitespace().collect();
    assert_eq!(
        &words[..head.len()],
        &head[..],
        "the reason is whole and first"
    );
    let sentence = head.join(" ");
    for part in reason {
        assert!(sentence.contains(part), "{part}: {sentence}");
    }
    let last = words.last().expect("words");
    assert!(
        last.ends_with("orders.lua"),
        "the file name is kept: {lines:?}"
    );
    if size.0 < 160 {
        assert!(
            last.contains('…'),
            "the path was cut, not the reason: {lines:?}"
        );
    }
}

const SIZES: [(u16, u16); 2] = [LARGE, SMALL];

#[test]
fn the_watchers_toast_shows_its_whole_reason_at_80_and_160_columns() {
    for size in SIZES {
        let mut rig = running_rig();
        watcher_toast(&mut rig);
        check_toast(
            &mut rig.0,
            size,
            &[
                "script orders was disabled: its file changed since it was trusted",
                "run: teapot scripts trust orders",
            ],
        );
    }
}

#[test]
fn healths_toast_shows_its_whole_reason_at_80_and_160_columns() {
    for size in SIZES {
        let mut rig = running_rig();
        health_toast(&mut rig);
        check_toast(
            &mut rig.0,
            size,
            &[
                "script orders was disabled: line 5: attempt to index a nil value (local 'missing')",
                "run: teapot scripts reload",
            ],
        );
    }
}

#[test]
fn a_toast_at_the_narrowest_width_still_shows_the_whole_reason() {
    // 80x24 is the narrowest the TUI supports; try 40 columns as well, which
    // must not lose the reason or panic either.
    for size in [(80, 24), (40, 24)] {
        let mut rig = running_rig();
        health_toast(&mut rig);
        let toasts = rig.0.model().shell().toasts().items().to_vec();
        let inner = usize::from(size.0) - 2;
        let lines =
            teapot_tui::shell::toasts::layout(&toasts[0].text, toasts[0].path.as_deref(), inner);
        let screen = rig.0.screen(size.0, size.1);
        let shown: String = lines
            .iter()
            .filter(|l| screen.contains(l))
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(" ");
        for part in [
            "was",
            "disabled:",
            "line",
            "5:",
            "(local",
            "'missing')",
            "reload",
        ] {
            assert!(
                shown.contains(part),
                "{part} at {size:?}: {shown}\n{}",
                screen.text()
            );
        }
    }
}

// ---- bn-2e30: the dialogs, the status line and the trust box speak TUI --------

#[test]
fn the_confirm_dialog_of_an_undeclared_script_command_says_what_runs_and_the_keys() {
    let (mut sim, _) = rig(vec![running()], vec![level_two()]);
    palette_run(&mut sim);
    assert_eq!(sim.model().overlays().top(), Some("confirm"));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    for needle in [
        "Run `orders dump` (List order IDs seen)?",
        "This script command did not declare what it changes",
        "y: Run",
        "n, Esc or Enter: Cancel",
    ] {
        assert!(text.contains(needle), "{needle}: {text}");
    }
    for banned in ["--yes", "destructive", "is destructive; confirm"] {
        assert!(!text.contains(banned), "{banned}: {text}");
    }
}

#[test]
fn a_script_command_that_declared_level_2_says_the_script_declared_it() {
    let mut declared = level_two();
    declared["level_declared"] = json!(true);
    let (mut sim, _) = rig(vec![running()], vec![declared]);
    palette_run(&mut sim);
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        text.contains("Script `orders` declares it destructive."),
        "{text}"
    );
    assert!(!text.contains("--yes"), "{text}");
    assert!(!text.contains("did not declare"), "{text}");
}

#[test]
fn the_status_line_after_a_command_is_a_sentence_and_goes_stale_no_more() {
    let (mut sim, _) = rig(vec![running()], vec![dump()]);
    sim.key(Key::char('2'));
    sim.key(Key::char('r'));
    assert_eq!(
        sim.model().shell().status(),
        Some("scripts reloaded"),
        "a sentence, never `scripts.reload: done`"
    );
    // Gone after the toast lifetime ...
    sim.model_mut().age_shell(std::time::Duration::from_secs(3));
    assert_eq!(sim.model().shell().status(), Some("scripts reloaded"));
    sim.model_mut().age_shell(std::time::Duration::from_secs(2));
    assert_eq!(sim.model().shell().status(), None);
    // ... and with the next change of view.
    sim.key(Key::char('r'));
    assert_eq!(sim.model().shell().status(), Some("scripts reloaded"));
    sim.key(Key::char('1'));
    assert_eq!(sim.model().shell().status(), None);
}

#[test]
fn the_trust_box_and_the_detail_name_the_project_only_when_told_to() {
    let mut odd = untrusted();
    odd["fix"] = json!("teapot scripts trust probe");
    // The flag is the CLI's one rule's answer (`teapot::printed::project_flag`,
    // tested there: the default project gets none, a project the start
    // directory does not lead to gets one); the TUI adds what it is given.
    for (project, want, absent) in [
        (None, "teapot scripts trust probe", "--project"),
        (
            Some(" --project '/tmp/my proj'".to_owned()),
            "teapot scripts trust probe --project '/tmp/my proj'",
            "default",
        ),
    ] {
        let (mut sim, _) = rig(vec![odd.clone()], vec![]);
        sim.model().scripts().set_project(project);
        sim.key(Key::char('2'));
        let detail = sim.screen(LARGE.0, LARGE.1).text();
        assert!(detail.contains(want), "{want}: {detail}");
        assert!(!detail.contains(absent), "{absent}: {detail}");
        sim.key(Key::char('t'));
        let boxed = sim.screen(LARGE.0, LARGE.1).text();
        assert!(boxed.contains(want), "{want}: {boxed}");
        assert!(!boxed.contains(absent), "{absent}: {boxed}");
    }
}

#[test]
fn a_trust_command_that_names_a_project_already_gets_no_second_flag() {
    let mut named = untrusted();
    named["fix"] = json!("teapot scripts trust probe --project /tmp/p");
    let (mut sim, _) = rig(vec![named], vec![]);
    sim.model()
        .scripts()
        .set_project(Some(" --project /tmp/q".to_owned()));
    sim.key(Key::char('2'));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("trust probe --project /tmp/p"), "{text}");
    assert!(!text.contains("/tmp/q"), "{text}");
}

/// The cells of the `hooks` column of the row that starts with `name`.
fn hooks_cell_of(screen: &teapot_tui::render_backend::Screen, name: &str) -> String {
    let text = screen.text();
    let head = text
        .lines()
        .find(|l| l.contains("hooks") && l.contains("cmds"))
        .expect("the header");
    let at = head.find("hooks").expect("hooks column");
    let row = text
        .lines()
        .find(|l| l.trim_start().starts_with(name))
        .unwrap_or_else(|| panic!("row {name}: {text}"));
    row.chars()
        .skip(at)
        .take(5)
        .collect::<String>()
        .trim()
        .to_owned()
}

#[test]
fn the_hooks_column_tells_a_bundled_check_from_a_verified_zero() {
    // bn-49zf: bundled checks register checks, not hooks: `-`, not `0`.
    let mut bundled = script("sqli-errors", "bundled", "running");
    bundled["checks"] = json!([{"id": "check.sqli", "kind": "passive", "severity": "high",
        "line": 3, "state": "enabled"}]);
    let mut quiet = script("quiet", "user", "running");
    // skip-guard: test data: a path given to the code under test, never looked up here
    quiet["file"] = json!("/home/u/.config/teapot/scripts/quiet.lua");
    let (mut sim, _) = rig(vec![running(), bundled, quiet, untrusted()], vec![]);
    sim.key(Key::char('2'));
    for size in [SMALL, LARGE] {
        let screen = sim.screen(size.0, size.1);
        assert_eq!(hooks_cell_of(&screen, "orders"), "1", "{}", screen.text());
        assert_eq!(
            hooks_cell_of(&screen, "sqli-errors"),
            "-",
            "{}",
            screen.text()
        );
        assert_eq!(hooks_cell_of(&screen, "quiet"), "0", "{}", screen.text());
        assert_eq!(hooks_cell_of(&screen, "probe"), "-", "{}", screen.text());
    }
    sim.key(Key::char('j'));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        text.contains("registers checks or leads, not hooks"),
        "{text}"
    );
}

/// bn-12nr: the trust command the view prints for a script is quoted by the
/// one shell rule. A script name with each shell metacharacter in it comes
/// back from sh, bash, zsh and fish as one word, and nothing else runs.
#[test]
fn the_trust_command_reads_a_hostile_script_name_as_one_word_in_every_shell() {
    for &name in teapot_test_support::printed::HOSTILE {
        let row: teapot_api::commands::scripts::ScriptRow =
            serde_json::from_value(script(name, "project", "untrusted")).expect("a script row");
        let line = teapot_tui::views::scripts::trust_command(&row, None);
        teapot_test_support::printed::assert_words(&line, &["scripts", "trust", name]);
    }
}
