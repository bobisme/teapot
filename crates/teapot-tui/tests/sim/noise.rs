//! Simulator tests of bn-2dne (M3, notes/m3-layout.md).
//!
//! Noise hidden by default, the toggle key, the hidden count, the user's own
//! filter, the choice kept per project.
//!
//! The app runs with a client that answers `flows.list` from rows in memory
//! (a stand-in for the engine: `host:X`, `noise:none`, `noise:any`, `is:noise`
//! and a parenthesised user filter, `--count`), and records every call. The
//! view store starts with what the engine's flow stream would give under
//! `noise:none`: the real flows only.

use std::borrow::Cow;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::commands::flows::{FlowCount, FlowRow, FlowsListArgs};
use teapot_api::registry::{CommandError, Envelope, Exit, ItemSink};
use teapot_tui::app::App;
use teapot_tui::app::client::{Call, CommandClient, SharedClient};
use teapot_tui::bridge::{Bridge, Feed};
use teapot_tui::render_backend::{Event, Key, KeyCode, LogBuffer, Simulator};
use teapot_tui::views::flows::noise;

use crate::support::{LARGE, SMALL, assert_snapshot};

fn row(id: u64, host: &str, class: &str) -> FlowRow {
    serde_json::from_value(json!({
        "id": id, "method": "GET", "host": host, "path": format!("/p/{id}"),
        "status": 200, "state": "complete", "started_at": "2026-11-20T12:00:00Z",
        "websocket": false, "noise": class,
    }))
    .expect("a flow row")
}

/// The flows of the scenario: 3 noise and 2 real, oldest first.
fn flows() -> Vec<FlowRow> {
    vec![
        row(1, "app.test", "none"),
        row(2, "cdn.test", "static"),
        row(3, "metrics.test", "telemetry"),
        row(4, "app.test", "none"),
        row(5, "update.test", "browser"),
    ]
}

/// Does `row` match `text`? `noise:none (X)`, `is:noise (X)`, `noise:any`,
/// `noise:none`, `is:noise` and `host:X` words; anything else matches.
fn matches(text: &str, row: &FlowRow) -> bool {
    let text = text.trim();
    let (head, rest) = text
        .split_once(" (")
        .map_or((text, ""), |(h, r)| (h, r.strip_suffix(')').unwrap_or(r)));
    let mut ok = true;
    for word in head.split_whitespace().chain(rest.split_whitespace()) {
        ok &= match word {
            "noise:none" => !row.noise.is_noise(),
            "noise:any" | "is:noise" => row.noise.is_noise(),
            w => w
                .strip_prefix("host:")
                .is_none_or(|h| row.host.as_deref().unwrap_or("").contains(h)),
        };
    }
    ok
}

#[derive(Clone, Default)]
struct Engine {
    rows: Arc<Mutex<Vec<FlowRow>>>,
    calls: Arc<Mutex<Vec<FlowsListArgs>>>,
    /// When set, a `--count` call is refused with this reason (bn-2w4y).
    refuse_count: Arc<Mutex<Option<String>>>,
}

impl Engine {
    fn refuse_count(&self, reason: Option<&str>) {
        *self.refuse_count.lock().expect("lock") = reason.map(str::to_owned);
    }

    fn lists(&self) -> Vec<FlowsListArgs> {
        self.calls.lock().expect("lock").clone()
    }

    fn add(&self, row: FlowRow) {
        self.rows.lock().expect("lock").push(row);
    }
}

const fn envelope(value: Value) -> Envelope {
    Envelope {
        key: Cow::Borrowed("flows"),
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
        if call.command == "flows.show" {
            return Err(CommandError::usage("no-such-flow", "flows.list only"));
        }
        let args: FlowsListArgs = serde_json::from_value(call.args.clone()).expect("list args");
        self.calls.lock().expect("lock").push(args.clone());
        // As the engine refuses it (bn-35lx: the count once asked with
        // limit 0, so the real screen never showed it).
        if !(1..=1000).contains(&args.limit) {
            return Err(CommandError::usage(
                "invalid-arguments",
                "--limit must be 1 to 1000",
            ));
        }
        let refusal = self.refuse_count.lock().expect("lock").clone();
        if let (true, Some(reason)) = (args.count, refusal) {
            return Err(CommandError::usage("invalid-arguments", &reason));
        }
        let text = args.filter.join(" ");
        let hits: Vec<FlowRow> = self
            .rows
            .lock()
            .expect("lock")
            .iter()
            .rev()
            .filter(|r| matches(&text, r))
            .cloned()
            .collect();
        if args.count {
            let n = hits.len() as u64;
            let count = FlowCount {
                matched: n,
                at_most: n,
                complete: true,
            };
            return Ok(envelope(serde_json::to_value(count).expect("json")));
        }
        Ok(envelope(serde_json::to_value(hits).expect("json")))
    }
}

struct Rig {
    sim: Simulator<App>,
    feed: Feed,
    engine: Engine,
}

fn rig_with(file: Option<std::path::PathBuf>) -> Rig {
    let engine = Engine::default();
    for row in flows() {
        engine.add(row);
    }
    let (bridge, feed): (Bridge, Feed) = Bridge::new(100);
    // What the flow stream gives under `noise:none` (no file: hidden).
    let hiding = file
        .as_deref()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .is_none_or(|t| !t.contains("false"));
    feed.commit(
        flows()
            .into_iter()
            .filter(|r| !hiding || !r.noise.is_noise())
            .collect(),
    );
    let mut app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(SharedClient::new(engine.clone()));
    if let Some(file) = file {
        app = app.with_noise_file(file);
    }
    noise::set_poll_every(&app, Duration::ZERO);
    let mut sim = Simulator::new(app);
    sim.event(&Event::Dirty);
    sim.event(&Event::Tick);
    Rig { sim, feed, engine }
}

fn rig() -> Rig {
    rig_with(None)
}

fn ids(sim: &Simulator<App>) -> Vec<u64> {
    sim.model().bridge().rows().iter().map(|r| r.id).collect()
}

fn status_line(sim: &mut Simulator<App>, size: (u16, u16)) -> String {
    sim.screen(size.0, size.1).row(size.1 - 2)
}

#[test]
fn three_noise_and_two_real_flows_show_two_rows_and_three_hidden_and_the_key_shows_five() {
    let mut r = rig();
    assert_eq!(ids(&r.sim), [1, 4]);
    assert_eq!(r.sim.model().noise().hidden(), Some(3));
    for size in [SMALL, LARGE] {
        let line = status_line(&mut r.sim, size);
        assert!(line.contains("3 hidden (noise)"), "{line}");
        assert!(line.contains("n shows"), "the key is on the line: {line}");
    }
    assert_snapshot("noise_hidden_small", &r.sim.screen(SMALL.0, SMALL.1));
    assert_snapshot("noise_hidden_large", &r.sim.screen(LARGE.0, LARGE.1));

    r.sim.key(Key::char('n'));
    assert_eq!(ids(&r.sim), [1, 2, 3, 4, 5], "the key shows all five");
    assert!(!r.sim.model().noise().hiding());
    for size in [SMALL, LARGE] {
        let line = status_line(&mut r.sim, size);
        assert!(line.contains("noise shown"), "{line}");
        assert!(!line.contains("hidden"), "{line}");
    }
    assert_snapshot("noise_shown_small", &r.sim.screen(SMALL.0, SMALL.1));

    r.sim.key(Key::char('n'));
    assert_eq!(ids(&r.sim), [1, 4]);
    assert!(status_line(&mut r.sim, SMALL).contains("3 hidden (noise)"));
}

#[test]
fn the_table_is_asked_for_noise_none_beneath_the_users_filter() {
    let mut r = rig();
    r.sim.key(Key::char('n'));
    r.sim.key(Key::char('n'));
    let last = r.engine.lists().into_iter().rev().find(|a| !a.count);
    assert_eq!(last.expect("a list").filter, ["noise:none"]);

    r.sim.key(Key::char('f'));
    r.sim.type_text("host:app");
    r.sim.key(Key::new(KeyCode::Enter));
    let calls = r.engine.lists();
    let rows = calls.iter().rev().find(|a| !a.count).expect("a list");
    assert_eq!(rows.filter, ["noise:none (host:app)"]);
    assert_eq!(ids(&r.sim), [1, 4]);
    // The hidden count is of the flows this filter would have shown.
    let counts: Vec<_> = calls.iter().rev().filter(|a| a.count).collect();
    assert!(
        counts.iter().any(|a| a.filter == ["is:noise (host:app)"]),
        "{counts:?}"
    );
    assert_eq!(r.sim.model().noise().hidden(), Some(0));
    assert!(status_line(&mut r.sim, SMALL).contains("0 hidden (noise)"));
}

#[test]
fn a_filter_that_names_noise_turns_the_default_off_for_that_filter() {
    let mut r = rig();
    for text in ["noise:any", "is:noise", "-noise:none"] {
        r.sim.key(Key::char('f'));
        r.sim.type_text(text);
        r.sim.key(Key::new(KeyCode::Enter));
        let calls = r.engine.lists();
        let rows = calls.iter().rev().find(|a| !a.count).expect("a list");
        assert_eq!(rows.filter, [text], "no `noise:none` added to {text}");
        assert!(r.sim.model().noise().hiding(), "the choice is kept");
        let line = status_line(&mut r.sim, SMALL);
        assert!(line.contains("your filter decides"), "{line}");
        assert!(!line.contains("hidden (noise)"), "{line}");
        // Clear it: the default is back.
        r.sim.key(Key::char('f'));
        for _ in 0..text.len() {
            r.sim.key(Key::new(KeyCode::Backspace));
        }
        r.sim.key(Key::new(KeyCode::Enter));
        assert_eq!(ids(&r.sim), [1, 4], "after clearing {text}");
        assert!(status_line(&mut r.sim, SMALL).contains("3 hidden (noise)"));
    }
    // `noise:any` really shows the noise.
    r.sim.key(Key::char('f'));
    r.sim.type_text("noise:any");
    r.sim.key(Key::new(KeyCode::Enter));
    assert_eq!(ids(&r.sim), [2, 3, 5]);
}

#[test]
fn the_hidden_count_follows_flows_that_stream_in() {
    let mut r = rig();
    assert_eq!(r.sim.model().noise().hidden(), Some(3));
    // Two more noise flows are captured: they never reach the table, the
    // next count sees them.
    r.engine.add(row(6, "t.test", "telemetry"));
    r.engine.add(row(7, "cdn.test", "static"));
    r.sim.event(&Event::Tick);
    assert_eq!(r.sim.model().noise().hidden(), Some(5));
    // A real flow arrives through the stream: one more row, same count.
    let real = row(8, "app.test", "none");
    r.engine.add(real.clone());
    r.feed.commit(vec![real]);
    r.sim.event(&Event::Dirty);
    r.sim.event(&Event::Tick);
    assert_eq!(ids(&r.sim), [1, 4, 8]);
    assert_eq!(r.sim.model().noise().hidden(), Some(5));
    assert!(status_line(&mut r.sim, SMALL).contains("5 hidden (noise)"));
}

/// The filter line (the row above the status line's neighbours): the row
/// that starts with `filter:`.
fn filter_line(sim: &mut Simulator<App>, size: (u16, u16)) -> String {
    sim.screen(size.0, size.1).row(size.1 - 3)
}

#[test]
fn a_flow_that_streams_in_refreshes_the_count_on_the_next_tick_without_the_poll() {
    let mut r = rig();
    // The fallback poll is far off: only the arriving flow can cause a read.
    noise::set_poll_every(r.sim.model(), Duration::from_secs(3_600));
    r.sim.event(&Event::Tick);
    r.engine.add(row(6, "t.test", "telemetry"));
    let real = row(7, "app.test", "none");
    r.engine.add(real.clone());
    r.feed.commit(vec![real]);
    r.sim.event(&Event::Dirty);
    let before = r.engine.lists().iter().filter(|a| a.count).count();
    // Many dirty events, one tick: one count.
    for _ in 0..5 {
        r.sim.event(&Event::Dirty);
    }
    r.sim.event(&Event::Tick);
    let after = r.engine.lists().iter().filter(|a| a.count).count();
    assert_eq!(after, before + 1, "one read per tick, not one per flow");
    assert_eq!(r.sim.model().noise().hidden(), Some(4));
    assert!(status_line(&mut r.sim, SMALL).contains("4 hidden (noise)"));
    // Nothing changed: the next tick reads nothing.
    r.sim.event(&Event::Tick);
    assert_eq!(r.engine.lists().iter().filter(|a| a.count).count(), after);
}

#[test]
fn the_filter_line_never_says_hidden_and_the_noise_line_is_the_one_count() {
    let mut r = rig();
    for size in [SMALL, LARGE] {
        let line = filter_line(&mut r.sim, size);
        assert!(!line.contains("hidden"), "{line}");
        assert!(status_line(&mut r.sim, size).contains("3 hidden (noise)"));
    }
    // With a filter: how many match, nothing about hidden; the noise line
    // counts the noise this filter would have shown.
    r.sim.key(Key::char('f'));
    r.sim.type_text("host:app");
    r.sim.key(Key::new(KeyCode::Enter));
    r.sim.event(&Event::Dirty);
    r.sim.event(&Event::Tick);
    for size in [SMALL, LARGE] {
        let line = filter_line(&mut r.sim, size);
        assert!(line.contains("filter: host:app"), "{line}");
        assert!(line.contains("2 shown"), "{line}");
        assert!(!line.contains("hidden"), "{line}");
        assert!(status_line(&mut r.sim, size).contains("0 hidden (noise)"));
    }
    assert_snapshot("noise_with_filter_large", &r.sim.screen(LARGE.0, LARGE.1));
}

#[test]
fn the_noise_line_shows_in_the_flows_view_only() {
    let mut r = rig();
    assert!(status_line(&mut r.sim, SMALL).contains("3 hidden (noise)"));
    r.sim.key(Key::char('2'));
    assert_eq!(
        r.sim.model().shell().view(),
        teapot_tui::views::View::Scripts
    );
    for size in [SMALL, LARGE] {
        let line = status_line(&mut r.sim, size);
        assert!(!line.contains("noise"), "{line}");
        assert!(!line.contains("hidden"), "{line}");
    }
    r.sim.key(Key::char('1'));
    assert!(status_line(&mut r.sim, SMALL).contains("3 hidden (noise)"));
}

#[test]
fn a_count_the_engine_refuses_says_why_once_and_the_noise_line_says_unknown() {
    let mut r = rig();
    assert_eq!(r.sim.model().noise().hidden(), Some(3));
    r.engine.refuse_count(Some("--limit must be 1 to 1000"));
    r.sim.event(&Event::Tick);
    assert_eq!(r.sim.model().noise().hidden(), None, "no old number");
    assert_eq!(
        r.sim.model().noise().failure().as_deref(),
        Some("--limit must be 1 to 1000")
    );
    for size in [SMALL, LARGE] {
        let line = status_line(&mut r.sim, size);
        assert!(
            line.contains("noise count failed: --limit must be 1 to 1000"),
            "{line}"
        );
        assert!(line.contains("noise count unknown"), "{line}");
        assert!(!line.contains("3 hidden"), "{line}");
    }
    assert_eq!(
        r.sim.model().shell().status(),
        Some("noise count failed: --limit must be 1 to 1000")
    );
    // The same reason again does not set the status line again: something
    // else that wrote it stays.
    r.sim
        .model_mut()
        .set_status(teapot_tui::render_backend::Role::Muted, "something else");
    r.sim.event(&Event::Tick);
    r.sim.event(&Event::Tick);
    assert_eq!(r.sim.model().shell().status(), Some("something else"));
    // Another reason is said.
    r.engine.refuse_count(Some("engine busy"));
    r.sim.event(&Event::Tick);
    assert_eq!(
        r.sim.model().shell().status(),
        Some("noise count failed: engine busy")
    );
    // A count that works again shows its number.
    r.engine.refuse_count(None);
    r.sim.event(&Event::Tick);
    assert_eq!(r.sim.model().noise().hidden(), Some(3));
    assert!(status_line(&mut r.sim, SMALL).contains("3 hidden (noise)"));
}

#[test]
fn the_choice_is_kept_per_project() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join(noise::FILE_NAME);
    let mut r = rig_with(Some(file.clone()));
    assert!(r.sim.model().noise().hiding(), "hidden with no file");
    r.sim.key(Key::char('n'));
    assert!(file.exists(), "the choice was written");
    drop(r);

    // Another run of the TUI on the same project starts with noise shown.
    let mut again = rig_with(Some(file.clone()));
    assert!(!again.sim.model().noise().hiding());
    assert_eq!(ids(&again.sim), [1, 2, 3, 4, 5]);
    assert!(status_line(&mut again.sim, SMALL).contains("noise shown"));
    again.sim.key(Key::char('n'));
    drop(again);
    let back = rig_with(Some(file));
    assert!(back.sim.model().noise().hiding(), "and back to hidden");

    // A different project has its own file, so its own choice.
    let other = dir.path().join("other").join(noise::FILE_NAME);
    let fresh = rig_with(Some(other));
    assert!(fresh.sim.model().noise().hiding());
}

#[test]
fn a_file_that_cannot_be_written_is_a_toast_not_a_crash() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("missing").join(noise::FILE_NAME);
    let mut r = rig_with(Some(file));
    r.sim.key(Key::char('n'));
    assert!(!r.sim.model().noise().hiding(), "the toggle still works");
    let screen = r.sim.screen(LARGE.0, LARGE.1);
    assert!(
        screen.contains("noise choice not saved"),
        "{}",
        screen.text()
    );
}

#[test]
fn the_toggle_is_in_help_and_the_palette() {
    let mut r = rig();
    r.sim.key(Key::char('?'));
    let screen = r.sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("Hide or show noise"), "{}", screen.text());
}
