//! Simulator tests of the session in the header and request editor and the
//! running jobs count. Owner: bn-31vi (M4, notes/m4-layout.md).
//!
//! A stand-in engine answers by command name (`proxy.status`,
//! `sessions.list`, `jobs.list`, `flows.show`, `flows.replay`) and records
//! every call. Covered: the header with no session, an active one, a paused
//! one (warning role) and two running jobs, at both sizes (snapshots); the
//! read of the sessions asked for once per period of tick time; `jobs: N`
//! opening `jobs list` by click and by key; the drop order of a short
//! header; hostile names escaped; the editor's selector sending
//! `--session` for each choice and showing the result's session.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::registry::{CommandError, Envelope, ItemSink};
use teapot_tui::app::App;
use teapot_tui::app::actions::ACTIONS;
use teapot_tui::app::client::{Call, CommandClient, SharedClient};
use teapot_tui::bridge::{Bridge, Feed};
use teapot_tui::overlays::request_editor;
use teapot_tui::render_backend::{Event, Key, LogBuffer, Role, Screen, Simulator};

use super::support::{LARGE, SMALL, assert_snapshot, done};

// ---- a stand-in engine -----------------------------------------------------------

#[derive(Debug, Default)]
struct Engine {
    calls: Vec<Call>,
    sessions: Vec<Value>,
    jobs: u64,
    recording: Option<Value>,
    replies: Vec<Value>,
}

#[derive(Debug, Clone, Default)]
struct Fake(Arc<Mutex<Engine>>);

impl Fake {
    fn with(&self, f: impl FnOnce(&mut Engine)) {
        f(&mut self.0.lock().expect("lock"));
    }

    fn calls(&self, command: &str) -> Vec<Call> {
        self.0
            .lock()
            .expect("lock")
            .calls
            .iter()
            .filter(|c| c.command == command)
            .cloned()
            .collect()
    }

    fn set_sessions(&self, rows: Vec<Value>) {
        self.with(|e| e.sessions = rows);
    }

    fn set_jobs(&self, n: u64) {
        self.with(|e| e.jobs = n);
    }

    fn handle(&self) -> SharedClient {
        SharedClient::new(self.clone())
    }
}

fn row(name: &str, default: bool, paused: bool) -> Value {
    json!({"name": name, "default": default, "state": if paused { "paused" } else { "active" },
        "cookies": 0, "sends": "cookies-only", "origins": [], "headers": 0, "secrets": 0,
        "login": null, "rule": null, "last_used": null})
}

const HEAD: &str = "POST /v1/orders HTTP/1.1\nHost: shop.example.test\nContent-Length: 2";

fn body_info() -> Value {
    json!({"kind": "json", "content_type": "application/json", "captured": 2, "observed": 2,
        "shown": 2, "capture": "complete", "decoding": "as-stored", "whole": true,
        "binary": false, "omitted": null, "rest": null})
}

impl CommandClient for Fake {
    fn invoke(
        &mut self,
        call: &Call,
        _items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        let mut e = self.0.lock().expect("lock");
        e.calls.push(call.clone());
        let value = match call.command.as_str() {
            "proxy.status" => json!({
                "running": true, "project": "/work/shop",
                "engine": {"project": "/work/shop", "listener": "127.0.0.1:8080"},
                "health": {"pending": {"active_jobs": e.jobs, "index_backlog": null,
                    "playpen_last_drops": null}, "macro_recording": e.recording}
            }),
            "sessions.list" => Value::Array(e.sessions.clone()),
            "flows.show" => json!({
                "id": 1, "state": "complete", "origin": "proxy", "provenance": "relayed",
                "method": "POST", "url": "http://shop.example.test/v1/orders", "status": 200,
                "reason": "OK", "refused": null, "started_at": "2026-11-20T10:00:00Z",
                "time_ms": 8, "error": null, "tags": [], "websocket_messages": null,
                "request_head": HEAD, "request_body": "{}", "request_body_info": body_info(),
                "response_head": "HTTP/1.1 200 OK\nContent-Length: 2", "response_body": "{}",
                "response_representation": "physical_upstream",
                "response_body_info": body_info(),
            }),
            "flows.replay" => {
                if e.replies.is_empty() {
                    json!({})
                } else {
                    e.replies.remove(0)
                }
            }
            _ => json!({}),
        };
        Ok(Envelope { value, ..done() })
    }
}

fn flow_row() -> teapot_api::commands::flows::FlowRow {
    serde_json::from_value(json!({
        "id": 1, "state": "complete", "started_at": "2026-11-20T10:00:00Z",
        "websocket": false, "method": "POST", "scheme": "http", "host": "shop.example.test",
        "port": 80, "path": "/v1/orders", "status": 200, "size": "2b",
        "length": 2, "type": "json", "time": "8ms", "time_ms": 8,
    }))
    .expect("a flow row")
}

/// The app on `fake` with flow 1 selected.
fn app(fake: &Fake) -> (Simulator<App>, Feed) {
    let (bridge, feed) = Bridge::new(100);
    let app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(fake.handle());
    let mut sim = Simulator::new(app);
    feed.commit(vec![flow_row()]);
    sim.event(&Event::Dirty);
    (sim, feed)
}

fn tick(sim: &mut Simulator<App>) {
    sim.event(&Event::Tick);
}

/// A tick on which the status is due and the sessions are read.
fn first_tick(sim: &mut Simulator<App>) {
    tick(sim);
}

/// The next tick reads again: both timers are past due.
fn next_tick(sim: &mut Simulator<App>) {
    sim.model().sessions_read().set_poll_every(Duration::ZERO);
    sim.model_mut().age_shell(Duration::from_secs(3));
    tick(sim);
}

fn header(screen: &Screen) -> String {
    screen.row(0)
}

const fn role_fg(role: Role) -> Option<teapot_tui::render_backend::Color> {
    role.style().fg
}

fn fg_at(screen: &Screen, needle: &str) -> Option<teapot_tui::render_backend::Color> {
    let (x, y) = screen.find(needle).expect("text on the screen");
    screen.style_at(x, y).expect("a cell").fg
}

// ---- the header ------------------------------------------------------------------

#[test]
fn no_session_says_none_and_no_jobs_say_nothing() {
    let fake = Fake::default();
    let (mut sim, _feed) = app(&fake);
    first_tick(&mut sim);
    let small = sim.screen(SMALL.0, SMALL.1);
    assert!(header(&small).contains("session: none"), "{}", small.text());
    assert!(!header(&small).contains("jobs"), "{}", small.text());
    assert_snapshot("header_session_none_80x24", &small);
    assert_snapshot("header_session_none_160x48", &sim.screen(LARGE.0, LARGE.1));
}

#[test]
fn an_active_default_session_is_named_in_the_plain_role() {
    let fake = Fake::default();
    fake.set_sessions(vec![row("bob", false, false), row("alice", true, false)]);
    let (mut sim, _feed) = app(&fake);
    first_tick(&mut sim);
    let small = sim.screen(SMALL.0, SMALL.1);
    assert!(
        header(&small).contains("session: alice"),
        "{}",
        small.text()
    );
    assert!(!header(&small).contains("paused"), "{}", small.text());
    // The plain role is the project name's: not the warning colour.
    assert_eq!(fg_at(&small, "session: alice"), fg_at(&small, "shop"));
    assert_ne!(fg_at(&small, "session: alice"), role_fg(Role::Warning));
    assert_snapshot("header_session_alice_80x24", &small);
    assert_snapshot("header_session_alice_160x48", &sim.screen(LARGE.0, LARGE.1));
}

#[test]
fn a_paused_default_session_says_so_in_the_warning_role() {
    let fake = Fake::default();
    fake.set_sessions(vec![row("alice", true, true)]);
    let (mut sim, _feed) = app(&fake);
    first_tick(&mut sim);
    let small = sim.screen(SMALL.0, SMALL.1);
    assert!(
        header(&small).contains("session: alice (paused)"),
        "{}",
        small.text()
    );
    assert_eq!(
        fg_at(&small, "session: alice (paused)"),
        role_fg(Role::Warning)
    );
    assert_ne!(
        fg_at(&small, "session: alice (paused)"),
        fg_at(&small, "shop")
    );
    assert_snapshot("header_session_paused_80x24", &small);
    assert_snapshot(
        "header_session_paused_160x48",
        &sim.screen(LARGE.0, LARGE.1),
    );
    // The default changes: the next read shows it.
    fake.set_sessions(vec![row("alice", false, true), row("bob", true, false)]);
    next_tick(&mut sim);
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(
        header(&screen).contains("session: bob"),
        "{}",
        screen.text()
    );
}

#[test]
fn two_running_jobs_show_as_jobs_2_and_leave_when_they_end() {
    let fake = Fake::default();
    fake.set_sessions(vec![row("alice", true, false)]);
    fake.set_jobs(2);
    let (mut sim, _feed) = app(&fake);
    first_tick(&mut sim);
    let small = sim.screen(SMALL.0, SMALL.1);
    assert!(header(&small).contains("jobs: 2"), "{}", small.text());
    assert_snapshot("header_jobs_80x24", &small);
    assert_snapshot("header_jobs_160x48", &sim.screen(LARGE.0, LARGE.1));
    fake.set_jobs(0);
    next_tick(&mut sim);
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(!header(&screen).contains("jobs"), "{}", screen.text());
}

#[test]
fn a_recording_shows_as_rec_name_in_the_warning_role_until_it_ends() {
    let fake = Fake::default();
    // The engine's `RecordingStatus`: name, started_at, after_flow, session.
    fake.with(|e| {
        e.recording = Some(
            json!({"name": "checkout", "started_at": "2026-11-21T10:00:00Z",
            "after_flow": 7, "session": null}),
        );
    });
    let (mut sim, _feed) = app(&fake);
    first_tick(&mut sim);
    let small = sim.screen(SMALL.0, SMALL.1);
    assert!(header(&small).contains("rec: checkout"), "{}", small.text());
    assert_eq!(fg_at(&small, "rec: checkout"), role_fg(Role::Warning));
    assert_ne!(fg_at(&small, "rec: checkout"), fg_at(&small, "shop"));
    assert_snapshot("header_rec_80x24", &small);
    assert_snapshot("header_rec_160x48", &sim.screen(LARGE.0, LARGE.1));
    // No new poll: the status the shell already asks for carried it.
    assert_eq!(fake.calls("proxy.status").len(), 1);
    // It ends: the item goes at the next poll.
    fake.with(|e| e.recording = None);
    next_tick(&mut sim);
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(!header(&screen).contains("rec:"), "{}", screen.text());
}

#[test]
fn a_hostile_recording_name_is_escaped() {
    let fake = Fake::default();
    fake.with(|e| e.recording = Some(json!({"name": "a\u{1b}[31mb\u{202e}c"})));
    let (mut sim, _feed) = app(&fake);
    first_tick(&mut sim);
    let text = sim.screen(SMALL.0, SMALL.1).text();
    assert!(
        !text.contains('\u{1b}') && !text.contains('\u{202e}'),
        "{text}"
    );
    assert!(text.contains("rec: "), "{text}");
}

#[test]
fn the_header_reads_the_sessions_once_per_period_and_never_asks_for_the_jobs() {
    let fake = Fake::default();
    fake.set_jobs(1);
    let (mut sim, _feed) = app(&fake);
    for _ in 0..40 {
        tick(&mut sim);
    }
    assert_eq!(
        fake.calls("sessions.list").len(),
        1,
        "one read, then none until the period is over"
    );
    assert!(
        fake.calls("proxy.status").len() <= 2,
        "the status poll is the shell's own timer"
    );
    // The jobs count came with the status: no other command asked for it.
    assert_eq!(fake.calls("jobs.list").len(), 0);
    assert!(header(&sim.screen(SMALL.0, SMALL.1)).contains("jobs: 1"));
    // With the period over, one more read.
    sim.model()
        .sessions_read()
        .set_poll_every(Duration::from_secs(2));
    sim.model_mut().age_shell(Duration::from_secs(3));
    for _ in 0..10 {
        tick(&mut sim);
    }
    assert!(fake.calls("sessions.list").len() <= 2);
}

#[test]
fn a_click_on_jobs_and_the_key_show_the_jobs_view() {
    // bn-20dy: the count opens the Jobs view, no longer the result overlay.
    let fake = Fake::default();
    fake.set_jobs(2);
    let (mut sim, _feed) = app(&fake);
    first_tick(&mut sim);
    let screen = sim.screen(SMALL.0, SMALL.1);
    let (x, y) = screen.find("jobs: 2").expect("the jobs item");
    assert_eq!(y, 0);
    // The hit target is the item's own cells, not its neighbours.
    sim.click(x, y);
    assert_eq!(sim.model().shell().view(), teapot_tui::views::View::Jobs);
    assert_eq!(sim.model().overlays().top(), None, "no result overlay");
    let calls = fake.calls("jobs.list");
    assert_eq!(calls.len(), 1);
    assert!(
        calls[0].args["state"].is_null(),
        "every job, not only the running"
    );
    sim.key(Key::char('1'));
    assert_eq!(sim.model().shell().view(), teapot_tui::views::View::Flows);
    sim.click(x + 6, y);
    assert_eq!(
        sim.model().shell().view(),
        teapot_tui::views::View::Jobs,
        "the last cell hits too"
    );
    sim.key(Key::char('1'));
    // A click beside it opens nothing.
    sim.click(x.saturating_sub(3), y);
    assert_eq!(sim.model().shell().view(), teapot_tui::views::View::Flows);
    // The key.
    sim.key(Key::char('B'));
    assert_eq!(sim.model().shell().view(), teapot_tui::views::View::Jobs);
    assert_eq!(sim.model().overlays().top(), None);
}

#[test]
fn the_jobs_key_is_bound_once_and_collides_with_no_other_global_or_view_key() {
    let owners: Vec<&str> = ACTIONS
        .iter()
        .filter(|a| a.keys.iter().any(|(_, chord)| *chord == "B"))
        .map(|a| a.id)
        .collect();
    assert_eq!(owners, ["jobs.open"], "`B` belongs to the jobs item alone");
    let contexts: Vec<&str> = ACTIONS
        .iter()
        .filter(|a| a.id == "jobs.open")
        .flat_map(|a| a.keys.iter().map(|(c, _)| *c))
        .collect();
    assert_eq!(contexts, [""]);
}

#[test]
fn a_session_name_with_control_characters_never_reaches_the_screen_raw() {
    let fake = Fake::default();
    fake.set_sessions(vec![row("a\u{1b}[31mred\u{202e}x", true, false)]);
    let (mut sim, _feed) = app(&fake);
    first_tick(&mut sim);
    for (w, h) in [SMALL, LARGE] {
        let text = sim.screen(w, h).text();
        assert!(!text.contains('\u{1b}'), "{text}");
        assert!(!text.contains('\u{202e}'), "{text}");
        assert!(text.contains("session: "), "{text}");
    }
}

#[test]
fn a_header_without_room_drops_by_the_one_order() {
    // The order itself is unit-tested in `shell::header`; here the whole
    // screen at a narrow width still shows the proxy and, with a paused
    // session, keeps that before a plain jobs count.
    let fake = Fake::default();
    fake.set_sessions(vec![row("alice", true, true)]);
    fake.set_jobs(3);
    let (mut sim, _feed) = app(&fake);
    first_tick(&mut sim);
    let narrow = sim.screen(55, 24);
    let line = header(&narrow);
    assert!(line.contains("proxy :8080"), "{line}");
    assert!(line.contains("(paused)"), "{line}");
    assert!(!line.contains("jobs"), "plain items go first: {line}");
}

// ---- the request editor -----------------------------------------------------------

fn replied(name: Option<&str>, source: &str, withheld: Option<&[&str]>) -> Value {
    json!({
        "id": 2, "parent": 1, "status": 200, "length": 2, "time_ms": 9, "diff": null,
        "dry_run": false, "destination": "http://shop.example.test:80", "notes": [],
        "flows": [], "ended_by": null, "plan": null, "text": "",
        "session": {"name": name, "source": source},
        "withheld": withheld.map(|n| json!({"names": n, "reason": "session-origin"})),
    })
}

fn open_editor(sim: &mut Simulator<App>) {
    sim.key(Key::char('e'));
    assert_eq!(sim.model().overlays().top(), Some("editor"));
}

#[test]
fn the_selector_sends_the_chosen_session_for_each_choice() {
    let fake = Fake::default();
    fake.set_sessions(vec![row("alice", true, false), row("bob", false, true)]);
    let (mut sim, _feed) = app(&fake);
    first_tick(&mut sim);
    open_editor(&mut sim);
    let steps: [(&str, Option<&str>); 5] = [
        ("default (alice)", None),
        ("alice", Some("alice")),
        ("bob", Some("bob")),
        ("anon", Some("anon")),
        ("none", Some("none")),
    ];
    for (i, (label, arg)) in steps.iter().enumerate() {
        assert_eq!(
            request_editor::open_session_label().as_deref(),
            Some(*label)
        );
        let screen = sim.screen(SMALL.0, SMALL.1);
        assert!(
            screen.contains(&format!("session: {label}")),
            "{}",
            screen.text()
        );
        sim.key(Key::ctrl('s'));
        let sends = fake.calls("flows.replay");
        assert_eq!(sends.len(), i + 1);
        let sent = &sends[i];
        match arg {
            None => assert!(
                sent.args.get("session").is_none(),
                "the default sends no --session: {}",
                sent.args
            ),
            Some(want) => assert_eq!(sent.args["session"], *want),
        }
        sim.key(Key::ctrl('t'));
    }
    // It wraps to the default.
    assert_eq!(
        request_editor::open_session_label().as_deref(),
        Some("default (alice)")
    );
}

#[test]
fn the_editor_names_a_paused_default_and_no_default() {
    let fake = Fake::default();
    fake.set_sessions(vec![row("alice", true, true)]);
    let (mut sim, _feed) = app(&fake);
    first_tick(&mut sim);
    open_editor(&mut sim);
    assert_eq!(
        request_editor::open_session_label().as_deref(),
        Some("default (alice, paused)")
    );
    sim.key(Key::new(teapot_tui::render_backend::KeyCode::Esc));

    let fake = Fake::default();
    let (mut sim, _feed) = app(&fake);
    first_tick(&mut sim);
    open_editor(&mut sim);
    assert_eq!(
        request_editor::open_session_label().as_deref(),
        Some("default (no session)")
    );
}

#[test]
fn the_result_names_the_session_its_source_and_what_was_withheld() {
    let fake = Fake::default();
    fake.set_sessions(vec![row("alice", true, false)]);
    fake.with(|e| {
        e.replies = vec![
            replied(
                Some("alice"),
                "default",
                Some(&["Authorization", "X-Api-Key"]),
            ),
            replied(Some("anon"), "flag", None),
        ];
    });
    let (mut sim, _feed) = app(&fake);
    first_tick(&mut sim);
    open_editor(&mut sim);
    sim.key(Key::ctrl('s'));
    let screen = sim.screen(LARGE.0, LARGE.1);
    let text = screen.text();
    assert!(text.contains("session: alice (project default)"), "{text}");
    assert!(
        text.contains("kept off (session-origin): Authorization, X-Api-Key"),
        "{text}"
    );
    assert_eq!(
        fg_at(&screen, "kept off (session-origin)"),
        role_fg(Role::Warning)
    );
    assert_snapshot("header_session_editor_result_160x48", &screen);
    // anon, chosen by the flag.
    sim.key(Key::ctrl('t'));
    sim.key(Key::ctrl('t'));
    assert_eq!(
        request_editor::open_session_label().as_deref(),
        Some("anon")
    );
    sim.key(Key::ctrl('s'));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        text.contains("session: anon (chosen with Ctrl+t)"),
        "{text}"
    );
    assert!(!text.contains("source:"), "{text}");
    assert!(!text.contains("kept off"), "{text}");
}

/// bn-pr9j (credential leakage): an engine that sent a credential in a
/// session row or in a replay result (the real `sessions.list` and
/// `flows.replay` never do; the rows here carry the marker in every
/// field a value could come in) never gets it onto a frame: the header, the
/// selector and the result show only the fields they are built from. This is
/// the render half; what the engine's own commands print is searched in
/// `crates/teapot/tests/cli/leakage_m4.rs`.
#[test]
fn a_credential_in_a_session_row_or_a_result_never_reaches_a_frame() {
    const MARKS: [&str; 4] = [
        "LKm4cookie-5e6f1a2b3c4d7e8f",
        "LKm4bearer-9a8b7c6d5e4f3a2b",
        "LKm4csrf-1d2c3b4a5f6e7d8c",
        "LKm4pw&7f3a/9c2e1b5d",
    ];
    let mut leaky = row("alice", true, false);
    // The known fields keep their types; the values come in extra fields.
    leaky["cookie_values"] = json!([MARKS[0]]);
    leaky["header_values"] = json!({"Authorization": format!("Bearer {}", MARKS[1])});
    leaky["secret_values"] = json!({"password": MARKS[3]});
    leaky["csrf"] = json!(MARKS[2]);
    let mut reply = replied(Some("alice"), "default", Some(&["Authorization"]));
    reply["session"]["cookie"] = json!(MARKS[0]);
    reply["session"]["headers"] = json!({"Authorization": format!("Bearer {}", MARKS[1])});
    reply["withheld"]["values"] = json!([MARKS[1], MARKS[2]]);
    let fake = Fake::default();
    fake.set_sessions(vec![leaky, row("bob", false, true)]);
    fake.with(|e| e.replies = vec![reply]);
    let (mut sim, _feed) = app(&fake);
    first_tick(&mut sim);
    let mut frames = Vec::new();
    for (w, h) in [SMALL, LARGE] {
        frames.push(sim.screen(w, h).text());
    }
    open_editor(&mut sim);
    sim.key(Key::ctrl('s'));
    for (w, h) in [SMALL, LARGE] {
        frames.push(sim.screen(w, h).text());
    }
    // Not vacuous: the frames show the session this row names.
    assert!(
        frames.iter().all(|f| f.contains("alice")),
        "a frame does not name the session: {frames:?}"
    );
    for frame in &frames {
        for mark in MARKS {
            assert!(!frame.contains(mark), "{mark} on a frame:\n{frame}");
        }
        let squashed: String = frame
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .collect::<String>()
            .to_ascii_lowercase();
        for mark in MARKS {
            let core: String = mark
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .collect::<String>()
                .to_ascii_lowercase();
            assert!(
                !squashed.contains(&core),
                "{mark} on a frame, split:\n{frame}"
            );
        }
    }
}

#[test]
fn a_hostile_session_name_is_escaped_in_the_selector() {
    let fake = Fake::default();
    fake.set_sessions(vec![row("x\u{1b}]0;pwn\u{7}y", true, false)]);
    let (mut sim, _feed) = app(&fake);
    first_tick(&mut sim);
    open_editor(&mut sim);
    sim.key(Key::ctrl('t'));
    for (w, h) in [SMALL, LARGE] {
        let text = sim.screen(w, h).text();
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{7}'),
            "{text}"
        );
    }
}
