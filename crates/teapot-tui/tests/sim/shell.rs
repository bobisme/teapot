//! Shell snapshots at 160x48 and 80x24; footer keys follow focus; the stop
//! key's report; refusals as toasts; the health marker.
//!
//! Owner: bn-2kd.

use std::borrow::Cow;
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::registry::{CommandError, Envelope, Exit};
use teapot_tui::app::actions::{ACTIONS, HELP};
use teapot_tui::app::client::Call;
use teapot_tui::app::keymap::Keymap;
use teapot_tui::app::{App, Msg};
use teapot_tui::render_backend::{Event, Key, LogBuffer, Role, Simulator};
use teapot_tui::shell::header::Intercept;
use teapot_tui::shell::toasts::{ERROR_FOR, INFO_FOR};

use super::support::{FakeClient, LARGE, SMALL, app, app_with, assert_snapshot, large, small};

const fn envelope(key: &'static str, value: Value) -> Envelope {
    Envelope {
        key: Cow::Borrowed(key),
        value,
        advice: Vec::new(),
        exit: Exit::Success,
    }
}

/// A `proxy status` result of a running engine.
fn status(capture: &str) -> Envelope {
    envelope(
        "proxy",
        json!({
            "running": true,
            "project": "/work/shop",
            "engine": {"project": "/work/shop", "listener": "127.0.0.1:8080"},
            "health": {
                "capture": {"state": capture, "reason": "disk-full", "warning": null,
                    "writer": {"state": "running", "queued_records": 0, "queue_records_limit": 1000,
                        "queued_bytes": 0, "queue_bytes_limit": 1_000_000,
                        "oldest_uncommitted_ms": null}},
                "pending": {"index_backlog": null, "playpen_last_drops": null},
                "stop": {"latched": null, "audit_dropped": 0, "in_flight": 0,
                    "generation": 0, "history": []}
            }
        }),
    )
}

fn tick(sim: &mut Simulator<App>) {
    sim.event(&Event::Tick);
}

/// An app whose engine answers `proxy.status` with `reply`, after one tick.
fn with_status(client: &FakeClient, reply: Envelope) -> Simulator<App> {
    client.reply(Ok(reply));
    let mut sim = app_with(client);
    tick(&mut sim);
    sim
}

const fn ctrl_x() -> Key {
    Key::ctrl('x')
}

fn footer(screen: &teapot_tui::render_backend::Screen, height: u16) -> String {
    screen.row(height - 1)
}

// ---- snapshots -------------------------------------------------------------------

#[test]
fn the_shell_at_160x48() {
    let client = FakeClient::new();
    let mut sim = with_status(&client, status("capturing"));
    sim.model_mut().set_intercept(Some(Intercept {
        on: false,
        active_rules: 1,
        paused: 0,
    }));
    let screen = large(&mut sim);
    assert_snapshot("shell_160x48", &screen);
    assert!(screen.contains("proxy :8080") && screen.contains("shop"));
}

#[test]
fn the_shell_at_80x24() {
    let client = FakeClient::new();
    let mut sim = with_status(&client, status("capturing"));
    sim.model_mut().set_intercept(Some(Intercept {
        on: false,
        active_rules: 1,
        paused: 0,
    }));
    let screen = small(&mut sim);
    assert_snapshot("shell_80x24", &screen);
    // The stop key stays on screen at the small size.
    assert!(footer(&screen, SMALL.1).contains("Ctrl+x stop"));
}

#[test]
fn before_any_status_the_header_says_so_and_with_no_engine_it_says_offline() {
    let mut sim = app();
    assert!(small(&mut sim).contains("proxy ?"));
    tick(&mut sim);
    assert!(small(&mut sim).contains("proxy offline"));
}

#[test]
fn paused_flows_show_in_the_header_and_findings_stay_hidden() {
    let mut sim = app();
    assert!(!large(&mut sim).contains("findings"));
    sim.model_mut().set_intercept(Some(Intercept {
        on: true,
        active_rules: 1,
        paused: 3,
    }));
    assert!(large(&mut sim).contains("intercept on, 3 held"));
}

// ---- the footer follows the focus ---------------------------------------------------

#[test]
fn footer_keys_change_with_focus() {
    let mut sim = app();
    let flows = footer(&large(&mut sim), LARGE.1);
    assert!(flows.contains("r replay"), "{flows}");
    assert!(flows.contains("Ctrl+x stop"), "{flows}");

    sim.model_mut().set_context(HELP);
    let help = footer(&large(&mut sim), LARGE.1);
    assert!(
        !help.contains("r replay"),
        "a flows key is not shown over help: {help}"
    );
    assert!(help.contains("Ctrl+x stop"), "global keys stay: {help}");

    sim.model_mut().set_context("flows");
    assert!(footer(&large(&mut sim), LARGE.1).contains("r replay"));
}

/// bn-1zi2: one key per action in the footer: no `Ctrl+c quit` beside `q quit`,
/// no `h column` with `Left column`, in any view.
#[test]
fn the_footer_has_one_key_per_action() {
    let keymap = Keymap::defaults(ACTIONS);
    for context in [
        "flows", "scripts", "sitemap", "sessions", "findings", "leads", "jobs",
    ] {
        let keys = keymap.footer(&[context]);
        for (n, key) in keys.iter().enumerate() {
            assert!(
                !keys[..n]
                    .iter()
                    .any(|k| k.action == key.action && k.chord != key.chord),
                "{context}: {} appears twice: {keys:?}",
                key.action
            );
            assert_ne!(key.chord, "Ctrl+c", "{context}: an alias of q");
            assert!(
                !["Left", "Right"].contains(&key.chord.as_str()),
                "{context}: {} is an alias: {keys:?}",
                key.chord
            );
        }
    }
    let jobs: Vec<_> = keymap
        .footer(&["jobs"])
        .into_iter()
        .map(|k| format!("{} {}", k.chord, k.hint))
        .collect();
    assert!(jobs.contains(&"h/l column".to_owned()), "{jobs:?}");
}

/// bn-1zi2: a toast never covers the footer or the last row of the body (a
/// view's hint line).
#[test]
fn a_toast_stops_above_the_last_body_row_and_the_footer() {
    use teapot_tui::shell::toasts::Level;
    for (w, h) in [SMALL, LARGE] {
        let mut sim = app();
        for n in 0..4 {
            sim.model_mut().toast(
                Level::Error,
                &format!("toast-{n} says something long enough to wrap"),
            );
        }
        let screen = sim.screen(w, h);
        let text = screen.text();
        let lines: Vec<&str> = text.lines().collect();
        let areas =
            teapot_tui::shell::Areas::of(teapot_tui::render_backend::Rect::new(0, 0, w, h), false);
        let last_body = usize::from(areas.body.bottom() - 1);
        assert!(lines.iter().any(|l| l.contains("toast-")), "{text}");
        for (row, line) in lines.iter().enumerate() {
            if row >= last_body {
                assert!(!line.contains("toast-"), "{w}x{h} row {row}: {text}");
            }
        }
        assert!(lines[usize::from(h) - 1].contains("q quit"), "{text}");
    }
}

#[test]
fn a_rebound_key_shows_in_the_footer() {
    let keymap = Keymap::with_user(ACTIONS, "[flows]\nr = \"stop\"\n").expect("valid");
    let mut sim = Simulator::new(App::new(LogBuffer::default()).with_keymap(keymap));
    let footer = footer(&large(&mut sim), LARGE.1);
    assert!(footer.contains("r stop"), "{footer}");
    assert!(!footer.contains("r replay"), "{footer}");
}

// ---- the stop key ---------------------------------------------------------------------

#[test]
fn the_stop_key_sends_stop_and_reports_what_was_cancelled() {
    let client = FakeClient::new();
    client.reply(Ok(envelope(
        "stop",
        json!({"running": true, "reason": "operator", "generation": 1, "latched": null,
            "cancelled": [{"id": 3, "kind": "replay", "label": "replay of flow 412",
                "job": null, "sent_before_stop": 0}]}),
    )));
    let mut sim = app_with(&client);
    sim.key(ctrl_x());
    assert_eq!(client.calls(), [Call::new("stop", json!({}))]);
    let screen = large(&mut sim);
    assert!(screen.contains("stopped 1: replay of flow 412"));
    assert!(
        screen.contains("stopped: 1 cancelled"),
        "the header shows it"
    );
}

#[test]
fn a_stop_with_nothing_running_says_so() {
    let client = FakeClient::new();
    client.reply(Ok(envelope(
        "stop",
        json!({"running": true, "reason": "operator", "generation": 1, "cancelled": [],
            "latched": null}),
    )));
    let mut sim = app_with(&client);
    sim.key(ctrl_x());
    let screen = large(&mut sim);
    assert!(screen.contains("stop: nothing was running"));
    assert!(
        !screen.contains("stopped: "),
        "no header stop marker: {}",
        screen.text()
    );
}

#[test]
fn a_latched_pass_stop_shows_in_the_header_with_the_command_that_lifts_it() {
    let client = FakeClient::new();
    let mut reply = status("capturing");
    reply.value["health"]["stop"]["latched"] = json!({"reason": "pass-revoked", "fix": "teapot resume", "message": "m",
            "at": "", "resumable": true});
    let mut sim = with_status(&client, reply);
    let screen = large(&mut sim);
    assert!(screen.contains("STOPPED pass-revoked - teapot resume"));
}

// ---- refusals and toasts ------------------------------------------------------------------

#[test]
fn a_refusal_is_a_toast_carrying_the_fixing_command_and_it_expires() {
    let client = FakeClient::new();
    client.reply(Err(CommandError::refused(
        "out-of-scope",
        "api.example.com is not in scope",
    )
    .with_fix("teapot scope add api.example.com")));
    let mut sim = app_with(&client);
    sim.key(Key::char('r'));
    let screen = large(&mut sim);
    assert!(screen.contains("api.example.com is not in scope"));
    assert!(screen.contains("run: teapot scope add api.example.com"));
    let (x, y) = screen.find("not in scope").expect("shown");
    let style = screen.style_at(x, y).expect("cell");
    assert_eq!(
        style.fg,
        Role::Error.style().fg,
        "refusals use the error look"
    );

    let shown = |sim: &mut Simulator<App>| {
        let screen = large(sim);
        (0..LARGE.1)
            .filter(|y| screen.row(*y).contains("not in scope"))
            .count()
    };
    // The status line keeps the text; the toast is the second place.
    sim.model_mut().age_shell(INFO_FOR);
    assert_eq!(shown(&mut sim), 2, "errors outlast info toasts");
    sim.model_mut().age_shell(ERROR_FOR);
    assert_eq!(shown(&mut sim), 1, "the toast went, the status line stays");
}

#[test]
fn text_from_the_wire_is_escaped_in_a_toast() {
    let client = FakeClient::new();
    client.reply(Err(CommandError::refused("x", "bad \x1b[31m host\r\n\x07")));
    let mut sim = app_with(&client);
    sim.key(Key::char('r'));
    let screen = large(&mut sim);
    assert!(
        screen.contains("bad \\u{1b}[31m host\\u{d}\\u{a}\\u{7}"),
        "{}",
        screen.text()
    );
}

#[test]
fn a_keymap_file_that_was_not_used_is_a_toast_at_start() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("keymap.toml");
    std::fs::write(&path, "[flows]\nr = \"no.such.action\"\n").expect("write");
    let keymap = Keymap::load(ACTIONS, &path);
    let mut sim = Simulator::new(App::new(LogBuffer::default()).with_keymap(keymap));
    let screen = large(&mut sim);
    assert!(screen.contains("no.such.action"), "{}", screen.text());
}

#[test]
fn a_status_poll_is_not_the_users_command() {
    let client = FakeClient::new();
    let mut sim = with_status(&client, status("capturing"));
    // The first tick also reads the intercept queue (bn-317); only the
    // status polls are counted here.
    let polls = |client: &FakeClient| {
        client
            .calls()
            .into_iter()
            .filter(|c| c.command == "proxy.status")
            .collect::<Vec<_>>()
    };
    assert_eq!(polls(&client), [Call::new("proxy.status", json!({}))]);
    assert!(sim.model_mut().take_command().is_none());
    // Not again until the interval has passed.
    tick(&mut sim);
    assert_eq!(polls(&client).len(), 1);
    sim.model_mut().age_shell(Duration::from_secs(3));
    tick(&mut sim);
    assert_eq!(polls(&client).len(), 2);
}

// ---- health -------------------------------------------------------------------------------

#[test]
fn an_unhealthy_counter_shows_the_marker_and_a_healthy_one_does_not() {
    let client = FakeClient::new();
    let mut sim = with_status(&client, status("capturing"));
    assert!(!large(&mut sim).row(0).contains('!'));

    let client = FakeClient::new();
    let mut sim = with_status(&client, status("capture-failed"));
    let row = large(&mut sim).row(0);
    assert!(row.contains("! capture"), "{row}");
    let marker = small(&mut sim).row(0);
    assert!(
        marker.contains("! capture"),
        "the marker survives 80 columns: {marker}"
    );

    // A later healthy status clears it.
    client.reply(Ok(status("capturing")));
    sim.model_mut().age_shell(Duration::from_secs(3));
    tick(&mut sim);
    assert!(!large(&mut sim).row(0).contains('!'));
}

#[test]
fn the_view_and_tabs_are_there_and_a_click_on_the_tab_keeps_the_footer() {
    let mut sim = app();
    let screen = large(&mut sim);
    let (x, y) = screen.find("Flows").expect("tab");
    assert_eq!(y, 1, "the tabs bar sits under the header");
    sim.click(x, y);
    assert!(footer(&large(&mut sim), LARGE.1).contains("r replay"));
}

#[test]
fn the_tab_bar_reads_in_the_order_of_the_view_keys() {
    // bn-shc9: the bar was Flows, Sitemap, Sessions, Scripts while the keys
    // were 1 Flows, 2 Scripts, 3 Sitemap, 4 Sessions.
    let mut sim =
        Simulator::new(App::new(LogBuffer::default()).with_keymap(Keymap::defaults(ACTIONS)));
    // Every view that has a tab, in `ALL`'s order (the M5 views add theirs).
    let bar = format!(
        " {}",
        teapot_tui::views::View::ALL
            .iter()
            .map(|v| v.title())
            .collect::<Vec<_>>()
            .join(" │ ")
    );
    for (screen, w) in [(small(&mut sim), SMALL.0), (large(&mut sim), LARGE.0)] {
        assert_eq!(screen.row(1).trim_end(), bar, "at {w} columns");
    }
    assert!(
        bar.starts_with(" Flows │ Scripts │ Sitemap │ Sessions"),
        "{bar}"
    );
    for (i, view) in teapot_tui::views::View::ALL.iter().enumerate() {
        let key = char::from_digit(u32::try_from(i + 1).expect("few views"), 10).expect("a digit");
        sim.key(Key::char(key));
        assert_eq!(sim.model().shell().view(), *view, "key {key}");
        // The selected tab is the one in the key's place.
        let screen = large(&mut sim);
        let (x, _) = screen.find(view.title()).expect("its tab");
        sim.key(Key::char('1'));
        sim.click(x, 1);
        assert_eq!(sim.model().shell().view(), *view, "a click on tab {key}");
    }
}

#[test]
fn msg_is_still_the_apps_message() {
    // The shell adds no message type: ticks and replies are the existing ones.
    let msg = Msg::from(Event::Tick);
    assert_eq!(msg, Msg::Event(Event::Tick));
}
