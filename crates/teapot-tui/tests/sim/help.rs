//! Help snapshots (Flows view; the editors' snapshots belong to bn-14o and
//! bn-317) and the masked log view.
//!
//! Owner: bn-pcp.

use teapot_api::commands::ALL;
use teapot_tui::app::actions::{FLOWS, PENDING_COMMANDS};
use teapot_tui::app::keymap::Keymap;
use teapot_tui::app::{App, actions::ACTIONS};
use teapot_tui::overlays::help::{CLI_LINES, Help, TERMINAL_NOTE};
use teapot_tui::render_backend::{Key, KeyCode, Level, LogBuffer, Simulator, log_sink};

use super::support::{app, assert_snapshot, large, small};

fn press(sim: &mut Simulator<App>, c: char) {
    sim.key(Key::char(c));
}

#[test]
fn question_mark_opens_help_for_flows_and_escape_closes_it() {
    let mut sim = app();
    press(&mut sim, '?');
    assert_eq!(sim.model().overlays().top(), Some("help"));
    // bn-3gx: the flow table's keys fill the first page at 80x24; the CLI
    // lines follow them (bn-1ti: since its keys, past the first page at
    // 160x48 too, so End shows them).
    let screen = large(&mut sim);
    assert!(screen.contains("Keys"));
    assert!(screen.contains("Replay the selected flow"));
    sim.key(Key::new(KeyCode::End));
    let end = large(&mut sim);
    assert!(end.contains("teapot flows list"), "{}", end.text());
    sim.key(Key::new(KeyCode::Esc));
    assert!(sim.model().overlays().is_empty());
    // `?` again closes it too.
    press(&mut sim, '?');
    press(&mut sim, '?');
    assert!(sim.model().overlays().is_empty());
}

#[test]
fn help_snapshot_flows_small() {
    let mut sim = app();
    press(&mut sim, '?');
    assert_snapshot("help_flows_80x24", &small(&mut sim));
}

#[test]
fn help_snapshot_flows_large() {
    let mut sim = app();
    press(&mut sim, '?');
    assert_snapshot("help_flows_160x48", &large(&mut sim));
}

#[test]
fn help_lists_only_labelled_bindings_and_says_why_tearing_is_expected() {
    let keymap = Keymap::defaults(ACTIONS);
    let help = Help::from_keymap(&keymap, &[FLOWS]);
    let text = format!("{:?}", help.rows());
    assert!(text.contains("Replay the selected flow"), "{text}");
    assert!(text.contains("Under tmux, screen, zellij"), "{text}");
    assert!(TERMINAL_NOTE.contains("synchronized output is off"));
    // Every key row has a label.
    for row in help.rows() {
        if let teapot_tui::render_backend::help::HelpRow::Key { help, .. } = row {
            assert_ne!(help, "");
        }
    }
}

#[test]
fn the_page_follows_the_context_it_is_given() {
    let keymap = Keymap::defaults(ACTIONS);
    // The page reads the keymap it is given: another context shows other keys.
    let other = Help::from_keymap(&keymap, &["intercept"]);
    let flows = Help::from_keymap(&keymap, &[FLOWS]);
    assert_ne!(format!("{:?}", other.rows()), format!("{:?}", flows.rows()));
}

#[test]
fn every_cli_line_names_a_registered_command() {
    let registered: std::collections::BTreeSet<&str> = ALL
        .iter()
        .map(|d| d().expect("describes itself").name())
        .collect();
    for (context, lines) in CLI_LINES {
        for line in *lines {
            let words: Vec<&str> = line.split_whitespace().collect();
            assert_eq!(words[0], "teapot", "{line}");
            if matches!(words.get(1), Some(&"guide")) {
                continue; // `guide` is the front end's, not a registry command
            }
            // The command is the first two words (`flows list`).
            let found = [2, 3].into_iter().any(|end| {
                let name = words[1..words.len().min(end)].join(".");
                registered.contains(name.as_str())
                    || PENDING_COMMANDS.iter().any(|(n, _)| *n == name)
            });
            // The intercept and editor lines wait for their bones' commands.
            let waiting = matches!(*context, "intercept" | "editor");
            assert!(found || waiting, "{context}: {line}");
        }
    }
}

const MARKER: &str = "marker-credential-7f3a";

#[test]
fn a_marker_credential_in_a_logged_event_is_masked_in_the_log_view() {
    let buffer = LogBuffer::default();
    let subscriber = log_sink::route(tracing_subscriber_registry(), &buffer);
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(target: "teapot_tui::test", "sent Authorization: Bearer {MARKER}");
        tracing::warn!(target: "teapot_tui::test", cookie = MARKER, "upstream cookie");
        tracing::info!(target: "teapot_tui::test", "plain line stays");
    });
    // The buffer holds the raw text (the engine masks at the source) ...
    assert!(buffer.lines().iter().any(|l| l.text.contains(MARKER)));
    let mut sim = Simulator::new(App::new(buffer));
    press(&mut sim, 'L');
    assert_eq!(sim.model().overlays().top(), Some("log"));
    let screen = large(&mut sim);
    // ... the view never shows it.
    assert!(!screen.text().contains(MARKER), "{}", screen.text());
    assert!(screen.contains("[redacted]"));
    assert!(screen.contains("plain line stays"));
    assert!(screen.contains("Log"));
}

fn tracing_subscriber_registry() -> impl tracing::Subscriber + Send + Sync + 'static {
    tracing_subscriber::registry()
}

#[test]
fn the_log_view_follows_scrolls_and_filters() {
    let buffer = LogBuffer::new(50);
    for i in 0..40 {
        buffer.push(Level::Info, "t", &format!("line {i}"));
    }
    buffer.push(Level::Error, "t", "something failed");
    for i in 40..45 {
        buffer.push(Level::Info, "t", &format!("line {i}"));
    }
    let mut sim = Simulator::new(App::new(buffer.clone()));
    press(&mut sim, 'L');
    let screen = small(&mut sim);
    assert!(screen.contains("line 44"), "follows the newest line");
    assert!(!screen.contains("line 0 "));
    sim.key(Key::new(KeyCode::Home));
    let screen = small(&mut sim);
    assert!(screen.contains("line 0"));
    assert!(!screen.contains("line 44"));
    sim.key(Key::new(KeyCode::End));
    // New lines appear while the view is open.
    buffer.push(Level::Info, "t", "arrived late");
    assert!(small(&mut sim).contains("arrived late"));
    press(&mut sim, 'w');
    let screen = small(&mut sim);
    assert!(screen.contains("something failed"));
    assert!(!screen.contains("arrived late"));
    sim.key(Key::new(KeyCode::Esc));
    assert!(sim.model().overlays().is_empty());
}

#[test]
fn escape_codes_in_a_line_do_not_reach_the_screen() {
    let buffer = LogBuffer::default();
    buffer.push(Level::Warn, "t", "evil \x1b[2J line");
    let mut sim = Simulator::new(App::new(buffer));
    press(&mut sim, 'L');
    let text = small(&mut sim).text();
    assert!(!text.contains('\x1b'));
    assert!(text.contains("evil"));
}
