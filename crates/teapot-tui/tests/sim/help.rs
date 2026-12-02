//! Help snapshots (Flows view; the editors' snapshots belong to bn-14o and
//! bn-317) and the masked log view.
//!
//! Owner: bn-pcp.

use serde_json::json;
use teapot_api::commands::ALL;
use teapot_api::registry::{Envelope, Exit};
use teapot_tui::app::actions::{self, ActionDef, EDITOR, FLOWS, PENDING_COMMANDS};
use teapot_tui::app::keymap::Keymap;
use teapot_tui::app::{App, Msg, actions::ACTIONS};
use teapot_tui::overlays::help::{CLI_LINES, Help, TERMINAL_NOTE};
use teapot_tui::render_backend::help::HelpRow;
use teapot_tui::render_backend::{
    Cmd, Event, Key, KeyCode, Level, LogBuffer, Mouse, MouseKind, Screen, Simulator, log_sink,
};

use super::support::{FakeClient, app, app_with, assert_snapshot, large, small};

fn press(sim: &mut Simulator<App>, c: char) {
    sim.key(Key::char(c));
}

/// A small fixed table, so the help snapshots do not move when another bone
/// adds an action: only this table's own rows are in them.
const fn noop(_: &mut App) -> Cmd<Msg> {
    Cmd::None
}

static FIXTURE: &[ActionDef] = &[
    ActionDef::ui("app.quit", noop)
        .keys(&[("", "q")])
        .hint("quit")
        .help("Quit teapot"),
    ActionDef::command("stop", "stop", "{}")
        .keys(&[("", "Ctrl+x")])
        .hint("stop")
        .help("Stop every job and send teapot started"),
    ActionDef::ui("help.open", teapot_tui::overlays::help::open)
        .keys(&[("", "?")])
        .hint("help")
        .help("Show the keys that work here"),
    ActionDef::ui("flows.replay", noop)
        .keys(&[(FLOWS, "r")])
        .hint("replay")
        .help("Replay the selected flow"),
    ActionDef::ui("flows.filter", noop)
        .keys(&[(FLOWS, "f")])
        .hint("filter")
        .help("Filter the flow list"),
    ActionDef::ui("editor.send", noop)
        .keys(&[(EDITOR, "Ctrl+s")])
        .hint("send")
        .help("Send the edited request"),
];

fn fixture_app() -> Simulator<App> {
    Simulator::new(App::new(LogBuffer::default()).with_keymap(Keymap::defaults(FIXTURE)))
}

/// Every screen of the open help page, from the top to the last row, by
/// pressing `PageDown`.
fn pages(sim: &mut Simulator<App>, size: fn(&mut Simulator<App>) -> Screen) -> Vec<Screen> {
    let mut out = vec![size(sim)];
    for _ in 0..60 {
        if !out.last().is_some_and(|s| s.contains("more below")) {
            return out;
        }
        sim.key(Key::new(KeyCode::PageDown));
        out.push(size(sim));
    }
    panic!("help never reached its last row");
}

#[test]
fn question_mark_opens_help_for_flows_and_escape_closes_it() {
    let mut sim = app();
    press(&mut sim, '?');
    assert_eq!(sim.model().overlays().top(), Some("help"));
    let screen = large(&mut sim);
    assert!(screen.contains("Flow list"));
    assert!(screen.contains("Replay the selected flow"));
    sim.key(Key::new(KeyCode::Esc));
    assert!(sim.model().overlays().is_empty());
    // `?` again closes it too.
    press(&mut sim, '?');
    press(&mut sim, '?');
    assert!(sim.model().overlays().is_empty());
}

#[test]
fn help_distinguishes_projects_with_the_same_directory_name() {
    for path in ["/tmp/one/workshop", "/tmp/two/workshop"] {
        let client = FakeClient::new();
        client.reply(Ok(Envelope {
            key: "proxy".into(),
            value: json!({
                "running": true,
                "project": path,
                "engine": {"listener": "127.0.0.1:8080"},
                "health": {"gate": {"state": "unbound"}}
            }),
            advice: Vec::new(),
            exit: Exit::Success,
        }));
        let mut sim = app_with(&client);
        sim.event(&Event::Tick);
        let header = small(&mut sim).row(0);
        assert!(header.contains("workshop") && !header.contains(path));
        press(&mut sim, '?');
        let screen = small(&mut sim);
        assert!(screen.contains("Active project"));
        assert!(screen.contains(path), "{}", screen.text());
        assert!(screen.contains("No pass attached. Check the project scope"));
    }
}

#[test]
fn help_snapshot_flows_small() {
    let mut sim = fixture_app();
    press(&mut sim, '?');
    assert_snapshot("help_flows_80x24", &small(&mut sim));
    sim.key(Key::new(KeyCode::End));
    assert_snapshot("help_flows_80x24_end", &small(&mut sim));
}

#[test]
fn help_snapshot_flows_large() {
    let mut sim = fixture_app();
    press(&mut sim, '?');
    assert_snapshot("help_flows_160x48", &large(&mut sim));
    sim.key(Key::new(KeyCode::End));
    assert_snapshot("help_flows_160x48_end", &large(&mut sim));
}

#[test]
fn the_flows_help_is_reachable_by_scrolling_at_80x24_with_markers() {
    let mut sim = app();
    press(&mut sim, '?');
    let pages = pages(&mut sim, small);
    assert!(pages.len() > 1, "the real page is longer than one screen");
    let first = pages.first().expect("a page");
    let last = pages.last().expect("a page");
    assert!(first.contains("more below") && !first.contains("more above"));
    assert!(last.contains("more above") && !last.contains("more below"));
    // Every row of the page shows on some screen, none is cut off.
    let help = Help::from_keymap(sim.model().keymap(), &[FLOWS]);
    let all: String = pages.iter().map(Screen::text).collect();
    for row in help.rows() {
        let wanted = match row {
            HelpRow::Title(t) | HelpRow::Text(t) => t.chars().take(40).collect::<String>(),
            HelpRow::Key { help, .. } => help.chars().take(40).collect(),
            HelpRow::Blank => continue,
        };
        assert!(all.contains(&wanted), "never shown: {wanted}");
    }
    assert!(last.contains("teapot flows tail"), "{}", last.text());
    assert!(last.contains("teapot flows replay"), "{}", last.text());
    // Scrolling back up returns to the top.
    sim.key(Key::new(KeyCode::Home));
    assert!(small(&mut sim).contains("more below"));
    assert!(!small(&mut sim).contains("more above"));
}

#[test]
fn every_scroll_key_moves_the_page() {
    let mut sim = app();
    press(&mut sim, '?');
    let top = small(&mut sim).text();
    for key in [Key::char('j'), Key::new(KeyCode::Down)] {
        sim.key(key);
        assert_ne!(small(&mut sim).text(), top, "{key:?}");
        sim.key(Key::new(KeyCode::Home));
    }
    sim.key(Key::new(KeyCode::PageDown));
    assert_ne!(small(&mut sim).text(), top);
    sim.key(Key::new(KeyCode::PageUp));
    assert_eq!(small(&mut sim).text(), top);
    let (x, y) = (40, 10);
    sim.event(&Event::Mouse(Mouse::new(MouseKind::ScrollDown, x, y)));
    assert_ne!(small(&mut sim).text(), top, "wheel");
    sim.event(&Event::Mouse(Mouse::new(MouseKind::ScrollUp, x, y)));
    assert_eq!(small(&mut sim).text(), top);
    // k at the top stays at the top.
    press(&mut sim, 'k');
    assert_eq!(small(&mut sim).text(), top);
}

#[test]
fn no_action_with_help_text_is_missing_from_help() {
    let keymap = Keymap::defaults(ACTIONS);
    for def in ACTIONS {
        if def.help.is_empty() || def.keys.is_empty() {
            continue;
        }
        let wanted = def.group.map_or(def.help, |g| g.help);
        for (context, _) in def.keys {
            // A global key shows in every view's page; a context key in its own.
            let contexts = [if context.is_empty() { FLOWS } else { *context }];
            let help = Help::from_keymap(&keymap, &contexts);
            // A long label continues on the next row: join the labels.
            let text = help
                .rows()
                .iter()
                .filter_map(|r| match r {
                    HelpRow::Key { help, .. } => Some(help.as_str()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join(" ");
            assert!(
                text.contains(wanted),
                "{} missing from {contexts:?}",
                def.id
            );
        }
    }
}

#[test]
fn the_context_keys_come_before_the_global_keys_and_the_cli_lines_last() {
    let keymap = Keymap::defaults(ACTIONS);
    let help = Help::from_keymap(&keymap, &[FLOWS]);
    let at = |needle: &str| {
        help.rows()
            .iter()
            .position(|r| format!("{r:?}").contains(needle))
            .unwrap_or_else(|| panic!("no row with {needle}"))
    };
    assert!(at("Flow list") < at("Replay the selected flow"));
    assert!(at("Replay the selected flow") < at("Everywhere"));
    assert!(at("Everywhere") < at("Open the command line"));
    assert!(at("Open the command line") < at("teapot flows list"));
    assert!(at("teapot flows list") < at("Under tmux"));
}

#[test]
fn help_inside_the_editor_lists_its_keys_and_stop_but_no_dead_global_keys() {
    let keymap = Keymap::defaults(ACTIONS);
    let help = Help::from_keymap(&keymap, &[EDITOR]);
    let text = format!("{:?}", help.rows());
    assert!(text.contains("Send (one unit)"), "{text}");
    assert!(text.contains("Host alone does not move"), "{text}");
    assert!(text.contains("Stop every job"), "{text}");
    for dead in [
        "Open the command line",
        "Show the in-app log",
        "Quit teapot",
    ] {
        assert!(!text.contains(dead), "{dead} does not work in the editor");
    }
    assert!(!text.contains("Replay the selected flow"));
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

/// bn-dok4: the help of the Sitemap, Leads, Findings, Jobs and Scripts views
/// lists the CLI commands that do the same, opened with `?` on the view.
#[test]
fn the_five_views_help_lists_their_cli_commands() {
    for (view, context, command) in [
        ('2', actions::SCRIPTS, "teapot scripts list"),
        ('3', actions::SITEMAP, "teapot sitemap show"),
        ('5', actions::FINDINGS, "teapot findings list"),
        ('6', actions::LEADS, "teapot leads list"),
        ('7', actions::JOBS, "teapot jobs list"),
    ] {
        let mut sim = app();
        press(&mut sim, view);
        assert_eq!(sim.model().shell().context(), context);
        press(&mut sim, '?');
        assert_eq!(sim.model().overlays().top(), Some("help"));
        let text: String = pages(&mut sim, large)
            .iter()
            .map(Screen::text)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains(command), "{context}: {text}");
        let rows = Help::from_keymap(&Keymap::defaults(ACTIONS), &[context]);
        let cli: &[&str] = CLI_LINES
            .iter()
            .find(|(c, _)| *c == context)
            .map(|(_, lines)| *lines)
            .expect("the view has CLI lines");
        for line in cli {
            assert!(
                rows.rows().contains(&HelpRow::Text((*line).to_owned())),
                "{context}: {line}"
            );
        }
    }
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
            // The command is the first two or three words (`flows list`,
            // `intercept queue list`).
            let found = [2, 3, 4].into_iter().any(|end| {
                let name = words[1..words.len().min(end)].join(".");
                registered.contains(name.as_str())
                    || PENDING_COMMANDS.iter().any(|(n, _)| *n == name)
            });
            assert!(found, "{context}: {line}");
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
