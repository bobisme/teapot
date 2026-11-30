//! bn-2tug: Event-driven tour progress and viewport fixtures.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::support::{assert_snapshot, done, large, small};
use serde_json::{Value, json};
use teapot_api::registry::{CommandError, Envelope, ItemSink};
use teapot_tui::app::App;
use teapot_tui::app::client::{Call, CommandClient, SharedClient};
use teapot_tui::overlays::tour::progress::Dock;
use teapot_tui::render_backend::{Event, Key, KeyCode, LogBuffer, Simulator};
use teapot_tui::views::View;

#[derive(Clone, Default)]
struct Fake(Arc<Mutex<[bool; 7]>>);

fn row(id: u64, parent: Option<u64>, origin: &str) -> Value {
    json!({"id":id,"state":"complete","started_at":"2026-11-20T10:00:00Z",
        "websocket":false,"method":"GET","scheme":"http","host":"localhost",
        "port":80,"path":"/","status":200,"size":null,"length":null,
        "type":null,"time":null,"time_ms":null,"parent":parent,"origin":origin})
}

impl CommandClient for Fake {
    fn invoke(
        &mut self,
        call: &Call,
        _: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        let flags = *self.0.lock().expect("lock");
        let value = match call.command.as_str() {
            "flows.list" if call.args["filter"] == json!(["tag:intercept-request-edited"]) => {
                if flags[0] {
                    json!([row(1, None, "proxy")])
                } else {
                    json!([])
                }
            }
            "flows.list" if call.args["filter"] == json!(["tag:replay-edited"]) => {
                if flags[1] {
                    json!([row(2, Some(1), "replay")])
                } else {
                    json!([])
                }
            }
            // A replay with an automatically changed session header exists,
            // but it has no explicit-edit tag.
            "flows.list" if call.args["filter"] == json!(["is:replay"]) => {
                json!([row(2, Some(1), "replay")])
            }
            "jobs.list" if call.args["kind"] == "scan" => {
                if flags[3] {
                    json!([{"sent": 1}])
                } else {
                    json!([])
                }
            }
            "jobs.list" if call.args["kind"] == "authz-compare" => {
                if flags[2] {
                    json!([{"sent": 1}])
                } else {
                    json!([])
                }
            }
            "jobs.list" if call.args["kind"] == "race" => {
                if flags[4] {
                    json!([{"sent": 2}])
                } else {
                    json!([])
                }
            }
            "findings.list" if call.args["state"] == json!(["all"]) => {
                json!({
                    "total": u8::from(flags[5] || flags[6]),
                    "activity": {"shown": flags[5], "exported": flags[6]}
                })
            }
            _ => json!({}),
        };
        Ok(Envelope { value, ..done() })
    }
}

fn simulator(fake: &Fake, path: std::path::PathBuf) -> Simulator<App> {
    let app = App::new(LogBuffer::default())
        .with_client(SharedClient::new(fake.clone()))
        .with_tour(path);
    app.tour().set_poll_every(Duration::ZERO);
    Simulator::new(app)
}

#[test]
fn evidence_ticks_each_item_and_survives_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("tour.json");
    let fake = Fake::default();
    let mut sim = simulator(&fake, path.clone());
    sim.event(&Event::Tick);
    assert_eq!(sim.model().tour().completed(), [false; 6]);
    for index in 0..6 {
        if index == 5 {
            let mut flags = fake.0.lock().expect("lock");
            flags[5] = true;
            flags[6] = true;
        } else {
            fake.0.lock().expect("lock")[index] = true;
        }
        sim.event(&Event::Tick);
        let mut expected = [false; 6];
        expected[..=index].fill(true);
        assert_eq!(sim.model().tour().completed(), expected);
    }
    drop(sim);
    let reopened = simulator(&Fake::default(), path);
    assert_eq!(reopened.model().tour().completed(), [true; 6]);
}

#[test]
fn old_four_item_progress_keeps_its_meaning() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("tour.json");
    std::fs::write(&path, "[true,false,true,false]").expect("legacy progress");
    let sim = simulator(&Fake::default(), path);
    assert_eq!(
        sim.model().tour().completed(),
        [true, false, false, true, false, false]
    );
}

#[test]
fn finding_item_waits_for_both_read_and_export_actions() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fake = Fake::default();
    let mut sim = simulator(&fake, dir.path().join("tour.json"));
    fake.0.lock().expect("lock")[5] = true;
    sim.event(&Event::Tick);
    assert!(!sim.model().tour().completed()[5]);
    fake.0.lock().expect("lock")[6] = true;
    sim.event(&Event::Tick);
    assert!(sim.model().tour().completed()[5]);
}

#[test]
fn tour_at_both_terminal_sizes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut sim = simulator(&Fake::default(), dir.path().join("tour.json"));
    // bn-3ax5: docked, not a dialog.
    assert_eq!(sim.model().overlays().top(), None);
    assert_eq!(sim.model().tour().dock(), Dock::Panel);
    assert_snapshot("tour_80x24", &small(&mut sim));
    assert_snapshot("tour_160x48", &large(&mut sim));
}

/// bn-3ax5: the keys the docked checklist names reach the app while it is
/// shown, and it stays shown.
#[test]
fn docked_tour_lets_the_app_keys_through() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut sim = simulator(&Fake::default(), dir.path().join("tour.json"));
    sim.key(Key::char('i'));
    assert_eq!(sim.model().overlays().top(), Some("intercept"));
    sim.key(Key::new(KeyCode::Esc));
    assert_eq!(sim.model().overlays().top(), None);
    sim.key(Key::char('4'));
    assert_eq!(sim.model().shell().view(), View::Sessions);
    let screen = small(&mut sim);
    assert!(screen.contains("Tour 0/6 done"), "{screen}");
    assert!(screen.contains("[ ] Intercept login"), "{screen}");
    assert_eq!(sim.model().tour().dock(), Dock::Panel);
}

/// bn-3ax5: a step ticks in the dock when the engine shows it was done.
#[test]
fn docked_tour_ticks_a_step_when_it_is_done() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fake = Fake::default();
    let mut sim = simulator(&fake, dir.path().join("tour.json"));
    fake.0.lock().expect("lock")[0] = true;
    sim.event(&Event::Tick);
    let screen = small(&mut sim);
    assert!(screen.contains("Tour 1/6 done"), "{screen}");
    assert!(screen.contains("[x] Intercept login"), "{screen}");
    assert!(screen.contains("Next, Replay order"), "{screen}");
}

/// bn-3ax5: `t` goes panel, one line, hidden, panel; `T` reads every step
/// and gives the keys back when closed.
#[test]
fn t_cycles_the_dock_and_shift_t_reads_every_step() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut sim = simulator(&Fake::default(), dir.path().join("tour.json"));
    sim.key(Key::char('t'));
    assert_eq!(sim.model().tour().dock(), Dock::Line);
    let screen = small(&mut sim);
    let line = (0..screen.height())
        .find(|&y| screen.row(y).contains("Tour 0/6 (t: hide"))
        .expect("the one line");
    assert_eq!(line, 20, "{screen}");
    sim.key(Key::char('t'));
    assert_eq!(sim.model().tour().dock(), Dock::Hidden);
    assert!(!small(&mut sim).contains("Tour 0/6"));
    sim.key(Key::char('t'));
    assert_eq!(sim.model().tour().dock(), Dock::Panel);
    sim.key(Key::char('T'));
    assert_eq!(sim.model().overlays().top(), Some("tour"));
    sim.key(Key::new(KeyCode::Esc));
    assert_eq!(sim.model().overlays().top(), None);
    sim.key(Key::char('i'));
    assert_eq!(sim.model().overlays().top(), Some("intercept"));
}

/// bn-3ax5: at 80x24 the panel leaves the view at least eight rows; on a
/// shorter screen it collapses to one line.
#[test]
fn panel_leaves_the_view_room_or_collapses_to_one_line() {
    let dir = tempfile::tempdir().expect("tempdir");
    let url = "http://127.0.0.1:43210/app/demo";
    let app = App::new(LogBuffer::default())
        .with_demo_url(Some(url.into()))
        .with_demo_proxy(Some("127.0.0.1:43211".into()))
        .with_tour(dir.path().join("tour.json"));
    let mut sim = Simulator::new(app);
    let screen = small(&mut sim);
    let top = (0..screen.height())
        .find(|&y| screen.row(y).contains("Tour 0/6 done"))
        .expect("the panel");
    // Header, tabs, then the view's rows above the panel.
    assert!(top >= 2 + 8, "{screen}");
    let short = sim.screen(80, 16);
    assert!(short.contains("Tour 0/6 (t: hide"), "{short}");
    assert!(!short.contains("[ ] Replay order"), "{short}");
}

/// bn-2g1x: steps that need traffic say how to make it on the `:` line,
/// with the practice app's address filled in.
#[test]
fn steps_say_how_to_make_their_traffic() {
    let dir = tempfile::tempdir().expect("tempdir");
    let url = "http://127.0.0.1:43210/app/demo";
    let app = App::new(LogBuffer::default())
        .with_demo_url(Some(url.into()))
        .with_tour(dir.path().join("tour.json"));
    let mut sim = Simulator::new(app);
    sim.key(Key::char('T'));
    let mut text = String::new();
    for _ in 0..40 {
        text.push_str(&sim.screen(160, 48).text());
        sim.key(Key::new(KeyCode::Down));
    }
    for wanted in [
        ":requests send POST http://127.0.0.1:43210/app/race/coupon/tour/redeem",
        ":requests send POST http://127.0.0.1:43210/app/_reset",
        ":flows race @sel --times 20 --once",
        ":requests send POST http://127.0.0.1:43210/v1/orders",
        ":sessions capture bob --from @sel",
        "r makes bob the reference",
    ] {
        assert!(text.contains(wanted), "{wanted} missing:\n{text}");
    }
    assert!(!text.contains("see the demo guide"), "{text}");
}

#[test]
fn interactive_demo_address_is_visible_in_the_tour() {
    let dir = tempfile::tempdir().expect("tempdir");
    let url = "http://127.0.0.1:43210/app/demo";
    let app = App::new(LogBuffer::default())
        .with_demo_url(Some(url.into()))
        .with_tour(dir.path().join("tour.json"));
    let mut sim = Simulator::new(app);
    assert!(small(&mut sim).contains(&format!("Practice app: {url}")));
}

#[test]
fn tour_is_not_open_in_an_ordinary_project() {
    let mut sim = Simulator::new(App::new(LogBuffer::default()));
    sim.key(Key::char('t'));
    assert_ne!(sim.model().overlays().top(), Some("tour"));
}

#[test]
fn conflicting_global_t_keeps_palette_route() {
    use teapot_tui::app::{actions::ACTIONS, keymap::Keymap};
    let keymap = Keymap::with_user(ACTIONS, "[global]\nt = \"log.open\"\n").expect("keymap");
    let dir = tempfile::tempdir().expect("tempdir");
    let app = App::new(LogBuffer::default())
        .with_keymap(keymap)
        .with_tour(dir.path().join("tour.json"));
    let mut sim = Simulator::new(app);
    sim.key(Key::ctrl('p'));
    for c in "Open the project tour".chars() {
        sim.key(Key::char(c));
    }
    sim.key(Key::new(KeyCode::Enter));
    assert_eq!(sim.model().overlays().top(), Some("tour"));
}
