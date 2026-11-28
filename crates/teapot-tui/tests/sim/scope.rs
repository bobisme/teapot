//! Scope dialog: confirm, Escape, snapshot, the scope list, remove, and the
//! refusal dialog "Add <host> to scope and send?".
//!
//! The command client is the real offline registry, so the audit log is the
//! CLI's.
//!
//! Owner: bn-2to.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use serde_json::json;
use teapot_api::commands::flows::FlowRow;
use teapot_api::registry::{Client, ClientKind, CollectItems, Request};
use teapot_engine::commands::{Offline, offline_registry};
use teapot_store::audit;
use teapot_store::open;
use teapot_store::project::ProjectDir;
use teapot_tui::app::client::{RegistryClient, SharedClient};
use teapot_tui::app::{App, Msg};
use teapot_tui::bridge::{Bridge, Feed};
use teapot_tui::overlays::scope::offer_add_and_send;
use teapot_tui::render_backend::{Event, Key, KeyCode, LogBuffer, Simulator};
use time::macros::datetime;

use super::support::{FakeClient, LARGE, SMALL, assert_snapshot};

fn block_on<F: Future>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match pin!(future).poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("a handler waited"),
    }
}

fn flow(id: u64, host: &str) -> FlowRow {
    serde_json::from_value(json!({
        "id": id, "state": "complete", "started_at": "2026-11-20T10:00:00Z",
        "websocket": false, "method": "GET", "scheme": "https", "host": host,
        "port": 443, "path": "/", "status": 200, "size": "1.2kb",
        "length": 1234, "type": "json", "time": "83ms", "time_ms": 83,
    }))
    .expect("a flow row")
}

/// An app on a real project directory with one flow selected.
struct Rig {
    sim: Simulator<App>,
    dir: std::path::PathBuf,
    _tmp: tempfile::TempDir,
    _feed: Feed,
}

fn rig() -> Rig {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("acme");
    let at = datetime!(2026-11-20 12:00 UTC);
    let registry = || offline_registry(Some(dir.clone())).expect("registry");
    let context = || Offline::new(Some(dir.clone()));
    let init = Request::new("projects.init", json!({}), Client::new(ClientKind::Cli), at);
    block_on(registry().invoke(&context(), &init, &mut CollectItems::default())).expect("init");
    let client = RegistryClient::new(registry(), context(), Box::new(move || at));

    let (bridge, feed) = Bridge::new(100);
    let app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(SharedClient::new(client));
    let mut sim = Simulator::new(app);
    feed.commit(vec![flow(1, "app.example.com")]);
    sim.event(&Event::Dirty);
    sim.key(Key::char('j'));
    Rig {
        sim,
        dir,
        _tmp: tmp,
        _feed: feed,
    }
}

impl Rig {
    fn audit(&self) -> Vec<audit::Event> {
        let conn = open::open_read(&ProjectDir::new(&self.dir)).expect("open");
        audit::recent(&conn, 100)
            .expect("events")
            .into_iter()
            .filter(|e| e.command.starts_with("scope."))
            .collect()
    }

    fn type_keys(&mut self, keys: &str) {
        for c in keys.chars() {
            self.sim.key(Key::char(c));
        }
    }
}

#[test]
fn select_a_flow_choose_subdomains_and_the_list_and_audit_show_it() {
    let mut rig = rig();
    rig.type_keys("S");
    assert_eq!(rig.sim.model().overlays().top(), Some("scope"));
    // Nothing is added by opening the dialog.
    assert_eq!(rig.audit().len(), 0);

    rig.type_keys("2");
    rig.sim.key(Key::new(KeyCode::Enter));
    assert_eq!(rig.sim.model().overlays().top(), None, "the dialog closed");

    let rows = rig.audit();
    assert_eq!(rows.len(), 1, "{rows:#?}");
    assert_eq!(rows[0].command, "scope.add");
    assert_eq!(rows[0].client, "tui");
    assert_eq!(rows[0].exit_code, 0);
    assert!(rows[0].args.contains("app.example.com"), "{}", rows[0].args);
    assert!(
        rows[0].args.contains("true"),
        "subdomains: {}",
        rows[0].args
    );

    rig.type_keys("s");
    assert_eq!(rig.sim.model().overlays().top(), Some("scope"));
    let screen = rig.sim.screen(SMALL.0, SMALL.1);
    assert!(screen.contains("app.example.com"), "{}", screen.text());
    assert!(screen.contains("with subdomains"), "{}", screen.text());
}

#[test]
fn escape_adds_nothing() {
    let mut rig = rig();
    rig.type_keys("S");
    rig.type_keys("2");
    rig.sim.key(Key::new(KeyCode::Esc));
    assert_eq!(rig.sim.model().overlays().top(), None);
    assert_eq!(rig.audit().len(), 0);
    rig.type_keys("s");
    let screen = rig.sim.screen(SMALL.0, SMALL.1);
    assert!(screen.contains("Scope is empty"), "{}", screen.text());
}

#[test]
fn the_dialog_offers_the_exact_origin_first_and_shows_the_commands() {
    let mut rig = rig();
    rig.type_keys("S");
    let screen = rig.sim.screen(SMALL.0, SMALL.1);
    assert!(screen.contains("teapot scope add https://app.example.com"));
    assert!(screen.contains("teapot scope add app.example.com --subdomains"));
    super::support::assert_narrow_modal_gutters(&screen, "Add to scope");
    assert_snapshot("scope_add_dialog_small", &screen);
    let screen = rig.sim.screen(LARGE.0, LARGE.1);
    assert_snapshot("scope_add_dialog_large", &screen);
}

#[test]
fn the_list_removes_an_entry() {
    let mut rig = rig();
    rig.type_keys("S");
    rig.sim.key(Key::new(KeyCode::Enter));
    rig.type_keys("s");
    assert!(
        rig.sim
            .screen(SMALL.0, SMALL.1)
            .contains("https://app.example.com")
    );
    rig.type_keys("d");
    let screen = rig.sim.screen(SMALL.0, SMALL.1);
    assert!(screen.contains("Scope is empty"), "{}", screen.text());
    let rows = rig.audit();
    let commands: Vec<_> = rows.iter().map(|e| e.command.as_str()).collect();
    assert_eq!(commands.len(), 2, "{rows:#?}");
    assert!(commands.contains(&"scope.add") && commands.contains(&"scope.remove"));
}

#[test]
fn the_refusal_dialog_adds_and_then_sends_only_on_yes() {
    // A recorded client shows the add reaching the registry command; the
    // message after it is the caller's send.
    let client = FakeClient::new();
    let mut sim = Simulator::new(App::new(LogBuffer::default()).with_client(client.handle()));

    offer_add_and_send(sim.model_mut(), "api.example.com", Msg::Action("help.open"))
        .expect("a host");
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(screen.contains("Add api.example.com to scope and send?"));
    sim.key(Key::new(KeyCode::Esc));
    assert!(client.calls().is_empty(), "Escape adds nothing");
    assert_eq!(sim.model().overlays().top(), None);

    offer_add_and_send(sim.model_mut(), "api.example.com", Msg::Action("help.open"))
        .expect("a host");
    sim.key(Key::new(KeyCode::Enter));
    let commands: Vec<_> = client.calls().iter().map(|c| c.command.clone()).collect();
    assert_eq!(commands, ["scope.add", "scope.list"]);
    assert_eq!(client.calls()[0].args["target"], "api.example.com");
    assert_eq!(
        sim.model().overlays().top(),
        Some("help"),
        "then the send ran"
    );
}
