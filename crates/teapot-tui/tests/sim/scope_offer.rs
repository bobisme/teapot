//! Simulator tests of bn-11e7 (M3, notes/m3-layout.md).
//!
//! The scope offer and the colour of suggested hosts. The command client is
//! the real offline registry (so the audit log is the CLI's) except for
//! `scope.suggest`, which answers a fixed list until something was added,
//! as the engine's own command does once scope covers an entry.

use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::commands::flows::FlowRow;
use teapot_api::registry::{
    Client, ClientKind, CollectItems, CommandError, Envelope, Exit, ItemSink, Request,
};
use teapot_engine::commands::{Offline, offline_registry};
use teapot_store::audit;
use teapot_store::open;
use teapot_store::project::ProjectDir;
use teapot_tui::app::App;
use teapot_tui::app::client::{Call, CommandClient, RegistryClient, SharedClient};
use teapot_tui::bridge::{Bridge, Feed};
use teapot_tui::render_backend::{Event, Key, KeyCode, LogBuffer, Role, Simulator};
use time::macros::datetime;

use super::support::{LARGE, SMALL, assert_snapshot};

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

fn site() -> Value {
    json!({
        "rank": 1, "entry": "https://app.example.com", "host": "app.example.com",
        "sources": ["first-site", "traffic"], "flows": 41,
        "add": "teapot scope add https://app.example.com",
        "add_subdomains": "teapot scope add app.example.com --subdomains",
        "refused": null
    })
}

fn cdn() -> Value {
    json!({
        "rank": 2, "entry": "https://cdn.example.com", "host": "cdn.example.com",
        "sources": ["traffic"], "flows": 9,
        "add": "teapot scope add https://cdn.example.com",
        "add_subdomains": "teapot scope add cdn.example.com --subdomains",
        "refused": null
    })
}

fn refused() -> Value {
    json!({
        "rank": 1, "entry": "https://other.example.com", "host": "other.example.com",
        "sources": ["traffic"], "flows": 3, "add": null, "add_subdomains": null,
        "refused": "name-not-listed: the pass does not list other.example.com"
    })
}

/// The registry, with `scope.suggest` answered from `suggestions` until a
/// `scope.add` went through.
struct Rigged<C> {
    inner: RegistryClient<C>,
    suggestions: Vec<Value>,
    added: bool,
    suggests: Arc<Mutex<u32>>,
    /// The flows the stand-in store holds (oldest first).
    rows: Vec<FlowRow>,
}

fn rows_of(hosts: &[&str]) -> Vec<FlowRow> {
    hosts
        .iter()
        .zip(1..)
        .map(|(host, id)| flow(id, host))
        .collect()
}

/// `flows.list` over `rows`: the `host:X` terms of the filter (any of them,
/// as `host:a or host:b` says), newest first; `--count` counts them.
fn list_rows(rows: &[FlowRow], args: &Value) -> Value {
    let text = args["filter"].as_array().map_or_default(|f| {
        f.iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(" ")
    });
    let wanted: Vec<&str> = text
        .split_whitespace()
        .filter_map(|w| w.trim_matches(['(', ')']).strip_prefix("host:"))
        .collect();
    let hits: Vec<&FlowRow> = rows
        .iter()
        .rev()
        .filter(|r| {
            wanted.is_empty()
                || wanted
                    .iter()
                    .any(|w| r.host.as_deref().unwrap_or("").contains(w))
        })
        .collect();
    if args["count"] == json!(true) {
        let n = hits.len();
        return json!({"matched": n, "at_most": n, "complete": true});
    }
    serde_json::to_value(hits).expect("rows")
}

impl<C: Send + 'static> CommandClient for Rigged<C>
where
    RegistryClient<C>: CommandClient,
{
    fn invoke(
        &mut self,
        call: &Call,
        items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        if call.command == "scope.suggest" {
            *self.suggests.lock().expect("lock") += 1;
            let rows = if self.added {
                Vec::new()
            } else {
                self.suggestions.clone()
            };
            return Ok(Envelope {
                key: "suggestions".into(),
                value: Value::Array(rows),
                advice: Vec::new(),
                exit: Exit::Success,
            });
        }
        if call.command == "flows.list" {
            let noise = call.args["filter"]
                .as_array()
                .and_then(|f| f.first())
                .and_then(Value::as_str)
                .is_some_and(|f| f.starts_with("is:noise"));
            // The noise count the status line shows; any other list reads
            // the stand-in store.
            let value = if noise && call.args["count"] == json!(true) {
                json!({"matched": 3, "at_most": 3, "complete": true})
            } else {
                list_rows(&self.rows, &call.args)
            };
            return Ok(Envelope {
                key: "flows".into(),
                value,
                advice: Vec::new(),
                exit: Exit::Success,
            });
        }
        let result = self.inner.invoke(call, items);
        if call.command == "scope.add" && result.is_ok() {
            self.added = true;
        }
        result
    }
}

struct Rig {
    sim: Simulator<App>,
    dir: std::path::PathBuf,
    suggests: Arc<Mutex<u32>>,
    _tmp: tempfile::TempDir,
    _feed: Feed,
}

fn rig(suggestions: Vec<Value>, hosts: &[&str]) -> Rig {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("acme");
    let at = datetime!(2026-11-20 12:00 UTC);
    let registry = || offline_registry(Some(dir.clone())).expect("registry");
    let context = || Offline::new(Some(dir.clone()));
    let init = Request::new("projects.init", json!({}), Client::new(ClientKind::Cli), at);
    block_on(registry().invoke(&context(), &init, &mut CollectItems::default())).expect("init");
    let inner = RegistryClient::new(registry(), context(), Box::new(move || at));
    let suggests = Arc::new(Mutex::new(0));
    let client = Rigged {
        inner,
        suggestions,
        added: false,
        suggests: Arc::clone(&suggests),
        rows: rows_of(hosts),
    };
    let (bridge, feed) = Bridge::new(100);
    let app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(SharedClient::new(client));
    let mut sim = Simulator::new(app);
    feed.commit(
        hosts
            .iter()
            .zip(1..)
            .map(|(host, id)| flow(id, host))
            .collect(),
    );
    sim.event(&Event::Dirty);
    Rig {
        sim,
        dir,
        suggests,
        _tmp: tmp,
        _feed: feed,
    }
}

impl Rig {
    fn tick(&mut self) {
        self.sim.event(&Event::Tick);
    }

    fn audit(&self) -> Vec<audit::Event> {
        let conn = open::open_read(&ProjectDir::new(&self.dir)).expect("open");
        audit::recent(&conn, 100)
            .expect("events")
            .into_iter()
            .filter(|e| e.command == "scope.add")
            .collect()
    }

    fn screen(&mut self) -> String {
        self.sim.screen(SMALL.0, SMALL.1).text()
    }
}

const OFFER: &str = "Scope is empty. Add https://app.example.com? S";

#[test]
fn empty_scope_and_traffic_offer_the_site_and_accepting_adds_it_through_the_registry() {
    let mut rig = rig(vec![site(), cdn()], &["app.example.com"]);
    assert!(!rig.screen().contains("Scope is empty"), "no read yet");
    rig.tick();
    // bn-e3up: the offer filters the table to the suggested hosts.
    rig.sim.event(&Event::Dirty);
    let screen = rig.sim.screen(SMALL.0, SMALL.1);
    assert!(screen.contains(OFFER), "{}", screen.text());
    assert_snapshot("scope_offer_80x24", &screen);
    // The noise count on the status line stays readable beside the offer.
    let status = screen.row(SMALL.1 - 2);
    assert!(status.contains("hidden (noise)"), "{}", screen.text());

    rig.sim.key(Key::char('S'));
    assert_eq!(rig.sim.model().overlays().top(), Some("scope"));
    assert_eq!(rig.audit().len(), 0, "opening adds nothing");
    let screen = rig.screen();
    // The dialog shows the commands the CLI shows.
    assert!(
        screen.contains("teapot scope add https://app.example.com"),
        "{screen}"
    );
    assert!(
        screen.contains("teapot scope add app.example.com --subdomains"),
        "{screen}"
    );
    rig.sim.key(Key::new(KeyCode::Enter));

    let rows = rig.audit();
    assert_eq!(rows.len(), 1, "{rows:#?}");
    assert_eq!(rows[0].client, "tui");
    assert_eq!(rows[0].exit_code, 0);
    assert!(rows[0].args.contains("app.example.com"), "{}", rows[0].args);

    let screen = rig.screen();
    assert!(
        !screen.contains("Scope is empty"),
        "the offer left:\n{screen}"
    );
}

#[test]
fn a_dismissed_host_stays_dismissed_while_the_next_is_offered() {
    let mut rig = rig(vec![site(), cdn()], &["app.example.com"]);
    rig.tick();
    assert!(rig.screen().contains(OFFER));
    rig.sim.key(Key::char('X'));
    let screen = rig.screen();
    assert!(!screen.contains("https://app.example.com?"), "{screen}");
    assert!(
        screen.contains("Add https://cdn.example.com? S"),
        "the next suggestion is offered:\n{screen}"
    );
    rig.sim.key(Key::char('X'));
    assert!(!rig.screen().contains("Scope is empty"));

    // Reading again brings both back from the engine; they stay dismissed.
    rig.sim.model().scope_offer().set_poll_every(Duration::ZERO);
    rig.tick();
    rig.tick();
    assert!(*rig.suggests.lock().expect("lock") >= 2);
    assert!(!rig.screen().contains("Scope is empty"));
    assert_eq!(rig.audit().len(), 0, "dismissing adds nothing");
}

#[test]
fn a_host_the_pass_cannot_cover_shows_its_reason_and_cannot_be_accepted() {
    let mut rig = rig(vec![refused()], &["other.example.com"]);
    rig.tick();
    let screen = rig.screen();
    assert!(
        screen.contains("The pass cannot cover other.example.com"),
        "{screen}"
    );
    rig.sim.key(Key::char('S'));
    let screen = rig.screen();
    assert!(screen.contains("name-not-listed"), "{screen}");
    assert!(!screen.contains("scope add"), "no add command:\n{screen}");
    rig.sim.key(Key::new(KeyCode::Enter));
    assert_eq!(rig.audit().len(), 0);
}

#[test]
fn a_scope_that_has_entries_gets_no_offer_and_no_suggestions_get_none() {
    let mut rig = rig(Vec::new(), &["app.example.com"]);
    rig.tick();
    assert!(!rig.screen().contains("Scope is empty"));
    // With nothing suggested `S` is still the dialog for the selected flow.
    rig.sim.key(Key::char('j'));
    rig.sim.key(Key::char('S'));
    assert!(rig.screen().contains("Add the destination of flow 1"));
}

#[test]
fn suggested_hosts_are_marked_and_coloured_apart_from_scope() {
    let mut rig = rig(vec![site()], &["app.example.com", "plain.example.com"]);
    rig.tick();
    // bn-e3up: the suggestion filters the table to its host, so the other
    // row is there once the filter is undone.
    rig.sim.event(&Event::Dirty);
    assert!(
        !rig.sim
            .screen(LARGE.0, LARGE.1)
            .text()
            .contains("plain.example.com")
    );
    rig.sim.key(Key::char('F'));
    rig.sim.event(&Event::Dirty);
    let screen = rig.sim.screen(LARGE.0, LARGE.1);
    // The table row (the left half), not the pane that names the host too.
    let row = |host: &str| {
        let y = (0..LARGE.1)
            .find(|&y| {
                let line = screen.row(y);
                line.chars().take(60).collect::<String>().contains(host)
            })
            .expect("a table row");
        let line = screen.row(y);
        let at = line.find(host).expect("host");
        let x = u16::try_from(line[..at].chars().count()).expect("column");
        (x, y, line)
    };
    let (x, y, line) = row("app.example.com");
    assert!(line.contains('◇'), "marked, not by colour alone: {line}");
    assert!(!line.contains('●'), "not confirmed scope: {line}");
    assert_eq!(
        screen.style_at(x, y).and_then(|s| s.fg),
        Role::Accent.style().fg
    );
    let (x, y, line) = row("plain.example.com");
    assert!(!line.contains('◇'), "{line}");
    assert_ne!(
        screen.style_at(x, y).and_then(|s| s.fg),
        Role::Accent.style().fg
    );
}

#[test]
fn a_dismissed_host_stays_dismissed_in_a_new_app_reading_the_projects_file() {
    let mut first = rig(vec![site()], &["app.example.com"]);
    let file = first.dir.join("tui-scope-offer.json");
    // A new App on the same file, with the same engine answers.
    let client = Rigged {
        inner: {
            let at = datetime!(2026-11-20 12:00 UTC);
            let dir = first.dir.clone();
            RegistryClient::new(
                offline_registry(Some(dir.clone())).expect("registry"),
                Offline::new(Some(dir)),
                Box::new(move || at),
            )
        },
        suggestions: vec![site()],
        added: false,
        suggests: Arc::default(),
        rows: Vec::new(),
    };
    let new_app = |client| {
        Simulator::new(
            App::new(LogBuffer::default())
                .with_client(SharedClient::new(client))
                .with_scope_offer_file(file.clone()),
        )
    };
    first.sim = new_app(client);
    first.tick();
    assert!(first.screen().contains(OFFER));
    first.sim.key(Key::char('X'));
    assert!(!first.screen().contains("Scope is empty"));
    let text = std::fs::read_to_string(&file).expect("the file");
    assert!(text.contains("app.example.com"), "{text}");

    let again = Rigged {
        inner: {
            let at = datetime!(2026-11-20 12:00 UTC);
            let dir = first.dir.clone();
            RegistryClient::new(
                offline_registry(Some(dir.clone())).expect("registry"),
                Offline::new(Some(dir)),
                Box::new(move || at),
            )
        },
        suggestions: vec![site()],
        added: false,
        suggests: Arc::default(),
        rows: Vec::new(),
    };
    let mut sim = new_app(again);
    sim.event(&Event::Tick);
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(!screen.contains("Scope is empty"), "{}", screen.text());
}

/// bn-e3up: plan 4, "a suggestion colours and filters the view at once".
#[test]
fn the_offer_filters_the_flow_table_to_the_suggested_hosts_and_one_key_undoes_it() {
    let mut rig = rig(vec![site(), cdn()], &["app.example.com", "other.test"]);
    rig.tick();
    rig.sim.event(&Event::Dirty);
    let model = rig.sim.model();
    assert_eq!(
        model.filter().in_force(),
        "host:app.example.com or host:cdn.example.com"
    );
    assert!(model.filter().suggestion_active());
    let screen = rig.sim.screen(SMALL.0, SMALL.1);
    assert!(
        screen.contains("◇ suggestion: host:app.example.com"),
        "{}",
        screen.text()
    );
    assert!(
        screen.contains("F unfilter"),
        "the footer names the key:\n{}",
        screen.text()
    );
    assert!(
        screen.contains(OFFER),
        "the offer stays:\n{}",
        screen.text()
    );
    assert!(
        screen.contains("app.example.com") && !screen.contains("other.test"),
        "{}",
        screen.text()
    );

    // One key shows every flow again; the offer and the colour stay, and a
    // later read does not put the filter back.
    rig.sim.key(Key::char('F'));
    assert_eq!(rig.sim.model().filter().in_force(), "");
    let screen = rig.sim.screen(SMALL.0, SMALL.1);
    assert!(!screen.contains("F unfilter"), "{}", screen.text());
    assert!(!screen.contains("◇ suggestion"), "{}", screen.text());
    assert!(screen.contains(OFFER), "{}", screen.text());
    rig.sim.event(&Event::Dirty);
    let screen = rig.sim.screen(SMALL.0, SMALL.1);
    assert!(
        screen.contains("other.test"),
        "every flow again:\n{}",
        screen.text()
    );
    rig.sim.model().scope_offer().set_poll_every(Duration::ZERO);
    rig.tick();
    rig.tick();
    assert_eq!(rig.sim.model().filter().in_force(), "", "stays off");
}

#[test]
fn the_suggestion_filter_leaves_a_typed_filter_alone_and_goes_when_the_offer_does() {
    // A filter the person set is never replaced.
    let mut rig = rig(vec![site()], &["app.example.com"]);
    rig.sim.key(Key::char('f'));
    rig.sim.type_text("status:5xx");
    rig.sim.key(Key::new(KeyCode::Enter));
    rig.tick();
    assert_eq!(rig.sim.model().filter().in_force(), "status:5xx");
    assert!(!rig.sim.model().filter().suggestion_active());

    // Accepting the offer takes the suggestion's own filter off.
    let mut rig = rig_with_offer_filter();
    rig.sim.key(Key::char('S'));
    rig.sim.key(Key::new(KeyCode::Enter));
    assert_eq!(rig.sim.model().filter().in_force(), "");
    assert!(!rig.sim.model().filter().suggestion_active());
    assert_eq!(rig.audit().len(), 1);
}

fn rig_with_offer_filter() -> Rig {
    let mut rig = rig(vec![site()], &["app.example.com"]);
    rig.tick();
    assert_eq!(rig.sim.model().filter().in_force(), "host:app.example.com");
    rig
}
