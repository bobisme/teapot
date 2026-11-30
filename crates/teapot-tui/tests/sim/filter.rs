//! Filter bar: completion and error pointing.
//!
//! The app runs in the simulator with a client that answers `flows.list`
//! from rows in memory (a tiny stand-in for the store: `host:` terms, `-` and
//! `not`, `--count`, pages with an `after` cursor), so each test sees the
//! same calls the engine would get and the rows the view store ends with.
//!
//! The key-to-paint measure at 100,000 flows is the `#[ignore]`d
//! `key_to_paint_at_100k_flows` (a wall-clock number, so not in the normal
//! run; see WORKER rule 11). The deterministic tests beside it show what a
//! key costs on the UI thread: a parse and a draw, no query for text that
//! does not parse, and one query per change that does.
//!
//! ```text
//! cargo test -p teapot-tui --release --test sim filter::key_to_paint -- --ignored --nocapture
//! ```
//!
//! Owner: bn-13v.

use std::borrow::Cow;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::commands::flows::{FlowCount, FlowRow, FlowsListArgs};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Envelope, Exit, ItemSink};
use teapot_tui::app::App;
use teapot_tui::app::client::{Call, CommandClient, SharedClient};
use teapot_tui::bridge::{Bridge, Feed};
use teapot_tui::overlays::completion::{ValueField, ValueSource};
use teapot_tui::render_backend::{Event, Key, KeyCode, LogBuffer, Screen, Simulator};

use crate::support::{LARGE, SMALL, assert_snapshot};

fn row(id: u64, host: &str) -> FlowRow {
    serde_json::from_value(json!({
        "id": id, "method": "GET", "host": host, "path": format!("/items/{id}"),
        "status": 200, "state": "complete", "started_at": "2026-11-20T12:00:00Z",
        "websocket": false,
    }))
    .expect("a flow row")
}

/// Does `row` match `text`? Enough of the language for these tests: terms
/// `host:X` (the host contains X), negated with `-` or `not`, all must match;
/// any other word matches every row.
fn matches(text: &str, row: &FlowRow) -> bool {
    let host = row.host.as_deref().unwrap_or("");
    let mut negate = false;
    for word in text.split_whitespace() {
        if word.eq_ignore_ascii_case("not") {
            negate = true;
            continue;
        }
        let (neg, term) = word
            .strip_prefix('-')
            .map_or((negate, word), |t| (!negate, t));
        negate = false;
        let hit = term
            .strip_prefix("host:")
            .is_none_or(|want| host.contains(want));
        if hit == neg {
            return false;
        }
    }
    true
}

/// Answers `flows.list` from rows in memory (oldest first), and records
/// every call.
#[derive(Clone, Default)]
struct Store {
    rows: Arc<Vec<FlowRow>>,
    calls: Arc<Mutex<Vec<Call>>>,
}

impl Store {
    fn new(rows: Vec<FlowRow>) -> Self {
        Self {
            rows: Arc::new(rows),
            calls: Arc::default(),
        }
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().expect("lock").clone()
    }

    fn list_calls(&self) -> Vec<FlowsListArgs> {
        self.calls()
            .into_iter()
            .map(|c| {
                assert_eq!(c.command, "flows.list");
                serde_json::from_value(c.args).expect("flows.list args")
            })
            .collect()
    }
}

const fn envelope(value: Value, advice: Vec<Advice>) -> Envelope {
    Envelope {
        key: Cow::Borrowed("flows"),
        value,
        advice,
        exit: Exit::Success,
    }
}

impl CommandClient for Store {
    fn invoke(
        &mut self,
        call: &Call,
        _items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        // bn-2un: the message pane fetches the selected flow; not this fake's
        // business.
        if call.command == "flows.show" {
            return Err(CommandError::usage(
                "no-such-flow",
                "this fake answers flows.list only",
            ));
        }
        self.calls.lock().expect("lock").push(call.clone());
        let args: FlowsListArgs =
            serde_json::from_value(call.args.clone()).expect("flows.list args");
        let text = args.filter.join(" ");
        let hits = self.rows.iter().rev().filter(|r| matches(&text, r));
        if args.count {
            let n = hits.count() as u64;
            let count = FlowCount {
                matched: n,
                at_most: n,
                complete: true,
            };
            return Ok(envelope(serde_json::to_value(count).expect("json"), vec![]));
        }
        let after: Option<u64> = args.after.map(|a| a.parse().expect("an id cursor"));
        let limit = args.limit as usize;
        let mut page: Vec<&FlowRow> = hits
            .filter(|r| after.is_none_or(|a| r.id < a))
            .take(limit + 1)
            .collect();
        let mut advice = vec![];
        if page.len() > limit {
            page.truncate(limit);
            let last = page.last().map_or(0, |r| r.id);
            advice.push(Advice::new(
                AdviceLevel::Info,
                "next-page",
                format!("after {last}"),
            ));
        }
        Ok(envelope(serde_json::to_value(page).expect("json"), advice))
    }
}

struct Rig {
    sim: Simulator<App>,
    feed: Feed,
    store: Store,
}

/// The app with a view store of `capacity` rows holding `rows` (delivered by
/// a Dirty, as the bridge would), and `store` answering queries.
fn rig(rows: Vec<FlowRow>, capacity: usize) -> Rig {
    let store = Store::new(rows.clone());
    let (bridge, feed): (Bridge, Feed) = Bridge::new(capacity);
    feed.commit(rows);
    let app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(SharedClient::new(store.clone()))
        // The fake knows no noise terms; bn-2dne's tests cover them.
        .with_noise_hidden(false);
    let mut sim = Simulator::new(app);
    sim.event(&Event::Dirty);
    Rig { sim, feed, store }
}

fn hosts() -> Vec<FlowRow> {
    [
        "api.example.test",
        "cdn.example.test",
        "example.test",
        "other.test",
        "api.example.test",
    ]
    .iter()
    .zip(1..)
    .map(|(h, id)| row(id, h))
    .collect()
}

fn ids(sim: &Simulator<App>) -> Vec<u64> {
    sim.model().bridge().rows().iter().map(|r| r.id).collect()
}

fn filter_row(screen: &Screen, height: u16) -> String {
    screen.row(height - 3)
}

const fn key(code: KeyCode) -> Key {
    Key::new(code)
}

#[test]
fn f_opens_the_bar_and_host_completes_the_hosts_seen_in_the_project() {
    let mut r = rig(hosts(), 100);
    // The Dirty taught the bar the hosts of the rows the bridge delivered.
    assert_eq!(
        r.sim.model().filter().seen(ValueField::Host),
        [
            "api.example.test",
            "cdn.example.test",
            "example.test",
            "other.test"
        ]
    );
    r.sim.key(Key::char('f'));
    assert!(r.sim.model().filter().is_open());
    r.sim.type_text("host:");
    let screen = r.sim.screen(LARGE.0, LARGE.1);
    for host in [
        "api.example.test",
        "cdn.example.test",
        "example.test",
        "other.test",
    ] {
        assert!(screen.contains(host), "{host} offered\n{}", screen.text());
    }
    // The list sits right above the filter line, under the value (the
    // table above it shows the same hosts in its Host column).
    let (fx, fy) = screen.find("host:").expect("the typed text");
    let under_value = |y: u16| {
        screen
            .row(y)
            .chars()
            .skip(usize::from(fx + 5))
            .collect::<String>()
    };
    assert!(
        under_value(fy - 4).starts_with("api.example.test"),
        "four hosts, just above the line, under the value after `host:`\n{}",
        screen.text()
    );
    assert!(under_value(fy - 1).starts_with("other.test"));
    assert_snapshot("filter_host_completion", &screen);

    // Narrow it, take one with Tab: the filter is applied at once.
    r.sim.type_text("cd");
    let screen = r.sim.screen(SMALL.0, SMALL.1);
    assert!(screen.contains("cdn.example.test") && !screen.contains("other.test"));
    r.sim.key(key(KeyCode::Tab));
    assert_eq!(r.sim.model().filter().text(), "host:cdn.example.test ");
    let applied = r.sim.model().filter().applied().expect("applied");
    assert_eq!(applied.text, "host:cdn.example.test ");
    assert_eq!(ids(&r.sim), [2]);
}

#[test]
fn tab_completes_field_names_after_a_bare_word_and_moves_in_the_list() {
    let mut r = rig(hosts(), 100);
    r.sim.key(Key::char('f'));
    r.sim.type_text("sta");
    let screen = r.sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("status:") && screen.contains("state:"));
    r.sim.key(key(KeyCode::Down));
    r.sim.key(key(KeyCode::Tab));
    assert_eq!(r.sim.model().filter().text(), "state:");
    // `state:` offers the flow states.
    r.sim.type_text("li");
    r.sim.key(key(KeyCode::Tab));
    assert_eq!(r.sim.model().filter().text(), "state:live ");
}

#[test]
fn a_misspelt_field_is_marked_at_its_token_and_the_nearest_field_suggested() {
    let mut r = rig(hosts(), 100);
    r.sim.key(Key::char('f'));
    r.sim.type_text("host:api.example.test stauts:5xx");
    for (w, h) in [SMALL, LARGE] {
        let screen = r.sim.screen(w, h);
        let line = filter_row(&screen, h);
        let at = line.find("stauts").expect("the text is on the filter line");
        let carets = screen.row(h - 2);
        assert_eq!(
            carets.find('^'),
            Some(at),
            "carets start under the token\n{line}\n{carets}"
        );
        assert!(carets.contains("^^^^^^ unknown field `stauts`"), "{carets}");
        let help = screen.row(h - 1);
        assert!(help.contains("did you mean `status`?"), "{help}");
        if (w, h) == SMALL {
            assert_snapshot("filter_error_small", &screen);
        }
    }
    let error = r.sim.model().filter().error().expect("an error");
    assert_eq!(error.kind.suggestion(), Some("status"));
    // The filter in force is the last text that parsed (a bare word is a
    // search); Enter does not close the bar while the text has an error.
    let applied = r.sim.model().filter().applied().expect("applied");
    assert_eq!(applied.text, "host:api.example.test stauts");
    r.sim.key(key(KeyCode::Enter));
    assert!(r.sim.model().filter().is_open());
    // Fixing it applies it.
    for _ in 0.."stauts:5xx".len() {
        r.sim.key(key(KeyCode::Backspace));
    }
    r.sim.type_text("-host:api");
    assert!(r.sim.model().filter().error().is_none());
}

#[test]
fn each_change_rebuilds_the_store_through_flows_list_with_counts() {
    let mut r = rig(hosts(), 100);
    r.sim.key(Key::char('f'));
    r.sim.type_text("host:api.example.test");
    // `host:api.example.tes` and shorter also parsed and ran; look at the last.
    let calls = r.store.list_calls();
    let last: Vec<&FlowsListArgs> = calls.iter().rev().take(3).collect();
    assert!(last[2].count && last[2].filter == ["host:api.example.test"]);
    assert!(
        last[1].count && last[1].filter.is_empty(),
        "the project's total"
    );
    assert!(!last[0].count && last[0].filter == ["host:api.example.test"]);
    assert_eq!(last[0].limit, 100, "no more than the store holds");
    assert_eq!(ids(&r.sim), [1, 5], "oldest first, only the matches");
    r.sim.key(key(KeyCode::Enter));
    assert!(!r.sim.model().filter().is_open());
    r.sim.event(&Event::Dirty);
    let screen = r.sim.screen(SMALL.0, SMALL.1);
    let line = filter_row(&screen, SMALL.1);
    assert!(line.contains("filter: host:api.example.test"), "{line}");
    assert!(line.contains("2 shown"), "{line}");
    assert!(!line.contains("hidden"), "{line}");
    assert_eq!(r.sim.model().filter().history(), ["host:api.example.test"]);
    let applied = r.sim.model().filter().applied().expect("applied");
    assert_eq!((applied.matched.matched, applied.total.matched), (2, 5));
}

#[test]
fn both_minus_and_not_negate() {
    for text in ["-host:example.test", "not host:example.test"] {
        let mut r = rig(hosts(), 100);
        r.sim.key(Key::char('f'));
        r.sim.type_text(text);
        assert!(r.sim.model().filter().error().is_none(), "{text}");
        assert_eq!(ids(&r.sim), [4], "{text}");
        let last = r.store.list_calls().pop().expect("a call");
        assert_eq!(last.filter, [text]);
    }
}

#[test]
fn ctrl_u_clears_the_filter_and_other_views_hide_the_filter_line() {
    let mut r = rig(hosts(), 100);
    r.sim.key(Key::char('f'));
    r.sim.type_text("host:other.test");
    r.sim.key(key(KeyCode::Enter));
    assert_eq!(ids(&r.sim), [4]);
    r.sim.key(Key::char('2'));
    let screen = r.sim.screen(SMALL.0, SMALL.1);
    assert!(
        !screen.contains("filter: host:other.test"),
        "{}",
        screen.text()
    );
    r.sim.key(Key::char('1'));
    r.sim.key(Key::char('f'));
    r.sim.key(Key::ctrl('u'));
    assert_eq!(r.sim.model().filter().text(), "");
    assert_eq!(ids(&r.sim).len(), 5);
}

#[test]
fn escape_puts_back_the_filter_from_before_and_up_recalls_history() {
    let mut r = rig(hosts(), 100);
    r.sim.key(Key::char('f'));
    r.sim.type_text("host:other.test");
    r.sim.key(key(KeyCode::Enter));
    assert_eq!(ids(&r.sim), [4]);
    // `/` starts a new, empty search; Escape twice (list, then bar) cancels.
    r.sim.key(Key::char('/'));
    assert_eq!(r.sim.model().filter().text(), "");
    r.sim.type_text("host:cdn");
    assert_eq!(ids(&r.sim), [2]);
    r.sim.key(key(KeyCode::Esc));
    assert!(
        r.sim.model().filter().is_open(),
        "the first Escape hides the list"
    );
    r.sim.key(key(KeyCode::Esc));
    assert!(!r.sim.model().filter().is_open());
    assert_eq!(
        ids(&r.sim),
        [4],
        "the store is rebuilt for the filter from before"
    );
    let applied = r.sim.model().filter().applied().expect("applied");
    assert_eq!(applied.text, "host:other.test");
    // History: Up in an empty search recalls the last kept filter.
    r.sim.key(Key::char('/'));
    r.sim.key(key(KeyCode::Up));
    assert_eq!(r.sim.model().filter().text(), "host:other.test");
}

#[test]
fn a_filter_is_loaded_page_by_page_up_to_the_store_capacity_newest_kept() {
    let rows: Vec<FlowRow> = (1..=2_500).map(|id| row(id, "app.example.test")).collect();
    let mut r = rig(rows, 2_000);
    r.sim.key(Key::char('f'));
    r.sim.type_text("host:app.example.test");
    let pages: Vec<FlowsListArgs> = r
        .store
        .list_calls()
        .into_iter()
        .filter(|a| !a.count && a.filter == ["host:app.example.test"])
        .collect();
    let afters: Vec<Option<&str>> = pages.iter().map(|a| a.after.as_deref()).collect();
    assert_eq!(afters, [None, Some("1501")], "two pages of 1,000");
    let held = ids(&r.sim);
    assert_eq!(held.len(), 2_000);
    assert_eq!((held[0], held[1_999]), (501, 2_500));
    r.sim.event(&Event::Dirty);
    let screen = r.sim.screen(LARGE.0, LARGE.1);
    assert!(
        filter_row(&screen, LARGE.1).contains("2,000 shown of 2,500"),
        "{}",
        filter_row(&screen, LARGE.1)
    );
    drop(r.feed);
}

#[test]
fn text_that_does_not_parse_sends_no_query_and_leaves_the_store_alone() {
    let rows: Vec<FlowRow> = (1..=100_000)
        .map(|id| row(id, "app.example.test"))
        .collect();
    let mut r = rig(rows, 100_000);
    let before = r.sim.model().bridge().allocated();
    r.sim.key(Key::char('f'));
    let calls = r.store.calls().len();
    // No prefix of these parses, and the empty text after the Backspaces is
    // the filter in force already.
    for text in ["(", "\"", ")", "(("] {
        r.sim.type_text(text);
        assert!(r.sim.model().filter().error().is_some(), "{text}");
        for _ in 0..text.len() {
            r.sim.key(key(KeyCode::Backspace));
        }
    }
    assert_eq!(r.store.calls().len(), calls);
    assert_eq!(r.sim.model().bridge().rows().len(), 100_000);
    assert_eq!(r.sim.model().bridge().allocated(), before);
}

#[test]
fn with_no_engine_the_bar_says_so_and_keeps_the_store() {
    let (bridge, feed) = Bridge::new(10);
    feed.commit(hosts());
    let mut sim = Simulator::new(App::new(LogBuffer::default()).with_bridge(bridge));
    sim.event(&Event::Dirty);
    sim.key(Key::char('f'));
    sim.type_text("host:other.test");
    sim.key(key(KeyCode::Enter));
    let screen = sim.screen(SMALL.0, SMALL.1);
    let line = filter_row(&screen, SMALL.1);
    assert!(line.contains("filter: host:other.test"), "{line}");
    assert!(line.contains("no engine is connected"), "{line}");
    assert_eq!(sim.model().bridge().rows().len(), 5);
}

/// Key-to-paint with 100,000 flows in the view store, on the UI thread:
/// each key typed into the bar (parse, state, the bar's draw) and a full
/// frame at 160x48. With no client the query is not run here; the worker's
/// cost (rebuilding the store for a filter that matches all 100,000 flows,
/// through `flows.list` pages answered from memory) is timed after it and
/// printed: that is how long the table takes to show the new rows, not the
/// key's latency.
#[test]
#[ignore = "wall-clock measure; run alone with --release"]
fn key_to_paint_at_100k_flows() {
    let rows: Vec<FlowRow> = (1..=100_000)
        .map(|id| row(id, "app.example.test"))
        .collect();
    let (bridge, feed) = Bridge::new(100_000);
    feed.commit(rows.clone());
    let mut sim = Simulator::new(App::new(LogBuffer::default()).with_bridge(bridge));
    sim.event(&Event::Dirty);
    sim.key(Key::char('f'));
    let text = "host:app.example.test status:5xx -host:x (method:post or not is:replay) ";
    let mut times = Vec::new();
    for _ in 0..5 {
        for c in text.chars() {
            let t = Instant::now();
            sim.key(Key::char(c));
            let _ = sim.screen(LARGE.0, LARGE.1);
            times.push(t.elapsed());
        }
        for _ in 0..text.len() {
            sim.key(key(KeyCode::Backspace));
        }
    }
    times.sort();
    let p95 = times[times.len() * 95 / 100];
    let max = times[times.len() - 1];
    println!(
        "key-to-paint at 100k flows: p95 {p95:?}, max {max:?}, n {}",
        times.len()
    );

    let mut r = rig(rows, 100_000);
    r.sim.key(Key::char('f'));
    r.sim.type_text("host:app.example.tes");
    let t = Instant::now();
    r.sim.key(Key::char('t'));
    let rebuild = t.elapsed();
    assert_eq!(r.sim.model().bridge().rows().len(), 100_000);
    println!("store rebuilt for 100,000 matches (worker side): {rebuild:?}");
    assert!(p95 < Duration::from_millis(50), "p95 {p95:?}");
}

/// Tags from a value source, counting how often it is asked.
#[derive(Clone, Default)]
struct Tags(Arc<Mutex<u32>>);

impl ValueSource for Tags {
    fn values(&self, field: ValueField, _max: usize) -> Result<Vec<String>, String> {
        *self.0.lock().expect("lock") += 1;
        Ok(match field {
            ValueField::Tag => vec!["todo".into(), "triage".into(), "browser-own".into()],
            _ => Vec::new(),
        })
    }
}

#[test]
fn tag_completes_from_the_value_source_asked_again_after_a_dirty() {
    let tags = Tags::default();
    let store = Store::new(hosts());
    let (bridge, _feed) = Bridge::new(100);
    let app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(SharedClient::new(store.clone()))
        .with_noise_hidden(false)
        .with_filter_values(tags.clone());
    let mut sim = Simulator::new(app);
    sim.key(Key::char('f'));
    sim.type_text("tag:t");
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(
        screen.contains("todo") && screen.contains("triage"),
        "{}",
        screen.text()
    );
    assert!(!screen.contains("browser-own"));
    sim.type_text("o");
    assert_eq!(
        *tags.0.lock().expect("lock"),
        1,
        "cached while no Dirty came"
    );
    sim.key(key(KeyCode::Tab));
    assert_eq!(sim.model().filter().text(), "tag:todo ");
    let last = store.list_calls().pop().expect("a call");
    assert_eq!(last.filter, ["tag:todo "]);
    sim.event(&Event::Dirty);
    sim.type_text("tag:b");
    assert_eq!(
        *tags.0.lock().expect("lock"),
        2,
        "asked again after a Dirty"
    );
    assert!(sim.screen(SMALL.0, SMALL.1).contains("browser-own"));
}
