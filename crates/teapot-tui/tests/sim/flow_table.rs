//! Flow table tests: header-click sort, snapshot with in-scope, replay and
//! intercepted rows, keys and the wheel, follow, and drawing O(rows on
//! screen) at 100,000 rows.
//!
//! The key-to-paint bench at 100,000 rows with 5,000 flows a second arriving
//! is `#[ignore]`d (wall clock):
//!
//! ```text
//! cargo test -p teapot-tui --release --test sim flow_table::key_to_paint -- --ignored --nocapture
//! ```
//!
//! Owner: bn-3gx.

use std::time::{Duration, Instant};

use teapot_api::commands::flows::FlowRow;
use teapot_tui::app::{App, Msg};
use teapot_tui::bridge::{Bridge, Feed};
use teapot_tui::render_backend::{
    Attrs, Cmd, Color, Event, Key, KeyCode, LogBuffer, Model, Mouse, MouseKind, Screen, Simulator,
    Surface,
};
use teapot_tui::views::flows::table::{Dir, Sort, SortKey};

use super::support::{LARGE, SMALL, assert_snapshot};

/// The app with only the Flows view on screen (the shell, bn-2kd, will put
/// it under the header): keys, mouse and Dirty go through `App::update`.
struct FlowsOnly(App);

impl Model for FlowsOnly {
    type Msg = Msg;

    fn update(&mut self, msg: Msg) -> Cmd<Msg> {
        self.0.update(msg)
    }

    fn view(&self, surface: &mut Surface<'_, '_>) {
        let area = surface.area();
        self.0.draw_flows(surface, area);
    }
}

fn sim(capacity: usize) -> (Simulator<FlowsOnly>, Feed) {
    let (bridge, feed) = Bridge::new(capacity);
    let app = App::new(LogBuffer::default()).with_bridge(bridge);
    (Simulator::new(FlowsOnly(app)), feed)
}

fn flow(id: u64) -> serde_json::Value {
    serde_json::json!({
        "id": id, "state": "complete", "started_at": "2026-11-20T10:00:00Z",
        "websocket": false, "method": "GET", "scheme": "https", "host": "example.com",
        "port": 443, "path": format!("/item/{id}"), "status": 200, "size": "1.2kb",
        "length": 1234, "type": "json", "time": "83ms", "time_ms": 83,
        "in_scope": false, "origin": "proxy",
    })
}

fn row(value: serde_json::Value) -> FlowRow {
    serde_json::from_value(value).expect("a flow row")
}

fn with(id: u64, change: impl FnOnce(&mut serde_json::Value)) -> FlowRow {
    let mut v = flow(id);
    change(&mut v);
    row(v)
}

/// Commits `rows` and hands the app the Dirty the bridge would send.
fn arrive(sim: &mut Simulator<FlowsOnly>, feed: &Feed, rows: Vec<FlowRow>) {
    feed.commit(rows);
    sim.event(&Event::Dirty);
}

fn key(sim: &mut Simulator<FlowsOnly>, code: KeyCode) {
    sim.key(Key::new(code));
}

/// The ids in the `#` column, top to bottom (rows start under the header).
fn ids(screen: &Screen, rows: u16) -> Vec<u64> {
    (1..rows)
        .filter_map(|y| {
            screen
                .row(y)
                .split_whitespace()
                .find_map(|w| w.split('↻').next().and_then(|n| n.parse().ok()))
        })
        .collect()
}

#[test]
fn a_click_on_the_status_header_sorts_by_status_as_a_number() {
    let (mut sim, feed) = sim(100);
    // As text these sort 1000, 200, 404, 500, 99; as numbers 99 first.
    let statuses = [(1, 200), (2, 99), (3, 1000), (4, 404), (5, 500), (6, 200)];
    arrive(
        &mut sim,
        &feed,
        statuses
            .iter()
            .map(|&(id, s)| with(id, |v| v["status"] = s.into()))
            .collect(),
    );
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert_eq!(ids(&screen, 7), [1, 2, 3, 4, 5, 6], "arrival order first");

    let (x, y) = screen.find(" St ").expect("the status header");
    sim.click(x + 1, y);
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert_eq!(
        sim.model().0.flows().table().sort(),
        Sort::By(SortKey::Status, Dir::Asc)
    );
    assert!(screen.contains("St▲"));
    assert_eq!(
        ids(&screen, 7),
        [2, 1, 6, 4, 5, 3],
        "99 < 200 = 200 < 404 < 500 < 1000"
    );

    let (x, y) = screen.find("St▲").expect("the sorted header");
    sim.click(x, y);
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert_eq!(
        ids(&screen, 7),
        [3, 5, 4, 6, 1, 2],
        "descending; ties by flow id, highest first, as in flows list (bn-1y28)"
    );

    sim.click(x, y);
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert_eq!(sim.model().0.flows().table().sort(), Sort::Arrival);
    assert_eq!(ids(&screen, 7), [1, 2, 3, 4, 5, 6]);
}

#[test]
fn snapshot_with_in_scope_replay_and_intercepted_rows() {
    let (mut sim, feed) = sim(100);
    let rows = vec![
        with(1, |v| v["in_scope"] = true.into()),
        with(2, |v| {
            v["in_scope"] = true.into();
            v["host"] = "api.example.com".into();
            v["method"] = "POST".into();
            v["path"] = "/v1/orders".into();
            v["status"] = 500.into();
        }),
        with(3, |v| {
            v["host"] = "cdn.other.net".into();
            v["path"] = "/app.js".into();
            v["type"] = "js".into();
        }),
        with(4, |v| {
            v["parent"] = 2.into();
            v["origin"] = "replay".into();
            v["in_scope"] = true.into();
            v["host"] = "api.example.com".into();
            v["method"] = "POST".into();
            v["path"] = "/v1/orders".into();
            v["status"] = 201.into();
        }),
        with(5, |v| {
            v["state"] = "intercepted".into();
            v["status"] = serde_json::Value::Null;
            v["size"] = serde_json::Value::Null;
            v["time"] = serde_json::Value::Null;
            v["path"] = "/login".into();
        }),
        with(6, |v| {
            v["state"] = "error".into();
            v["status"] = serde_json::Value::Null;
            v["host"] = "tracker.other.net".into();
            v["path"] = "/p\x1b[2J".into();
        }),
    ];
    arrive(&mut sim, &feed, rows);
    // Mark #2 and leave #4 selected.
    key(&mut sim, KeyCode::Up);
    key(&mut sim, KeyCode::Up);
    key(&mut sim, KeyCode::Up);
    key(&mut sim, KeyCode::Up);
    sim.key(Key::char(' '));
    key(&mut sim, KeyCode::Down);
    key(&mut sim, KeyCode::Down);
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert_snapshot("flow_table_160x48", &screen);
    assert_eq!(sim.model().0.selected_flow(), Some(4));
    assert_eq!(sim.model().0.marked_flows(), [2]);

    // In scope: the marker and the host's colour; out of scope: neither.
    let (x, y) = screen.find(" api.example.com ").expect("an in-scope host");
    assert_eq!(
        screen.style_at(x + 1, y).and_then(|s| s.fg),
        Some(Color::GREEN)
    );
    assert!(screen.row(y).contains('●'));
    let (x, y) = screen
        .find(" cdn.other.net ")
        .expect("an out-of-scope host");
    assert_ne!(
        screen.style_at(x + 1, y).and_then(|s| s.fg),
        Some(Color::GREEN)
    );
    assert!(!screen.row(y).contains('●'));
    // The replay shows its parent; the intercepted row is highlighted.
    assert!(screen.contains("4↻2"));
    let (x, y) = screen.find("/login").expect("the intercepted row");
    assert_eq!(
        screen.style_at(x, y).and_then(|s| s.fg),
        Some(Color::YELLOW)
    );
    assert!(screen.row(y).contains('‖'));
    // Captured control bytes are not drawn as such.
    assert!(!screen.text().contains('\x1b'));

    let screen = sim.screen(SMALL.0, SMALL.1);
    assert_snapshot("flow_table_80x24", &screen);
}

/// bn-1mdh: a reload replaces the store (new sequence numbers) from the
/// feed's thread at any time; a frame drawn before its Dirty arrives still
/// shows the rows and the selection, not an empty table, and a key acts on
/// those rows. Seen in the simulator against a real engine: the scope
/// watcher's reload landed between the last Dirty and the draw (the table
/// empty) or a key (the selection lost).
#[test]
fn between_a_reload_and_its_dirty_the_rows_are_drawn_and_keys_act_on_them() {
    let (mut sim, feed) = sim(100);
    arrive(&mut sim, &feed, (1..=3).map(|id| row(flow(id))).collect());
    key(&mut sim, KeyCode::Up);
    assert_eq!(sim.model().0.selected_flow(), Some(2));
    // The reload, with no Dirty handled after it.
    feed.replace((1..=3).map(|id| row(flow(id))).collect());
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert_eq!(ids(&screen, LARGE.1), [1, 2, 3], "{}", screen.text());
    assert!(!screen.contains("No flow selected"), "{}", screen.text());
    // Its Dirty: the same rows, the same selection.
    sim.event(&Event::Dirty);
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert_eq!(ids(&screen, LARGE.1), [1, 2, 3], "{}", screen.text());
    assert_eq!(sim.model().0.selected_flow(), Some(2));

    // A key between a reload and its Dirty acts on the rows on screen: the
    // selection moves from #2 to #1, it is not lost.
    feed.replace((1..=3).map(|id| row(flow(id))).collect());
    key(&mut sim, KeyCode::Up);
    assert_eq!(sim.model().0.selected_flow(), Some(1));

    // Sorted (`o`), the same: a reload with one more row, drawn before its
    // Dirty.
    sim.key(Key::char('o'));
    feed.replace((1..=4).map(|id| row(flow(id))).collect());
    let screen = sim.screen(LARGE.0, LARGE.1);
    let mut shown = ids(&screen, LARGE.1);
    shown.sort_unstable();
    assert_eq!(shown, [1, 2, 3, 4], "{}", screen.text());
}

#[test]
fn keys_and_the_wheel_move_the_selection_and_end_follows_again() {
    let (mut sim, feed) = sim(1_000);
    arrive(&mut sim, &feed, (1..=200).map(|i| row(flow(i))).collect());
    let app = |sim: &Simulator<FlowsOnly>| sim.model().0.selected_flow();
    assert_eq!(app(&sim), Some(200), "follows the tail");
    sim.screen(LARGE.0, LARGE.1);
    sim.key(Key::char('k'));
    assert_eq!(app(&sim), Some(199));
    key(&mut sim, KeyCode::Home);
    assert_eq!(app(&sim), Some(1));
    key(&mut sim, KeyCode::PageDown);
    // 47 rows of list at 160x48: a page is 46 rows.
    assert_eq!(app(&sim), Some(47));
    sim.key(Key::char('j'));
    assert_eq!(app(&sim), Some(48));
    let screen = sim.screen(LARGE.0, LARGE.1);
    // The list scrolled only as far as keeping #48 in view needs: it is the top row.
    assert!(screen.row(1).contains("/item/48 "));
    let (x, y) = screen.find("/item/60 ").expect("a row on screen");
    sim.event(&Event::Mouse(Mouse::new(MouseKind::ScrollDown, x, y)));
    assert_eq!(app(&sim), Some(51), "a wheel notch is three rows");
    let screen = sim.screen(LARGE.0, LARGE.1);
    let (x, y) = screen.find("/item/55 ").expect("a row on screen");
    sim.click(x, y);
    assert_eq!(app(&sim), Some(55));
    arrive(&mut sim, &feed, vec![row(flow(201))]);
    assert_eq!(app(&sim), Some(55), "not following");
    sim.key(Key::char('G'));
    assert_eq!(app(&sim), Some(201));
    arrive(&mut sim, &feed, vec![row(flow(202))]);
    assert_eq!(app(&sim), Some(202), "following again");
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("/item/202"));
}

#[test]
fn the_selection_stays_on_its_flow_as_the_store_trims_its_front() {
    let (mut sim, feed) = sim(100);
    arrive(&mut sim, &feed, (1..=100).map(|i| row(flow(i))).collect());
    key(&mut sim, KeyCode::Home);
    for _ in 0..60 {
        sim.key(Key::char('j'));
    }
    assert_eq!(sim.model().0.selected_flow(), Some(61));
    // Past the high-water mark the store drops its oldest rows.
    arrive(&mut sim, &feed, (101..=130).map(|i| row(flow(i))).collect());
    assert_eq!(sim.model().0.selected_flow(), Some(61));
    assert_eq!(sim.model().0.selected_row().map(|r| r.id), Some(61));
    let screen = sim.screen(LARGE.0, LARGE.1);
    let (x, y) = screen.find(" /item/61 ").expect("still on screen");
    let style = screen.style_at(x, y).expect("a cell");
    assert!(style.attrs.contains(Attrs::REVERSE), "drawn selected");
}

#[test]
fn drawing_builds_only_the_rows_on_screen_at_100_000_rows() {
    let (mut sim, feed) = sim(100_000);
    for chunk in 0..10u64 {
        arrive(
            &mut sim,
            &feed,
            (chunk * 10_000 + 1..=(chunk + 1) * 10_000)
                .map(|i| row(flow(i)))
                .collect(),
        );
    }
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("/item/100000"));
    let table = sim.model().0.flows().table();
    assert_eq!(table.len(), 100_000);
    assert_eq!(
        table.rows_built(),
        usize::from(LARGE.1) - 1,
        "one per screen row"
    );
    // Sorted, the same.
    sim.key(Key::char('o'));
    sim.key(Key::char('O'));
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("#▼"));
    assert_eq!(
        sim.model().0.flows().table().rows_built(),
        usize::from(LARGE.1) - 1
    );
}

/// Key-to-paint at 100,000 rows with 5,000 flows a second arriving, in
/// process: each key comes after 33 ms worth of flows (165, one tick of the
/// adaptive tick) and their Dirty; the time is Dirty + key + full frame at
/// 160x48. The pty measurement (spike 2 harness against the real binary)
/// needs `bin/tui.rs` (bn-1nb).
#[test]
#[ignore = "wall-clock bench; run with --release --ignored --nocapture"]
fn key_to_paint() {
    let (mut sim, feed) = sim(100_000);
    for chunk in 0..10u64 {
        feed.commit(
            (chunk * 10_000 + 1..=(chunk + 1) * 10_000)
                .map(|i| row(flow(i)))
                .collect(),
        );
    }
    sim.event(&Event::Dirty);
    sim.screen(LARGE.0, LARGE.1);
    let mut next = 100_001;
    let mut run = |sim: &mut Simulator<FlowsOnly>, keys: &[Key], n: usize| {
        let mut samples = Vec::with_capacity(n);
        for i in 0..n {
            feed.commit((next..next + 165).map(|id| row(flow(id))).collect());
            next += 165;
            let start = Instant::now();
            sim.event(&Event::Dirty);
            sim.key(keys[i % keys.len()]);
            sim.screen(LARGE.0, LARGE.1);
            samples.push(start.elapsed());
        }
        samples.sort_unstable();
        let at = |q: usize| samples[(samples.len() * q / 100).min(samples.len() - 1)];
        (at(50), at(95), at(99))
    };
    let cursor = [Key::new(KeyCode::Up), Key::new(KeyCode::Down)];
    let (p50, p95, p99) = run(&mut sim, &cursor, 400);
    println!("arrival order: p50 {p50:?} p95 {p95:?} p99 {p99:?}");
    assert!(p95 < Duration::from_millis(50));
    sim.key(Key::char('o'));
    sim.key(Key::char('o'));
    let (p50, p95, p99) = run(&mut sim, &cursor, 400);
    println!("sorted by status: p50 {p50:?} p95 {p95:?} p99 {p99:?}");
    assert!(p95 < Duration::from_millis(50));
}

#[test]
fn the_cursor_moving_publishes_the_selection_and_origin_shows() {
    let (mut sim, feed) = sim(100);
    arrive(
        &mut sim,
        &feed,
        vec![with(1, |_| {}), with(2, |v| v["origin"] = "script".into())],
    );
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("2·script"), "{}", screen.text());
    assert_eq!(sim.model().0.selected_flow(), Some(2));
}

/// bn-3ov1: one split boundary between the table and the message pane, with
/// and without a scrollbar, narrow and wide. The divider is the one `│`
/// column; the scrollbar draws its thumb beside it and no second track.
#[test]
fn one_divider_separates_the_table_and_the_pane_with_and_without_a_scrollbar() {
    for (w, h) in [SMALL, LARGE] {
        for (count, overflows) in [(3_u64, false), (200, true)] {
            let (mut sim, feed) = sim(1000);
            arrive(
                &mut sim,
                &feed,
                (1..=count).map(|id| row(flow(id))).collect(),
            );
            let screen = sim.screen(w, h);
            let text = screen.text();
            assert!(!text.contains("││"), "{w}x{h} {count}: {text}");
            assert!(!text.contains("│█│"), "{w}x{h} {count}: {text}");
            // The divider column draws on every row of the body.
            let divider_rows = (0..h)
                .filter(|&y| screen.row(y).chars().filter(|&c| c == '│').count() >= 1)
                .count();
            assert!(divider_rows >= usize::from(h) - 2, "{w}x{h}: {text}");
            let thumbs = (0..h).filter(|&y| screen.row(y).contains("█│")).count();
            if overflows {
                assert!(thumbs >= 1, "a thumb beside the divider {w}x{h}: {text}");
            } else {
                assert_eq!(thumbs, 0, "no scrollbar without overflow {w}x{h}: {text}");
            }
        }
    }
}

/// bn-drg4: a GraphQL request says its operation after the path, so the
/// calls of an app with one `/graphql` path can be told apart. Other rows
/// are unchanged.
#[test]
fn a_graphql_row_shows_its_operation_after_the_path() {
    let (mut sim, feed) = sim(100);
    let graphql = |id: u64, op: &str| {
        with(id, |v| {
            v["method"] = "POST".into();
            v["path"] = "/graphql".into();
            v["graphql"] = op.into();
        })
    };
    arrive(
        &mut sim,
        &feed,
        vec![
            graphql(1, "mutation Login"),
            graphql(2, "query Feed"),
            with(3, |v| v["path"] = "/v1/orders".into()),
            // Control characters in an operation never reach the screen.
            graphql(4, "query A\u{1b}[2Jb"),
        ],
    );
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert_snapshot("flow_table_graphql_160x48", &screen);
    let text = screen.text();
    assert!(text.contains("/graphql  mutation Login"), "{text}");
    assert!(text.contains("/graphql  query Feed"), "{text}");
    let (_, y) = screen.find("/v1/orders").expect("the plain row");
    assert!(!screen.row(y).contains("query"), "no suffix off GraphQL");
    assert!(!text.contains('\u{1b}'), "{text}");
    // At 80 columns the row still draws and the path leads.
    let small = sim.screen(SMALL.0, SMALL.1);
    assert!(small.contains("/graphql"), "{}", small.text());
}
