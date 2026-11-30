//! Simulator tests of the Sitemap view. Owner: bn-1ygk (M4,
//! notes/m4-layout.md).
//!
//! The command client is the real offline registry over a project whose
//! site map rows are written directly (as `cli-tests/sitemap.rs` does; the
//! follower that fills them is bn-2de1's), so `sitemap show` is the real
//! handler with its real `--path`, `--depth`, `--limit` and fold rules. Only
//! `flows list shape:<key>` is answered by the stand-in, from flows in memory
//! (the store has no flows here), with the real paging advice.
//!
//! Covered: the tree from a fixture at 80x24 and 160x48 (snapshots); open
//! by key and by a click on the expander; a folded directory opened with
//! `--all`; the flows pane following the selection only once it settles;
//! the filter key setting the Flows filter to `shape:<key>`; Enter on a flow
//! opening it in Flows; the out-of-scope toggle and the header's words; a
//! refresh on Dirty asking only what is open and keeping the selection by
//! identity; hostile hosts, paths and operations never reaching the screen
//! as control or bidi characters; and a 30,000-node host whose rows held and
//! queries sent stay bounded.

use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::commands::flows::{FlowCount, FlowRow, FlowsListArgs};
use teapot_api::commands::sitemap::SitemapShowArgs;
use teapot_api::registry::{
    Advice, AdviceLevel, Client, ClientKind, CollectItems, CommandError, Envelope, Exit, ItemSink,
    Request,
};
use teapot_engine::commands::{Offline, offline_registry};
use teapot_store::project::ProjectDir;
use teapot_tui::app::App;
use teapot_tui::app::client::{Call, CommandClient, RegistryClient, SharedClient};
use teapot_tui::bridge::{Bridge, Feed};
use teapot_tui::render_backend::{Event, Key, KeyCode, LogBuffer, Screen, Simulator};
use teapot_tui::views::View;
use teapot_tui::views::sitemap::{EXPAND_LIMIT, Kind, MAX_HELD, NodeIdent, Pane, ROOT_LIMIT};
use time::macros::datetime;

use crate::support::{LARGE, SMALL, assert_snapshot};

fn block_on<F: Future>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match pin!(future).poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("a handler waited"),
    }
}

// ---- the site map rows ----------------------------------------------------------

/// One row of `sitemap_nodes`.
#[derive(Clone)]
struct N {
    host: String,
    scheme: &'static str,
    port: u16,
    method: &'static str,
    template: String,
    operation: Option<String>,
    count: u32,
    refused: u32,
    blocked: u32,
    statuses: &'static str,
    content_types: String,
    origins: &'static str,
    in_scope: Option<u8>,
}

fn n(host: &str, method: &'static str, template: &str) -> N {
    N {
        host: host.to_owned(),
        scheme: "https",
        port: 443,
        method,
        template: template.to_owned(),
        operation: None,
        count: 1,
        refused: 0,
        blocked: 0,
        statuses: r#"{"200":1}"#,
        content_types: r#"["text/html"]"#.to_owned(),
        origins: r#"["proxy"]"#,
        in_scope: Some(1),
    }
}

fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

/// The shape key of node number `i`.
fn key(i: usize) -> String {
    format!("s1-{i:032x}")
}

fn insert_sql(sql: &mut String, i: usize, node: &N) {
    use std::fmt::Write as _;
    let operation = node
        .operation
        .as_deref()
        .map_or_else(|| "NULL".to_owned(), quote);
    let scope = node
        .in_scope
        .map_or_else(|| "NULL".to_owned(), |s| s.to_string());
    let _ = writeln!(
        sql,
        "INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template, operation, \
         first_at, last_at, count, refused, blocked, statuses, content_types, origins, sessions, \
         in_scope) VALUES ({}, {}, {}, {}, {}, {}, {operation}, 1763719200000000000, \
         1763722800000000000, {}, {}, {}, {}, {}, {}, '[]', {scope});",
        quote(&key(i)),
        quote(node.scheme),
        quote(&node.host),
        node.port,
        quote(node.method),
        quote(&node.template),
        node.count,
        node.refused,
        node.blocked,
        quote(node.statuses),
        quote(&node.content_types),
        quote(node.origins),
    );
}

/// The shop: an in-scope shop with an API and 25 users, an out-of-scope ad
/// host, a host never judged.
fn shop() -> Vec<N> {
    let mut nodes = vec![
        n("shop.test", "GET", "/"),
        n("shop.test", "GET", "/login"),
        n("shop.test", "POST", "/login"),
        n("shop.test", "GET", "/api/orders"),
        N {
            count: 12,
            refused: 2,
            blocked: 1,
            statuses: r#"{"200":10,"404":2}"#,
            ..n("shop.test", "GET", "/api/orders/{id}")
        },
        n("shop.test", "DELETE", "/api/orders/{id}"),
        n("shop.test", "GET", "/api/cart"),
        N {
            in_scope: Some(0),
            ..n("ads.test", "GET", "/pixel")
        },
        N {
            scheme: "http",
            port: 8080,
            in_scope: None,
            ..n("new.test", "GET", "/health")
        },
    ];
    for i in 0..25 {
        nodes.push(n("shop.test", "GET", &format!("/users/u{i:02}")));
    }
    nodes
}

/// The index of the node `method template` in `nodes` (its shape key is
/// `key(index)`).
fn index_of(nodes: &[N], method: &str, template: &str) -> usize {
    nodes
        .iter()
        .position(|n| n.method == method && n.template == template)
        .expect("a node of the fixture")
}

// ---- the engine stand-in ---------------------------------------------------------

/// The real offline registry, except `flows list shape:<key>`, which is
/// answered from `flows`; every call is recorded.
#[derive(Clone)]
struct Engine {
    inner: Arc<Mutex<RegistryClient<Offline>>>,
    flows: Arc<Vec<(String, FlowRow)>>,
    calls: Arc<Mutex<Vec<Call>>>,
}

fn envelope(value: Value, advice: Vec<Advice>) -> Envelope {
    Envelope {
        key: "flows".into(),
        value,
        advice,
        exit: Exit::Success,
    }
}

impl Engine {
    fn calls(&self) -> Vec<Call> {
        self.calls.lock().expect("lock").clone()
    }

    /// The `sitemap show` calls, as their arguments.
    fn sitemap_calls(&self) -> Vec<SitemapShowArgs> {
        self.calls()
            .into_iter()
            .filter(|c| c.command == "sitemap.show")
            .map(|c| serde_json::from_value(c.args).expect("sitemap.show args"))
            .collect()
    }

    /// The `flows list` calls that name a shape.
    fn shape_calls(&self) -> Vec<FlowsListArgs> {
        self.calls()
            .into_iter()
            .filter(|c| c.command == "flows.list")
            .map(|c| serde_json::from_value::<FlowsListArgs>(c.args).expect("flows.list args"))
            .filter(|a| a.filter.iter().any(|f| f.starts_with("shape:")))
            .collect()
    }

    fn shape_list(&self, args: &FlowsListArgs) -> Envelope {
        let shape = args
            .filter
            .iter()
            .find_map(|f| f.strip_prefix("shape:"))
            .unwrap_or("");
        let hits = self.flows.iter().rev().filter(|(s, _)| s == shape);
        if args.count {
            let n = hits.count() as u64;
            let count = FlowCount {
                matched: n,
                at_most: n,
                complete: true,
            };
            return envelope(serde_json::to_value(count).expect("json"), vec![]);
        }
        let after: Option<u64> = args.after.as_ref().map(|a| a.parse().expect("an id"));
        let limit = args.limit as usize;
        let mut page: Vec<&FlowRow> = hits
            .map(|(_, r)| r)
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
        envelope(serde_json::to_value(page).expect("json"), advice)
    }
}

impl CommandClient for Engine {
    fn invoke(
        &mut self,
        call: &Call,
        items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        self.calls.lock().expect("lock").push(call.clone());
        if let Some(count) = crate::support::noise_count_reply(call) {
            return Ok(count);
        }
        if call.command == "flows.list"
            && let Ok(args) = serde_json::from_value::<FlowsListArgs>(call.args.clone())
            && args.filter.iter().any(|f| f.starts_with("shape:"))
        {
            return Ok(self.shape_list(&args));
        }
        if call.command == "flows.show" {
            return Err(CommandError::usage("no-such-flow", "not in this fixture"));
        }
        self.inner.lock().expect("lock").invoke(call, items)
    }
}

fn flow(id: u64, path: &str) -> FlowRow {
    serde_json::from_value(json!({
        "id": id, "state": "complete", "started_at": "2026-11-20T10:00:00Z",
        "websocket": false, "method": "GET", "scheme": "https", "host": "shop.test",
        "port": 443, "path": path, "status": 200, "size": "1.2kb",
        "length": 1234, "type": "json", "time": "83ms", "time_ms": 83,
    }))
    .expect("a flow row")
}

struct Rig {
    sim: Simulator<App>,
    engine: Engine,
    dir: std::path::PathBuf,
    _feed: Feed,
    _tmp: tempfile::TempDir,
}

/// The app over a project holding `nodes` (and `shop.test` in scope when
/// `scope`), with `flows` answering `shape:` lists.
fn rig_in(tmp: tempfile::TempDir, nodes: &[N], scope: bool, flows: Vec<(String, FlowRow)>) -> Rig {
    let dir = tmp.path().join("acme");
    let at = datetime!(2026-11-20 12:00 UTC);
    let registry = || offline_registry(Some(dir.clone())).expect("registry");
    let context = || Offline::new(Some(dir.clone()));
    let run = |command: &str, args: Value| {
        let request = Request::new(command, args, Client::new(ClientKind::Cli), at);
        block_on(registry().invoke(&context(), &request, &mut CollectItems::default()))
            .unwrap_or_else(|e| panic!("{command}: {e:?}"))
    };
    run("projects.init", json!({}));
    if scope {
        run("scope.add", json!({"target": "shop.test"}));
    }
    put(&dir, nodes, 0);
    let engine = Engine {
        inner: Arc::new(Mutex::new(RegistryClient::new(
            registry(),
            context(),
            Box::new(move || at),
        ))),
        flows: Arc::new(flows),
        calls: Arc::default(),
    };
    let (bridge, feed) = Bridge::new(1_000);
    let mut app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(SharedClient::new(engine.clone()))
        .with_noise_hidden(false);
    app.sitemap_mut().set_refresh_every(Duration::ZERO);
    let sim = Simulator::new(app);
    Rig {
        sim,
        engine,
        dir,
        _feed: feed,
        _tmp: tmp,
    }
}

/// Writes `nodes` into the project's site map, numbering keys from `first`.
fn put(dir: &std::path::Path, nodes: &[N], first: usize) {
    let dir = ProjectDir::new(dir);
    let acquired = dir.acquire("test").expect("acquire");
    let conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
    let mut sql = String::from("BEGIN;\n");
    for (i, node) in nodes.iter().enumerate() {
        insert_sql(&mut sql, first + i, node);
    }
    sql.push_str("COMMIT;\n");
    conn.execute_batch(&sql).expect("nodes");
}

fn rig(nodes: &[N], scope: bool, flows: Vec<(String, FlowRow)>) -> Rig {
    rig_in(tempfile::tempdir().expect("tempdir"), nodes, scope, flows)
}

/// The shop, its scope, and 12 flows of `GET /api/orders/{id}`.
fn shop_rig() -> (Rig, String) {
    let nodes = shop();
    let orders = key(index_of(&nodes, "GET", "/api/orders/{id}"));
    let flows = (101..=112)
        .map(|id| (orders.clone(), flow(id, &format!("/api/orders/{id}"))))
        .collect();
    (rig(&nodes, true, flows), orders)
}

impl Rig {
    fn key(&mut self, code: KeyCode) {
        self.sim.key(Key::new(code));
    }

    fn tick(&mut self, n: usize) {
        for _ in 0..n {
            self.sim.event(&Event::Tick);
        }
    }

    /// Shows the view and lets the first read land.
    fn open(&mut self) {
        self.sim.key(Key::char('3'));
        assert_eq!(self.sim.model().shell().view(), View::Sitemap);
        self.tick(1);
    }

    fn labels(&self) -> Vec<String> {
        self.sim
            .model()
            .sitemap()
            .labels()
            .into_iter()
            .map(|(_, l)| l)
            .collect()
    }

    /// Moves the selection to the first row whose label is `label`.
    fn select(&mut self, label: &str) {
        let at = self
            .labels()
            .iter()
            .position(|l| l == label)
            .unwrap_or_else(|| panic!("no row {label:?} in {:?}", self.labels()));
        self.select_at(at);
        assert_eq!(self.selected_label(), label);
    }

    /// Moves the selection to the `method` endpoint whose path is `path`.
    fn select_node(&mut self, method: &str, path: &str) {
        let at = self
            .sim
            .model()
            .sitemap()
            .idents()
            .iter()
            .position(|i| i.method.as_deref() == Some(method) && i.path == path)
            .unwrap_or_else(|| panic!("no {method} {path} in {:?}", self.labels()));
        self.select_at(at);
    }

    /// Opens `/api` and `/api/orders` and selects `GET /api/orders/{id}`.
    fn open_orders(&mut self) {
        self.select("/api");
        self.key(KeyCode::Right);
        self.select("/orders");
        self.key(KeyCode::Right);
        self.select_node("GET", "/api/orders/{id}");
    }

    /// Moves the selection to row `at` by the arrow keys.
    fn select_at(&mut self, at: usize) {
        let now = self
            .sim
            .model()
            .sitemap()
            .selected()
            .and_then(|s| {
                self.sim
                    .model()
                    .sitemap()
                    .idents()
                    .iter()
                    .position(|i| *i == s)
            })
            .unwrap_or(0);
        let (code, steps) = if at >= now {
            (KeyCode::Down, at - now)
        } else {
            (KeyCode::Up, now - at)
        };
        for _ in 0..steps {
            self.key(code);
        }
        assert_eq!(self.position(), Some(at));
    }

    /// The selected row's index.
    fn position(&self) -> Option<usize> {
        let s = self.sim.model().sitemap();
        let sel = s.selected()?;
        s.idents().iter().position(|i| *i == sel)
    }

    fn selected_label(&self) -> String {
        let s = self.sim.model().sitemap();
        let sel = s.selected().expect("a selection");
        let at = s
            .idents()
            .iter()
            .position(|i| *i == sel)
            .expect("selected row");
        s.labels()[at].1.clone()
    }

    fn screens(&mut self) -> [(Screen, &'static str); 2] {
        [
            (self.sim.screen(SMALL.0, SMALL.1), "80x24"),
            (self.sim.screen(LARGE.0, LARGE.1), "160x48"),
        ]
    }
}

// ---- the tree ------------------------------------------------------------------

#[test]
fn the_tree_from_a_fixture_shows_hosts_paths_methods_counts_and_marks_at_both_sizes() {
    let (mut r, _) = shop_rig();
    r.open();
    let labels = r.labels();
    // The first level: hosts open with their first segment; the host judged
    // out of scope is hidden, the one never judged is shown.
    assert!(
        labels.iter().any(|l| l == "https://shop.test"),
        "{labels:?}"
    );
    assert!(
        labels.iter().any(|l| l == "http://new.test:8080"),
        "{labels:?}"
    );
    assert!(!labels.iter().any(|l| l.contains("ads.test")), "{labels:?}");
    for want in ["/", "/api", "/login", "/users"] {
        assert!(labels.iter().any(|l| l == want), "{want} in {labels:?}");
    }
    // One read: the first level, bounded.
    let asked = r.engine.sitemap_calls();
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!((asked[0].depth, asked[0].limit), (Some(1), ROOT_LIMIT));
    assert!(!asked[0].include_out_of_scope);

    r.open_orders();
    for (screen, size) in r.screens() {
        let text = screen.text();
        // The header says what is hidden and how current the map is, in
        // fewer words where the full ones do not fit.
        let header = if size == "80x24" {
            " 2 hosts, 33 endpoints · hidden: 1 host, 1 endpoint (o) · up to date"
        } else {
            " 2 hosts, 33 endpoints · 1 host out of scope hidden, 1 endpoint (o shows them) · \
             the map is up to date"
        };
        assert_eq!(screen.row(2).trim_end(), header, "{size}");
        for needle in ["https://shop.test", "/{id}", "GET", "DELETE"] {
            assert!(screen.contains(needle), "{needle} at {size}:\n{text}");
        }
        assert_snapshot(&format!("sitemap_tree_{size}"), &screen);
    }
    // The large screen has room for the count, the marks and the statuses.
    let large = r.sim.screen(LARGE.0, LARGE.1);
    let row = (0..LARGE.1)
        .map(|y| large.row(y))
        .find(|row| row.contains("/{id}") && row.contains("GET"))
        .expect("the row");
    assert!(
        row.contains("12") && row.contains("1/2") && row.contains("200 404"),
        "{row}"
    );
}

#[test]
fn a_branch_opens_by_key_and_by_a_click_and_asks_for_that_branch_only() {
    let (mut r, _) = shop_rig();
    r.open();
    // By key: `/api` asks for its own branch, one level down.
    r.select("/api");
    r.sim.key(Key::char('l'));
    let asked = r.engine.sitemap_calls();
    let last = asked.last().expect("a branch read");
    assert_eq!(last.host.as_deref(), Some("shop.test"));
    assert_eq!(last.path.as_deref(), Some("/api"));
    assert_eq!(
        (last.depth, last.limit, last.all),
        // bn-slr6: `--limit` counts the host row and the `/api` row too.
        (Some(2), EXPAND_LIMIT + 2, false)
    );
    let labels = r.labels();
    for want in ["/cart", "/orders"] {
        assert!(labels.iter().any(|l| l == want), "{want} in {labels:?}");
    }
    // Deeper paths are not read: they are counted on `/orders`.
    assert!(!labels.iter().any(|l| l.contains("{id}")), "{labels:?}");
    // One level further down asks for `/api/orders` only.
    r.select("/orders");
    r.key(KeyCode::Right);
    let last = r.engine.sitemap_calls().pop().expect("a read");
    assert_eq!(
        (last.path.as_deref(), last.depth),
        (Some("/api/orders"), Some(3))
    );
    r.select_node("DELETE", "/api/orders/{id}");
    r.select("/api");
    // `h` closes it again; nothing is asked.
    let before = r.engine.sitemap_calls().len();
    r.sim.key(Key::char('h'));
    assert!(!r.labels().iter().any(|l| l == "/cart"), "{:?}", r.labels());
    assert_eq!(r.engine.sitemap_calls().len(), before);

    // By a click on the expander of `/users`.
    let screen = r.sim.screen(LARGE.0, LARGE.1);
    let (x, y) = screen.find("▸ /users").expect("the closed /users row");
    r.sim.click(x, y);
    let last = r.engine.sitemap_calls().pop().expect("a read");
    assert_eq!(last.path.as_deref(), Some("/users"));
    // 25 literal children: 20 and a fold row.
    let labels = r.labels();
    assert!(labels.iter().any(|l| l == "/u19"), "{labels:?}");
    assert!(!labels.iter().any(|l| l == "/u20"), "{labels:?}");
    let fold = labels
        .iter()
        .find(|l| l.contains("and 5 more"))
        .expect("the fold row")
        .clone();
    // Enter on the fold asks for that directory with every child.
    r.select(&fold);
    r.key(KeyCode::Enter);
    let last = r.engine.sitemap_calls().pop().expect("a read");
    assert_eq!((last.path.as_deref(), last.all), (Some("/users"), true));
    let labels = r.labels();
    assert!(labels.iter().any(|l| l == "/u24"), "{labels:?}");
    assert!(!labels.iter().any(|l| l.contains("more")), "{labels:?}");
    // A click on a row only selects it.
    let screen = r.sim.screen(LARGE.0, LARGE.1);
    let (x, y) = screen.find("/login").expect("login");
    let before = r.engine.sitemap_calls().len();
    r.sim.click(x + 2, y);
    assert_eq!(r.selected_label(), "/login");
    assert_eq!(r.engine.sitemap_calls().len(), before);
}

#[test]
fn the_flows_pane_follows_the_selection_once_it_settles() {
    let (mut r, orders) = shop_rig();
    r.open();
    r.open_orders();
    assert_eq!(
        r.engine.shape_calls().len(),
        0,
        "nothing asked before it settles"
    );
    r.tick(2);
    assert_eq!(r.engine.shape_calls().len(), 0, "two ticks are not enough");
    r.tick(1);
    let calls = r.engine.shape_calls();
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_eq!(calls[0].filter, [format!("shape:{orders}")]);
    let s = r.sim.model().sitemap();
    assert_eq!(s.shown_shape(), Some(orders.as_str()));
    assert_eq!(s.pane_flows(), (101..=112).collect::<Vec<_>>());
    for (screen, size) in r.screens() {
        assert!(
            screen.contains(" 12 flows of GET /api/"),
            "{size}:\n{}",
            screen.text()
        );
        assert!(screen.contains("112"), "{size}:\n{}", screen.text());
        assert_snapshot(&format!("sitemap_flows_{size}"), &screen);
    }

    // Holding an arrow key across every row sends no query per row.
    let before = r.engine.shape_calls().len();
    for _ in 0..40 {
        r.key(KeyCode::Down);
        r.tick(1);
        r.key(KeyCode::Up);
    }
    for _ in 0..40 {
        r.key(KeyCode::Down);
    }
    assert_eq!(r.engine.shape_calls().len(), before);
    // Back on the endpoint whose flows are shown: nothing to ask.
    r.select_node("GET", "/api/orders/{id}");
    r.tick(5);
    assert_eq!(r.engine.shape_calls().len(), before);
}

#[test]
fn the_filter_key_sets_the_flows_filter_to_the_endpoint_and_switches_view() {
    let (mut r, orders) = shop_rig();
    r.open();
    r.open_orders();
    r.sim.key(Key::char('f'));
    assert_eq!(r.sim.model().shell().view(), View::Flows);
    let applied = r.sim.model().filter().applied().expect("a filter");
    assert_eq!(applied.text, format!("shape:{orders}"));
    r.sim.event(&Event::Dirty);
    let ids: Vec<u64> = r.sim.model().bridge().rows().iter().map(|f| f.id).collect();
    assert_eq!(ids, (101..=112).collect::<Vec<_>>());
    // On a directory the key says what it needs.
    r.sim.key(Key::char('3'));
    r.select("/api");
    r.sim.key(Key::char('f'));
    assert_eq!(r.sim.model().shell().view(), View::Sitemap);
}

#[test]
fn enter_on_a_flow_opens_it_in_flows() {
    let (mut r, orders) = shop_rig();
    r.open();
    r.open_orders();
    // Enter on an endpoint with nothing below gives the keys to its flows.
    r.key(KeyCode::Enter);
    assert_eq!(r.sim.model().sitemap().focus(), Pane::Flows);
    r.tick(1);
    assert_eq!(r.sim.model().sitemap().shown_shape(), Some(orders.as_str()));
    // The table follows the newest; one up is flow 111.
    r.key(KeyCode::Up);
    r.key(KeyCode::Enter);
    assert_eq!(r.sim.model().shell().view(), View::Flows);
    r.sim.event(&Event::Dirty);
    assert_eq!(r.sim.model().selected_flow(), Some(111));
    assert_eq!(
        r.sim.model().filter().applied().map(|a| a.text),
        Some(format!("shape:{orders}"))
    );
    // Tab gives the keys back to the tree.
    r.sim.key(Key::char('3'));
    r.key(KeyCode::Tab);
    assert_eq!(r.sim.model().sitemap().focus(), Pane::Tree);
}

#[test]
fn the_out_of_scope_toggle_shows_hidden_hosts_and_the_header_says_so() {
    let (mut r, _) = shop_rig();
    r.open();
    r.sim.key(Key::char('o'));
    let last = r.engine.sitemap_calls().pop().expect("a read");
    assert!(last.include_out_of_scope);
    assert!(
        r.labels().iter().any(|l| l == "https://ads.test"),
        "{:?}",
        r.labels()
    );
    let screen = r.sim.screen(SMALL.0, SMALL.1);
    assert!(
        screen.contains("out of scope shown (o)"),
        "{}",
        screen.text()
    );
    let large = r.sim.screen(LARGE.0, LARGE.1);
    assert!(
        large.contains("https://ads.test (1, out of scope)"),
        "{}",
        large.text()
    );
    r.sim.key(Key::char('o'));
    assert!(!r.labels().iter().any(|l| l.contains("ads.test")));
}

#[test]
fn a_refresh_on_dirty_asks_only_what_is_open_and_keeps_the_selection_by_identity() {
    let (mut r, _) = shop_rig();
    r.open();
    r.open_orders();
    let selected: NodeIdent = r.sim.model().sitemap().selected().expect("selected");
    let at_before = r
        .sim
        .model()
        .sitemap()
        .idents()
        .iter()
        .position(|i| *i == selected);
    // New endpoints arrive above the selection, in the first level and in
    // the open branch.
    put(
        &r.dir,
        &[
            n("shop.test", "GET", "/aaa"),
            n("shop.test", "GET", "/api/a1"),
        ],
        1_000,
    );
    let before = r.engine.sitemap_calls().len();
    r.sim.event(&Event::Dirty);
    // Not focused: nothing is read.
    r.sim.key(Key::char('1'));
    r.tick(1);
    assert_eq!(r.engine.sitemap_calls().len(), before);
    r.sim.key(Key::char('3'));
    r.tick(1);
    let asked = &r.engine.sitemap_calls()[before..];
    let paths: Vec<_> = asked.iter().map(|a| a.path.as_deref()).collect();
    assert_eq!(
        paths,
        [None, Some("/api"), Some("/api/orders")],
        "the first level and the two open branches, in tree order"
    );
    let s = r.sim.model().sitemap();
    assert_eq!(s.selected(), Some(selected.clone()), "the same endpoint");
    let at_after = s.idents().iter().position(|i| *i == selected);
    assert_eq!(
        at_after,
        at_before.map(|a| a + 2),
        "two rows arrived above it"
    );
    assert!(r.labels().iter().any(|l| l == "/a1"));
    // A tick with no Dirty reads nothing.
    let before = r.engine.sitemap_calls().len();
    r.tick(3);
    assert_eq!(r.engine.sitemap_calls().len(), before);
}

#[test]
fn the_view_says_so_when_there_is_no_engine_and_when_the_map_is_empty() {
    let mut sim = Simulator::new(App::new(LogBuffer::default()));
    sim.key(Key::char('3'));
    sim.event(&Event::Tick);
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(screen.contains("could not be read"), "{}", screen.text());

    let mut r = rig(&[], false, vec![]);
    r.open();
    let screen = r.sim.screen(SMALL.0, SMALL.1);
    assert!(
        screen.contains("The site map is empty"),
        "{}",
        screen.text()
    );
    assert!(screen.contains("0 hosts"), "{}", screen.text());
}

// ---- hostile text --------------------------------------------------------------

fn assert_clean(screen: &Screen, size: &str) {
    let text = screen.text();
    for (i, c) in text.char_indices() {
        let bidi = matches!(
            c,
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' | '\u{061c}'
        );
        let control = c.is_control() && c != '\n';
        assert!(
            !(bidi || control),
            "control or bidi {c:?} at {i} at {size}:\n{text}"
        );
    }
}

#[test]
fn hostile_hosts_paths_and_operations_are_drawn_escaped_and_clipped_at_both_sizes() {
    let long = "x".repeat(10 * 1024);
    let host = "evil\u{1b}[2J\u{7}\u{202e}.test";
    let nodes = vec![
        N {
            in_scope: None,
            ..n(host, "GET", "/a\u{1b}]0;title\u{7}\n/b\u{202e}gnp.exe")
        },
        N {
            in_scope: None,
            operation: Some("Op\u{1b}[31m\nrm -rf\u{202e}\u{2066}".to_owned()),
            content_types: r#"["text/html\u001b[2J","a\nb"]"#.to_owned(),
            ..n(host, "POST", "/graphql")
        },
        N {
            in_scope: None,
            ..n(host, "GET", &format!("/{long}"))
        },
        N {
            in_scope: None,
            ..n(host, "GET", &format!("/{long}/deeper\u{1b}[0m"))
        },
    ];
    let shape = key(1);
    let mut evil = flow(7, "/graphql\u{1b}[2J\u{202e}");
    evil.host = Some(host.to_owned());
    let mut r = rig(&nodes, false, vec![(shape, evil)]);
    r.open();
    // Open every branch there is, then select the GraphQL endpoint so its
    // flows (hostile too) are in the pane.
    for _ in 0..8 {
        for i in 0..r.labels().len() {
            r.select_at(i);
            r.key(KeyCode::Right);
        }
    }
    let graphql = r
        .labels()
        .into_iter()
        .find(|l| l.starts_with("/graphql"))
        .expect("graphql row");
    r.select(&graphql);
    r.tick(3);
    assert_eq!(r.sim.model().sitemap().pane_flows(), [7]);
    for (screen, size) in r.screens() {
        assert_clean(&screen, size);
        let text = screen.text();
        assert!(
            text.contains("\\x1b") || text.contains("\\u{1b}"),
            "shown as an escape at {size}:\n{text}"
        );
        assert!(
            text.contains('…'),
            "a long label is cut with a mark at {size}:\n{text}"
        );
        assert!(
            !text.contains(&"x".repeat(200)),
            "10 KiB is not drawn at {size}"
        );
        assert_snapshot(&format!("sitemap_hostile_{size}"), &screen);
    }
}

// ---- bounds ----------------------------------------------------------------------

#[test]
fn a_30000_node_host_keeps_the_rows_held_and_the_queries_sent_bounded() {
    // The project goes under the target directory: /tmp is memory here.
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let nodes: Vec<N> = (0..30_000)
        .map(|i| n("big.test", "GET", &format!("/items/i{i:05}")))
        .collect();
    let mut r = rig_in(tmp, &nodes, false, vec![]);
    r.open();
    assert_eq!(
        r.labels(),
        ["https://big.test (30000)", "/items (30000)"].map(|l| {
            // The labels the view keeps are the engine's; the count is drawn.
            l.split(' ').next().unwrap_or(l).to_owned()
        })
    );
    r.select("/items");
    r.key(KeyCode::Right);
    // The fold: 20 children and one row for the rest.
    assert_eq!(r.sim.model().sitemap().held(), 2 + 20 + 1);
    let fold = r
        .labels()
        .into_iter()
        .find(|l| l.contains("29,980 more"))
        .expect("the fold row");
    r.select(&fold);
    r.key(KeyCode::Enter);
    let s = r.sim.model().sitemap();
    // `--all` under the branch limit: 200 rows, and a row that says the rest
    // was not listed.
    assert_eq!(s.held(), 2 + EXPAND_LIMIT as usize + 1);
    assert!(
        r.labels()
            .iter()
            .any(|l| l.contains("29,800 more not listed")),
        "{:?}",
        r.labels().last()
    );
    // Every read was bounded, and there were three: the first level, the
    // branch, the branch with every child.
    let asked = r.engine.sitemap_calls();
    assert_eq!(asked.len(), 3, "{asked:?}");
    assert!(
        asked
            .iter()
            // bn-slr6: plus the host row and the `/items` row.
            .all(|a| a.limit <= ROOT_LIMIT.max(EXPAND_LIMIT + 2))
    );
    assert!(asked[2].all);

    // Paging through every row asks for nothing more and builds a screenful.
    for _ in 0..50 {
        r.key(KeyCode::PageDown);
    }
    let _ = r.sim.screen(SMALL.0, SMALL.1);
    let s = r.sim.model().sitemap();
    assert!(
        s.built() <= usize::from(SMALL.1),
        "{} rows built",
        s.built()
    );
    assert_eq!(r.engine.sitemap_calls().len(), 3);
    assert!(r.engine.shape_calls().is_empty(), "no endpoint settled yet");
    r.tick(3);
    assert_eq!(
        r.engine.shape_calls().len(),
        1,
        "one query for the endpoint it rests on"
    );

    // Flows arrived: the refresh asks the first level and the one open
    // branch again, nothing more, and holds the same bounded rows.
    let resting = r.sim.model().sitemap().selected().expect("a selection");
    let top = r.sim.model().sitemap().top();
    for _ in 0..5 {
        r.sim.event(&Event::Dirty);
        r.tick(1);
    }
    let asked = r.engine.sitemap_calls();
    assert_eq!(asked.len(), 3 + 5 * 2, "{}", asked.len());
    let s = r.sim.model().sitemap();
    assert!(s.held() <= MAX_HELD + 1);
    assert_eq!(s.held(), 2 + EXPAND_LIMIT as usize + 1);
    assert_eq!(
        s.selected(),
        Some(resting),
        "the selection kept by identity"
    );
    assert_eq!(s.top(), top, "the scroll kept by identity");
    assert_eq!(
        s.idents().last().map(|i| i.kind),
        Some(Kind::More),
        "the rest is still one row"
    );
}

/// bn-2ema: the endpoints only scan and fuzz probes reached, with no answer
/// below 400, are not in the tree; the header counts them and `p` shows them.
#[test]
fn scan_probe_endpoints_are_hidden_and_p_shows_them() {
    let probe = |template: &str| N {
        statuses: r#"{"404":1}"#,
        origins: r#"["scan"]"#,
        ..n("shop.test", "GET", template)
    };
    let nodes = vec![
        n("shop.test", "GET", "/"),
        n("shop.test", "GET", "/about"),
        probe("/..%2F..%2Fetc%2Fpasswd"),
        probe("/%3Cscript%3E"),
        N {
            statuses: r#"{"200":1}"#,
            origins: r#"["fuzz"]"#,
            ..n("shop.test", "GET", "/admin")
        },
    ];
    let mut r = rig(&nodes, true, Vec::new());
    r.open();
    let first = r.engine.sitemap_calls().pop().expect("a read");
    assert!(!first.include_probes);
    let has = |r: &Rig, label: &str| r.labels().iter().any(|l| l.contains(label));
    assert!(!has(&r, "passwd"), "{:?}", r.labels());
    assert!(has(&r, "/admin"), "{:?}", r.labels());
    let large = r.sim.screen(LARGE.0, LARGE.1);
    assert!(
        large.contains("2 scan/fuzz probes hidden (p shows them)"),
        "{}",
        large.text()
    );
    let small = r.sim.screen(SMALL.0, SMALL.1);
    assert!(small.contains("probes hidden (p)"), "{}", small.text());

    r.sim.key(Key::char('p'));
    let last = r.engine.sitemap_calls().pop().expect("a read");
    assert!(last.include_probes);
    assert!(has(&r, "passwd"), "{:?}", r.labels());
    let large = r.sim.screen(LARGE.0, LARGE.1);
    assert!(
        large.contains("scan/fuzz probes shown (p hides them)"),
        "{}",
        large.text()
    );
    r.sim.key(Key::char('p'));
    assert!(!has(&r, "passwd"), "{:?}", r.labels());
}
