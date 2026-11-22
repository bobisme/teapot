//! bn-2epn: `shape:<key>` read through the host index gives exactly the
//! rows of the per-row condition it replaced (`BEFORE`, kept here word for
//! word as the reference), the query answers what it answered before, and
//! the plan reads `flows_host`.

use super::*;
use crate::filter_sql::{OddRows, ShapeLookup, compile};

/// The `maybe` of `shape:<key>` before bn-2epn: the node read per row.
const BEFORE: &str = "COALESCE((SELECT (flows.scheme IS n.scheme AND rtrim(lower(flows.host), '.') = n.host \
     AND flows.port IS n.port AND flows.method IS n.method) \
     OR length(flows.host) > 255 OR length(flows.method) > 32 \
     OR flows.host GLOB '*[^ -~]*' OR flows.method GLOB '*[^ -~]*' \
     FROM sitemap_nodes AS n WHERE n.shape_key = ?1), flows.host IS NOT NULL)";

fn long(c: char, n: usize) -> String {
    std::iter::repeat_n(c, n).collect()
}

/// Hosts of rows: mixed case, trailing dots, neighbours of a host in the
/// index range (`example.com-`, `example.com.evil`), IDN as Unicode and as
/// `xn--`, full-width letters, spaces and controls, the 255-character edge,
/// empty, an address. `None`: no destination.
fn row_hosts() -> Vec<Option<String>> {
    let mut hosts: Vec<Option<String>> = [
        "example.com",
        "Example.COM",
        "example.com.",
        "EXAMPLE.com..",
        "example.com...",
        "example.com.evil",
        "example.com-",
        "example.com/",
        "example.co",
        "example.comx",
        "api.example.com",
        "caf\u{e9}.example",
        "CAF\u{c9}.example",
        "xn--caf-dma.example",
        "\u{ff45}xample.com",
        "exa mple.com",
        "tab\there.com",
        "del\u{7f}.com",
        "",
        ".",
        "10.0.0.1",
        "::1",
    ]
    .iter()
    .map(|h| Some((*h).to_owned()))
    .collect();
    hosts.push(Some(long('a', 255)));
    hosts.push(Some(long('a', 256)));
    hosts.push(Some(format!("{}.", long('b', 255))));
    hosts.push(None);
    hosts
}

const ROW_METHODS: &[Option<&str>] = &[
    None,
    Some("GET"),
    Some("get"),
    Some("GeT"),
    Some("POST"),
    Some("G\u{c9}T"),
    Some("G ET"),
    Some("\u{7f}GET"),
    Some(""),
];

const SCHEMES: &[&str] = &["http", "https", "HTTPS"];
const PORTS: &[i64] = &[80, 443, 8080, 8443, 0, 65_535];

/// Hosts of nodes: what the folder writes (lower case, no trailing dot) and
/// what a hostile or older row may hold.
fn node_hosts() -> Vec<String> {
    let mut hosts: Vec<String> = [
        "example.com",
        "Example.COM",
        "example.com.",
        "example.co",
        "caf\u{e9}.example",
        "xn--caf-dma.example",
        "",
        "api.example.com",
        "10.0.0.1",
        "exa mple.com",
    ]
    .iter()
    .map(|h| (*h).to_owned())
    .collect();
    hosts.push(long('a', 255));
    hosts.push(long('a', 256));
    hosts
}

const NODE_METHODS: &[&str] = &["GET", "get", "POST", "G\u{c9}T", ""];

fn methods(extra: bool) -> Vec<Option<String>> {
    let mut out: Vec<Option<String>> = ROW_METHODS.iter().map(|m| m.map(str::to_owned)).collect();
    if extra {
        out.push(Some(long('M', 32)));
        out.push(Some(long('M', 33)));
    }
    out
}

fn key_of(i: usize) -> String {
    format!("s1-{i:032x}")
}

/// One generated project: rows (host, scheme, port, method by index into
/// the pools) and nodes (the same for a node).
#[derive(Debug, Clone)]
struct Case {
    rows: Vec<(usize, usize, usize, usize)>,
    nodes: Vec<(usize, usize, usize, usize)>,
}

fn case_strategy() -> impl Strategy<Value = Case> {
    let rows = prop::collection::vec((0..26_usize, 0..3_usize, 0..6_usize, 0..11_usize), 0..60);
    let nodes = prop::collection::vec((0..12_usize, 0..3_usize, 0..6_usize, 0..5_usize), 1..6);
    (rows, nodes).prop_map(|(rows, nodes)| Case { rows, nodes })
}

/// Replaces the project's flows and nodes with `case`'s.
fn load(conn: &Connection, case: &Case) {
    conn.execute_batch("DELETE FROM sitemap_nodes; DELETE FROM flows;")
        .expect("clear");
    let hosts = row_hosts();
    let row_methods = methods(true);
    for &(h, s, p, m) in &case.rows {
        let host = &hosts[h % hosts.len()];
        let (scheme, port) = if host.is_some() {
            (Some(SCHEMES[s]), Some(PORTS[p]))
        } else {
            (None, None)
        };
        conn.execute(
            "INSERT INTO flows (state, origin, provenance, started_at, scheme, host, host_rev, port, method) \
             VALUES ('complete', 'proxy', 'relayed', 0, ?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                scheme,
                host,
                host.as_deref().map(crate::filter_sql::host_key),
                port,
                row_methods[m % row_methods.len()]
            ],
        )
        .expect("flow");
    }
    let hosts = node_hosts();
    for (i, &(h, s, p, m)) in case.nodes.iter().enumerate() {
        conn.execute(
            "INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template) \
             VALUES (?1, ?2, ?3, ?4, ?5, '/')",
            rusqlite::params![key_of(i), SCHEMES[s], hosts[h], PORTS[p], NODE_METHODS[m]],
        )
        .expect("node");
    }
}

/// The ids `sql` selects (`?1` bound to the key).
fn ids_of(conn: &Connection, sql: &str, params: &[Value]) -> Vec<i64> {
    let mut stmt = conn.prepare(sql).expect("prepare");
    let mut rows = bind(&mut stmt, params).expect("bind");
    let mut out = Vec::new();
    while let Some(r) = rows.next().expect("row") {
        out.push(r.get(0).expect("id"));
    }
    out
}

/// The rows a compiled filter's `maybe` and `sure` select.
fn sets(conn: &Connection, c: &CompiledFilter) -> (Vec<i64>, Vec<i64>) {
    let run = |cond: &str| {
        ids_of(
            conn,
            &format!(
                "{}SELECT flows.id FROM flows WHERE {cond} ORDER BY flows.id",
                c.with_clause()
            ),
            c.params(),
        )
    };
    (run(c.maybe()), run(c.sure()))
}

/// For every key of the case (and one with no node), and with the odd rows
/// bound as ids and read per statement: the looked-up form selects the
/// reference's rows, alone and inside a larger filter.
fn same_sets(conn: &Connection, keys: &[String]) -> Result<usize, TestCaseError> {
    let mut nonempty = 0;
    for key in keys {
        let reference = ids_of(
            conn,
            &format!("SELECT flows.id FROM flows WHERE {BEFORE} ORDER BY flows.id"),
            &[Value::Text(key.clone())],
        );
        nonempty += usize::from(!reference.is_empty());
        for src in [
            format!("shape:{key}"),
            format!("not shape:{key}"),
            format!("method:GET shape:{key}"),
            format!("status:500 or shape:{key}"),
        ] {
            let filter = parse(&src);
            let before = compile(&filter);
            let want = sets(conn, &before);
            if src.starts_with("shape:") {
                prop_assert_eq!(&want.0, &reference, "{}", src);
            }
            for many in [false, true] {
                let lookup = crate::filter_sql::look_up_shapes(conn, &filter, |c| {
                    if many {
                        Ok(OddRows::Many)
                    } else {
                        crate::filter_sql::odd_rows(c)
                    }
                })
                .expect("lookup")
                .expect("a shape term");
                let after = crate::filter_sql::compile_looked_up(&filter, None, Some(&lookup));
                prop_assert_eq!(sets(conn, &after), want.clone(), "{} (many: {})", src, many);
            }
        }
    }
    Ok(nonempty)
}

#[test]
fn the_reference_is_the_form_without_a_lookup() {
    let c = compile(&parse(&format!("shape:{}", key_of(7))));
    assert_eq!(c.maybe(), BEFORE);
    assert_eq!(c.sure(), "0");
}

/// The looked-up `shape:` selects the reference's rows over generated
/// projects: hosts with mixed case, trailing dots, IDN, controls and
/// oversized ones, non-default ports, odd and missing methods, rows with no
/// destination, and nodes that are not what the folder writes.
#[test]
fn shape_sets_equal_the_per_row_condition() {
    let (_tmp, dir, acquired) = project();
    let conn = crate::open::open_write(&dir, &acquired.lock).expect("write");
    let config = Config {
        cases: 300,
        failure_persistence: None,
        ..Config::default()
    };
    let mut runner =
        TestRunner::new_with_rng(config, TestRng::deterministic_rng(RngAlgorithm::ChaCha));
    let matched = std::cell::Cell::new(0_usize);
    runner
        .run(&case_strategy(), |case| {
            load(&conn, &case);
            let mut keys: Vec<String> = (0..case.nodes.len()).map(key_of).collect();
            keys.push(key_of(999));
            matched.set(matched.get() + same_sets(&conn, &keys)?);
            Ok(())
        })
        .expect("same sets");
    // Not vacuous: many keys keep some row.
    assert!(
        matched.get() > 300,
        "only {} keys kept a row",
        matched.get()
    );
}

/// Every interesting host against every node host, each alone in the
/// project: the cases a random draw may miss.
#[test]
fn every_host_against_every_node_host() {
    let (_tmp, dir, acquired) = project();
    let conn = crate::open::open_write(&dir, &acquired.lock).expect("write");
    let row_methods = methods(true);
    let rows: Vec<(usize, usize, usize, usize)> = (0..row_hosts().len())
        .flat_map(|h| (0..row_methods.len()).map(move |m| (h, 1, 1, m)))
        .collect();
    let mut kept = 0;
    for h in 0..node_hosts().len() {
        for m in 0..NODE_METHODS.len() {
            let case = Case {
                rows: rows.clone(),
                nodes: vec![(h, 1, 1, m)],
            };
            load(&conn, &case);
            kept += same_sets(&conn, &[key_of(0)]).expect("same sets");
        }
    }
    assert!(kept > 20, "{kept}");
}

/// More odd rows than are bound as ids: each statement reads them itself,
/// with the same rows.
#[test]
fn many_odd_rows_are_read_by_the_statement() {
    let (_tmp, dir, acquired) = project();
    let conn = crate::open::open_write(&dir, &acquired.lock).expect("write");
    let case = Case {
        rows: (0..=crate::filter_sql::MAX_ODD_IDS)
            .map(|i| (11, 1, 1, 1 + i % 2))
            .chain([(0, 1, 1, 1), (1, 1, 1, 1)])
            .collect(),
        nodes: vec![(0, 1, 1, 0)],
    };
    load(&conn, &case);
    assert!(matches!(
        crate::filter_sql::odd_rows(&conn),
        Ok(OddRows::Many)
    ));
    conn.execute(
        "DELETE FROM flows WHERE id > 3 AND host GLOB '*[^ -~]*'",
        [],
    )
    .expect("trim");
    match crate::filter_sql::odd_rows(&conn).expect("odd") {
        OddRows::Ids(ids) => assert_eq!(ids.len(), 3),
        OddRows::Many => panic!("three odd rows are not many"),
    }
    load(&conn, &case);
    assert!(same_sets(&conn, &[key_of(0)]).expect("same sets") > 0);
}

// ---------------------------------------------------------------------------
// Through the reader: lists, counts and `sitemap show --filter` checks.

/// A flow of the world with an odd destination or method: what the writer
/// stores for hosts and methods the key writes escaped or cut.
fn odd_flow(rng: &mut Rng, i: usize) -> Flow {
    let mut flow = random_flow(rng);
    let hosts = [
        "\u{c4}PI.example.com".to_owned(),
        "\u{3000}example.com".to_owned(),
        long('h', 300),
        "Example.COM..".to_owned(),
    ];
    if let Some(d) = flow.destination.as_mut() {
        d.host.clone_from(&hosts[i % hosts.len()]);
    }
    if let Some(line) = flow.request.line.as_mut()
        && i.is_multiple_of(3)
    {
        let method = if i.is_multiple_of(2) {
            "G\u{c9}T".to_owned()
        } else {
            long('M', 40)
        };
        line.method = WireBytes(method.into_bytes());
    }
    flow
}

/// A flow the narrowing misses, before bn-2epn as after (bn-iq7y): its
/// key's host is not its stored host lower-cased without trailing dots
/// (`Example.COM..` is refused by `core::names`, so the key keeps both
/// dots), and the host is not odd, so nothing else keeps the row.
fn known_miss(world: &World, id: FlowId) -> bool {
    let Some((_, flow)) = world.flows.iter().find(|(i, _)| *i == id) else {
        return false;
    };
    let (Some(shape), Some(d)) = (shape_of_flow(flow), flow.destination.as_ref()) else {
        return false;
    };
    let stored = d.host.to_ascii_lowercase();
    d.host.is_ascii() && d.host.len() <= 255 && shape.host() != stored.trim_end_matches('.')
}

/// The answers of the looked-up reader against the per-row one and the
/// evaluator: every flow of every shape (a node for each), alone, with a
/// filter in front, and as `sitemap show --filter` asks (a page of one).
#[test]
#[allow(
    clippy::used_underscore_binding,
    clippy::too_many_lines,
    reason = "the world keeps the project lock in a field it otherwise only holds; one world, every question asked of it"
)]
fn shape_queries_answer_as_before() {
    let mut world = world(0x2e9a_0001, 80, 20);
    let tx = world.writer.sender();
    let mut rng = Rng(0x2e9a_0002);
    for i in 0..24 {
        let flow = odd_flow(&mut rng, i);
        world.flows.push((store(&tx, &flow), flow));
    }
    committed(&world.writer);
    {
        let conn = crate::open::open_read(&world.dir).expect("read");
        for (id, flow) in &mut world.flows {
            let name: String = conn
                .query_row(
                    "SELECT noise FROM flows WHERE id = ?1",
                    [id.to_rowid().expect("rowid")],
                    |r| r.get(0),
                )
                .expect("noise");
            flow.annotations.noise = name.parse().expect("class");
        }
        let odd: i64 = conn
            .query_row(
                "SELECT count(*) FROM flows WHERE length(host) > 255 OR host GLOB '*[^ -~]*' \
                 OR method GLOB '*[^ -~]*' OR length(method) > 32",
                [],
                |r| r.get(0),
            )
            .expect("odd");
        assert!(odd >= 10, "{odd} odd rows stored");
    }
    let mut shapes: Vec<teapot_core::shape::Shape> = Vec::new();
    for (_, flow) in &world.flows {
        if let Some(shape) = shape_of_flow(flow)
            && !shapes.iter().any(|s| s.key() == shape.key())
        {
            shapes.push(shape);
        }
    }
    let conn = crate::open::open_write(&world.dir, &world._acquired.lock).expect("write");
    for shape in &shapes {
        conn.execute(
            "INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![
                shape.key().as_str(),
                shape.scheme(),
                shape.host(),
                shape.port(),
                shape.method(),
                shape.template()
            ],
        )
        .expect("node");
    }
    drop(conn);
    let reader = world.reader();
    let before = world.reader().without_shape_lookup();
    let mut matched = 0;
    let mut missed: Vec<FlowId> = Vec::new();
    for shape in &shapes {
        let key = shape.key().as_str();
        for src in [
            format!("shape:{key}"),
            format!("not shape:{key}"),
            format!("method:GET shape:{key}"),
            format!("status:200 shape:{key}"),
            format!("host:example.com or shape:{key}"),
        ] {
            let filter = parse(&src);
            let want = world.want(&filter);
            let got = all_ids(&reader, &filter, Order::OldestFirst);
            // The answer before bn-2epn, exactly.
            assert_eq!(got, all_ids(&before, &filter, Order::OldestFirst), "{src}");
            // The evaluator's, but for the flows both forms miss (bn-iq7y),
            // which `not` then lists.
            let differ = want
                .iter()
                .filter(|id| !got.contains(id))
                .chain(got.iter().filter(|id| !want.contains(id)));
            for id in differ {
                assert!(known_miss(&world, *id), "{src}: {id:?} differs");
                if !missed.contains(id) {
                    missed.push(*id);
                }
            }
            let count = reader.count(&filter, ScanLimits::default()).expect("count");
            let then = before.count(&filter, ScanLimits::default()).expect("count");
            assert_eq!(
                (
                    count.matched,
                    count.at_most,
                    count.complete,
                    count.scan.examined
                ),
                (
                    then.matched,
                    then.at_most,
                    then.complete,
                    then.scan.examined
                ),
                "{src}"
            );
            matched += usize::from(!got.is_empty());
        }
        // `sitemap show --filter`: is there a flow of the shape the filter
        // matches (a page of one, as teapot-engine's `has_matching_flow`).
        for source in [
            "status:200",
            "method:GET",
            "status:500",
            "host:example.com",
            "path:/admin",
        ] {
            let filter = parse(&format!("({source}) shape:{key}"));
            let opts = ListOptions {
                limit: 1,
                ..ListOptions::default()
            };
            let page = reader.list(&filter, &opts).expect("check");
            let then = before.list(&filter, &opts).expect("check");
            let ids = |p: &Page| p.flows.iter().map(|s| s.id).collect::<Vec<_>>();
            assert_eq!(ids(&page), ids(&then), "{source} {key}");
            assert_eq!(page.scan.stopped, then.scan.stopped, "{source} {key}");
            assert_eq!(page.scan.examined, then.scan.examined, "{source} {key}");
        }
    }
    assert!(
        shapes.len() >= 20 && matched > 40,
        "{} shapes, {matched}",
        shapes.len()
    );
    // The corpus holds the bn-iq7y case (`Example.COM..`); when that bone
    // is fixed the misses go and this turns around.
    assert!(
        !missed.is_empty(),
        "no flow of the bn-iq7y class in the corpus"
    );
    // The odd flows have shapes of their own, and their keys find them.
    let odd_found = world.flows[world.flows.len() - 24..]
        .iter()
        .filter_map(|(id, f)| shape_of_flow(f).map(|s| (*id, s)))
        .filter(|(id, s)| {
            let filter = parse(&format!("shape:{}", s.key().as_str()));
            all_ids(&reader, &filter, Order::OldestFirst).contains(id)
        })
        .count();
    assert!(odd_found >= 10, "{odd_found}");
}

// ---------------------------------------------------------------------------
// Plans.

/// The plan lines of `sql`; `^` marks the statement's own (not a set's).
fn plan_of(conn: &Connection, sql: &str, params: &[Value]) -> Vec<String> {
    let mut stmt = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
        .expect("explain");
    let mut rows = bind(&mut stmt, params).expect("plan");
    let mut out = Vec::new();
    while let Some(r) = rows.next().expect("row") {
        let top = r.get::<_, i64>(1).expect("parent") == 0;
        let detail = r.get::<_, String>(3).expect("detail");
        out.push(if top { format!("^{detail}") } else { detail });
    }
    out
}

/// The statements the reader really runs for a `shape:` term with a node
/// (the list's, its candidate count's and the count's) read `flows` through
/// `flows_host` and from the set by id, also next to a term whose own index
/// SQLite prefers (`method:`, `status:`). Without the lookup they do not,
/// so the test sees the difference.
#[test]
#[allow(
    clippy::used_underscore_binding,
    reason = "the world keeps the project lock in a field it otherwise only holds"
)]
fn shape_terms_read_flows_through_the_host_index() {
    let world = world(0x2e9a_0003, 40, 0);
    let shape = world
        .flows
        .iter()
        .find_map(|(_, f)| shape_of_flow(f))
        .expect("a shape");
    let key = shape.key().as_str().to_owned();
    let conn = crate::open::open_write(&world.dir, &world._acquired.lock).expect("write");
    conn.execute(
        "INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![
            key,
            shape.scheme(),
            shape.host(),
            shape.port(),
            shape.method(),
            shape.template()
        ],
    )
    .expect("node");
    drop(conn);
    let reader = world.reader();
    let before = world.reader().without_shape_lookup();
    let host_index = "SEARCH flows USING INDEX flows_host (host>? AND host<?)";
    for src in [
        format!("shape:{key}"),
        format!("(method:GET) shape:{key}"),
        format!("(status:500) shape:{key}"),
        format!("(time:>1s) shape:{key}"),
    ] {
        let filter = parse(&src);
        for (who, r) in [("lookup", &reader), ("before", &before)] {
            let tx = r.connection().unchecked_transaction().expect("tx");
            let compiled = r.compile(&tx, &filter).expect("compile");
            let opts = ListOptions {
                limit: 1,
                ..ListOptions::default()
            };
            let access = Access::planned(&opts);
            let (list, params) = list_sql(&compiled, &opts, access);
            let count = count_sql(&compiled);
            let plans = [
                plan_of(&tx, &list, &params),
                plan_of(&tx, &count, compiled.params()),
            ];
            drop(tx);
            for plan in plans {
                let text = plan.join("\n");
                let by_host = plan.iter().any(|l| l == host_index);
                // The statement's own read of `flows` takes ids from the set.
                let by_id = plan
                    .iter()
                    .any(|l| l.starts_with("^SEARCH flows") && l.contains("rowid=?"));
                if who == "lookup" {
                    assert!(by_host && by_id, "{src}: not through flows_host\n{text}");
                    assert!(
                        !plan.iter().any(|l| l.starts_with("^SCAN flows")),
                        "{src}\n{text}"
                    );
                } else {
                    assert!(!by_host, "{src}: the reference reads flows_host\n{text}");
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The odd rows a reader keeps.

/// A reader keeps the odd rows while the database is unchanged, and reads
/// them again after any connection commits: an odd row written between two
/// calls is found by the second.
#[test]
#[allow(
    clippy::used_underscore_binding,
    reason = "the world keeps the project lock in a field it otherwise only holds"
)]
fn odd_rows_are_read_again_after_a_change() {
    let world = world(0x2e9a_0004, 10, 0);
    let reader = world.reader();
    let odd = |r: &FlowReader| {
        let tx = r.connection().unchecked_transaction().expect("tx");
        let rows = r.odd_rows(&tx).expect("odd");
        let at = r.odd.borrow().as_ref().map(|(v, _)| *v);
        (rows, at)
    };
    let (first, at) = odd(&reader);
    let (again, at_again) = odd(&reader);
    assert_eq!(
        (&first, at),
        (&again, at_again),
        "unchanged: the same rows, kept"
    );
    let conn = crate::open::open_write(&world.dir, &world._acquired.lock).expect("write");
    conn.execute(
        "INSERT INTO flows (state, origin, provenance, started_at, scheme, host, host_rev, port, method) \
         VALUES ('complete', 'proxy', 'relayed', 0, 'https', 'caf\u{e9}.example', 'x', 443, 'GET')",
        [],
    )
    .expect("odd flow");
    let id = conn.last_insert_rowid();
    drop(conn);
    let (after, at_after) = odd(&reader);
    assert_ne!(at, at_after, "the version moved");
    match (first, after) {
        (OddRows::Ids(before), OddRows::Ids(now)) => {
            assert!(
                !before.contains(&id) && now.contains(&id),
                "{before:?} {now:?}"
            );
        }
        other => panic!("{other:?}"),
    }
    // A lookup with no node reads no odd rows at all.
    let tx = reader.connection().unchecked_transaction().expect("tx");
    let lookup: Option<ShapeLookup> =
        crate::filter_sql::look_up_shapes(&tx, &parse(&format!("shape:{}", key_of(1))), |_| {
            panic!("no node, no odd rows")
        })
        .expect("lookup");
    assert_eq!(lookup.map(|l| l.odd), Some(OddRows::Ids(Vec::new())));
}
