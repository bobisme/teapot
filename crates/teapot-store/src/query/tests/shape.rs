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
///
/// bn-2358: in one transaction, each statement prepared once; a commit per
/// row was most of these tests' time (thousands of commits per test).
fn load(conn: &Connection, case: &Case) {
    let tx = conn.unchecked_transaction().expect("tx");
    load_rows(&tx, case);
    tx.commit().expect("commit");
}

fn load_rows(conn: &Connection, case: &Case) {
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
        conn.prepare_cached(
            "INSERT INTO flows (state, origin, provenance, started_at, scheme, host, host_rev, port, method) \
             VALUES ('complete', 'proxy', 'relayed', 0, ?1, ?2, ?3, ?4, ?5)",
        )
        .expect("flow statement")
        .execute(rusqlite::params![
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
        conn.prepare_cached(
            "INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template) \
             VALUES (?1, ?2, ?3, ?4, ?5, '/')",
        )
        .expect("node statement")
        .execute(rusqlite::params![
            key_of(i),
            SCHEMES[s],
            hosts[h],
            PORTS[p],
            NODE_METHODS[m]
        ])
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

/// The rows whose stored host is not the one the key writes (bn-iq7y): the
/// host `core::shape` carries differs from the stored host lower-cased
/// without trailing dots. The reference form misses them; the looked-up form
/// keeps them.
fn non_canonical_rows(conn: &Connection) -> BTreeSet<i64> {
    let mut stmt = conn
        .prepare("SELECT id, host FROM flows WHERE host IS NOT NULL")
        .expect("prepare");
    stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
        .expect("rows")
        .map(|r| r.expect("row"))
        .filter(|(_, h)| {
            h.len() <= 255
                && h.is_ascii()
                && teapot_core::shape::canonical_host(h)
                    != h.to_ascii_lowercase().trim_end_matches('.')
        })
        .map(|(id, _)| id)
        .collect()
}

/// For every key of the case (and one with no node), and with the odd rows
/// bound as ids and read per statement: the looked-up form selects the
/// reference's rows and the rows with a non-canonical host (bn-iq7y, which
/// the reference misses), alone and inside a larger filter.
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
                let got = sets(conn, &after);
                // Read per statement, the narrowing keeps every candidate
                // host (over-inclusive, never wrong); by id, the rows whose
                // host really differs.
                let extra = if many {
                    ids_of(
                        conn,
                        &format!(
                            "SELECT id FROM flows WHERE flows.host IS NOT NULL AND {}",
                            crate::filter_sql::HOST_CANDIDATES
                        ),
                        &[],
                    )
                    .into_iter()
                    .collect()
                } else {
                    non_canonical_rows(conn)
                };
                // A row kept more is no longer sure for `not`.
                for id in &got.1 {
                    prop_assert!(want.1.contains(id), "{} (many: {}): sure {}", src, many, id);
                }
                for id in &want.1 {
                    prop_assert!(
                        got.1.contains(id) || extra.contains(id),
                        "{} (many: {}): sure lost {}",
                        src,
                        many,
                        id
                    );
                }
                // Nothing the reference keeps is dropped; what is added is
                // a non-canonical row.
                for id in &want.0 {
                    prop_assert!(got.0.contains(id), "{} (many: {}): lost {}", src, many, id);
                }
                for id in &got.0 {
                    prop_assert!(
                        want.0.contains(id) || extra.contains(id),
                        "{} (many: {}): added {}",
                        src,
                        many,
                        id
                    );
                }
                if src.starts_with("shape:") && !many {
                    let both: BTreeSet<i64> = reference.iter().copied().chain(extra).collect();
                    prop_assert_eq!(
                        got.0.iter().copied().collect::<BTreeSet<_>>(),
                        both,
                        "{} (many: {})",
                        src,
                        many
                    );
                }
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

/// A flow the per-row form misses (bn-iq7y): its key's host is not its
/// stored host lower-cased without trailing dots (`Example.COM..` is refused
/// by `core::names`, so the key keeps both dots), and the host is not odd
/// otherwise. The looked-up reader finds it.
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
            // The evaluator's answer, exactly (bn-iq7y).
            assert_eq!(got, want, "{src}");
            // The answer before bn-iq7y, but for the flows the per-row form
            // misses (which `not` then lists).
            let then_ids = all_ids(&before, &filter, Order::OldestFirst);
            let differ = then_ids
                .iter()
                .filter(|id| !got.contains(id))
                .chain(got.iter().filter(|id| !then_ids.contains(id)));
            for id in differ {
                assert!(known_miss(&world, *id), "{src}: {id:?} differs");
                if !missed.contains(id) {
                    missed.push(*id);
                }
            }
            let count = reader.count(&filter, ScanLimits::default()).expect("count");
            // Complete, so exact: `at_most` equals `matched` (its doc).
            assert_eq!(
                (count.matched, count.at_most, count.complete),
                (want.len() as u64, want.len() as u64, true),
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
            // A page of one holds the evaluator's first flow in the order
            // asked (newest first, by id), and is full (`next`) exactly when
            // the evaluator has more; no limit stopped it.
            let mut want = world.want(&filter);
            want.sort_by_key(|id| std::cmp::Reverse(id.to_rowid()));
            let got: Vec<FlowId> = page.flows.iter().map(|s| s.id).collect();
            assert_eq!(
                got,
                want.iter().take(1).copied().collect::<Vec<_>>(),
                "{source} {key}"
            );
            // `next` is set when the page is full (its doc), even if the
            // row was the last one.
            assert_eq!(page.next.is_some(), !got.is_empty(), "{source} {key}");
            assert!(page.scan.stopped.is_none(), "{source} {key}");
            assert!(!got.is_empty() || then.flows.is_empty(), "{source} {key}");
        }
    }
    assert!(
        shapes.len() >= 20 && matched > 40,
        "{} shapes, {matched}",
        shapes.len()
    );
    // The corpus holds the bn-iq7y case (`Example.COM..`): the per-row form
    // misses it, the reader does not.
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
// bn-iq7y: hosts stored in a form the key does not write.

/// Stored hosts `core::names` rewrites or refuses: two trailing dots, a
/// refused host ending in a dot, odd IPv4 forms, a non-canonical IPv6, a
/// port or brackets in the column.
const NON_CANONICAL: &[&str] = &[
    "Example.COM..",
    "example.com..",
    "-bad.com.",
    "127.1",
    "0x7f.0.0.1",
    "2130706433",
    "010.0.0.1",
    "0:0:0:0:0:0:0:1",
    "[::1]",
    "example.com:8080",
];

/// Hosts the key writes as they are stored (lower case, at most one
/// trailing dot).
const CANONICAL: &[&str] = &[
    "example.com",
    "Example.COM",
    "example.com.",
    "10.0.0.1",
    "10.0.0.1.",
    "::1",
];

/// Every stored host, alone in its project and with a node whose host is
/// what `core::shape` writes for it: the narrowing keeps the flow, through
/// the odd rows or the host index, as an evaluator that matches it would
/// need. Canonical forms (an IP literal among them) are not odd rows.
#[test]
fn flows_with_non_canonical_hosts_are_found_by_their_shape() {
    let (_tmp, dir, acquired) = project();
    let conn = crate::open::open_write(&dir, &acquired.lock).expect("write");
    for host in NON_CANONICAL.iter().chain(CANONICAL) {
        conn.execute_batch("DELETE FROM sitemap_nodes; DELETE FROM flows;")
            .expect("clear");
        conn.execute(
            "INSERT INTO flows (state, origin, provenance, started_at, scheme, host, host_rev, port, method) \
             VALUES ('complete', 'proxy', 'relayed', 0, 'https', ?1, ?2, 443, 'GET')",
            rusqlite::params![host, crate::filter_sql::host_key(host)],
        )
        .expect("flow");
        let id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template) \
             VALUES (?1, 'https', ?2, 443, 'GET', '/')",
            rusqlite::params![key_of(0), teapot_core::shape::canonical_host(host)],
        )
        .expect("node");
        let filter = parse(&format!("shape:{}", key_of(0)));
        let found = |many: bool| {
            let lookup = crate::filter_sql::look_up_shapes(&conn, &filter, |c| {
                if many {
                    Ok(OddRows::Many)
                } else {
                    crate::filter_sql::odd_rows(c)
                }
            })
            .expect("lookup")
            .expect("a shape term");
            let c = crate::filter_sql::compile_looked_up(&filter, None, Some(&lookup));
            sets(&conn, &c).0.contains(&id)
        };
        assert!(found(false), "{host:?} not found (odd rows by id)");
        assert!(found(true), "{host:?} not found (odd rows per statement)");
        let odd = crate::filter_sql::odd_rows(&conn).expect("odd");
        let is_odd = odd != OddRows::Ids(Vec::new());
        assert_eq!(
            is_odd,
            NON_CANONICAL.contains(host),
            "{host:?}: odd rows {odd:?}"
        );
    }
}

/// Canonical IP literals are never odd rows, however many there are: a
/// project of addresses must not push the odd set past `MAX_ODD_IDS`.
#[test]
fn canonical_ip_hosts_are_not_odd_rows() {
    let (_tmp, dir, acquired) = project();
    let conn = crate::open::open_write(&dir, &acquired.lock).expect("write");
    for i in 0..(crate::filter_sql::MAX_ODD_IDS + 50) {
        let host = format!("10.{}.{}.{}", i / 65_536, (i / 256) % 256, i % 256);
        conn.execute(
            "INSERT INTO flows (state, origin, provenance, started_at, scheme, host, host_rev, port, method) \
             VALUES ('complete', 'proxy', 'relayed', 0, 'http', ?1, ?2, 80, 'GET')",
            rusqlite::params![host, crate::filter_sql::host_key(&host)],
        )
        .expect("flow");
    }
    assert_eq!(
        crate::filter_sql::odd_rows(&conn).expect("odd"),
        OddRows::Ids(Vec::new())
    );
}

/// The fix costs an ordinary project nothing: with no non-canonical host
/// stored, `shape:` examines exactly the rows the per-row form does, for a
/// list, a page of one and a count.
#[test]
#[allow(
    clippy::used_underscore_binding,
    reason = "the world keeps the project lock in a field it otherwise only holds"
)]
fn the_fix_costs_nothing_without_non_canonical_hosts() {
    let world = world(0x2e9a_0001, 80, 20);
    let conn = crate::open::open_write(&world.dir, &world._acquired.lock).expect("write");
    assert!(non_canonical_rows(&conn).is_empty(), "the premise");
    let mut shapes: Vec<teapot_core::shape::Shape> = Vec::new();
    for (_, flow) in &world.flows {
        if let Some(shape) = shape_of_flow(flow)
            && !shapes.iter().any(|s| s.key() == shape.key())
        {
            shapes.push(shape);
        }
    }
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
    let mut examined = 0;
    for shape in &shapes {
        let key = shape.key().as_str();
        for src in [
            format!("shape:{key}"),
            format!("method:GET shape:{key}"),
            format!("status:200 shape:{key}"),
        ] {
            let filter = parse(&src);
            let (now, then) = (
                reader.count(&filter, ScanLimits::default()).expect("count"),
                before.count(&filter, ScanLimits::default()).expect("count"),
            );
            assert_eq!(now, then, "{src}");
            examined += now.scan.examined;
            let opts = ListOptions {
                limit: 1,
                ..ListOptions::default()
            };
            let (now, then) = (
                reader.list(&filter, &opts).expect("list"),
                before.list(&filter, &opts).expect("list"),
            );
            assert_eq!(now.scan.examined, then.scan.examined, "{src}");
            assert_eq!(
                now.flows.iter().map(|s| s.id).collect::<Vec<_>>(),
                then.flows.iter().map(|s| s.id).collect::<Vec<_>>(),
                "{src}"
            );
        }
    }
    assert!(examined > 0, "nothing was examined");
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
