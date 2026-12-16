//! Tests of the walk that decides what `sitemap show` prints: folds, depth,
//! limit, with no database. The command itself is tested through the CLI
//! (`crates/teapot/tests/cli/sitemap.rs`).

// Path templates are written `/shop/{id}`; they are not format strings.
#![allow(clippy::literal_string_with_formatting_args)]

use super::*;

fn slot(id: i64, template: &str) -> Slot {
    Slot {
        id,
        shape_key: format!("s1-{id:032x}"),
        template: template.to_owned(),
        method: "GET".to_owned(),
        probe: false,
    }
}

fn walk(fold: u32, depth: Option<usize>, room: usize, templates: &[&str]) -> Walk {
    let mut walk = Walk::new(fold, depth, room);
    for (i, t) in templates.iter().enumerate() {
        walk.feed(slot(i64::try_from(i).expect("small"), t));
    }
    walk.finish();
    walk
}

fn shown(walk: &Walk) -> Vec<&str> {
    walk.shown.iter().map(|s| s.template.as_str()).collect()
}

#[test]
fn a_directory_with_more_literal_children_than_the_fold_shows_the_first_ones() {
    let templates: Vec<String> = (0..7).map(|i| format!("/users/u{i}")).collect();
    let refs: Vec<&str> = templates.iter().map(String::as_str).collect();
    let w = walk(3, None, 100, &refs);
    assert_eq!(shown(&w), ["/users/u0", "/users/u1", "/users/u2"]);
    // Exact: 4 children and 4 nodes left out, on the directory they are in.
    assert_eq!(w.folds, [(vec!["users".to_owned()], 4, 4)]);
    assert_eq!(w.folded, 4);
    assert_eq!(w.counted, 7);
    assert_eq!(w.more, 0);
}

#[test]
fn children_are_counted_by_segment_not_by_node() {
    // One literal child with many nodes below it is one child.
    let mut templates = vec!["/a/x".to_owned()];
    templates.extend((0..30).map(|i| format!("/a/x/{i:02}-leaf")));
    templates.push("/a/y".to_owned());
    let refs: Vec<&str> = templates.iter().map(String::as_str).collect();
    let w = walk(2, None, 100, &refs);
    // x, two of its 30 children, and y (a second child of `/a`: not folded).
    assert_eq!(shown(&w), ["/a/x", "/a/x/00-leaf", "/a/x/01-leaf", "/a/y"]);
    // The other 28 children of `/a/x` are literal and folded, on `/a/x`.
    assert_eq!(w.folds, [(vec!["a".to_owned(), "x".to_owned()], 28, 28)]);
}

#[test]
fn placeholders_are_never_folded_and_do_not_count() {
    let w = walk(
        1,
        None,
        100,
        &["/a/b", "/a/{id}", "/a/{id}/x", "/a/{id}.json", "/a/c"],
    );
    // `b` is the one literal child; `c` is folded; the placeholders stay.
    assert_eq!(shown(&w), ["/a/b", "/a/{id}", "/a/{id}/x", "/a/{id}.json"]);
    assert_eq!(w.folds, [(vec!["a".to_owned()], 1, 1)]);
}

#[test]
fn all_turns_folding_off() {
    let templates: Vec<String> = (0..50).map(|i| format!("/d/f{i}")).collect();
    let refs: Vec<&str> = templates.iter().map(String::as_str).collect();
    let w = walk(u32::MAX, None, 1000, &refs);
    assert_eq!(w.shown.len(), 50);
    assert_eq!(w.folds.len(), 0);
    assert_eq!(w.folded, 0);
}

#[test]
fn a_fold_inside_a_fold_is_only_about_the_directory_that_is_shown() {
    // Child `b` is folded away whole: its own children are not a fold of
    // their own.
    let w = walk(1, None, 100, &["/a/x", "/a/b/1", "/a/b/2", "/a/b/3"]);
    assert_eq!(shown(&w), ["/a/x"]);
    assert_eq!(w.folds, [(vec!["a".to_owned()], 1, 3)]);
}

#[test]
fn the_limit_leaves_the_rest_counted_and_gives_no_fold_for_a_cut_directory() {
    let templates: Vec<String> = (0..10).map(|i| format!("/d/f{i}")).collect();
    let refs: Vec<&str> = templates.iter().map(String::as_str).collect();
    // Room for 4, fold at 6: the cut directory's later children are `more`,
    // never `folded`, and there is no fold line to contradict `more`.
    let w = walk(6, None, 4, &refs);
    assert_eq!(w.shown.len(), 4);
    assert_eq!(w.more, 6);
    assert_eq!(w.folded, 0);
    assert_eq!(w.folds.len(), 0);
    assert_eq!(w.counted, 10);
}

#[test]
fn a_directory_whose_first_children_are_all_shown_folds_before_the_limit_is_met() {
    let templates: Vec<String> = (0..10).map(|i| format!("/d/f{i}")).collect();
    let refs: Vec<&str> = templates.iter().map(String::as_str).collect();
    let w = walk(3, None, 4, &refs);
    assert_eq!(w.shown.len(), 3);
    assert_eq!(w.more, 0);
    assert_eq!(w.folds, [(vec!["d".to_owned()], 7, 7)]);
}

#[test]
fn depth_cuts_deep_nodes_and_says_where() {
    let w = walk(
        20,
        Some(2),
        100,
        &["/a", "/a/b", "/a/b/c", "/a/b/d", "/z/y/x"],
    );
    assert_eq!(shown(&w), ["/a", "/a/b"]);
    assert_eq!(w.counted, 5);
    // bn-slr6: one event per directory, with how many nodes are below it.
    let below: Vec<(&Vec<String>, u64)> = w
        .events
        .iter()
        .filter_map(|e| match e {
            Event::Below(path, n) => Some((path, *n)),
            Event::Node(_) => None,
        })
        .collect();
    assert_eq!(below.len(), 2);
    assert_eq!(below[0], (&vec!["a".to_owned(), "b".to_owned()], 2));
    assert_eq!(below[1], (&vec!["z".to_owned(), "y".to_owned()], 1));
    assert_eq!(w.below_dirs, 2);
}

#[test]
fn a_directory_below_the_depth_takes_room_like_a_node() {
    // bn-slr6: 50 directories each with a node below `--depth 2`, room 10:
    // 10 directory events, the other 40 nodes are `more`.
    let templates: Vec<String> = (0..50).map(|i| format!("/d/c{i:02}/x")).collect();
    let refs: Vec<&str> = templates.iter().map(String::as_str).collect();
    let w = walk(u32::MAX, Some(2), 10, &refs);
    assert_eq!(w.below_dirs, 10);
    assert_eq!(w.events.len(), 10);
    assert_eq!(w.more, 40);
    assert_eq!(w.counted, 50);
}

#[test]
fn the_root_path_is_a_node_with_no_segments() {
    let w = walk(20, None, 10, &["/", "/a"]);
    assert_eq!(shown(&w), ["/", "/a"]);
}

#[test]
fn labels_are_clipped_and_hosts_say_their_port() {
    assert_eq!(clip("short"), "short");
    let long = "x".repeat(LABEL_CLIP + 10);
    let clipped = clip(&long);
    assert_eq!(clipped.chars().count(), LABEL_CLIP + 1);
    assert!(clipped.ends_with('~'));
    assert_eq!(host_label("https", "a.test", 443), "https://a.test");
    assert_eq!(host_label("http", "a.test", 8080), "http://a.test:8080");
    assert_eq!(host_label("https", "::1", 8443), "https://[::1]:8443");
}

#[test]
fn a_chain_of_directories_is_one_row() {
    let w = walk(
        20,
        None,
        10,
        &["/api/v1/orders/{id}", "/api/v1/orders/{id}/items"],
    );
    let mut root = Tnode::default();
    for event in &w.events {
        if let Event::Node(i) = event {
            root.at(&segments(&w.shown[*i].template)).own.push(*i);
        }
    }
    let nodes = BTreeMap::new();
    let host = HostRow {
        scheme: "https".to_owned(),
        host: "a.test".to_owned(),
        port: 443,
        nodes: 2,
        in_scope: 0,
        out_of_scope: 0,
    };
    let mut layout = Layout {
        host: &host,
        host_name: "https://a.test".to_owned(),
        nodes: &nodes,
        shown: &w.shown,
        filter: &[],
        rows: Vec::new(),
    };
    let mut path = Vec::new();
    for child in &root.children {
        layout.render(child, 1, Vec::new(), &mut path);
    }
    let trees: Vec<&str> = layout.rows.iter().map(|r| r.tree.as_str()).collect();
    assert_eq!(trees, ["  /api/v1/orders/{id}", "    /items"]);
}

/// A clock whose monotonic time moves `step` each time it is read.
#[derive(Debug)]
struct Stepping {
    step: Duration,
    reads: std::sync::atomic::AtomicU32,
}

impl crate::clock::Clock for Stepping {
    fn now_utc(&self) -> OffsetDateTime {
        time::macros::datetime!(2030-03-04 05:06:07 UTC)
    }

    fn monotonic(&self) -> Duration {
        let n = self
            .reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.step * n
    }
}

fn bound(step: Duration) -> FilterBound {
    FilterBound::new(std::sync::Arc::new(Stepping {
        step,
        reads: std::sync::atomic::AtomicU32::new(0),
    }))
}

/// bn-2epn: `--filter` stops at `FILTER_TIME` on its clock, counted from
/// the first lookup, and says so; the first lookup always runs; without
/// time passing it stops at `FILTER_CHECKS`.
#[test]
fn the_filter_stops_at_its_time_bound_or_its_check_bound() {
    let mut b = bound(Duration::from_secs(1));
    let mut ran = 0;
    while b.next() {
        ran += 1;
    }
    // Reads at 0 s (start), 1 s, ..., 4 s run; the read at 5 s stops.
    assert_eq!((ran, b.checks, b.stopped), (5, 5, Some(FilterStop::Time)));
    assert!(!b.next(), "a stopped bound stays stopped");

    let mut b = bound(FILTER_TIME * 10);
    assert!(b.next(), "the first lookup runs whatever the clock says");
    assert!(!b.next());
    assert_eq!((b.checks, b.stopped), (1, Some(FilterStop::Time)));

    let mut b = bound(Duration::ZERO);
    while b.next() {}
    assert_eq!(
        (b.checks, b.stopped),
        (FILTER_CHECKS, Some(FilterStop::Checks))
    );
}

/// The command a sitemap result offers repeats the filter as the
/// audit log records it, also when a credential spans two words.
#[test]
fn the_sitemap_command_never_carries_a_filters_credentials() {
    let args = SitemapShowArgs {
        filter: [
            "authorization:bearer",
            "M1token-4d8b2f6a9c",
            "url:http://bob:M2user-9b4e2c7a1d@h.test/?token=M3tok-7e3a9c1d5b",
        ]
        .map(str::to_owned)
        .to_vec(),
        ..SitemapShowArgs::default()
    };
    let line = command(&args, Some(500), true);
    assert!(line.is_redacted());
    for m in [
        "M1token-4d8b2f6a9c",
        "M2user-9b4e2c7a1d",
        "M3tok-7e3a9c1d5b",
    ] {
        assert!(!line.as_str().contains(m), "{m} in {}", line.as_str());
    }
    assert_eq!(
        command(&SitemapShowArgs::default(), None, false).as_str(),
        "teapot sitemap show"
    );
}

// ---- one snapshot (bn-2ydc8) ------------------------------------------------

mod snapshot {
    use super::*;
    use teapot_store::open::open_write;
    use teapot_store::project::ProjectDir;

    use crate::commands::snapshot::hook;

    const SHAPE: &str = "s1-0000000000000000000000000000000b";

    /// bn-2ydc8: the site-map follower folds a flow while `sitemap show`
    /// reads. The counts are read first (flow 1 is not folded yet: backlog
    /// 1), the follower commits its node and the watermark, and the hosts
    /// are read next. Without one snapshot the page says "behind: 1 flow"
    /// and lists the host of that very flow; with it the page is the map as
    /// the counts saw it, and the next page is the map after the commit.
    #[test]
    fn a_node_folded_while_the_page_is_read_is_not_half_on_it() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("test").expect("acquire");
        let conn = open_write(&dir, &acquired.lock).expect("writer");
        conn.execute_batch(
            "INSERT INTO flows (state, origin, provenance, started_at) \
             VALUES ('complete', 'proxy', 'relayed', 1);",
        )
        .expect("flow");
        let folded = std::cell::RefCell::new(Some(conn));
        let _hook = hook::set(move || {
            // The follower's commit: the node of flow 1 and the watermark.
            let Some(conn) = folded.borrow_mut().take() else {
                return;
            };
            conn.execute_batch(&format!(
                "INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template, count) \
                 VALUES ('{SHAPE}', 'https', 'shop.example', 443, 'GET', '/orders', 1); \
                 UPDATE sitemap_state SET watermark = 1 WHERE singleton = 1;"
            ))
            .expect("fold");
        });
        let ctx = Offline::new(Some(tmp.path().to_owned()));
        let args = SitemapShowArgs::default();

        // The page began before the commit: the map as the counts saw it.
        let first = show(&ctx, &args).expect("show").value;
        hook::clear();
        assert_eq!(first.backlog, 1, "{first:#?}");
        assert!(first.map.starts_with("behind"), "{first:#?}");
        assert_eq!(first.hosts, 0, "{first:#?}");
        assert!(first.rows.is_empty(), "{first:#?}");

        // The next page began after it.
        let second = show(&ctx, &args).expect("show").value;
        assert_eq!(second.backlog, 0, "{second:#?}");
        assert!(second.map.starts_with("current"), "{second:#?}");
        assert_eq!(second.hosts, 1, "{second:#?}");
        assert_eq!(second.nodes, 1, "{second:#?}");
        assert!(!second.rows.is_empty(), "{second:#?}");
    }
}
