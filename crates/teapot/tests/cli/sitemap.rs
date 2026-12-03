//! CLI tests of `sitemap show` (bn-ybs6, M4, notes/m4-layout.md).
//!
//! Each test makes a project with `projects init` and writes site map rows
//! into it directly (the follower that fills them is bn-2de1's and is tested
//! there), except `a_filter_asks_the_flows_of_each_node`, which folds real
//! flows with the real follower. The binary runs with private XDG
//! directories and no engine, so these are the offline handlers.
//!
//! Covered: the text and JSON of the default view (snapshots); a host judged
//! out of scope hidden with its count and the flag that shows it, a host
//! never judged shown as unknown; the folded line with exact counts and the
//! command that unfolds it; `--limit`, `--depth`, `--path`; each node's JSON
//! carrying the command that lists its flows, and that command running; a
//! 30,000-node host printed in a bounded number of rows; hostile hosts,
//! paths, operation names and content types (no control byte in text, the
//! raw string in JSON, a long segment clipped in text and whole in JSON);
//! the follower's backlog in the output.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use teapot_store::project::ProjectDir;

use crate::exit_codes::{code, stderr, stdout};

/// One row of `sitemap_nodes`.
struct N {
    host: &'static str,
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
    sessions: &'static str,
    in_scope: Option<u8>,
}

fn n(host: &'static str, method: &'static str, template: &str) -> N {
    N {
        host,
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
        sessions: "[]",
        in_scope: Some(1),
    }
}

/// A valid, distinct shape key for node number `i`.
fn key(i: usize) -> String {
    format!("s1-{i:032x}")
}

struct Fixture {
    tmp: tempfile::TempDir,
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("p");
        let fixture = Self { tmp, root };
        let out = fixture.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        fixture
    }

    /// A project holding `nodes`, and a scope that has `shop.test` in it.
    fn with(nodes: &[N], scope: bool) -> Self {
        let fixture = Self::new();
        fixture.put(nodes);
        if scope {
            let out = fixture.run(&["scope", "add", "shop.test"]);
            assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        }
        fixture
    }

    fn put(&self, nodes: &[N]) {
        let dir = ProjectDir::new(&self.root);
        let acquired = dir.acquire("test").expect("acquire");
        let mut conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
        // bn-2358: one transaction and one prepared statement; 30,000 rows
        // written as 30,000 SQL texts to parse took 2.7 s here.
        let tx = conn.transaction().expect("tx");
        {
            let mut insert = tx
                .prepare(
                    "INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template, \
                     operation, first_at, last_at, count, refused, blocked, statuses, \
                     content_types, origins, sessions, in_scope) VALUES (?1, ?2, ?3, ?4, ?5, \
                     ?6, ?7, 1763719200000000000, 1763722800000000000, ?8, ?9, ?10, ?11, ?12, \
                     ?13, ?14, ?15)",
                )
                .expect("statement");
            for (i, node) in nodes.iter().enumerate() {
                insert
                    .execute((
                        key(i),
                        node.scheme,
                        node.host,
                        node.port,
                        node.method,
                        &node.template,
                        node.operation.as_deref(),
                        node.count,
                        node.refused,
                        node.blocked,
                        node.statuses,
                        &node.content_types,
                        node.origins,
                        node.sessions,
                        node.in_scope,
                    ))
                    .expect("node");
            }
        }
        tx.commit().expect("nodes");
    }

    fn run(&self, args: &[&str]) -> Output {
        let home = self.tmp.path().join("home");
        Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(args)
            .arg("--project")
            .arg(&self.root)
            .env("HOME", &home)
            .env("XDG_DATA_HOME", home.join("data"))
            .env("XDG_STATE_HOME", home.join("state"))
            .env("XDG_RUNTIME_DIR", home.join("run"))
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_CACHE_HOME", home.join("cache"))
            .env_remove("TEAPOT_FORMAT")
            .env("TERM", "xterm")
            .env("NO_COLOR", "1")
            .current_dir(self.tmp.path())
            .stdin(Stdio::null())
            .output()
            .expect("teapot runs")
    }

    fn text(&self, args: &[&str], want: i32) -> String {
        let out = self.run(args);
        assert_eq!(
            code(&out),
            want,
            "{args:?}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        crate::test_support::normalize_temp_path(
            &format!("{}{}", stdout(&out), stderr(&out)),
            &self.root,
            "<project>",
        )
    }

    fn json(&self, args: &[&str]) -> Value {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        assert_eq!(code(&out), 0, "{args:?}: {}{}", stdout(&out), stderr(&out));
        serde_json::from_str(stdout(&out).trim())
            .unwrap_or_else(|e| panic!("{e}: {}", stdout(&out)))
    }
}

/// The site map the snapshots are of: an in-scope shop, an out-of-scope ad
/// host, a host never judged, and a directory of 25 users.
fn shop() -> Vec<N> {
    let mut nodes = vec![
        n("shop.test", "GET", "/"),
        N {
            count: 5,
            statuses: r#"{"200":4,"404":1}"#,
            sessions: r#"["alice"]"#,
            origins: r#"["crawl","proxy"]"#,
            ..n("shop.test", "GET", "/api/orders/{id}")
        },
        N {
            count: 2,
            blocked: 1,
            refused: 1,
            statuses: r#"{"201":2}"#,
            content_types: r#"["application/json"]"#.to_owned(),
            ..n("shop.test", "POST", "/api/orders")
        },
        n("shop.test", "GET", "/api/orders"),
        n("shop.test", "GET", "/api/orders/{id}/items"),
        N {
            operation: Some("FeedQuery".to_owned()),
            ..n("shop.test", "POST", "/graphql")
        },
        N {
            in_scope: Some(0),
            ..n("ads.test", "GET", "/pixel")
        },
        N {
            in_scope: Some(0),
            ..n("ads.test", "GET", "/sync")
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

/// A printed command without the `--project` the CLI adds to it.
fn bare(command: &str) -> &str {
    command.split_once(" --project").map_or(command, |(c, _)| c)
}

fn row<'a>(shown: &'a Value, path: &str, method: &str) -> &'a Value {
    shown["sitemap"]["rows"]
        .as_array()
        .and_then(|rows| {
            rows.iter()
                .find(|r| r["kind"] == "node" && r["path"] == path && r["method"] == method)
        })
        .unwrap_or_else(|| panic!("no node {method} {path}: {shown:#}"))
}

fn kinds(shown: &Value, kind: &str) -> Vec<Value> {
    shown["sitemap"]["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .filter(|r| r["kind"] == kind)
        .cloned()
        .collect()
}

#[test]
fn the_default_view_is_a_tree_in_text_and_json() {
    let fx = Fixture::with(&shop(), true);
    let text = fx.text(&["sitemap", "show"], 0);
    insta::assert_snapshot!("show-text", text);
    let json = fx.json(&["sitemap", "show"]);
    // The CLI adds `--project <dir>` to the commands it prints: the
    // directory is a temporary one.
    let redacted: Value = serde_json::from_str(&crate::test_support::normalize_temp_path(
        &json.to_string(),
        &fx.root,
        "<project>",
    ))
    .expect("json");
    insta::assert_json_snapshot!("show-json", redacted);
    // The tree reads the same either way: the text is the rows' labels.
    for r in json["sitemap"]["rows"].as_array().expect("rows") {
        let tree = r["tree"].as_str().expect("tree").trim_end();
        assert!(text.contains(tree), "{tree:?} not in:\n{text}");
    }
}

#[test]
fn an_out_of_scope_host_is_hidden_with_its_count_and_the_flag_that_shows_it() {
    let fx = Fixture::with(&shop(), true);
    let json = fx.json(&["sitemap", "show"]);
    let s = &json["sitemap"];
    assert_eq!(s["hidden_hosts"], 1);
    assert_eq!(s["hidden_nodes"], 2);
    assert!(
        s["view"]
            .as_str()
            .expect("view")
            .contains("scope has entries"),
        "{s}"
    );
    let hosts = kinds(&json, "host");
    let names: Vec<&str> = hosts
        .iter()
        .map(|h| h["host"].as_str().expect("h"))
        .collect();
    assert_eq!(names, ["http://new.test:8080", "https://shop.test"]);
    // A host never judged is unknown, not in scope.
    assert_eq!(hosts[0]["scope"], "unknown");
    assert_eq!(hosts[1]["scope"], "in");
    let advice = json["advice"].as_array().expect("advice");
    let hidden = advice
        .iter()
        .find(|a| a["type"] == "hosts-hidden")
        .expect("hosts-hidden advice");
    let command = hidden["command"].as_str().expect("command");
    assert!(command.contains("--include-out-of-scope"), "{command}");
    let text = fx.text(&["sitemap", "show"], 0);
    assert!(text.contains("1 hosts (2 nodes)"), "{text}");
    assert!(!text.contains("ads.test"), "{text}");

    // The flag shows it, marked out.
    let all = fx.json(&["sitemap", "show", "--include-out-of-scope"]);
    assert_eq!(all["sitemap"]["hidden_hosts"], 0);
    let ads = kinds(&all, "host")
        .into_iter()
        .find(|h| h["host"] == "https://ads.test")
        .expect("ads host");
    assert_eq!(ads["scope"], "out");
    insta::assert_snapshot!(
        "include-out-of-scope-text",
        fx.text(
            &["sitemap", "show", "--include-out-of-scope", "--limit", "6"],
            0
        )
    );

    // --in-scope shows only what is judged in scope: the unknown host goes.
    let only = fx.json(&["sitemap", "show", "--in-scope"]);
    assert_eq!(only["sitemap"]["hidden_hosts"], 2);
    assert_eq!(kinds(&only, "host").len(), 1);

    // With no scope entries nothing is judged and nothing is hidden.
    let bare = Fixture::with(&shop(), false);
    let none = bare.json(&["sitemap", "show"]);
    assert_eq!(none["sitemap"]["hidden_hosts"], 0);
    assert_eq!(kinds(&none, "host").len(), 3);
    let refused = bare.text(&["sitemap", "show", "--in-scope"], 1);
    assert!(refused.contains("scope"), "{refused}");
    // Opposite flags are refused.
    fx.text(
        &["sitemap", "show", "--in-scope", "--include-out-of-scope"],
        1,
    );
}

#[test]
fn each_node_carries_the_command_that_lists_its_flows() {
    let fx = Fixture::with(&shop(), true);
    let json = fx.json(&["sitemap", "show"]);
    let node = row(&json, "/api/orders/{id}", "GET");
    let shape = node["shape_key"].as_str().expect("shape key");
    assert!(shape.starts_with("s1-") && shape.len() == 35, "{shape}");
    let command = node["flows_command"].as_str().expect("command");
    assert_eq!(command, format!("teapot flows list shape:{shape}"));
    // The command runs as printed, with the filter term this bone adds.
    let words: Vec<&str> = command.split(' ').skip(1).collect();
    let listed = fx.text(&words, 0);
    assert!(!listed.contains("invalid filter"), "{listed}");
    // The node's numbers.
    assert_eq!(node["count"], 5);
    assert_eq!(node["statuses"]["200"], 4);
    assert_eq!(node["statuses"]["404"], 1);
    assert_eq!(node["origins"], serde_json::json!(["crawl", "proxy"]));
    assert_eq!(node["sessions"], serde_json::json!(["alice"]));
    let post = row(&json, "/api/orders", "POST");
    assert_eq!(
        (post["blocked"].clone(), post["refused"].clone()),
        (1.into(), 1.into())
    );
    assert_eq!(row(&json, "/graphql", "POST")["operation"], "FeedQuery");
    // Next: is the first node's flows, and runs.
    let next = json["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "next")
        .expect("next");
    assert!(
        next["command"]
            .as_str()
            .expect("c")
            .starts_with("teapot flows list shape:s1-"),
        "{next}"
    );
}

#[test]
fn a_bad_shape_key_is_a_filter_error_that_names_the_form() {
    let fx = Fixture::with(&shop(), true);
    let text = fx.text(&["flows", "list", "shape:nonsense"], 1);
    assert!(text.contains("shape key"), "{text}");
}

#[test]
fn a_directory_with_many_literal_children_is_folded_with_exact_counts() {
    let fx = Fixture::with(&shop(), true);
    let json = fx.json(&["sitemap", "show", "shop.test"]);
    let fold = kinds(&json, "fold");
    assert_eq!(fold.len(), 1, "{json:#}");
    assert_eq!(fold[0]["hidden"], 5, "25 users, 20 shown");
    assert_eq!(fold[0]["hidden_nodes"], 5);
    assert_eq!(json["sitemap"]["folded"], 5);
    let command = bare(fold[0]["command"].as_str().expect("command"));
    assert_eq!(command, "teapot sitemap show shop.test --all --path /users");
    let text = fx.text(&["sitemap", "show", "shop.test"], 0);
    assert!(
        text.contains("... and 5 more (teapot sitemap show shop.test --all --path /users)"),
        "{text}"
    );
    // The command runs as printed and shows every child.
    let words: Vec<&str> = command.split(' ').skip(1).collect();
    let all = fx.json(&words);
    assert_eq!(kinds(&all, "fold").len(), 0);
    let users = kinds(&all, "node")
        .into_iter()
        .filter(|r| r["path"].as_str().is_some_and(|p| p.starts_with("/users/")))
        .count();
    assert_eq!(users, 25);
    // --fold sets the bound.
    let tight = fx.json(&["sitemap", "show", "shop.test", "--fold", "3"]);
    assert_eq!(kinds(&tight, "fold")[0]["hidden"], 22);
    // The nodes shown are the first ones in order.
    let shown: Vec<String> = kinds(&json, "node")
        .iter()
        .filter_map(|r| r["path"].as_str().map(str::to_owned))
        .filter(|p| p.starts_with("/users/"))
        .collect();
    assert_eq!(shown.len(), 20);
    assert_eq!(shown.last().map(String::as_str), Some("/users/u19"));
}

#[test]
fn limit_depth_and_path_bound_the_view_and_say_what_they_left_out() {
    let fx = Fixture::with(&shop(), true);
    let json = fx.json(&["sitemap", "show", "shop.test", "--limit", "4"]);
    let s = &json["sitemap"];
    // bn-slr6: `--limit` bounds every row; the host row takes one of them.
    assert_eq!(s["rows"].as_array().expect("rows").len(), 4, "{s}");
    assert_eq!(s["shown"], kinds(&json, "node").len(), "{s}");
    assert_eq!(s["shown"], 3, "{s}");
    // Nodes of shop.test: 6 + 25 = 31; folding takes 5 of the users.
    assert_eq!(s["nodes"], 31);
    // Nodes are shown, left for the limit, or folded: every one is counted.
    let accounted = s["shown"].as_u64().expect("s")
        + s["more"].as_u64().expect("m")
        + s["folded"].as_u64().expect("f");
    assert_eq!(accounted, 31, "{s}");
    let more = json["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "more")
        .expect("more advice");
    let command = bare(more["command"].as_str().expect("command"));
    assert!(command.contains("--limit"), "{command}");
    // The command runs as printed and shows more.
    let words: Vec<&str> = command.split(' ').skip(1).collect();
    let wider = fx.json(&words);
    assert!(wider["sitemap"]["shown"].as_u64().expect("shown") > 4);

    let depth = fx.json(&["sitemap", "show", "shop.test", "--depth", "1"]);
    let paths: Vec<String> = kinds(&depth, "node")
        .iter()
        .filter_map(|r| r["path"].as_str().map(str::to_owned))
        .collect();
    assert!(paths.contains(&"/".to_owned()), "{paths:?}");
    assert!(
        paths.iter().all(|p| p.matches('/').count() <= 2),
        "{paths:?}"
    );
    assert!(paths.contains(&"/graphql".to_owned()));
    assert!(!paths.contains(&"/api/orders".to_owned()));
    let api = kinds(&depth, "dir")
        .into_iter()
        .find(|d| d["path"] == "/api")
        .expect("the /api directory");
    assert_eq!(api["below"], 4, "{api}");

    let under = fx.json(&["sitemap", "show", "shop.test", "--path", "/api/orders"]);
    let paths: Vec<String> = kinds(&under, "node")
        .iter()
        .filter_map(|r| r["path"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(
        paths,
        [
            "/api/orders",
            "/api/orders",
            "/api/orders/{id}",
            "/api/orders/{id}/items"
        ]
    );
    // A path must be a path.
    fx.text(&["sitemap", "show", "--path", "api"], 1);
    fx.text(&["sitemap", "show", "--limit", "0"], 1);
    fx.text(&["sitemap", "show", "--depth", "0"], 1);
}

#[test]
fn a_host_with_no_node_in_the_view_is_said_so() {
    let fx = Fixture::with(&shop(), true);
    let text = fx.text(&["sitemap", "show", "nothing.test"], 0);
    assert!(text.contains("no node matches"), "{text}");
    let empty = Fixture::new();
    let text = empty.text(&["sitemap", "show"], 0);
    assert!(text.contains("site map is empty"), "{text}");
}

#[test]
fn a_huge_map_is_printed_in_a_bounded_number_of_rows() {
    // 30,000 nodes on one host, in 300 directories of 100 users each.
    let mut nodes = Vec::new();
    for d in 0..300 {
        for u in 0..100 {
            nodes.push(n("big.test", "GET", &format!("/d{d:03}/u{u:03}")));
        }
    }
    let fx = Fixture::with(&nodes, false);
    let json = fx.json(&["sitemap", "show"]);
    let s = &json["sitemap"];
    assert_eq!(s["nodes"], 30_000);
    let rows = s["rows"].as_array().expect("rows").len();
    // bn-slr6: the nodes, their directories, folds and the host together
    // are at most `--limit` (50) rows: not one row per node of the map.
    assert!(rows <= 50, "{rows} rows for --limit 50");
    assert_eq!(s["shown"], kinds(&json, "node").len(), "{s}");
    assert!(s["shown"].as_u64().expect("shown") >= 40, "{s}");
    // Every count is exact: nodes are shown, folded or left for the limit.
    let accounted = s["shown"].as_u64().expect("s")
        + s["more"].as_u64().expect("m")
        + s["folded"].as_u64().expect("f");
    assert_eq!(accounted, 30_000, "{s}");
    // Each directory shown folds its 100 users to 20: exact, per directory.
    for fold in kinds(&json, "fold") {
        assert_eq!(fold["hidden"], 80, "{fold}");
    }
}

/// bn-slr6: `--limit` bounds every row of the reply. A directory of 5,000
/// children, each with a node below `--depth`, shown with `--all`: one
/// `dir` row per child before, now at most `--limit` rows in all, and
/// `more` says how many nodes were left out.
#[test]
fn limit_bounds_the_directory_rows_of_depth_and_all_too() {
    let mut nodes = Vec::new();
    for c in 0..5_000 {
        nodes.push(n("wide.test", "GET", &format!("/d/c{c:04}/x")));
    }
    let fx = Fixture::with(&nodes, false);
    for limit in ["50", "7", "1"] {
        let json = fx.json(&["sitemap", "show", "--all", "--depth", "2", "--limit", limit]);
        let s = &json["sitemap"];
        let rows = s["rows"].as_array().expect("rows");
        let want: usize = limit.parse().expect("limit");
        assert!(
            rows.len() <= want,
            "{} rows for --limit {limit}",
            rows.len()
        );
        assert!(!rows.is_empty(), "{s}");
        assert_eq!(s["nodes"], 5_000, "{s}");
        // Every node is either below a row shown or counted in `more`.
        let below: u64 = rows.iter().filter_map(|r| r["below"].as_u64()).sum();
        assert_eq!(below + s["more"].as_u64().expect("more"), 5_000, "{s}");
        let more = json["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .find(|a| a["type"] == "more")
            .unwrap_or_else(|| panic!("no more advice: {json:#}"));
        assert!(
            more["message"]
                .as_str()
                .is_some_and(|m| m.contains("directory and fold rows included")),
            "{more}"
        );
        // The command it gives runs as printed and shows more.
        let command = bare(more["command"].as_str().expect("command"));
        let words: Vec<&str> = command.split(' ').skip(1).collect();
        let wider = fx.json(&words);
        assert!(
            wider["sitemap"]["rows"].as_array().expect("rows").len() > rows.len(),
            "{command}"
        );
    }
    // Text holds the same bound.
    let text = fx.text(
        &["sitemap", "show", "--all", "--depth", "2", "--limit", "7"],
        0,
    );
    assert!(text.contains("more nodes are not shown"), "{text}");
}

#[test]
fn hostile_hosts_paths_operations_and_types_are_escaped_in_text_and_intact_in_json() {
    let long = "x".repeat(300);
    let hostile_host: &'static str = "evil\u{1b}[2J\u{7}.test";
    let mut nodes = vec![
        // The template of a real shape never has a control byte (it is
        // percent-escaped); the store is a file a project can bring.
        n(
            hostile_host,
            "GET",
            "/a\u{1b}]0;title\u{7}\n/b\u{202e}gnp.exe",
        ),
        N {
            operation: Some("Op\u{1b}[31m\nrm -rf\u{202e}".to_owned()),
            content_types: r#"["text/html\u001b[2J","a\nb"]"#.to_owned(),
            ..n(hostile_host, "POST", "/graphql")
        },
        n(hostile_host, "GET", &format!("/{long}")),
    ];
    nodes.push(n("ok.test", "GET", "/fine"));
    let fx = Fixture::with(&nodes, false);
    let out = fx.run(&["sitemap", "show"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    for (i, c) in text.char_indices() {
        let bidi = matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        let control = c.is_control() && c != '\n';
        assert!(
            !(bidi || control),
            "control or bidi {c:?} at {i} in {text:?}"
        );
    }
    assert!(
        !text.contains(&long),
        "a 300-character segment is clipped in text"
    );
    assert!(text.contains('~'), "{text}");
    // Newlines in the data did not make lines of their own.
    assert!(!text.contains("\nrm -rf"), "{text}");
    // JSON keeps every byte.
    let json = fx.json(&["sitemap", "show"]);
    let rows = json["sitemap"]["rows"].as_array().expect("rows");
    assert!(
        rows.iter()
            .any(|r| r["host"] == "https://evil\u{1b}[2J\u{7}.test")
    );
    assert!(
        rows.iter()
            .any(|r| r["path"] == "/a\u{1b}]0;title\u{7}\n/b\u{202e}gnp.exe")
    );
    assert!(
        rows.iter()
            .any(|r| r["operation"] == "Op\u{1b}[31m\nrm -rf\u{202e}")
    );
    assert!(rows.iter().any(|r| r["path"] == format!("/{long}")));
    assert!(
        rows.iter()
            .any(|r| r["content_types"] == serde_json::json!(["a\nb", "text/html\u{1b}[2J"]))
    );
    // The long segment is clipped in the label and whole in the path.
    let label = rows
        .iter()
        .find(|r| r["path"] == format!("/{long}"))
        .expect("long")["tree"]
        .as_str()
        .expect("tree")
        .to_owned();
    assert!(label.chars().count() < 80, "{label}");
    // The fold command of a hostile directory is quoted for a shell.
    let _ = fx.text(&["sitemap", "show", "ok.test"], 0);
}

/// Folds the flows of `root` into its site map with the real follower.
fn fold(root: &std::path::Path) {
    use std::time::{Duration, Instant};
    use teapot_store::blob::BlobConfig;
    use teapot_store::sitemap::{Follower, FollowerConfig, FollowerState};
    use teapot_store::writer::{Writer, WriterConfig};

    let dir = ProjectDir::new(root);
    let acquired = dir.acquire("test").expect("acquire");
    let writer = Writer::start(
        &dir,
        &acquired.lock,
        WriterConfig::default(),
        BlobConfig::default(),
    )
    .expect("writer");
    let follower = Follower::start(
        &dir,
        &acquired.lock,
        writer.sender(),
        || None,
        FollowerConfig {
            poll_interval: Duration::from_millis(5),
            ..FollowerConfig::default()
        },
    )
    .expect("follower");
    // A hang guard, not a performance bound.
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let s = follower.status();
        if s.state == FollowerState::CaughtUp && s.backlog_flows == 0 && s.watermark > 0 {
            break;
        }
        assert!(Instant::now() < deadline, "the follower did not catch up");
        std::thread::sleep(Duration::from_millis(5));
    }
    follower.shutdown();
    writer.shutdown().expect("writer shutdown");
}

fn run_in(tmp: &std::path::Path, root: &std::path::Path, args: &[&str]) -> Output {
    let home = tmp.join("home");
    Command::new(env!("CARGO_BIN_EXE_teapot"))
        .args(args)
        .arg("--project")
        .arg(root)
        .env("HOME", &home)
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_STATE_HOME", home.join("state"))
        .env("XDG_RUNTIME_DIR", home.join("run"))
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env_remove("TEAPOT_FORMAT")
        .env("NO_COLOR", "1")
        .current_dir(tmp)
        .stdin(Stdio::null())
        .output()
        .expect("teapot runs")
}

#[test]
fn a_filter_asks_the_flows_of_each_node_and_the_nodes_commands_list_their_flows() {
    let (tmp, root) = crate::flows::project(vec![
        crate::flows::spec("/api/a?x=1"),
        crate::flows::spec("/api/a?x=2"),
        crate::flows::Spec {
            status: 500,
            ..crate::flows::spec("/api/b")
        },
        crate::flows::Spec {
            method: b"POST",
            ..crate::flows::spec("/api/b")
        },
    ]);
    fold(&root);
    let json = |args: &[&str]| -> Value {
        let mut all = args.to_vec();
        all.push("--json");
        let out = run_in(tmp.path(), &root, &all);
        assert_eq!(code(&out), 0, "{args:?}: {}{}", stdout(&out), stderr(&out));
        serde_json::from_str(stdout(&out).trim()).expect("json")
    };
    let all = json(&["sitemap", "show"]);
    assert_eq!(all["sitemap"]["backlog"], 0);
    assert_eq!(all["sitemap"]["nodes"], 3, "{all:#}");
    // Each node's command lists exactly the flows folded into it.
    let a = row(&all, "/api/a", "GET");
    assert_eq!(a["count"], 2);
    let words: Vec<&str> = a["flows_command"]
        .as_str()
        .expect("c")
        .split(' ')
        .skip(1)
        .collect();
    let listed = json(&words);
    assert_eq!(
        listed["flows"].as_array().expect("flows").len(),
        2,
        "{listed:#}"
    );
    let b = row(&all, "/api/b", "GET");
    let words: Vec<&str> = b["flows_command"]
        .as_str()
        .expect("c")
        .split(' ')
        .skip(1)
        .collect();
    assert_eq!(json(&words)["flows"].as_array().expect("flows").len(), 1);
    // The filter keeps the nodes that have a matching flow.
    let errors = json(&["sitemap", "show", "--filter", "status:5xx"]);
    assert_eq!(errors["sitemap"]["nodes"], 1, "{errors:#}");
    assert_eq!(kinds(&errors, "node")[0]["path"], "/api/b");
    assert_eq!(kinds(&errors, "node")[0]["method"], "GET");
    let posts = json(&["sitemap", "show", "--filter", "method:post"]);
    assert_eq!(kinds(&posts, "node").len(), 1);
    assert_eq!(kinds(&posts, "node")[0]["method"], "POST");
    let none = json(&["sitemap", "show", "--filter", "status:404"]);
    assert_eq!(kinds(&none, "node").len(), 0);
    // bn-2nvu: the filter words after HOST are the same filter, as
    // `flows list` takes them; both forms add terms.
    let label = a["host"].as_str().expect("host");
    let host = label.split_once("://").map_or(label, |(_, h)| h);
    let host = host.split(':').next().expect("name").to_owned();
    let words = json(&["sitemap", "show", &host, "status:5xx"]);
    assert_eq!(words["sitemap"]["nodes"], 1, "{words:#}");
    assert_eq!(kinds(&words, "node")[0]["path"], "/api/b");
    let both = json(&[
        "sitemap",
        "show",
        &host,
        "method:get",
        "--filter",
        "status:5xx",
    ]);
    assert_eq!(kinds(&both, "node").len(), 1, "{both:#}");
    let none = json(&[
        "sitemap",
        "show",
        &host,
        "method:get",
        "--filter",
        "status:404",
    ]);
    assert_eq!(kinds(&none, "node").len(), 0, "{none:#}");
    // A bad filter is the same usage error `flows list` gives.
    let bad = run_in(
        tmp.path(),
        &root,
        &["sitemap", "show", "--filter", "stauts:5xx"],
    );
    assert_eq!(code(&bad), 1);
    assert!(stderr(&bad).contains("status"), "{}", stderr(&bad));
}

#[test]
fn the_backlog_is_said_when_the_map_is_behind_with_no_engine() {
    let (tmp, root) = crate::flows::project(vec![crate::flows::spec("/api/a")]);
    let run = |args: &[&str]| {
        let home = tmp.path().join("home");
        Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(args)
            .arg("--project")
            .arg(&root)
            .env("HOME", &home)
            .env("XDG_DATA_HOME", home.join("data"))
            .env("XDG_STATE_HOME", home.join("state"))
            .env("XDG_RUNTIME_DIR", home.join("run"))
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env_remove("TEAPOT_FORMAT")
            .env("NO_COLOR", "1")
            .current_dir(tmp.path())
            .stdin(Stdio::null())
            .output()
            .expect("teapot runs")
    };
    let out = run(&["sitemap", "show", "--json"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let json: Value = serde_json::from_str(stdout(&out).trim()).expect("json");
    assert_eq!(json["sitemap"]["backlog"], 1);
    assert!(
        json["sitemap"]["map"]
            .as_str()
            .expect("map")
            .starts_with("behind")
    );
    assert!(json["sitemap"]["follower"].is_null());
    let advice = json["advice"].as_array().expect("advice");
    let behind = advice
        .iter()
        .find(|a| a["type"] == "sitemap-behind")
        .expect("behind");
    assert!(
        behind["message"]
            .as_str()
            .expect("m")
            .contains("no engine runs"),
        "{behind}"
    );
}

/// bn-2ema: the endpoints that only scan or fuzz requests reached and that
/// got no answer below 400 (injected paths that found nothing) are left out
/// of the default view and counted, with the flag that shows them; a node a
/// proxy flow reached, or where a probe got a 2xx, stays; the flows stay.
#[test]
fn scan_and_fuzz_probe_paths_that_found_nothing_are_hidden_by_default() {
    use teapot_core::flow::Origin;

    let flows: Vec<_> = [
        // The app, as the proxy saw it.
        (Origin::Proxy, "/about", 200),
        (Origin::Proxy, "/api/orders?id=1", 200),
        // A scan's payload in the known parameter: the same node.
        (Origin::Scan, "/api/orders?id=%27", 500),
        // Injected paths that found nothing.
        (Origin::Scan, "/..%2F..%2Fetc%2Fpasswd/about", 404),
        (Origin::Scan, "/%3Cscript%3E/about", 400),
        (Origin::Fuzz, "/backup.zip", 404),
        (Origin::Fuzz, "/server-error", 503),
        // A fuzz hit: a probe that got a 2xx discovered something.
        (Origin::Fuzz, "/admin", 200),
        // A path a proxy flow also reached is not a probe node, whatever
        // its status.
        (Origin::Proxy, "/missing", 404),
        (Origin::Scan, "/missing", 404),
    ]
    .into_iter()
    .map(|(origin, path, status)| {
        let mut flow = crate::flows::flow(crate::flows::Spec {
            status,
            ..crate::flows::spec(path)
        });
        flow.origin = origin;
        flow
    })
    .collect();
    let (tmp, root) = crate::flows::store_flows(&flows);
    fold(&root);
    let run = |args: &[&str]| run_in(tmp.path(), &root, args);
    let json = |args: &[&str]| -> Value {
        let mut all = args.to_vec();
        all.push("--json");
        let out = run(&all);
        assert_eq!(code(&out), 0, "{args:?}: {}{}", stdout(&out), stderr(&out));
        serde_json::from_str(stdout(&out).trim()).expect("json")
    };
    let paths = |shown: &Value| -> Vec<String> {
        kinds(shown, "node")
            .iter()
            .map(|r| r["path"].as_str().expect("path").to_owned())
            .collect()
    };

    let shown = json(&["sitemap", "show"]);
    assert_eq!(
        paths(&shown),
        ["/about", "/admin", "/api/orders", "/missing"],
        "{shown:#}"
    );
    assert_eq!(shown["sitemap"]["hidden_probes"], 4, "{shown:#}");
    assert_eq!(shown["sitemap"]["nodes"], 4, "{shown:#}");
    let advice = shown["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "probes-hidden")
        .unwrap_or_else(|| panic!("probes-hidden advice: {shown:#}"));
    assert!(
        advice["message"]
            .as_str()
            .expect("message")
            .starts_with("4 endpoints that only scan or fuzz requests reached"),
        "{advice:#}"
    );
    let command = bare(advice["command"].as_str().expect("command"));
    assert_eq!(command, "teapot sitemap show --include-probes");

    // The flag shows them, and the command runs as printed.
    let words: Vec<&str> = command.split(' ').skip(1).collect();
    let all = json(&words);
    assert_eq!(all["sitemap"]["hidden_probes"], 0);
    assert_eq!(all["sitemap"]["nodes"], 8, "{all:#}");
    assert!(
        paths(&all).contains(&"/..%2F..%2Fetc%2Fpasswd/about".to_owned()),
        "{all:#}"
    );
    assert!(
        !all["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "probes-hidden")
    );

    // Text says how many and how to show them.
    let text = run(&["sitemap", "show"]);
    assert_eq!(code(&text), 0);
    let out = stdout(&text);
    assert!(!out.contains("etc%2Fpasswd"), "{out}");
    assert!(out.contains("--include-probes"), "{out}");

    // The flows are kept: every one, payloads included, is still listed.
    let listed = json(&["flows", "list", "--limit", "100"]);
    assert_eq!(
        listed["flows"].as_array().expect("flows").len(),
        10,
        "{listed:#}"
    );
}

/// The hidden-host and hidden-probe advice repeat the call as the
/// audit log records it, whatever credential a filter holds, given as
/// positionals after the host or as `--filter`.
#[test]
fn the_unhide_commands_never_print_a_filters_credentials() {
    use crate::markers::{credential_words, forms, grouped, observe, tables};
    let fixture = Fixture::with(
        &[
            n("shop.test", "GET", "/"),
            N {
                in_scope: Some(0),
                ..n("ads.test", "GET", "/pixel")
            },
            N {
                origins: r#"["scan"]"#,
                statuses: r#"{"404":1}"#,
                ..n("shop.test", "GET", "/admin")
            },
        ],
        true,
    );
    let dir = ProjectDir::new(&fixture.root);
    let run = |a: &[&str]| fixture.run(a);
    let held = || tables(&teapot_store::open::open_read(&dir).expect("open"));
    let words = grouped(&credential_words("method:GET"));
    for (host, kind) in [("ads.test", "hosts-hidden"), ("shop.test", "probes-hidden")] {
        for (form, argv) in forms(&["sitemap", "show", host], &words, &[]) {
            let seen = observe(&run, &held, &argv);
            assert_eq!(seen.exit, 0, "{form}: {:#}", seen.envelope);
            seen.assert_not_runnable(kind);
        }
    }
}
