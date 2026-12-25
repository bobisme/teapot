//! CLI tests of `leads list|show|dismiss|promote`, and its `SURFACE`
//! (`crate::m5_surface`). Owner: bn-1ae3 (M5, notes/m5-layout.md).
//!
//! No Lua rule raises a lead yet (bn-1fcx), so the leads are put in through
//! the store's `raise` (what the leads engine calls), and their ranks through
//! `set_ranks`, in a project made in a private temporary directory with
//! private HOME and XDG directories, over flows 1 and 2 held by the project.
//! The binary then runs over it with no engine, and again against a real
//! engine on loopback (dismiss through `ctx.leads`, promote through the
//! findings recorder). Every wait has a hang guard of at least 30 s; each
//! test stops its engine.
//!
//! The lines the commands print run as printed: `teapot leads show`,
//! the next page's `teapot leads list ... --after`, a lead's own follow-up
//! (`teapot flows show 1`) and `teapot findings show` are executed from the
//! advice of a real answer, and every answer is checked against the schema
//! the command publishes.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::{Value, json};
use teapot_api::commands::all;
use teapot_api::commands::guide::command_of as command_info;
use teapot_api::registry::error_schema;
use teapot_core::findings::{LeadSource, PointRef, TestKind};
use teapot_core::flow::FlowId;
use teapot_store::annotate::Connection;
use teapot_store::findings::EndpointTest;
use teapot_store::leads::{NewLead, raise, set_ranks};
use teapot_store::project::ProjectDir;
use time::OffsetDateTime;

use crate::authz_compare::teapot_command;
use crate::exit_codes::{code, stderr, stdout};
use crate::flows::{project, spec};
use crate::json_schema::check;
use crate::m5_surface::{Case, Surface};
use crate::test_support::LockedWrongEngine;
use teapot_test_support::sock::bounded_within;

/// The surface of `leads list|show|dismiss|promote` (`m5_surface.rs`).
pub const SURFACE: Surface = Surface {
    bone: "bn-1ae3",
    commands: &[
        "leads.list",
        "leads.status",
        "leads.show",
        "leads.dismiss",
        "leads.promote",
    ],
    structural_only: &[
        (
            "leads.show",
            "a scratch project holds no lead and no rule raises one yet; leads.rs runs it over leads put in through the store",
        ),
        (
            "leads.dismiss",
            "a scratch project holds no lead and no rule raises one yet; leads.rs runs it over leads put in through the store",
        ),
        (
            "leads.promote",
            "needs a running engine and a lead; leads.rs runs it against a real engine over leads put in through the store",
        ),
    ],
    example_exits: &[
        // An empty scratch project has no lead 3, and no engine.
        ("teapot leads show 3", 1),
        ("teapot leads show 3 --json", 1),
        ("teapot leads show 3 --values --yes", 1),
        ("teapot leads dismiss 3", 1),
        (
            "teapot leads dismiss 3 --scope endpoint --reason \"static page\"",
            1,
        ),
        ("teapot leads dismiss 3 --scope rule --json", 1),
        ("teapot leads dismiss 3 --scope lead --json", 1),
        (
            "teapot leads promote 3 --note \"reflects unescaped in an attribute\"",
            2,
        ),
        ("teapot leads promote 3 --json", 2),
        (
            "teapot leads promote 3 --note \"confirmed by hand\" --json",
            2,
        ),
        (
            "teapot leads promote 1 --note \"reflects in an attribute\"",
            2,
        ),
        (
            "teapot leads dismiss 1 --scope endpoint --reason \"static page\"",
            1,
        ),
        ("teapot leads show 1", 1),
    ],
    shows_captured: &["leads.list", "leads.show"],
    no_captured: &[
        (
            "leads.status",
            "only aggregate endpoint counts and follower state",
        ),
        (
            "leads.dismiss",
            "the lead's id and rule, the scope, and the reason the caller typed (escaped); no byte a peer sent",
        ),
        (
            "leads.promote",
            "the lead's id and rule, the finding's id and fingerprint; no byte a peer sent",
        ),
    ],
    escape_tested_in: &[
        (
            "leads.list",
            "leads.rs: a_hostile_lead_is_escaped_in_the_list_and_on_the_page",
        ),
        (
            "leads.show",
            "leads.rs: a_hostile_lead_is_escaped_in_the_list_and_on_the_page",
        ),
    ],
    real_output,
    printed_as_is: &[
        ("teapot leads list", 0),
        ("teapot leads list --help", 0),
        ("teapot projects verify", 0),
        ("teapot proxy capture resume", 0),
        // bn-3li3: the Next line while the lead rules are behind, and the
        // fix when their follower stopped or the site map has none.
        ("teapot leads list --wait", 0),
        ("teapot doctor", 0),
    ],
    printed_templates: &[
        // bn-3li3: offline, the lead rules run once an engine starts.
        ("teapot proxy start", "teapot/tests/cli/findings_repro.rs"),
        ("teapot leads show {}", "teapot/tests/cli/leads.rs"),
        ("teapot flows show {}", "teapot/tests/cli/leads.rs"),
        ("teapot findings show {}", "teapot/tests/cli/leads.rs"),
        // bn-mnn6: the cross-flow rules' follow-ups, parsed by the real CLI
        // parser in the engine's lab test.
        (
            "teapot authz compare {} --sessions {}",
            "teapot-engine/tests/lab/leads.rs",
        ),
        (
            "teapot requests send GET {}",
            "teapot-engine/tests/lab/leads.rs",
        ),
    ],
    ..Surface::EMPTY
};

fn real_output(case: &mut Case<'_>) {
    case(&["leads", "list"], &[0]);
    case(&["leads", "status"], &[0]);
    case(&["leads", "list", "--untested", "--state", "all"], &[0]);
    case(&["leads", "show", "1"], &[1]);
    case(&["leads", "dismiss", "1", "--scope", "rule"], &[1]);
    // No engine runs: promote says so.
    case(&["leads", "promote", "1"], &[2]);
}

#[test]
fn leads_status_offline_has_null_counters_and_published_schema() {
    let w = World::new();
    let (exit, result) = w.checked(&["leads", "status"]);
    assert_eq!(exit, 0);
    assert_eq!(result["leads"]["follower"], "not-running");
    assert_eq!(result["leads"]["endpoints_limit"], 2_000);
    assert!(result["leads"]["endpoints_tracked"].is_null());
    assert!(result["leads"]["endpoints_evicted"].is_null());
    assert!(result["leads"]["endpoints_dropped"].is_null());
    insta::assert_snapshot!(
        "leads-status-offline-json",
        serde_json::to_string_pretty(&result).expect("json")
    );
    let text = w.run(&["leads", "status"]);
    assert_eq!(code(&text), 0, "{}", stderr(&text));
    insta::assert_snapshot!("leads-status-offline-text", stdout(&text));
}

// ---- The world ----------------------------------------------------------------

const S_SEARCH: &str = "s1-0123456789abcdef0123456789abcdef";
const S_ORDERS: &str = "s1-1123456789abcdef0123456789abcdef";
const S_LOGIN: &str = "s1-2123456789abcdef0123456789abcdef";
const S_NEW: &str = "s1-3123456789abcdef0123456789abcdef";
const AUTH_MARK: &str = "MARK-bearer-4d2b8f";

fn at(minute: i64) -> OffsetDateTime {
    time::macros::datetime!(2026-11-22 10:00:00 UTC) + time::Duration::minutes(minute)
}

struct World {
    tmp: tempfile::TempDir,
    root: PathBuf,
}

impl World {
    /// A project with flows 1 and 2.
    fn new() -> Self {
        let (tmp, root) = project(vec![spec("/search?q=a"), spec("/orders/7")]);
        for dir in ["bin", "run"] {
            fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        Self { tmp, root }
    }

    fn command(&self, args: &[&str]) -> Command {
        teapot_command(self.tmp.path(), &self.root, args)
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("teapot runs")
    }

    /// Runs with `--json`: the exit code and the envelope (on stdout, or
    /// stderr for an error).
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        let text = if code(&out) == 0 || code(&out) == 3 {
            stdout(&out)
        } else {
            stderr(&out)
        };
        let last = text
            .lines()
            .rev()
            .find(|l| l.starts_with('{'))
            .unwrap_or("null");
        let value = serde_json::from_str(last).unwrap_or_else(|e| {
            panic!(
                "not JSON ({e}): stdout {} stderr {}",
                stdout(&out),
                stderr(&out)
            )
        });
        (code(&out), value)
    }

    /// [`World::json`], with the answer checked against the schema the
    /// command publishes (the result's, or the error's).
    fn checked(&self, args: &[&str]) -> (i32, Value) {
        let (exit, value) = self.json(args);
        let infos = all().expect("registry");
        let line = format!("teapot {}", args.join(" "));
        let info = command_info(&infos, &line).expect("a command");
        let schema = if exit == 0 {
            info.schema().result.clone()
        } else {
            error_schema()
        };
        let errors = check(&schema, &value);
        assert!(errors.is_empty(), "{line}: {errors:#?}\n{value:#}");
        (exit, value)
    }

    /// Runs `f` on a write connection with no engine running.
    fn seed<R>(&self, f: impl FnOnce(&mut Connection) -> R) -> R {
        let dir = ProjectDir::new(&self.root);
        let acquired = dir.acquire("test").expect("acquire");
        let mut conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
        f(&mut conn)
    }

    fn start(&self) {
        let (exit, v) = self.json(&["proxy", "start", "--detach", "--listen", "127.0.0.1:0"]);
        assert_eq!(exit, 0, "{v:#}");
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.command(&["proxy", "stop", "--timeout", "10"]).output();
    }
}

/// What a test puts in.
struct Seed {
    rule: &'static str,
    shape: &'static str,
    host: &'static str,
    path: &'static str,
    point: Option<&'static str>,
    title: &'static str,
    weight: u8,
    follow_up: Option<&'static str>,
    flows: Vec<u64>,
}

fn lead(s: &Seed) -> NewLead {
    NewLead {
        rule: s.rule.to_owned(),
        shape_key: s.shape.to_owned(),
        host: s.host.to_owned(),
        port: 443,
        method: "GET".to_owned(),
        template: s.path.to_owned(),
        point: s.point.map(|p| PointRef {
            id: format!("query:{p}"),
            point: json!({"class": "query", "name": p, "location": "query"}),
        }),
        title: s.title.to_owned(),
        detail: json!({
            "text": "The parameter is echoed into the page.",
            "authorization": format!("Bearer {AUTH_MARK}"),
            "context": "html",
        }),
        weight: s.weight,
        follow_up: s.follow_up.map(str::to_owned),
        source: LeadSource::Lua,
        flows: s.flows.iter().map(|f| FlowId(*f)).collect(),
        at: at(1),
    }
}

fn put(conn: &mut Connection, s: &Seed) -> i64 {
    raise(conn, &lead(s)).expect("raise").id
}

const fn basic(rule: &'static str, shape: &'static str, host: &'static str) -> Seed {
    Seed {
        rule,
        shape,
        host,
        path: "/x",
        point: None,
        title: "worth a look",
        weight: 5,
        follow_up: None,
        flows: Vec::new(),
    }
}

/// Four leads. Ids by rank: 1 (reflection on /search `q`, weight 8), 2
/// (idor on /orders, tested), 3 (reflection on /search `r`, same endpoint as
/// 1), 4 (reflection on /login, other host).
fn seed_four(w: &World) {
    w.seed(|conn| {
        let q_echo = Seed {
            path: "/search",
            point: Some("q"),
            title: "q is echoed into the page",
            weight: 8,
            follow_up: Some("teapot flows show 1"),
            flows: vec![1],
            ..basic("lead.reflection", S_SEARCH, "shop.example")
        };
        let idor = Seed {
            path: "/orders/{id}",
            title: "an order id in the path",
            weight: 6,
            follow_up: Some("teapot flows show 2"),
            flows: vec![2],
            ..basic("lead.idor", S_ORDERS, "shop.example")
        };
        let r_echo = Seed {
            path: "/search",
            point: Some("r"),
            title: "r is echoed too",
            weight: 4,
            flows: vec![1, 2],
            ..basic("lead.reflection", S_SEARCH, "shop.example")
        };
        let login = Seed {
            path: "/login",
            title: "a login form without a token",
            weight: 3,
            ..basic("lead.reflection", S_LOGIN, "api.example")
        };
        assert_eq!(put(conn, &q_echo), 1);
        assert_eq!(put(conn, &idor), 2);
        assert_eq!(put(conn, &r_echo), 3);
        assert_eq!(put(conn, &login), 4);
        set_ranks(conn, &[(1, 9.0), (2, 6.0), (3, 4.0), (4, 1.5)]).expect("ranks");
        // The orders endpoint was scanned.
        teapot_store::findings::record_tests(
            conn,
            &[EndpointTest {
                shape_key: S_ORDERS.to_owned(),
                point_id: None,
                kind: TestKind::Scanned,
                job: None,
                flow: None,
                detail: json!({}),
                at: at(2),
            }],
        )
        .expect("tests");
    });
}

fn advice<'a>(v: &'a Value, kind: &str) -> Vec<&'a Value> {
    v["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .filter(|a| a["type"] == kind)
        .collect()
}

/// The command of the first advice of `kind`, without the `--project` the
/// CLI adds.
fn command_of(v: &Value, kind: &str) -> Option<String> {
    advice(v, kind).first().and_then(|a| {
        let line = a["command"].as_str().or_else(|| a["message"].as_str())?;
        Some(line.split(" --project ").next().unwrap_or(line).to_owned())
    })
}

/// Runs a printed command line as printed.
fn run_printed(w: &World, line: &str) -> (i32, Value) {
    let words = teapot_api::commands::guide::split_command_line(line);
    assert_eq!(words[0], "teapot", "{line}");
    let args: Vec<&str> = words[1..].iter().map(String::as_str).collect();
    w.json(&args)
}

fn rows(v: &Value) -> &Vec<Value> {
    v["leads"]["rows"].as_array().expect("rows")
}

fn ids(v: &Value) -> Vec<i64> {
    rows(v).iter().filter_map(|r| r["id"].as_i64()).collect()
}

// ---- list ---------------------------------------------------------------------

#[test]
fn list_is_ranked_and_the_next_line_is_the_top_leads_follow_up() {
    let w = World::new();
    seed_four(&w);
    let (exit, v) = w.checked(&["leads", "list"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(ids(&v), [1, 2, 3, 4]);
    assert_eq!(v["leads"]["count"], 4);
    assert_eq!(v["leads"]["more"], false);
    let top = &rows(&v)[0];
    assert_eq!(top["rule"], "lead.reflection");
    assert_eq!(top["rank"], 9.0);
    assert_eq!(top["weight"], 8);
    assert_eq!(top["host"], "shop.example");
    assert_eq!(top["path"], "/search");
    assert_eq!(top["point"], "q");
    assert_eq!(top["tested"], false);
    assert_eq!(top["follow_up"], "teapot flows show 1");
    assert_eq!(rows(&v)[1]["tested"], true);
    assert_eq!(
        command_of(&v, "next").as_deref(),
        Some("teapot flows show 1")
    );

    // A lead with no follow-up has `leads show` for its Next line.
    let (_, v) = w.json(&["leads", "list", "--host", "api.example"]);
    assert_eq!(ids(&v), [4]);
    assert_eq!(
        command_of(&v, "next").as_deref(),
        Some("teapot leads show 4")
    );
}

#[test]
fn list_filters_by_rule_host_and_tested() {
    let w = World::new();
    seed_four(&w);
    let (_, v) = w.json(&["leads", "list", "--rule", "lead.reflection"]);
    assert_eq!(ids(&v), [1, 3, 4]);
    let (_, v) = w.json(&["leads", "list", "--host", "SHOP.example"]);
    assert_eq!(ids(&v), [1, 2, 3]);
    let (_, v) = w.json(&[
        "leads",
        "list",
        "--rule",
        "lead.reflection",
        "--host",
        "shop.example",
    ]);
    assert_eq!(ids(&v), [1, 3]);
    let (_, v) = w.json(&["leads", "list", "--untested"]);
    assert_eq!(ids(&v), [1, 3, 4]);
    let (_, v) = w.json(&["leads", "list", "--tested"]);
    assert_eq!(ids(&v), [2]);
    let (exit, v) = w.json(&["leads", "list", "--tested", "--untested"]);
    assert_eq!(
        (exit, &v["error"]["reason"]),
        (1, &json!("tested-and-untested")),
        "{v:#}"
    );
    // Nothing matches: an honest advice, no Next line.
    let (exit, v) = w.json(&["leads", "list", "--rule", "nothing.here"]);
    assert_eq!((exit, ids(&v)), (0, vec![]), "{v:#}");
    assert_eq!(advice(&v, "no-leads").len(), 1, "{v:#}");
    assert!(advice(&v, "next").is_empty(), "{v:#}");
}

#[test]
fn a_bad_filter_value_names_the_allowed_values_and_the_nearest() {
    let w = World::new();
    seed_four(&w);
    let (exit, v) = w.json(&["leads", "list", "--state", "opne"]);
    assert_eq!(
        (exit, &v["error"]["reason"]),
        (1, &json!("bad-state")),
        "{v:#}"
    );
    let message = v["error"]["message"].as_str().expect("message");
    assert!(
        message.contains("open") && message.contains("did you mean `open`"),
        "{message}"
    );
    let (exit, v) = w.json(&["leads", "list", "--limit", "0"]);
    assert_eq!(
        (exit, &v["error"]["reason"]),
        (1, &json!("bad-limit")),
        "{v:#}"
    );
    let (exit, v) = w.json(&["leads", "list", "--after", "99"]);
    assert_eq!(
        (exit, &v["error"]["reason"]),
        (1, &json!("bad-after")),
        "{v:#}"
    );
    let (exit, v) = w.json(&["leads", "dismiss", "1", "--scope", "endpont"]);
    assert_eq!(
        (exit, &v["error"]["reason"]),
        (1, &json!("bad-scope")),
        "{v:#}"
    );
    assert!(
        v["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("did you mean `endpoint`")),
        "{v:#}"
    );
}

#[test]
fn pages_follow_the_cursor_and_the_next_page_line_runs_as_printed() {
    let w = World::new();
    seed_four(&w);
    for filter in [&[][..], &["--untested"][..]] {
        let mut args = vec!["leads", "list", "--limit", "2"];
        args.extend_from_slice(filter);
        let (exit, first) = w.checked(&args);
        assert_eq!(exit, 0, "{first:#}");
        let expect_first: &[i64] = if filter.is_empty() { &[1, 2] } else { &[1, 3] };
        assert_eq!(ids(&first), expect_first, "{filter:?}");
        assert_eq!(first["leads"]["more"], true);
        let line = command_of(&first, "next-page").expect("a next-page command");
        let (exit, second) = run_printed(&w, &line);
        assert_eq!(exit, 0, "{line}: {second:#}");
        let expect_second: &[i64] = if filter.is_empty() { &[3, 4] } else { &[4] };
        assert_eq!(ids(&second), expect_second, "{line}");
        assert_eq!(second["leads"]["more"], false);
    }
}

#[test]
fn text_has_a_header_row_and_the_next_line() {
    let w = World::new();
    seed_four(&w);
    let out = w.run(&["leads", "list", "--format", "text"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    let header = text
        .lines()
        .find(|l| l.starts_with("id "))
        .unwrap_or_else(|| panic!("no header row in:\n{text}"));
    for column in ["rank", "weight", "rule", "host", "point", "tested", "state"] {
        assert!(header.contains(column), "{header}");
    }
    assert!(text.contains("lead.reflection"), "{text}");
    assert!(text.contains("Next: teapot flows show 1"), "{text}");
}

// ---- show ---------------------------------------------------------------------

#[test]
fn show_prints_where_why_and_the_flows_and_masks_values_unless_asked() {
    let w = World::new();
    seed_four(&w);
    let (exit, v) = w.checked(&["leads", "show", "1"]);
    assert_eq!(exit, 0, "{v:#}");
    let d = &v["lead"];
    assert_eq!(d["id"], 1);
    assert_eq!(d["rule"], "lead.reflection");
    assert_eq!(d["state"], "open");
    assert_eq!(d["rank"], 9.0);
    assert_eq!(d["weight"], 8);
    assert_eq!(d["tested"], false);
    assert_eq!(d["endpoint"]["host"], "shop.example");
    assert_eq!(d["endpoint"]["shape"], S_SEARCH);
    assert_eq!(d["point"]["name"], "q");
    assert_eq!(d["point"]["id"], "query:q");
    assert_eq!(d["flows"], json!([1]));
    assert_eq!(d["follow_up"], "teapot flows show 1");
    assert_eq!(d["seen"], 1);
    assert_eq!(d["values_shown"], false);
    assert_eq!(d["detail"]["authorization"], "[REDACTED]");
    assert_eq!(d["detail"]["context"], "html");
    assert_eq!(
        command_of(&v, "next").as_deref(),
        Some("teapot flows show 1")
    );
    // Neither format holds the stored credential.
    assert!(!v.to_string().contains(AUTH_MARK), "{v:#}");
    for format in ["text", "pretty"] {
        let out = w.run(&["leads", "show", "1", "--format", format]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        assert!(!stdout(&out).contains(AUTH_MARK));
        assert!(!stderr(&out).contains(AUTH_MARK));
    }
    let page = stdout(&w.run(&["leads", "show", "1", "--format", "text"]));
    assert!(page.contains("lead.reflection"), "{page}");
    assert!(page.contains("teapot flows show 1"), "{page}");
    for line in page.lines() {
        assert!(line.chars().count() <= 80, "{line}");
    }
    // The list masks the title and holds no detail.
    let list = w.run(&["leads", "list", "--format", "text"]);
    assert!(!stdout(&list).contains(AUTH_MARK));

    // `--values` is level 2: off a terminal it needs `--yes`.
    let (exit, v) = w.json(&["leads", "show", "1", "--values"]);
    assert_eq!(exit, 1, "{v:#}");
    assert!(!v.to_string().contains(AUTH_MARK), "{v:#}");
    let (exit, v) = w.checked(&["leads", "show", "1", "--values", "--yes"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(v["lead"]["values_shown"], true);
    assert_eq!(
        v["lead"]["detail"]["authorization"],
        format!("Bearer {AUTH_MARK}")
    );
    assert_eq!(advice(&v, "sensitive-output").len(), 1, "{v:#}");

    // A tested endpoint says so; an unknown or malformed id is an error.
    let (_, v) = w.json(&["leads", "show", "2"]);
    assert_eq!(v["lead"]["tested"], true);
    let (exit, v) = w.checked(&["leads", "show", "99"]);
    assert_eq!(
        (exit, &v["error"]["reason"]),
        (1, &json!("no-such-lead")),
        "{v:#}"
    );
    let (exit, v) = w.json(&["leads", "show", "x1"]);
    assert_eq!(
        (exit, &v["error"]["reason"]),
        (1, &json!("bad-lead")),
        "{v:#}"
    );
}

#[test]
fn a_hostile_lead_is_escaped_in_the_list_and_on_the_page() {
    let w = World::new();
    w.seed(|conn| {
        let mut n = lead(&Seed {
            path: "/\u{1b}[2Jpath",
            point: Some("q\u{1b}[31m"),
            follow_up: Some("teapot flows show 1\u{1b}]0;pwned\u{7}"),
            flows: vec![1],
            ..basic("evil.rule", S_LOGIN, "evil\u{202e}.example")
        });
        n.title = "\u{1b}]0;pwned\u{7}red\u{202e}live\u{0}\r".to_owned();
        n.detail = json!({"text": "line one\nline two \u{1b}[31m done\u{9b}"});
        raise(conn, &n).expect("raise");
    });
    let inert = |text: &str| {
        for (i, c) in text.char_indices() {
            assert!(
                !(c.is_control() && c != '\n') && c != '\u{202e}',
                "{c:?} at {i} in {text:?}"
            );
        }
    };
    for args in [
        &["leads", "list", "--format", "text"][..],
        &["leads", "list", "--format", "pretty"],
        &["leads", "show", "1", "--format", "text"],
        &["leads", "show", "1", "--format", "pretty"],
    ] {
        let out = w.run(args);
        assert_eq!(code(&out), 0, "{args:?}: {}", stderr(&out));
        inert(&stdout(&out));
        inert(&stderr(&out));
    }
    let page = stdout(&w.run(&["leads", "show", "1", "--format", "text"]));
    assert!(page.contains("\\u{1b}"), "{page}");
    for line in page.lines() {
        assert!(line.chars().count() <= 80, "{line}");
    }
    let list = stdout(&w.run(&["leads", "list", "--format", "text"]));
    assert!(
        list.contains("\\u{1b}") || list.contains("\\u{202e}"),
        "{list}"
    );
    // A follow-up with a control byte is never a Next line: `leads show` is.
    let (_, v) = w.json(&["leads", "list"]);
    assert_eq!(
        command_of(&v, "next").as_deref(),
        Some("teapot leads show 1")
    );
    let (_, v) = w.json(&["leads", "show", "1"]);
    assert_eq!(
        command_of(&v, "next").as_deref(),
        Some("teapot flows show 1")
    );
    // JSON keeps the bytes, escaped as JSON.
    let (_, v) = w.json(&["leads", "list"]);
    assert!(
        rows(&v)[0]["title"]
            .as_str()
            .is_some_and(|t| t.contains('\u{1b}'))
    );
}

// ---- dismiss ------------------------------------------------------------------

#[test]
#[allow(clippy::too_many_lines, reason = "one scenario, read top to bottom")]
fn dismiss_scopes_hide_what_they_cover_and_outlive_the_lead() {
    let w = World::new();
    seed_four(&w);
    // lead: this lead only.
    let (exit, v) = w.checked(&["leads", "dismiss", "1", "--reason", "static page"]);
    assert_eq!(exit, 0, "{v:#}");
    let d = &v["lead"];
    assert_eq!(
        (
            &d["id"],
            &d["scope"],
            &d["state"],
            &d["changed"],
            &d["hidden"]
        ),
        (
            &json!(1),
            &json!("lead"),
            &json!("dismissed"),
            &json!(true),
            &json!(1)
        )
    );
    assert_eq!(
        (&d["reason"], &d["result"], &d["rule"]),
        (
            &json!("static page"),
            &json!("dismissed"),
            &json!("lead.reflection")
        )
    );
    assert_eq!(command_of(&v, "next").as_deref(), Some("teapot leads list"));
    let (_, v) = w.json(&["leads", "list"]);
    assert_eq!(ids(&v), [2, 3, 4]);
    let (_, v) = w.json(&["leads", "list", "--state", "dismissed"]);
    assert_eq!(ids(&v), [1]);
    let (_, v) = w.json(&["leads", "show", "1"]);
    assert_eq!(v["lead"]["state"], "dismissed");
    assert_eq!(v["lead"]["dismissals"][0]["scope"], "lead");
    assert_eq!(v["lead"]["dismissals"][0]["reason"], "static page");

    // Again: an honest answer, the first reason kept, nothing changed.
    let (exit, v) = w.checked(&["leads", "dismiss", "1", "--reason", "another reason"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(v["lead"]["changed"], false);
    assert_eq!(v["lead"]["result"], "already dismissed");
    assert_eq!(v["lead"]["reason"], "static page");
    assert_eq!(v["lead"]["hidden"], 0);
    assert_eq!(advice(&v, "already-dismissed").len(), 1, "{v:#}");
    let text = w.run(&["leads", "dismiss", "1", "--format", "text"]);
    assert_eq!(code(&text), 0);
    assert!(
        stdout(&text).contains("already dismissed"),
        "{}",
        stdout(&text)
    );

    // endpoint: lead 3 is the same rule on the same endpoint, another point.
    let (exit, v) = w.json(&["leads", "dismiss", "3", "--scope", "endpoint"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(v["lead"]["hidden"], 1, "{v:#}");
    let (_, v) = w.json(&["leads", "list"]);
    assert_eq!(ids(&v), [2, 4], "the reflection lead on /login stays");

    // A lead raised after the dismissal stays hidden: it outlives the lead.
    w.seed(|conn| {
        let again = Seed {
            path: "/search",
            point: Some("z"),
            ..basic("lead.reflection", S_SEARCH, "shop.example")
        };
        assert_eq!(put(conn, &again), 5);
    });
    let (_, v) = w.json(&["leads", "list"]);
    assert_eq!(ids(&v), [2, 4]);
    let (_, v) = w.json(&["leads", "list", "--state", "dismissed"]);
    assert_eq!(ids(&v), [1, 3, 5]);

    // rule: every lead of the rule, everywhere; another rule is left.
    let (exit, v) = w.json(&[
        "leads", "dismiss", "4", "--scope", "rule", "--reason", "noise",
    ]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(
        (&v["lead"]["scope"], &v["lead"]["hidden"]),
        (&json!("rule"), &json!(1))
    );
    let (_, v) = w.json(&["leads", "list"]);
    assert_eq!(ids(&v), [2]);
    w.seed(|conn| {
        let elsewhere = Seed {
            path: "/new",
            ..basic("lead.reflection", S_NEW, "other.example")
        };
        assert_eq!(put(conn, &elsewhere), 6);
    });
    let (_, v) = w.json(&["leads", "list"]);
    assert_eq!(ids(&v), [2]);
    let (_, v) = w.json(&["leads", "list", "--state", "all"]);
    assert_eq!(ids(&v), [1, 2, 3, 4, 5, 6]);

    // Errors: no such lead, a bad target.
    let (exit, v) = w.json(&["leads", "dismiss", "99"]);
    assert_eq!(
        (exit, &v["error"]["reason"]),
        (1, &json!("no-such-lead")),
        "{v:#}"
    );
    let (exit, v) = w.json(&["leads", "dismiss", "x1"]);
    assert_eq!(
        (exit, &v["error"]["reason"]),
        (1, &json!("bad-lead")),
        "{v:#}"
    );
    let (_, v) = w.json(&["leads", "show", "2"]);
    assert_eq!(v["lead"]["state"], "open");
}

#[test]
fn a_held_project_lock_stops_the_write_and_changes_nothing() {
    let w = World::new();
    seed_four(&w);
    // Another engine identity holds the lock while a mismatched identity
    // answers immediately: the CLI does not take a second path to the DB.
    let held = LockedWrongEngine::start(
        &w.root,
        &w.root.parent().expect("project parent").join("run"),
    );
    let (exit, v) = w.json(&["leads", "dismiss", "1"]);
    assert_eq!(exit, 2, "{v:#}");
    assert_eq!(v["error"]["reason"], "wrong-engine", "{v:#}");
    drop(held);
    let (_, v) = w.json(&["leads", "show", "1"]);
    assert_eq!(v["lead"]["state"], "open");
}

// ---- promote and the engine -----------------------------------------------------

#[test]
fn promote_without_an_engine_says_so_and_changes_nothing() {
    let w = World::new();
    seed_four(&w);
    let (exit, v) = w.checked(&["leads", "promote", "1", "--note", "x"]);
    assert_eq!(exit, 2, "{v:#}");
    assert!(
        v["error"]["reason"]
            .as_str()
            .is_some_and(|r| r.contains("engine")),
        "{v:#}"
    );
    let (_, v) = w.json(&["leads", "show", "1"]);
    assert_eq!(v["lead"]["state"], "open");
}

#[test]
fn with_an_engine_dismiss_and_promote_go_through_the_leads_handle() {
    let w = World::new();
    seed_four(&w);
    w.start();
    let (exit, v) = w.checked(&["leads", "list"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(ids(&v), [1, 2, 3, 4]);

    let (exit, v) = w.checked(&["leads", "dismiss", "4", "--reason", "from the engine"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(v["lead"]["changed"], true);
    let (exit, v) = w.json(&["leads", "dismiss", "4", "--reason", "again"]);
    assert_eq!(
        (exit, &v["lead"]["result"], &v["lead"]["reason"]),
        (0, &json!("already dismissed"), &json!("from the engine")),
        "{v:#}"
    );
    let (_, v) = w.json(&["leads", "list"]);
    assert_eq!(ids(&v), [1, 2, 3]);

    // Promote with a note: one tentative info finding from the lead.
    let (exit, v) = w.checked(&[
        "leads",
        "promote",
        "1",
        "--note",
        "reflects in an attribute",
    ]);
    assert_eq!(exit, 0, "{v:#}");
    let p = &v["lead"];
    assert_eq!(
        (
            &p["id"],
            &p["state"],
            &p["changed"],
            &p["result"],
            &p["rule"]
        ),
        (
            &json!(1),
            &json!("promoted"),
            &json!(true),
            &json!("promoted"),
            &json!("lead.reflection")
        )
    );
    let finding = p["finding"].as_i64().expect("a finding id");
    assert!(
        p["fingerprint"]
            .as_str()
            .is_some_and(|f| f.starts_with("f1-"))
    );
    let line = command_of(&v, "next").expect("a next line");
    assert_eq!(line, format!("teapot findings show {finding}"));
    let (exit, shown) = run_printed(&w, &line);
    assert_eq!(exit, 0, "{line}: {shown:#}");
    let f = &shown["finding"];
    assert_eq!(f["check"], "lead.reflection");
    assert_eq!(f["source"], "lead");
    assert_eq!(f["confidence"], "tentative");
    assert_eq!(f["severity"], "info");
    assert_eq!(f["note"], "reflects in an attribute");
    assert_eq!(f["evidence"][0]["flow"], 1);
    assert_eq!(f["endpoint"]["host"], "shop.example");
    assert!(!shown.to_string().contains(AUTH_MARK), "{shown:#}");

    // The lead left the list and says what it became.
    let (_, v) = w.json(&["leads", "list"]);
    assert_eq!(ids(&v), [2, 3]);
    let (_, v) = w.json(&["leads", "show", "1"]);
    assert_eq!(
        (&v["lead"]["state"], &v["lead"]["finding"]),
        (&json!("promoted"), &json!(finding))
    );

    // Twice is one finding, and the first note stays.
    let (exit, v) = w.json(&["leads", "promote", "1", "--note", "a second note"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(
        (
            &v["lead"]["changed"],
            &v["lead"]["result"],
            &v["lead"]["finding"]
        ),
        (&json!(false), &json!("already promoted"), &json!(finding))
    );
    assert_eq!(advice(&v, "already-promoted").len(), 1, "{v:#}");
    let (_, v) = w.json(&["findings", "list", "--ungrouped", "--state", "all"]);
    assert_eq!(v["findings"]["total"], 1, "{v:#}");
    let (_, v) = w.json(&["findings", "show", &finding.to_string()]);
    assert_eq!(v["finding"]["note"], "reflects in an attribute");
    assert_eq!(v["finding"]["seen"], 1);

    // A lead with no note promotes too; a bad id and a long note are errors.
    let (exit, v) = w.json(&["leads", "promote", "2"]);
    assert_eq!(exit, 0, "{v:#}");
    let (exit, v) = w.json(&["leads", "promote", "99"]);
    assert_eq!(
        (exit, &v["error"]["reason"]),
        (1, &json!("no-such-lead")),
        "{v:#}"
    );
    let long = "n".repeat(5000);
    let (exit, v) = w.json(&["leads", "promote", "3", "--note", &long]);
    assert_eq!(
        (exit, &v["error"]["reason"]),
        (1, &json!("text-too-long")),
        "{v:#}"
    );
}

// ---- the agent workflow ---------------------------------------------------------

#[test]
fn an_agent_lists_then_runs_the_first_leads_follow_up() {
    let w = World::new();
    seed_four(&w);
    for engine in [false, true] {
        if engine {
            w.start();
        }
        // bn-3li3: just after the engine starts its lead rules may not have
        // run on the flows yet; the agent waits for them.
        let (exit, listed) = w.checked(&["leads", "list", "--wait"]);
        assert_eq!(exit, 0, "{listed:#}");
        // The first lead's own follow-up, from the row and from the Next line.
        let follow_up = rows(&listed)[0]["follow_up"]
            .as_str()
            .expect("the top lead has a follow-up")
            .to_owned();
        assert_eq!(
            command_of(&listed, "next").as_deref(),
            Some(follow_up.as_str())
        );
        let (exit, followed) = run_printed(&w, &follow_up);
        assert_eq!(exit, 0, "{follow_up}: {followed:#}");
        // It read flow 1, the lead's evidence.
        assert!(
            followed.to_string().contains("/search"),
            "{follow_up}: {followed:#}"
        );
        // Then the person decides: the lead leaves the list, and comes back
        // under `--state dismissed`.
        let (exit, _) = w.json(&["leads", "dismiss", "2"]);
        assert_eq!(exit, 0);
        let (_, after) = w.json(&["leads", "list"]);
        assert!(!ids(&after).contains(&2), "{after:#}");
    }
}

// ---- waiting for the lead rules (bn-3li3) -----------------------------------------

/// The advice of `v` whose type starts `lead-rules-`.
fn rules_advice(v: &Value) -> Vec<&Value> {
    v["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .filter(|a| {
            a["type"]
                .as_str()
                .is_some_and(|t| t.starts_with("lead-rules-"))
        })
        .collect()
}

/// Sets the lead rules' recorded positions (no engine running).
fn rules_at(w: &World, passive: i64, map: i64) {
    w.seed(|conn| {
        conn.execute("UPDATE passive_state SET watermark = ?1", [passive])
            .expect("passive watermark");
        conn.execute("UPDATE sitemap_state SET watermark = ?1", [map])
            .expect("site map watermark");
    });
}

/// With no engine nothing runs the lead rules: a list of a store whose
/// flows are newer than the rules' recorded positions says so, `--wait`
/// answers at once with the same advice (nothing could move them), and the
/// Next line is still the top lead's follow-up. Once the positions are at
/// the newest flow, the list is what it always was.
#[test]
fn offline_the_list_says_no_rule_is_running_and_wait_answers_at_once() {
    let w = World::new();
    seed_four(&w);
    rules_at(&w, 1, 2);
    for args in [&["leads", "list"][..], &["leads", "list", "--wait"]] {
        let began = std::time::Instant::now();
        let (exit, v) = w.checked(args);
        assert_eq!(exit, 0, "{args:?}: {v:#}");
        assert!(
            began.elapsed() < std::time::Duration::from_secs(20),
            "{args:?} waited"
        );
        let behind = rules_advice(&v);
        assert_eq!(behind.len(), 1, "{args:?}: {v:#}");
        assert_eq!(behind[0]["type"], "lead-rules-not-running");
        assert_eq!(behind[0]["level"], "warn");
        assert_eq!(
            behind[0]["message"],
            "no engine is running, so no lead rule is running: the lead rules have not run on 1 flow; they run when an engine starts"
        );
        assert!(
            behind[0]["command"]
                .as_str()
                .is_some_and(|c| c.starts_with("teapot proxy start")),
            "{v:#}"
        );
        assert_eq!(
            command_of(&v, "next").as_deref(),
            Some("teapot flows show 1")
        );
        assert_eq!(ids(&v), [1, 2, 3, 4]);
    }
    let text = stdout(&w.run(&["leads", "list", "--wait", "--format", "text"]));
    assert!(
        text.contains("Next: teapot flows show 1")
            && text.contains(
                "Warn: no engine is running, so no lead rule is running: the lead rules have not run on 1 flow; they run when an engine starts  Try: teapot proxy start"
            ),
        "{text}"
    );
    // Caught up: no advice, and the text is the list it was.
    rules_at(&w, 2, 2);
    let (exit, v) = w.checked(&["leads", "list", "--wait"]);
    assert_eq!(exit, 0, "{v:#}");
    assert!(rules_advice(&v).is_empty(), "{v:#}");
    let plain = stdout(&w.run(&["leads", "list", "--format", "text"]));
    let waited = stdout(&w.run(&["leads", "list", "--wait", "--format", "text"]));
    assert_eq!(plain, waited);
    assert!(!plain.contains("Warn:"), "{plain}");
}

#[test]
fn wait_timeout_needs_wait_and_a_bound_of_1_to_3600_seconds() {
    let w = World::new();
    for (args, reason) in [
        (
            &["leads", "list", "--wait-timeout", "5"][..],
            "wait-timeout-without-wait",
        ),
        (
            &["leads", "list", "--wait", "--wait-timeout", "0"],
            "bad-wait-timeout",
        ),
        (
            &["leads", "list", "--wait", "--wait-timeout", "3601"],
            "bad-wait-timeout",
        ),
    ] {
        let (exit, v) = w.checked(args);
        assert_eq!(
            (exit, &v["error"]["reason"]),
            (1, &json!(reason)),
            "{args:?}: {v:#}"
        );
    }
}

/// An upstream that reads one request and answers it only when told to.
struct Held {
    addr: std::net::SocketAddr,
    release: std::sync::mpsc::Sender<()>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Held {
    /// Starts it; returns once nothing has asked yet.
    fn start() -> (Self, std::sync::mpsc::Receiver<()>) {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (asked_tx, asked) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            let Ok((stream, _)) = listener.accept() else {
                return;
            };
            let mut stream = bounded_within(stream, std::time::Duration::from_secs(60));
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).is_ok_and(|n| n == 1) {
                head.push(byte[0]);
            }
            let _ = asked_tx.send(());
            // A hang guard, not a bound.
            let _ = released.recv_timeout(std::time::Duration::from_secs(120));
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
            );
        });
        (
            Self {
                addr,
                release,
                thread: Some(thread),
            },
            asked,
        )
    }

    fn release(&mut self) {
        let _ = self.release.send(());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.release();
    }
}

/// A GET through the engine to a [`Held`] upstream, sent from a thread;
/// returns once the upstream has the request.
fn hold_a_flow(w: &World) -> (Held, std::thread::JoinHandle<()>) {
    use std::io::Write as _;
    let (held, asked) = Held::start();
    let (_, status) = w.json(&["proxy", "status"]);
    let listener = status["proxy"]["engine"]["listener"]
        .as_str()
        .expect("listener")
        .to_owned();
    let client = std::thread::spawn({
        let target = format!("http://{}/held", held.addr);
        let host = held.addr.to_string();
        move || {
            let mut stream = bounded_within(
                std::net::TcpStream::connect(listener).expect("connect"),
                std::time::Duration::from_secs(120),
            );
            write!(
                stream,
                "GET {target} HTTP/1.1\r\nhost: {host}\r\nconnection: close\r\n\r\n"
            )
            .expect("write");
            let mut reply = Vec::new();
            let _ = std::io::Read::read_to_end(&mut stream, &mut reply);
        }
    });
    asked
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("the request reached the upstream");
    (held, client)
}

/// With an engine: a list made once the rules are current is the list it
/// was; one made while a flow waits for its answer (the rules wait on it)
/// says the rules are still running on it, its Next line is `leads list
/// --wait`, and `--wait` answers at its bound with what is there and the
/// count behind, exit 0. Once the flow has its answer, `--wait` answers
/// with no advice. Text and JSON.
#[test]
fn with_an_engine_wait_returns_once_the_rules_ran_and_says_how_far_behind_they_were() {
    let w = World::new();
    seed_four(&w);
    w.start();
    // Current: the rules ran on flows 1 and 2.
    let (exit, v) = w.checked(&["leads", "list", "--wait"]);
    assert_eq!(exit, 0, "{v:#}");
    assert!(rules_advice(&v).is_empty(), "{v:#}");
    assert_eq!(
        command_of(&v, "next").as_deref(),
        Some("teapot flows show 1")
    );
    let current = stdout(&w.run(&["leads", "list", "--format", "text"]));
    assert!(
        !current.contains("Warn:") && current.contains("Next: teapot flows show 1"),
        "{current}"
    );

    // A flow whose upstream has not answered: no rule can run on it yet.
    let (mut held, client) = hold_a_flow(&w);
    // `flows list` waits for the writer: the flow is stored, still live.
    let (_, flows) = w.json(&["flows", "list", "--limit", "1"]);
    assert_eq!(flows["flows"][0]["id"], 3, "{flows:#}");
    assert_eq!(flows["flows"][0]["state"], "live", "{flows:#}");

    // Behind, no --wait: the advice and the Next line say so.
    let (exit, v) = w.checked(&["leads", "list"]);
    assert_eq!(exit, 0, "{v:#}");
    let behind = rules_advice(&v);
    assert_eq!(behind.len(), 1, "{v:#}");
    assert_eq!(behind[0]["type"], "lead-rules-running");
    assert_eq!(
        behind[0]["message"],
        "lead rules are still running on 1 flow"
    );
    assert_eq!(
        command_of(&v, "next").as_deref(),
        Some("teapot leads list --wait")
    );
    assert_eq!(ids(&v), [1, 2, 3, 4], "the list is what is there");
    let (exit, followed) = run_printed(&w, "teapot leads list --wait --wait-timeout 1");
    assert_eq!(exit, 0, "{followed:#}");
    let text = stdout(&w.run(&["leads", "list", "--format", "text"]));
    assert!(
        text.contains("Next: teapot leads list --wait")
            && text.contains(
                "Warn: lead rules are still running on 1 flow  Try: teapot leads list --wait"
            ),
        "{text}"
    );

    // --wait reaches its bound: what is there, how far behind, exit 0.
    let began = std::time::Instant::now();
    let (exit, v) = w.checked(&["leads", "list", "--wait", "--wait-timeout", "1"]);
    assert_eq!(exit, 0, "{v:#}");
    assert!(began.elapsed() >= std::time::Duration::from_secs(1));
    let behind = rules_advice(&v);
    assert_eq!(behind.len(), 1, "{v:#}");
    assert_eq!(behind[0]["type"], "lead-rules-behind");
    // The flow holds up both stages, but the per-flow rules only for their
    // `PATIENCE`; the site map waits for its response head. Which of them is
    // named is a matter of how long the test took to come here (bn-3r1ng).
    let message = behind[0]["message"].as_str().expect("message");
    let named = ["the per-flow lead rules", "the site map"].map(|stage| {
        format!("the lead rules were still 1 flow behind after 1 s ({stage} had not reached flow 3): the list holds the leads raised so far")
    });
    assert!(named.iter().any(|m| m == message), "{message}");
    assert_eq!(
        command_of(&v, "next").as_deref(),
        Some("teapot leads list --wait --wait-timeout 1")
    );
    assert_eq!(ids(&v), [1, 2, 3, 4]);
    let text = stdout(&w.run(&[
        "leads",
        "list",
        "--wait",
        "--wait-timeout",
        "1",
        "--format",
        "text",
    ]));
    assert!(
        text.contains("Warn: the lead rules were still 1 flow behind after 1 s")
            && text.contains("Next: teapot leads list --wait --wait-timeout 1"),
        "{text}"
    );

    // The answer comes: --wait returns once the rules ran on it.
    held.release();
    client.join().expect("client");
    let (exit, v) = w.checked(&["leads", "list", "--wait"]);
    assert_eq!(exit, 0, "{v:#}");
    assert!(rules_advice(&v).is_empty(), "{v:#}");
    assert_eq!(
        command_of(&v, "next").as_deref(),
        Some("teapot flows show 1")
    );
    let after = stdout(&w.run(&["leads", "list", "--wait", "--format", "text"]));
    assert_eq!(after, current, "caught up, the list is what it was");
}
