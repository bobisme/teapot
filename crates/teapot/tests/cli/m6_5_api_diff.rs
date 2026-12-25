//! CLI tests of `api diff` (bn-3907, M6.5, notes/m6-5-layout.md, plan
//! 9.11, "Diff").
//!
//! Each test imports descriptions and stores flows in a project
//! (`flows.rs`' writer) and runs the offline handler with private XDG
//! directories.
//!
//! Covered: a documented-only, an observed-only and a both operation with a
//! parameter added and one removed; two servers with the same path, each
//! with its own parameters; a literal segment that the site map templates
//! (`/items/42`) joined with a flow's `/items/7`; a path that cannot be
//! joined, a GraphQL field and an unplaced operation, each with its reason;
//! a declared body with no fields not taken for an empty one; traffic to an
//! origin no description names listed and raising no lead; a secret-marked
//! example, a secret in a name and in a summary never printed; the leads
//! raised, and the same leads (ids and counts) after a repeat; the same
//! bytes for the same inputs in another capture order and on a repeat;
//! caps with whole counts; hostile bytes escaped; text and JSON snapshots.
//! Review round 1 (th-kecpg0, th-3h73wi): literal names spelled like a
//! placeholder or the mask, in a query, a form and a JSON body, compared,
//! raising their leads and printed escaped, a secret name still withheld;
//! a cut, over-size, invalid or unread body, and one cut among bodies
//! read, claiming no documented field missing.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use teapot_core::flow::{Body, Completeness, Destination, Flow, Scheme};

use crate::exit_codes::{code, stderr, stdout};
use crate::flows::{flow, spec, write_flows};
use crate::m5_surface::{Case, Surface};

/// The surface of `api diff` (`m6_surface.rs`).
pub const SURFACE: Surface = Surface {
    bone: "bn-3907",
    commands: &["api.diff"],
    example_exits: &[
        // The scratch project of the examples has no description.
        ("teapot api diff app.example.test", 1),
        ("teapot api diff", 1),
    ],
    // The rows hold paths and parameter names the flows carried.
    shows_captured: &["api.diff"],
    escape_tested_in: &[(
        "api.diff",
        "m6_5_api_diff.rs: hostile_bytes_come_out_escaped_as_ascii",
    )],
    real_output,
    printed_as_is: &[
        // The fix of no description: the testbed world has no such file.
        ("teapot api import ./openapi.yaml", 1),
        // The fix of an invalid host: the testbed world imported nothing.
        ("teapot api diff app.example.test", 1),
        ("teapot leads list --rule api.undocumented-endpoint", 0),
        ("teapot projects verify", 0),
    ],
    printed_templates: &[("teapot api diff {}", "teapot/tests/cli/m6_5_api_diff.rs")],
    ..Surface::EMPTY
};

fn real_output(case: &mut Case<'_>) {
    // The lab has imported a description of the host.
    case(&["api", "diff", "app.example.test"], &[0]);
    case(&["api", "diff"], &[0]);
}

const API: &str = "api.example.test";
const SHOP: &str = "shop.example.test";
const OTHER: &str = "other.example.test";

/// Secret texts the descriptions carry: none may ever be printed.
const GH_TOKEN: &str = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789";
const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlLXNpZ25hdHVyZQ";
const AWS: &str = "AKIAIOSFODNN7EXAMPLE";

struct Lab {
    tmp: tempfile::TempDir,
    root: PathBuf,
}

impl Lab {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("p");
        let lab = Self { tmp, root };
        let out = lab.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        lab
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
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_PLAYPEN")
            .env_remove("TEAPOT_ENFORCED")
            .env_remove("TEAPOT_DETACHED")
            .env("TERM", "xterm")
            .env("NO_COLOR", "1")
            .current_dir(self.tmp.path())
            .stdin(Stdio::null())
            .output()
            .expect("teapot runs")
    }

    /// Runs with `--json`; the exit and the envelope (stderr on an error).
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        let text = if code(&out) == 0 {
            stdout(&out)
        } else {
            stderr(&out)
        };
        let last = text
            .lines()
            .rev()
            .find(|l| l.starts_with('{'))
            .unwrap_or("null");
        let value = serde_json::from_str(last)
            .unwrap_or_else(|e| panic!("{e}: {}{}", stdout(&out), stderr(&out)));
        (code(&out), value)
    }

    /// Writes `doc` to `name` and imports it (with `--server` when given).
    fn import(&self, name: &str, doc: &Value, server: Option<&str>) {
        let path = self.tmp.path().join(name);
        std::fs::write(&path, serde_json::to_vec(doc).expect("doc")).expect("write");
        let file = path.to_string_lossy().into_owned();
        let mut args = vec!["api", "import", file.as_str()];
        if let Some(server) = server {
            args.extend(["--server", server]);
        }
        let (exit, value) = self.json(&args);
        assert_eq!(exit, 0, "{value:#}");
    }

    /// Every lead's title and state, by title.
    fn lead_states(&self) -> Vec<(String, String)> {
        let (_, all) = self.json(&["leads", "list", "--state", "all"]);
        let text = |lead: &Value, key: &str| lead[key].as_str().unwrap_or("").to_owned();
        let rows = all["leads"]["rows"].as_array().expect("leads");
        let mut rows: Vec<_> = rows
            .iter()
            .map(|l| (text(l, "title"), text(l, "state")))
            .collect();
        rows.sort();
        rows
    }

    fn lead_id(&self, title: &str) -> String {
        let (_, all) = self.json(&["leads", "list", "--state", "all"]);
        let rows = all["leads"]["rows"].as_array().expect("leads");
        let row = rows.iter().find(|l| l["title"] == title);
        row.expect("the lead")["id"].to_string()
    }

    fn root(&self) -> &Path {
        &self.root
    }

    /// `text` with the project's path (as given and as resolved) as
    /// `PROJECT`: the `Next:` line names it.
    fn scrub(&self, text: &str) -> String {
        let resolved = std::fs::canonicalize(&self.root).unwrap_or_else(|_| self.root.clone());
        text.replace(&*resolved.to_string_lossy(), "PROJECT")
            .replace(&*self.root.to_string_lossy(), "PROJECT")
    }
}

/// A flow `method target` to `scheme://host:port`, with an optional JSON
/// request body, answered `{}`.
fn exchange(
    scheme: Scheme,
    host: &'static str,
    port: u16,
    method: &'static [u8],
    target: &str,
    body: Option<(&str, &[u8])>,
) -> Flow {
    let mut s = spec(target);
    s.host = host;
    s.method = method;
    s.request_headers = vec![(b"host".to_vec(), host.as_bytes().to_vec())];
    if let Some((media, _)) = body {
        s.request_headers
            .push((b"content-type".to_vec(), media.as_bytes().to_vec()));
    }
    s.content_type = b"application/json";
    s.body = b"{}".to_vec();
    let mut f = flow(s);
    f.destination = Some(Destination {
        scheme,
        host: host.to_owned(),
        port,
    });
    if let Some((_, bytes)) = body {
        f.request.body = Some(Body::complete_bytes(bytes.to_vec()));
    }
    f
}

fn https(host: &'static str, method: &'static [u8], target: &str) -> Flow {
    exchange(Scheme::Https, host, 443, method, target, None)
}

/// A path of 33 segments: past what the site map keeps.
fn long_path() -> String {
    (1..=33).fold(String::new(), |mut out, n| {
        let _ = write!(out, "/s{n}");
        out
    })
}

/// The shop's description, on `https://api.example.test/v1`.
fn api_doc() -> Value {
    json!({
        "openapi": "3.0.3",
        "info": {"title": "Shop", "version": "1"},
        "servers": [{"url": "https://api.example.test/v1"}],
        "paths": {
            "/orders": {
                "get": {
                    "summary": format!("List orders with {GH_TOKEN}"),
                    "parameters": [
                        {"name": "api_key", "in": "query", "schema": {"type": "string"}, "example": GH_TOKEN}
                    ]
                },
                "post": {
                    "requestBody": {"content": {"application/json": {"schema": {
                        "type": "object",
                        "properties": {
                            "sku": {"type": "string", "example": "a1"},
                            "qty": {"type": "integer", "example": 1},
                            "token": {"type": "string", "example": JWT}
                        }
                    }}}}
                }
            },
            "/orders/{orderId}": {
                "get": {
                    "parameters": [
                        {"name": "orderId", "in": "path", "required": true, "schema": {"type": "integer"}, "example": 17},
                        {"name": "page", "in": "query", "schema": {"type": "integer"}},
                        {"name": "fields", "in": "query", "schema": {"type": "string"}, "example": AWS},
                        {"name": GH_TOKEN, "in": "query", "schema": {"type": "string"}},
                        {"name": "Authorization", "in": "header", "schema": {"type": "string"}, "example": format!("Bearer {JWT}")}
                    ]
                }
            },
            "/items/42": {"get": {}},
            "/upload": {
                "post": {
                    "requestBody": {"content": {"application/octet-stream": {"schema": {"type": "string"}}}}
                }
            },
            long_path(): {"get": {}}
        }
    })
}

/// A second server with the same path, its own parameters.
fn shop_doc() -> Value {
    json!({
        "openapi": "3.0.3",
        "info": {"title": "Shop B", "version": "1"},
        "paths": {
            "/v1/orders/{id}": {
                "get": {
                    "parameters": [
                        {"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}},
                        {"name": "page", "in": "query", "schema": {"type": "integer"}}
                    ]
                }
            }
        }
    })
}

/// Operations placed on no origin, and a GraphQL field.
fn relative_doc() -> Value {
    json!({
        "openapi": "3.0.3",
        "info": {"title": "Relative", "version": "1"},
        "servers": [{"url": "/base"}],
        "paths": {"/health": {"get": {}}}
    })
}

fn flows() -> Vec<Flow> {
    vec![
        // Both: `debug` added, `fields` (and the secret-named one) not seen.
        https(API, b"GET", "/v1/orders/17?page=2&debug=1"),
        // Observed-only, on a documented origin: a lead.
        https(API, b"GET", "/v1/admin/users"),
        // Both, the same parameters.
        exchange(
            Scheme::Https,
            API,
            443,
            b"POST",
            "/v1/orders",
            Some(("application/json", br#"{"sku":"a1","qty":2,"token":"x"}"#)),
        ),
        // `/items/42` of the description is `/items/{id}` as the site map
        // spells it: one operation with this flow's `/items/7`.
        https(API, b"GET", "/v1/items/7"),
        // The description declares a body and names no field: not compared.
        exchange(
            Scheme::Https,
            API,
            443,
            b"POST",
            "/v1/upload",
            Some(("application/json", br#"{"x":1}"#)),
        ),
        // An origin no description names: listed, no lead.
        exchange(Scheme::Http, API, 80, b"GET", "/v1/orders/1", None),
        // The second server: the same path, `limit` added.
        https(SHOP, b"GET", "/v1/orders/5?page=1&limit=3"),
        // A host no description names: not read without HOST.
        https(OTHER, b"GET", "/hidden"),
    ]
}

fn lab_with(flows: &[Flow]) -> Lab {
    let lab = Lab::new();
    lab.import("api.json", &api_doc(), None);
    lab.import("shop.json", &shop_doc(), Some("https://shop.example.test"));
    lab.import("relative.json", &relative_doc(), None);
    write_flows(lab.root(), flows);
    lab
}

fn row<'a>(rows: &'a [Value], status: &str, method: &str, origin: &str, path: &str) -> &'a Value {
    rows.iter()
        .find(|r| {
            r["status"] == status
                && r["method"] == method
                && r["origin"] == origin
                && r["path"] == path
        })
        .unwrap_or_else(|| panic!("no {status} {method} {origin}{path} in {rows:#?}"))
}

fn strings(value: &Value) -> Vec<String> {
    value.as_array().map_or_else(Vec::new, |a| {
        a.iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect()
    })
}

fn assert_no_secret(text: &str) {
    for secret in [GH_TOKEN, JWT, AWS, "c2lnbmF0dXJl"] {
        assert!(!text.contains(secret), "{secret} printed in {text}");
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one fixture, every kind of row in it"
)]
fn the_diff_joins_documented_and_observed_operations_by_method_origin_and_path() {
    let lab = lab_with(&flows());
    let (exit, value) = lab.json(&["api", "diff"]);
    assert_eq!(exit, 0, "{value:#}");
    let r = &value["api"];
    let rows = r["rows"].as_array().expect("rows").clone();

    // Both, with a parameter added and two removed (one of them a secret
    // name, shown masked).
    let get = row(
        &rows,
        "both",
        "GET",
        "https://api.example.test",
        "/v1/orders/{orderId}",
    );
    assert_eq!(strings(&get["observed_only"]), ["query debug"], "{get:#}");
    assert_eq!(
        strings(&get["documented_only"]),
        ["query fields", "query [REDACTED]"],
        "{get:#}"
    );
    assert_eq!(get["observed_only_count"], 1);
    // The same path on the second server, its own parameters.
    let shop = row(
        &rows,
        "both",
        "GET",
        "https://shop.example.test",
        "/v1/orders/{id}",
    );
    assert_eq!(strings(&shop["observed_only"]), ["query limit"], "{shop:#}");
    assert_eq!(shop["documented_only_count"], 0);
    // The same body fields.
    let post = row(
        &rows,
        "both",
        "POST",
        "https://api.example.test",
        "/v1/orders",
    );
    assert_eq!(post["observed_only_count"], 0, "{post:#}");
    assert_eq!(post["documented_only_count"], 0, "{post:#}");
    // A literal segment the site map templates, joined.
    row(
        &rows,
        "both",
        "GET",
        "https://api.example.test",
        "/v1/items/42",
    );
    // A declared body that names no field is not compared.
    let upload = row(
        &rows,
        "both",
        "POST",
        "https://api.example.test",
        "/v1/upload",
    );
    assert_eq!(upload["reason"], "body-not-described", "{upload:#}");
    assert_eq!(upload["observed_only_count"], 0, "{upload:#}");
    // Observed-only, on a documented origin and on another.
    row(
        &rows,
        "observed-only",
        "GET",
        "https://api.example.test",
        "/v1/admin/users",
    );
    row(
        &rows,
        "observed-only",
        "GET",
        "http://api.example.test",
        "/v1/orders/{id}",
    );
    // Documented-only: no flow has its method, origin and path.
    let list = row(
        &rows,
        "documented-only",
        "GET",
        "https://api.example.test",
        "/v1/orders",
    );
    assert_eq!(
        strings(&list["documented_only"]),
        ["query api_key"],
        "{list:#}"
    );
    // Unjoined, each with its reason.
    let long = row(
        &rows,
        "unjoined",
        "GET",
        "https://api.example.test",
        &format!("/v1{}", long_path()),
    );
    assert_eq!(
        (long["side"].as_str(), long["reason"].as_str()),
        (Some("documented"), Some("path-too-long"))
    );
    let unplaced = row(&rows, "unjoined", "GET", "", "/base/health");
    assert_eq!(unplaced["reason"], "unplaced", "{unplaced:#}");
    // A host no description names is not read.
    assert!(
        !rows
            .iter()
            .any(|r| r["origin"].as_str().unwrap_or("").contains(OTHER))
    );

    assert_eq!(r["documents"], 3);
    assert_eq!(r["flows"], 7, "{r:#}");
    assert_eq!(r["both"], 5, "{r:#}");
    assert_eq!(r["observed_only"], 2, "{r:#}");
    assert_eq!(r["documented_only"], 1, "{r:#}");
    assert_eq!(r["unjoined"], 2, "{r:#}");
    assert_eq!(r["operations"], 10, "{r:#}");
    assert_eq!(r["parameters_observed_only"], 2, "{r:#}");
    assert_eq!(r["parameters_documented_only"], 2, "{r:#}");
    // One undocumented endpoint and two parameters on documented origins;
    // the http origin is no description's.
    assert_eq!(r["leads"], 3, "{r:#}");
    assert_eq!(r["leads_not_raised"], 0, "{r:#}");

    // The order: origin, path, method, status.
    let keys: Vec<(String, String)> = rows
        .iter()
        .map(|r| {
            (
                r["origin"].as_str().unwrap_or("").to_owned(),
                r["method"].as_str().unwrap_or("").to_owned(),
            )
        })
        .collect();
    assert_eq!(keys.first().map(|k| k.0.as_str()), Some(""), "{keys:?}");

    // With a host named: its origins only, the unplaced one left out.
    let (exit, value) = lab.json(&["api", "diff", SHOP]);
    assert_eq!(exit, 0, "{value:#}");
    let rows = value["api"]["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 1, "{rows:#?}");
    assert_eq!(value["api"]["host"], SHOP);
    // A host no description names: everything observed-only, no lead.
    let (exit, value) = lab.json(&["api", "diff", OTHER]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["api"]["observed_only"], 1, "{value:#}");
    assert_eq!(value["api"]["leads"], 0, "{value:#}");
    let advice: Vec<&str> = value["advice"].as_array().map_or_else(Vec::new, |a| {
        a.iter().filter_map(|x| x["type"].as_str()).collect()
    });
    assert!(advice.contains(&"host-not-documented"), "{value:#}");
}

#[test]
fn leads_are_raised_once_and_a_repeat_gives_the_same_leads_and_bytes() {
    let lab = lab_with(&flows());
    let first_text = lab.run(&["api", "diff"]);
    assert_eq!(code(&first_text), 0, "{}", stderr(&first_text));
    let (_, first_leads) = lab.json(&["leads", "list", "--state", "all"]);
    let second_text = lab.run(&["api", "diff"]);
    let (_, first_json) = lab.json(&["api", "diff"]);
    let (_, second_json) = lab.json(&["api", "diff"]);
    let (_, second_leads) = lab.json(&["leads", "list", "--state", "all"]);
    assert_eq!(
        stdout(&first_text),
        stdout(&second_text),
        "text output on a repeat"
    );
    assert_eq!(first_json, second_json, "JSON output on a repeat");

    let ids = |v: &Value| -> Vec<(u64, String, String)> {
        v["leads"]["rows"]
            .as_array()
            .unwrap_or_else(|| panic!("leads: {v:#}"))
            .iter()
            .map(|l| {
                (
                    l["id"].as_u64().unwrap_or(0),
                    l["rule"].as_str().unwrap_or("").to_owned(),
                    l["title"].as_str().unwrap_or("").to_owned(),
                )
            })
            .collect()
    };
    let (before, after) = (ids(&first_leads), ids(&second_leads));
    assert_eq!(before.len(), 3, "{first_leads:#}");
    assert_eq!(before, after, "the same lead rows after a repeat");
    let mut rules: Vec<&str> = before.iter().map(|(_, r, _)| r.as_str()).collect();
    rules.sort_unstable();
    assert_eq!(
        rules,
        [
            "api.undocumented-endpoint",
            "api.undocumented-parameter",
            "api.undocumented-parameter"
        ]
    );
    let titles: Vec<&str> = before.iter().map(|(_, _, t)| t.as_str()).collect();
    assert!(
        titles.contains(&"Undocumented endpoint: GET /v1/admin/users"),
        "{titles:?}"
    );
    assert!(
        titles.contains(&"Undocumented query parameter debug on GET /v1/orders/{orderId}"),
        "{titles:?}"
    );
    // Each repeat merged into the same rows, and showed nothing new.
    for lead in second_leads["leads"]["rows"].as_array().expect("leads") {
        assert_eq!(lead["seen"], 1, "{lead:#}");
    }
    // bn-13a6o: each lead links the flows that show it, and no other.
    let flows_of = |title: &str| {
        let (_, shown) = lab.json(&["leads", "show", &lab.lead_id(title)]);
        shown["lead"]["flows"].clone()
    };
    assert_eq!(
        flows_of("Undocumented endpoint: GET /v1/admin/users"),
        json!([2])
    );
    assert_eq!(
        flows_of("Undocumented query parameter debug on GET /v1/orders/{orderId}"),
        json!([1])
    );
    let (_, listed) = lab.json(&["flows", "list"]);
    let mut marked: Vec<u64> = (listed["flows"].as_array().expect("flows").iter())
        .filter(|f| f["has_lead"] == true)
        .filter_map(|f| f["id"].as_u64())
        .collect();
    marked.sort_unstable();
    assert_eq!(marked, [1, 2, 7], "{listed:#}");
    let shown = serde_json::to_string(&second_leads).expect("json");
    assert_no_secret(&shown);
}

/// bn-20fd8: the leads of a wrong `--server` are judged again by the import
/// that corrects it.
#[test]
fn an_import_with_another_server_closes_the_leads_that_no_longer_hold() {
    let lab = Lab::new();
    let doc = json!({
        "openapi": "3.0.3",
        "info": {"title": "Shop", "version": "1"},
        "paths": {
            "/orders": {"get": {"parameters": [
                {"name": "page", "in": "query", "schema": {"type": "integer"}}
            ]}},
            "/v2/orders": {"get": {}}
        }
    });
    let (wrong, right) = (format!("https://{API}"), format!("https://{API}/v2"));
    lab.import("api.json", &doc, Some(&wrong));
    write_flows(
        lab.root(),
        &[
            https(API, b"GET", "/v2/orders?page=1"),
            https(API, b"GET", "/v2/v2/orders?debug=1"),
            https(API, b"GET", "/v2/admin"),
            https(API, b"GET", "/v2/mine"),
        ],
    );
    let diff = |leads: u64| {
        let (exit, value) = lab.json(&["api", "diff"]);
        assert_eq!(
            (exit, &value["api"]["leads"]),
            (0, &json!(leads)),
            "{value:#}"
        );
    };
    let expect = |rows: [(&str, &str); 4]| {
        assert_eq!(
            lab.lead_states(),
            rows.map(|(t, s)| (t.to_owned(), s.to_owned()))
        );
    };
    let (admin, mine, nested, page) = (
        "Undocumented endpoint: GET /v2/admin",
        "Undocumented endpoint: GET /v2/mine",
        "Undocumented endpoint: GET /v2/v2/orders",
        "Undocumented query parameter page on GET /v2/orders",
    );
    diff(4);
    let (exit, value) = lab.json(&["leads", "dismiss", &lab.lead_id(mine), "--reason", "known"]);
    assert_eq!(exit, 0, "{value:#}");
    expect([
        (admin, "open"),
        (mine, "dismissed"),
        (nested, "open"),
        (page, "open"),
    ]);

    // The same server again judges nothing.
    lab.import("api.json", &doc, Some(&wrong));
    expect([
        (admin, "open"),
        (mine, "dismissed"),
        (nested, "open"),
        (page, "open"),
    ]);

    // Now `/v2/orders` takes `page` and `/v2/v2/orders` is described.
    let file = lab
        .tmp
        .path()
        .join("api.json")
        .to_string_lossy()
        .into_owned();
    let (exit, value) = lab.json(&["api", "import", &file, "--server", &right]);
    assert_eq!(
        (exit, &value["api"]["leads_closed"]),
        (0, &json!(2)),
        "{value:#}"
    );
    expect([
        (admin, "open"),
        (mine, "dismissed"),
        (nested, "dismissed"),
        (page, "dismissed"),
    ]);
    let (_, shown) = lab.json(&["leads", "show", &lab.lead_id(page)]);
    let text = shown.to_string();
    assert!(text.contains("names this parameter now"), "{shown:#}");

    // Another host altogether: only what a person judged keeps its state for
    // good, and a comparison that finds a closed lead true opens it again.
    lab.import("api.json", &doc, Some("https://elsewhere.example.test"));
    expect([
        (admin, "dismissed"),
        (mine, "dismissed"),
        (nested, "dismissed"),
        (page, "dismissed"),
    ]);
    lab.import("api.json", &doc, Some(&wrong));
    diff(4);
    expect([
        (admin, "open"),
        (mine, "dismissed"),
        (nested, "open"),
        (page, "open"),
    ]);
    let (_, shown) = lab.json(&["leads", "show", &lab.lead_id(page)]);
    assert!(!shown.to_string().contains("\"closed\""), "{shown:#}");
}

#[test]
fn the_same_inputs_give_the_same_bytes_in_any_capture_order() {
    let mut reversed = flows();
    reversed.reverse();
    let mut rotated = flows();
    rotated.rotate_left(3);
    let outputs: Vec<(String, String)> = [flows(), reversed, rotated]
        .iter()
        .map(|flows| {
            let lab = lab_with(flows);
            let text = lab.run(&["api", "diff"]);
            assert_eq!(code(&text), 0, "{}", stderr(&text));
            let json = lab.run(&["api", "diff", "--json"]);
            (lab.scrub(&stdout(&text)), lab.scrub(&stdout(&json)))
        })
        .collect();
    assert_eq!(outputs[0], outputs[1], "reversed capture");
    assert_eq!(outputs[0], outputs[2], "rotated capture");
}

#[test]
fn secret_examples_names_and_summaries_are_never_printed() {
    let lab = lab_with(&flows());
    for args in [
        &["api", "diff"][..],
        &["api", "diff", "--json"],
        &["api", "diff", API],
        &["leads", "list", "--state", "all", "--json"],
        &["leads", "list", "--state", "all"],
    ] {
        let out = lab.run(args);
        assert_eq!(code(&out), 0, "{args:?}: {}", stderr(&out));
        assert_no_secret(&stdout(&out));
        assert_no_secret(&stderr(&out));
    }
}

#[test]
fn text_and_json_output_snapshots() {
    let lab = lab_with(&flows());
    let text = lab.run(&["api", "diff"]);
    assert_eq!(code(&text), 0, "{}", stderr(&text));
    insta::assert_snapshot!("api_diff_text", lab.scrub(&stdout(&text)));
    insta::assert_snapshot!("api_diff_advice", lab.scrub(&stderr(&text)));
    let json = lab.run(&["api", "diff", "--json"]);
    let value: Value = serde_json::from_str(lab.scrub(&stdout(&json)).trim()).expect("json");
    insta::assert_snapshot!(
        "api_diff_json",
        serde_json::to_string_pretty(&value).expect("json")
    );
}

#[test]
fn the_lists_are_capped_and_the_counts_stay_whole() {
    let mut paths = serde_json::Map::new();
    for n in 0..510 {
        paths.insert(format!("/p{n:03}"), json!({"get": {}}));
    }
    let params: Vec<Value> = (0..40)
        .map(|n| json!({"name": format!("q{n:02}"), "in": "query", "schema": {"type": "string"}}))
        .collect();
    paths.insert("/many".to_owned(), json!({"get": {"parameters": params}}));
    let doc = json!({
        "openapi": "3.0.3",
        "info": {"title": "Big", "version": "1"},
        "servers": [{"url": "https://api.example.test"}],
        "paths": paths,
    });
    let lab = Lab::new();
    lab.import("big.json", &doc, None);
    let (exit, value) = lab.json(&["api", "diff"]);
    assert_eq!(exit, 0, "{value:#}");
    let r = &value["api"];
    assert_eq!(r["operations"], 511, "{r:#}");
    assert_eq!(r["documented_only"], 511, "{r:#}");
    assert_eq!(r["rows"].as_array().map(Vec::len), Some(500));
    let many = row(
        r["rows"].as_array().expect("rows"),
        "documented-only",
        "GET",
        "https://api.example.test",
        "/many",
    );
    assert_eq!(many["documented_only_count"], 40, "{many:#}");
    assert_eq!(strings(&many["documented_only"]).len(), 32, "{many:#}");
    let advice: Vec<&str> = value["advice"].as_array().map_or_else(Vec::new, |a| {
        a.iter().filter_map(|x| x["type"].as_str()).collect()
    });
    assert!(advice.contains(&"rows-cut"), "{value:#}");
    assert!(advice.contains(&"no-flows"), "{value:#}");
}

#[test]
fn without_a_description_there_is_nothing_to_compare() {
    let lab = Lab::new();
    write_flows(lab.root(), &flows());
    let (exit, value) = lab.json(&["api", "diff", API]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "no-api-document", "{value:#}");
    let (exit, value) = lab.json(&["api", "diff", "a b"]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "invalid-host", "{value:#}");
    // The lead's follow-up line, run with a real value.
    let lab = lab_with(&flows());
    let (exit, value) = lab.json(&["api", "diff", API]);
    assert_eq!(exit, 0, "{value:#}");
    let (_, leads) = lab.json(&["leads", "list", "--state", "all"]);
    let followed = leads["leads"]["rows"]
        .as_array()
        .expect("leads")
        .iter()
        .any(|l| l["follow_up"] == "teapot api diff api.example.test");
    assert!(followed, "{leads:#}");
}

#[test]
fn hostile_bytes_come_out_escaped_as_ascii() {
    let doc = json!({
        "openapi": "3.0.3",
        "info": {"title": "Hostile", "version": "1"},
        "servers": [{"url": "https://api.example.test"}],
        "paths": {
            "/caf\u{e9}/\u{202e}x": {"get": {}}
        }
    });
    let lab = Lab::new();
    lab.import("hostile.json", &doc, None);
    write_flows(
        lab.root(),
        &[https(
            API,
            b"GET",
            "/\u{1b}]52;c;x\u{7}?n\u{202e}ame=\u{1b}[2Jv",
        )],
    );
    let out = lab.run(&["api", "diff"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let printed = out.stdout;
    assert!(
        printed
            .iter()
            .all(|b| b.is_ascii() && (*b >= b' ' || *b == b'\n')),
        "{}",
        String::from_utf8_lossy(&printed)
    );
    let (_, value) = lab.json(&["api", "diff"]);
    let rows = value["api"]["rows"].as_array().expect("rows");
    // Intact in JSON: escaped in text, not dropped.
    let doc_row = row(
        rows,
        "documented-only",
        "GET",
        "https://api.example.test",
        "/caf\u{e9}/\u{202e}x",
    );
    assert_eq!(doc_row["documented_only_count"], 0, "{value:#}");
    let seen = row(
        rows,
        "observed-only",
        "GET",
        "https://api.example.test",
        "/%1B%5D52;c;x%07",
    );
    assert_eq!(
        strings(&seen["observed_only"]),
        ["query n\u{202e}ame"],
        "{value:#}"
    );
}

// ---- Review round 1: what a name is, whether a body was read ------------------------

/// A secret name `shape` keeps literal (letters only): the flows' redaction
/// withholds it.
const NAME_TOKEN: &str = "ghp_abcdefghijklmnopqrstuvwxyzabcdef";

/// A `POST path` on the API origin with `body` as `media`; stored cut when
/// not `whole`.
fn post(path: &str, media: &str, body: &[u8], whole: bool) -> Flow {
    let mut f = exchange(Scheme::Https, API, 443, b"POST", path, Some((media, body)));
    if !whole && let Some(b) = f.request.body.as_mut() {
        b.completeness = Completeness::Truncated;
        b.observed_len = Some(b.captured_len + 64);
    }
    f
}

/// A description on the API origin: `GET /items` with no parameter, and
/// each `posts` path a body of `media` with the one field `x`.
fn bodies_doc(posts: &[(&str, &str)]) -> Value {
    let mut paths = serde_json::Map::new();
    paths.insert("/items".to_owned(), json!({"get": {}}));
    for (path, media) in posts {
        paths.insert(
            (*path).to_owned(),
            json!({"post": {"requestBody": {"content": {*media: {"schema": {
                "type": "object",
                "properties": {"x": {"type": "integer"}}
            }}}}}}),
        );
    }
    json!({
        "openapi": "3.0.3",
        "info": {"title": "Names", "version": "1"},
        "servers": [{"url": "https://api.example.test"}],
        "paths": paths
    })
}

const FORM: &str = "application/x-www-form-urlencoded";
const JSON_MEDIA: &str = "application/json";

/// Review th-kecpg0: a literal name that spells `{...}` or `[REDACTED]` is
/// a name like any other: compared, counted, raising its lead, printed
/// escaped. A name withheld as a secret or one that is itself variable is
/// counted and not compared, and the secret is never printed.
#[test]
fn literal_names_spelled_like_a_placeholder_or_the_mask_are_compared_and_raise_leads() {
    let pairs = format!(
        "debug%7Bmode%7D=1&%5BREDACTED%5D=1&%7Bid%7D=1&%7Bsecret%7D=1&12345=1&{NAME_TOKEN}=1"
    );
    let key = format!(
        r#"{{"x":1,"debug{{mode}}":1,"[REDACTED]":1,"{{id}}":1,"{{secret}}":1,"esc\u007bape":1,"{NAME_TOKEN}":1,"12345":1}}"#
    );
    let lab = Lab::new();
    lab.import(
        "names.json",
        &bodies_doc(&[("/form", FORM), ("/json", JSON_MEDIA)]),
        None,
    );
    write_flows(
        lab.root(),
        &[
            https(API, b"GET", &format!("/items?{pairs}")),
            post("/form", FORM, format!("x=1&{pairs}").as_bytes(), true),
            post("/json", JSON_MEDIA, key.as_bytes(), true),
        ],
    );
    let (exit, value) = lab.json(&["api", "diff", API]);
    assert_eq!(exit, 0, "{value:#}");
    let api = &value["api"];
    let rows = api["rows"].as_array().expect("rows");
    let origin = "https://api.example.test";
    let spelled = [
        "%5BREDACTED%5D",
        "debug%7Bmode%7D",
        "%7Bid%7D",
        "%7Bsecret%7D",
    ];
    let listed = |location: &str, names: &[&str]| -> Vec<String> {
        names.iter().map(|n| format!("{location} {n}")).collect()
    };
    let items = row(rows, "both", "GET", origin, "/items");
    assert_eq!(
        strings(&items["observed_only"]),
        listed("query", &spelled),
        "{value:#}"
    );
    let form = row(rows, "both", "POST", origin, "/form");
    assert_eq!(
        strings(&form["observed_only"]),
        listed("body", &spelled),
        "{value:#}"
    );
    assert_eq!(form["documented_only_count"], 0, "{value:#}");
    let json_row = row(rows, "both", "POST", origin, "/json");
    assert_eq!(
        strings(&json_row["observed_only"]),
        listed(
            "body",
            &[
                "%5BREDACTED%5D",
                "debug%7Bmode%7D",
                "esc%7Bape",
                "%7Bid%7D",
                "%7Bsecret%7D"
            ]
        ),
        "{value:#}"
    );
    assert_eq!(api["parameters_observed_only"], 13, "{value:#}");
    // The secret name in each of the three places, and the variable name
    // in the query and the form (a variable JSON key is no name).
    assert_eq!(api["parameters_withheld"], 3, "{value:#}");
    assert_eq!(api["parameters_variable"], 2, "{value:#}");
    assert_eq!(api["leads"], 13, "{value:#}");

    let (_, leads) = lab.json(&["leads", "list", "--rule", "api.undocumented-parameter"]);
    let titles: Vec<String> = leads["leads"]["rows"]
        .as_array()
        .expect("leads")
        .iter()
        .filter_map(|l| l["title"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(titles.len(), 13, "{leads:#}");
    for title in [
        "Undocumented query parameter debug%7Bmode%7D on GET /items",
        "Undocumented query parameter %5BREDACTED%5D on GET /items",
        "Undocumented body parameter %7Bid%7D on POST /form",
        "Undocumented body parameter esc%7Bape on POST /json",
    ] {
        assert!(titles.iter().any(|t| t == title), "{title}: {titles:#?}");
    }

    let text = lab.run(&["api", "diff", API]);
    let text = stdout(&text);
    assert!(text.contains("query debug%7Bmode%7D"), "{text}");
    for shown in [
        serde_json::to_string(&value).expect("json"),
        serde_json::to_string(&leads).expect("json"),
        text,
    ] {
        assert!(!shown.contains(NAME_TOKEN), "{shown}");
        assert!(!shown.contains("debug{mode}"), "{shown}");
    }
}

/// Review th-3h73wi: a body `api infer` did not read (cut, over its size,
/// not the JSON it claimed, of a type no fields are read from) says
/// `body-not-read` and claims no documented field missing; among bodies
/// read, a cut one keeps the fields of the others.
#[test]
fn a_body_not_read_claims_no_documented_field_missing() {
    let big = format!(r#"{{"x":"{}"}}"#, "a".repeat(1024 * 1024));
    let lab = Lab::new();
    lab.import(
        "bodies.json",
        &bodies_doc(&[
            ("/big-json", JSON_MEDIA),
            ("/cut-json", JSON_MEDIA),
            ("/invalid-json", JSON_MEDIA),
            ("/cut-form", FORM),
            ("/text", JSON_MEDIA),
            ("/mixed", JSON_MEDIA),
            ("/read", JSON_MEDIA),
        ]),
        None,
    );
    write_flows(
        lab.root(),
        &[
            post("/big-json", JSON_MEDIA, big.as_bytes(), true),
            post("/cut-json", JSON_MEDIA, br#"{"x":1}"#, false),
            post("/invalid-json", JSON_MEDIA, br#"{"x":"#, true),
            post("/cut-form", FORM, b"x=1", false),
            // No format reads it (a `text/plain` `x=1` is sniffed as a form).
            post(
                "/text",
                "application/octet-stream",
                b"\x00\x01\xffraw",
                true,
            ),
            post("/mixed", JSON_MEDIA, br#"{"z":1}"#, true),
            post("/mixed", JSON_MEDIA, br#"{"x":1}"#, false),
            post("/read", JSON_MEDIA, br#"{"z":1}"#, true),
        ],
    );
    let (exit, value) = lab.json(&["api", "diff", API]);
    assert_eq!(exit, 0, "{value:#}");
    let rows = value["api"]["rows"].as_array().expect("rows");
    let origin = "https://api.example.test";
    for path in [
        "/big-json",
        "/cut-json",
        "/invalid-json",
        "/cut-form",
        "/text",
    ] {
        let r = row(rows, "both", "POST", origin, path);
        assert_eq!(r["reason"], "body-not-read", "{path}: {value:#}");
        assert_eq!(r["documented_only_count"], 0, "{path}: {value:#}");
        assert_eq!(r["observed_only_count"], 0, "{path}: {value:#}");
    }
    let mixed = row(rows, "both", "POST", origin, "/mixed");
    assert_eq!(mixed["reason"], "body-not-read", "{value:#}");
    assert_eq!(strings(&mixed["observed_only"]), ["body z"], "{value:#}");
    assert_eq!(mixed["documented_only_count"], 0, "{value:#}");
    // Every body read: the documented field is missing from them.
    let read = row(rows, "both", "POST", origin, "/read");
    assert!(read.get("reason").is_none(), "{value:#}");
    assert_eq!(strings(&read["observed_only"]), ["body z"], "{value:#}");
    assert_eq!(strings(&read["documented_only"]), ["body x"], "{value:#}");
}
