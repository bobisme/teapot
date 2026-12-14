//! CLI tests of `api import` and the `unseen` rows of `sitemap show`
//! (bn-3hnr, M6.5, notes/m6-5-layout.md, plan 9.11).
//!
//! Each test makes a project with `projects init` and imports the small
//! descriptions in `api_fixtures/` (one per format, written for these
//! tests). The binary runs with private XDG directories; one test starts an
//! engine, the others run the offline handler.
//!
//! Covered: each format round-trips into the tables and the JSON result; a
//! repeated import (absolute or relative path) changes no row and keeps the
//! document's ID, a changed file updates in place; hostile and broken files
//! (too large, alias expansion, deep nesting, a `$ref` loop, malformed,
//! unknown) are refused and the tables are as they were, also when the
//! failing file is one imported before; a `$ref` to a local listener makes
//! no connection and a `$ref` to an existing FIFO and to a regular file
//! opens neither; a FIFO (or a link to one) given as the file is refused
//! without waiting for a writer; imported operations nobody reached are `unseen` in
//! `sitemap show`, and one with a matching node is not; the engine's writer
//! stores the same rows.

use std::fmt::Write as _;
use std::fs;
use std::io::ErrorKind;
use std::net::TcpListener;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use serde_json::Value;
use teapot_store::project::ProjectDir;

use crate::exit_codes::{code, stderr, stdout};
use crate::m5_surface::{Case, Surface};

/// The surface of `api import` (`m6_surface.rs`).
pub const SURFACE: Surface = Surface {
    bone: "bn-3hnr",
    commands: &["api.import"],
    example_exits: &[
        // The scratch project of the examples has no such file.
        ("teapot api import ./openapi.yaml --dry-run", 1),
        ("teapot api import ./openapi.yaml", 1),
        (
            "teapot api import ./schema.json --server https://app.example.test/graphql",
            1,
        ),
        // bn-1r35: a URL needs the engine, and none runs for the scratch
        // project: refused before anything is sent.
        ("teapot api import https://app.example.test/openapi.json", 2),
        (
            "teapot api import --graphql https://app.example.test/graphql",
            2,
        ),
    ],
    no_captured: &[(
        "api.import",
        "counts, digests, the file name and what the description says (format, title, version, origins); never a byte a peer sent",
    )],
    real_output,
    printed_as_is: &[
        // The fix lines name a file the testbed world does not have.
        ("teapot api import ./openapi.yaml --dry-run", 1),
        ("teapot api import /absolute/path/to/openapi.yaml", 1),
        (
            "teapot api import ./openapi.yaml --server https://api.example.test",
            1,
        ),
    ],
    printed_templates: &[
        (
            "teapot sitemap show {}",
            "teapot/tests/cli/m6_5_api_import.rs",
        ),
        (
            "teapot api import {}",
            "teapot/tests/cli/m6_5_api_import.rs",
        ),
    ],
    ..Surface::EMPTY
};

fn real_output(case: &mut Case<'_>) {
    let file = fixture("openapi.yaml");
    case(&["api", "import", &file, "--dry-run"], &[0]);
    case(&["api", "import", &file], &[0]);
}

/// The absolute path of a file in `api_fixtures/`.
fn fixture(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/cli/api_fixtures")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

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

    fn work(&self) -> &Path {
        self.tmp.path()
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

    fn ok(&self, args: &[&str]) -> Value {
        let (exit, value) = self.json(args);
        assert_eq!(exit, 0, "{args:?}: {value:#}");
        value
    }

    /// Every row of the three tables, as text, in ID order.
    fn tables(&self) -> Vec<String> {
        let conn = teapot_store::open::open_read(&ProjectDir::new(&self.root)).expect("open");
        let mut out = Vec::new();
        for table in ["api_documents", "api_operations", "api_parameters"] {
            let mut stmt = conn
                .prepare(&format!("SELECT * FROM {table} ORDER BY id"))
                .expect("prepare");
            let columns = stmt.column_count();
            let mut rows = stmt.query([]).expect("query");
            while let Some(row) = rows.next().expect("row") {
                let cells: Vec<String> = (0..columns)
                    .map(|c| format!("{:?}", row.get_ref(c).expect("cell")))
                    .collect();
                out.push(format!("{table}: {}", cells.join(" | ")));
            }
        }
        out
    }

    fn rows(&self, sql: &str) -> Vec<Vec<String>> {
        let conn = teapot_store::open::open_read(&ProjectDir::new(&self.root)).expect("open");
        let mut stmt = conn.prepare(sql).expect("prepare");
        let columns = stmt.column_count();
        let mut rows = stmt.query([]).expect("query");
        let mut out = Vec::new();
        while let Some(row) = rows.next().expect("row") {
            out.push(
                (0..columns)
                    .map(|c| {
                        let cell = row.get_ref(c).expect("cell");
                        cell.as_i64().map_or_else(
                            |_| cell.as_str().map_or_else(|_| "-".to_owned(), str::to_owned),
                            |n| n.to_string(),
                        )
                    })
                    .collect(),
            );
        }
        out
    }

    /// A site-map node, as the follower would have folded one.
    fn node(&self, scheme: &str, host: &str, port: u16, method: &str, template: &str) {
        let dir = ProjectDir::new(&self.root);
        let acquired = dir.acquire("test").expect("acquire");
        let conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
        let n: i64 = conn
            .query_row("SELECT count(*) FROM sitemap_nodes", [], |r| r.get(0))
            .expect("count");
        let key = format!("s1-{n:032x}");
        conn.execute(
            "INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template, count) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1)",
            (key, scheme, host, port, method, template),
        )
        .expect("node");
    }
}

fn reason(value: &Value) -> &str {
    value["error"]["reason"].as_str().unwrap_or("")
}

// ---- Round trips ------------------------------------------------------------------

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one format after another, then the rows of all four"
)]
fn each_format_round_trips_into_the_tables() {
    let lab = Lab::new();
    let openapi = lab.ok(&["api", "import", &fixture("openapi.yaml")])["api"].clone();
    assert_eq!(openapi["result"], "imported");
    assert_eq!(openapi["format"], "openapi-3");
    assert_eq!(openapi["spec_version"], "3.0.3");
    assert_eq!(openapi["title"], "Shop");
    assert_eq!(openapi["version"], "2.1.0");
    assert_eq!(openapi["operations"], 3);
    assert_eq!(openapi["parameters"], 6);
    assert_eq!(openapi["placed"], 3);
    assert_eq!(openapi["unplaced"], 0);
    assert_eq!(openapi["masked_examples"], 1);
    assert_eq!(
        openapi["hosts"],
        serde_json::json!(["https://shop.example.test"])
    );
    assert!(
        openapi["digest"]
            .as_str()
            .is_some_and(|d| d.starts_with("sha256:"))
    );

    let swagger = lab.ok(&["api", "import", &fixture("swagger.json")])["api"].clone();
    assert_eq!(swagger["format"], "swagger-2");
    assert_eq!(
        swagger["hosts"],
        serde_json::json!(["http://legacy.example.test:8080"])
    );
    let postman = lab.ok(&["api", "import", &fixture("postman.json")])["api"].clone();
    assert_eq!(postman["format"], "postman");
    assert_eq!(postman["operations"], 2);
    // A GraphQL schema names no endpoint: unplaced until --server says.
    let (exit, unplaced) = lab.json(&["api", "import", &fixture("graphql.json"), "--dry-run"]);
    assert_eq!(exit, 0);
    assert_eq!(unplaced["api"]["unplaced"], 2);
    assert!(
        unplaced["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "unplaced"),
        "{unplaced:#}"
    );
    let graphql = lab.ok(&[
        "api",
        "import",
        &fixture("graphql.json"),
        "--server",
        "https://shop.example.test/graphql",
    ])["api"]
        .clone();
    assert_eq!(graphql["format"], "graphql");
    assert_eq!(graphql["placed"], 2);

    assert_eq!(
        lab.rows(
            "SELECT id, source_kind, format, title, operations FROM api_documents ORDER BY id"
        ),
        [
            ["1", "file", "openapi-3", "Shop", "3"],
            ["2", "file", "swagger-2", "Legacy", "2"],
            ["3", "file", "postman", "Shop requests", "2"],
            ["4", "file", "graphql", "-", "2"],
        ]
    );
    let source = &lab.rows("SELECT source, server FROM api_documents WHERE id = 4")[0];
    assert_eq!(
        source,
        &[
            fs::canonicalize(fixture("graphql.json"))
                .expect("canonical")
                .to_string_lossy()
                .into_owned(),
            "https://shop.example.test/graphql".to_owned()
        ]
    );
    assert_eq!(
        lab.rows(
            "SELECT document, method, scheme, host, port, template, pattern, \
             coalesce(graphql, operation_id, summary) FROM api_operations ORDER BY document, op_key"
        ),
        [
            [
                "1",
                "DELETE",
                "https",
                "shop.example.test",
                "443",
                "/api/orders/{orderId}",
                "/api/orders/{*}",
                "deleteOrder"
            ],
            [
                "1",
                "GET",
                "https",
                "shop.example.test",
                "443",
                "/api/orders/{orderId}",
                "/api/orders/{*}",
                "getOrder"
            ],
            [
                "1",
                "POST",
                "https",
                "shop.example.test",
                "443",
                "/api/orders",
                "/api/orders",
                "createOrder"
            ],
            [
                "2",
                "GET",
                "http",
                "legacy.example.test",
                "8080",
                "/v1/users/{id}",
                "/v1/users/{*}",
                "getUser"
            ],
            [
                "2",
                "PUT",
                "http",
                "legacy.example.test",
                "8080",
                "/v1/users/{id}",
                "/v1/users/{*}",
                "-"
            ],
            [
                "3",
                "GET",
                "https",
                "shop.example.test",
                "443",
                "/api/orders",
                "/api/orders",
                "List orders"
            ],
            [
                "3",
                "POST",
                "https",
                "shop.example.test",
                "443",
                "/api/orders/{id}/cancel",
                "/api/orders/{*}/cancel",
                "Cancel order"
            ],
            [
                "4",
                "POST",
                "https",
                "shop.example.test",
                "443",
                "/graphql",
                "/graphql",
                "mutation cancelOrder"
            ],
            [
                "4",
                "POST",
                "https",
                "shop.example.test",
                "443",
                "/graphql",
                "/graphql",
                "query order"
            ],
        ]
    );
    assert_eq!(
        lab.rows(
            "SELECT o.method, o.template, p.location, p.name, p.type, p.required, \
                    coalesce(p.example, '-'), coalesce(p.example_source, '-'), p.masked \
             FROM api_parameters AS p JOIN api_operations AS o ON o.id = p.operation \
             WHERE o.document = 1 ORDER BY o.op_key, p.location, p.name"
        ),
        [
            [
                "DELETE",
                "/api/orders/{orderId}",
                "path",
                "orderId",
                "integer",
                "1",
                "42",
                "example",
                "0"
            ],
            // No schema: the type is not known.
            [
                "GET",
                "/api/orders/{orderId}",
                "header",
                "Authorization",
                "unknown",
                "0",
                "-",
                "-",
                "1"
            ],
            [
                "GET",
                "/api/orders/{orderId}",
                "path",
                "orderId",
                "integer",
                "1",
                "42",
                "example",
                "0"
            ],
            [
                "GET",
                "/api/orders/{orderId}",
                "query",
                "expand",
                "string",
                "0",
                "items",
                "enum",
                "0"
            ],
            [
                "POST",
                "/api/orders",
                "body",
                "quantity",
                "integer",
                "0",
                "1",
                "default",
                "0"
            ],
            [
                "POST",
                "/api/orders",
                "body",
                "sku",
                "string",
                "1",
                "TEA-1",
                "example",
                "0"
            ],
        ]
    );
    // The credential example is nowhere in the project.
    let db = fs::read(lab.root.join(".teapot/project.db")).unwrap_or_default();
    let text = String::from_utf8_lossy(&db);
    assert!(
        !text.contains("c2lnbmF0dXJlLXNpZ25hdHVyZQ"),
        "the token was stored"
    );
}

#[test]
fn a_repeated_import_changes_no_row_and_keeps_its_id() {
    let lab = Lab::new();
    let copy = lab.work().join("openapi.yaml");
    fs::copy(fixture("openapi.yaml"), &copy).expect("copy");
    let first = lab.ok(&["api", "import", copy.to_str().expect("utf-8")]);
    assert_eq!(first["api"]["result"], "imported");
    let before = lab.tables();
    // The same file again, by a relative path (the lab runs in its parent).
    let again = lab.ok(&["api", "import", "openapi.yaml"]);
    assert_eq!(again["api"]["result"], "unchanged");
    assert_eq!(again["api"]["document"], first["api"]["document"]);
    let after = lab.tables();
    assert_eq!(after.len(), before.len());
    // Only the import time of the document row moves.
    let strip = |rows: &[String]| -> Vec<String> {
        rows.iter()
            .filter(|r| !r.starts_with("api_documents"))
            .cloned()
            .collect()
    };
    assert_eq!(strip(&after), strip(&before));

    // A dry run of a changed file says `updated` and writes nothing.
    let text = fs::read_to_string(&copy).expect("read");
    fs::write(
        &copy,
        text.replace("    delete:\n      operationId: deleteOrder\n", ""),
    )
    .expect("write");
    let dry = lab.ok(&["api", "import", "openapi.yaml", "--dry-run"]);
    assert_eq!(dry["api"]["result"], "updated");
    assert_eq!(dry["api"]["dry_run"], true);
    assert_eq!(strip(&lab.tables()), strip(&before));
    // Imported, it keeps the document and the operations still there.
    let updated = lab.ok(&["api", "import", "openapi.yaml"]);
    assert_eq!(updated["api"]["result"], "updated");
    assert_eq!(updated["api"]["document"], first["api"]["document"]);
    assert_eq!(
        lab.rows("SELECT method FROM api_operations ORDER BY id"),
        [["GET"], ["POST"]],
        "the deleted operation is gone and the others kept their IDs"
    );
}

// ---- Refusals -----------------------------------------------------------------------

#[test]
fn hostile_and_broken_files_are_refused_and_write_nothing() {
    let lab = Lab::new();
    let target = lab.work().join("api.yaml");
    fs::copy(fixture("openapi.yaml"), &target).expect("copy");
    let path = target.to_str().expect("utf-8").to_owned();
    lab.ok(&["api", "import", &path]);
    lab.ok(&["api", "import", &fixture("swagger.json")]);
    let before = lab.tables();

    let mut laughs = String::from("openapi: 3.0.0\ninfo: {title: t, version: '1'}\npaths: {}\n");
    laughs.push_str("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n");
    for i in 1..12 {
        let p = i - 1;
        let _ = writeln!(
            laughs,
            "a{i}: &a{i} [*a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}]"
        );
    }
    let mut huge = String::from("{\"openapi\": \"3.0.0\", \"x\": \"");
    huge.push_str(&"a".repeat((16 << 20) + 10));
    huge.push_str("\"}");
    let cases: Vec<(&str, String)> = vec![
        ("api-doc-too-large", huge),
        ("api-doc-too-many-values", laughs),
        (
            "api-doc-too-deep",
            format!("{}{}", "[".repeat(10_000), "]".repeat(10_000)),
        ),
        (
            "api-doc-ref-cycle",
            "openapi: 3.0.0\ninfo: {title: t, version: '1'}\npaths:\n  /a:\n    get:\n      parameters:\n        - $ref: '#/components/parameters/A'\ncomponents:\n  parameters:\n    A: {$ref: '#/components/parameters/B'}\n    B: {$ref: '#/components/parameters/A'}\n".to_owned(),
        ),
        ("api-doc-invalid", "openapi: 3.0.0\npaths: [unclosed\n".to_owned()),
        ("api-doc-invalid", "{\"openapi\": \"3.0.0\", ".to_owned()),
        ("api-doc-unknown-format", "{\"hello\": \"world\"}".to_owned()),
        ("api-doc-unsupported", "openapi: 4.0.0\n".to_owned()),
        ("api-doc-ref-missing", "{\"openapi\": \"3.0.0\", \"paths\": {\"/a\": {\"$ref\": \"#/nowhere\"}}}".to_owned()),
    ];
    for (want, text) in cases {
        // The file imported before, rewritten: its old rows must stay.
        fs::write(&target, &text).expect("write");
        let (exit, error) = lab.json(&["api", "import", &path]);
        assert_eq!(exit, 1, "{want}: {error:#}");
        assert_eq!(reason(&error), want, "{error:#}");
        assert!(
            error["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("nothing was written")),
            "{error:#}"
        );
        assert_eq!(lab.tables(), before, "{want} changed the tables");
    }
    // Not a regular file, a missing file, a bad --server.
    let (exit, error) = lab.json(&["api", "import", lab.work().to_str().expect("utf-8")]);
    assert_eq!((exit, reason(&error)), (1, "cannot-read-file"), "{error:#}");
    let (exit, error) = lab.json(&["api", "import", "./nope.yaml"]);
    assert_eq!((exit, reason(&error)), (1, "cannot-read-file"), "{error:#}");
    assert!(
        error["error"]["fix"]
            .as_str()
            .is_some_and(|f| f.starts_with("teapot api import ./openapi.yaml --dry-run")),
        "{error:#}"
    );
    let (exit, error) = lab.json(&[
        "api",
        "import",
        &fixture("openapi.yaml"),
        "--server",
        "https://user:hunter2@api.example.test/",
    ]);
    assert_eq!((exit, reason(&error)), (1, "invalid-server"), "{error:#}");
    assert!(!error.to_string().contains("hunter2"), "{error:#}");
    assert_eq!(lab.tables(), before);
}

// ---- References -----------------------------------------------------------------------

#[test]
fn references_to_other_files_and_urls_are_never_opened() {
    let lab = Lab::new();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().expect("addr").port();

    // A FIFO: opening it to read would release the writer below.
    let fifo = lab.work().join("pipe.yaml");
    let made = Command::new("mkfifo").arg(&fifo).status().expect("mkfifo");
    assert!(made.success());
    let (opened, released) = mpsc::channel();
    let writer_path = fifo.clone();
    let writer = std::thread::spawn(move || {
        let file = fs::OpenOptions::new().write(true).open(&writer_path);
        let _ = opened.send(());
        drop(file);
    });
    // A regular file that would add an operation if it were read.
    let other = lab.work().join("other.yaml");
    fs::write(
        &other,
        "openapi: 3.0.0\ninfo: {title: t, version: '1'}\npaths:\n  /leak: {get: {}}\n",
    )
    .expect("write");

    let doc = format!(
        "openapi: 3.0.0
info: {{title: refs, version: '1'}}
servers: [{{url: 'https://api.example.test'}}]
paths:
  /a:
    get:
      parameters:
        - $ref: 'http://127.0.0.1:{port}/params.yaml#/P'
        - name: q
          in: query
          schema: {{$ref: '{fifo}#/S'}}
      requestBody:
        content:
          application/json:
            schema: {{$ref: '{other}#/paths'}}
  /b:
    $ref: '{other}#/paths/~1leak'
  /c:
    $ref: 'http://127.0.0.1:{port}/paths.yaml#/c'
",
        fifo = fifo.display(),
        other = other.display(),
    );
    let file = lab.work().join("refs.yaml");
    fs::write(&file, doc).expect("write");
    let result = lab.ok(&["api", "import", file.to_str().expect("utf-8")]);
    assert_eq!(result["api"]["external_refs"], 5, "{result:#}");
    assert_eq!(result["api"]["operations"], 1, "{result:#}");
    assert!(
        result["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "external-refs"),
        "{result:#}"
    );
    assert_eq!(
        lab.rows("SELECT template FROM api_operations"),
        [["/a"]],
        "nothing from the other file"
    );
    match listener.accept() {
        Err(e) if e.kind() == ErrorKind::WouldBlock => {}
        other => panic!("a connection reached the listener: {other:?}"),
    }
    assert!(
        released.recv_timeout(Duration::from_millis(500)).is_err(),
        "the FIFO was opened"
    );
    // Release the writer: open the FIFO for reading without blocking.
    let reader = fs::OpenOptions::new()
        .read(true)
        .custom_flags(0o4000) // O_NONBLOCK
        .open(&fifo)
        .expect("open the FIFO");
    writer.join().expect("writer");
    drop(reader);
}

#[test]
fn a_fifo_given_to_import_is_refused_without_waiting() {
    let lab = Lab::new();
    let before = lab.tables();
    let fifo = lab.work().join("api.yaml");
    let made = Command::new("mkfifo").arg(&fifo).status().expect("mkfifo");
    assert!(made.success());
    let link = lab.work().join("link.yaml");
    std::os::unix::fs::symlink(&fifo, &link).expect("symlink");
    // A watchdog: if an import waits on the FIFO for a writer, this one
    // releases it after 10 s, and says so.
    let (stop, stopped) = mpsc::channel::<()>();
    let watched = fifo.clone();
    let watchdog = std::thread::spawn(move || {
        if stopped.recv_timeout(Duration::from_secs(10)).is_ok() {
            return false;
        }
        // Opens only when a reader is waiting (ENXIO otherwise).
        fs::OpenOptions::new()
            .write(true)
            .custom_flags(0o4000) // O_NONBLOCK
            .open(&watched)
            .is_ok()
    });
    for path in [&fifo, &link] {
        let (exit, error) = lab.json(&["api", "import", path.to_str().expect("utf-8")]);
        assert_eq!((exit, reason(&error)), (1, "cannot-read-file"), "{error:#}");
        assert!(
            error["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("not a regular file")),
            "{error:#}"
        );
    }
    let _ = stop.send(());
    assert!(
        !watchdog.join().expect("watchdog"),
        "an import waited on the FIFO"
    );
    assert_eq!(lab.tables(), before);
}

// ---- The site map ------------------------------------------------------------------

fn unseen_rows(shown: &Value) -> Vec<(String, String, String)> {
    shown["sitemap"]["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .filter(|r| r["kind"] == "unseen")
        .map(|r| {
            (
                r["host"].as_str().unwrap_or("").to_owned(),
                r["method"].as_str().unwrap_or("").to_owned(),
                r["path"].as_str().unwrap_or("").to_owned(),
            )
        })
        .collect()
}

#[test]
fn operations_nobody_reached_are_unseen_in_the_site_map() {
    let lab = Lab::new();
    lab.node("https", "shop.example.test", 443, "GET", "/api/orders/{id}");
    lab.node("https", "shop.example.test", 443, "GET", "/api/other");
    let imported = lab.ok(&["api", "import", &fixture("openapi.yaml")]);
    assert_eq!(
        imported["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .find(|a| a["type"] == "next")
            .and_then(|a| a["command"].as_str())
            .and_then(|c| c.split(" --project ").next()),
        Some("teapot sitemap show shop.example.test")
    );
    lab.ok(&["api", "import", &fixture("swagger.json")]);

    // The `Next:` line, as printed.
    let shown = lab.ok(&["sitemap", "show", "shop.example.test"]);
    assert_eq!(
        unseen_rows(&shown),
        [
            (
                "https://shop.example.test".to_owned(),
                "POST".to_owned(),
                "/api/orders".to_owned()
            ),
            (
                "https://shop.example.test".to_owned(),
                "DELETE".to_owned(),
                "/api/orders/{orderId}".to_owned()
            ),
        ],
        "GET /api/orders/{{orderId}} has a node: {shown:#}"
    );
    assert_eq!(shown["sitemap"]["unseen"], 2);
    assert_eq!(shown["sitemap"]["nodes"], 2, "unseen rows are not nodes");
    let row = shown["sitemap"]["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|r| r["kind"] == "unseen")
        .expect("an unseen row");
    assert_eq!(row["api_document"], 1);
    assert_eq!(row["depth"], 1);
    assert!(
        shown["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "unseen"),
        "{shown:#}"
    );

    // Every host: the description-only host comes after the map's hosts.
    let all = lab.ok(&["sitemap", "show"]);
    let rows = all["sitemap"]["rows"].as_array().expect("rows");
    let hosts: Vec<(&str, &str)> = rows
        .iter()
        .filter(|r| r["kind"] == "host")
        .map(|r| {
            (
                r["host"].as_str().unwrap_or(""),
                r["scope"].as_str().unwrap_or(""),
            )
        })
        .collect();
    assert_eq!(
        hosts,
        [
            // The test's nodes were never judged.
            ("https://shop.example.test", "unknown"),
            ("http://legacy.example.test:8080", "unknown")
        ],
        "{all:#}"
    );
    assert_eq!(all["sitemap"]["unseen"], 4);

    // Text marks them.
    let out = lab.run(&["sitemap", "show"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("  /api/orders/{orderId} (unseen)"), "{text}");
    assert!(text.contains("  /v1/users/{id} (unseen)"), "{text}");

    // --path keeps those below it; --filter has none (no flow matches an
    // operation nobody reached); --limit counts the rest.
    let under = lab.ok(&["sitemap", "show", "--path", "/v1/users"]);
    assert_eq!(unseen_rows(&under).len(), 2, "{under:#}");
    let filtered = lab.ok(&["sitemap", "show", "--filter", "method:GET"]);
    assert!(unseen_rows(&filtered).is_empty(), "{filtered:#}");
    let short = lab.ok(&["sitemap", "show", "--limit", "4"]);
    assert_eq!(short["sitemap"]["rows"].as_array().expect("rows").len(), 4);
    assert!(
        short["sitemap"]["unseen_more"]
            .as_u64()
            .is_some_and(|n| n > 0),
        "{short:#}"
    );

    // A node for the operation makes it seen.
    lab.node("http", "legacy.example.test", 8080, "PUT", "/v1/users/{id}");
    let after = lab.ok(&["sitemap", "show", "legacy.example.test"]);
    assert_eq!(
        unseen_rows(&after),
        [(
            "http://legacy.example.test:8080".to_owned(),
            "GET".to_owned(),
            "/v1/users/{id}".to_owned()
        )]
    );
}

// ---- The engine -------------------------------------------------------------------------

#[test]
fn the_engine_stores_through_its_writer() {
    let lab = Lab::new();
    let (exit, started) = lab.json(&["proxy", "start", "--detach", "--listen", "127.0.0.1:0"]);
    assert_eq!(exit, 0, "{started:#}");
    let stop = || {
        let _ = lab.run(&["proxy", "stop", "--timeout", "10"]);
    };
    let copy = lab.work().join("openapi.yaml");
    fs::copy(fixture("openapi.yaml"), &copy).expect("copy");
    // The CLI makes a relative path absolute before the engine sees it.
    let (exit_import, imported) = lab.json(&["api", "import", "openapi.yaml"]);
    let (exit_again, again) = lab.json(&["api", "import", copy.to_str().expect("utf-8")]);
    let (exit_dry, dry) = lab.json(&["api", "import", &fixture("postman.json"), "--dry-run"]);
    let (exit_bad, bad) = lab.json(&[
        "api",
        "import",
        &fixture("graphql.json"),
        "--server",
        "ftp://x",
    ]);
    stop();
    assert_eq!(exit_import, 0, "{imported:#}");
    assert_eq!(imported["api"]["result"], "imported");
    assert_eq!(exit_again, 0, "{again:#}");
    assert_eq!(again["api"]["result"], "unchanged");
    assert_eq!(again["api"]["document"], imported["api"]["document"]);
    assert_eq!(exit_dry, 0, "{dry:#}");
    assert_eq!(dry["api"]["result"], "imported");
    assert_eq!(exit_bad, 1, "{bad:#}");
    assert_eq!(reason(&bad), "invalid-server");
    assert_eq!(
        lab.rows("SELECT count(*) FROM api_documents"),
        [["1"]],
        "the dry run and the refusal wrote nothing"
    );
    assert_eq!(lab.rows("SELECT count(*) FROM api_operations"), [["3"]]);
}

#[test]
fn the_help_says_what_is_read_and_what_never_is() {
    let lab = Lab::new();
    let out = lab.run(&["api", "import", "--help"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for needle in [
        "OpenAPI 3.0 and 3.1 and Swagger 2.0",
        "Postman collections v2.0 and v2.1",
        "GraphQL introspection result",
        "never opened or fetched",
        "16 MiB",
        "writes nothing",
        "`unseen`",
        "--server",
    ] {
        assert!(text.contains(needle), "help lacks {needle:?}: {text}");
    }
}
