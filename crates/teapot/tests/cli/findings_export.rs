//! CLI tests of `findings export` (SARIF checked against the vendored
//! schema, test-only), and its `SURFACE` (`crate::m5_surface`). Owner:
//! bn-2zjr (M5, notes/m5-layout.md).
//!
//! The binary with no engine, over a project in a temporary directory in a
//! private HOME and XDG directories. The flows go in through the store
//! writer and the findings through `teapot_store::findings::record`, as the
//! engine's recorder does. Nothing here touches a teapot process that the
//! test did not start (none is started).
//!
//! The SARIF 2.1.0 JSON schema is `sarif-schema-2.1.0.json` beside this
//! file, vendored for this test only (see `sarif-schema-2.1.0.NOTICE`); it is
//! draft-04, which no validator crate of the workspace reads, so a small
//! checker for the keywords it uses is at the end of this file.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_core::findings::{
    Confidence, Endpoint, Evidence, EvidenceRole, Finding, FindingSource, PointRef, Severity,
};
use teapot_core::flow::{
    Annotations, Body, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
    Origin, Provenance, Request, RequestLine, Response, Scheme, StatusLine, Timing, WireBytes,
};
use teapot_store::annotate::Connection;
use teapot_store::blob::BlobConfig;
use teapot_store::findings::{self, Report};
use teapot_store::project::ProjectDir;
use teapot_store::queue::Sender;
use teapot_store::record::{BodyEnd, FlowEnd, FlowStart, MessageHead, MessageKind, Record};
use teapot_store::writer::{Writer, WriterConfig};
use time::OffsetDateTime;
use time::macros::datetime;

use crate::exit_codes::{code, stderr, stdout};
use crate::m5_surface::{Case, Surface};

/// The surface of `findings export` (`m5_surface.rs`).
pub const SURFACE: Surface = Surface {
    bone: "bn-2zjr",
    commands: &["findings.export"],
    shows_captured: &["findings.export"],
    escape_tested_in: &[(
        "findings.export",
        "findings_export.rs: hostile_bytes_in_evidence_never_reach_the_output_raw; hostile_titles_cannot_break_out_of_the_markdown",
    )],
    real_output,
    printed_as_is: &[
        ("teapot findings export --min-severity medium", 0),
        // The fix of an export that could not read the store.
        ("teapot projects verify", 0),
        // The path does not exist: the write fails (exit 2), which is the
        // point of a fix line that tells an engine's caller to give a path.
        (
            "teapot findings export --output /absolute/path/findings.json",
            2,
        ),
    ],
    ..Surface::EMPTY
};

fn real_output(case: &mut Case<'_>) {
    case(&["findings", "export"], &[0]);
    case(&["findings", "export", "--as", "sarif"], &[0]);
    case(
        &[
            "findings",
            "export",
            "--as",
            "markdown",
            "--severity",
            "high,critical",
        ],
        &[0],
    );
    case(&["findings", "export", "--severity", "urgent"], &[1]);
}

// ---------------------------------------------------------------------------
// The world: a project with flows and findings.

const T0: OffsetDateTime = datetime!(2026-11-22 10:00:00 UTC);

fn at(minute: i64) -> OffsetDateTime {
    T0 + time::Duration::minutes(minute)
}

const SHAPE_A: &str = "s1-0123456789abcdef0123456789abcdef";
const SHAPE_B: &str = "s1-ffffffffffffffffffffffffffffffff";
const SHAPE_C: &str = "s1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// Values that must never appear in a redacted export, one per place a
/// credential travels.
const MARKERS: &[&str] = &[
    "MARKERAUTH7q1",
    "MARKERCOOKIE7q2",
    "MARKERURL7q3",
    "MARKERREQBODY7q4",
    "MARKERSETCOOKIE7q5",
    "MARKERRESPBODY7q6",
    "MARKERDESC7q7",
];

struct World {
    tmp: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["run", "work"] {
            fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let world = Self { tmp };
        let out = world.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        world
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn project(&self) -> PathBuf {
        self.root().join("p")
    }

    fn work(&self) -> PathBuf {
        self.root().join("work")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
        cmd.args(args)
            .arg("--project")
            .arg(self.project())
            .env("HOME", self.root())
            .env("PATH", self.root().join("bin"))
            .env("XDG_RUNTIME_DIR", self.root().join("run"))
            .env("XDG_DATA_HOME", self.root().join("data"))
            .env("XDG_STATE_HOME", self.root().join("state"))
            .env("XDG_CONFIG_HOME", self.root().join("config"))
            .env_remove("XDG_CACHE_HOME")
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("NO_COLOR")
            .env("TERM", "xterm")
            .current_dir(self.work())
            .stdin(Stdio::null());
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("teapot runs")
    }

    /// The export document, text mode (standard output is a pipe, so the
    /// document is printed alone), exit 0.
    fn export(&self, args: &[&str]) -> String {
        let mut all = vec!["findings", "export"];
        all.extend_from_slice(args);
        // Like `findings list`, an export is of open findings unless told
        // otherwise: the helpers say `--state all` unless a test names one.
        if !args.contains(&"--state") {
            all.extend(["--state", "all"]);
        }
        let out = self.run(&all);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        stdout(&out)
    }

    fn export_json(&self, args: &[&str]) -> Value {
        let text = self.export(args);
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}: {text}"))
    }

    /// The `--json` envelope of an export.
    fn envelope(&self, args: &[&str]) -> (i32, Value, String) {
        let mut all = vec!["findings", "export"];
        all.extend_from_slice(args);
        if !args.contains(&"--state") {
            all.extend(["--state", "all"]);
        }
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
        let value = serde_json::from_str(last).unwrap_or_else(|e| panic!("{e}: {text}"));
        (code(&out), value, stderr(&out))
    }

    /// Writes flows, then findings, into the project (no engine runs).
    fn fill(&self, flows: &[Flow], findings: impl FnOnce(&mut Connection)) {
        let dir = ProjectDir::new(self.project());
        let acquired = dir.acquire("test").expect("project");
        if !flows.is_empty() {
            let writer = Writer::start(
                &dir,
                &acquired.lock,
                WriterConfig {
                    batch_window: Duration::from_millis(5),
                    ..WriterConfig::default()
                },
                BlobConfig::default(),
            )
            .expect("writer");
            let tx = writer.sender();
            for f in flows {
                put(&tx, f);
            }
            drop(tx);
            // A hang guard, not a performance bound.
            let deadline = Instant::now() + Duration::from_secs(60);
            while writer.stats().queued_records != 0 || writer.stats().oldest_uncommitted.is_some()
            {
                assert!(Instant::now() < deadline, "the writer did not commit");
                std::thread::sleep(Duration::from_millis(2));
            }
            writer.shutdown().expect("shutdown");
        }
        let mut conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
        findings(&mut conn);
    }
}

/// A flow as the proxy records it.
struct Spec<'a> {
    method: &'a str,
    target: &'a [u8],
    request_headers: Vec<(&'a str, &'a [u8])>,
    request_body: Option<&'a [u8]>,
    status: u16,
    response_headers: Vec<(&'a str, &'a [u8])>,
    response_body: Option<&'a [u8]>,
}

fn flow(s: &Spec<'_>) -> Flow {
    let raw = |pairs: &[(&str, &[u8])]| {
        let mut h = Headers::default();
        for (n, v) in pairs {
            h.push(n.as_bytes().to_vec(), v.to_vec());
        }
        h
    };
    let mut done = Timing::starting(T0);
    done.body_done = Some(T0 + time::Duration::milliseconds(83));
    Flow {
        http_version: None,
        h2_stream: None,
        id: FlowId(0),
        state: FlowState::Complete,
        origin: Origin::Proxy,
        parent: None,
        provenance: Provenance::Originated,
        destination: Some(Destination {
            scheme: Scheme::Https,
            host: "shop.example.test".to_owned(),
            port: 443,
        }),
        connection: ConnectionFacts::default(),
        request: Request {
            line: Some(RequestLine {
                method: WireBytes(s.method.as_bytes().to_vec()),
                target: WireBytes(s.target.to_vec()),
                version: HttpVersion::Http11,
            }),
            headers: raw(&s.request_headers),
            body: s.request_body.map(|b| Body::complete_bytes(b.to_vec())),
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: Vec::new(),
            timing: Timing::starting(T0),
        },
        request_sent: None,
        response: Some(Response {
            line: Some(StatusLine {
                version: HttpVersion::Http11,
                status: s.status,
                reason: WireBytes(b"OK".to_vec()),
            }),
            headers: raw(&s.response_headers),
            body: s.response_body.map(|b| Body::complete_bytes(b.to_vec())),
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: Vec::new(),
            timing: done,
        }),
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations::default(),
    }
}

fn put(tx: &Sender, flow: &Flow) {
    let send = |r: Record| tx.send_blocking(r).expect("send");
    let id = tx
        .start_flow_blocking(FlowStart::from_flow(flow))
        .expect("start");
    send(Record::Head(Box::new(MessageHead::from_request(
        id,
        MessageKind::Request,
        &flow.request,
    ))));
    if let Some(body) = &flow.request.body {
        send(Record::Body(Box::new(
            BodyEnd::from_body(
                id,
                MessageKind::Request,
                body,
                flow.request.timing.body_done,
                None,
            )
            .expect("body"),
        )));
    }
    if let Some(res) = &flow.response {
        send(Record::Head(Box::new(MessageHead::from_response(
            id,
            MessageKind::Response,
            res,
        ))));
        if let Some(body) = &res.body {
            send(Record::Body(Box::new(
                BodyEnd::from_body(id, MessageKind::Response, body, res.timing.body_done, None)
                    .expect("body"),
            )));
        }
    }
    send(Record::FlowEnd(FlowEnd {
        flow: id,
        state: flow.state,
        ended_at: T0 + time::Duration::seconds(1),
        error: None,
        tunnel: None,
    }));
}

/// Three flows: 1 carries a marker credential in a header, a cookie and the
/// URL, and in the response a cookie and a body; 2 a marker in the request
/// body; 3 is clean.
fn flows() -> Vec<Flow> {
    let one = flow(&Spec {
        method: "GET",
        target: b"/p?q=1&token=MARKERURL7q3",
        request_headers: vec![
            ("host", b"shop.example.test"),
            ("authorization", b"Bearer MARKERAUTH7q1"),
            ("cookie", b"sid=MARKERCOOKIE7q2; theme=dark"),
        ],
        request_body: None,
        status: 200,
        response_headers: vec![
            ("content-type", b"application/json"),
            ("set-cookie", b"sid=MARKERSETCOOKIE7q5; Path=/; HttpOnly"),
        ],
        response_body: Some(br#"{"access_token":"MARKERRESPBODY7q6","name":"visible"}"#),
    });
    let two = flow(&Spec {
        method: "POST",
        target: b"/login",
        request_headers: vec![
            ("host", b"shop.example.test"),
            ("content-type", b"application/json"),
        ],
        request_body: Some(br#"{"user":"bob","password":"MARKERREQBODY7q4"}"#),
        status: 200,
        response_headers: vec![("content-type", b"text/plain")],
        response_body: Some(b"ok"),
    });
    let three = flow(&Spec {
        method: "GET",
        target: b"/p?q=2",
        request_headers: vec![("host", b"shop.example.test")],
        request_body: None,
        status: 200,
        response_headers: vec![("content-type", b"text/plain")],
        response_body: Some(b"fine"),
    });
    vec![one, two, three]
}

fn endpoint(shape: &str, host: &str, method: &str, template: &str) -> Endpoint {
    Endpoint {
        shape_key: shape.to_owned(),
        scheme: "https".to_owned(),
        host: host.to_owned(),
        port: 443,
        method: method.to_owned(),
        template: template.to_owned(),
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "a fixture builder, read at its calls"
)]
fn finding(
    check: &str,
    severity: Severity,
    title: &str,
    description: &str,
    endpoint: Endpoint,
    point: Option<&str>,
    evidence: &[(u64, EvidenceRole)],
) -> Finding {
    Finding {
        check_id: check.to_owned(),
        severity,
        confidence: Confidence::Firm,
        source: FindingSource::Active,
        endpoint,
        point: point.map(|p| PointRef {
            id: p.to_owned(),
            point: json!({ "location": "query", "name": p.trim_start_matches("query:") }),
        }),
        title: title.to_owned(),
        description: description.to_owned(),
        remediation: "Escape the value before it is written into the page.".to_owned(),
        detail: json!({ "marker": "tp1" }),
        group_key: None,
        session: None,
        evidence: evidence
            .iter()
            .map(|(flow, role)| Evidence {
                flow: Some(FlowId(*flow)),
                role: *role,
                note: json!({ "shows": "the payload came back" }),
            })
            .collect(),
    }
}

fn record(conn: &mut Connection, f: &Finding, job: Option<u64>, minute: i64) -> i64 {
    findings::record(
        conn,
        &Report {
            finding: f,
            job,
            at: at(minute),
        },
        &[],
    )
    .expect("record")
    .id
}

fn job(conn: &Connection, id: u64) {
    teapot_store::jobs::insert(
        conn,
        &teapot_store::jobs::NewJob {
            id,
            kind: "scan".to_owned(),
            instance: "engine-1".to_owned(),
            started_at: datetime!(2026-11-22 09:00:00 UTC),
            session: None,
            scope: json!([]),
            settings: json!({}),
            pass: None,
            max_requests: None,
            max_time: None,
            reference: None,
            run: None,
            accounting: None,
            pass_path: None,
        },
    )
    .expect("job");
}

/// The fixture: four findings (ids 1 to 4) over the three flows; finding 3 is
/// dismissed, finding 1 and 2 were found by job 1.
fn fixture() -> World {
    let world = World::new();
    world.fill(&flows(), |conn| {
        job(conn, 1);
        let reflected_q = finding(
            "xss.reflected",
            Severity::High,
            "Reflected input in q",
            "The q parameter is reflected unescaped. A leaked value password=MARKERDESC7q7 was seen.",
            endpoint(SHAPE_A, "shop.example.test", "GET", "/p"),
            Some("query:q"),
            &[(1, EvidenceRole::Evidence), (3, EvidenceRole::Baseline)],
        );
        let idor = finding(
            "authz.idor",
            Severity::Critical,
            "Another user's order is readable",
            "Changing the order id returns someone else's order.",
            endpoint(SHAPE_B, "shop.example.test", "POST", "/login"),
            None,
            &[(2, EvidenceRole::Evidence)],
        );
        let csp = finding(
            "headers.csp",
            Severity::Low,
            "No Content-Security-Policy",
            "The page sets no CSP.",
            endpoint(SHAPE_C, "static.example.test", "GET", "/"),
            None,
            &[],
        );
        let reflected_name = finding(
            "xss.reflected",
            Severity::High,
            "Reflected input in name",
            "The name parameter is reflected unescaped.",
            endpoint(SHAPE_C, "shop.example.test", "GET", "/hello"),
            Some("query:name"),
            &[(1, EvidenceRole::Evidence)],
        );
        record(conn, &reflected_q, Some(1), 1);
        record(conn, &idor, Some(1), 2);
        let c_id = record(conn, &csp, None, 3);
        record(conn, &reflected_name, None, 4);
        findings::dismiss(conn, c_id, "accepted by the owner", at(30)).expect("dismiss");
    });
    world
}

fn ids(doc: &Value) -> Vec<u64> {
    doc["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .map(|f| f["id"].as_u64().expect("id"))
        .collect()
}

// ---------------------------------------------------------------------------
// Golden outputs.

#[test]
fn json_golden_and_independent_reader() {
    let w = fixture();
    let text = w.export(&[]);
    insta::assert_snapshot!("json", text);
    // An independent reader: serde_json parses it and finds the fields the
    // document promises.
    let doc: Value = serde_json::from_str(&text).expect("JSON");
    assert_eq!(doc["format"], "teapot.findings-export");
    assert_eq!(doc["version"], 1);
    assert_eq!(doc["redacted"], true);
    assert_eq!(doc["bodies"], false);
    assert_eq!(doc["matched"], 4);
    assert_eq!(ids(&doc), [1, 2, 3, 4], "by finding id");
    assert_eq!(doc["approval"]["state"], "unbound");
    assert!(doc["approval"]["pass"].is_null());
    assert!(doc["approval"].get("operator").is_none());
    let first = &doc["findings"][0];
    assert_eq!(first["check"], "xss.reflected");
    assert_eq!(first["severity"], "high");
    assert!(
        first["fingerprint"]
            .as_str()
            .expect("fp")
            .starts_with("f1-")
    );
    assert_eq!(first["evidence_total"], 2);
    assert_eq!(first["evidence"][0]["request"]["method"], "GET");
    assert_eq!(
        first["evidence"][0]["request"]["url"],
        "https://shop.example.test/p?q=1&token=[REDACTED]"
    );
    assert_eq!(first["evidence"][0]["response"]["status"], 200);
    assert!(
        first["evidence"][0]["request"].get("body").is_none(),
        "no bodies without --bodies"
    );
    assert_eq!(doc["findings"][2]["state"], "dismissed");
    assert_eq!(
        doc["findings"][2]["dismissed_reason"],
        "accepted by the owner"
    );
}

#[test]
fn json_export_is_deterministic() {
    let w = fixture();
    assert_eq!(w.export(&[]), w.export(&[]));
    assert_eq!(w.export(&["--as", "sarif"]), w.export(&["--as", "sarif"]));
    assert_eq!(
        w.export(&["--as", "markdown"]),
        w.export(&["--as", "markdown"])
    );
}

#[test]
fn sarif_golden_validates_against_the_2_1_0_schema_and_has_the_required_fields() {
    let w = fixture();
    let text = w.export(&["--as", "sarif"]);
    insta::assert_snapshot!("sarif", text);
    let doc: Value = serde_json::from_str(&text).expect("JSON");
    let schema: Value =
        serde_json::from_str(include_str!("sarif-schema-2.1.0.json")).expect("schema");
    let errors = check_draft4(&schema, &doc);
    assert!(errors.is_empty(), "{errors:#?}");

    // The fields SARIF 2.1.0 requires, by the specification's names
    // (3.13 sarifLog, 3.14 run, 3.18 toolComponent, 3.27 result): checked by
    // hand as well, so a schema file that is wrong does not pass them.
    assert_eq!(doc["version"], "2.1.0");
    let runs = doc["runs"].as_array().expect("runs");
    assert_eq!(runs.len(), 1);
    let run = &runs[0];
    assert_eq!(run["tool"]["driver"]["name"], "teapot");
    let rules = run["tool"]["driver"]["rules"].as_array().expect("rules");
    let rule_ids: Vec<&str> = rules
        .iter()
        .map(|r| r["id"].as_str().expect("id"))
        .collect();
    assert_eq!(
        rule_ids,
        ["authz.idor", "headers.csp", "xss.reflected"],
        "one rule per check id"
    );
    let results = run["results"].as_array().expect("results");
    assert_eq!(results.len(), 4);
    let json_doc = w.export_json(&[]);
    for (result, finding) in results
        .iter()
        .zip(json_doc["findings"].as_array().expect("f"))
    {
        let rule = result["ruleId"].as_str().expect("ruleId");
        assert_eq!(rule, finding["check"].as_str().expect("check"));
        let index =
            usize::try_from(result["ruleIndex"].as_u64().expect("ruleIndex")).expect("index");
        assert_eq!(rules[index]["id"], rule, "ruleIndex names the rule");
        assert!(
            result["message"]["text"]
                .as_str()
                .is_some_and(|t| !t.is_empty())
        );
        assert!(["error", "warning", "note"].contains(&result["level"].as_str().expect("level")));
        // The fingerprint is the finding's own.
        assert_eq!(
            result["partialFingerprints"]["teapot.fingerprint/v1"],
            finding["fingerprint"]
        );
        assert!(
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .is_some()
        );
    }
    assert_eq!(results[0]["level"], "error", "high");
    assert_eq!(results[1]["level"], "error", "critical");
    assert_eq!(results[2]["level"], "note", "low");
    assert_eq!(results[2]["suppressions"][0]["kind"], "external");
    assert_eq!(
        results[2]["suppressions"][0]["justification"],
        "accepted by the owner"
    );
    assert_eq!(run["properties"]["teapot"]["version"], 1);
    assert_eq!(run["properties"]["teapot"]["approval"]["state"], "unbound");
}

#[test]
fn sarif_checker_rejects_a_document_without_the_required_fields() {
    // The checker is not vacuous: a result without `message`, a run without
    // `tool`, a bad version and an extra top-level member all fail.
    let schema: Value =
        serde_json::from_str(include_str!("sarif-schema-2.1.0.json")).expect("schema");
    let good = json!({"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"results":[{"message":{"text":"m"}}]}]});
    assert_eq!(check_draft4(&schema, &good), Vec::<String>::new());
    for bad in [
        json!({"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"results":[{"ruleId":"x"}]}]}),
        json!({"version":"2.1.0","runs":[{"results":[]}]}),
        json!({"version":"2.0.0","runs":[]}),
        json!({"version":"2.1.0","runs":[],"extra":1}),
        json!({"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"results":[{"message":{"text":"m"},"level":"fatal"}]}]}),
    ] {
        assert!(!check_draft4(&schema, &bad).is_empty(), "{bad}");
    }
}

#[test]
fn markdown_golden() {
    let w = fixture();
    let text = w.export(&["--as", "markdown"]);
    insta::assert_snapshot!("markdown", text);
    // Grouped by severity, worst first, each finding once, by id inside.
    let headings: Vec<&str> = text.lines().filter(|l| l.starts_with("## ")).collect();
    assert_eq!(
        headings,
        [
            "## Approval",
            "## Summary",
            "## Critical (1)",
            "## High (2)",
            "## Low (1)"
        ]
    );
    let findings: Vec<&str> = text.lines().filter(|l| l.starts_with("### ")).collect();
    assert_eq!(findings.len(), 4);
    assert!(findings[0].starts_with("### 2. "));
    assert!(findings[1].starts_with("### 1. "));
    assert!(findings[2].starts_with("### 4. "));
    assert!(findings[3].starts_with("### 3. "));
}

// ---------------------------------------------------------------------------
// Redaction.

/// bn-13yf round 13: a `token="..."` whose value holds an escaped quote, and
/// a plain `password=`, in every text field of a finding (title,
/// description, remediation, detail, point, group key, session, note,
/// dismissal reason, an evidence note), and a JSON key spelled with an
/// escape (`{"pass\u0077ord": ..}`, bn-13yf round 14) and keys wrapped as
/// Markdown wraps them (`` `password`=v ``, `**Authorization**: Digest v`,
/// round 15), and of its evidence flow (a request
/// header, both bodies, the flow's error): every format of the redacted
/// export, with and without bodies, holds neither, so a new field or a new
/// format cannot skip redaction silently. Unredacted, both are there
/// (TESTMARKER-13yf-export-every-field).
#[test]
fn a_quoted_token_with_an_escaped_quote_is_withheld_in_every_format() {
    const SECRET: &str = "SECRET13yf";
    // A plain one too: SARIF's rule list quoted the title unredacted before
    // round 13.
    const PLAIN: &str = "PLAINPW13yf";
    // bn-13yf round 14: a JSON key spelled with an escape (`\u0077` for
    // `w`, built here so no tool decodes it first), and plain.
    const OPAQUE: &str = "OPAQUE13YF";
    // bn-13yf round 15: keys wrapped as Markdown and prose wrap them, last
    // (an authorization value runs to the end of its line).
    const WRAPPED: &str = "WRAPPED13yf";
    // bn-13yf round 16 (th-1b61vc): fields read by their header kind, each
    // on its own line: every cookie of a `Cookie` field, every parameter of
    // a lookalike `Authorization` (a Cyrillic `о`), a `Set-Cookie` value.
    const FIELDS: [&str; 6] = [
        "FLDCA13yf",
        "FLDCB13yf",
        "FLDRL13yf",
        "FLDNC13yf",
        "FLDRS13yf",
        "FLDSC13yf",
    ];
    let key = format!("pass{}u0077ord", '\\');
    let look = "Authorizati\u{43e}n";
    let text = format!(
        r#"saw token="pre\"{SECRET}" in it, password={PLAIN}, {{"{key}":"{OPAQUE}"}} {{"password":"{OPAQUE}"}} `password`={WRAPPED} and Cookie: first=FLDCA13yf; second=FLDCB13yf
{look}: Digest realm=FLDRL13yf, nonce=FLDNC13yf, response=FLDRS13yf
Set-Cookie: sid=FLDSC13yf; Path=/; HttpOnly
**Authorization**: Digest {WRAPPED}"#
    );
    let mut evidence = flow(&Spec {
        method: "POST",
        target: b"/p",
        request_headers: vec![
            ("host", b"shop.example.test"),
            ("content-type", b"text/plain"),
            ("x-debug", text.as_bytes()),
        ],
        request_body: Some(text.as_bytes()),
        status: 200,
        response_headers: vec![("content-type", b"text/plain")],
        response_body: Some(text.as_bytes()),
    });
    evidence.error = Some(text.clone());
    let w = World::new();
    w.fill(&[evidence], |conn| {
        job(conn, 1);
        let mut f = finding(
            "xss.reflected",
            Severity::High,
            &text,
            &format!("The page echoed {text}."),
            endpoint(SHAPE_A, "shop.example.test", "GET", "/p"),
            Some("query:q"),
            &[(1, EvidenceRole::Evidence)],
        );
        f.remediation = format!("Stop echoing {text}.");
        f.detail = json!({ "seen": text, "nested": [{ "said": text }] });
        f.group_key = Some(text.clone());
        // A session is at most 128 bytes.
        f.session = Some(format!(
            r#"token="pre\"{SECRET}" password={PLAIN} `password`={WRAPPED}"#
        ));
        if let Some(point) = &mut f.point {
            point.point = json!({ "location": "query", "name": "q", "value": text });
        }
        for e in &mut f.evidence {
            e.note = json!({ "shows": text });
        }
        let id = record(conn, &f, Some(1), 1);
        findings::set_note(conn, id, Some(&text)).expect("note");
        findings::dismiss(conn, id, &text, at(2)).expect("dismiss");
    });
    let mut held = Vec::new();
    for format in ["json", "sarif", "markdown"] {
        for bodies in [false, true] {
            let mut args = vec!["--as", format];
            if bodies {
                args.push("--bodies");
            }
            let out = w.export(&args);
            assert!(
                out.contains("saw token="),
                "{format}: the finding is there: {out}"
            );
            for marker in [SECRET, PLAIN, OPAQUE, WRAPPED].iter().chain(&FIELDS) {
                let n = out.matches(marker).count();
                if n > 0 {
                    held.push(format!("{format} bodies={bodies}: {n} x {marker}"));
                }
            }
        }
    }
    // Every format and marker is counted before the test fails.
    assert!(
        held.is_empty(),
        "the redacted export holds:\n{}",
        held.join("\n")
    );
    // Unredacted, the plant is there: the test proves something.
    let out = w.export(&["--no-redact", "--bodies"]);
    assert!(
        out.contains(SECRET)
            && out.contains(PLAIN)
            && out.contains(OPAQUE)
            && out.contains(WRAPPED)
            && FIELDS.iter().all(|m| out.contains(m)),
        "{out}"
    );
}

/// bn-oex6: a sensitive key whose value is a container, in a finding's
/// text (`password: ["s"]`, `token={"a":"s"}`, and the same shown inside a
/// string): every redacted format withholds the whole container
/// (TESTMARKER-oex6-export-containers). Unredacted, it is there.
#[test]
fn a_container_value_under_a_sensitive_key_is_withheld_in_every_format() {
    const SECRET: &str = "SECRETox6";
    let text = format!(
        r#"saw password: ["{SECRET}"] and token={{"a":"{SECRET}"}} and "{{\"secret\": [{{\"b\": \"{SECRET}\"}}]}}" here"#
    );
    let w = World::new();
    w.fill(&[], |conn| {
        job(conn, 1);
        let mut f = finding(
            "xss.reflected",
            Severity::High,
            "Container values",
            &text,
            endpoint(SHAPE_A, "shop.example.test", "GET", "/p"),
            Some("query:q"),
            &[],
        );
        f.remediation = format!("Stop echoing {text}.");
        f.detail = json!({ "seen": text });
        record(conn, &f, Some(1), 1);
    });
    let mut held = Vec::new();
    for format in ["json", "sarif", "markdown"] {
        let out = w.export(&["--as", format]);
        assert!(out.contains("saw password:"), "{format}: {out}");
        let n = out.matches(SECRET).count();
        if n > 0 {
            held.push(format!("{format}: {n} x {SECRET}"));
        }
    }
    assert!(
        held.is_empty(),
        "the redacted export holds:\n{}",
        held.join("\n")
    );
    let out = w.export(&["--no-redact"]);
    assert!(out.matches(SECRET).count() >= 3, "{out}");
}

#[test]
fn a_default_export_holds_no_marker_credential_in_any_format() {
    let w = fixture();
    for format in ["json", "sarif", "markdown"] {
        for bodies in [false, true] {
            let mut args = vec!["--as", format];
            if bodies {
                args.push("--bodies");
            }
            let text = w.export(&args);
            for marker in MARKERS {
                assert!(
                    !text.contains(marker),
                    "{format} bodies={bodies}: holds {marker}\n{text}"
                );
            }
            assert!(
                text.contains("[REDACTED]") || format == "markdown",
                "{format}"
            );
        }
    }
    // The redacted evidence is still there: what is not secret is kept.
    let doc = w.export_json(&["--bodies"]);
    let evidence = &doc["findings"][0]["evidence"][0];
    assert_eq!(evidence["request"]["headers"][0]["name"], "host");
    let body = &evidence["response"]["body"];
    assert_eq!(body["encoding"], "utf-8");
    assert!(
        body["text"].as_str().expect("text").contains("visible"),
        "{body}"
    );
    let login = &doc["findings"][1]["evidence"][0]["request"]["body"];
    assert!(
        login["text"].as_str().expect("text").contains("bob"),
        "{login}"
    );
}

#[test]
fn no_redact_keeps_the_values_and_says_so_on_standard_error() {
    let w = fixture();
    let out = w.run(&["findings", "export", "--no-redact", "--bodies"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    for marker in &MARKERS[..6] {
        assert!(text.contains(marker), "{marker} is kept");
    }
    // The description is the recorder's text: it was not redacted by the
    // store either, and --no-redact does not touch it.
    assert!(text.contains("MARKERDESC7q7"));
    assert!(
        stderr(&out).contains("not redacted"),
        "stderr: {}",
        stderr(&out)
    );
    let (exit, v, _) = w.envelope(&["--no-redact"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(v["export"]["redacted"], false);
    let warns: Vec<&Value> = v["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .filter(|a| a["type"] == "not-redacted")
        .collect();
    assert_eq!(warns.len(), 1, "{v:#}");
    assert_eq!(warns[0]["level"], "warn");
    // A default export says it is redacted and does not warn.
    let (_, v, err) = w.envelope(&[]);
    assert_eq!(v["export"]["redacted"], true);
    assert!(!err.contains("not redacted"), "{err}");
}

// ---------------------------------------------------------------------------
// The approval header.

const PASS: &str = r#"format = 1
id = "engagement-42"
name = "Shop test"

[approval]
owner = "Owner Ltd"
reference = "SOW-9"
operator = "pass operator"
valid_from = "2020-01-01T00:00:00Z"
valid_until = "2099-01-01T00:00:00Z"
revoked = false

[[destination]]
label = "app"
address = "192.0.2.10"
protocol = "tcp"
ports = [443]
"#;

#[test]
fn the_approval_header_names_the_pass_and_says_unbound_without_one() {
    let w = fixture();
    // Without a pass: unbound, in every format.
    let json = w.export_json(&[]);
    assert_eq!(json["approval"]["state"], "unbound");
    let md = w.export(&["--as", "markdown"]);
    assert!(md.contains("- Pass: unbound"), "{md}");
    let sarif = w.export_json(&["--as", "sarif"]);
    assert_eq!(
        sarif["runs"][0]["properties"]["teapot"]["approval"]["state"],
        "unbound"
    );
    let (_, v, _) = w.envelope(&[]);
    assert_eq!(v["export"]["approval"], "unbound");

    // With a pass attached: owner, reference, window, digest.
    let pass = w.root().join("engagement.pass.toml");
    fs::write(&pass, PASS).expect("pass");
    fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).expect("mode");
    let out = w.run(&["pass", "attach", &pass.to_string_lossy()]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let shown = w.run(&["pass", "show", "--json"]);
    let shown: Value = serde_json::from_str(stdout(&shown).trim()).expect("pass show");
    let digest = shown["pass"]["digest"].as_str().expect("digest").to_owned();

    let json = w.export_json(&[]);
    let approval = &json["approval"];
    assert_eq!(approval["state"], "bound", "{approval}");
    assert_eq!(approval["pass"]["id"], "engagement-42");
    assert_eq!(approval["pass"]["name"], "Shop test");
    assert_eq!(approval["pass"]["owner"], "Owner Ltd");
    assert_eq!(approval["pass"]["reference"], "SOW-9");
    assert_eq!(approval["pass"]["valid_from"], "2020-01-01T00:00:00Z");
    assert_eq!(approval["pass"]["valid_until"], "2099-01-01T00:00:00Z");
    assert_eq!(approval["pass"]["window"], "valid");
    assert_eq!(approval["pass"]["digest"], digest.as_str());
    // The operator comes from [report] operator only: not from the pass,
    // not from $USER.
    assert!(approval.get("operator").is_none(), "{approval}");

    let md = w.export(&["--as", "markdown"]);
    for want in [
        "- Pass: `engagement-42` (Shop test)",
        "- Owner: Owner Ltd",
        "- Reference: SOW-9",
        "- Window: `2020-01-01T00:00:00Z` to `2099-01-01T00:00:00Z` (valid)",
    ] {
        assert!(md.contains(want), "{want}\n{md}");
    }
    assert!(md.contains(&format!("- Digest: `{digest}`")), "{md}");
    assert!(!md.contains("Operator"), "{md}");

    let out = w.run(&["config", "set", "report.operator", "Jo Tester"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let json = w.export_json(&[]);
    assert_eq!(json["approval"]["operator"], "Jo Tester");
    assert!(
        w.export(&["--as", "markdown"])
            .contains("- Operator: Jo Tester")
    );
    let sarif = w.export_json(&["--as", "sarif"]);
    assert_eq!(
        sarif["runs"][0]["properties"]["teapot"]["approval"]["operator"],
        "Jo Tester"
    );
}

// ---------------------------------------------------------------------------
// Filters, bounds, files.

#[test]
fn filters_select_what_findings_list_selects() {
    let w = fixture();
    let one = |args: &[&str]| ids(&w.export_json(args));
    assert_eq!(one(&["--severity", "high"]), [1, 4]);
    assert_eq!(one(&["--severity", "high,critical"]), [1, 2, 4]);
    assert_eq!(one(&["--severity", "high", "--severity", "low"]), [1, 3, 4]);
    assert_eq!(one(&["--min-severity", "high"]), [1, 2, 4]);
    assert_eq!(one(&["--check", "xss.reflected"]), [1, 4]);
    assert_eq!(one(&["--state", "dismissed"]), [3]);
    assert_eq!(one(&["--state", "open"]), [1, 2, 4]);
    assert_eq!(one(&["--state", "open,dismissed"]), [1, 2, 3, 4]);
    // As in `findings list`: no `--state` is the open findings, `all` every one.
    let out = w.run(&["findings", "export"]);
    let by_default: Value = serde_json::from_str(&stdout(&out)).expect("JSON");
    assert_eq!(ids(&by_default), [1, 2, 4]);
    assert_eq!(by_default["filter"]["state"], json!(["open"]));
    assert_eq!(one(&["--state", "all"]), [1, 2, 3, 4]);
    assert_eq!(one(&["--host", "static.example.test"]), [3]);
    assert_eq!(one(&["--job", "1"]), [1, 2]);
    assert_eq!(one(&["--check", "nothing.here"]), Vec::<u64>::new());
    let doc = w.export_json(&["--min-severity", "high", "--state", "open"]);
    assert_eq!(doc["filter"]["min_severity"], "high");
    assert_eq!(doc["filter"]["state"], json!(["open"]));
    assert_eq!(doc["matched"], 3);
    // An empty selection is a valid, empty document, and says so.
    let (exit, v, _) = w.envelope(&["--check", "nothing.here"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(v["export"]["findings"], 0);
    assert!(
        v["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "no-findings")
    );
    let md = w.export(&["--as", "markdown", "--check", "nothing.here"]);
    assert!(md.contains("No findings match."), "{md}");
    let sarif = w.export_json(&["--as", "sarif", "--check", "nothing.here"]);
    assert_eq!(sarif["runs"][0]["results"], json!([]));
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["rules"], json!([]));
    // A word that is not a severity or a state is a usage error with a fix.
    for (args, reason) in [
        (["--severity", "urgent"], "bad-severity"),
        (["--min-severity", "huge"], "bad-min-severity"),
        (["--state", "closed"], "bad-state"),
    ] {
        let (exit, v, _) = w.envelope(&args);
        assert_eq!(exit, 1, "{v:#}");
        assert_eq!(v["error"]["reason"], reason, "{v:#}");
        // The CLI adds the `--project` it was given to a printed command.
        let fix = v["error"]["fix"].as_str().expect("fix");
        assert!(
            fix.starts_with("teapot findings export --min-severity medium"),
            "{fix}"
        );
    }
}

#[test]
fn a_big_set_is_paged_in_order_and_the_count_is_stated() {
    let w = World::new();
    w.fill(&[], |conn| {
        for i in 0..250_u32 {
            let f = finding(
                "headers.csp",
                if i % 2 == 0 {
                    Severity::Low
                } else {
                    Severity::Medium
                },
                &format!("Finding {i}"),
                "d",
                endpoint(
                    &format!("s1-{i:032x}"),
                    "shop.example.test",
                    "GET",
                    &format!("/p/{i}"),
                ),
                None,
                &[],
            );
            record(conn, &f, None, i64::from(i));
        }
    });
    let doc = w.export_json(&[]);
    assert_eq!(doc["matched"], 250);
    let got = ids(&doc);
    assert_eq!(
        got,
        (1..=250).collect::<Vec<u64>>(),
        "every finding once, by id"
    );
    let (_, v, _) = w.envelope(&[]);
    assert_eq!(v["export"]["matched"], 250);
    assert_eq!(v["export"]["findings"], 250);
    // The Markdown groups by severity and keeps id order inside a group.
    let md = w.export(&["--as", "markdown"]);
    let order: Vec<u64> = md
        .lines()
        .filter_map(|l| l.strip_prefix("### "))
        .map(|l| l.split('.').next().expect("id").parse().expect("number"))
        .collect();
    assert_eq!(order.len(), 250);
    let medium: Vec<u64> = (1..=250).filter(|i| (i - 1) % 2 == 1).collect();
    let low: Vec<u64> = (1..=250).filter(|i| (i - 1) % 2 == 0).collect();
    assert_eq!(order, [medium, low].concat());
}

#[test]
fn an_export_to_standard_output_is_bounded_and_a_file_is_streamed_past_the_bound() {
    let w = World::new();
    // 150 findings of 30 KiB each: more than the 4 MiB a reply may hold.
    let big = "x".repeat(30 * 1024);
    w.fill(&[], |conn| {
        for i in 0..150_u32 {
            let f = finding(
                "headers.csp",
                Severity::Low,
                &format!("Finding {i}"),
                &big,
                endpoint(
                    &format!("s1-{i:032x}"),
                    "shop.example.test",
                    "GET",
                    &format!("/p/{i}"),
                ),
                None,
                &[],
            );
            record(conn, &f, None, i64::from(i));
        }
    });
    let (exit, v, _) = w.envelope(&[]);
    assert_eq!(exit, 1, "{v:#}");
    assert_eq!(v["error"]["reason"], "export-too-large");
    assert!(
        v["error"]["fix"]
            .as_str()
            .expect("fix")
            .starts_with("teapot findings export --output /absolute/path/findings.json"),
        "{v:#}"
    );
    let out = w.run(&["findings", "export", "--output", "big.json"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let written = fs::read_to_string(w.work().join("big.json")).expect("read");
    assert!(written.len() > 4 * 1024 * 1024, "{}", written.len());
    let doc: Value = serde_json::from_str(&written).expect("JSON");
    assert_eq!(doc["findings"].as_array().expect("findings").len(), 150);
}

#[test]
fn a_finding_shows_at_most_sixteen_evidence_flows_and_counts_the_rest() {
    let w = World::new();
    w.fill(&[], |conn| {
        // Flows that are not in the store are written as NULL, one row each,
        // so twenty rows go in.
        let rows: Vec<(u64, EvidenceRole)> = (100..120)
            .map(|flow| (flow, EvidenceRole::Evidence))
            .collect();
        let f = finding(
            "headers.csp",
            Severity::Low,
            "Many flows",
            "d",
            endpoint(SHAPE_A, "shop.example.test", "GET", "/"),
            None,
            &rows,
        );
        record(conn, &f, None, 1);
    });
    let doc = w.export_json(&[]);
    let f = &doc["findings"][0];
    assert_eq!(f["evidence_total"], 20);
    assert_eq!(f["evidence"].as_array().expect("evidence").len(), 16);
    assert_eq!(f["evidence_omitted"], 4);
    let (_, v, _) = w.envelope(&[]);
    assert_eq!(v["export"]["evidence_omitted"], 4, "{v:#}");
    assert!(
        v["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "evidence-omitted"),
        "{v:#}"
    );
}

#[test]
fn a_file_is_written_mode_0600_whole_and_replaces_a_regular_file_only() {
    let w = fixture();
    let target = w.work().join("out.json");
    // A relative path is the caller's directory.
    let out = w.run(&["findings", "export", "--output", "out.json"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let mode = fs::metadata(&target).expect("file").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let written = fs::read_to_string(&target).expect("read");
    assert_eq!(
        written,
        w.export(&["--state", "open"]),
        "the file holds what stdout would"
    );
    let (exit, v, _) = w.envelope(&["-o", "out.json", "--state", "open"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(v["export"]["mode"], "0600");
    assert_eq!(
        v["export"]["bytes"].as_u64().expect("bytes"),
        written.len() as u64
    );
    assert!(v["export"].get("content").is_none(), "{v:#}");
    // No temporary file is left beside it.
    let leftovers: Vec<String> = fs::read_dir(w.work())
        .expect("dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .filter(|n| n != "out.json")
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
    // A wider mode on the old file does not carry over.
    fs::set_permissions(&target, fs::Permissions::from_mode(0o666)).expect("chmod");
    let out = w.run(&["findings", "export", "--output", "out.json"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        fs::metadata(&target).expect("file").permissions().mode() & 0o777,
        0o600
    );
    // A symlink is refused and what it points to is not touched.
    let secret = w.work().join("target.txt");
    fs::write(&secret, "keep").expect("write");
    let link = w.work().join("link.json");
    std::os::unix::fs::symlink(&secret, &link).expect("symlink");
    let out = w.run(&["findings", "export", "--output", "link.json"]);
    assert_eq!(code(&out), 2, "{}", stderr(&out));
    assert_eq!(fs::read_to_string(&secret).expect("read"), "keep");
    // A directory at the path is refused; a missing directory fails and
    // leaves nothing.
    let out = w.run(&["findings", "export", "--output", "missing/dir/out.json"]);
    assert_eq!(code(&out), 2, "{}", stderr(&out));
    assert!(!w.work().join("missing").exists());
    // The fix line that is printed for an engine runs and fails the same way.
    let out = w.run(&[
        "findings",
        "export",
        "--output",
        "/absolute/path/findings.json",
    ]);
    assert_eq!(code(&out), 2, "{}", stderr(&out));
}

// ---------------------------------------------------------------------------
// Hostile input.

/// Titles that try to break out of the line, the heading, the table, the
/// link and the HTML they are written into.
const HOSTILE_TITLES: &[&str] = &[
    "plain `code` and ``double`` ticks",
    "a | b | c pipes\n| --- | --- |",
    "<script>alert(1)</script> & <img src=x onerror=alert(2)>",
    "[click](http://evil.example/steal) ![img](http://evil.example/p.png)",
    "link ](http://evil.example) closes the bracket [",
    "line one\nline two\r\n\n# Fake heading\n- fake item\n> quote",
    "# starts with a hash",
    "1. starts like a list",
    "www.evil.example and http://evil.example and a@b.example",
    "*emphasis* _under_ ~~strike~~ **bold**",
    "```\nfenced\n```",
    "bidi \u{202e}gpj.exe and zero\u{200b}width and esc \u{1b}[2J and nul \u{0}",
    "&amp; &lt;b&gt; &#x3c;",
    "$$math$$ and \\ backslash \\` tick",
];

fn hostile_world() -> World {
    let w = World::new();
    w.fill(&[], |conn| {
        for (i, title) in HOSTILE_TITLES.iter().enumerate() {
            let f = finding(
                "xss.reflected",
                Severity::High,
                title,
                title,
                endpoint(
                    &format!("s1-{i:032x}"),
                    "shop.example.test",
                    "GET",
                    "/a b/<x>/{id}",
                ),
                Some(&format!("query:{title}")),
                &[],
            );
            record(conn, &f, None, i64::try_from(i).expect("small"));
        }
    });
    w
}

#[test]
fn hostile_titles_cannot_break_out_of_the_markdown() {
    let w = hostile_world();
    let md = w.export(&["--as", "markdown"]);
    insta::assert_snapshot!("markdown_hostile", md);
    // The structure is the page's own: exactly these lines start a heading.
    let n = HOSTILE_TITLES.len();
    let headings: Vec<&str> = md.lines().filter(|l| l.starts_with('#')).collect();
    assert_eq!(headings.len(), 1 + 2 + 1 + n, "{headings:#?}");
    for (i, l) in headings[4..].iter().enumerate() {
        assert!(l.starts_with(&format!("### {}. ", i + 1)), "{l}");
    }
    // No HTML, no link or image syntax and no table row of the title's own
    // reaches the page, and nothing a terminal or a reader reorders.
    for (number, line) in md.lines().enumerate() {
        if number == 0 {
            continue; // the version comment, ours
        }
        let plain = strip_code_spans(line);
        assert!(!plain.contains('<') && !plain.contains('>'), "html: {line}");
        for c in line.chars() {
            assert!(
                !c.is_control()
                    && !matches!(
                        c,
                        '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                    ),
                "{c:?} in {line}"
            );
        }
        // What came from a title is a heading or a paragraph line (the
        // bullet lines, the table and the fixed words are the page's own):
        // in those, Markdown delimiters such as link brackets are escaped.
        let title_line = line.starts_with("### ")
            || !(line.is_empty()
                || line.starts_with(['-', '|', '#', '<'])
                || line.starts_with("Remediation:")
                || line.starts_with("Evidence (")
                || line.starts_with("Escape the value"));
        if !title_line {
            continue;
        }
        let body = line
            .strip_prefix("### ")
            .map_or(line, |h| h.split_once(". ").map_or(h, |(_, rest)| rest));
        let mut escaped = false;
        for c in strip_code_spans(body).chars() {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else {
                assert!(
                    !matches!(c, '[' | ']' | '`' | '*' | '_' | '~' | '|' | '@'),
                    "unescaped {c:?} in {line}"
                );
            }
        }
    }
    // Every table row is ours: the severity table.
    let rows = md.lines().filter(|l| l.starts_with('|')).count();
    assert_eq!(rows, 2 + 5, "header, rule and five severities");
    // The literal examples.
    assert!(
        md.contains("&lt;script&gt;alert(1)&lt;/script&gt; &amp; "),
        "{md}"
    );
    assert!(
        md.contains("\\[click\\](http\\://evil.example/steal) \\!\\[img\\]"),
        "{md}"
    );
    assert!(
        md.contains("link \\](http\\://evil.example) closes the bracket \\["),
        "{md}"
    );
    assert!(md.contains("\\# starts with a hash"), "{md}");
    assert!(md.contains("1\\. starts like a list"), "{md}");
    assert!(md.contains("www\\.evil.example"), "{md}");
    // The JSON and SARIF carry the same titles through the serializer.
    let doc = w.export_json(&[]);
    for (f, title) in doc["findings"]
        .as_array()
        .expect("f")
        .iter()
        .zip(HOSTILE_TITLES)
    {
        assert_eq!(f["title"], *title);
    }
    let sarif = w.export_json(&["--as", "sarif"]);
    assert_eq!(
        sarif["runs"][0]["results"]
            .as_array()
            .expect("results")
            .len(),
        n
    );
    let schema: Value =
        serde_json::from_str(include_str!("sarif-schema-2.1.0.json")).expect("schema");
    assert_eq!(check_draft4(&schema, &sarif), Vec::<String>::new());
}

/// `line` without its inline code spans.
fn strip_code_spans(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            // An escaped character is not a fence.
            '\\' if i + 1 < chars.len() => {
                out.push('\\');
                out.push(chars[i + 1]);
                i += 2;
            }
            '`' => {
                let fence = chars[i..].iter().take_while(|c| **c == '`').count();
                i += fence;
                // The span ends at the next run of exactly this length.
                let mut closed = false;
                while i < chars.len() {
                    if chars[i] == '`' {
                        let run = chars[i..].iter().take_while(|c| **c == '`').count();
                        i += run;
                        if run == fence {
                            closed = true;
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
                assert!(closed, "a code span is not closed in {line}");
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

#[test]
fn hostile_bytes_in_evidence_never_reach_the_output_raw() {
    let evil = b"\x1b]0;pwned\x07\x1b[2J\x00\x7f\r";
    let hostile = flow(&Spec {
        method: "GET",
        target: b"/p\x1b[31mred?q=1",
        request_headers: vec![("host", b"shop.example.test"), ("x-evil", evil)],
        request_body: None,
        status: 200,
        response_headers: vec![("content-type", b"text/plain"), ("x-evil", evil)],
        response_body: Some(&[b"body\x1b[2J\r\n".as_slice(), evil, &[0xff, 0xfe]].concat()),
    });
    let w = World::new();
    w.fill(&[hostile], |conn| {
        let f = finding(
            "xss.reflected",
            Severity::High,
            "t\x1b[2Jitle",
            "d\x07escription",
            endpoint(SHAPE_A, "shop.example.test", "GET", "/p"),
            None,
            &[(1, EvidenceRole::Evidence)],
        );
        record(conn, &f, None, 1);
    });
    for format in ["json", "sarif", "markdown"] {
        for flags in [&["--bodies"][..], &["--bodies", "--no-redact"]] {
            let mut args = vec!["--as", format];
            args.extend_from_slice(flags);
            let text = w.export(&args);
            for (i, c) in text.char_indices() {
                assert!(
                    !(c.is_control() && c != '\n') || c == '\u{7f}' && format != "markdown",
                    "{format} {flags:?}: control {c:?} at {i}"
                );
            }
            if format != "markdown" {
                let parsed: Value = serde_json::from_str(&text).expect("JSON");
                assert!(parsed.is_object());
            }
        }
    }
    // The bytes that are not UTF-8 are kept as base64, not as text.
    let doc = w.export_json(&["--bodies", "--no-redact"]);
    let body = &doc["findings"][0]["evidence"][0]["response"]["body"];
    assert_eq!(body["encoding"], "base64", "{body}");
}

// ---------------------------------------------------------------------------
// A checker for the JSON Schema keywords the SARIF 2.1.0 schema uses
// (draft-04). `pattern` and `format` are annotations here; any other keyword
// that constrains a value and is not handled stops the test.

const SCHEMA_ANNOTATIONS: &[&str] = &[
    "$schema",
    "id",
    "title",
    "description",
    "default",
    "format",
    "pattern",
    "definitions",
];

const SCHEMA_HANDLED: &[&str] = &[
    "$ref",
    "type",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "minItems",
    "uniqueItems",
    "minimum",
    "enum",
    "anyOf",
];

/// Every way `instance` fails `schema` (the SARIF 2.1.0 schema).
fn check_draft4(schema: &Value, instance: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    walk(schema, schema, instance, "$", &mut errors);
    errors
}

fn type_is(name: &str, v: &Value) -> bool {
    match name {
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "boolean" => v.is_boolean(),
        "null" => v.is_null(),
        "integer" => v.is_i64() || v.is_u64(),
        "number" => v.is_number(),
        other => panic!("schema type {other}"),
    }
}

fn walk(root: &Value, schema: &Value, v: &Value, path: &str, errors: &mut Vec<String>) {
    let Some(map) = schema.as_object() else {
        panic!("{path}: schema is not an object: {schema}");
    };
    for key in map.keys() {
        assert!(
            SCHEMA_HANDLED.contains(&key.as_str()) || SCHEMA_ANNOTATIONS.contains(&key.as_str()),
            "{path}: the checker does not handle the schema keyword `{key}`"
        );
    }
    if let Some(r) = map.get("$ref") {
        let name = r
            .as_str()
            .and_then(|s| s.strip_prefix("#/definitions/"))
            .unwrap_or_else(|| panic!("{path}: $ref {r}"));
        let target = &root["definitions"][name];
        assert!(!target.is_null(), "{path}: no definition {name}");
        walk(root, target, v, path, errors);
        return;
    }
    if let Some(t) = map.get("type") {
        let ok = match t {
            Value::String(s) => type_is(s, v),
            Value::Array(a) => a.iter().any(|s| type_is(s.as_str().expect("type"), v)),
            other => panic!("{path}: type {other}"),
        };
        if !ok {
            errors.push(format!("{path}: expected type {t}, got {v}"));
            return;
        }
    }
    if let Some(values) = map.get("enum").and_then(Value::as_array)
        && !values.contains(v)
    {
        errors.push(format!("{path}: {v} is not one of {values:?}"));
    }
    if let Some(options) = map.get("anyOf").and_then(Value::as_array) {
        let any = options.iter().any(|o| {
            let mut e = Vec::new();
            walk(root, o, v, path, &mut e);
            e.is_empty()
        });
        if !any {
            errors.push(format!("{path}: matches none of anyOf"));
        }
    }
    if let (Some(min), Some(n)) = (map.get("minimum").and_then(Value::as_f64), v.as_f64())
        && n < min
    {
        errors.push(format!("{path}: {n} is below {min}"));
    }
    if let Some(object) = v.as_object() {
        for required in map
            .get("required")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let name = required.as_str().expect("name");
            if !object.contains_key(name) {
                errors.push(format!("{path}: missing required `{name}`"));
            }
        }
        let properties = map.get("properties").and_then(Value::as_object);
        for (key, value) in object {
            let here = format!("{path}.{key}");
            match properties.and_then(|p| p.get(key)) {
                Some(sub) => walk(root, sub, value, &here, errors),
                None => match map.get("additionalProperties") {
                    Some(Value::Bool(false)) => {
                        errors.push(format!("{path}: unexpected member `{key}`"));
                    }
                    Some(sub @ Value::Object(_)) => walk(root, sub, value, &here, errors),
                    _ => {}
                },
            }
        }
    }
    if let Some(array) = v.as_array() {
        if let Some(min) = map.get("minItems").and_then(Value::as_u64)
            && (array.len() as u64) < min
        {
            errors.push(format!("{path}: fewer than {min} items"));
        }
        if map.get("uniqueItems") == Some(&Value::Bool(true)) {
            let distinct: BTreeSet<String> = array.iter().map(Value::to_string).collect();
            if distinct.len() != array.len() {
                errors.push(format!("{path}: items are not unique"));
            }
        }
        if let Some(sub) = map.get("items") {
            for (i, item) in array.iter().enumerate() {
                walk(root, sub, item, &format!("{path}[{i}]"), errors);
            }
        }
    }
}

/// A multipart upload to `/upload` with `body`.
fn upload(body: &[u8]) -> Spec<'_> {
    Spec {
        method: "POST",
        target: b"/upload",
        request_headers: vec![
            ("host", b"shop.example.test"),
            ("content-type", b"multipart/form-data; boundary=B"),
        ],
        request_body: Some(body),
        status: 200,
        response_headers: vec![("content-type", b"text/plain")],
        response_body: Some(b"ok"),
    }
}

/// bn-1iab: a request sent in raw payload mode (its flow tagged
/// `raw-payload`) may be deliberately ambiguous. Every redacted findings
/// export masks its doubtful body whole and says it was sent that way;
/// `findings show` says so too. The same body untagged keeps the plain part
/// before the doubt, so the tag is what masks it.
#[test]
fn raw_payload_evidence_is_masked_whole_and_named_in_every_format() {
    const TAGGED: &str = "RAWTAGGED1iab";
    const PLAIN: &str = "RAWPLAIN1iab";
    let body = |marker: &str| {
        format!(
            "--B\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n{marker}\r\n--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\".php\"\r\nContent-Type: text/plain\r\n\r\nx\r\n--B--\r\n"
        )
    };
    let (tagged_body, plain_body) = (body(TAGGED), body(PLAIN));
    let flows = [
        flow(&upload(tagged_body.as_bytes())),
        flow(&upload(plain_body.as_bytes())),
    ];
    let w = World::new();
    w.fill(&flows, |conn| {
        conn.execute(
            "INSERT INTO flow_tags (flow_id, tag) VALUES (1, ?1)",
            [teapot_core::flow::RAW_PAYLOAD_TAG],
        )
        .expect("tag");
        for (n, flow) in [(1, 1), (2, 2)] {
            let f = finding(
                "upload.name",
                Severity::Medium,
                &format!("File name probe {n}"),
                "The file name was reflected.",
                endpoint(SHAPE_A, "shop.example.test", "POST", "/upload"),
                None,
                &[(flow, EvidenceRole::Evidence)],
            );
            record(conn, &f, None, n);
        }
    });
    for format in ["json", "sarif", "markdown"] {
        for bodies in [false, true] {
            let mut args = vec!["--as", format];
            if bodies {
                args.push("--bodies");
            }
            let out = w.export(&args);
            assert!(!out.contains(TAGGED), "{format} bodies={bodies}: {out}");
        }
    }
    let doc = w.export_json(&["--bodies"]);
    let text = doc.to_string();
    assert!(
        text.contains(PLAIN),
        "the untagged twin keeps its plain part"
    );
    let evidence: Vec<&Value> = doc["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|f| f["evidence"].as_array().into_iter().flatten())
        .collect();
    let raw: Vec<Option<u64>> = evidence
        .iter()
        .filter(|e| e["raw_payload"] == json!(true))
        .map(|e| e["flow"].as_u64())
        .collect();
    assert_eq!(raw, vec![Some(1)], "{text}");
    let markdown = w.export(&["--as", "markdown"]);
    assert_eq!(
        markdown.matches("sent in raw payload mode").count(),
        1,
        "{markdown}"
    );
    // `findings show` names it, in text and JSON.
    let shown = w.run(&["findings", "show", "1"]);
    assert_eq!(code(&shown), 0, "{}", stderr(&shown));
    assert!(
        stdout(&shown).contains("sent in raw payload mode"),
        "{}",
        stdout(&shown)
    );
    let shown = w.run(&["findings", "show", "2"]);
    assert!(
        !stdout(&shown).contains("raw payload"),
        "{}",
        stdout(&shown)
    );
    let shown = w.run(&["findings", "show", "1", "--json"]);
    assert!(
        stdout(&shown).contains("\"raw_payload\":true"),
        "{}",
        stdout(&shown)
    );
}

/// bn-92d4e: evidence whose body is not there says why, and a flow that had
/// not ended is named: its evidence may still come.
#[test]
fn evidence_that_had_not_ended_or_lost_its_body_says_so() {
    let w = World::new();
    let bare = |state: FlowState, headers: Vec<(&'static str, &'static [u8])>| {
        let mut f = flow(&Spec {
            method: "GET",
            target: b"/late",
            request_headers: vec![("host", b"shop.example.test")],
            request_body: None,
            status: 200,
            response_headers: headers,
            response_body: None,
        });
        f.state = state;
        f
    };
    let flows = [
        bare(FlowState::Live, vec![]),
        bare(FlowState::Interrupted, vec![]),
        bare(FlowState::Complete, vec![("content-length", b"5")]),
        bare(FlowState::Complete, vec![]),
    ];
    w.fill(&flows, |conn| {
        let rows: Vec<_> = (1..=4).map(|f| (f, EvidenceRole::Evidence)).collect();
        let shape = endpoint(SHAPE_A, "shop.example.test", "GET", "/late");
        let f = finding(
            "headers.csp",
            Severity::Low,
            "Late",
            "d",
            shape,
            None,
            &rows,
        );
        record(conn, &f, None, 1);
    });
    let doc = w.export_json(&["--bodies"]);
    let evidence = doc["findings"][0]["evidence"].as_array().expect("evidence");
    let capture: Vec<&Value> = evidence
        .iter()
        .map(|e| &e["response"]["body_capture"])
        .collect();
    assert_eq!(
        capture,
        [
            &json!("partial"),
            &json!("interrupted"),
            &json!("missing"),
            &Value::Null
        ],
        "{evidence:#?}"
    );
    assert_eq!(evidence[0]["state"], "live");
    assert!(evidence[1].get("state").is_none());
    let (_, v, _) = w.envelope(&[]);
    let advice = v["advice"].to_string();
    assert!(advice.contains("flow 1 had not ended"), "{v:#}");
}
