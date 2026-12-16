//! Lab tests of the bundled active checks `host.header` and `cors.reflect`
//! (`bundled/active-host-cors.lua`) through the real scan job against the
//! testbed. Owner: bn-3vn4 (M5, notes/m5-layout.md).
//!
//! Each test runs a real engine (`engine::run`) with a private XDG tree, the
//! testbed on loopback and `scan start --checks <id> --profile thorough
//! --wait --yes` through the control socket. Every count is the peer's own:
//! the testbed's recorder, the answers it built from what it received
//! (a link made from the value, an echoed origin) and a SECOND listener on `127.0.0.2`
//! at the testbed's own port that stands for the foreign name: every name
//! the checks send is pinned (`[hosts]`) to `127.0.0.2`, so a connection
//! made to the foreign name would land on it. It must count nothing.
//!
//! What is proved, by test:
//!
//! - `the_planted_reset_page_is_found_firm_under_an_unrestricted_pass`: a pass
//!   that lists the testbed's address with no names; the foreign value goes
//!   to the in-scope testbed in `X-Forwarded-Host` and nowhere else; a `Host`
//!   point of the same scan is refused by the gate (`host-disagrees`),
//!   counted, and never reaches the peer.
//! - `a_refused_host_rewrite_is_counted_and_gives_no_finding`: `Host` alone.
//! - `the_safe_twin_gives_no_host_finding`.
//! - `a_pass_that_lists_names_skips_the_host_check_and_the_peer_gets_no_foreign_name`:
//!   the planner skips `host.header` with `foreign-host`, nothing carries
//!   the value, while `cors.reflect` (no foreign Host) still runs there.
//! - `the_planted_cors_page_is_found_firm_and_high`, and the allow-list and
//!   the wildcard twins give nothing.
//! - `the_passive_sections_reflecting_page_is_the_catalogues_active_row`: the
//!   passive section's echoing page is a true positive of the active check
//!   too, and its finding is exactly the catalogue's row for it (bn-ldf6).

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::registry::{ClientKind, CollectItems, CommandError, Confirmation, Envelope};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_core::flow::FlowId;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_engine::lua::ops::flows;
use teapot_lua::ops::OpValue;
use teapot_store::findings::{self, FindingQuery};
use teapot_store::open::open_read;
use teapot_store::project::ProjectDir;
use teapot_test_support::pair;
use teapot_test_support::sock::bounded_within;
use teapot_testbed::catalogue;
use teapot_testbed::server::{StartError, Testbed};

/// A hang guard for every wait in this file, not a performance bound.
const GUARD: Duration = Duration::from_secs(90);

/// The names the checks send, pinned to the second listener's address.
const FOREIGN: &[&str] = &[
    "tpt-hdr-9137.example.invalid",
    "tpt-hdr-4408.example.invalid",
];
/// The name the "pass lists names" test captures its flow under.
const APP: &str = "app.example.test";

/// What the pass lists.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pass {
    None,
    /// The testbed's address, no names.
    Unrestricted,
    /// The testbed's address with the name `app.example.test`.
    Names,
}

struct Lab {
    _tmp: tempfile::TempDir,
    project: PathBuf,
    testbed: Testbed,
    /// Stands for the foreign name: `127.0.0.2` at the testbed's port.
    foreign: TcpListener,
    started: Started,
    thread: JoinHandle<Result<Stopped, EngineError>>,
}

impl Lab {
    fn start(pass: Pass, headers: &[&str]) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        let project = root.join("p");
        std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
        std::fs::create_dir_all(root.join("run")).expect("run dir");
        // The foreign listener first, then the testbed on the number it holds
        // (bn-2a1jg): a port free at 127.0.0.1 is often held at 127.0.0.2.
        let (foreign, testbed) = pair::beside(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            Testbed::start_on_port,
            StartError::is_addr_in_use,
        );
        let port = testbed.http_addr().port();
        foreign.set_nonblocking(true).expect("non-blocking");
        let mut config = String::from("[proxy]\nport = 0\nworkers = 2\n\n[hosts]\n");
        for name in FOREIGN {
            let _ = writeln!(config, "\"{name}\" = \"127.0.0.2\"");
        }
        let _ = writeln!(config, "\"{APP}\" = \"127.0.0.1\"");
        let names: Vec<String> = headers.iter().map(|h| format!("\"{h}\"")).collect();
        let _ = write!(config, "\n[scan]\nheaders = [{}]\n", names.join(", "));
        std::fs::write(project.join(".teapot/config.toml"), config).expect("config");
        let env = Env::new()
            .with("XDG_RUNTIME_DIR", root.join("run"))
            .with("XDG_DATA_HOME", root.join("data"))
            .with("XDG_STATE_HOME", root.join("state"))
            .with("XDG_CONFIG_HOME", root.join("config"));
        let mut opts = EngineOptions::new(ProjectDir::new(&project), env);
        opts.handle_signals = false;
        opts.log = None;
        if pass != Pass::None {
            let names = if pass == Pass::Names {
                format!("names = [\"{APP}\"]\n")
            } else {
                String::new()
            };
            let text = format!(
                r#"format = 1
id = "host-cors-lab"
name = "host cors lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2020-01-01T00:00:00Z"
valid_until = "2099-01-01T00:00:00Z"
revoked = false

[[destination]]
label = "testbed"
address = "127.0.0.1"
protocol = "tcp"
ports = [{port}]
{names}"#
            );
            let path = root.join("engagement.pass.toml");
            std::fs::write(&path, text).expect("pass");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
            opts.policy.pass = Some(path);
        }
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            engine::run(opts, |started| {
                tx.send(started.clone()).expect("send started");
            })
        });
        let started = rx.recv_timeout(GUARD).expect("the engine started");
        let lab = Self {
            _tmp: tmp,
            project,
            testbed,
            foreign,
            started,
            thread,
        };
        lab.ok("scope.add", &json!({"target": "127.0.0.1"}));
        if pass == Pass::Names {
            lab.ok("scope.add", &json!({"target": APP}));
        }
        lab
    }

    fn call(&self, command: &str, args: &Value) -> Result<Envelope, CommandError> {
        let mut conn = Connection::connect(
            &self.started.control_socket,
            &Hello::new(ClientKind::Cli, None),
            &ClientConfig::default(),
        )
        .expect("control socket");
        conn.call(
            command,
            args,
            Confirmation::Yes,
            &mut CollectItems::default(),
        )
    }

    fn ok(&self, command: &str, args: &Value) -> Value {
        self.call(command, args)
            .unwrap_or_else(|e| panic!("{command}: {e:?}"))
            .value
    }

    /// Requests the testbed received (its own counter).
    fn requests(&self) -> u64 {
        self.testbed.recorder().request_count()
    }

    /// Connections the second listener has been handed: none, always.
    fn foreign_connections(&self) -> usize {
        let mut n = 0;
        loop {
            match self.foreign.accept() {
                Ok(_) => n += 1,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return n,
                Err(e) => panic!("accept: {e}"),
            }
        }
    }

    /// One request through the proxy, to `host` (`127.0.0.1` or [`APP`]).
    fn capture(&self, host: &str, path: &str) -> FlowId {
        let port = self.testbed.http_addr().port();
        let authority = format!("{host}:{port}");
        let before = self.query("SELECT count(*) FROM flows");
        let mut stream = bounded_within(
            TcpStream::connect(self.started.listener).expect("connect"),
            GUARD,
        );
        write!(
            stream,
            "GET http://{authority}{path} HTTP/1.1\r\nhost: {authority}\r\nconnection: close\r\n\r\n"
        )
        .expect("write");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).expect("read");
        assert!(
            reply.starts_with(b"HTTP/1.1 200"),
            "the base request is answered: {}",
            String::from_utf8_lossy(&reply)
        );
        let deadline = Instant::now() + GUARD;
        let sql = format!(
            "SELECT coalesce(max(flow_id), 0) FROM messages WHERE target LIKE '%{}'",
            path.replace('\'', "''")
        );
        loop {
            let id = self.query(&sql);
            let flow = FlowId(u64::try_from(id).expect("an id"));
            if id > 0
                && self.query("SELECT count(*) FROM flows") > before
                && matches!(
                    flows::get(&*self.started.engine, flow),
                    Ok(OpValue::Flow(f)) if f.flow.response.is_some()
                )
            {
                return flow;
            }
            assert!(Instant::now() < deadline, "the flow was never stored");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn query(&self, sql: &str) -> i64 {
        let conn = open_read(&ProjectDir::new(&self.project)).expect("reader");
        conn.query_row(sql, [], |r| r.get::<_, i64>(0)).expect(sql)
    }

    fn text(&self, sql: &str) -> String {
        let conn = open_read(&ProjectDir::new(&self.project)).expect("reader");
        conn.query_row(sql, [], |r| r.get::<_, String>(0))
            .expect(sql)
    }

    fn stop(self) {
        self.started.shutdown.request();
        self.thread
            .join()
            .expect("engine thread")
            .expect("engine stopped cleanly");
    }
}

/// One check at one captured endpoint in a real scan: the report and the
/// requests the peer received while it ran.
fn scan_one(lab: &Lab, check: &str, flow: FlowId) -> (Value, u64) {
    let before = lab.requests();
    let report = lab
        .call(
            "scan.start",
            &json!({"target": flow.0.to_string(), "checks": check,
                    "profile": "thorough", "wait": true}),
        )
        .unwrap_or_else(|e| panic!("scan of {check}: {e:?}"))
        .value;
    (report, lab.requests() - before)
}

impl Lab {
    /// How many stored flows match every filter term.
    fn flows_with(&self, terms: &[&str]) -> usize {
        let listed = self.ok("flows.list", &json!({"filter": terms, "limit": 1000}));
        listed.as_array().map_or(0, Vec::len)
    }
}

/// Every refusal of the scan was the gate's `host-disagrees`, at least one.
fn only_host_disagrees(report: &Value) {
    let reasons = report["refused_by_reason"].as_array().expect("reasons");
    assert!(
        !reasons.is_empty() && reasons.iter().all(|r| r["reason"] == "host-disagrees"),
        "{report}"
    );
    assert!(
        report["refused_total"].as_u64().unwrap_or(0) >= 1,
        "{report}"
    );
}

/// No value of the testbed's pages (a reset token, an account balance) may be
/// in a finding or its evidence rows.
fn assert_no_marker_in_findings(lab: &Lab) {
    for marker in ["reset-0001", "12345", "12_345"] {
        let like = format!("%{marker}%");
        let found = lab.query(&format!(
            "SELECT (SELECT count(*) FROM findings WHERE detail LIKE '{like}' \
             OR title LIKE '{like}' OR description LIKE '{like}') \
             + (SELECT count(*) FROM finding_evidence WHERE note LIKE '{like}')"
        ));
        assert_eq!(found, 0, "{marker} is in a finding row");
    }
}

// ---- host.header ---------------------------------------------------------------------------

#[test]
fn the_planted_reset_page_is_found_firm_under_an_unrestricted_pass() {
    // `Host` is a point too (the operator listed it); the gate refuses it.
    let lab = Lab::start(Pass::Unrestricted, &["Host", "X-Forwarded-Host"]);
    let flow = lab.capture("127.0.0.1", "/app/vuln/host/reset");
    let (report, sent) = scan_one(&lab, "host.header", flow);
    assert_eq!(report["state"], "completed", "{report}");
    // The finding: one, firm, at the X-Forwarded-Host point, for this check.
    assert_eq!(lab.query("SELECT count(*) FROM findings"), 1, "{report}");
    assert_eq!(
        lab.text("SELECT check_id || ' ' || confidence FROM findings"),
        "host.header firm"
    );
    assert_eq!(
        lab.text("SELECT json_extract(detail, '$.header') FROM findings"),
        "x-forwarded-host"
    );
    assert!(
        lab.text("SELECT json_extract(detail, '$.verify') FROM findings")
            .starts_with("res.body:tpt-hdr-"),
    );
    // The peer: the in-scope testbed received the foreign value twice (the
    // value and its control) in X-Forwarded-Host, and its own answers carry a
    // link built from it: the page is the peer's proof of what it received.
    let carried = [
        "tag:check:host.header",
        "req.header:x-forwarded-host=tpt-hdr-",
    ];
    assert_eq!(lab.flows_with(&carried), 2, "{report}");
    assert_eq!(
        lab.flows_with(&["tag:check:host.header", "res.body:tpt-hdr-"]),
        2,
        "the testbed built its links from the value it received"
    );
    // No stored flow, and so no request the engine wrote, carried a foreign
    // Host: the Host point was refused by the gate and counted.
    assert_eq!(lab.flows_with(&["req.header:host=invalid"]), 0, "{report}");
    only_host_disagrees(&report);
    // What the job counted is what the peer saw, within what was declared:
    // 2 payload sends at the one point that was allowed, plus the baseline
    // and probes of both points.
    assert_eq!(report["sent"], json!(sent), "{report}");
    let payloads: i64 = lab.query(
        "SELECT count(*) FROM flows WHERE origin = 'scan' AND job IS NOT NULL \
         AND EXISTS (SELECT 1 FROM flow_tags t WHERE t.flow_id = flows.id AND t.tag = 'check:host.header')",
    );
    assert_eq!(payloads, 2, "two sends carried the check's tag");
    // The foreign name's own address received nothing at all.
    assert_eq!(lab.foreign_connections(), 0);
    assert_no_marker_in_findings(&lab);
    lab.stop();
}

#[test]
fn a_refused_host_rewrite_is_counted_and_gives_no_finding() {
    let lab = Lab::start(Pass::Unrestricted, &["Host"]);
    let flow = lab.capture("127.0.0.1", "/app/vuln/host/reset");
    let (report, sent) = scan_one(&lab, "host.header", flow);
    assert_eq!(report["state"], "completed", "{report}");
    only_host_disagrees(&report);
    assert_eq!(lab.query("SELECT count(*) FROM findings"), 0, "{report}");
    assert_eq!(
        lab.flows_with(&["req.header:host=invalid"]),
        0,
        "no request with a foreign Host was written"
    );
    assert_eq!(report["sent"], json!(sent), "{report}");
    // The check's own tag is on no flow: nothing it wrote was sent.
    let tagged = lab.query("SELECT count(*) FROM flow_tags WHERE tag = 'check:host.header'");
    assert_eq!(tagged, 0);
    assert_eq!(lab.foreign_connections(), 0);
    lab.stop();
}

#[test]
fn the_safe_twin_gives_no_host_finding() {
    let lab = Lab::start(Pass::Unrestricted, &["X-Forwarded-Host"]);
    let flow = lab.capture("127.0.0.1", "/app/vuln/host/safe");
    let (report, sent) = scan_one(&lab, "host.header", flow);
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(lab.query("SELECT count(*) FROM findings"), 0, "{report}");
    assert_eq!(report["sent"], json!(sent), "{report}");
    // One payload only: the first answer does not carry the name.
    let payloads = lab.query("SELECT count(*) FROM flow_tags WHERE tag = 'check:host.header'");
    assert_eq!(payloads, 1);
    assert_eq!(lab.foreign_connections(), 0);
    lab.stop();
}

#[test]
fn a_pass_that_lists_names_skips_the_host_check_and_the_peer_gets_no_foreign_name() {
    let lab = Lab::start(Pass::Names, &["X-Forwarded-Host", "Origin"]);
    let flow = lab.capture(APP, "/app/vuln/host/reset");
    let before = lab.requests();
    // The planner skips the check first, with the reason, and the scan has
    // nothing to do: exit 2 `nothing-to-scan`, "nothing was sent".
    let refused = lab
        .call(
            "scan.start",
            &json!({"target": flow.0.to_string(), "checks": "host.header",
                    "profile": "thorough", "wait": true}),
        )
        .expect_err("the only check is skipped");
    assert_eq!(refused.reason(), "nothing-to-scan", "{refused:?}");
    assert!(
        refused.message().contains("foreign-host"),
        "the reason is named: {refused:?}"
    );
    assert!(
        refused.message().contains("nothing was sent"),
        "{refused:?}"
    );
    assert_eq!(lab.requests(), before, "the peer received nothing");
    assert_eq!(lab.query("SELECT count(*) FROM findings"), 0);
    assert_eq!(lab.flows_with(&["tag:check:host.header"]), 0);
    assert_eq!(lab.flows_with(&["req.header:x-forwarded-host=tpt-hdr-"]), 0);
    assert_eq!(lab.foreign_connections(), 0);
    // The CORS check declares no foreign Host: the same destination runs it.
    let cors = lab.capture(APP, "/app/vuln/cors/data");
    let (cors_report, _) = scan_one(&lab, "cors.reflect", cors);
    // It ran at both header points (X-Forwarded-Host sends nothing).
    assert_eq!(cors_report["progress"]["work_ran"], 2, "{cors_report}");
    assert_eq!(
        lab.text("SELECT check_id FROM findings"),
        "cors.reflect",
        "{cors_report}"
    );
    lab.stop();
}

// ---- cors.reflect --------------------------------------------------------------------------

#[test]
fn the_planted_cors_page_is_found_firm_and_high() {
    let lab = Lab::start(Pass::Unrestricted, &["Origin"]);
    let flow = lab.capture("127.0.0.1", "/app/vuln/cors/data");
    let (report, sent) = scan_one(&lab, "cors.reflect", flow);
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(lab.query("SELECT count(*) FROM findings"), 1, "{report}");
    assert_eq!(
        lab.text("SELECT check_id || ' ' || confidence || ' ' || severity FROM findings"),
        "cors.reflect firm high"
    );
    assert_eq!(
        lab.query("SELECT json_extract(detail, '$.credentials') FROM findings"),
        1
    );
    // The peer echoed each of the two origins it received.
    assert_eq!(
        lab.flows_with(&[
            "tag:check:cors.reflect",
            "res.header:access-control-allow-origin=tpt-cors-"
        ]),
        2,
        "{report}"
    );
    assert_eq!(report["sent"], json!(sent), "{report}");
    let payloads = lab.query("SELECT count(*) FROM flow_tags WHERE tag = 'check:cors.reflect'");
    assert_eq!(payloads, 2, "within the declared payloads");
    assert_eq!(lab.foreign_connections(), 0);
    assert_no_marker_in_findings(&lab);
    lab.stop();
}

#[test]
fn a_fixed_allow_list_and_a_public_wildcard_are_not_reported() {
    let lab = Lab::start(Pass::Unrestricted, &["Origin"]);
    for path in ["/app/vuln/cors/allowlist", "/app/vuln/cors/public"] {
        let flow = lab.capture("127.0.0.1", path);
        let (report, sent) = scan_one(&lab, "cors.reflect", flow);
        assert_eq!(report["state"], "completed", "{path}: {report}");
        assert_eq!(report["sent"], json!(sent), "{path}: {report}");
    }
    assert_eq!(lab.query("SELECT count(*) FROM findings"), 0);
    // One payload at each page: the first answer already ends the check.
    assert_eq!(
        lab.query("SELECT count(*) FROM flow_tags WHERE tag = 'check:cors.reflect'"),
        2
    );
    assert_eq!(lab.foreign_connections(), 0);
    lab.stop();
}

#[test]
fn the_passive_sections_reflecting_page_is_the_catalogues_active_row() {
    const PAGE: &str = "/app/passive/cors/reflect";
    let lab = Lab::start(Pass::Unrestricted, &["Origin"]);
    let flow = lab.capture("127.0.0.1", PAGE);
    let (report, sent) = scan_one(&lab, "cors.reflect", flow);
    assert_eq!(report["state"], "completed", "{report}");
    assert_eq!(report["sent"], json!(sent), "{report}");
    // (check, method, path, point) of every finding, the stored header point
    // written as the catalogue writes it (`p1:header:origin` is
    // `request-header:origin`).
    let conn = open_read(&ProjectDir::new(&lab.project)).expect("reader");
    let mut found: Vec<(String, String, String, String)> =
        findings::list(&conn, &FindingQuery::default())
            .expect("findings")
            .into_iter()
            // The bundled passive checks judge the captured page too; this
            // test is about the active check.
            .filter(|f| f.check_id == "cors.reflect")
            .map(|f| {
                let point = f.point.map_or_default(|p| p.id);
                let point = point.strip_prefix("p1:header:").map_or_else(
                    || point.clone(),
                    |name| format!("request-header:{}", name.to_lowercase()),
                );
                (f.check_id, f.endpoint.method, f.endpoint.template, point)
            })
            .collect();
    found.sort();
    let mut want: Vec<(String, String, String, String)> = catalogue::expected()
        .into_iter()
        .filter(|p| p.check == "cors.reflect" && p.path == PAGE)
        .map(|p| {
            (
                p.check.to_owned(),
                p.method.to_owned(),
                p.path.to_owned(),
                p.point.to_owned(),
            )
        })
        .collect();
    want.sort();
    assert_eq!(want.len(), 1, "the catalogue has the active row");
    assert_eq!(found, want, "{report}");
    assert_eq!(lab.foreign_connections(), 0);
    lab.stop();
}
