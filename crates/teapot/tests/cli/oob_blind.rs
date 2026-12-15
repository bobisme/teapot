//! bn-283t: the blind checks (`ssrf.oob`, `xxe.oob`, `cmdi.oob`, `ssti.oob`)
//! end to end, through the built binary.
//!
//! Each test runs an out-of-band server in this process (its DNS listener on
//! loopback, for `oob.test`, with a resolver that answers nothing, so no
//! query leaves the machine), the testbed's blind fixtures (which call back
//! only to the loopback addresses the test configures, from 127.0.0.2), and
//! an engine under a pass that lists the testbed and the server's API. The
//! engine reaches the API from 127.0.0.1, which the server reports as its
//! egress.
//!
//! The tests check that a callback after the send from another address is
//! the check's finding (SSRF, XXE, command injection by DNS and by fetch,
//! template injection), that the control endpoint gives none, that a
//! callback from teapot's own address or before the send gives none, that a
//! callback after the scan is a late finding at the next `teapot oob poll`,
//! and that without `[oob]` the blind checks are not planned and the result
//! says why.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::Instant;

use serde_json::Value;
use teapot_api::commands::all;
use teapot_api::commands::guide::command_of;
use teapot_api::registry::error_schema;
use teapot_oob::delegation::{Lookup, Resolve};
use teapot_oob::dns::Name;
use teapot_oob::server::{self, Config, DomainConfig, Limits, Server};
use teapot_testbed::endpoints::app::blind::{self, Blind};
use teapot_testbed::server::Testbed;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::authz_compare::teapot_command;
use crate::exit_codes::{code, stderr, stdout};
use crate::json_schema::check;

/// Where the target "lives": the source of every callback but one test's.
const TARGET: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
/// The engine's own address toward the server.
const ENGINE: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const DOMAIN: &str = "oob.test";

/// A resolver that says no name exists: the delegation check asks it, and
/// nothing leaves the machine.
struct NoSuch;

impl Resolve for NoSuch {
    fn ns(&self, _: &Name, _: Instant) -> Lookup<Vec<Name>> {
        Lookup::NoName
    }
    fn addrs(&self, _: &Name, _: Instant) -> Lookup<Vec<IpAddr>> {
        Lookup::NoName
    }
}

/// The server, its data directory and one client's secret.
struct Oob {
    _dir: tempfile::TempDir,
    server: Server,
    secret: String,
}

impl Oob {
    fn start() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("oob");
        let secret = teapot_oob::store::Store::open(&data, true)
            .expect("store")
            .add_client("blind", OffsetDateTime::now_utc())
            .expect("client");
        let config = Config {
            data,
            http: "127.0.0.1:0".parse().expect("addr"),
            api: "127.0.0.1:0".parse().expect("addr"),
            public_http: None,
            limits: Limits::default(),
        };
        let domain = DomainConfig {
            dns: Some("127.0.0.1:0".parse().expect("addr")),
            ns: vec!["ns1.oob.test".to_owned()],
            public_ip: vec![ENGINE],
            ..DomainConfig::new(DOMAIN)
        };
        let server = server::start_with(&config, Some(&domain), Arc::new(NoSuch)).expect("start");
        Self {
            _dir: dir,
            server,
            secret,
        }
    }

    fn origin(&self) -> String {
        format!("https://{}", self.server.api())
    }

    /// The fixtures call this server from `from`, at once or (`defer`) at
    /// `blind::flush`.
    fn callbacks_from(&self, from: IpAddr, defer: bool) {
        blind::configure(Some(Blind {
            allow: vec![self.server.http()],
            dns: self.server.dns(),
            from,
            defer,
        }))
        .expect("loopback");
    }
}

/// A project with the testbed in scope and an engine under a pass for the
/// testbed and (when bound) the server's API.
struct World {
    tmp: tempfile::TempDir,
    testbed: Testbed,
}

impl World {
    fn new(oob: Option<&Oob>, script: &str) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "config/teapot/scripts"] {
            fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        fs::write(tmp.path().join("config/teapot/scripts/lab.lua"), script).expect("script");
        let testbed = Testbed::start().expect("testbed");
        let w = Self { tmp, testbed };
        w.ok(&["projects", "init"]);
        let mut ports = vec![w.port()];
        if let Some(oob) = oob {
            let secret_file = w.root().join("oob-client-secret");
            fs::write(&secret_file, &oob.secret).expect("secret");
            fs::set_permissions(&secret_file, fs::Permissions::from_mode(0o600)).expect("chmod");
            let secret_arg = format!("client=@{}", secret_file.display());
            let origin = oob.origin();
            w.ok(&[
                "sessions",
                "create",
                "oob",
                "--origin",
                &origin,
                "--secret",
                &secret_arg,
            ]);
            w.ok(&["config", "set", "oob.server", &origin]);
            w.ok(&["config", "set", "oob.pin", &oob.server.pin().to_string()]);
            w.ok(&["config", "set", "oob.client", "oob.client"]);
            ports.push(oob.server.api().port());
        }
        w.write_pass(&ports);
        let pass = w.root().join("engagement.pass.toml").display().to_string();
        w.ok(&[
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--pass",
            &pass,
        ]);
        w.ok(&["scope", "add", "127.0.0.1"]);
        w
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn project(&self) -> PathBuf {
        self.root().join("p")
    }

    fn port(&self) -> u16 {
        self.testbed.http_addr().port()
    }

    fn write_pass(&self, ports: &[u16]) {
        let stamp = |at: OffsetDateTime| {
            at.replace_nanosecond(0)
                .expect("ns")
                .format(&Rfc3339)
                .expect("format")
        };
        let now = OffsetDateTime::now_utc();
        let ports: Vec<String> = ports.iter().map(ToString::to_string).collect();
        let text = format!(
            "format = 1\nid = \"teapot-oob-blind-cli\"\nname = \"teapot blind check cli tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-283t\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"loopback\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = [{}]\n\n\
             [ceilings]\nrequests = 2000\n",
            stamp(now - time::Duration::hours(1)),
            stamp(now + time::Duration::days(1)),
            ports.join(", "),
        );
        let path = self.root().join("engagement.pass.toml");
        fs::write(&path, text).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    fn run(&self, args: &[&str]) -> Output {
        teapot_command(self.root(), &self.project(), args)
            .output()
            .expect("teapot runs")
    }

    fn ok(&self, args: &[&str]) {
        let out = self.run(args);
        assert_eq!(code(&out), 0, "{args:?}: {}{}", stdout(&out), stderr(&out));
    }

    /// `args --json`, checked against the command's published schema: the
    /// exit and the envelope.
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all_args = args.to_vec();
        all_args.push("--json");
        let out = self.run(&all_args);
        let exit = code(&out);
        let text = if matches!(exit, 0 | 3) {
            stdout(&out)
        } else {
            stderr(&out)
        };
        let last = text
            .lines()
            .rev()
            .find(|l| l.starts_with('{'))
            .unwrap_or("null");
        let value: Value = serde_json::from_str(last).unwrap_or_else(|e| {
            panic!("{args:?}: not JSON ({e}): {}{}", stdout(&out), stderr(&out))
        });
        let infos = all().expect("registry");
        let line = format!("teapot {}", args.join(" "));
        if let Some(info) = command_of(&infos, &line) {
            let schema = if matches!(exit, 0 | 3) {
                info.schema().result.clone()
            } else {
                error_schema()
            };
            let errors = check(&schema, &value);
            assert!(errors.is_empty(), "{line}: {errors:#?}\n{value:#}");
        }
        (exit, value)
    }

    /// A flow imported from a HAR (nothing sent): `GET path`, or `POST path`
    /// with an XML body.
    fn import(&self, method: &str, path: &str, xml: Option<&str>) -> String {
        let port = self.port();
        let xml_body = xml.map_or_else(String::new, |x| {
            format!(
                r#","postData":{{"mimeType":"application/xml","text":{}}}"#,
                Value::from(x)
            )
        });
        let content_type = if xml.is_some() {
            r#",{"name":"Content-Type","value":"application/xml"}"#
        } else {
            ""
        };
        let har = format!(
            r#"{{"log":{{"version":"1.2","creator":{{"name":"t"}},"entries":[
{{"startedDateTime":"2026-12-15T10:00:00Z","request":{{"method":"{method}","url":"http://127.0.0.1:{port}{path}","httpVersion":"HTTP/1.1","headers":[{{"name":"Host","value":"127.0.0.1:{port}"}}{content_type}],"bodySize":0{xml_body}}},
 "response":{{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[],"bodySize":3,"content":{{"size":3,"text":"ok\n"}}}}}}]}}}}"#
        );
        let file = self.root().join("flow.har");
        fs::write(&file, har).expect("har");
        let (exit, value) = self.json(&["flows", "import", &file.to_string_lossy()]);
        assert_eq!(exit, 0, "{value:#}");
        let (exit, value) = self.json(&["flows", "list", "--limit", "1"]);
        assert_eq!(exit, 0, "{value:#}");
        value["flows"][0]["id"].as_u64().expect("an id").to_string()
    }

    /// `scan start FLOW --checks CHECKS ...`, waited for: its result.
    fn scan(&self, flow: &str, checks: &str, extra: &[&str]) -> Value {
        let mut args = vec!["scan", "start", flow, "--checks", checks, "--oob-wait", "0"];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--wait", "--yes"]);
        let (exit, value) = self.json(&args);
        assert_eq!(exit, 0, "{value:#}");
        value["scan"].clone()
    }

    fn store(&self) -> teapot_store::annotate::Connection {
        let dir = teapot_store::project::ProjectDir::new(self.project());
        teapot_store::open::open_read(&dir).expect("open")
    }

    /// The findings of check `id`: (detail, evidence flows).
    fn findings(&self, id: &str) -> Vec<(Value, Vec<u64>)> {
        let conn = self.store();
        let mut stmt = conn
            .prepare("SELECT id, detail FROM findings WHERE check_id = ?1 ORDER BY id")
            .expect("prepare");
        let rows: Vec<(i64, String)> = stmt
            .query_map([id], |r| Ok((r.get(0)?, r.get(1)?)))
            .expect("query")
            .map(|r| r.expect("row"))
            .collect();
        rows.into_iter()
            .map(|(finding, detail)| {
                let mut ev = conn
                    .prepare(
                        "SELECT flow FROM finding_evidence WHERE finding = ?1 AND flow IS NOT NULL",
                    )
                    .expect("prepare");
                let flows = ev
                    .query_map([finding], |r| r.get::<_, i64>(0))
                    .expect("query")
                    .map(|r| u64::try_from(r.expect("row")).expect("flow"))
                    .collect();
                (serde_json::from_str(&detail).expect("detail"), flows)
            })
            .collect()
    }

    /// Every verdict: (check, protocol, verdict, late).
    fn verdicts(&self) -> Vec<(String, String, String, bool)> {
        let conn = self.store();
        let mut stmt = conn
            .prepare(
                "SELECT l.check_id, i.protocol, v.verdict, v.late FROM oob_verdicts v \
                 JOIN oob_labels l ON l.label = v.label \
                 JOIN oob_interactions i ON i.id = v.interaction ORDER BY i.id",
            )
            .expect("prepare");
        stmt.query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, i64>(3)? == 1))
        })
        .expect("query")
        .map(|r| r.expect("row"))
        .collect()
    }

    /// The flows a label's sends were recorded with.
    fn sends(&self) -> Vec<u64> {
        let conn = self.store();
        let mut stmt = conn
            .prepare("SELECT flow FROM oob_sends ORDER BY flow")
            .expect("prepare");
        stmt.query_map([], |r| r.get::<_, i64>(0))
            .expect("query")
            .map(|r| u64::try_from(r.expect("row")).expect("flow"))
            .collect()
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
    }
}

/// What every finding of a blind check holds: the label, a send that
/// carried it as evidence, and the interaction (from the target, after the
/// send), never the client secret.
fn assert_blind_finding(w: &World, oob: &Oob, check_id: &str, protocol: Option<&str>, late: bool) {
    let found = w.findings(check_id);
    assert_eq!(found.len(), 1, "{check_id}: {found:#?}");
    let (detail, evidence) = &found[0];
    let label = detail["label"].as_str().expect("label");
    assert_eq!(label.len(), 26, "{detail:#}");
    let sent = detail["sent"]["flow"].as_u64().expect("the send's flow");
    assert!(evidence.contains(&sent), "{evidence:?} {detail:#}");
    assert!(w.sends().contains(&sent));
    let interaction = &detail["interaction"];
    assert!(
        interaction["source"]
            .as_str()
            .is_some_and(|s| s.starts_with("127.0.0.2:")),
        "{detail:#}"
    );
    if let Some(protocol) = protocol {
        assert_eq!(interaction["protocol"], protocol, "{detail:#}");
    }
    assert_eq!(
        interaction["raw_sha256"].as_str().map(str::len),
        Some(64),
        "{detail:#}"
    );
    assert!(
        interaction["raw_len"].as_u64().is_some_and(|n| n > 0),
        "{detail:#}"
    );
    assert_eq!(detail["egress"], "127.0.0.1", "{detail:#}");
    assert_eq!(detail["late"], late, "{detail:#}");
    assert!(!detail.to_string().contains(&oob.secret));
}

/// The blind checks' result of a scan: (labels, sends, findings judged).
fn oob_of(scan: &Value) -> (u64, u64, u64) {
    let oob = &scan["oob"];
    assert_eq!(oob["state"], "ready", "{scan:#}");
    assert_eq!(oob["polled"], true, "{scan:#}");
    (
        oob["labels"].as_u64().expect("labels"),
        oob["sends"].as_u64().expect("sends"),
        oob["matched"]["findings"].as_u64().unwrap_or(0),
    )
}

#[test]
fn a_callback_from_the_target_after_the_send_is_the_blind_checks_finding_and_the_control_has_none()
{
    let oob = Oob::start();
    oob.callbacks_from(TARGET, false);
    let w = World::new(Some(&oob), "");

    // SSRF: a URL in the query is fetched.
    let flow = w.import(
        "GET",
        "/app/blind/fetch?url=https%3A%2F%2Fexample.test%2F",
        None,
    );
    let scan = w.scan(&flow, "ssrf.oob", &["--points", "query"]);
    let (labels, sends, findings) = oob_of(&scan);
    assert_eq!((labels, findings), (1, 1), "{scan:#}");
    assert!(sends >= 1, "{scan:#}");
    assert_blind_finding(&w, &oob, "ssrf.oob", Some("http"), false);

    // XXE: the external entity of the document is fetched.
    let flow = w.import(
        "POST",
        "/app/blind/xml",
        Some("<order><item>1</item></order>"),
    );
    let scan = w.scan(&flow, "xxe.oob", &["--methods", "all", "--points", "body"]);
    let (labels, _, findings) = oob_of(&scan);
    assert!(labels >= 1 && findings >= 1, "{scan:#}");
    let found = w.findings("xxe.oob");
    assert_ne!(found.len(), 0);
    assert_blind_finding_each(&w, &oob, "xxe.oob");

    // Command injection: the lookup of the label's name, and the fetch of
    // its URL, each judged a finding.
    let flow = w.import("GET", "/app/blind/lookup?host=example.test", None);
    let scan = w.scan(&flow, "cmdi.oob", &["--points", "query"]);
    let (labels, _, findings) = oob_of(&scan);
    assert_eq!((labels, findings), (1, 1), "{scan:#}");
    assert_blind_finding(&w, &oob, "cmdi.oob", None, false);
    let cmdi: Vec<_> = w
        .verdicts()
        .into_iter()
        .filter(|v| v.0 == "cmdi.oob")
        .collect();
    for protocol in ["dns", "http"] {
        assert!(
            cmdi.iter().any(|v| v.1 == protocol && v.2 == "finding"),
            "{protocol}: {cmdi:?}"
        );
    }

    // Template injection: the ESI include is fetched.
    let flow = w.import("GET", "/app/blind/greet?name=ana", None);
    let scan = w.scan(&flow, "ssti.oob", &["--points", "query"]);
    let (_, _, findings) = oob_of(&scan);
    assert_eq!(findings, 1, "{scan:#}");
    assert_blind_finding(&w, &oob, "ssti.oob", Some("http"), false);

    // The control takes the same payloads and calls nothing: labels and
    // sends, no interaction, no finding.
    let before =
        w.findings("ssrf.oob").len() + w.findings("cmdi.oob").len() + w.findings("ssti.oob").len();
    let made = blind::made();
    let flow = w.import(
        "GET",
        "/app/blind/safe?url=https%3A%2F%2Fexample.test%2F",
        None,
    );
    let scan = w.scan(&flow, "ssrf.oob,cmdi.oob,ssti.oob", &["--points", "query"]);
    let (labels, sends, findings) = oob_of(&scan);
    assert!(labels >= 3 && sends >= 3, "{scan:#}");
    assert_eq!(findings, 0, "{scan:#}");
    assert_eq!(scan["oob"]["matched"]["judged"], 0, "{scan:#}");
    assert_eq!(blind::made(), made);
    let after =
        w.findings("ssrf.oob").len() + w.findings("cmdi.oob").len() + w.findings("ssti.oob").len();
    assert_eq!(before, after);
}

/// Each finding of `check_id` is a blind one (an XML body has a point per
/// element, each with its own label).
fn assert_blind_finding_each(w: &World, oob: &Oob, check_id: &str) {
    for (detail, evidence) in w.findings(check_id) {
        let sent = detail["sent"]["flow"].as_u64().expect("the send's flow");
        assert!(evidence.contains(&sent), "{detail:#}");
        assert_eq!(detail["interaction"]["protocol"], "http", "{detail:#}");
        assert!(
            detail["interaction"]["source"]
                .as_str()
                .is_some_and(|s| s.starts_with("127.0.0.2:")),
            "{detail:#}"
        );
        assert_eq!(detail["late"], false);
        assert!(!detail.to_string().contains(&oob.secret));
    }
}

/// A check that gives the label out hex-encoded first (not a send of the
/// label as recorded), then as it is: the fixture calls back on the first.
const EARLY: &str = r#"
local t = require("teapot")
local function hex(s)
  return (s:gsub(".", function(c) return string.format("%02x", string.byte(c)) end))
end
t.check.active{
  id = "lab.oob-early",
  title = "A label given out before its recorded send",
  severity = "high",
  confidence = "firm",
  description = "test",
  remediation = "test",
  profile = "standard",
  points = { "query" },
  payloads = { quick = 2, standard = 2, thorough = 2 },
  baselines = 0,
  oob = true,
  run = function(ctx)
    local cb = ctx:oob()
    if cb.refused then error(cb.refused) end
    ctx:send(ctx.point:with(hex(cb.http)))
    ctx:send(ctx.point:with(cb.http))
  end,
}
"#;

#[test]
fn a_callback_from_teapots_own_address_or_before_the_send_is_no_finding() {
    let oob = Oob::start();
    let w = World::new(Some(&oob), EARLY);

    // From the engine's own address: own egress.
    oob.callbacks_from(ENGINE, false);
    let flow = w.import(
        "GET",
        "/app/blind/fetch?url=https%3A%2F%2Fexample.test%2F",
        None,
    );
    let scan = w.scan(&flow, "ssrf.oob", &["--points", "query"]);
    let (labels, sends, findings) = oob_of(&scan);
    assert_eq!((labels, findings), (1, 0), "{scan:#}");
    assert!(sends >= 1);
    assert!(
        scan["oob"]["matched"]["own_egress"]
            .as_u64()
            .is_some_and(|n| n >= 1),
        "{scan:#}"
    );
    assert_eq!(w.findings("ssrf.oob").len(), 0);

    // From the target, before the first send that carried the label as
    // recorded: before the send.
    oob.callbacks_from(TARGET, false);
    let flow = w.import("GET", "/app/blind/fetchhex?u=00", None);
    let scan = w.scan(&flow, "lab.oob-early", &["--points", "query"]);
    let (labels, sends, findings) = oob_of(&scan);
    assert_eq!((labels, sends, findings), (1, 1, 0), "{scan:#}");
    assert_eq!(scan["oob"]["matched"]["before_send"], 1, "{scan:#}");
    assert_eq!(w.findings("lab.oob-early").len(), 0);
    let verdicts = w.verdicts();
    assert!(verdicts.iter().all(|v| v.2 != "finding"), "{verdicts:?}");
}

#[test]
fn a_callback_after_the_scan_is_a_late_finding_at_the_next_poll() {
    let oob = Oob::start();
    oob.callbacks_from(TARGET, true);
    let w = World::new(Some(&oob), "");
    let flow = w.import(
        "GET",
        "/app/blind/fetch?url=https%3A%2F%2Fexample.test%2F",
        None,
    );
    let scan = w.scan(&flow, "ssrf.oob", &["--points", "query"]);
    let (labels, _, findings) = oob_of(&scan);
    assert_eq!((labels, findings), (1, 0), "{scan:#}");
    assert_eq!(scan["oob"]["matched"]["judged"], 0, "{scan:#}");
    assert_eq!(w.findings("ssrf.oob").len(), 0);

    // The target calls back now, after the scan ended.
    assert!(blind::flush() >= 1);
    let (exit, polled) = w.json(&["oob", "poll"]);
    assert_eq!(exit, 0, "{polled:#}");
    let blind_tally = &polled["polled"]["blind"];
    assert_eq!(blind_tally["findings"], 1, "{polled:#}");
    assert_eq!(blind_tally["late"], 1, "{polled:#}");
    assert_blind_finding(&w, &oob, "ssrf.oob", Some("http"), true);

    // Judged once: another poll records nothing more.
    let (exit, again) = w.json(&["oob", "poll"]);
    assert_eq!(exit, 0, "{again:#}");
    assert!(again["polled"]["blind"].is_null(), "{again:#}");
    assert_eq!(w.findings("ssrf.oob").len(), 1);
}

#[test]
fn without_an_oob_server_the_blind_checks_are_not_planned_and_the_result_says_why() {
    let w = World::new(None, "");
    let flow = w.import(
        "GET",
        "/app/blind/fetch?url=https%3A%2F%2Fexample.test%2F",
        None,
    );
    // Named alone: nothing to run, and the refusal says why (exit 1).
    let (exit, value) = w.json(&[
        "scan", "start", &flow, "--checks", "ssrf.oob", "--points", "query", "--wait", "--yes",
    ]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "oob-not-configured", "{value:#}");
    assert!(
        value["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("ssrf.oob")),
        "{value:#}"
    );
    // Beside a check that runs: the scan runs it, and its result says why
    // the blind one did not.
    let (exit, value) = w.json(&[
        "scan",
        "start",
        &flow,
        "--checks",
        "ssrf.oob,xss.reflected",
        "--points",
        "query",
        "--oob-wait",
        "0",
        "--wait",
        "--yes",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let scan = &value["scan"];
    assert_eq!(scan["oob"]["state"], "not-configured", "{scan:#}");
    assert_eq!(scan["oob"]["reason"], "oob-not-configured", "{scan:#}");
    assert_eq!(
        scan["oob"]["checks"],
        serde_json::json!(["ssrf.oob"]),
        "{scan:#}"
    );
    assert_eq!(scan["oob"]["labels"], 0, "{scan:#}");
    let advice = value["advice"].as_array().expect("advice");
    assert!(
        advice.iter().any(|a| a["type"] == "oob-not-planned"),
        "{advice:#?}"
    );
    assert_eq!(w.findings("ssrf.oob").len(), 0);
    assert!(
        w.store()
            .prepare("SELECT 1 FROM oob_labels")
            .expect("prepare")
            .query([])
            .expect("query")
            .next()
            .expect("row")
            .is_none()
    );
}

/// The addresses here are loopback: the fixtures refuse any other.
#[test]
fn the_fixtures_refuse_an_address_that_is_not_loopback() {
    let outside: SocketAddr = "192.0.2.1:80".parse().expect("addr");
    assert!(
        blind::configure(Some(Blind {
            allow: vec![outside],
            dns: None,
            from: TARGET,
            defer: false,
        }))
        .is_err()
    );
}
