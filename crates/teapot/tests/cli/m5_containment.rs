//! The pass ceiling half of the M5 budget and containment suite. Owner:
//! bn-1rt2 (M5, notes/m5-layout.md); the rest of the suite is
//! `crates/teapot-engine/tests/lab/m5_containment.rs`, which runs the engine
//! in the test process, where a pass ceiling would write hallpass's witness
//! into the user's own state directory. Here the binary runs with a home of
//! its own, so the pass's ceiling is real.
//!
//! For `scan start`, `fuzz start`, `flows minimise` and `findings repro
//! --verify` (and `flows race`, whose whole size must fit): the ceiling of
//! the pass holds exactly at the testbed's own counter, and a refused
//! request (out of scope) and a dry run cost no unit: the same ceiling
//! still gives its last request afterwards.

use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Output;

use serde_json::Value;
use teapot_testbed::server::Testbed;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::authz_compare::teapot_command;
use crate::exit_codes::{code, stderr, stdout};

const PAGE: &str = "/app/vuln/xss/html?page=1";

/// The scan's lab checks: one sends 300 payloads, one reports a finding with
/// a `verify` condition.
const CHECKS: &str = r#"local t = require("teapot")
t.check.active{
  id = "lab.many", title = "Sends many", severity = "info", payloads = 300,
  points = { "query" },
  run = function(ctx)
    for i = 1, 300 do ctx:send(ctx.point:with("m" .. i)) end
    return {}
  end,
}
t.check.active{
  id = "lab.verify", title = "Reports with a condition", severity = "medium", payloads = 1,
  points = { "query" },
  run = function(ctx)
    local r = ctx:send(ctx.point:with("v1"))
    ctx:report{ confidence = "firm", evidence = { r },
                detail = { verify = "status:" .. r.status } }
    return {}
  end,
}
"#;

struct World {
    tmp: tempfile::TempDir,
    testbed: Testbed,
}

impl World {
    /// A project and an engine under a pass for the testbed with a requests
    /// ceiling of `ceiling`, the testbed in scope.
    fn new(ceiling: u64) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "config/teapot/scripts"] {
            fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        fs::write(tmp.path().join("config/teapot/scripts/lab.lua"), CHECKS).expect("script");
        let testbed = Testbed::start().expect("testbed");
        let w = Self { tmp, testbed };
        let out = w.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        w.write_pass(ceiling);
        let (exit, value) = w.json(&[
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--pass",
            &w.pass_path().to_string_lossy(),
        ]);
        assert_eq!(exit, 0, "{value:#}");
        let (exit, value) = w.json(&["scope", "add", "127.0.0.1"]);
        assert_eq!(exit, 0, "{value:#}");
        w
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn project(&self) -> PathBuf {
        self.root().join("p")
    }

    fn pass_path(&self) -> PathBuf {
        self.root().join("engagement.pass.toml")
    }

    fn port(&self) -> u16 {
        self.testbed.http_addr().port()
    }

    fn write_pass(&self, ceiling: u64) {
        let stamp = |at: OffsetDateTime| {
            at.replace_nanosecond(0)
                .expect("ns")
                .format(&Rfc3339)
                .expect("format")
        };
        let now = OffsetDateTime::now_utc();
        let text = format!(
            "format = 1\nid = \"teapot-m5-containment-cli\"\nname = \"teapot m5 containment cli tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-1rt2\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"testbed\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = [{}]\n\n\
             [ceilings]\nrequests = {ceiling}\n",
            stamp(now - time::Duration::hours(1)),
            stamp(now + time::Duration::days(1)),
            self.port(),
        );
        let path = self.pass_path();
        fs::write(&path, text).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    fn run(&self, args: &[&str]) -> Output {
        teapot_command(self.root(), &self.project(), args)
            .output()
            .expect("teapot runs")
    }

    /// With `--json`: the exit code and the envelope.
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
        let value = serde_json::from_str(last).unwrap_or_else(|e| {
            panic!(
                "not JSON ({e}): stdout {} stderr {}",
                stdout(&out),
                stderr(&out)
            )
        });
        (code(&out), value)
    }

    /// A flow of `GET path` with `n` removable headers, imported from a HAR:
    /// nothing is sent to record it.
    fn import(&self, path: &str, noise: usize) -> String {
        let port = self.port();
        let mut headers = format!(r#"{{"name":"Host","value":"127.0.0.1:{port}"}}"#);
        for i in 0..noise {
            let _ = write!(headers, r#",{{"name":"X-Noise-{i}","value":"v{i}"}}"#);
        }
        let har = format!(
            r#"{{"log":{{"version":"1.2","creator":{{"name":"t"}},"entries":[
{{"startedDateTime":"2026-11-19T10:00:00Z","request":{{"method":"GET","url":"http://127.0.0.1:{port}{path}","httpVersion":"HTTP/1.1","headers":[{headers}],"bodySize":0}},
 "response":{{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[{{"name":"Content-Type","value":"text/html"}}],"bodySize":2,"content":{{"size":2,"mimeType":"text/html","text":"ok"}}}}}}]}}}}"#
        );
        let n = fs::read_dir(self.root()).map_or(0, |d| d.flatten().count());
        let file = self.root().join(format!("flow-{n}.har"));
        fs::write(&file, har).expect("har");
        let (exit, value) = self.json(&["flows", "import", &file.to_string_lossy()]);
        assert_eq!(exit, 0, "{value:#}");
        value["import"]["last_flow"]
            .as_u64()
            .unwrap_or_else(|| panic!("a flow id in {value:#}"))
            .to_string()
    }

    /// Requests the testbed read: its own counter.
    fn seen(&self) -> u64 {
        self.testbed.recorder().request_count()
    }

    /// Every sender at `flow`, as each is asked to run in full.
    fn senders(flow: &str, noisy: &str) -> Vec<(&'static str, Vec<String>)> {
        let words = |line: &[&str]| line.iter().map(|w| (*w).to_owned()).collect::<Vec<_>>();
        vec![
            (
                "scan",
                words(&[
                    "scan", "start", flow, "--checks", "lab.many", "--wait", "--yes",
                ]),
            ),
            (
                "fuzz",
                words(&[
                    "fuzz",
                    "start",
                    flow,
                    "--at",
                    "query:page",
                    "--payloads",
                    "range:1-200",
                    "--baseline",
                    "0",
                    "--wait",
                    "--yes",
                ]),
            ),
            (
                "race",
                words(&["flows", "race", flow, "--times", "20", "--yes"]),
            ),
            ("minimise", words(&["flows", "minimise", noisy, "--yes"])),
        ]
    }

    fn ask(&self, line: &[String]) -> (i32, Value) {
        let words: Vec<&str> = line.iter().map(String::as_str).collect();
        self.json(&words)
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
    }
}

/// A fuzz that would send far more than the pass allows sends exactly what it
/// allows; a scan over the ceiling is refused whole (and costs nothing), and
/// under `--max-requests` equal to the ceiling sends exactly the ceiling.
/// After either, every sender is refused and sends nothing.
#[test]
fn the_pass_ceiling_holds_exactly_for_scan_and_fuzz_and_then_refuses_every_sender() {
    for which in ["scan", "fuzz"] {
        let w = World::new(30);
        let flow = w.import(PAGE, 0);
        let noisy = w.import(PAGE, 12);
        let senders = World::senders(&flow, &noisy);
        let (_, line) = senders.iter().find(|(n, _)| *n == which).expect("a sender");
        if which == "scan" {
            let (exit, refused) = w.ask(line);
            assert_eq!(exit, 4, "{refused:#}");
            assert_eq!(refused["error"]["reason"], "ceiling-reached", "{refused:#}");
            assert_eq!(w.seen(), 0, "refused whole, nothing sent: {refused:#}");
            let mut capped = line.clone();
            capped.extend(["--max-requests".to_owned(), "30".to_owned()]);
            let (_, ended) = w.ask(&capped);
            assert_eq!(w.seen(), 30, "the scan sent the ceiling: {ended:#}");
        } else {
            let (_, ended) = w.ask(line);
            assert_eq!(w.seen(), 30, "the fuzz sent the ceiling: {ended:#}");
        }
        // The ceiling is spent: every sender is refused and sends nothing.
        for (name, line) in &senders {
            let (exit, refused) = w.ask(line);
            assert_ne!(exit, 0, "{which} then {name}: {refused:#}");
            assert_eq!(w.seen(), 30, "{which} then {name}: nothing more");
        }
    }
}

/// A minimisation under a ceiling of 4 sends 4.
#[test]
fn the_pass_ceiling_holds_exactly_for_a_minimisation() {
    let w = World::new(4);
    let noisy = w.import(PAGE, 12);
    let (_, ended) = w.json(&["flows", "minimise", &noisy, "--yes"]);
    assert_eq!(w.seen(), 4, "{ended:#}");
    let (exit, refused) = w.json(&["flows", "minimise", &noisy, "--yes"]);
    assert_ne!(exit, 0, "{refused:#}");
    assert_eq!(w.seen(), 4);
}

/// `findings repro --verify` is one unit: the one the ceiling still has is
/// sent, and the next is refused.
#[test]
fn the_pass_ceiling_holds_for_repro_verify() {
    let w = World::new(30);
    let flow = w.import(PAGE, 0);
    let (exit, scanned) = w.json(&[
        "scan",
        "start",
        &flow,
        "--checks",
        "lab.verify",
        "--wait",
        "--yes",
    ]);
    assert_eq!(exit, 0, "{scanned:#}");
    let spent = w.seen();
    assert!(spent > 0 && spent < 30, "{scanned:#}");
    let (exit, found) = w.json(&["findings", "list"]);
    assert_eq!(exit, 0, "{found:#}");
    let id = found["findings"]["rows"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["check"] == "lab.verify"))
        .and_then(|row| row["ids"][0].as_u64())
        .unwrap_or_else(|| panic!("a lab.verify finding in {found:#}"))
        .to_string();
    // Use the rest of the ceiling but one.
    let rest = 30 - spent - 1;
    let (_, fuzzed) = w.json(&[
        "fuzz",
        "start",
        &flow,
        "--at",
        "query:page",
        "--payloads",
        &format!("range:1-{rest}"),
        "--baseline",
        "0",
        "--wait",
        "--yes",
    ]);
    assert_eq!(w.seen(), 29, "{fuzzed:#}");
    let (exit, verified) = w.json(&["findings", "repro", &id, "--verify", "--yes"]);
    assert_eq!(exit, 0, "{verified:#}");
    assert_eq!(w.seen(), 30, "the last unit went to the verify");
    let (exit, refused) = w.json(&["findings", "repro", &id, "--verify", "--yes"]);
    assert_ne!(exit, 0, "{refused:#}");
    assert_eq!(w.seen(), 30, "a refusal sent nothing");
}

/// A refused request costs no unit and no budget: with the host out of
/// scope every sender is refused (and a dry run is made), then the host is
/// put back and the ceiling still gives all of its units.
#[test]
fn refusals_and_dry_runs_cost_no_unit() {
    let w = World::new(25);
    let flow = w.import(PAGE, 0);
    let noisy = w.import(PAGE, 12);
    let senders = World::senders(&flow, &noisy);
    // Dry runs.
    for (name, line) in &senders {
        let mut dry = line.clone();
        dry.push("--dry-run".to_owned());
        let (exit, said) = w.ask(&dry);
        assert_eq!(exit, 0, "{name} dry run: {said:#}");
        assert_eq!(w.seen(), 0, "{name}: a dry run sends nothing");
    }
    // Refusals.
    let (exit, value) = w.json(&["scope", "remove", "127.0.0.1"]);
    assert_eq!(exit, 0, "{value:#}");
    for (name, line) in &senders {
        let (exit, refused) = w.ask(line);
        assert_ne!(exit, 0, "{name} out of scope: {refused:#}");
        assert_eq!(w.seen(), 0, "{name}: out of scope sends nothing");
    }
    let (exit, value) = w.json(&["scope", "add", "127.0.0.1"]);
    assert_eq!(exit, 0, "{value:#}");
    // All 25 units are still there.
    let (_, fuzz) = senders
        .iter()
        .find(|(n, _)| *n == "fuzz")
        .map(|(_, l)| w.ask(l))
        .expect("fuzz");
    assert_eq!(w.seen(), 25, "{fuzz:#}");
}
