//! The M5 exit run on the real binary against the testbed.
//! Owner: bn-1vd4 (M5, notes/m5-layout.md, notes/m5-exit.md).
//!
//! One test, in the order the exit runs it (plan 11 M5, bn-142: "`teapot scan
//! start --wait` finds every planted issue with no false positives on the
//! clean pages or the jittery endpoint, inside its request budget; each
//! reproduction passes `--verify`; `flows race` finds the coupon race"), in a
//! world of its own: the built binary, a real engine on loopback under a pass
//! with a requests ceiling, the testbed in this process, sessions alice and
//! bob, private HOME and XDG directories.
//!
//! 0. History, as a person makes it: an HTTP crawl of the passive section
//!    (`/app/passive/`, no session: the catalogue gives each passive row's
//!    request, and none carries a credential it does not name) and of the
//!    active section (`/app/vuln/index`, as alice, so `authz.idor` has an
//!    owner to compare bob and anonymous against); then one `requests send`
//!    of each catalogue row no crawled page links (a form or JSON or XML
//!    body, a request header, the race section, the page the crawl avoids
//!    for its word `transfer`), with the catalogue's own benign request.
//!    The exposed files are not sent: nothing links them and the scan's
//!    directory probe is what must find them.
//! 1. `scan start --wait --profile standard --sessions alice,bob --methods
//!    all --yes --max-requests N` over that history: `completed`, and the
//!    findings of the project are the catalogue's (`catalogue::expected()`),
//!    exactly, as a multiset; nothing on a clean control or the jitter.
//! 2. The budget: the requests the testbed read during the scan equal the
//!    job's `sent`, `sent <= N`, and the pass ledger moved by exactly
//!    `sent` (units handed out), its blocks covering it.
//! 3. `findings repro <id> --verify --yes` of every finding: `reproduces`.
//! 4. `flows race <coupon> --times 20 --once --yes`: a `race.condition`
//!    finding; the safe coupon: one success and none.
//! 5. `findings export --as json|sarif|markdown`: each written and
//!    well-formed, every finding in it once.
//!
//! How the catalogue's rows are compared ([`key_of`], [`expected`]): the
//! catalogue's `point` is "a locator for people and tests, not the stored
//! `PointId` text" (`catalogue.rs`), so a stored point is translated into it
//! by fixed rules, and the endpoint stays exact:
//!
//! - `p1:query:q` is `request-query:q`; `p1:form:id` and `p1:json:$.host`
//!   are `request-body:id` and `request-body:$.host`; any `p1:xml:` point is
//!   `request-body:xml` (the catalogue names the XML body as a whole);
//!   `p1:header:X` is `request-header:x`;
//! - a response-body point is compared by its location only: the word after
//!   it is the check's label (`java`, `python`, a secret's fingerprint), and
//!   the catalogue writes `response-body:` or its own word (the multiset
//!   still tells two stack traces on one page from one);
//! - `exposed.files` reports a file from the endpoint whose directory it
//!   probed (`p1:path:N#.env`); its endpoint is the file, `detail.directory`
//!   followed by `detail.name`;
//! - an endpoint path drops a trailing slash (the shape does), and a
//!   `host_wide` row's endpoint is `/`.
//!
//! The catalogue rows that hold only over https are left out (the testbed
//! listener here is plain http; `teapot-lua`'s `check::bundled_passive_tests`
//! covers them on built flows), and so is the coupon race row, which step 4
//! shows. Wall time: see notes/m5-exit.md (the scan sends its requests one
//! at a time; `[jobs] rate` and `[writer] batch-ms` are set before the engine
//! starts, or each send waits for the writer's 50 ms batch).
//!
//! `M5X_KEEP=1` keeps the world (the engine running, its directory) for a
//! person to look at afterwards; `M5X_DUMP=DIR` writes the JSON of each step
//! there. Sends only to `127.0.0.1`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::Instant;

use serde_json::Value;
use teapot_testbed::catalogue::{self, Scheme};
use teapot_testbed::endpoints::app::active;
use teapot_testbed::server::Testbed;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::authz_compare::teapot_command;
use crate::exit_codes::{code, stderr, stdout};

/// The scan's request budget.
const N: u64 = 60_000;

/// The pass's requests ceiling.
const CEILING: u64 = 100_000;

struct World {
    tmp: tempfile::TempDir,
    testbed: Testbed,
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "config/teapot/scripts"] {
            fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let testbed = Testbed::start().expect("testbed");
        let w = Self { tmp, testbed };
        let out = w.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        // Read when the engine starts, so set before it does.
        for (key, value) in [("jobs.rate", "1000"), ("writer.batch-ms", "1")] {
            let out = w.run(&["config", "set", key, value]);
            assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        }
        for name in ["alice", "bob"] {
            let (exit, v) = w.json(&["sessions", "create", name, "--origin", &w.origin()]);
            assert_eq!(exit, 0, "{v:#}");
        }
        w.write_pass();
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

    fn origin(&self) -> String {
        format!("http://{}", self.testbed.http_addr())
    }

    fn url(&self, target: &str) -> String {
        format!("{}{target}", self.origin())
    }

    /// Requests the testbed has read.
    fn seen(&self) -> u64 {
        self.testbed.recorder().request_count()
    }

    fn write_pass(&self) {
        let stamp = |at: OffsetDateTime| {
            at.replace_nanosecond(0)
                .expect("ns")
                .format(&Rfc3339)
                .expect("format")
        };
        let now = OffsetDateTime::now_utc();
        let text = format!(
            "format = 1\nid = \"teapot-m5-exit\"\nname = \"teapot m5 exit\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-1vd4\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"testbed\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = [{}]\n\n\
             [ceilings]\nrequests = {CEILING}\n",
            stamp(now - time::Duration::hours(1)),
            stamp(now + time::Duration::days(1)),
            self.testbed.http_addr().port(),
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

    /// With `--json`: the exit code and the envelope (stdout on exit 0 or 3).
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        let text = if matches!(code(&out), 0 | 3) {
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

    /// `args` with `--json`, which must exit 0.
    fn ok(&self, args: &[&str]) -> Value {
        let (exit, value) = self.json(args);
        assert_eq!(exit, 0, "{args:?}: {value:#}");
        value
    }

    /// The pass's requests ledger as the engine reports it.
    fn ledger(&self) -> Value {
        self.ok(&["proxy", "status"])["proxy"]["health"]["requests"].clone()
    }

    /// One request a person makes before the scan: `requests send`.
    fn send(
        &self,
        session: &str,
        method: &str,
        target: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) {
        let mut args: Vec<String> = ["requests", "send", method]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        args.push(self.url(target));
        args.extend(["--session".to_owned(), session.to_owned()]);
        for (name, value) in headers {
            args.push("--header".to_owned());
            args.push(format!("{name}: {value}"));
        }
        if !body.is_empty() {
            args.extend(["--body".to_owned(), body.to_owned()]);
        }
        if !matches!(method, "GET" | "HEAD") {
            args.push("--yes".to_owned());
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.ok(&refs);
    }

    /// A flow of `method target` imported from a HAR: nothing is sent.
    fn import(&self, method: &str, target: &str) -> u64 {
        let authority = self.testbed.http_addr().to_string();
        let har = format!(
            r#"{{"log":{{"version":"1.2","creator":{{"name":"t"}},"entries":[
{{"startedDateTime":"2026-11-19T10:00:00Z","request":{{"method":"{method}","url":"http://{authority}{target}","httpVersion":"HTTP/1.1","headers":[{{"name":"Host","value":"{authority}"}}],"bodySize":0}},
 "response":{{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[],"bodySize":2,"content":{{"size":2,"text":"ok"}}}}}}]}}}}"#
        );
        let name = target.replace('/', "_");
        let file = self.root().join(format!("{name}.har"));
        fs::write(&file, har).expect("har");
        self.ok(&["flows", "import", &file.to_string_lossy()]);
        self.ok(&["flows", "list", "--limit", "1"])["flows"][0]["id"]
            .as_u64()
            .expect("an imported flow")
    }

    /// `findings export --as <format>` into the world's directory: the
    /// result and the file's text.
    fn export(&self, format: &str, file: &str) -> (Value, String) {
        let out = self.root().join(file);
        let v = self.ok(&[
            "findings",
            "export",
            "--as",
            format,
            "--state",
            "all",
            "--output",
            &out.to_string_lossy(),
        ]);
        (v, fs::read_to_string(&out).expect("the export"))
    }
}

impl Drop for World {
    fn drop(&mut self) {
        if std::env::var_os("M5X_KEEP").is_some() {
            let tmp = std::mem::replace(&mut self.tmp, tempfile::tempdir().expect("tempdir"));
            eprintln!("kept: {}", tmp.keep().display());
            return;
        }
        let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
    }
}

fn dump(name: &str, v: &Value) {
    let Ok(dir) = std::env::var("M5X_DUMP") else {
        return;
    };
    let dir = Path::new(&dir);
    fs::create_dir_all(dir).expect("dump dir");
    let mut f = fs::File::create(dir.join(format!("{name}.json"))).expect("dump");
    writeln!(f, "{v:#}").expect("write");
}

/// A target with every query value that is not plain letters, digits or
/// `-` replaced by `tea`: the benign request a person makes to a page whose
/// catalogue row carries the payload in its query.
fn benign(target: &str) -> String {
    let Some((path, query)) = target.split_once('?') else {
        return target.to_owned();
    };
    let pairs: Vec<String> = query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) if !v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') => {
                format!("{k}=tea")
            }
            _ => pair.to_owned(),
        })
        .collect();
    format!("{path}?{}", pairs.join("&"))
}

fn path_of(target: &str) -> &str {
    target.split_once('?').map_or(target, |(p, _)| p)
}

/// An endpoint path as the shape keeps it: no trailing slash but on `/`.
fn shaped(path: &str) -> String {
    let trimmed = path_of(path).trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// A catalogue locator as compared: a response-body point by its location.
fn locator(point: &str) -> String {
    if point.starts_with("response-body:") {
        "response-body:".to_owned()
    } else {
        point.to_owned()
    }
}

/// (check id, method, endpoint path, point) of a finding or a catalogue row.
type Key = (String, String, String, String);

/// The catalogue's findings the scan must report, exactly, with how many
/// times each key is there.
fn expected() -> BTreeMap<Key, usize> {
    let mut out = BTreeMap::new();
    for p in catalogue::expected() {
        // The testbed is plain http here: these hold only over https.
        // `flows race --once` reports the coupon race, not the scan (step 4).
        if p.scheme != Scheme::Any || p.key == "race-coupon" {
            continue;
        }
        let path = if p.host_wide {
            "/".to_owned()
        } else {
            shaped(p.path)
        };
        let key = (
            p.check.to_owned(),
            p.method.to_owned(),
            path,
            locator(p.point),
        );
        *out.entry(key).or_insert(0) += 1;
    }
    out
}

/// A finding (`findings show --json`) as a catalogue key.
fn key_of(shown: &Value) -> Key {
    let f = &shown["finding"];
    let text = |v: &Value| v.as_str().unwrap_or_default().to_owned();
    let check = text(&f["check"]);
    let mut path = shaped(&text(&f["endpoint"]["path"]));
    let stored = text(&f["point"]["id"]);
    let point = match stored.strip_prefix("p1:").and_then(|p| p.split_once(':')) {
        Some(("query", name)) => format!("request-query:{name}"),
        Some(("form" | "json", name)) => format!("request-body:{name}"),
        Some(("xml", _)) => "request-body:xml".to_owned(),
        Some(("header", name)) => format!("request-header:{}", name.to_lowercase()),
        Some(("path", _)) if check == "exposed.files" => {
            path = shaped(&format!(
                "{}{}",
                text(&f["detail"]["directory"]),
                text(&f["detail"]["name"])
            ));
            "response-body:".to_owned()
        }
        _ => locator(&stored),
    };
    (check, text(&f["endpoint"]["method"]), path, point)
}

/// The keys of `have` that are not in `want` as often, each with how many.
fn surplus(have: &BTreeMap<Key, usize>, want: &BTreeMap<Key, usize>) -> Vec<(Key, usize)> {
    have.iter()
        .filter_map(|(k, n)| {
            let w = want.get(k).copied().unwrap_or(0);
            (*n > w).then(|| (k.clone(), n - w))
        })
        .collect()
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the exit sequence in one engine, in the order the exit runs it"
)]
fn the_m5_exit_scan_finds_the_catalogue_inside_its_budget_and_every_finding_reproduces() {
    let w = World::new();
    let began = Instant::now();
    let mut failed = String::new();

    // ---- 0. history: two crawls, and the requests a person makes ------------------
    for (seed, session) in [("/app/passive/", "none"), ("/app/vuln/index", "alice")] {
        let crawl = w.ok(&[
            "crawl",
            "start",
            &w.url(seed),
            "--mode",
            "http",
            "--session",
            session,
            "--wait",
            "--yes",
        ]);
        assert_eq!(crawl["crawl"]["state"], "completed", "{crawl:#}");
        dump(&format!("crawl{}", seed.replace('/', "_")), &crawl);
    }
    let listed = w.ok(&["flows", "list", "--limit", "1000"]);
    let crawled: BTreeSet<(String, String)> = listed["flows"]
        .as_array()
        .expect("flows")
        .iter()
        .map(|f| {
            let text = |k: &str| f[k].as_str().unwrap_or_default().to_owned();
            (text("method"), text("path"))
        })
        .collect();
    let reached = |method: &str, target: &str| {
        crawled.contains(&(method.to_owned(), path_of(target).to_owned()))
    };
    let mut by_hand: Vec<String> = Vec::new();
    // The active rows and their controls, as alice: each one's benign request
    // when no crawled page links it (a body, a header). Not the exposed files.
    for (method, family, r) in active::CASES
        .iter()
        .map(|c| {
            (
                c.method,
                c.check.split('.').next().unwrap_or_default(),
                c.request,
            )
        })
        .chain(
            active::CONTROLS
                .iter()
                .map(|c| (c.method, c.family, c.request)),
        )
    {
        if family == "exposed" || (reached(method, r.target) && r.headers.is_empty()) {
            continue;
        }
        let mut headers = r.headers.to_vec();
        if !r.content_type.is_empty() {
            headers.push(("Content-Type", r.content_type));
        }
        w.send("alice", method, r.target, &headers, r.body);
        by_hand.push(format!("alice {method} {}", r.target));
    }
    // Every other row (passive, race) with no session, exactly as the
    // catalogue gives it: its page when no crawl reached it or the row needs
    // a request header. A state-changing row is not history (the coupons are
    // raced in step 4).
    let active_path = |path: &str| path.starts_with("/app/vuln/");
    let rows = catalogue::expected()
        .into_iter()
        .map(|p| (p.method, p.path, p.request))
        .chain(
            catalogue::clean()
                .into_iter()
                .map(|c| (c.method, c.path, c.request)),
        );
    for (method, target, headers) in rows {
        if method != "GET" || active_path(target) || (reached(method, target) && headers.is_empty())
        {
            continue;
        }
        let target = benign(target);
        let line = format!("none {method} {target}");
        if !by_hand.contains(&line) {
            w.send("none", method, &target, headers, "");
            by_hand.push(line);
        }
    }
    // An endpoint that echoes any Origin is told from an allowlist only by a
    // second, different origin (`passive::EXPECTED`, `cors/reflect`).
    w.send(
        "none",
        "GET",
        "/app/passive/cors/reflect",
        &[("Origin", "https://evil-two.teapot.test")],
        "",
    );
    let history = began.elapsed();

    // ---- 1. the scan -----------------------------------------------------------------
    let budget = N.to_string();
    let scan_args = [
        "scan",
        "start",
        "--profile",
        "standard",
        "--sessions",
        "alice,bob",
        "--methods",
        "all",
        "--yes",
        "--max-requests",
        &budget,
    ];
    let mut dry = scan_args.to_vec();
    dry.push("--dry-run");
    let planned = w.ok(&dry);
    dump("dry", &planned);
    let ledger_before = w.ledger();
    let before = w.seen();
    let clock = Instant::now();
    let mut waited = scan_args.to_vec();
    waited.push("--wait");
    let (exit, scan) = w.json(&waited);
    let scan_time = clock.elapsed();
    let peer = w.seen() - before;
    let ledger_after = w.ledger();
    dump("scan", &scan);
    dump("ledger", &serde_json::json!([ledger_before, ledger_after]));
    let job = &scan["scan"];
    let sent = job["sent"].as_u64().expect("sent");
    if exit != 0 || job["state"] != "completed" {
        let _ = writeln!(failed, "scan: exit {exit}, state {}", job["state"]);
    }

    let rows = w.ok(&[
        "findings",
        "list",
        "--ungrouped",
        "--state",
        "all",
        "--limit",
        "1000",
    ]);
    let mut found: BTreeMap<Key, usize> = BTreeMap::new();
    let mut ids: BTreeMap<Key, Vec<u64>> = BTreeMap::new();
    let mut shown = Vec::new();
    for r in rows["findings"]["rows"].as_array().expect("rows") {
        let id = r["id"].as_u64().expect("id");
        let one = w.ok(&["findings", "show", &id.to_string()]);
        let key = key_of(&one);
        *found.entry(key.clone()).or_insert(0) += 1;
        ids.entry(key).or_default().push(id);
        shown.push(one);
    }
    dump("findings", &Value::Array(shown));
    let want = expected();
    let missing = surplus(&want, &found);
    let extra = surplus(&found, &want);
    for (k, n) in &missing {
        let _ = writeln!(failed, "missing x{n}: {k:?}");
    }
    for (k, n) in &extra {
        let _ = writeln!(failed, "extra x{n}: {k:?} (findings {:?})", ids[k]);
    }
    // Explicitly: nothing on a clean control, the jitter among them.
    for c in catalogue::clean() {
        let on = |k: &Key| k.1 == c.method && k.2 == shaped(c.path);
        for (k, n) in found.iter().filter(|(k, _)| on(k)) {
            let _ = writeln!(failed, "on the clean control {}: x{n} {k:?}", c.key);
        }
    }

    // ---- 2. the budget ---------------------------------------------------------------
    let num = |v: &Value, k: &str| v[k].as_u64().unwrap_or_else(|| panic!("{k}: {v:#}"));
    if peer != sent || sent > N {
        let _ = writeln!(failed, "budget: testbed {peer}, sent {sent}, N {N}");
    }
    let handed = num(&ledger_after, "handed") - num(&ledger_before, "handed");
    let drawn = num(&ledger_after, "drawn") - num(&ledger_before, "drawn");
    if handed != sent
        || num(&ledger_before, "in_hand") + drawn != sent + num(&ledger_after, "in_hand")
        || num(&ledger_after, "spent") != num(&ledger_after, "handed")
    {
        let _ = writeln!(
            failed,
            "ledger: handed {handed}, drawn {drawn}, sent {sent}: {ledger_before} {ledger_after}"
        );
    }

    // ---- 3. every finding's reproduction ---------------------------------------------
    let clock = Instant::now();
    let mut verdicts: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for id in ids.values().flatten() {
        let (_, v) = w.json(&["findings", "repro", &id.to_string(), "--verify", "--yes"]);
        let verdict = v["repro"]["verify"]["verdict"]
            .as_str()
            .map_or_else(|| format!("error: {v}"), ToOwned::to_owned);
        verdicts.entry(verdict).or_default().push(*id);
    }
    let repro_time = clock.elapsed();
    for (verdict, list) in verdicts.iter().filter(|(v, _)| *v != "reproduces") {
        let _ = writeln!(failed, "repro --verify {verdict}: findings {list:?}");
    }

    // ---- 4. the coupon race ----------------------------------------------------------
    let race = |target: &str| {
        let flow = w.import("POST", target);
        w.ok(&[
            "flows",
            "race",
            &flow.to_string(),
            "--times",
            "20",
            "--once",
            "--yes",
        ])
    };
    let raced = race("/app/race/coupon/EXIT-1/redeem");
    dump("race", &raced);
    let hot = &raced["raced"];
    if hot["finding"]["check"] != "race.condition" || num(hot, "successes") < 2 {
        let _ = writeln!(failed, "race: {raced}");
    }
    let control = race("/app/race/safe-coupon/EXIT-1/redeem");
    dump("race-safe", &control);
    let cold = &control["raced"];
    if !cold["finding"].is_null() || num(cold, "successes") != 1 {
        let _ = writeln!(failed, "safe coupon: {control}");
    }

    // ---- 5. the exports --------------------------------------------------------------
    let total = w.ok(&["findings", "list", "--state", "all", "--ungrouped"])["findings"]["total"]
        .as_u64()
        .expect("total");
    let (json, text) = w.export("json", "exit.json");
    dump("export-json", &json);
    let parsed: Value = serde_json::from_str(&text).expect("the JSON export parses");
    let listed = parsed["findings"].as_array().map_or(0, Vec::len);
    if json["export"]["findings"] != total || listed as u64 != total {
        let _ = writeln!(failed, "json export: {listed} of {total}: {json}");
    }
    let (sarif, text) = w.export("sarif", "exit.sarif");
    dump("export-sarif", &sarif);
    let parsed: Value = serde_json::from_str(&text).expect("the SARIF export parses");
    let results = parsed["runs"][0]["results"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let prints: BTreeSet<String> = results
        .iter()
        .map(|r| r["partialFingerprints"].to_string())
        .collect();
    if parsed["version"] != "2.1.0"
        || results.len() as u64 != total
        || prints.len() != results.len()
    {
        let _ = writeln!(
            failed,
            "sarif export: version {}, {} results, {} fingerprints, {total} findings",
            parsed["version"],
            results.len(),
            prints.len()
        );
    }
    let (markdown, text) = w.export("markdown", "exit.md");
    dump("export-markdown", &markdown);
    let headed = text.lines().filter(|l| l.starts_with("### ")).count();
    if markdown["export"]["findings"] != total
        || !text.contains("\n# Findings report\n")
        || headed as u64 != total
    {
        let _ = writeln!(failed, "markdown export: {markdown}");
    }

    eprintln!(
        "m5 exit: history {history:?}, scan {scan_time:?} (sent {sent}, testbed {peer}, N {N}), \
         repro {repro_time:?}, total {:?}; findings {total}; by hand {}",
        began.elapsed(),
        by_hand.len()
    );
    assert!(failed.is_empty(), "the M5 exit differs:\n{failed}");
}
