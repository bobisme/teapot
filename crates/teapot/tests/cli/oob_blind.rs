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
//!
//! bn-76hd: that each run sends its path-fetch control before its first
//! payload and every payload carries it too, that a path that fetches every
//! URL (`/app/blind/unfurl`) makes the point `path-fetch` with no finding,
//! that an intermediary that reads only an XML body, only a JSON body or
//! only the headers sees the control there and gives no finding (review
//! th-366m2l), that a control called after the payload keeps the point
//! pending and then makes it `path-fetch` (review th-3jbqc1), that a genuine
//! callback becomes a finding at the first collection after its window, that
//! a callback from teapot's own address is shown as `source-excluded` and the
//! result says the target shares teapot's egress, and that a callback after
//! `--oob-window` is no finding.
//!
//! The server runs with 1 s read and idle timeouts, so its
//! storage delay (`teapot_engine::oob_blind`, "Deciding") is 3 s and a
//! point with a 5 s window is decided about 8 s after its first send: long
//! after a scan here ends, so its points are pending at its end.

use std::fmt::Write as _;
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

/// bn-2xo4j: the points, window and wait of a scan that decides its points
/// at its own end. A fixture calls back while it handles the request, so a
/// callback comes within milliseconds of its send: a 3 s window is never
/// what such a test judges, however loaded the machine. The wait only
/// bounds the end, which stops as soon as every point can be decided (the
/// window, the 3 s storage delay and the mint's clock spread after the
/// first send), so 30 s costs nothing unless the machine is slow, and then
/// it keeps the outcome fixed. A test of the window or the wait themselves
/// gives its own.
const DECIDE_AT_END: [&str; 6] = ["--points", "query", "--oob-window", "3", "--oob-wait", "30"];

/// bn-221tp: an `--oob-window` that cannot run out while a test runs (an
/// hour). A test that needs a point still undecided at some moment scans with
/// it, so no scan, poll or command races the window; the test then closes the
/// window itself, with [`World::close_windows`].
const OPEN_WINDOW: &str = "3600";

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
        // Short timeouts: a short storage delay, so a point is decided
        // seconds after its window.
        let mut limits = Limits::default();
        limits.http.read_timeout = std::time::Duration::from_secs(1);
        limits.http.idle_timeout = std::time::Duration::from_secs(1);
        // A guard only: with no HTTPS listener it is not part of the storage
        // delay, and a loaded machine needs more than 1 s for a handshake.
        limits.handshake_timeout = std::time::Duration::from_secs(60);
        let config = Config {
            data,
            http: "127.0.0.1:0".parse().expect("addr"),
            api: "127.0.0.1:0".parse().expect("addr"),
            public_http: None,
            limits,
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
            secret: secret.expose_secret().to_owned(),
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
        self.import_with(method, path, xml.map(|x| ("application/xml", x)), &[])
    }

    /// As [`World::import`], with a body of any type and more headers.
    fn import_with(
        &self,
        method: &str,
        path: &str,
        body: Option<(&str, &str)>,
        headers: &[(&str, &str)],
    ) -> String {
        let port = self.port();
        let xml_body = body.map_or_else(String::new, |(mime, text)| {
            format!(
                r#","postData":{{"mimeType":{},"text":{}}}"#,
                Value::from(mime),
                Value::from(text)
            )
        });
        let content_type = body.map(|(mime, _)| ("Content-Type", mime));
        let mut rows = String::new();
        for (name, value) in content_type.iter().chain(headers) {
            write!(
                rows,
                r#",{{"name":{},"value":{}}}"#,
                Value::from(*name),
                Value::from(*value)
            )
            .expect("a String takes every write");
        }
        let content_type = rows;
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
        self.scan_reply(flow, checks, extra)["scan"].clone()
    }

    /// As [`World::scan`], the whole reply (its advice too), with
    /// `--oob-wait 0` unless `extra` gives a wait. A scan that ends with a
    /// point not decided yet (its window and the storage delay had not
    /// passed, whether or not a callback came) is incomplete
    /// (`oob-pending`), so its `--wait` fails the `incomplete` gate (exit
    /// 3); any other exits 0. A pending callback is always of such a point.
    fn scan_reply(&self, flow: &str, checks: &str, extra: &[&str]) -> Value {
        let mut args = extra.to_vec();
        if !extra.contains(&"--oob-wait") {
            args.extend_from_slice(&["--oob-wait", "0"]);
        }
        let (exit, value) = self.scan_exit(flow, checks, &args);
        let scan = &value["scan"];
        let undecided = scan["oob"]["undecided"].as_u64().unwrap_or(0);
        if undecided > 0 {
            assert_eq!(exit, 3, "{value:#}");
            assert_eq!(gates(&value), ["incomplete"], "{value:#}");
            assert_eq!(scan["complete"], false, "{value:#}");
            assert_eq!(scan["incomplete"], "oob-pending", "{value:#}");
            assert!(scan["oob"]["decide_after"].is_string(), "{value:#}");
        } else {
            assert_eq!(
                scan["oob"]["matched"]["pending"].as_u64().unwrap_or(0),
                0,
                "{value:#}"
            );
            assert_eq!(exit, 0, "{value:#}");
        }
        value
    }

    /// `scan start FLOW --checks CHECKS EXTRA --wait --yes`, as given (the
    /// default `--oob-wait` when `extra` has none): the exit, which a gate
    /// makes 3, and the reply.
    fn scan_exit(&self, flow: &str, checks: &str, extra: &[&str]) -> (i32, Value) {
        let mut args = vec!["scan", "start", flow, "--checks", checks];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--wait", "--yes"]);
        self.json(&args)
    }

    /// bn-76hd: each control label's first send, and the first send of the
    /// label it is the control of (engine nanos).
    fn control_order(&self) -> Vec<(i64, i64)> {
        let conn = self.store();
        let mut stmt = conn
            .prepare(
                "SELECT (SELECT min(sent_ns) FROM oob_sends WHERE label = c.label), \
                        (SELECT min(sent_ns) FROM oob_sends WHERE label = p.label) \
                 FROM oob_labels c JOIN oob_labels p \
                   ON json_extract(p.blind, '$.control') = c.label \
                 WHERE json_extract(c.blind, '$.is_control') = 1 ORDER BY c.label",
            )
            .expect("prepare");
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .expect("query")
            .map(|r| r.expect("row"))
            .collect()
    }

    /// bn-76hd: the sends of each point's label that were not also sends of
    /// its control (the payload went without it): none.
    fn uncontrolled_sends(&self) -> i64 {
        self.store()
            .query_row(
                "SELECT count(*) FROM oob_sends s JOIN oob_labels p ON p.label = s.label \
                 WHERE json_extract(p.blind, '$.control') IS NOT NULL \
                 AND NOT EXISTS (SELECT 1 FROM oob_sends c WHERE c.flow = s.flow \
                   AND c.label = json_extract(p.blind, '$.control'))",
                [],
                |r| r.get(0),
            )
            .expect("count")
    }

    /// bn-76hd: `teapot oob poll` once the engine's clock is past `at`
    /// (RFC 3339): the poll's tally.
    fn poll_after_time(&self, at: &str) -> Value {
        let latest = OffsetDateTime::parse(at, &Rfc3339).expect("a time");
        let wait = latest - OffsetDateTime::now_utc() + time::Duration::milliseconds(100);
        if wait.is_positive() {
            std::thread::sleep(wait.unsigned_abs());
        }
        let (exit, polled) = self.json(&["oob", "poll"]);
        assert_eq!(exit, 0, "{polled:#}");
        polled["polled"]["blind"].clone()
    }

    /// bn-221tp: closes the window of every label sent so far, now: each
    /// label's recorded window ends at this moment, so a callback already
    /// made is inside it, and a later one is not. Returns the time after which
    /// a poll decides every point: now, the most the clock bounds can add
    /// (the mint's round trip) and the server's storage delay (3 s: its 1 s
    /// read timeout and 2 s).
    fn close_windows(&self) -> String {
        let mut decided = 0;
        self.with_engine_stopped(|conn| {
            let now = i64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos()).expect("ns");
            let closed = conn
                .execute(
                    "UPDATE oob_labels SET blind = json_set(blind, '$.window_ns', \
                       ?1 - (SELECT min(written_ns) FROM oob_sends s \
                             WHERE s.label = oob_labels.label)) \
                     WHERE json_extract(blind, '$.window_ns') IS NOT NULL \
                       AND EXISTS (SELECT 1 FROM oob_sends s WHERE s.label = oob_labels.label)",
                    [now],
                )
                .expect("the windows");
            assert!(closed > 0, "no label was sent");
            let round_trip: i64 = conn
                .query_row(
                    "SELECT max(answered_ns - asked_ns) FROM oob_labels",
                    [],
                    |r| r.get(0),
                )
                .expect("the mints");
            decided = now + round_trip + 1_000 + 3_000_000_000;
        });
        OffsetDateTime::from_unix_timestamp_nanos(i128::from(decided))
            .expect("a time")
            .format(&Rfc3339)
            .expect("format")
    }

    /// bn-25qzi: stops the engine, runs `edit` on the project's store
    /// under the engine lock, and starts the engine again as [`World::new`]
    /// did.
    fn with_engine_stopped(&self, edit: impl FnOnce(&teapot_store::annotate::Connection)) {
        self.ok(&["proxy", "stop", "--timeout", "10"]);
        {
            let dir = teapot_store::project::ProjectDir::new(self.project());
            let acquired = dir.acquire("test").expect("acquire");
            let conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
            edit(&conn);
        }
        let pass = self
            .root()
            .join("engagement.pass.toml")
            .display()
            .to_string();
        self.ok(&[
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--pass",
            &pass,
        ]);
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

/// bn-3gsw1: a principal rule that reads the testbed's `/app/me/identity`.
const PRINCIPAL: &str = "{ from = \"json_pointer\", expr = \"/user\" }";

impl World {
    /// bn-3gsw1: session `alice`, logged in to the testbed as alice (its
    /// `sid` cookie, made in the testbed's state), with the identity probe
    /// `probe` (a testbed path and a principal rule as TOML) when given;
    /// the engine is started again to read the declaration.
    fn alice(&self, probe: Option<(&str, &str)>) {
        let sid = teapot_testbed::endpoints::app::state::with(|s| s.start_session("alice"));
        let file = self.root().join("alice-sid.txt");
        fs::write(&file, format!("{sid}\n")).expect("sid file");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).expect("chmod");
        let cookie = format!("sid=@{}", file.display());
        self.ok(&[
            "sessions",
            "create",
            "alice",
            "--domain",
            "127.0.0.1",
            "--cookie",
            &cookie,
        ]);
        // `config set` refuses every key of a session (secret-in-config):
        // the declaration is written into config.toml as a person would.
        if let Some((path, principal)) = probe {
            let file = self.project().join(".teapot/config.toml");
            let text = fs::read_to_string(&file).expect("config");
            let lines = format!(
                "[sessions.alice]\nprobe = \"http://127.0.0.1:{}{path}\"\nprincipal = {principal}\n",
                self.port()
            );
            let text = if text.contains("[sessions.alice]\n") {
                text.replacen("[sessions.alice]\n", &lines, 1)
            } else {
                format!("{text}\n{lines}")
            };
            fs::write(&file, text).expect("write");
        }
        self.ok(&["proxy", "stop", "--timeout", "10"]);
        let pass = self
            .root()
            .join("engagement.pass.toml")
            .display()
            .to_string();
        self.ok(&[
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--pass",
            &pass,
        ]);
    }

    /// bn-3gsw1: the identity probes' flows, in order: (path, status).
    fn probe_flows(&self) -> Vec<(String, i64)> {
        let conn = self.store();
        let mut stmt = conn
            .prepare(
                "SELECT f.path, f.status FROM flows f WHERE EXISTS (SELECT 1 FROM flow_tags t \
                 WHERE t.flow_id = f.id AND t.tag = 'identity-probe') ORDER BY f.id",
            )
            .expect("prepare");
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .expect("query")
            .map(|r| r.expect("row"))
            .collect()
    }

    /// bn-3gsw1: the sends kept with an identity bracket: (flow, bracket),
    /// one per flow, by flow.
    fn brackets(&self) -> Vec<(i64, Value)> {
        let conn = self.store();
        let mut stmt = conn
            .prepare(
                "SELECT flow, min(identity) FROM oob_sends WHERE identity IS NOT NULL \
                 GROUP BY flow ORDER BY flow",
            )
            .expect("prepare");
        stmt.query_map([], |r| Ok((r.get(0)?, r.get::<_, String>(1)?)))
            .expect("query")
            .map(|r| {
                let (flow, text) = r.expect("row");
                (flow, serde_json::from_str(&text).expect("a bracket"))
            })
            .collect()
    }

    /// bn-3gsw1: every principal digest the brackets keep.
    fn digests(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .brackets()
            .iter()
            .flat_map(|(_, b)| [b["before"]["digest"].clone(), b["after"]["digest"].clone()])
            .filter_map(|d| d.as_str().map(str::to_owned))
            .collect();
        out.sort();
        out.dedup();
        out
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
    let interaction = &detail["interactions"][0];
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
    // bn-gg3q: the source is proof over TCP and a claim over UDP, and the
    // finding says which.
    let udp = interaction["protocol"] == "dns" && interaction["dns"]["transport"] == "udp";
    assert_eq!(interaction["source_verified"], !udp, "{detail:#}");
    assert_eq!(interaction["source_claim"].is_string(), udp, "{detail:#}");
}

/// The blind checks' result of a scan: (labels, sends, findings judged).
/// The `gate-failed` entries' reason words, in order.
fn gates(value: &Value) -> Vec<String> {
    value["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .filter(|a| a["type"] == "gate-failed")
        .map(|a| {
            let m = a["message"].as_str().expect("a message");
            m.split(':').next().unwrap_or(m).to_owned()
        })
        .collect()
}

fn oob_of(scan: &Value) -> (u64, u64, u64) {
    let oob = &scan["oob"];
    assert_eq!(
        oob["state"], "ready",
        "the out-of-band server was not usable: {}\n{scan:#}",
        oob["reason"]
    );
    assert_eq!(oob["polled"], true, "{scan:#}");
    (
        oob["labels"].as_u64().expect("labels"),
        oob["sends"].as_u64().expect("sends"),
        oob["matched"]["findings"].as_u64().unwrap_or(0),
    )
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one scan followed from its sends to the poll that decides it"
)]
fn a_callback_from_the_target_after_the_send_is_the_blind_checks_finding_and_the_control_has_none()
{
    let oob = Oob::start();
    oob.callbacks_from(TARGET, false);
    let w = World::new(Some(&oob), "");
    // bn-76hd (review th-3jbqc1): a point is decided only once its window
    // has closed; the scans' windows are open until the test closes them, so
    // their points are pending.
    let pending = |scan: &Value| {
        let matched = &scan["oob"]["matched"];
        assert_eq!(matched["findings"], 0, "{scan:#}");
        assert!(
            matched["pending"].as_u64().is_some_and(|n| n >= 1),
            "{scan:#}"
        );
        assert!(
            matched["inconclusive"].as_array().is_some_and(|i| i
                .iter()
                .any(|i| i["verdict"] == "pending" && i["decide_after"].is_string())),
            "{scan:#}"
        );
    };

    // SSRF: a URL in the query is fetched.
    let flow = w.import(
        "GET",
        "/app/blind/fetch?url=https%3A%2F%2Fexample.test%2F",
        None,
    );
    let scan = w.scan(
        &flow,
        "ssrf.oob",
        &["--points", "query", "--oob-window", OPEN_WINDOW],
    );
    let (labels, sends, _) = oob_of(&scan);
    assert_eq!(labels, 1, "{scan:#}");
    assert!(sends >= 1, "{scan:#}");
    pending(&scan);
    // bn-76hd: one control, sent and recorded before the first payload,
    // never called by this target; the plan counted it with the payloads.
    assert_eq!(scan["oob"]["controls"], 1, "{scan:#}");
    assert_eq!(scan["oob"]["window_secs"], 3600, "{scan:#}");
    assert_eq!(scan["oob"]["matched"]["control"], 0, "{scan:#}");
    assert_eq!(
        scan["plan"]["stages"]["payloads"]["exact_if_silent"], 5,
        "{scan:#}"
    );
    let order = w.control_order();
    assert_eq!(order.len(), 1, "{order:?}");
    assert!(
        order.iter().all(|(control, payload)| control < payload),
        "{order:?}"
    );

    // XXE: the external entity of the document is fetched.
    let flow = w.import(
        "POST",
        "/app/blind/xml",
        Some("<order><item>1</item></order>"),
    );
    let scan = w.scan(
        &flow,
        "xxe.oob",
        &[
            "--methods",
            "all",
            "--points",
            "body",
            "--oob-window",
            OPEN_WINDOW,
        ],
    );
    let (labels, _, _) = oob_of(&scan);
    assert!(labels >= 1, "{scan:#}");
    pending(&scan);

    // Command injection: the lookup of the label's name, and the fetch of
    // its URL.
    let flow = w.import("GET", "/app/blind/lookup?host=example.test", None);
    let scan = w.scan(
        &flow,
        "cmdi.oob",
        &["--points", "query", "--oob-window", OPEN_WINDOW],
    );
    let (labels, _, _) = oob_of(&scan);
    assert_eq!(labels, 1, "{scan:#}");
    pending(&scan);

    // Template injection: the ESI include is fetched.
    let flow = w.import("GET", "/app/blind/greet?name=ana", None);
    let scan = w.scan(
        &flow,
        "ssti.oob",
        &["--points", "query", "--oob-window", OPEN_WINDOW],
    );
    pending(&scan);

    // The control takes the same payloads and calls nothing: labels and
    // sends, no interaction. The default window is 60 s.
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
    assert_eq!(scan["oob"]["window_secs"], 60, "{scan:#}");
    assert_eq!(scan["oob"]["matched"]["judged"], 0, "{scan:#}");
    assert_eq!(scan["oob"]["matched"]["pending"], 0, "{scan:#}");
    assert_eq!(blind::made(), made);

    // bn-76hd (review th-366m2l): every payload carried its control.
    assert_eq!(w.uncontrolled_sends(), 0);

    // The first poll after their windows closed decides them: each check's
    // finding, recorded after its scan ended (late).
    let tally = w.poll_after_time(&w.close_windows());
    assert!(
        tally["findings"].as_u64().is_some_and(|n| n >= 4),
        "{tally:#}"
    );
    assert_eq!(tally["pending"], 0, "{tally:#}");
    assert_blind_finding(&w, &oob, "ssrf.oob", Some("http"), true);
    assert_ne!(w.findings("xxe.oob").len(), 0);
    assert_blind_finding_each(&w, &oob, "xxe.oob", true);
    assert_blind_finding(&w, &oob, "cmdi.oob", None, true);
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
    assert_blind_finding(&w, &oob, "ssti.oob", Some("http"), true);
}

/// Each finding of `check_id` is a blind one (an XML body has a point per
/// element, each with its own label).
fn assert_blind_finding_each(w: &World, oob: &Oob, check_id: &str, late: bool) {
    for (detail, evidence) in w.findings(check_id) {
        let sent = detail["sent"]["flow"].as_u64().expect("the send's flow");
        assert!(evidence.contains(&sent), "{detail:#}");
        assert_eq!(detail["interactions"][0]["protocol"], "http", "{detail:#}");
        assert!(
            detail["interactions"][0]["source"]
                .as_str()
                .is_some_and(|s| s.starts_with("127.0.0.2:")),
            "{detail:#}"
        );
        assert_eq!(detail["late"], late);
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

    // From the engine's own address: a target on teapot's host (or behind
    // its NAT) is an excluded source. No finding, but shown: the point is
    // inconclusive, and the result says the target shares teapot's egress.
    oob.callbacks_from(ENGINE, false);
    let flow = w.import(
        "GET",
        "/app/blind/fetch?url=https%3A%2F%2Fexample.test%2F",
        None,
    );
    let reply = w.scan_reply(&flow, "ssrf.oob", &["--points", "query"]);
    let scan = &reply["scan"];
    let (labels, sends, findings) = oob_of(scan);
    assert_eq!((labels, findings), (1, 0), "{scan:#}");
    assert!(sends >= 1);
    let matched = &scan["oob"]["matched"];
    assert!(
        matched["source_excluded"].as_u64().is_some_and(|n| n >= 1),
        "{scan:#}"
    );
    assert_eq!(matched["same_egress"], true, "{scan:#}");
    let shown = matched["inconclusive"].as_array().expect("inconclusive");
    assert_eq!(shown.len(), 1, "{scan:#}");
    assert_eq!(shown[0]["verdict"], "source-excluded", "{scan:#}");
    assert_eq!(shown[0]["check"], "ssrf.oob", "{scan:#}");
    assert!(
        shown[0]["endpoint"].as_str().is_some_and(
            |e| e.starts_with("GET http://127.0.0.1:") && e.ends_with("/app/blind/fetch")
        ),
        "{scan:#}"
    );
    assert_eq!(shown[0]["point"].as_str().map(str::is_empty), Some(false));
    let advice = reply["advice"].as_array().expect("advice");
    assert!(
        advice.iter().any(|a| a["type"] == "oob-same-egress"),
        "{advice:#?}"
    );
    assert_eq!(w.findings("ssrf.oob").len(), 0);
    let verdicts = w.verdicts();
    assert!(
        verdicts.iter().any(|v| v.2 == "source-excluded"),
        "{verdicts:?}"
    );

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
    // The window is still open when the callback comes, after the scan.
    let scan = w.scan(
        &flow,
        "ssrf.oob",
        &["--points", "query", "--oob-window", OPEN_WINDOW],
    );
    let (labels, _, findings) = oob_of(&scan);
    assert_eq!((labels, findings), (1, 0), "{scan:#}");
    assert_eq!(scan["oob"]["matched"]["judged"], 0, "{scan:#}");
    assert_eq!(w.findings("ssrf.oob").len(), 0);

    // The target calls back now, after the scan ended: pending at the poll
    // that collects it, the finding at the first poll after its window.
    assert!(blind::flush() >= 1);
    let (exit, polled) = w.json(&["oob", "poll"]);
    assert_eq!(exit, 0, "{polled:#}");
    let first = &polled["polled"]["blind"];
    assert_eq!(first["findings"], 0, "{polled:#}");
    assert_eq!(first["pending"], 1, "{polled:#}");
    let blind_tally = w.poll_after_time(&w.close_windows());
    assert_eq!(blind_tally["findings"], 1, "{blind_tally:#}");
    assert_eq!(blind_tally["late"], 1, "{blind_tally:#}");
    assert_blind_finding(&w, &oob, "ssrf.oob", Some("http"), true);

    // Judged once: another poll records nothing more.
    let (exit, again) = w.json(&["oob", "poll"]);
    assert_eq!(exit, 0, "{again:#}");
    assert!(again["polled"]["blind"].is_null(), "{again:#}");
    assert_eq!(w.findings("ssrf.oob").len(), 1);
}

/// bn-76hd (scourge ADR flow B, SSRF-02): a path that fetches every URL it
/// sees calls the payload's URL and the control's alike. The point is
/// `path-fetch`: no finding, shown as inconclusive, and the result says
/// why.
#[test]
fn a_path_that_fetches_every_url_calls_the_control_and_gives_no_finding() {
    let oob = Oob::start();
    oob.callbacks_from(TARGET, false);
    let w = World::new(Some(&oob), "");
    let flow = w.import(
        "GET",
        "/app/blind/unfurl?url=https%3A%2F%2Fexample.test%2F",
        None,
    );
    let reply = w.scan_reply(&flow, "ssrf.oob", &["--points", "query"]);
    let scan = &reply["scan"];
    let (labels, sends, findings) = oob_of(scan);
    assert_eq!((labels, findings), (1, 0), "{scan:#}");
    assert!(sends >= 1, "{scan:#}");
    assert_eq!(scan["oob"]["controls"], 1, "{scan:#}");
    let matched = &scan["oob"]["matched"];
    // The control's own request and each payload, which carries it too.
    assert!(
        matched["control"].as_u64().is_some_and(|n| n >= 2),
        "{scan:#}"
    );
    assert_eq!(matched["pending"], 0, "{scan:#}");
    assert!(
        matched["path_fetch"].as_u64().is_some_and(|n| n >= 1),
        "{scan:#}"
    );
    let shown = matched["inconclusive"].as_array().expect("inconclusive");
    assert!(
        shown
            .iter()
            .any(|i| i["verdict"] == "path-fetch" && i["check"] == "ssrf.oob"),
        "{scan:#}"
    );
    let advice = reply["advice"].as_array().expect("advice");
    assert!(
        advice.iter().any(|a| a["type"] == "oob-path-fetch"),
        "{advice:#?}"
    );
    assert_eq!(w.findings("ssrf.oob").len(), 0);
    let verdicts = w.verdicts();
    assert!(verdicts.iter().all(|v| v.2 != "finding"), "{verdicts:?}");
    assert!(verdicts.iter().any(|v| v.2 == "control"), "{verdicts:?}");
}

/// bn-76hd (scourge ADR SSRF-05): a callback that comes after the scan's
/// window from the first send is no finding, even at a later poll.
#[test]
fn a_callback_after_the_window_is_no_finding() {
    let oob = Oob::start();
    oob.callbacks_from(TARGET, true);
    let w = World::new(Some(&oob), "");
    let flow = w.import(
        "GET",
        "/app/blind/fetch?url=https%3A%2F%2Fexample.test%2F",
        None,
    );
    // The window is 1 s to a day.
    for bad in ["0", "86401"] {
        let (exit, value) = w.json(&[
            "scan",
            "start",
            &flow,
            "--checks",
            "ssrf.oob",
            "--oob-window",
            bad,
            "--wait",
            "--yes",
        ]);
        assert_eq!(exit, 1, "{value:#}");
        assert_eq!(value["error"]["reason"], "bad-oob-window", "{value:#}");
    }
    let scan = w.scan(
        &flow,
        "ssrf.oob",
        &["--points", "query", "--oob-window", "1"],
    );
    let (labels, _, findings) = oob_of(&scan);
    assert_eq!((labels, findings), (1, 0), "{scan:#}");
    assert_eq!(scan["oob"]["window_secs"], 1, "{scan:#}");
    // bn-2xo4j: the target calls back once the window has closed on the
    // server's clock (this machine's, as the engine's): past the first
    // send, the most that clock can run ahead (the mint's) and the window.
    // A fixed two-second sleep raced the scan's own time under load.
    let t = w.point_times();
    let closed = t.first_send + (t.arrived - t.asked + 1_000) + 1_000_000_000;
    let wait = i128::from(closed) - OffsetDateTime::now_utc().unix_timestamp_nanos() + 100_000_000;
    if let Ok(wait) = u64::try_from(wait) {
        std::thread::sleep(std::time::Duration::from_nanos(wait));
    }
    assert!(blind::flush() >= 1);
    let (exit, polled) = w.json(&["oob", "poll"]);
    assert_eq!(exit, 0, "{polled:#}");
    let tally = &polled["polled"]["blind"];
    assert_eq!(tally["findings"], 0, "{polled:#}");
    assert!(
        tally["after_window"].as_u64().is_some_and(|n| n >= 1),
        "{polled:#}"
    );
    assert_eq!(w.findings("ssrf.oob").len(), 0);
    let verdicts = w.verdicts();
    assert!(verdicts.iter().all(|v| v.2 != "finding"), "{verdicts:?}");
}

/// bn-76hd (review th-366m2l): what an intermediary that scans one part of
/// the request did to a scan of `checks`: it saw the control there beside
/// each payload, so every callback is `path-fetch`, decided at the scan's
/// end, and none is a finding.
fn assert_path_fetch_only(w: &World, scan: &Value, checks: &[&str]) {
    let (labels, _, findings) = oob_of(scan);
    assert!(labels >= 1, "{scan:#}");
    assert_eq!(findings, 0, "{scan:#}");
    let matched = &scan["oob"]["matched"];
    assert!(
        matched["control"].as_u64().is_some_and(|n| n >= 1),
        "{scan:#}"
    );
    assert!(
        matched["path_fetch"].as_u64().is_some_and(|n| n >= 1),
        "{scan:#}"
    );
    assert_eq!(matched["pending"], 0, "{scan:#}");
    assert_eq!(w.uncontrolled_sends(), 0);
    let verdicts = w.verdicts();
    assert!(verdicts.iter().all(|v| v.2 != "finding"), "{verdicts:?}");
    for check in checks {
        assert!(
            verdicts
                .iter()
                .any(|v| v.0 == *check && v.2 == "path-fetch"),
            "{check}: {verdicts:?}"
        );
        assert_eq!(w.findings(check).len(), 0, "{check}");
    }
}

/// bn-76hd (review th-366m2l): a proxy that fetches every URL in XML bodies
/// and never reads the query, in front of an app that resolves no entity.
/// The document that carries the entity carries the control as a comment:
/// the proxy calls both, and there is no XXE finding.
#[test]
fn an_intermediary_that_reads_only_xml_bodies_sees_the_control_and_gives_no_xxe_finding() {
    let oob = Oob::start();
    oob.callbacks_from(TARGET, false);
    let w = World::new(Some(&oob), "");
    let flow = w.import(
        "POST",
        "/app/blind/xmlscan",
        Some("<order><item>1</item></order>"),
    );
    let scan = w.scan(&flow, "xxe.oob", &["--methods", "all", "--points", "body"]);
    assert_path_fetch_only(&w, &scan, &["xxe.oob"]);
}

/// bn-76hd (review th-366m2l): the same for a proxy that reads JSON bodies:
/// the control is a key of the object that holds the point.
#[test]
fn an_intermediary_that_reads_only_json_bodies_sees_the_control_and_gives_no_finding() {
    let oob = Oob::start();
    oob.callbacks_from(TARGET, false);
    let w = World::new(Some(&oob), "");
    let flow = w.import_with(
        "POST",
        "/app/blind/jsonscan",
        Some((
            "application/json",
            r#"{"url":"https://example.test/","order":{"name":"ana"}}"#,
        )),
        &[],
    );
    let scan = w.scan(
        &flow,
        "ssrf.oob,cmdi.oob,ssti.oob",
        &["--methods", "all", "--points", "body"],
    );
    assert_path_fetch_only(&w, &scan, &["ssrf.oob", "cmdi.oob", "ssti.oob"]);
}

/// bn-76hd (review th-366m2l): the same for a proxy that reads the headers:
/// the control is a header of its own.
#[test]
fn an_intermediary_that_reads_only_headers_sees_the_control_and_gives_no_finding() {
    let oob = Oob::start();
    oob.callbacks_from(TARGET, false);
    let w = World::new(Some(&oob), "");
    let flow = w.import_with(
        "GET",
        "/app/blind/hdrscan",
        None,
        &[("Referer", "https://example.test/")],
    );
    let scan = w.scan(&flow, "ssrf.oob", &["--points", "header"]);
    assert_path_fetch_only(&w, &scan, &["ssrf.oob"]);
}

/// bn-76hd (review th-3jbqc1): an unfurler that fetches the payload's URL
/// at once and queues the control's, with `--oob-wait 0`. The point is
/// pending at the scan's end, never a finding, and `path-fetch` once the
/// control has been called: nothing is recorded and then retracted.
#[test]
fn a_control_called_after_the_payload_keeps_the_point_pending_and_never_gives_a_finding() {
    let oob = Oob::start();
    oob.callbacks_from(TARGET, false);
    let w = World::new(Some(&oob), "");
    let flow = w.import(
        "GET",
        "/app/blind/unfurlfirst?url=https%3A%2F%2Fexample.test%2F",
        None,
    );
    let scan = w.scan(
        &flow,
        "ssrf.oob",
        &["--points", "query", "--oob-window", OPEN_WINDOW],
    );
    let matched = &scan["oob"]["matched"];
    assert_eq!(matched["findings"], 0, "{scan:#}");
    assert_eq!(matched["control"], 0, "{scan:#}");
    assert!(
        matched["pending"].as_u64().is_some_and(|n| n >= 1),
        "{scan:#}"
    );
    assert_eq!(w.findings("ssrf.oob").len(), 0);
    // The queue gets to the control's URLs now.
    assert!(blind::flush() >= 1);
    let tally = w.poll_after_time(&w.close_windows());
    assert_eq!(tally["findings"], 0, "{tally:#}");
    assert_eq!(tally["pending"], 0, "{tally:#}");
    assert!(
        tally["path_fetch"].as_u64().is_some_and(|n| n >= 1),
        "{tally:#}"
    );
    assert!(
        tally["control"].as_u64().is_some_and(|n| n >= 1),
        "{tally:#}"
    );
    assert_eq!(w.findings("ssrf.oob").len(), 0);
    let verdicts = w.verdicts();
    assert!(verdicts.iter().all(|v| v.2 != "finding"), "{verdicts:?}");
    assert!(verdicts.iter().any(|v| v.2 == "path-fetch"), "{verdicts:?}");
}

/// bn-76hd (review th-3jbqc1): a genuine callback, the control uncalled, is
/// pending until its window has closed and the server's storage delay has
/// passed, and is the finding at the first poll after that. A scan whose
/// wait outlasts the window and the delay decides at its own end.
#[test]
fn a_genuine_callback_is_the_finding_at_the_first_poll_after_its_window() {
    let oob = Oob::start();
    oob.callbacks_from(TARGET, false);
    let w = World::new(Some(&oob), "");
    let flow = w.import(
        "GET",
        "/app/blind/fetch?url=https%3A%2F%2Fexample.test%2F",
        None,
    );
    let scan = w.scan(
        &flow,
        "ssrf.oob",
        &["--points", "query", "--oob-window", OPEN_WINDOW],
    );
    let matched = scan["oob"]["matched"].clone();
    assert_eq!(matched["findings"], 0, "{scan:#}");
    assert_eq!(matched["pending"], 1, "{scan:#}");
    let after = matched["inconclusive"][0]["decide_after"]
        .as_str()
        .map(|at| OffsetDateTime::parse(at, &Rfc3339).expect("a time"))
        .expect("decide_after");
    // A poll before then decides nothing.
    assert!(OffsetDateTime::now_utc() < after, "{scan:#}");
    let (exit, early) = w.json(&["oob", "poll"]);
    assert_eq!(exit, 0, "{early:#}");
    let early = &early["polled"]["blind"];
    assert_eq!(early["findings"], 0, "{early:#}");
    assert_eq!(early["pending"], 1, "{early:#}");
    assert_eq!(w.findings("ssrf.oob").len(), 0);
    let (exit, status) = w.json(&["oob", "status"]);
    assert_eq!(exit, 0, "{status:#}");
    assert_eq!(status["status"]["undecided"], 1, "{status:#}");
    // The first poll after it: the finding, late.
    let tally = w.poll_after_time(&w.close_windows());
    assert_eq!(tally["findings"], 1, "{tally:#}");
    assert_eq!(tally["late"], 1, "{tally:#}");
    assert_eq!(tally["pending"], 0, "{tally:#}");
    assert_blind_finding(&w, &oob, "ssrf.oob", Some("http"), true);
    // The scan's stored result is what it was: incomplete, pending.
    let job = scan["job"].as_u64().expect("job").to_string();
    let (exit, status) = w.json(&["scan", "status", &job]);
    assert_eq!(exit, 0, "{status:#}");
    assert_eq!(status["scan"]["complete"], false, "{status:#}");
    assert_eq!(status["scan"]["incomplete"], "oob-pending", "{status:#}");
    assert_eq!(status["scan"]["oob"]["matched"]["pending"], 1, "{status:#}");

    // A wait longer than the window and the delay: the scan's end decides.
    let scan = w.scan(&flow, "ssrf.oob", &DECIDE_AT_END);
    let matched = &scan["oob"]["matched"];
    assert_eq!(matched["findings"], 1, "{scan:#}");
    assert_eq!(matched["late"], 0, "{scan:#}");
    assert_eq!(matched["pending"], 0, "{scan:#}");
}

/// bn-76hd (review cr-34sc1y th-1oib1o): the reviewer's reproducer. The
/// target queues its callback, so the scan (`--oob-wait 0 --fail-on
/// high`, an open window) collects before any came. Its point is not decided
/// yet (its window is open), so the scan is incomplete (`oob-pending`) and
/// the gate fails on that (`incomplete`, exit 3), never passes. The
/// callback that then comes is the finding at the first poll after the
/// decide time; the scan's own result stays incomplete.
#[test]
fn a_scan_that_ends_before_its_window_closes_is_incomplete_and_its_gate_fails() {
    let oob = Oob::start();
    oob.callbacks_from(TARGET, true);
    let w = World::new(Some(&oob), "");
    let flow = w.import(
        "GET",
        "/app/blind/fetch?url=https%3A%2F%2Fexample.test%2F",
        None,
    );
    let (exit, reply) = w.scan_exit(
        &flow,
        "ssrf.oob",
        &[
            "--points",
            "query",
            "--oob-wait",
            "0",
            "--oob-window",
            OPEN_WINDOW,
            "--fail-on",
            "high",
        ],
    );
    assert_eq!(exit, 3, "{reply:#}");
    assert_eq!(gates(&reply), ["incomplete"], "{reply:#}");
    let scan = &reply["scan"];
    assert_eq!(scan["complete"], false, "{scan:#}");
    assert_eq!(scan["incomplete"], "oob-pending", "{scan:#}");
    let oob_part = &scan["oob"];
    assert_eq!(oob_part["undecided"], 1, "{scan:#}");
    assert_eq!(oob_part["matched"]["pending"], 0, "{scan:#}");
    assert_eq!(oob_part["matched"]["findings"], 0, "{scan:#}");
    // The callback comes now, within the window.
    assert!(blind::flush() >= 1);
    // The advice says when to poll, and the command.
    let at = oob_part["decide_after"].as_str().expect("decide_after");
    let advice = reply["advice"].as_array().expect("advice");
    let pending = advice
        .iter()
        .find(|a| a["type"] == "oob-pending")
        .expect("the pending advice");
    assert_eq!(pending["level"], "warn", "{pending:#}");
    let message = pending["message"].as_str().expect("message");
    assert!(message.contains(at), "{message}");
    assert!(message.contains("incomplete"), "{message}");
    assert!(
        pending["command"].to_string().contains("teapot oob poll"),
        "{pending:#}"
    );
    // A baseline from it is a baseline of an incomplete scan.
    let job = scan["job"].as_u64().expect("job").to_string();
    let (exit, refused) = w.json(&["baselines", "save", "pend", "--job", &job]);
    assert_ne!(exit, 0, "{refused:#}");
    assert_eq!(refused["error"]["reason"], "run-incomplete", "{refused:#}");
    let (exit, saved) = w.json(&[
        "baselines",
        "save",
        "pend",
        "--job",
        &job,
        "--allow-incomplete",
    ]);
    assert_eq!(exit, 0, "{saved:#}");
    assert_eq!(
        saved["baseline"]["baseline"]["complete"], false,
        "{saved:#}"
    );
    assert_eq!(
        saved["baseline"]["baseline"]["incomplete"], "oob-pending",
        "{saved:#}"
    );
    // The poll after the decide time records the finding.
    let tally = w.poll_after_time(&w.close_windows());
    assert_eq!(tally["findings"], 1, "{tally:#}");
    assert_eq!(tally["late"], 1, "{tally:#}");
    assert_eq!(tally["pending"], 0, "{tally:#}");
    assert_blind_finding(&w, &oob, "ssrf.oob", Some("http"), true);
    // The scan's stored result is what it was.
    let (exit, status) = w.json(&["scan", "status", &job]);
    assert_eq!(exit, 0, "{status:#}");
    assert_eq!(status["scan"]["complete"], false, "{status:#}");
    assert_eq!(status["scan"]["incomplete"], "oob-pending", "{status:#}");
    assert_eq!(status["scan"]["oob"]["undecided"], 1, "{status:#}");
}

/// bn-76hd (review cr-34sc1y th-1oib1o): with the default `--oob-wait` the
/// end waits until the point can be decided. The target queues its
/// callback and sends it half a second after the payload, inside the 2 s
/// window: the scan ends complete with its finding, and the gate fails on
/// the finding (`findings`, exit 3).
#[test]
fn a_default_wait_scan_waits_for_its_window_and_fails_its_gate_on_the_finding() {
    let oob = Oob::start();
    oob.callbacks_from(TARGET, true);
    let w = World::new(Some(&oob), "");
    let flow = w.import(
        "GET",
        "/app/blind/fetch?url=https%3A%2F%2Fexample.test%2F",
        None,
    );
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flusher = {
        let done = Arc::clone(&done);
        std::thread::spawn(move || {
            let deadline = Instant::now() + std::time::Duration::from_secs(60);
            while !done.load(std::sync::atomic::Ordering::Relaxed) && Instant::now() < deadline {
                if blind::queued() > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    return blind::flush();
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            0
        })
    };
    let started = Instant::now();
    let (exit, reply) = w.scan_exit(
        &flow,
        "ssrf.oob",
        &[
            "--points",
            "query",
            "--oob-window",
            "2",
            "--fail-on",
            "high",
        ],
    );
    let took = started.elapsed();
    done.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(flusher.join().expect("the flusher") >= 1, "{reply:#}");
    assert_eq!(exit, 3, "{reply:#}");
    assert_eq!(gates(&reply), ["findings"], "{reply:#}");
    let scan = &reply["scan"];
    assert_eq!(scan["complete"], true, "{scan:#}");
    assert_eq!(scan["incomplete"], Value::Null, "{scan:#}");
    let oob_part = &scan["oob"];
    assert_eq!(oob_part["undecided"].as_u64().unwrap_or(0), 0, "{scan:#}");
    assert_eq!(oob_part["matched"]["findings"], 1, "{scan:#}");
    assert_eq!(oob_part["matched"]["late"], 0, "{scan:#}");
    assert_eq!(oob_part["matched"]["pending"], 0, "{scan:#}");
    // It stopped once the point could be decided: at most the window and
    // the delay (2 s + 3 s) after the end began, never the old fixed 10 s.
    assert!(
        oob_part["wait_secs"].as_u64().expect("wait") <= 6,
        "{scan:#}"
    );
    assert!(took < std::time::Duration::from_secs(30), "{took:?}");
    assert_blind_finding(&w, &oob, "ssrf.oob", Some("http"), false);
}

/// bn-76hd (review cr-34sc1y th-1oib1o): a default-wait blind scan with no
/// callback ends once its window and the delay have passed (1 s + 3 s),
/// complete, and its gate passes.
#[test]
fn a_default_wait_scan_with_no_callback_ends_complete_after_its_window() {
    let oob = Oob::start();
    let w = World::new(Some(&oob), "");
    let flow = w.import(
        "GET",
        "/app/blind/fetch?url=https%3A%2F%2Fexample.test%2F",
        None,
    );
    let (exit, reply) = w.scan_exit(
        &flow,
        "ssrf.oob",
        &[
            "--points",
            "query",
            "--oob-window",
            "1",
            "--fail-on",
            "high",
        ],
    );
    assert_eq!(exit, 0, "{reply:#}");
    let scan = &reply["scan"];
    assert_eq!(scan["complete"], true, "{scan:#}");
    assert_eq!(scan["incomplete"], Value::Null, "{scan:#}");
    assert_eq!(scan["oob"]["polled"], true, "{scan:#}");
    assert_eq!(
        scan["oob"]["undecided"].as_u64().unwrap_or(0),
        0,
        "{scan:#}"
    );
    // At most the window and the delay (1 s + 3 s) after the end began.
    assert!(
        scan["oob"]["wait_secs"].as_u64().expect("wait") <= 5,
        "{scan:#}"
    );
    assert!(
        !reply["advice"]
            .as_array()
            .is_some_and(|a| a.iter().any(|a| a["type"] == "oob-pending")),
        "{reply:#}"
    );
}

/// bn-76hd: an explicit `--oob-wait` longer than the window and the delay
/// (1 s + 3 s) decides the point at the end and stops waiting then: the
/// finding fails the gate (`findings`, exit 3) and the scan is complete.
#[test]
fn a_wait_that_outlasts_the_window_stops_once_the_point_is_decided() {
    let oob = Oob::start();
    oob.callbacks_from(TARGET, false);
    let w = World::new(Some(&oob), "");
    let flow = w.import(
        "GET",
        "/app/blind/fetch?url=https%3A%2F%2Fexample.test%2F",
        None,
    );
    let (exit, reply) = w.scan_exit(
        &flow,
        "ssrf.oob",
        &[
            "--points",
            "query",
            "--oob-window",
            "1",
            "--oob-wait",
            "30",
            "--fail-on",
            "high",
        ],
    );
    assert_eq!(exit, 3, "{reply:#}");
    assert_eq!(gates(&reply), ["findings"], "{reply:#}");
    let scan = &reply["scan"];
    assert_eq!(scan["complete"], true, "{scan:#}");
    assert_eq!(scan["oob"]["matched"]["findings"], 1, "{scan:#}");
    assert!(
        scan["oob"]["wait_secs"].as_u64().expect("wait") < 10,
        "{scan:#}"
    );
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

// ---- bn-9ys7f: the scourge ADR's remaining controls ---------------------------------

/// The point label of the only blind point: its row's times (engine and
/// server clocks, Unix nanos) and its first send.
struct PointTimes {
    asked: i64,
    arrived: i64,
    minted: i64,
    replied: i64,
    answered: i64,
    first_send: i64,
}

impl World {
    /// bn-9ys7f: the times of the one point label (not a control) of the
    /// project.
    fn point_times(&self) -> PointTimes {
        self.store()
            .query_row(
                "SELECT asked_ns, arrived_ns, server_ns, replied_ns, answered_ns, \
                 (SELECT min(sent_ns) FROM oob_sends s WHERE s.label = l.label) \
                 FROM oob_labels l WHERE json_extract(l.blind, '$.control') IS NOT NULL",
                [],
                |r| {
                    Ok(PointTimes {
                        asked: r.get(0)?,
                        arrived: r.get(1)?,
                        minted: r.get(2)?,
                        replied: r.get(3)?,
                        answered: r.get(4)?,
                        first_send: r.get(5)?,
                    })
                },
            )
            .expect("one point label")
    }

    /// bn-9ys7f: the `excluded` list each point label kept.
    fn kept_excluded(&self) -> Vec<String> {
        let conn = self.store();
        let mut stmt = conn
            .prepare(
                "SELECT coalesce(json_extract(blind, '$.excluded'), '[]') FROM oob_labels \
                 WHERE json_extract(blind, '$.control') IS NOT NULL ORDER BY created_at",
            )
            .expect("prepare");
        stmt.query_map([], |r| r.get(0))
            .expect("query")
            .map(|r| r.expect("row"))
            .collect()
    }
}

/// Advice types of a reply.
fn advice_types(reply: &Value) -> Vec<String> {
    reply["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .filter_map(|a| a["type"].as_str().map(str::to_owned))
        .collect()
}

/// bn-9ys7f (scourge ADR SSRF-04): `oob.excluded-sources` lists networks
/// whose callbacks are judged exactly as teapot's own egress: never a
/// finding, counted under `source_excluded` (and `excluded_listed`), and
/// shown in the scan's `oob` part. A bad entry or a list too long is a
/// config error. The list is kept with each label when it is minted: a
/// later change does not judge old labels again, and a scan after it is
/// judged by the new list.
#[test]
fn a_callback_from_an_excluded_source_is_judged_as_teapots_own_egress() {
    let oob = Oob::start();
    oob.callbacks_from(TARGET, false);
    let w = World::new(Some(&oob), "");
    let too_many = format!(
        "[{}]",
        (0..65)
            .map(|i| format!("\"10.0.{i}.0/24\""))
            .collect::<Vec<_>>()
            .join(", ")
    );
    for bad in [
        r#"["127.0.0.2", "nope"]"#,
        r#"["127.0.0.2/24"]"#,
        r#"["::ffff:127.0.0.2"]"#,
        too_many.as_str(),
    ] {
        let (exit, value) = w.json(&["config", "set", "oob.excluded-sources", bad]);
        assert_ne!(exit, 0, "{bad}: {value:#}");
        assert!(value["error"]["message"].is_string(), "{value:#}");
    }
    w.ok(&[
        "config",
        "set",
        "oob.excluded-sources",
        r#"["127.0.0.2", "2001:db8::/32"]"#,
    ]);
    let flow = w.import(
        "GET",
        "/app/blind/fetch?url=https%3A%2F%2Fexample.test%2F",
        None,
    );
    // A wait past the window and the delay: decided at the end.
    let window = DECIDE_AT_END;
    let reply = w.scan_reply(&flow, "ssrf.oob", &window);
    let scan = &reply["scan"];
    let (labels, _, findings) = oob_of(scan);
    assert_eq!((labels, findings), (1, 0), "{scan:#}");
    let matched = &scan["oob"]["matched"];
    let excluded = matched["source_excluded"].as_u64().expect("count");
    assert!(excluded >= 1, "{scan:#}");
    assert_eq!(matched["excluded_listed"], excluded, "{scan:#}");
    assert!(matched["same_egress"].is_null(), "{scan:#}");
    let shown = matched["inconclusive"].as_array().expect("inconclusive");
    assert_eq!(shown.len(), 1, "{scan:#}");
    assert_eq!(shown[0]["verdict"], "source-excluded", "{scan:#}");
    let types = advice_types(&reply);
    assert!(
        types.iter().any(|t| t == "oob-excluded-source"),
        "{types:?}"
    );
    assert!(!types.iter().any(|t| t == "oob-same-egress"), "{types:?}");
    assert_eq!(w.findings("ssrf.oob").len(), 0);
    assert!(
        w.verdicts().iter().all(|v| v.2 == "source-excluded"),
        "{:?}",
        w.verdicts()
    );
    assert_eq!(w.kept_excluded(), [r#"["127.0.0.2/32","2001:db8::/32"]"#]);

    // Without the list, the same callbacks are the finding.
    w.ok(&["config", "unset", "oob.excluded-sources"]);
    let scan = w.scan(&flow, "ssrf.oob", &window);
    assert_eq!(scan["oob"]["matched"]["findings"], 1, "{scan:#}");
    assert_eq!(scan["oob"]["matched"]["excluded_listed"], 0, "{scan:#}");
    assert_blind_finding(&w, &oob, "ssrf.oob", Some("http"), false);
    let (detail, _) = &w.findings("ssrf.oob")[0];
    assert!(
        detail["excluded_sources"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "{detail:#}"
    );
}

/// bn-9ys7f: a DNS query over UDP whose source claims teapot's own egress
/// cannot hide a callback. A source the server did not verify is never
/// excluded: the target (here at the engine's own address, so the claim
/// is the egress) is judged as if elsewhere, and the finding says its
/// source is a claim and which excluded address it claims. The same
/// target's HTTP callback over TCP is verified and stays
/// `source-excluded`.
#[test]
fn a_udp_query_that_claims_teapots_egress_cannot_hide_a_callback() {
    let oob = Oob::start();
    oob.callbacks_from(ENGINE, false);
    let w = World::new(Some(&oob), "");
    let flow = w.import("GET", "/app/blind/lookup?host=example.test", None);
    let reply = w.scan_reply(&flow, "cmdi.oob", &DECIDE_AT_END);
    let scan = &reply["scan"];
    let matched = &scan["oob"]["matched"];
    assert_eq!(matched["findings"], 1, "{scan:#}");
    assert!(
        matched["source_excluded"].as_u64().is_some_and(|n| n >= 1),
        "{scan:#}"
    );
    assert_eq!(matched["same_egress"], true, "{scan:#}");
    let verdicts = w.verdicts();
    assert!(
        verdicts.iter().any(|v| v.1 == "dns" && v.2 == "finding"),
        "{verdicts:?}"
    );
    assert!(
        verdicts
            .iter()
            .filter(|v| v.1 == "http")
            .all(|v| v.2 == "source-excluded"),
        "{verdicts:?}"
    );
    assert!(
        verdicts.iter().all(|v| v.1 != "dns" || v.2 == "finding"),
        "{verdicts:?}"
    );
    let found = w.findings("cmdi.oob");
    assert_eq!(found.len(), 1, "{found:#?}");
    let (detail, _) = &found[0];
    let interaction = &detail["interactions"][0];
    assert_eq!(interaction["protocol"], "dns", "{detail:#}");
    assert_eq!(interaction["dns"]["transport"], "udp", "{detail:#}");
    assert!(
        interaction["source"]
            .as_str()
            .is_some_and(|s| s.starts_with("127.0.0.1:")),
        "{detail:#}"
    );
    assert_eq!(interaction["source_verified"], false, "{detail:#}");
    assert!(interaction["source_claim"].is_string(), "{detail:#}");
    assert_eq!(detail["excluded_claim"], "egress", "{detail:#}");
    assert_eq!(detail["egress"], "127.0.0.1", "{detail:#}");
}

/// bn-9ys7f: a control called after its point's finding was recorded marks
/// the finding doubtful (`doubt`: `control-late`, the control's time,
/// interaction, label and source) and nothing else: the finding stays, with
/// its state, severity and verdict. The poll that judges the control counts
/// it (`doubted`) and warns (`oob-control-late`); `findings show` (JSON and
/// text) and every export show it. A doubtful finding still fails
/// `--fail-on`: a later scan that finds it again fails its gate, and its
/// reply lists it as doubtful.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one finding followed from its record through the late control to every view and the gate"
)]
fn a_control_called_after_the_finding_marks_it_doubtful_and_it_still_fails_the_gate() {
    let oob = Oob::start();
    oob.callbacks_from(TARGET, false);
    let w = World::new(Some(&oob), "");
    // The unfurler fetches the payload's URL at once and queues the
    // control's: the scan decides at its end with no control called.
    let flow = w.import(
        "GET",
        "/app/blind/unfurlfirst?url=https%3A%2F%2Fexample.test%2F",
        None,
    );
    let window = DECIDE_AT_END;
    let scan = w.scan(&flow, "ssrf.oob", &window);
    let matched = &scan["oob"]["matched"];
    assert_eq!(matched["findings"], 1, "{scan:#}");
    assert_eq!(matched["control"], 0, "{scan:#}");
    assert_eq!(matched["doubted"], 0, "{scan:#}");
    let id = matched["finding_ids"][0].as_i64().expect("finding id");
    let (exit, before) = w.json(&["findings", "show", &id.to_string()]);
    assert_eq!(exit, 0, "{before:#}");
    assert!(before["finding"]["doubt"].is_null(), "{before:#}");
    assert!(scan["findings"]["doubtful"].is_null(), "{scan:#}");

    // The queue now calls the control's URLs, past the window.
    assert!(blind::flush() >= 1);
    let (exit, polled) = w.json(&["oob", "poll"]);
    assert_eq!(exit, 0, "{polled:#}");
    let tally = &polled["polled"]["blind"];
    assert!(
        tally["control"].as_u64().is_some_and(|n| n >= 1),
        "{tally:#}"
    );
    assert_eq!(tally["doubted"], 1, "{tally:#}");
    assert_eq!(tally["doubted_ids"], serde_json::json!([id]), "{tally:#}");
    assert_eq!(tally["findings"], 0, "{tally:#}");
    let types = advice_types(&polled);
    assert!(types.iter().any(|t| t == "oob-control-late"), "{types:?}");

    // findings show: the doubt, the finding as it was.
    let (exit, shown) = w.json(&["findings", "show", &id.to_string()]);
    assert_eq!(exit, 0, "{shown:#}");
    let finding = &shown["finding"];
    let doubt = &finding["doubt"];
    assert_eq!(doubt["reason"], "control-late", "{shown:#}");
    assert_eq!(finding["state"], "open", "{shown:#}");
    assert_eq!(
        finding["severity"], before["finding"]["severity"],
        "{shown:#}"
    );
    let control = finding["detail"]["control"]
        .as_str()
        .expect("control label");
    assert_eq!(doubt["label"], control, "{shown:#}");
    assert!(
        doubt["source"]
            .as_str()
            .is_some_and(|s| s.starts_with("127.0.0.2:")),
        "{shown:#}"
    );
    assert_eq!(doubt["source_verified"], true, "{shown:#}");
    let at = OffsetDateTime::parse(doubt["at"].as_str().expect("at"), &Rfc3339).expect("a time");
    let recorded = OffsetDateTime::parse(
        finding["first_seen"].as_str().expect("first seen"),
        &Rfc3339,
    )
    .expect("a time");
    assert!(at > recorded, "{shown:#}");
    let interaction = doubt["interaction"].as_str().expect("interaction");
    let (exit, control_row) = w.json(&["oob", "show", interaction]);
    assert_eq!(exit, 0, "{control_row:#}");
    let page = finding["text"].as_str().expect("page");
    assert!(page.contains("doubt"), "{page}");
    assert!(page.contains("control-late"), "{page}");
    let text = w.run(&["findings", "show", &id.to_string()]);
    assert!(stdout(&text).contains("control-late"), "{}", stdout(&text));
    // The finding's verdict stays; judged once, so another poll marks
    // nothing more.
    let judged = w.verdicts();
    assert!(judged.iter().any(|v| v.2 == "finding"), "{judged:?}");
    let (exit, again) = w.json(&["oob", "poll"]);
    assert_eq!(exit, 0, "{again:#}");
    assert!(again["polled"]["blind"].is_null(), "{again:#}");
    assert_eq!(w.verdicts(), judged);

    // Every export shows it.
    let json_export = w.run(&["findings", "export", "--as", "json"]);
    assert_eq!(code(&json_export), 0, "{}", stderr(&json_export));
    let doc: Value = serde_json::from_str(&stdout(&json_export)).expect("json export");
    let exported = doc["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .find(|f| f["id"] == id)
        .expect("the finding");
    assert_eq!(exported["doubt"]["reason"], "control-late", "{exported:#}");
    let sarif = w.run(&["findings", "export", "--as", "sarif"]);
    assert_eq!(code(&sarif), 0, "{}", stderr(&sarif));
    assert!(stdout(&sarif).contains("control-late"));
    let markdown = w.run(&["findings", "export", "--as", "markdown"]);
    assert_eq!(code(&markdown), 0, "{}", stderr(&markdown));
    assert!(
        stdout(&markdown).contains("- Doubt: control-late"),
        "{}",
        stdout(&markdown)
    );

    // Doubt is information, not a pass: a scan that finds it again fails
    // `--fail-on high` on the finding, and says it is doubtful.
    let mut gated = window.to_vec();
    gated.extend_from_slice(&["--fail-on", "high"]);
    let (exit, reply) = w.scan_exit(&flow, "ssrf.oob", &gated);
    assert_eq!(exit, 3, "{:?}\n{reply:#}", w.verdicts());
    assert_eq!(gates(&reply), ["findings"], "{reply:#}");
    assert_eq!(
        reply["scan"]["findings"]["ids"],
        serde_json::json!([id]),
        "{reply:#}"
    );
    assert_eq!(
        reply["scan"]["findings"]["doubtful"],
        serde_json::json!([id]),
        "{reply:#}"
    );
}

/// bn-25qzi, the crash case: a process judged the control's callback and
/// stopped before it searched the control's findings (before bn-25qzi the
/// verdict and the search were two writes). The store holds the control's
/// verdict, no claim and an undoubted finding. The next poll has nothing
/// left to judge, yet derives the doubt from the store and marks the
/// finding, once.
#[test]
fn a_control_judged_before_a_crash_still_marks_the_finding_at_the_next_poll() {
    let oob = Oob::start();
    oob.callbacks_from(TARGET, false);
    let w = World::new(Some(&oob), "");
    let flow = w.import(
        "GET",
        "/app/blind/unfurlfirst?url=https%3A%2F%2Fexample.test%2F",
        None,
    );
    let window = DECIDE_AT_END;
    let scan = w.scan(&flow, "ssrf.oob", &window);
    let matched = &scan["oob"]["matched"];
    assert_eq!(matched["findings"], 1, "{scan:#}");
    let id = matched["finding_ids"][0].as_i64().expect("finding id");
    assert!(blind::flush() >= 1);
    let (exit, polled) = w.json(&["oob", "poll"]);
    assert_eq!(exit, 0, "{polled:#}");
    assert_eq!(polled["polled"]["blind"]["doubted"], 1, "{polled:#}");
    let (_, shown) = w.json(&["findings", "show", &id.to_string()]);
    let first = shown["finding"]["doubt"].clone();
    assert_eq!(first["reason"], "control-late", "{shown:#}");

    // What the crash left: the control's verdict is written, its search
    // never ran.
    w.with_engine_stopped(|conn| {
        conn.execute("UPDATE findings SET doubt = NULL WHERE id = ?1", [id])
            .expect("no doubt");
        conn.execute_batch("UPDATE oob_labels SET late_checked_ns = NULL")
            .expect("no claim");
    });
    let (_, shown) = w.json(&["findings", "show", &id.to_string()]);
    assert!(shown["finding"]["doubt"].is_null(), "{shown:#}");
    let judged = w.verdicts();
    assert!(judged.iter().any(|v| v.2 == "control"), "{judged:?}");

    let (exit, polled) = w.json(&["oob", "poll"]);
    assert_eq!(exit, 0, "{polled:#}");
    let tally = &polled["polled"]["blind"];
    assert_eq!(tally["doubted"], 1, "{polled:#}");
    assert_eq!(tally["doubted_ids"], serde_json::json!([id]), "{tally:#}");
    assert_eq!(tally["judged"], 0, "nothing new was judged: {tally:#}");
    assert!(
        advice_types(&polled)
            .iter()
            .any(|t| t == "oob-control-late"),
        "{polled:#}"
    );
    let (_, shown) = w.json(&["findings", "show", &id.to_string()]);
    assert_eq!(shown["finding"]["doubt"], first, "{shown:#}");
    assert_eq!(w.verdicts(), judged, "no verdict changed");
    // Searched once: the next poll marks nothing.
    let (exit, again) = w.json(&["oob", "poll"]);
    assert_eq!(exit, 0, "{again:#}");
    assert!(again["polled"]["blind"].is_null(), "{again:#}");
}

/// bn-25qzi, review th-3ap2ir: with capture stopped (a free-space floor no
/// disk meets) and no labels, `teapot oob poll` answers an empty poll, as
/// before the late-control check: the check reads the store first and
/// asks for the writer only when it has a control to search.
#[test]
fn a_poll_with_capture_stopped_and_nothing_to_recover_answers_empty() {
    let oob = Oob::start();
    let w = World::new(Some(&oob), "");
    w.ok(&["config", "set", "budget.min-free-mib", "1099511627776"]);
    w.ok(&["config", "set", "budget.check-ms", "100"]);
    // The engine reads the budget when it starts.
    w.with_engine_stopped(|_| {});
    let deadline = Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let (_, status) = w.json(&["proxy", "status"]);
        if status["proxy"]["health"]["capture"]["state"] == "capture-failed" {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "capture never stopped: {status:#}"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let (exit, polled) = w.json(&["oob", "poll"]);
    assert_eq!(exit, 0, "{polled:#}");
    let polled = &polled["polled"];
    assert_eq!(polled["listed"], 0, "{polled:#}");
    assert_eq!(polled["matched"], 0, "{polled:#}");
    assert!(polled["blind"].is_null(), "{polled:#}");
}

/// bn-9ys7f: the mint answer gives the server's time of the request's
/// arrival and of its answer, and the bounds are narrowed by the server's
/// work between them. The engine and the server share this machine's
/// clock, so the times fall in order; the scan's decide time is the first
/// send, plus the narrowed spread, the window and the storage delay, and
/// comes sooner than the one-time rule by the server's work.
#[test]
fn the_mint_answer_narrows_the_clock_bounds_by_the_servers_work() {
    let oob = Oob::start();
    oob.callbacks_from(TARGET, false);
    let w = World::new(Some(&oob), "");
    let flow = w.import(
        "GET",
        "/app/blind/fetch?url=https%3A%2F%2Fexample.test%2F",
        None,
    );
    let scan = w.scan(
        &flow,
        "ssrf.oob",
        &["--points", "query", "--oob-window", OPEN_WINDOW],
    );
    let t = w.point_times();
    // The server rounds its times down to the microsecond.
    let us = 1_000;
    assert!(
        t.asked <= t.arrived + us,
        "asked {} arrived {}",
        t.asked,
        t.arrived
    );
    assert!(t.arrived <= t.minted && t.minted <= t.replied);
    assert!(
        t.replied <= t.answered,
        "replied {} answered {}",
        t.replied,
        t.answered
    );
    // The server did work between the two: the label's store write.
    assert!(
        t.replied > t.arrived,
        "arrived {} replied {}",
        t.arrived,
        t.replied
    );
    let round_trip = t.answered - t.asked;
    let spread = (t.arrived - t.asked + us) - (t.replied - t.answered);
    assert_eq!(spread, round_trip + us - (t.replied - t.arrived));
    assert!(spread < round_trip + us);
    // Window an hour ([`OPEN_WINDOW`]: undecided at the scan's end, so the
    // result gives the time), storage delay 3 s (1 s read timeout and 2 s).
    let window = 3_600_000_000_000;
    let expect = t.first_send + spread + window + 3_000_000_000;
    let after = OffsetDateTime::parse(
        scan["oob"]["decide_after"].as_str().expect("decide_after"),
        &Rfc3339,
    )
    .expect("a time");
    assert_eq!(
        i64::try_from(after.unix_timestamp_nanos()).expect("ns"),
        expect,
        "{scan:#}"
    );
    let one_time = t.first_send + round_trip + us + window + 3_000_000_000;
    assert_eq!(one_time - expect, t.replied - t.arrived);
}

// ---- bn-bpe4: write time, name callbacks, the oob part, many callbacks ---------------

impl World {
    /// bn-bpe4: when `flow`'s request began to be written (engine nanos):
    /// the latest start of its request messages.
    fn request_started(&self, flow: u64) -> i64 {
        self.store()
            .query_row(
                "SELECT max(started_at) FROM messages \
                 WHERE flow_id = ?1 AND kind IN ('request', 'request_sent')",
                [i64::try_from(flow).expect("flow")],
                |r| r.get(0),
            )
            .expect("the flow's request")
    }
}

/// bn-bpe4: a label called back many times is one finding. The command
/// injection fixture runs each of the payload's five commands, so one
/// label gets ten callbacks (five lookups, five fetches): the finding
/// counts them all (`interaction_count`), keeps the first eight with
/// distinct ids, and `findings show` (JSON and text) and every export show
/// the count and the kept ones. The send's time is when its request was
/// written: never before the evidence flow's request began (it was the
/// time the send was admitted, before the connection was even made).
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one finding followed through every view of its callbacks"
)]
fn many_callbacks_for_one_label_are_one_finding_that_counts_them_and_keeps_the_first_eight() {
    let oob = Oob::start();
    oob.callbacks_from(TARGET, false);
    let w = World::new(Some(&oob), "");
    let flow = w.import("GET", "/app/blind/lookup?host=example.test", None);
    let scan = w.scan(&flow, "cmdi.oob", &DECIDE_AT_END);
    let matched = &scan["oob"]["matched"];
    assert_eq!(matched["findings"], 1, "{scan:#}");
    let judged = w
        .verdicts()
        .iter()
        .filter(|v| v.0 == "cmdi.oob" && v.2 == "finding")
        .count();
    assert!(judged > 8, "{judged}: {:?}", w.verdicts());
    let found = w.findings("cmdi.oob");
    assert_eq!(found.len(), 1, "{found:#?}");
    let (detail, evidence) = &found[0];
    assert_eq!(detail["interaction_count"], judged, "{detail:#}");
    assert!(detail.get("interaction").is_none(), "{detail:#}");
    let kept = detail["interactions"].as_array().expect("kept");
    assert_eq!(kept.len(), 8, "{detail:#}");
    let mut ids: Vec<&str> = kept
        .iter()
        .map(|i| i["id"].as_str().expect("an id"))
        .collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 8, "{detail:#}");
    for i in kept {
        assert!(
            i["source"]
                .as_str()
                .is_some_and(|s| s.starts_with("127.0.0.2:")),
            "{detail:#}"
        );
    }
    assert!(!detail.to_string().contains(&oob.secret));

    // The send's time is its request's write, not its admission.
    let sent = detail["sent"]["flow"].as_u64().expect("the send's flow");
    assert!(evidence.contains(&sent), "{detail:#}");
    let sent_at = OffsetDateTime::parse(detail["sent"]["at"].as_str().expect("at"), &Rfc3339)
        .expect("a time");
    let sent_ns = i64::try_from(sent_at.unix_timestamp_nanos()).expect("ns");
    let started = w.request_started(sent);
    assert!(
        sent_ns >= started,
        "sent {sent_ns} before its request began {started}: {detail:#}"
    );

    // findings show, JSON and text.
    let id = matched["finding_ids"][0].as_i64().expect("finding id");
    let (exit, shown) = w.json(&["findings", "show", &id.to_string()]);
    assert_eq!(exit, 0, "{shown:#}");
    assert_eq!(
        shown["finding"]["detail"]["interaction_count"], judged,
        "{shown:#}"
    );
    let summary = format!("{judged} in all, the first 8 kept");
    let page = shown["finding"]["text"].as_str().expect("page");
    assert!(page.contains("Callbacks"), "{page}");
    assert!(page.contains(&summary), "{page}");
    assert!(page.contains(ids[0]), "{page}");
    let text = stdout(&w.run(&["findings", "show", &id.to_string()]));
    assert!(text.contains(&summary), "{text}");

    // Every export.
    let json_export = w.run(&["findings", "export", "--as", "json"]);
    assert_eq!(code(&json_export), 0, "{}", stderr(&json_export));
    let doc: Value = serde_json::from_str(&stdout(&json_export)).expect("json export");
    let exported = doc["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .find(|f| f["id"] == id)
        .expect("the finding");
    assert_eq!(
        exported["detail"]["interaction_count"], judged,
        "{exported:#}"
    );
    assert_eq!(
        exported["detail"]["interactions"].as_array().map(Vec::len),
        Some(8),
        "{exported:#}"
    );
    let sarif = w.run(&["findings", "export", "--as", "sarif"]);
    assert_eq!(code(&sarif), 0, "{}", stderr(&sarif));
    let sarif: Value = serde_json::from_str(&stdout(&sarif)).expect("sarif");
    let callbacks = sarif["runs"][0]["results"]
        .as_array()
        .expect("results")
        .iter()
        .find_map(|r| r["properties"].get("callbacks"))
        .expect("the callbacks");
    assert_eq!(callbacks["count"], judged, "{callbacks:#}");
    assert_eq!(
        callbacks["kept"].as_array().map(Vec::len),
        Some(8),
        "{callbacks:#}"
    );
    let markdown = stdout(&w.run(&["findings", "export", "--as", "markdown"]));
    assert!(
        markdown.contains(&format!("- Callbacks: {judged}, the first 8 kept")),
        "{markdown}"
    );
    assert!(markdown.contains(ids[0]), "{markdown}");
}

/// bn-bpe4: a callback that is only a DNS query for the label's name, sent
/// to the server's DNS listener as a recursive resolver sends it (a random
/// id, no recursion asked, an EDNS0 OPT record, the name in mixed case).
/// The fixture resolves the host of the URL it is given and fetches
/// nothing, so the label host URL and the bare name each make one query:
/// one finding, a DNS interaction over UDP for an `A` record, and its
/// source is a claim (UDP), never verified.
#[test]
fn a_resolvers_query_for_the_labels_name_is_the_finding_and_its_source_is_a_claim() {
    let oob = Oob::start();
    oob.callbacks_from(TARGET, false);
    let w = World::new(Some(&oob), "");
    let flow = w.import(
        "GET",
        "/app/blind/resolve?url=https%3A%2F%2Fexample.test%2F",
        None,
    );
    let scan = w.scan(&flow, "ssrf.oob", &DECIDE_AT_END);
    let matched = &scan["oob"]["matched"];
    assert_eq!(matched["findings"], 1, "{scan:#}");
    let verdicts = w.verdicts();
    assert!(
        verdicts.iter().all(|v| v.1 == "dns" && v.2 == "finding"),
        "{verdicts:?}"
    );
    assert_blind_finding(&w, &oob, "ssrf.oob", Some("dns"), false);
    let (detail, _) = &w.findings("ssrf.oob")[0];
    assert_eq!(detail["interaction_count"], 2, "{detail:#}");
    let label = detail["label"].as_str().expect("label");
    for interaction in detail["interactions"].as_array().expect("kept") {
        let dns = &interaction["dns"];
        assert_eq!(dns["transport"], "udp", "{detail:#}");
        assert_eq!(dns["type_name"], "A", "{detail:#}");
        let name = dns["name"].as_str().expect("the name");
        // The name as the resolver asked: mixed case, the label's name.
        assert!(
            name.trim_end_matches('.')
                .eq_ignore_ascii_case(&format!("{label}.{DOMAIN}")),
            "{detail:#}"
        );
        assert!(name.bytes().any(|b| b.is_ascii_uppercase()), "{detail:#}");
        assert_eq!(interaction["source_verified"], false, "{detail:#}");
        assert!(interaction["source_claim"].is_string(), "{detail:#}");
    }
}

/// bn-bpe4: the scan's oob part is there only when it selects a blind
/// check. A scan of the profile's checks without `[oob]` has none (and no
/// advice about it); a scan with `[oob]` that selects no blind check has
/// none either. Naming a blind check without `[oob]` keeps the
/// `not-configured` part (`without_an_oob_server_...`).
#[test]
fn a_scan_that_selects_no_blind_check_has_no_oob_part() {
    let w = World::new(None, "");
    let flow = w.import(
        "GET",
        "/app/blind/safe?url=https%3A%2F%2Fexample.test%2F",
        None,
    );
    let (exit, reply) = w.json(&[
        "scan", "start", &flow, "--points", "query", "--wait", "--yes",
    ]);
    assert_eq!(exit, 0, "{reply:#}");
    assert!(reply["scan"]["oob"].is_null(), "{reply:#}");
    assert!(
        !advice_types(&reply).iter().any(|t| t.starts_with("oob-")),
        "{reply:#}"
    );

    let oob = Oob::start();
    let w = World::new(Some(&oob), "");
    let flow = w.import(
        "GET",
        "/app/blind/safe?url=https%3A%2F%2Fexample.test%2F",
        None,
    );
    let (exit, reply) = w.json(&[
        "scan",
        "start",
        &flow,
        "--checks",
        "xss.reflected",
        "--points",
        "query",
        "--wait",
        "--yes",
    ]);
    assert_eq!(exit, 0, "{reply:#}");
    assert!(reply["scan"]["oob"].is_null(), "{reply:#}");
}

/// Review th-zpzef8 (cr-2vs52l): a target leaks a URL password of its own
/// in its callbacks, padded so the password ends at the 256th byte of the
/// request target, where a kept field is cut. Twice: with `@`, then with
/// `%40`. One callback makes the finding and the other is kept in it
/// later. Each kept field is scrubbed whole before it is cut, so the
/// password is in no view: the stored detail, `findings show` (JSON and
/// text) and every export.
#[test]
fn a_callback_credential_at_the_cut_bound_is_in_no_view_of_the_finding() {
    let oob = Oob::start();
    oob.callbacks_from(TARGET, false);
    let w = World::new(Some(&oob), "");
    let flow = w.import(
        "GET",
        "/app/blind/fetchcred?url=https%3A%2F%2Fexample.test%2F",
        None,
    );
    let scan = w.scan(&flow, "ssrf.oob", &DECIDE_AT_END);
    let matched = &scan["oob"]["matched"];
    assert_eq!(matched["findings"], 1, "{scan:#}");
    let secret = blind::LEAKED_PASSWORD;
    let pieces = ["TopS", "Secret", "t123"];
    let hidden = |what: &str, text: &str| {
        for piece in pieces {
            assert!(!text.contains(piece), "{what} shows {piece}: {text}");
        }
    };
    // The callbacks themselves carried it: the raw rows hold it whole.
    let raw: Vec<String> = {
        let conn = w.store();
        let mut stmt = conn
            .prepare("SELECT target FROM oob_interactions ORDER BY id")
            .expect("prepare");
        stmt.query_map([], |r| r.get(0))
            .expect("query")
            .map(|r| r.expect("row"))
            .collect()
    };
    assert_eq!(
        raw.iter().filter(|t| t.contains(secret)).count(),
        2,
        "{raw:#?}"
    );

    let found = w.findings("ssrf.oob");
    assert_eq!(found.len(), 1, "{found:#?}");
    let (detail, _) = &found[0];
    let verdicts = w.verdicts();
    assert_eq!(detail["interaction_count"], 2, "{verdicts:?}\n{detail:#}");
    let kept = detail["interactions"].as_array().expect("kept");
    assert_eq!(kept.len(), 2, "{detail:#}");
    for i in kept {
        let target = i["target"].as_str().expect("target");
        assert!(target.contains("[REDACTED]"), "{detail:#}");
        assert!(target.len() <= 256, "{target}");
    }
    hidden("the stored detail", &detail.to_string());

    let id = matched["finding_ids"][0].as_i64().expect("finding id");
    let (exit, shown) = w.json(&["findings", "show", &id.to_string()]);
    assert_eq!(exit, 0, "{shown:#}");
    hidden("findings show --json", &shown.to_string());
    hidden(
        "findings show",
        &stdout(&w.run(&["findings", "show", &id.to_string()])),
    );
    for format in ["json", "sarif", "markdown"] {
        let out = w.run(&["findings", "export", "--as", format]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        let text = stdout(&out);
        // JSON and SARIF carry the kept targets, masked; Markdown lists
        // each callback without its target.
        if format != "markdown" {
            assert!(text.contains("[REDACTED]"), "{format}: {text}");
        }
        hidden(format, &text);
    }
}

/// bn-3gsw1: the identity probe's part of a scan, the finding its doubt
/// (`null` when none), the finding's id and the reply.
fn identity_scan(w: &World, path: &str, extra: &[&str]) -> (Value, Value, i64, Value) {
    let flow = w.import("GET", path, None);
    // The window and wait of `DECIDE_AT_END` (bn-2xo4j): a loaded machine
    // cannot race them.
    let mut args = vec![
        "--session",
        "alice",
        "--points",
        "query",
        "--oob-window",
        "3",
        "--oob-wait",
        "30",
    ];
    args.extend_from_slice(extra);
    let (exit, reply) = w.scan_exit(&flow, "ssrf.oob", &args);
    let scan = &reply["scan"];
    let matched = &scan["oob"]["matched"];
    assert_eq!(matched["findings"], 1, "{reply:#}");
    let id = matched["finding_ids"][0].as_i64().expect("finding id");
    if extra.contains(&"--fail-on") {
        // A doubt is information: the finding still fails the gate.
        assert_eq!(exit, 3, "{reply:#}");
        assert_eq!(gates(&reply), ["findings"], "{reply:#}");
    } else {
        assert_eq!(exit, 0, "{reply:#}");
    }
    let (exit, shown) = w.json(&["findings", "show", &id.to_string()]);
    assert_eq!(exit, 0, "{shown:#}");
    (
        scan["oob"]["identity"].clone(),
        shown["finding"]["doubt"].clone(),
        id,
        reply,
    )
}

/// bn-3gsw1 (scourge ADR SSRF-06, review th-2gopp4): the payload that the
/// target fetches switches the session to bob, and the scan's next send
/// switches it back to alice (alice, bob, alice). The probe after that
/// payload reads bob, so its finding is doubtful (`session-drift`), names
/// no principal and no digest in any view or log, and still fails
/// `--fail-on`. A probe before the scan's first send and one after its last
/// would both read alice and see nothing.
#[test]
fn a_switch_to_another_principal_and_back_between_sends_makes_the_finding_doubtful() {
    let oob = Oob::start();
    oob.callbacks_from(TARGET, false);
    let w = World::new(Some(&oob), "");
    w.alice(Some(("/app/me/identity", PRINCIPAL)));
    let (identity, doubt, id, reply) = identity_scan(
        &w,
        "/app/blind/fetchflip?url=https%3A%2F%2Fexample.test%2F",
        &["--fail-on", "high"],
    );
    assert_eq!(identity["session"], "alice", "{reply:#}");
    assert_eq!(identity["state"], "session-drift", "{reply:#}");
    // The payload that switched, and the send after it that switched back.
    assert_eq!(identity["doubted"], 2, "{reply:#}");
    let matched = &reply["scan"]["oob"]["matched"];
    assert_eq!(matched["identity_doubted"], 1, "{reply:#}");
    assert_eq!(
        matched["identity_doubted_ids"],
        serde_json::json!([id]),
        "{reply:#}"
    );
    assert_eq!(
        reply["scan"]["findings"]["doubtful"],
        serde_json::json!([id]),
        "{reply:#}"
    );
    let types = advice_types(&reply);
    assert_eq!(
        types.iter().filter(|t| *t == "oob-identity-doubt").count(),
        1,
        "{types:?}"
    );
    assert_eq!(doubt["reason"], "session-drift", "{doubt:#}");
    let about = &doubt["identity"];
    assert_eq!(about["session"], "alice", "{doubt:#}");
    assert!(about["probe"].is_null(), "{doubt:#}");
    assert!(doubt["interaction"].is_null(), "{doubt:#}");
    // The send the doubt names read alice before it and bob after it, and
    // the scan ended as alice: its last probe reads what its first did.
    let send = about["send"].as_i64().expect("the send");
    let brackets = w.brackets();
    let bracket = &brackets
        .iter()
        .find(|(flow, _)| *flow == send)
        .expect("the send's bracket")
        .1;
    assert_ne!(bracket["before"]["digest"], bracket["after"]["digest"]);
    let (first, last) = (&brackets[0].1, &brackets[brackets.len() - 1].1);
    assert_eq!(first["before"]["digest"], last["after"]["digest"]);
    // No view or log holds a principal's name or digest.
    let digests = w.digests();
    assert_eq!(digests.len(), 2, "{digests:?}");
    let mut texts: Vec<(String, String)> = [
        vec!["findings", "show", &id.to_string()],
        vec!["findings", "show", &id.to_string(), "--json"],
        vec!["findings", "export", "--as", "json"],
        vec!["findings", "export", "--as", "sarif"],
        vec!["findings", "export", "--as", "markdown"],
    ]
    .iter()
    .map(|args| {
        let out = w.run(args);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        let text = stdout(&out);
        assert!(text.contains("session-drift"), "{args:?}: {text}");
        (format!("{args:?}"), text)
    })
    .collect();
    crate::engine_log::settled(|| w.json(&["proxy", "status"]).1);
    let logs = w.root().join("state/teapot/logs");
    let mut read_logs = 0;
    for entry in fs::read_dir(&logs).into_iter().flatten().flatten() {
        if entry.path().is_file() {
            read_logs += 1;
            let text = String::from_utf8_lossy(&fs::read(entry.path()).expect("log")).into_owned();
            texts.push((entry.path().display().to_string(), text));
        }
    }
    assert!(read_logs > 0, "no engine log under {}", logs.display());
    texts.push(("the scan's reply".to_owned(), reply.to_string()));
    for (what, text) in &texts {
        for digest in &digests {
            assert!(!text.contains(digest.as_str()), "{what}: {text}");
        }
        assert!(
            !text.contains("\"bob\"") && !text.contains(" bob"),
            "{what}: {text}"
        );
    }
    assert!(texts[4].1.contains("- Doubt: session-drift"));
}

/// bn-3gsw1: no drift: every bracket reads alice, so the finding is not
/// doubtful and the scan says nothing about the probe. One send at a time
/// shares its probes: the reading after a send is the reading before the
/// next, so N sends cost N+1 probes.
#[test]
fn a_session_that_stays_the_same_principal_gives_no_doubt_and_shares_its_probes() {
    let oob = Oob::start();
    oob.callbacks_from(TARGET, false);
    let w = World::new(Some(&oob), "");
    w.alice(Some(("/app/me/identity", PRINCIPAL)));
    let (identity, doubt, _, reply) = identity_scan(
        &w,
        "/app/blind/fetch?url=https%3A%2F%2Fexample.test%2F",
        &[],
    );
    assert_eq!(identity["state"], "same", "{reply:#}");
    assert!(doubt.is_null(), "{doubt:#}");
    assert!(reply["scan"]["findings"]["doubtful"].is_null(), "{reply:#}");
    let types = advice_types(&reply);
    assert!(
        !types
            .iter()
            .any(|t| t.starts_with("oob-identity") || t == "oob-drift-unchecked"),
        "{types:?}"
    );
    // The control and each payload: every send that carried a label.
    let brackets = w.brackets();
    let sends = brackets.len();
    let oob_part = &reply["scan"]["oob"];
    assert_eq!(
        oob_part["sends"].as_u64().expect("sends") + 1,
        u64::try_from(sends).expect("n"),
        "{reply:#}"
    );
    assert!(sends >= 3, "{brackets:?}");
    assert_eq!(identity["brackets"], sends, "{reply:#}");
    let probes = w.probe_flows();
    assert_eq!(probes.len(), sends + 1, "{probes:?}");
    assert_eq!(identity["probes"], sends + 1, "{reply:#}");
    assert!(
        probes
            .iter()
            .all(|(path, status)| path == "/app/me/identity" && *status == 200)
    );
    // Shared: each send's reading before is the one after the send before.
    for pair in brackets.windows(2) {
        assert_eq!(pair[0].1["after"], pair[1].1["before"], "{brackets:?}");
    }
    assert_eq!(w.digests().len(), 1);
}

/// bn-3gsw1: a probe page that does not answer 2xx: the probe failed, so
/// the finding is doubtful (`identity-probe-failed`), saying which probe
/// and why, and still counts. A failed reading is never shared.
#[test]
fn a_failing_probe_makes_the_finding_doubtful_with_its_reason() {
    let oob = Oob::start();
    oob.callbacks_from(TARGET, false);
    let w = World::new(Some(&oob), "");
    w.alice(Some(("/app/me/no-such-page", PRINCIPAL)));
    let (identity, doubt, _, reply) = identity_scan(
        &w,
        "/app/blind/fetch?url=https%3A%2F%2Fexample.test%2F",
        &["--fail-on", "high"],
    );
    assert_eq!(identity["state"], "identity-probe-failed", "{reply:#}");
    assert!(
        identity["why"]
            .as_str()
            .is_some_and(|w| w.starts_with("the probe before a send:") && w.contains("404")),
        "{reply:#}"
    );
    assert_eq!(doubt["reason"], "identity-probe-failed", "{doubt:#}");
    assert_eq!(doubt["identity"]["probe"], "before", "{doubt:#}");
    assert!(
        doubt["identity"]["why"]
            .as_str()
            .is_some_and(|w| w.contains("404")),
        "{doubt:#}"
    );
    let flows = w.probe_flows();
    assert_eq!(flows.len(), 2 * w.brackets().len(), "{flows:?}");
    assert!(flows.iter().all(|(_, status)| *status == 404), "{flows:?}");
    assert_eq!(w.digests().len(), 0);
    let types = advice_types(&reply);
    assert!(types.iter().any(|t| t == "oob-identity-doubt"), "{types:?}");
}

/// bn-3gsw1: a session with no principal rule is not checked: nothing is
/// sent for it, and the scan says so once. A scan with no session has no
/// identity part and says nothing.
#[test]
fn a_session_with_no_identity_probe_is_not_checked_and_the_scan_says_so_once() {
    let oob = Oob::start();
    oob.callbacks_from(TARGET, false);
    let w = World::new(Some(&oob), "");
    w.alice(None);
    let flow = w.import(
        "GET",
        "/app/blind/safe?url=https%3A%2F%2Fexample.test%2F",
        None,
    );
    let reply = w.scan_reply(
        &flow,
        "ssrf.oob",
        &[
            "--session",
            "alice",
            "--points",
            "query",
            "--oob-window",
            "1",
        ],
    );
    let identity = &reply["scan"]["oob"]["identity"];
    assert_eq!(identity["session"], "alice", "{reply:#}");
    assert_eq!(identity["state"], "unchecked", "{reply:#}");
    let types = advice_types(&reply);
    assert_eq!(
        types.iter().filter(|t| *t == "oob-drift-unchecked").count(),
        1,
        "{types:?}"
    );
    assert_eq!(w.probe_flows().len(), 0);

    let reply = w.scan_reply(
        &flow,
        "ssrf.oob",
        &["--points", "query", "--oob-window", "1"],
    );
    assert!(reply["scan"]["oob"]["identity"].is_null(), "{reply:#}");
    assert!(
        !advice_types(&reply)
            .iter()
            .any(|t| t == "oob-drift-unchecked"),
        "{reply:#}"
    );
}

/// bn-9ys7f (bn-76hd round 2): a point whose control has no place in its
/// carrier (a JSON value in no object) is not tested: its label is minted,
/// nothing that carries it is sent, the scan counts it `uncontrolled` and
/// says so (`oob-uncontrolled`), and a fetch of anything gives no finding.
#[test]
fn a_point_whose_control_has_no_place_sends_no_payload_and_the_scan_says_so() {
    let oob = Oob::start();
    oob.callbacks_from(TARGET, false);
    let w = World::new(Some(&oob), "");
    let flow = w.import_with(
        "POST",
        "/app/blind/jsonscan",
        Some(("application/json", r#"["https://example.test/"]"#)),
        &[],
    );
    let reply = w.scan_reply(
        &flow,
        "ssrf.oob",
        &["--methods", "all", "--points", "body", "--oob-window", "1"],
    );
    let oob_part = &reply["scan"]["oob"];
    assert!(
        oob_part["uncontrolled"].as_u64().is_some_and(|n| n >= 1),
        "{reply:#}"
    );
    assert_eq!(oob_part["sends"], 0, "{reply:#}");
    let types = advice_types(&reply);
    assert!(types.iter().any(|t| t == "oob-uncontrolled"), "{types:?}");
    // No payload carried a label, so nothing was recorded as sent, and
    // nothing called back.
    assert_eq!(w.uncontrolled_sends(), 0);
    let conn = w.store();
    let payload_sends: i64 = conn
        .query_row(
            "SELECT count(*) FROM oob_sends s JOIN oob_labels l ON l.label = s.label \
             WHERE json_extract(l.blind, '$.is_control') IS NOT 1",
            [],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(payload_sends, 0);
    assert_eq!(w.findings("ssrf.oob").len(), 0);
}

/// bn-9ys7f (bn-76hd round 2): only a poll that lists every interaction
/// decides a point. After the decide time, a poll filtered by label (or by
/// time) leaves the callback pending; the next unfiltered poll records the
/// finding.
#[test]
fn only_an_unfiltered_poll_decides_a_pending_point() {
    let oob = Oob::start();
    oob.callbacks_from(TARGET, false);
    let w = World::new(Some(&oob), "");
    let flow = w.import(
        "GET",
        "/app/blind/fetch?url=https%3A%2F%2Fexample.test%2F",
        None,
    );
    let scan = w.scan(
        &flow,
        "ssrf.oob",
        &["--points", "query", "--oob-window", OPEN_WINDOW],
    );
    let matched = scan["oob"]["matched"].clone();
    assert_eq!(matched["pending"], 1, "{scan:#}");
    let pending = &matched["inconclusive"][0];
    let label = pending["label"].as_str().expect("label").to_owned();
    let after = OffsetDateTime::parse(&w.close_windows(), &Rfc3339).expect("a time");
    let wait = after - OffsetDateTime::now_utc() + time::Duration::milliseconds(100);
    if wait.is_positive() {
        std::thread::sleep(wait.unsigned_abs());
    }
    let since = (OffsetDateTime::now_utc() - time::Duration::hours(1))
        .format(&Rfc3339)
        .expect("format");
    for filter in [["--label", label.as_str()], ["--since", since.as_str()]] {
        let mut args = vec!["oob", "poll"];
        args.extend_from_slice(&filter);
        let (exit, polled) = w.json(&args);
        assert_eq!(exit, 0, "{polled:#}");
        let tally = &polled["polled"]["blind"];
        assert_eq!(
            tally["findings"].as_u64().unwrap_or(0),
            0,
            "{filter:?}: {polled:#}"
        );
        assert!(w.findings("ssrf.oob").is_empty(), "{filter:?}");
    }
    let (exit, polled) = w.json(&["oob", "poll"]);
    assert_eq!(exit, 0, "{polled:#}");
    let tally = &polled["polled"]["blind"];
    assert_eq!(tally["findings"], 1, "{polled:#}");
    assert_eq!(tally["pending"], 0, "{polled:#}");
    assert_eq!(w.findings("ssrf.oob").len(), 1);
}
