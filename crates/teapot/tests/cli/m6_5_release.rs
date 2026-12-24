//! bn-23n5: the release 1.1 qualification across features (M6.5,
//! notes/m6-5-exit.md). Each 1.1 feature has its own suite; this file runs
//! them together in one project and checks what no single suite can.
//!
//! One world: the built binary, a detached engine logging at `trace`, the
//! testbed, an out-of-band server (its DNS on loopback, a resolver that
//! answers nothing), a decoy listener at `127.0.0.2` that neither the pass
//! nor the scope names, and a pass with a `requests` ceiling that lists the
//! testbed and the server's API. In it the 1.1 features run one after the
//! other: `api import` (a file and a URL), `api infer`, `api diff`, the
//! safe `crawl start --from-api`, `params discover`, `token decode`,
//! `edit`, `sign`, `crack`, `attack` and `--apply`, a blind check
//! (`ssrf.oob`) with `oob poll`, a scan saved with `baselines save` and the
//! CI scan against it (`--baseline --fail-on new`), and the exports.
//!
//! - Containment: every request the testbed read is a flow the engine
//!   recorded as its own, the units the engine handed out are exactly the
//!   requests it sent (the testbed's and the server API's), the ceiling
//!   was never passed, the decoy was never reached and the out-of-scope
//!   import was refused before a job.
//! - Canary sweep: canaries are planted in a JWT (the token and its
//!   signature), an HMAC key, a PEM private key (found also when cut, or
//!   split by markup), an imported API description's credential example, a
//!   word list, a key read here for `--remote`, and the out-of-band client
//!   secret. None is in any output, help or error, the audit log, the
//!   engine's log (`trace`, the same file a panic goes to), a report, a
//!   baseline, an export (HAR, curl, `HTTPie`, raw, findings) or any file
//!   written under the world, also after the engine is killed and started
//!   again. The project database is the private store; only the API
//!   example is checked there too (it is masked at import).
//!
//! Every wait has a hang guard; nothing asserts a wall-clock duration.
//! Sends go only to loopback.

use std::cell::RefCell;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::Instant;

use serde_json::{Value, json};
use teapot_oob::delegation::{Lookup, Resolve};
use teapot_oob::dns::Name;
use teapot_oob::server::{self, Config, DomainConfig, Limits, Server};
use teapot_testbed::endpoints::app::blind::{self, Blind};
use teapot_testbed::endpoints::app::challenge::FIXED_NOW;
use teapot_testbed::endpoints::app::jwt::{self, PUBLIC_TEST_STRONG_SECRET, SERVER_KEY};
use teapot_testbed::server::Testbed;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::authz_compare::teapot_command;
use crate::exit_codes::{code, stderr, stdout};
use crate::leakage_m4::{forms, squash};

/// The requests ceiling of the world's pass: far above what the run sends,
/// so the run ends with units left and the count is exact.
const CEILING: u64 = 3000;

/// The key `token sign` and `token crack` are given, and the secret the
/// canary token is signed with (an HMAC secret only this test knows).
const HMAC_KEY: &str = "LK11hmac-9c4e2a7f1b3d5e80";
/// The subject of the canary token (the token's text is the canary; its
/// claims are what `token decode` is for).
const SUBJECT: &str = "lk11-subject";
/// Words of the word list that sign nothing.
const WORD_A: &str = "LK11word-3b8f1d6a2c9e4071";
const WORD_B: &str = "LK11word-7e2c5a9d1f4b6083";
/// An imported API description's credential example (an API key header).
const API_EXAMPLE: &str = "LK11apiex-5d1a8c3e7b2f9046";
/// A secret read here and sent through `--remote`.
const REMOTE_SECRET: &str = "LK11remote-2f6b9d3a8c1e5047";

/// Where a blind fixture calls back from: not teapot's address.
const TARGET: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
const DOMAIN: &str = "oob.test";
/// A scan that decides its blind points at its own end (`oob_blind.rs`).
const DECIDE_AT_END: [&str; 6] = ["--points", "query", "--oob-window", "3", "--oob-wait", "30"];

/// A resolver that says no name exists: nothing leaves the machine.
struct NoSuch;

impl Resolve for NoSuch {
    fn ns(&self, _: &Name, _: Instant) -> Lookup<Vec<Name>> {
        Lookup::NoName
    }
    fn addrs(&self, _: &Name, _: Instant) -> Lookup<Vec<IpAddr>> {
        Lookup::NoName
    }
}

/// The out-of-band server, its data directory and one client's secret.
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
            .add_client("release", OffsetDateTime::now_utc())
            .expect("client");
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
            public_ip: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            ..DomainConfig::new(DOMAIN)
        };
        let server = server::start_with(&config, Some(&domain), Arc::new(NoSuch)).expect("start");
        blind::configure(Some(Blind {
            allow: vec![server.http()],
            dns: server.dns(),
            from: TARGET,
            defer: false,
        }))
        .expect("loopback");
        Self {
            _dir: dir,
            server,
            secret: secret.expose_secret().to_owned(),
        }
    }

    fn origin(&self) -> String {
        format!("https://{}", self.server.api())
    }
}

/// The world: see the module's documentation.
pub struct Release {
    tmp: tempfile::TempDir,
    testbed: Testbed,
    oob: Oob,
    /// At `127.0.0.2`, on a port of its own: no pass or scope names it.
    decoy: TcpListener,
    /// Every output a command printed: (its words, stdout and stderr).
    outputs: RefCell<Vec<(String, String)>>,
}

impl Release {
    pub fn new() -> Self {
        Self::build(CEILING, true)
    }

    /// [`Release::new`] with a pass whose `requests` ceiling is `ceiling`.
    pub fn with_ceiling(ceiling: u64) -> Self {
        Self::build(ceiling, true)
    }

    /// [`Release::new`] with the out-of-band server running but not
    /// configured (the `oob` guide topic configures it).
    fn without_oob_config() -> Self {
        Self::build(CEILING, false)
    }

    fn build(ceiling: u64, oob_config: bool) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "config/teapot/scripts", "inputs", "out"] {
            fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let testbed = Testbed::start().expect("testbed");
        let decoy = TcpListener::bind(SocketAddr::new(TARGET, 0)).expect("decoy");
        decoy.set_nonblocking(true).expect("nonblocking decoy");
        let oob = Oob::start();
        let w = Self {
            tmp,
            testbed,
            oob,
            decoy,
            outputs: RefCell::new(Vec::new()),
        };
        w.ok(&["projects", "init"]);
        w.ok(&["config", "set", "log.level", "trace"]);
        w.ok(&["config", "set", "jobs.rate", "1000"]);
        if oob_config {
            let secret = w.input("oob-client-secret", &w.oob.secret);
            let origin = w.oob.origin();
            w.ok(&[
                "sessions",
                "create",
                "oob",
                "--origin",
                &origin,
                "--secret",
                &format!("client=@{}", secret.display()),
            ]);
            w.ok(&["config", "set", "oob.server", &origin]);
            w.ok(&["config", "set", "oob.pin", &w.oob.server.pin().to_string()]);
            w.ok(&["config", "set", "oob.client", "oob.client"]);
        }
        w.write_pass(ceiling);
        w.start();
        w.ok(&["scope", "add", "127.0.0.1"]);
        w
    }

    pub fn root(&self) -> &Path {
        self.tmp.path()
    }

    pub fn project(&self) -> PathBuf {
        self.root().join("p")
    }

    fn pass_path(&self) -> PathBuf {
        self.root().join("engagement.pass.toml")
    }

    pub fn tb_origin(&self) -> String {
        format!("http://{}", self.testbed.http_addr())
    }

    fn decoy_origin(&self) -> String {
        format!("http://{}", self.decoy.local_addr().expect("decoy"))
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
            "format = 1\nid = \"teapot-release-1-1\"\nname = \"teapot release 1.1 qualification\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-23n5\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"loopback\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = [{}, {}]\n\n\
             [ceilings]\nrequests = {ceiling}\n",
            stamp(now - time::Duration::hours(1)),
            stamp(now + time::Duration::days(1)),
            self.testbed.http_addr().port(),
            self.oob.server.api().port(),
        );
        let path = self.pass_path();
        fs::write(&path, text).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    fn stop(&self) {
        self.ok(&["proxy", "stop", "--timeout", "10"]);
    }

    fn start(&self) {
        let pass = self.pass_path().display().to_string();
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

    /// A file of this test's own input (a key, a word list, a description),
    /// mode 0600 under `inputs/`: the one place the sweep leaves out.
    fn input(&self, name: &str, text: &str) -> PathBuf {
        let path = self.root().join("inputs").join(name);
        fs::write(&path, text).expect("input");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        path
    }

    /// `teapot ARGS`, its output kept for the sweep.
    fn run(&self, args: &[&str]) -> Output {
        let out = teapot_command(self.root(), &self.project(), args)
            .output()
            .expect("teapot runs");
        self.outputs
            .borrow_mut()
            .push((args.join(" "), format!("{}{}", stdout(&out), stderr(&out))));
        out
    }

    fn ok(&self, args: &[&str]) {
        let out = self.run(args);
        assert_eq!(code(&out), 0, "{args:?}: {}{}", stdout(&out), stderr(&out));
    }

    /// `ARGS --json`: the exit and the envelope (stdout on 0 and 3).
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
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
        let value = serde_json::from_str(last).unwrap_or_else(|e| {
            panic!("{args:?}: not JSON ({e}): {}{}", stdout(&out), stderr(&out))
        });
        (exit, value)
    }

    /// `ARGS --json` that must exit with one of `exits`.
    fn expect(&self, args: &[&str], exits: &[i32]) -> Value {
        let (exit, value) = self.json(args);
        assert!(exits.contains(&exit), "{args:?}: exit {exit}: {value:#}");
        value
    }

    fn store(&self) -> teapot_store::annotate::Connection {
        let dir = teapot_store::project::ProjectDir::new(self.project());
        // A read through the engine first: its writer has settled what the
        // commands so far handed it.
        let out = teapot_command(
            self.root(),
            &self.project(),
            &["flows", "list", "--limit", "1"],
        )
        .output()
        .expect("teapot runs");
        assert_eq!(code(&out), 0, "wait for the store: {}", stderr(&out));
        teapot_store::open::open_read(&dir).expect("open")
    }

    /// Imports one flow from a HAR: `method url` with `headers`, answered 200.
    fn import(&self, method: &str, url: &str, headers: &[(&str, &str)]) -> u64 {
        let headers: Vec<Value> = headers
            .iter()
            .map(|(n, v)| json!({"name": n, "value": v}))
            .collect();
        let har = json!({"log": {"version": "1.2", "creator": {"name": "release"}, "entries": [{
            "startedDateTime": "2026-12-16T10:00:00Z",
            "request": {"method": method, "url": url, "httpVersion": "HTTP/1.1",
                "headers": headers, "bodySize": 0},
            "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1", "headers": [],
                "bodySize": 3, "content": {"size": 3, "text": "ok\n"}}
        }]}});
        let n = fs::read_dir(self.root().join("inputs")).map_or(0, Iterator::count);
        let file = self.input(&format!("flow-{n}.har"), &har.to_string());
        let value = self.expect(&["flows", "import", &file.to_string_lossy()], &[0]);
        value["import"]["first_flow"].as_u64().expect("first flow")
    }

    fn decoy_untouched(&self) -> bool {
        matches!(self.decoy.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
    }

    /// `proxy status`'s `health.requests`.
    fn units(&self) -> Value {
        let status = self.expect(&["proxy", "status"], &[0]);
        status["proxy"]["health"]["requests"].clone()
    }
}

impl Drop for Release {
    fn drop(&mut self) {
        let _ = teapot_command(
            self.root(),
            &self.project(),
            &["proxy", "stop", "--timeout", "10"],
        )
        .output();
        let _ = blind::configure(None);
    }
}

/// What [`drive`] made, for the checks after it.
pub struct Driven {
    /// The canary token, as the reference flow carries it.
    token: String,
    /// The token `token crack` cracks (signed with [`HMAC_KEY`]).
    crackable: String,
    /// Units `proxy status` said were handed out before the run.
    handed_before: u64,
    /// `token attack`'s own report.
    attack: Value,
}

/// A small `OpenAPI` description of the testbed's documented API with a
/// credential example (an API key header) and a safe operation only.
fn described(server: &str) -> String {
    json!({
        "openapi": "3.0.3",
        "info": {"title": "release", "version": "1"},
        "servers": [{"url": server}],
        "paths": {
            "/app/docs-api/v1/teas": {"get": {
                "operationId": "listTeas",
                "parameters": [
                    {"name": "limit", "in": "query", "schema": {"type": "integer", "example": 2}},
                    {"name": "X-Api-Key", "in": "header", "example": API_EXAMPLE}
                ]
            }},
            "/app/docs-api/v1/health": {"get": {"operationId": "health"}}
        }
    })
    .to_string()
}

/// Runs every 1.1 feature once in `w`, in the order a person would.
#[allow(
    clippy::too_many_lines,
    reason = "one engagement, feature after feature, in order"
)]
pub fn drive(w: &Release) -> Driven {
    let tb = w.tb_origin();
    let handed_before = w.units()["handed"].as_u64().unwrap_or(0);

    // API: a description from a file (a credential example in it) and one
    // the engine fetches by URL, the safe crawl of the first, infer and
    // diff. A description on the decoy's origin is refused before a job.
    let doc = w.input("openapi.json", &described(&tb));
    let imported = w.expect(&["api", "import", &doc.to_string_lossy()], &[0]);
    assert!(
        imported["api"]["masked_examples"].as_u64() >= Some(1),
        "{imported:#}"
    );
    let document = imported["api"]["document"]
        .as_u64()
        .expect("document")
        .to_string();
    let url = format!("{tb}/app/docs-api/spec/openapi.json");
    w.expect(&["api", "import", &url], &[0]);
    let decoy_doc = w.input("decoy.json", &described(&w.decoy_origin()));
    let decoy = w.expect(&["api", "import", &decoy_doc.to_string_lossy()], &[0]);
    let decoy = decoy["api"]["document"]
        .as_u64()
        .expect("document")
        .to_string();
    let refused = w.expect(
        &["crawl", "start", "--from-api", &decoy, "--wait", "--yes"],
        &[4],
    );
    assert_eq!(refused["error"]["reason"], "out-of-scope", "{refused:#}");
    let crawled = w.expect(
        &["crawl", "start", "--from-api", &document, "--wait", "--yes"],
        &[0],
    );
    assert_eq!(crawled["crawl"]["state"], "completed", "{crawled:#}");
    w.expect(
        &[
            "api",
            "infer",
            "127.0.0.1",
            "--output",
            "out/api-inferred.json",
        ],
        &[0],
    );
    w.expect(&["api", "diff", "127.0.0.1"], &[0]);

    // params discover: a small run on a recorded flow.
    let report = w.import("GET", &format!("{tb}/app/hidden/report?period=weekly"), &[]);
    w.expect(
        &[
            "params",
            "discover",
            &report.to_string(),
            "--class",
            "query",
            "--max-candidates",
            "16",
            "--session",
            "none",
            "--yes",
        ],
        &[0, 3],
    );

    // Tokens. The canary token is the testbed's (its strong secret, our
    // subject), so its row accepts it as recorded; the cracked one is
    // signed with our HMAC key.
    let token = jwt::issue(PUBLIC_TEST_STRONG_SECRET, SUBJECT, "user", FIXED_NOW);
    let crackable = jwt::issue(HMAC_KEY, "lk11-crack", "user", FIXED_NOW);
    let bearer = format!("Bearer {token}");
    let attacked = w.import(
        "GET",
        &format!("{tb}/app/jwt/weak-control/whoami"),
        &[("Authorization", &bearer)],
    );
    let applied = w.import(
        "GET",
        &format!("{tb}/app/jwt/no-sig-control/admin"),
        &[("Authorization", &bearer)],
    );
    let rs_token = jwt::issue_rs256("lk11-rs", "user", FIXED_NOW);
    let rs_bearer = format!("Bearer {rs_token}");
    let rs_flow = w.import(
        "GET",
        &format!("{tb}/app/jwt/rs-confusion-control/admin"),
        &[("Authorization", &rs_bearer)],
    );
    let crack_bearer = format!("Bearer {crackable}");
    let crack_flow = w.import(
        "GET",
        &format!("{tb}/app/jwt/weak/whoami"),
        &[("Authorization", &crack_bearer)],
    );
    let hmac = w.input("hmac.key", HMAC_KEY);
    let pem = w.input("rsa.pem", SERVER_KEY);
    let words = w.input("words.txt", &format!("{WORD_A}\n{HMAC_KEY}\n{WORD_B}\n"));
    let hmac_arg = format!("@{}", hmac.display());
    let pem_arg = format!("@{}", pem.display());
    let (attacked, applied, rs_flow, crack_flow) = (
        attacked.to_string(),
        applied.to_string(),
        rs_flow.to_string(),
        crack_flow.to_string(),
    );
    w.expect(&["token", "decode", "--from", &attacked], &[0]);
    let cracked = w.expect(
        &[
            "token",
            "crack",
            "--from",
            &crack_flow,
            "--wordlist",
            &words.to_string_lossy(),
        ],
        &[0],
    );
    assert_eq!(cracked["token"]["line"], 2, "{cracked:#}");
    assert_eq!(cracked["token"]["secret_shown"], false, "{cracked:#}");
    let attack = w.expect(
        &["token", "attack", &attacked, "--accept-status", "200"],
        &[0, 3],
    );
    let admin = r#"/role="admin""#;
    for args in [
        &[
            "token", "edit", "--apply", &applied, "--set", admin, "--yes",
        ][..],
        &[
            "token", "sign", "--apply", &applied, "--set", admin, "--key", &hmac_arg, "--yes",
        ],
        &[
            "token", "sign", "--apply", &rs_flow, "--set", admin, "--key", &pem_arg, "--yes",
        ],
    ] {
        let sent = w.expect(args, &[0, 3, 4]);
        assert_eq!(sent["token"]["applied"]["sent"], 1, "{args:?}: {sent:#}");
    }

    // A blind check and the poll after it.
    w.expect(&["oob", "status"], &[0]);
    let fetch = w.import(
        "GET",
        &format!("{tb}/app/blind/fetch?url=https%3A%2F%2Fexample.test%2F"),
        &[],
    );
    let mut args = vec!["scan", "start"];
    let fetch = fetch.to_string();
    args.extend([fetch.as_str(), "--checks", "ssrf.oob"]);
    args.extend(DECIDE_AT_END);
    args.extend(["--wait", "--yes"]);
    let blind = w.expect(&args, &[0]);
    assert_eq!(blind["scan"]["oob"]["matched"]["findings"], 1, "{blind:#}");
    w.expect(&["oob", "poll"], &[0]);

    // A scan saved as a baseline, and the CI scan judged against it.
    let page = w.import("GET", &format!("{tb}/app/vuln/xss/html?page=1"), &[]);
    let page = page.to_string();
    let scan = |extra: &[&str], exits: &[i32]| {
        let mut args = vec![
            "scan",
            "start",
            page.as_str(),
            "--checks",
            "xss.reflected",
            "--points",
            "query",
            "--wait",
            "--yes",
        ];
        args.extend_from_slice(extra);
        w.expect(&args, exits)
    };
    let first = scan(&[], &[0]);
    let job = first["scan"]["job"].as_u64().expect("job").to_string();
    w.expect(&["baselines", "save", "main", "--job", &job], &[0]);
    let ci = scan(&["--baseline", "main", "--fail-on", "new"], &[0]);
    assert_eq!(ci["scan"]["baseline"]["passed"], true, "{ci:#}");

    Driven {
        token,
        crackable,
        handed_before,
        attack,
    }
}

/// A request as it crossed the boundary: where it went, and every part of
/// it a different request would change. Built from the store and from the
/// testbed's own record, so the two compare.
#[derive(Clone, Debug)]
struct Sent {
    /// `host:port` the request was sent to.
    dest: String,
    method: Vec<u8>,
    /// The request target as spelled (origin or absolute form).
    target: Vec<u8>,
    /// Header names and values as spelled, in order.
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// SHA-256 of the body.
    digest: [u8; 32],
}

/// The product's own redaction of `wire`: the engine's literal masker
/// (`teapot_core::redact::literal`, the one the store's writer applies to a
/// request's target, header values and bodies, in place and at the same
/// length), with the secrets the engine registered registered here too
/// ([`register_known_secrets`]).
fn redacted(wire: &[u8]) -> Vec<u8> {
    let mut out = wire.to_vec();
    teapot_core::redact::literal::mask(&mut out);
    out
}

/// The subjects the world's tokens are issued for (the test planted them).
const PLANTED_SUBJECTS: [&str; 5] = [
    SUBJECT,
    "lk11-crack",
    "lk11-rs",
    "lk11-remote",
    "lk11-ceiling",
];

/// A bearer credential's field value: `Bearer ` and a JWT (three
/// base64url segments, the first two JSON when decoded) issued for one of
/// [`PLANTED_SUBJECTS`].
fn is_planted_bearer(value: &[u8]) -> bool {
    use base64::Engine as _;
    let Some(token) = value.strip_prefix(b"Bearer ") else {
        return false;
    };
    let parts: Vec<&[u8]> = token.split(|b| *b == b'.').collect();
    if parts.len() != 3 {
        return false;
    }
    let json = |p: &[u8]| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(p)
            .ok()
            .and_then(|j| serde_json::from_slice::<Value>(&j).ok())
    };
    json(parts[0]).is_some()
        && json(parts[1])
            .and_then(|c| c["sub"].as_str().map(str::to_owned))
            .is_some_and(|sub| PLANTED_SUBJECTS.contains(&sub.as_str()))
}

/// How many times `token attack` sends each control (the product's
/// `CONTROLS`; `token attack`'s report says the same, checked below).
const CONTROLS_EACH: usize = 3;

/// The credentials the run is expected to send, each with how many times,
/// derived from the steps the test drives and recomputed with the
/// product's own token code (`teapot_core::token`) from what it planted:
///
/// - `token attack` on the canary token: the valid control (the canary
///   itself) and the invalid control ([`attack::invalid_control`]) each
///   [`CONTROLS_EACH`] times, and every case `attack::cases` builds with no
///   key material once (the `alg` words, the removed signature, the empty
///   and traversal `kid`);
/// - `token edit --apply` (`role` set to `admin`, signature kept) once, and
///   `token sign --apply` once with the HMAC key (HS256) and once with the
///   PEM key on the RS256 token (RS256 PKCS1 is deterministic).
///
/// The planted RS256 and `--remote` tokens are never sent as they are, so
/// they are not here: sending one is an extra. The non-token control is
/// random; it is judged by shape in [`assert_credentials_expected`].
fn expected_credentials(canary: &str) -> std::collections::BTreeMap<Vec<u8>, (String, usize)> {
    use teapot_core::token::attack::{Material, cases, invalid_control};
    use teapot_core::token::sign::{Alg, Change, Signing, Target, make};
    let rs = jwt::issue_rs256("lk11-rs", "user", FIXED_NOW);
    let admin = Change::Set {
        target: Target::Claims,
        path: "/role",
        value: "\"admin\"",
    };
    let mut want: Vec<(String, String, usize)> = vec![
        (
            "the valid control".to_owned(),
            canary.to_owned(),
            CONTROLS_EACH,
        ),
        (
            "the invalid control".to_owned(),
            invalid_control(canary).expect("control"),
            CONTROLS_EACH,
        ),
    ];
    let (built, _) = cases(canary, &Material::default()).expect("cases");
    for c in built {
        want.push((format!("case {}", c.info.name), c.token, 1));
    }
    want.push((
        "token edit --apply".to_owned(),
        make(canary, &[admin], None).expect("edit").text,
        1,
    ));
    let hmac = Signing {
        alg: Some(Alg::Hs256),
        key: HMAC_KEY,
    };
    want.push((
        "token sign --apply (HMAC)".to_owned(),
        make(canary, &[admin], Some(hmac)).expect("sign").text,
        1,
    ));
    let pem = Signing {
        alg: None,
        key: SERVER_KEY,
    };
    want.push((
        "token sign --apply (PEM)".to_owned(),
        make(&rs, &[admin], Some(pem)).expect("sign rs").text,
        1,
    ));
    let mut out: std::collections::BTreeMap<Vec<u8>, (String, usize)> =
        std::collections::BTreeMap::default();
    for (label, token, times) in want {
        let entry = out
            .entry(format!("Bearer {token}").into_bytes())
            .or_insert_with(|| (label.clone(), 0));
        if entry.0 != label {
            entry.0 = format!("{} / {label}", entry.0);
        }
        entry.1 += times;
    }
    out
}

/// The `sub` claim of a bearer credential, for a message (never the token).
fn subject_of(value: &[u8]) -> String {
    use base64::Engine as _;
    value
        .strip_prefix(b"Bearer ")
        .and_then(|t| t.split(|b| *b == b'.').nth(1))
        .and_then(|p| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(p)
                .ok()
        })
        .and_then(|j| serde_json::from_slice::<Value>(&j).ok())
        .and_then(|c| c["sub"].as_str().map(str::to_owned))
        .unwrap_or_else(|| "(no subject)".to_owned())
}

/// The credentials the testbed read ([`Sent`] records) are exactly the
/// expected ones ([`expected_credentials`]) the expected number of times:
/// none missing, none extra, none duplicated, and the non-token control
/// (base64url text of the canary token's length, no dot) exactly
/// [`CONTROLS_EACH`] times, the same text each time. A message names the
/// step or the subject and the counts, never a token.
fn credential_mismatches(wire: &[Sent], canary: &str) -> Vec<String> {
    let expected = expected_credentials(canary);
    let mut seen: std::collections::BTreeMap<Vec<u8>, usize> =
        std::collections::BTreeMap::default();
    for request in wire {
        for (name, value) in &request.headers {
            if name.eq_ignore_ascii_case(b"authorization") {
                *seen.entry(value.clone()).or_default() += 1;
            }
        }
    }
    let mut bad = Vec::new();
    let mut other: Vec<(&Vec<u8>, usize)> = Vec::new();
    for (value, count) in &seen {
        if !expected.contains_key(value) {
            other.push((value, *count));
        }
    }
    for (value, (label, want)) in &expected {
        let got = seen.get(value).copied().unwrap_or(0);
        if got != *want {
            bad.push(format!(
                "{label} (subject {}): sent {got} times, expected {want}",
                subject_of(value)
            ));
        }
    }
    // What is left must be the one non-token control, three times.
    let shape = |v: &[u8]| {
        v.strip_prefix(b"Bearer ").is_some_and(|t| {
            t.len() == canary.len()
                && t.iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
    };
    let (controls, strangers): (Vec<_>, Vec<_>) = other.into_iter().partition(|(v, _)| shape(v));
    if controls.len() != 1 || controls[0].1 != CONTROLS_EACH {
        let counts: Vec<usize> = controls.iter().map(|c| c.1).collect();
        bad.push(format!(
            "the non-token control: {} distinct values with counts {counts:?}, expected 1 with {CONTROLS_EACH}",
            controls.len()
        ));
    }
    for (value, count) in strangers {
        bad.push(format!(
            "a credential for subject {} sent {count} times that no step of the run explains ({})",
            subject_of(value),
            if is_planted_bearer(value) {
                "a JWT for a planted subject"
            } else {
                "not a JWT of the test's"
            }
        ));
    }
    bad
}

/// [`credential_mismatches`] is empty, and `token attack`'s own report agrees
/// with the counts the expectation uses.
fn assert_credentials_expected(wire: &[Sent], d: &Driven) {
    assert_eq!(
        d.attack["attacked"]["controls"]["each"], CONTROLS_EACH,
        "{:#}",
        d.attack
    );
    // 3 controls of 3, then every case once: the count the expectation sends.
    let cases = teapot_core::token::attack::cases(
        &d.token,
        &teapot_core::token::attack::Material::default(),
    )
    .expect("cases")
    .0
    .len();
    assert_eq!(
        d.attack["attacked"]["sent"],
        3 * CONTROLS_EACH + cases,
        "{:#}",
        d.attack
    );
    assert_eq!(
        d.attack["attacked"]["controls"]["verdict"], "agree",
        "{:#}",
        d.attack
    );
    let bad = credential_mismatches(wire, &d.token);
    assert_eq!(bad, Vec::<String>::new(), "credentials sent");
}

/// The `Authorization` field of the store is the one on the wire: equal as
/// it is, or masked at rest by the writer (it holds a registered token,
/// which the store never keeps raw) and then equal to the product's own
/// redaction of a bearer JWT issued for a subject the test planted.
/// Nothing else may differ.
fn credential_is(stored: &[u8], wire: &[u8]) -> bool {
    stored == wire || (is_planted_bearer(wire) && stored == redacted(wire))
}

/// Registers, in this process's masker, the secrets the engine registered
/// in the world: the parts (`teapot_core::token::attack::maskable`, the
/// function the engine registers with) of the secrets the run used, and
/// the out-of-band client secret whole; and the parts of every bearer token
/// the testbed read (`wire`): the engine registers each token it forges
/// and sends (`token attack`, `edit`, `sign --apply`) before it sends it,
/// and the test cannot know those in advance.
///
/// What this cannot check: that the bytes under a mask are the registered
/// value and not another. A mask hides its value; what is compared is that
/// everything around it is the wire's, byte for byte, and that the mask is
/// the product's own, of the same length, at the same place. A value the
/// engine did not register is masked here and not in the store: the field
/// then fails, and there is no wildcard.
fn register_known_secrets(w: &Release, d: &Driven, wire: &[Sent]) {
    use teapot_core::redact::literal::register;
    use teapot_core::token::attack::maskable;
    for (_, secret) in canaries(w, d) {
        for part in maskable(secret.as_bytes()) {
            let _ = register(part);
        }
        let _ = register(secret.as_bytes());
    }
    for part in maskable(SERVER_KEY.as_bytes()) {
        let _ = register(part);
    }
    for request in wire {
        for (name, value) in &request.headers {
            if name.eq_ignore_ascii_case(b"authorization")
                && let Some(token) = value.strip_prefix(b"Bearer ")
            {
                for part in maskable(token) {
                    let _ = register(part);
                }
            }
        }
    }
}

impl Sent {
    /// True when `self` (from the store) is the request `wire` (from the
    /// testbed): same destination, method, target, headers and body, raw
    /// against raw. The one field that may differ is a bearer credential the
    /// store masked at rest ([`credential_is`]): the writer masks every
    /// registered secret before storing, so the raw token is nowhere in the
    /// store, and a mask is compared with the product's own redaction. A
    /// mask anywhere else (a query, another header, a body) is a mismatch.
    fn is(&self, wire: &Self) -> bool {
        self.dest == wire.dest
            && self.method == wire.method
            && self.target == wire.target
            && self.digest == wire.digest
            && self.headers.len() == wire.headers.len()
            && self.headers.iter().zip(&wire.headers).all(|(s, w)| {
                s.0 == w.0
                    && if s.0.eq_ignore_ascii_case(b"authorization") {
                        credential_is(&s.1, &w.1)
                    } else {
                        s.1 == w.1
                    }
            })
    }

    /// The destination, the authority of an absolute-form target and the
    /// `Host` header name one host.
    fn consistent(&self) -> Result<(), String> {
        let text = |b: &[u8]| String::from_utf8_lossy(b).to_ascii_lowercase();
        if let (Some((_, authority)), _, _) = split_target(&self.target)
            && text(&authority) != self.dest
        {
            return Err(format!("the target's authority is not {}", self.dest));
        }
        for (name, value) in &self.headers {
            if name.eq_ignore_ascii_case(b"host") && text(value) != self.dest {
                return Err(format!("the Host header is not {}", self.dest));
            }
        }
        Ok(())
    }

    /// What a failure prints: names and the target's shape, never a value.
    fn show(&self) -> String {
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        let (absolute, path, query) = split_target(&self.target);
        let query = query.map_or_else(String::new, |q| {
            let names: Vec<String> = q
                .iter()
                .map(|p| text(p.split(|b| *b == b'=').next().unwrap_or_default()))
                .collect();
            format!("?{}", names.join("&"))
        });
        let headers: Vec<String> = self.headers.iter().map(|h| text(&h.0)).collect();
        let authority =
            absolute.map_or_else(String::new, |(s, a)| format!("{}://{}", text(&s), text(&a)));
        format!(
            "{} {authority}{}{query} -> {} headers {headers:?} body {}",
            text(&self.method),
            text(&path),
            self.dest,
            self.digest.iter().take(4).fold(String::new(), |mut s, b| {
                use std::fmt::Write as _;
                let _ = write!(s, "{b:02x}");
                s
            })
        )
    }
}

/// A request target, split without losing a byte of it: the absolute
/// form's scheme and authority, the path, the query's pairs.
#[allow(clippy::type_complexity)]
fn split_target(target: &[u8]) -> (Option<(Vec<u8>, Vec<u8>)>, Vec<u8>, Option<Vec<Vec<u8>>>) {
    let (absolute, rest) = match target.windows(3).position(|w| w == b"://") {
        Some(at) if !target[..at].contains(&b'/') => {
            let after = &target[at + 3..];
            let end = after
                .iter()
                .position(|b| *b == b'/' || *b == b'?')
                .unwrap_or(after.len());
            (
                Some((target[..at].to_vec(), after[..end].to_vec())),
                &after[end..],
            )
        }
        _ => (None, target),
    };
    let (path, query) = rest
        .iter()
        .position(|b| *b == b'?')
        .map_or((rest, None), |at| {
            (
                &rest[..at],
                Some(
                    rest[at + 1..]
                        .split(|b| *b == b'&')
                        .map(<[u8]>::to_vec)
                        .collect(),
                ),
            )
        });
    (absolute, path.to_vec(), query)
}

/// One stored flow, as the containment checks read it.
struct Stored {
    origin: String,
    provenance: String,
    sent: Sent,
}

/// Every flow of the store.
fn flows(w: &Release) -> Vec<Stored> {
    use teapot_core::flow::{BodyRef, FlowId};
    use teapot_store::query::BodyRead;
    use teapot_store::record::MessageKind;
    let conn = w.store();
    let mut stmt = conn
        .prepare("SELECT id FROM flows ORDER BY id")
        .expect("prepare");
    let ids: Vec<i64> = stmt
        .query_map([], |r| r.get(0))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect();
    let reader =
        teapot_store::query::FlowReader::open(&teapot_store::project::ProjectDir::new(w.project()))
            .expect("reader");
    ids.into_iter()
        .map(|id| {
            let id = u64::try_from(id).expect("id");
            let flow = reader.get(FlowId(id)).expect("read").expect("flow");
            let request = flow.request_sent.as_ref().unwrap_or(&flow.request);
            let (method, target) = request.line.as_ref().map_or_else(
                || (Vec::new(), Vec::new()),
                |l| (l.method.as_bytes().to_vec(), l.target.as_bytes().to_vec()),
            );
            let headers = request
                .headers
                .iter()
                .map(|h| (h.name().to_vec(), h.value().to_vec()))
                .collect();
            let body = match request.body.as_ref().map(|b| &b.content) {
                None => Vec::new(),
                Some(BodyRef::Bytes(b)) => b.0.clone(),
                Some(BodyRef::Hash(h)) => {
                    let kind = if flow.request_sent.is_some() {
                        MessageKind::RequestSent
                    } else {
                        MessageKind::Request
                    };
                    let read = reader
                        .read_body(
                            FlowId(id),
                            kind,
                            BodyRead {
                                decode: false,
                                max_bytes: teapot_store::query::MAX_BODY_READ,
                            },
                        )
                        .expect("body")
                        .expect("the stored body");
                    assert!(!read.cut, "flow {id}: the stored body is longer than read");
                    // The bytes are what is compared, not the hash recorded
                    // beside them.
                    assert_eq!(h.0, sha256(&read.bytes), "flow {id}: body hash");
                    read.bytes
                }
                Some(other) => {
                    panic!("a stored body of a kind this check does not read: {other:?}")
                }
            };
            let dest = flow
                .destination
                .map_or_else(String::new, |d| format!("{}:{}", d.host, d.port));
            Stored {
                origin: flow.origin.as_str().to_owned(),
                provenance: flow.provenance.as_str().to_owned(),
                sent: Sent {
                    dest,
                    method,
                    target,
                    headers,
                    digest: sha256(&body),
                },
            }
        })
        .collect()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes).into()
}

/// The header lines of a request head, as received.
fn head_headers(head: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut lines = head.split(|b| *b == b'\n').skip(1);
    let mut out = Vec::new();
    for line in lines.by_ref() {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        let at = line.iter().position(|b| *b == b':').unwrap_or(line.len());
        let value = line.get(at + 1..).unwrap_or_default();
        out.push((line[..at].to_vec(), value.trim_ascii().to_vec()));
    }
    out
}

/// Every request the testbed read, from its own record: the connection's
/// listener address, the head as received, the body.
fn read_at_the_testbed(w: &Release) -> Vec<Sent> {
    let mut out = Vec::new();
    for conn in w.testbed.recorder().connections() {
        assert_eq!(conn.heads.len(), conn.targets.len(), "{conn:?}");
        assert_eq!(
            conn.requests,
            conn.targets.len() as u64,
            "a connection's record is cut"
        );
        for ((line, head), body) in conn.targets.iter().zip(&conn.heads).zip(&conn.bodies) {
            let (method, target) = line.split_once(' ').unwrap_or((line.as_str(), ""));
            let body = body.as_ref().expect("the testbed recorded the body");
            out.push(Sent {
                dest: format!("{}:{}", conn.local.ip(), conn.local.port()),
                method: method.as_bytes().to_vec(),
                target: target.as_bytes().to_vec(),
                headers: head_headers(head),
                digest: body.sha256,
            });
        }
    }
    out
}

/// One augmenting path of the bipartite matching (Kuhn's algorithm).
fn augment(i: usize, edges: &[Vec<usize>], owner: &mut [Option<usize>], seen: &mut [bool]) -> bool {
    for &j in &edges[i] {
        if std::mem::replace(&mut seen[j], true) {
            continue;
        }
        if owner[j].is_none_or(|k| augment(k, edges, owner, seen)) {
            owner[j] = Some(i);
            return true;
        }
    }
    false
}

/// Every originated request in `stored` is one request of `wire`, and the
/// reverse: a one-to-one pairing (a maximum bipartite matching, so a
/// pairing that exists is found whatever the order).
fn assert_same_requests(stored: &[&Sent], wire: &[Sent]) {
    for s in stored.iter().copied().chain(wire) {
        if let Err(why) = s.consistent() {
            panic!("{why}: {}", s.show());
        }
    }
    let edges: Vec<Vec<usize>> = stored
        .iter()
        .map(|s| (0..wire.len()).filter(|j| s.is(&wire[*j])).collect())
        .collect();
    let mut owner: Vec<Option<usize>> = vec![None; wire.len()];
    let mut unmatched: Vec<&Sent> = Vec::new();
    for (i, s) in stored.iter().enumerate() {
        if !augment(i, &edges, &mut owner, &mut vec![false; wire.len()]) {
            unmatched.push(s);
        }
    }
    let left: Vec<String> = owner
        .iter()
        .zip(wire)
        .filter(|(o, _)| o.is_none())
        .map(|(_, w)| w.show())
        .collect();
    let extra: Vec<String> = unmatched.iter().map(|s| s.show()).collect();
    assert!(
        extra.is_empty() && left.is_empty(),
        "the store holds requests the testbed did not read as stored: {extra:#?}\n\
         the testbed read requests the store does not hold: {left:#?}"
    );
}

#[cfg(test)]
mod matcher {
    use super::*;
    use teapot_core::redact::literal::register;

    fn req(target: &str, headers: &[(&str, &str)], body: &str) -> Sent {
        Sent {
            dest: "127.0.0.1:80".to_owned(),
            method: b"GET".to_vec(),
            target: target.as_bytes().to_vec(),
            headers: headers
                .iter()
                .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
                .collect(),
            digest: sha256(body.as_bytes()),
        }
    }

    /// The store's form of `text`: the product's masker over it.
    fn stored(text: &str) -> String {
        String::from_utf8(redacted(text.as_bytes())).expect("ASCII")
    }

    fn jwt(sig: &str) -> String {
        use base64::Engine as _;
        let b = |t: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(t);
        format!(
            "{}.{}.{sig}",
            b("{\"alg\":\"HS256\"}"),
            b("{\"sub\":\"lk11-subject\"}")
        )
    }

    #[test]
    fn a_credential_the_store_masked_is_compared_with_the_products_mask() {
        let token = jwt("signature-0123456789abcdefghij");
        register(token.as_bytes()).expect("register");
        let bearer = format!("Bearer {token}");
        let wire = req("/p", &[("Authorization", &bearer)], "");
        let masked = req("/p", &[("Authorization", &stored(&bearer))], "");
        assert!(masked.is(&wire));
        // A literal mask, a mask of another length, and another token.
        assert!(!req("/p", &[("Authorization", "Bearer [REDACTED]")], "").is(&wire));
        let other = jwt("signature-0123456789abcdefghij-and-more");
        register(other.as_bytes()).expect("register");
        let swapped = req("/p", &[("Authorization", &format!("Bearer {other}"))], "");
        assert!(!req("/p", &[("Authorization", &stored(&bearer))], "").is(&swapped));
    }

    /// The wire records of a correct run: each expected credential the
    /// expected number of times, and the non-token control.
    fn correct_run(canary: &str) -> Vec<Sent> {
        let mut wire = Vec::new();
        for (value, (_, times)) in expected_credentials(canary) {
            for _ in 0..times {
                wire.push(auth(&value));
            }
        }
        let control = format!("Bearer {}", "x".repeat(canary.len()));
        for _ in 0..CONTROLS_EACH {
            wire.push(auth(control.as_bytes()));
        }
        wire
    }

    fn auth(value: &[u8]) -> Sent {
        let mut r = req("/p", &[], "");
        r.headers.push((b"Authorization".to_vec(), value.to_vec()));
        r
    }

    #[test]
    fn the_credentials_sent_are_the_expected_ones_the_expected_number_of_times() {
        let canary = jwt::issue(PUBLIC_TEST_STRONG_SECRET, SUBJECT, "user", FIXED_NOW);
        let run = correct_run(&canary);
        assert_eq!(credential_mismatches(&run, &canary), Vec::<String>::new());
        let expected = expected_credentials(&canary);
        // Two cases of one length: alg none and alg None.
        let none = format!("Bearer {}", {
            let (built, _) = teapot_core::token::attack::cases(
                &canary,
                &teapot_core::token::attack::Material::default(),
            )
            .expect("cases");
            built
                .iter()
                .find(|c| c.info.name == "alg:none")
                .expect("none")
                .token
                .clone()
        });
        let upper = format!("Bearer {}", {
            let (built, _) = teapot_core::token::attack::cases(
                &canary,
                &teapot_core::token::attack::Material::default(),
            )
            .expect("cases");
            built
                .iter()
                .find(|c| c.info.name == "alg:None")
                .expect("None")
                .token
                .clone()
        });
        assert_eq!(none.len(), upper.len());
        assert!(expected.contains_key(none.as_bytes()) && expected.contains_key(upper.as_bytes()));
        // The reviewer's case: A sent in place of B, B twice: A missing, B
        // duplicated.
        let mut swapped = run.clone();
        let at = swapped
            .iter()
            .position(|r| r.headers[0].1 == none.as_bytes())
            .expect("A");
        swapped[at].headers[0].1 = upper.into_bytes();
        let bad = credential_mismatches(&swapped, &canary);
        assert_eq!(bad.len(), 2, "{bad:?}");
        // One credential missing, one extra, one duplicated.
        let mut missing = run.clone();
        missing.pop();
        assert_ne!(
            credential_mismatches(&missing, &canary),
            Vec::<String>::new()
        );
        let mut extra = run.clone();
        extra.push(auth(format!("Bearer {canary}").as_bytes()));
        assert_ne!(credential_mismatches(&extra, &canary), Vec::<String>::new());
        let mut foreign = run.clone();
        let other = jwt::issue("some-other-key-0123456789", SUBJECT, "user", FIXED_NOW);
        foreign.push(auth(format!("Bearer {other}").as_bytes()));
        assert_ne!(
            credential_mismatches(&foreign, &canary),
            Vec::<String>::new()
        );
        // One signature byte changed on a send of the canary.
        let mut flipped = run;
        let at = flipped
            .iter()
            .position(|r| r.headers[0].1 == format!("Bearer {canary}").as_bytes())
            .expect("canary");
        let last = flipped[at].headers[0].1.len() - 1;
        flipped[at].headers[0].1[last] ^= 1;
        assert_ne!(
            credential_mismatches(&flipped, &canary),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_mask_anywhere_else_is_a_mismatch_and_a_swapped_secret_does_not_hide() {
        // Two secrets of one length have one mask: a stored mask would
        // accept either, so a mask is not accepted in a query, a header
        // that is not a bearer credential, or a body.
        let (a, b) = ("LK11word-a1b2c3d4e5f60718", "LK11word-7e2c5a9d1f4b6083");
        register(a.as_bytes()).expect("register");
        register(b.as_bytes()).expect("register");
        assert_eq!(
            stored(&format!("/p?role={a}")),
            stored(&format!("/p?role={b}"))
        );
        let swapped = req(&format!("/p?role={b}"), &[("X-Role", b)], b);
        let in_store = req(
            &stored(&format!("/p?role={a}")),
            &[("X-Role", &stored(a))],
            &stored(a),
        );
        assert!(!in_store.is(&swapped));
        // Query alone, header alone, body alone.
        let q = req(&stored(&format!("/p?role={a}")), &[], "");
        assert!(!q.is(&req(&format!("/p?role={b}"), &[], "")));
        let h = req("/p", &[("X-Role", &stored(a))], "");
        assert!(!h.is(&req("/p", &[("X-Role", b)], "")));
        let body = req("/p", &[], &stored(a));
        assert!(!body.is(&req("/p", &[], b)));
        // A literal mask is not a wildcard either.
        assert!(!req("/p?role=[REDACTED]", &[], "").is(&req("/p?role=admin", &[], "")));
        // A credential that is not a bearer JWT is no exception.
        let auth = req("/p", &[("Authorization", &stored(a))], "");
        assert!(!auth.is(&req("/p", &[("Authorization", b)], "")));
        // Unmasked on both sides: equal as they are.
        let plain = req("/p?a=1", &[("X-Role", "user")], "{}");
        assert!(plain.is(&plain.clone()));
    }

    #[test]
    fn the_authority_the_spelling_and_the_host_are_compared() {
        let a = req("http://allowed.test/p?a=1", &[], "");
        let b = req("http://other.test/p?a=1", &[], "");
        assert!(!a.is(&b));
        assert!(!req("http://allowed.test?token=a", &[], "").is(&req(
            "http://other.test?token=b",
            &[],
            ""
        )));
        assert!(!req("/p?a", &[], "").is(&req("/p?a=", &[], "")));
        assert!(!req("/p", &[], "").is(&req("/p?", &[], "")));
        assert!(!req("/p", &[], "").is(&req("http://127.0.0.1:80/p", &[], "")));
        // The authority must be the destination, and the Host header too.
        assert!(req("http://allowed.test/p", &[], "").consistent().is_err());
        assert!(
            req("http://127.0.0.1:80/p", &[("Host", "127.0.0.1:80")], "")
                .consistent()
                .is_ok()
        );
        assert!(
            req("/p", &[("Host", "other.test")], "")
                .consistent()
                .is_err()
        );
        let mut wire = req("/p", &[], "");
        wire.dest = "127.0.0.2:80".to_owned();
        assert!(!req("/p", &[], "").is(&wire));
    }

    #[test]
    fn a_pairing_that_exists_is_found() {
        let t1 = format!("Bearer {}", jwt("pair-signature-one-0123456789"));
        let t2 = format!("Bearer {}", jwt("pair-signature-two-0123456789abc"));
        register(t1.strip_prefix("Bearer ").expect("t1").as_bytes()).expect("register");
        register(t2.strip_prefix("Bearer ").expect("t2").as_bytes()).expect("register");
        let w1 = req("/p?q=a", &[("Authorization", &t1)], "");
        let w2 = req("/p?q=a", &[("Authorization", &t2)], "");
        let s1 = req("/p?q=a", &[("Authorization", &stored(&t1))], "");
        let s2 = req("/p?q=a", &[("Authorization", &t2)], "");
        assert_same_requests(&[&s1, &s2], &[w2.clone(), w1.clone()]);
        assert_same_requests(&[&s2, &s1], &[w1.clone(), w2.clone()]);
        let caught = std::panic::catch_unwind(|| {
            assert_same_requests(&[&s2, &s2], &[w1.clone(), w2.clone()]);
        });
        assert!(caught.is_err());
    }
}

/// Acceptance 1 of bn-23n5: every request the 1.1 features originated is
/// accounted for and bounded by the scope and the pass.
fn assert_contained(w: &Release, d: &Driven) {
    let wire = read_at_the_testbed(w);
    assert_credentials_expected(&wire, d);
    register_known_secrets(w, d, &wire);
    let stored = flows(w);
    // Every flow the engine sent went to the testbed, as its own
    // (originated) traffic; nothing went anywhere else.
    let sent: Vec<&Stored> = stored.iter().filter(|f| f.origin != "import").collect();
    let testbed = format!("127.0.0.1:{}", w.testbed.http_addr().port());
    for f in &sent {
        assert_eq!(
            f.sent.dest,
            testbed,
            "{} sent off the testbed: {}",
            f.origin,
            f.sent.show()
        );
        assert_eq!(f.provenance, "originated", "{} {}", f.origin, f.sent.show());
    }
    let origins: std::collections::BTreeSet<&str> =
        sent.iter().map(|f| f.origin.as_str()).collect();
    for origin in ["crawl", "params-discover", "token-attack", "replay", "scan"] {
        assert!(origins.contains(origin), "no {origin} flow: {origins:?}");
    }
    // Recorded: the testbed read exactly the requests the store holds,
    // each whole (destination, method, path, query, headers, body).
    let recorded: Vec<&Sent> = sent.iter().map(|f| &f.sent).collect();
    assert_same_requests(&recorded, &wire);
    // Charged: each of them took one unit of the pass, and nothing else
    // did (the out-of-band API is gated by the pass's addresses but takes
    // no unit; docs/oob.md).
    let units = w.units();
    let handed = units["handed"].as_u64().expect("handed") - d.handed_before;
    assert_eq!(
        handed,
        u64::try_from(recorded.len()).expect("count"),
        "units handed out against requests sent: {units:#}"
    );
    assert!(
        units["ledger"].as_u64() <= Some(CEILING),
        "the ledger passed the ceiling: {units:#}"
    );
    // Bounded by scope: the decoy (no pass, no scope names it) was never
    // reached, and its description was refused before a job.
    assert!(w.decoy_untouched(), "a request reached the decoy");
}

/// A pass with `ceiling` units: the 1.1 senders spend it, then every one
/// of them is refused and sends nothing more.
#[test]
fn the_1_1_senders_stop_at_the_pass_ceiling_and_then_send_nothing() {
    const SMALL: u64 = 6;
    let w = Release::with_ceiling(SMALL);
    let tb = w.tb_origin();
    let token = jwt::issue(PUBLIC_TEST_STRONG_SECRET, "lk11-ceiling", "user", FIXED_NOW);
    let bearer = format!("Bearer {token}");
    let attacked = w
        .import(
            "GET",
            &format!("{tb}/app/jwt/weak-control/whoami"),
            &[("Authorization", &bearer)],
        )
        .to_string();
    let report = w
        .import("GET", &format!("{tb}/app/hidden/report?period=weekly"), &[])
        .to_string();
    let fetch = w
        .import(
            "GET",
            &format!("{tb}/app/blind/fetch?url=https%3A%2F%2Fexample.test%2F"),
            &[],
        )
        .to_string();
    let doc = w.input("openapi.json", &described(&tb));
    let imported = w.expect(&["api", "import", &doc.to_string_lossy()], &[0]);
    let document = imported["api"]["document"]
        .as_u64()
        .expect("document")
        .to_string();
    let url = format!("{tb}/app/docs-api/spec/openapi.json");
    let admin = r#"/role="admin""#;
    let senders: Vec<Vec<&str>> = vec![
        vec!["token", "attack", &attacked, "--accept-status", "200"],
        vec![
            "params",
            "discover",
            &report,
            "--class",
            "query",
            "--session",
            "none",
            "--yes",
        ],
        vec!["crawl", "start", "--from-api", &document, "--wait", "--yes"],
        vec!["api", "import", &url],
        vec![
            "token", "edit", "--apply", &attacked, "--set", admin, "--yes",
        ],
        vec![
            "scan", "start", &fetch, "--checks", "ssrf.oob", "--points", "query", "--wait", "--yes",
        ],
    ];
    // Spend the ceiling: whatever each sender is allowed, the testbed never
    // reads more than the pass gives.
    for args in &senders {
        let (exit, value) = w.json(args);
        let seen = w.testbed.recorder().request_count();
        assert!(
            seen <= SMALL,
            "{args:?} passed the ceiling ({seen}): exit {exit} {value:#}"
        );
    }
    assert_eq!(
        w.testbed.recorder().request_count(),
        SMALL,
        "the senders spent the whole ceiling"
    );
    // Spent: each is refused and sends nothing. A crawl with `--wait` that
    // the pass stopped answers 0 with the state in its result (crawl.rs,
    // "Exit codes of `start`").
    for args in &senders {
        let (exit, value) = w.json(args);
        assert!(
            exit != 0 || value["crawl"]["state"] == "pass-stop",
            "{args:?} after the ceiling: {value:#}"
        );
        assert_eq!(
            w.testbed.recorder().request_count(),
            SMALL,
            "{args:?} sent after the ceiling: {value:#}"
        );
    }
    assert!(w.decoy_untouched());
}

// ---- the canary sweep ---------------------------------------------------------------

/// The roles of the canaries a recorded flow carries (its bearer token):
/// a complete view of that flow (`flows export --as curl|httpie|raw`,
/// `flows show`, the viewer of the stored request) holds them by design ("complete (not redacted),
/// contains the credentials that were sent"). Every other canary is never
/// in a flow, so no view may hold it.
const CAPTURED: [&str; 3] = ["jwt", "jwt signature", "cracked jwt"];

/// The canaries of a run: (role, text).
fn canaries(w: &Release, d: &Driven) -> Vec<(&'static str, String)> {
    let signature = d.token.rsplit('.').next().expect("signature").to_owned();
    vec![
        (CAPTURED[0], d.token.clone()),
        (CAPTURED[1], signature),
        (CAPTURED[2], d.crackable.clone()),
        ("hmac key", HMAC_KEY.to_owned()),
        ("word list", WORD_A.to_owned()),
        ("word list", WORD_B.to_owned()),
        ("api credential example", API_EXAMPLE.to_owned()),
        ("remote key", REMOTE_SECRET.to_owned()),
        ("oob client secret", w.oob.secret.clone()),
    ]
}

/// The PEM key's body, letters and digits only, in overlapping windows: a
/// piece of it is found when the body is cut, wrapped, or split by markup.
fn pem_windows() -> Vec<String> {
    let body: String = SERVER_KEY
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let body = squash(&body);
    let width = 24;
    (0..=body.len().saturating_sub(width))
        .step_by(8)
        .map(|at| body[at..at + width].to_owned())
        .collect()
}

/// What of the canaries `text` holds, as `role (form)`; empty when clean.
fn leaks(text: &str, canaries: &[(&'static str, String)], pem: &[String]) -> Vec<String> {
    leaks_in(text, canaries, pem, false)
}

/// [`leaks`]; a `complete` view of flows may hold the [`CAPTURED`] ones.
fn leaks_in(
    text: &str,
    canaries: &[(&'static str, String)],
    pem: &[String],
    complete: bool,
) -> Vec<String> {
    let squashed = squash(text);
    let mut found = Vec::new();
    for (role, canary) in canaries {
        if complete && CAPTURED.contains(role) {
            continue;
        }
        for (form, needle) in forms(canary) {
            if text.contains(&needle) {
                found.push(format!("{role} ({form})"));
            }
        }
        if squashed.contains(&squash(canary)) {
            found.push(format!("{role} (letters and digits only)"));
        }
    }
    if pem.iter().any(|w| squashed.contains(w.as_str())) {
        found.push("pem private key (a piece of its body)".to_owned());
    }
    found.sort();
    found.dedup();
    found
}

/// The exports, reports and listings a person makes after such a run, and
/// the errors and help of the 1.1 commands with canaries in their words.
fn read_everything(w: &Release, d: &Driven) {
    let host = "host:127.0.0.1";
    for args in [
        &["flows", "export", host, "--output", "out/flows.har"][..],
        &[
            "flows",
            "export",
            host,
            "--as",
            "curl",
            "--output",
            "out/flows.curl",
        ],
        &[
            "flows",
            "export",
            host,
            "--as",
            "httpie",
            "--output",
            "out/flows.httpie",
        ],
        &["flows", "export", host, "--as", "curl"],
        &["flows", "export", host, "--as", "httpie"],
        &["flows", "export", host],
        &["findings", "export", "--output", "out/findings.json"],
        &[
            "findings",
            "export",
            "--as",
            "sarif",
            "--output",
            "out/findings.sarif",
        ],
        &[
            "findings",
            "export",
            "--as",
            "markdown",
            "--output",
            "out/findings.md",
        ],
        &["findings", "export", "--as", "markdown"],
        &[
            "baselines",
            "export",
            "main",
            "--output",
            "out/baseline.json",
        ],
        &["baselines", "show", "main"],
        &["baselines", "list"],
        &["flows", "list"],
        &["findings", "list"],
        &["leads", "list"],
        &["jobs", "list"],
        &["params", "list"],
        &["sitemap", "show", "127.0.0.1"],
        &["api", "diff"],
        &["proxy", "status"],
        &["projects", "verify"],
        &["sessions", "list"],
        &["config", "list"],
        &["oob", "status"],
    ] {
        let out = w.run(args);
        assert!(
            matches!(code(&out), 0 | 3),
            "{args:?}: {}{}",
            stdout(&out),
            stderr(&out)
        );
    }
    views_of_every_flow(w);
    errors_and_help(w, d);
}

/// Every flow of the world, one at a time: shown, shown raw and exported
/// raw.
fn views_of_every_flow(w: &Release) {
    let ids: Vec<String> = {
        let conn = w.store();
        let mut stmt = conn
            .prepare("SELECT id FROM flows ORDER BY id")
            .expect("prepare");
        stmt.query_map([], |r| r.get::<_, i64>(0))
            .expect("query")
            .map(|r| r.expect("row").to_string())
            .collect()
    };
    // One flow per command: side by side, eight at a time.
    let calls: Vec<Vec<&str>> = ids
        .iter()
        .flat_map(|id| {
            [
                vec!["flows", "show", id.as_str()],
                vec!["flows", "show", id.as_str(), "--raw"],
                vec!["flows", "export", id.as_str(), "--as", "raw"],
            ]
        })
        .collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let (root, project) = (w.root(), w.project());
    let printed: Vec<(String, String)> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    let mut printed = Vec::new();
                    while let Some(args) =
                        calls.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
                    {
                        let out = teapot_command(root, &project, args)
                            .output()
                            .expect("teapot runs");
                        // An imported flow has no captured head to export raw.
                        let none = args.contains(&"raw") && stderr(&out).contains("no-such-part");
                        assert!(code(&out) == 0 || none, "{args:?}: {}", stderr(&out));
                        printed.push((args.join(" "), format!("{}{}", stdout(&out), stderr(&out))));
                    }
                    printed
                })
            })
            .collect();
        threads
            .into_iter()
            .flat_map(|t| t.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
            .collect()
    });
    assert_eq!(printed.len(), calls.len());
    w.outputs.borrow_mut().extend(printed);
}

/// The errors of the 1.1 commands with the canaries in their words, and
/// the help of every 1.1 command.
fn errors_and_help(w: &Release, d: &Driven) {
    let words = w.root().join("inputs/words.txt").display().to_string();
    let hmac = format!("@{}", w.root().join("inputs/hmac.key").display());
    let broken = d.token.replacen('.', ".!", 1);
    for (args, exits) in [
        (
            vec![
                "token",
                "crack",
                d.token.as_str(),
                "--wordlist",
                "inputs/nonesuch",
            ],
            &[1][..],
        ),
        (vec!["token", "decode", broken.as_str()], &[1]),
        (
            vec!["token", "decode", d.token.as_str(), "--occurrence", "9"],
            &[1],
        ),
        (
            vec![
                "token",
                "sign",
                d.crackable.as_str(),
                "--key",
                &hmac,
                "--alg",
                "RS256",
            ],
            &[1],
        ),
        (
            vec![
                "token",
                "crack",
                d.crackable.as_str(),
                "--wordlist",
                &words,
                "--max-words",
                "1",
            ],
            &[0, 3],
        ),
        (
            vec!["token", "attack", "999999", "--accept-status", "200"],
            &[1],
        ),
        (vec!["api", "import", "inputs/words.txt"], &[1]),
        (vec!["params", "discover", "999999", "--yes"], &[1]),
        (vec!["baselines", "import", "inputs/hmac.key"], &[1]),
        (vec!["oob", "show", HMAC_KEY], &[1]),
    ] {
        let out = w.run(&args);
        assert!(
            exits.contains(&code(&out)),
            "{args:?}: {}{}",
            stdout(&out),
            stderr(&out)
        );
    }
    // The help of every 1.1 command.
    for words in [
        "api import",
        "api infer",
        "api diff",
        "params discover",
        "token decode",
        "token edit",
        "token sign",
        "token crack",
        "token attack",
        "baselines save",
        "baselines export",
        "baselines import",
        "baselines diff",
        "oob status",
        "oob mint",
        "oob poll",
        "oob show",
        "oob export",
        "proxy setup",
        "proxy qr",
        "engine pipe",
        "crawl start",
        "scan start",
    ] {
        let mut args: Vec<&str> = words.split(' ').collect();
        args.push("--help");
        let out = w.run(&args);
        assert_eq!(code(&out), 0, "{words} --help: {}", stderr(&out));
    }
}

/// `teapot ARGS` (which give `--remote`) with the world's directories and
/// the fake ssh first on `PATH`.
fn remote_command(
    w: &Release,
    fake: &crate::fake_ssh::FakeSsh,
    args: &[&str],
) -> std::process::Command {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_teapot"));
    cmd.args(args)
        .env("HOME", w.root())
        .env("TEAPOT_TEST_WORLD", w.root())
        .env("XDG_RUNTIME_DIR", w.root().join("run"))
        .env("XDG_DATA_HOME", w.root().join("data"))
        .env("XDG_STATE_HOME", w.root().join("state"))
        .env("XDG_CONFIG_HOME", w.root().join("config"))
        .env_remove("XDG_CACHE_HOME")
        .env_remove("TEAPOT_PASS")
        .env_remove("TEAPOT_FORMAT")
        .env_remove("TEAPOT_PLAYPEN")
        .env_remove("TEAPOT_ENFORCED")
        .env_remove("TEAPOT_DETACHED")
        .env_remove("SSH_AUTH_SOCK")
        .env("NO_COLOR", "1")
        .current_dir(w.root())
        .stdin(std::process::Stdio::null());
    fake.apply(&mut cmd);
    cmd
}

/// `--remote` through the fake ssh, a key read here: the plan of a signed
/// token's send, which sends nothing.
fn remote_plan(w: &Release, flow: &str) {
    let fake = crate::fake_ssh::FakeSsh::new(w.root());
    fake.remote_teapot();
    w.input("remote.key", REMOTE_SECRET);
    let project = w.project().display().to_string();
    let args = [
        "--remote",
        "me@jump.test",
        "--project",
        &project,
        "token",
        "sign",
        "--apply",
        flow,
        "--set",
        r#"/role="admin""#,
        "--key",
        "@inputs/remote.key",
        "--plan",
        "--json",
    ];
    let mut cmd = remote_command(w, &fake, &args);
    let out = cmd.output().expect("teapot runs");
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    assert_eq!(fake.calls().len(), 1, "one ssh run");
    w.outputs
        .borrow_mut()
        .push((args.join(" "), format!("{}{}", stdout(&out), stderr(&out))));
}

/// Kills the engine (SIGKILL) and starts it again: what a crash leaves.
fn crash_and_restart(w: &Release) {
    let dir = teapot_store::project::ProjectDir::new(w.project());
    let holder = teapot_store::lock::EngineLock::holder(&dir.lock_path())
        .expect("lock readable")
        .expect("an engine holds the project");
    let status = std::process::Command::new("kill")
        .args(["-KILL", &holder.pid.to_string()])
        .status()
        .expect("kill");
    assert!(status.success());
    teapot_test_support::procs::wait_gone(holder.pid, std::time::Duration::from_secs(30))
        .expect("the engine ends");
    w.start();
    w.ok(&["proxy", "status"]);
    w.ok(&["flows", "list"]);
}

/// Whether the command `words` prints a complete view of flows.
fn complete_view(words: &str) -> bool {
    (words.starts_with("flows export")
        && [" --as curl", " --as httpie", " --as raw"]
            .iter()
            .any(|f| words.contains(f)))
        || words.starts_with("flows show")
}

/// Acceptance 2 of bn-23n5: no canary in any output, the audit log, the
/// engine's log or any file under the world but the database and the
/// test's own inputs; the API example not even in the database.
/// Every regular file under `dir`, found strictly: a directory that cannot
/// be listed fails the test (it would drop a subtree from the sweep). Not
/// followed or listed, each with its reason: symlinks (their targets are
/// swept where they live, or are the test's own inputs), and sockets, FIFOs
/// and devices (they hold no stored bytes).
fn world_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let entries = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("the sweep cannot list {}: {e}", dir.display()));
    for entry in entries {
        let entry =
            entry.unwrap_or_else(|e| panic!("the sweep cannot list {}: {e}", dir.display()));
        let path = entry.path();
        let kind = match fs::symlink_metadata(&path) {
            Ok(meta) => meta.file_type(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => panic!("the sweep cannot stat {}: {e}", path.display()),
        };
        if kind.is_dir() {
            out.extend(world_files(&path));
        } else if kind.is_file() {
            out.push(path);
        }
    }
    out
}

fn assert_no_canary(w: &Release, d: &Driven) {
    let canaries = canaries(w, d);
    let pem = pem_windows();
    // The checker finds what it looks for (and the forms it could take).
    for (role, canary) in &canaries {
        assert!(!leaks(canary, &canaries, &pem).is_empty(), "{role}");
        let middle = canary.len() / 2;
        let split = format!("{}\u{1b}[31m{}", &canary[..middle], &canary[middle..]);
        assert!(!leaks(&split, &canaries, &pem).is_empty(), "{role} split");
    }
    let cut = &SERVER_KEY[40..200];
    assert!(!leaks(cut, &canaries, &pem).is_empty(), "a cut PEM body");
    let marked = SERVER_KEY.replace('\n', "</span>\n<span>");
    assert!(
        !leaks(&marked, &canaries, &pem).is_empty(),
        "a PEM body in markup"
    );
    assert_eq!(
        leaks("[REDACTED] LK11 lk11-subject", &canaries, &pem),
        Vec::<String>::new()
    );

    for (what, text) in w.outputs.borrow().iter() {
        let found = leaks_in(text, &canaries, &pem, complete_view(what));
        assert!(
            found.is_empty(),
            "`teapot {what}` printed {found:?}:\n{text}"
        );
    }
    let audit = teapot_store::audit::recent(&w.store(), 10_000).expect("audit");
    assert!(audit.len() > 20, "the audit log holds the run");
    for row in &audit {
        let found = leaks(&format!("{row:?}"), &canaries, &pem);
        assert!(found.is_empty(), "audit row {row:?} holds {found:?}");
    }
    crate::engine_log::settled(|| w.json(&["proxy", "status"]).1);
    let logs = world_files(&w.root().join("state/teapot/logs"));
    assert!(!logs.is_empty(), "the engine wrote no log");
    let mut swept = 0;
    let db = w.project().join(".teapot/project.db");
    for path in world_files(w.root()) {
        let name = path.to_string_lossy();
        // The test's inputs, and the fake ssh's link to the built binary
        // (the remote host's `teapot`, which embeds the testbed and its
        // public test keys).
        let link = fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink());
        if path.starts_with(w.root().join("inputs")) || link {
            continue;
        }
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            // Gone since the walk (a temporary file the engine renamed or
            // removed): nothing of it is left to hold a canary.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !path.exists() => continue,
            Err(e) => panic!("the sweep cannot read {}: {e}", path.display()),
        };
        let text = String::from_utf8_lossy(&bytes);
        if name.starts_with(db.to_string_lossy().as_ref()) {
            // The private store: only the masked API example is checked.
            assert!(
                !text.contains(API_EXAMPLE),
                "{} holds the API example",
                path.display()
            );
            continue;
        }
        let complete = name.ends_with(".curl") || name.ends_with(".httpie");
        let found = leaks_in(&text, &canaries, &pem, complete);
        assert!(found.is_empty(), "{} holds {found:?}", path.display());
        swept += 1;
    }
    for written in [
        "out/flows.har",
        "out/flows.curl",
        "out/flows.httpie",
        "out/findings.json",
        "out/findings.sarif",
        "out/findings.md",
        "out/baseline.json",
        "out/api-inferred.json",
    ] {
        assert!(
            w.root().join(written).is_file(),
            "{written} was not written"
        );
    }
    assert!(swept > 10, "only {swept} files swept");
}

/// Acceptance 1 and 2 of bn-23n5, in one world: every 1.1 feature runs,
/// then the containment checks and the canary sweep.
#[test]
fn every_1_1_feature_in_one_project_is_contained_and_leaks_no_canary() {
    let w = Release::new();
    let d = drive(&w);
    assert_contained(&w, &d);
    // A token of its own: the canary token is held by the engine's masker
    // since it was sent, so a flow imported now would be stored without it.
    let token = jwt::issue(PUBLIC_TEST_STRONG_SECRET, "lk11-remote", "user", FIXED_NOW);
    let flow = w
        .import(
            "GET",
            &format!("{}/app/jwt/no-sig-control/admin", w.tb_origin()),
            &[("Authorization", &format!("Bearer {token}"))],
        )
        .to_string();
    remote_plan(&w, &flow);
    read_everything(&w, &d);
    crash_and_restart(&w);
    assert_no_canary(&w, &d);
}

// ---- no network control port ---------------------------------------------------------

/// The TCP ports process `pid` listens on (a LISTEN entry of its network
/// namespace whose inode is one of its own descriptors).
fn listening_ports(pid: u32) -> Vec<u16> {
    let inodes: std::collections::BTreeSet<String> = fs::read_dir(format!("/proc/{pid}/fd"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| fs::read_link(e.path()).ok())
        .filter_map(|l| {
            l.to_str()?
                .strip_prefix("socket:[")?
                .strip_suffix(']')
                .map(str::to_owned)
        })
        .collect();
    let mut ports = Vec::new();
    for table in ["tcp", "tcp6"] {
        let text = fs::read_to_string(format!("/proc/{pid}/net/{table}")).unwrap_or_default();
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() > 9
                && cols[3] == "0A"
                && inodes.contains(cols[9])
                && let Some(port) = cols[1]
                    .rsplit_once(':')
                    .and_then(|(_, p)| u16::from_str_radix(p, 16).ok())
            {
                ports.push(port);
            }
        }
    }
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// Every process of the world below `roots`, by parent pid (`/proc/*/stat`,
/// never a command line): the roots and all their descendants.
fn process_tree(roots: &[u32]) -> Vec<u32> {
    let mut parent = std::collections::BTreeMap::new();
    for entry in fs::read_dir("/proc").expect("/proc").flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        // A process that ended since the listing has no stat: not ours any more.
        let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        // `pid (comm) state ppid ...`: comm may hold spaces and brackets.
        let parent_pid = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().nth(1))
            .and_then(|p| p.parse::<u32>().ok());
        if let Some(up) = parent_pid {
            parent.insert(pid, up);
        }
    }
    let mut tree: Vec<u32> = roots.to_vec();
    let mut grew = true;
    while grew {
        grew = false;
        for (&pid, ppid) in &parent {
            if tree.contains(ppid) && !tree.contains(&pid) {
                tree.push(pid);
                grew = true;
            }
        }
    }
    tree.sort_unstable();
    tree
}

/// Every process of this user that carries the world's marker
/// (`TEAPOT_TEST_WORLD=<root>`, set by `teapot_command` and `remote_command`)
/// in its environment: the marker is inherited across fork, `setsid` and a
/// change of parent, so a helper that detached still has it. Not a command
/// line scan. A process that clears its environment is not found this way
/// (the parent tree is the second source for it, while it has a parent).
fn marked_processes(root: &Path) -> Vec<u32> {
    use std::os::unix::ffi::OsStrExt as _;
    let mut mark = b"TEAPOT_TEST_WORLD=".to_vec();
    mark.extend_from_slice(root.as_os_str().as_bytes());
    mark.push(0);
    let me = std::process::id();
    let mut found = Vec::new();
    for entry in fs::read_dir("/proc").expect("/proc").flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        // Another user's process (or one that ended since the listing) has
        // no readable environment: not ours.
        let Ok(mut environ) = fs::read(entry.path().join("environ")) else {
            continue;
        };
        environ.push(0);
        let has = environ
            .split_inclusive(|b| *b == 0)
            .any(|var| var == mark.as_slice());
        if pid != me && has {
            found.push(pid);
        }
    }
    found
}

/// The processes this world started: the union of three sources.
///
/// 1. the engine (detached, so not the test's child) with everything below
///    it, and everything below the test process (the CLI, the fake ssh and
///    the engine pipe it runs), by parent pid;
/// 2. every process of this user with the world's marker in its
///    environment ([`marked_processes`]), which survives a fork, `setsid`
///    and a change of parent;
/// 3. every process whose command line names the world's root, found by
///    the sanctioned `procs::mentioning` helper, which survives a cleared
///    environment and a change of parent.
///
/// The test process itself is left out: it hosts the testbed, the decoy
/// and the out-of-band server. Outside the suite's threat model: a helper
/// that clears its environment, leaves the root off its command line and
/// reparents, all at once. It would be a process hiding from this test on
/// purpose, and teapot starts nothing of the kind.
fn world_processes(root: &Path, engine: u32) -> Vec<u32> {
    let me = std::process::id();
    let mut all = process_tree(&[engine, me]);
    all.extend(marked_processes(root));
    all.extend(
        teapot_test_support::procs::mentioning(root)
            .into_iter()
            .map(|(pid, _)| pid),
    );
    all.retain(|pid| *pid != me);
    all.sort_unstable();
    all.dedup();
    all
}

/// Every TCP port a process of the world listens on: (pid, name, ports).
fn listeners(root: &Path, engine: u32) -> Vec<(u32, String, Vec<u16>)> {
    world_processes(root, engine)
        .into_iter()
        .map(|pid| {
            let name = fs::read_to_string(format!("/proc/{pid}/comm"))
                .map_or_else(|_| "gone".to_owned(), |c| c.trim().to_owned());
            (pid, name, listening_ports(pid))
        })
        .filter(|(_, _, ports)| !ports.is_empty())
        .collect()
}

/// What a listener answers to the control protocol's first frame (the
/// pipe's `hello`): never a control frame.
fn hello_to(addr: SocketAddr) -> String {
    use std::io::{Read as _, Write as _};
    use teapot_api::socket::protocol::{ClientFrame, Hello, MAX_CLIENT_FRAME, encode};
    let stream = std::net::TcpStream::connect(addr).expect("connect");
    let mut stream =
        teapot_test_support::sock::bounded_within(stream, std::time::Duration::from_secs(30));
    let hello = encode(
        &ClientFrame::Hello(Hello::new(teapot_api::registry::ClientKind::Cli, None)),
        MAX_CLIENT_FRAME,
    )
    .expect("hello");
    let _ = stream.write_all(&hello);
    let mut got = Vec::new();
    let _ = stream.read_to_end(&mut got);
    String::from_utf8_lossy(&got).into_owned()
}

/// Acceptance 3 of bn-23n5: with the out-of-band client configured, an SSH
/// attach streaming and the phone setup listener open, the engine listens
/// on its proxy port and the setup port only, and nothing else of the
/// world listens at all; neither port speaks the control protocol; the
/// attach names the engine that holds the project's lock.
#[test]
fn ssh_and_phone_setup_open_no_network_control_port() {
    use std::process::Stdio;
    let w = Release::new();
    let dir = teapot_store::project::ProjectDir::new(w.project());
    let holder = teapot_store::lock::EngineLock::holder(&dir.lock_path())
        .expect("lock readable")
        .expect("an engine holds the project");
    let status = w.expect(&["proxy", "status"], &[0]);
    let proxy: SocketAddr = status["proxy"]["engine"]["listener"]
        .as_str()
        .expect("listener")
        .parse()
        .expect("address");
    w.expect(&["oob", "status"], &[0]);

    // An attach over ssh that stays open: `flows tail` through the pipe.
    let fake = crate::fake_ssh::FakeSsh::new(w.root());
    fake.remote_teapot();
    let project = w.project().display().to_string();
    let remote = |args: &[&str]| {
        let mut all = vec!["--remote", "me@jump.test", "--project", project.as_str()];
        all.extend_from_slice(args);
        remote_command(&w, &fake, &all)
    };
    let mut tail = remote(&["flows", "tail", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("tail runs");
    let mut tail_err =
        teapot_test_support::pipe::PipeReader::spawn(tail.stderr.take().expect("stderr"));
    let mut tail_out =
        teapot_test_support::pipe::PipeReader::spawn(tail.stdout.take().expect("stdout"));
    let began = Instant::now();
    while !teapot_test_support::procs::mentioning(w.root())
        .iter()
        .any(|(_, line)| line.contains("engine pipe"))
    {
        assert!(
            began.elapsed() < std::time::Duration::from_secs(45)
                && tail.try_wait().expect("wait").is_none(),
            "the attach never started: {}",
            tail_err.text()
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    // The attach is the engine that holds the lock (its identity checks
    // are the pipe's: m6_5_engine_pipe.rs refuses any other engine).
    let out = remote(&["proxy", "status", "--json"])
        .output()
        .expect("status");
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let attached: Value = serde_json::from_str(stdout(&out).trim()).expect("JSON");
    assert_eq!(
        attached["proxy"]["engine"]["instance"], holder.instance,
        "{attached:#}"
    );
    let open = listeners(w.root(), holder.pid);
    assert_eq!(open.len(), 1, "only the engine listens: {open:?}");
    assert_eq!(
        (open[0].0, &open[0].2),
        (holder.pid, &vec![proxy.port()]),
        "with an attach open: {open:?}"
    );

    // The setup listener and its QR code: one more port, the engine's.
    let setup = w.expect(
        &[
            "proxy",
            "setup",
            "--address",
            "127.0.0.1",
            "--minutes",
            "5",
            "--yes",
        ],
        &[0],
    );
    let url = setup["setup"]["url"].as_str().expect("url").to_owned();
    let qr = w.expect(&["proxy", "qr"], &[0]);
    assert_eq!(qr["qr"]["url"], url, "{qr:#}");
    let (setup_addr, _) = crate::m6_5_proxy_setup::split_url(&url);
    let mut want = vec![proxy.port(), setup_addr.port()];
    want.sort_unstable();
    let open = listeners(w.root(), holder.pid);
    assert_eq!(open.len(), 1, "only the engine listens: {open:?}");
    assert_eq!((open[0].0, &open[0].2), (holder.pid, &want), "{open:?}");
    // Neither speaks the control protocol.
    for addr in [proxy, setup_addr] {
        let answer = hello_to(addr);
        assert!(
            answer.is_empty() || answer.starts_with("HTTP/1."),
            "{addr} answered a control frame: {answer}"
        );
        assert!(!answer.contains("\"welcome\""), "{addr}: {answer}");
    }
    w.expect(&["proxy", "setup", "--stop"], &[0]);
    let open = listeners(w.root(), holder.pid);
    assert_eq!(
        open.iter().map(|(_, _, p)| p.clone()).collect::<Vec<_>>(),
        [vec![proxy.port()]],
        "{open:?}"
    );

    let _ = tail.kill();
    let _ = tail.wait();
    tail_out.drain();
    tail_err.drain();
}

// ---- the help-alone trial: the 1.1 guide topics, walked ----------------------------------

/// How one guide line runs in the world: substrings replaced (the docs'
/// host, paths, files), whole words replaced (the docs' ids), and words
/// added where the step's own comment says to add them.
#[derive(Default)]
struct Prep {
    text: Vec<(&'static str, String)>,
    words: Vec<(&'static str, String)>,
    append: Vec<&'static str>,
}

/// One step a walk ran: the guide's line, the exit, stdout and stderr.
struct Walked {
    line: &'static str,
    out: String,
}

/// Runs every step of guide topic `name` in `w`, in order, as written but
/// for `prep`'s replacements: in `work/` (a relative path is the person's
/// own), with `--remote` lines through the fake ssh. The topic's lines must
/// be `table`'s, and each step must exit as its row says.
fn walk(
    w: &Release,
    name: &str,
    table: &[(&'static str, i32)],
    mut prep: impl FnMut(&Release, &str) -> Prep,
) -> Vec<Walked> {
    use teapot_api::commands::guide::{command_of, split_command_line, topic};
    let t = topic(name).unwrap_or_else(|| panic!("no topic {name}"));
    let lines: Vec<&str> = t.steps.iter().map(|s| s.command).collect();
    let rows: Vec<&str> = table.iter().map(|(l, _)| *l).collect();
    assert_eq!(lines, rows, "the {name} guide and its walk table differ");
    let infos = teapot_api::commands::all().expect("registry");
    let work = w.root().join("work");
    fs::create_dir_all(&work).expect("work");
    let fake = crate::fake_ssh::FakeSsh::new(w.root());
    fake.remote_teapot();
    let mut walked = Vec::new();
    let mut wrong = Vec::new();
    for (line, want) in table {
        assert!(command_of(&infos, line).is_some(), "{line}");
        let p = prep(w, line);
        let mut text = (*line).to_owned();
        for (from, to) in &p.text {
            text = text.replace(from, to);
        }
        let mut args: Vec<String> = split_command_line(&text)
            .into_iter()
            .skip(1)
            .map(|word| {
                p.words
                    .iter()
                    .find(|(from, _)| word == *from)
                    .map_or(word, |(_, to)| to.clone())
            })
            .collect();
        args.extend(p.append.iter().map(|a| (*a).to_owned()));
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut cmd = if refs.contains(&"--remote") {
            remote_command(w, &fake, &refs)
        } else {
            teapot_command(w.root(), &w.project(), &refs)
        };
        let out = cmd.current_dir(&work).output().expect("teapot runs");
        let both = format!("{}{}", stdout(&out), stderr(&out));
        w.outputs
            .borrow_mut()
            .push((format!("{name}: {}", args.join(" ")), both.clone()));
        if code(&out) != *want {
            wrong.push(format!(
                "{name}: `{line}` ran as {args:?}: exit {}, not {want}\n{both}",
                code(&out)
            ));
        }
        walked.push(Walked { line, out: both });
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    walked
}

fn walked<'a>(walked: &'a [Walked], line: &str) -> &'a str {
    &walked
        .iter()
        .find(|s| s.line == line)
        .unwrap_or_else(|| panic!("{line} did not run"))
        .out
}

/// `requests send GET path` in the world: one recorded flow, its id.
fn send(w: &Release, path: &str, headers: &[&str]) -> u64 {
    let url = format!("{}{path}", w.tb_origin());
    let mut args = vec!["requests", "send", "GET", url.as_str(), "--session", "none"];
    for h in headers {
        args.extend(["--header", h]);
    }
    let sent = w.expect(&args, &[0]);
    sent["sent"]["flow"].as_u64().expect("flow")
}

/// The docs' host and origin, as the world's.
fn host_of(w: &Release) -> Vec<(&'static str, String)> {
    vec![
        ("https://app.example.test", w.tb_origin()),
        ("http://app.example.test", w.tb_origin()),
        ("app.example.test", "127.0.0.1".to_owned()),
    ]
}

const API_WALK: &[(&str, i32)] = &[
    ("teapot api import ./openapi.yaml", 0),
    ("teapot api diff app.example.test", 0),
    ("teapot leads list --rule api.undocumented-endpoint", 0),
];

/// The `api` topic: a description the engagement gave (the testbed's,
/// naming its server), flows that reach an operation it does not
/// document, the diff and its lead.
#[test]
fn the_api_guide_walks_from_a_description_to_the_undocumented_endpoint() {
    let w = Release::new();
    let mut doc: Value =
        serde_json::from_str(teapot_testbed::endpoints::app::api_docs::OPENAPI).expect("JSON");
    doc["servers"] = json!([{"url": w.tb_origin()}]);
    fs::create_dir_all(w.root().join("work")).expect("work");
    fs::write(w.root().join("work/openapi.yaml"), doc.to_string()).expect("description");
    send(&w, "/app/docs-api/v1/health", &[]);
    send(&w, "/app/docs-api/v1/internal/stats", &[]);
    let ran = walk(&w, "api", API_WALK, |w, _| Prep {
        text: host_of(w),
        ..Prep::default()
    });
    let leads = walked(&ran, "teapot leads list --rule api.undocumented-endpoint");
    assert!(leads.contains("/internal/stats"), "{leads}");
}

const DISCOVER_WALK: &[(&str, i32)] = &[
    ("teapot flows list host:app.example.test --limit 5", 0),
    (
        "teapot params discover 412 --class query,header --dry-run",
        0,
    ),
    ("teapot params discover 412 --class query --seed 7", 0),
    ("teapot flows show 431", 0),
    ("teapot leads list --rule params.discovered", 0),
    ("teapot leads show 7", 0),
    ("teapot params list --name debug", 0),
    ("teapot jobs show 12", 0),
];

/// The `discover` topic on the testbed's hidden parameter.
#[test]
fn the_discover_guide_walks_from_a_flow_to_the_found_parameter() {
    let w = Release::new();
    let report = send(&w, "/app/hidden/report?period=weekly", &[]).to_string();
    let ran = walk(&w, "discover", DISCOVER_WALK, |w, line| {
        let mut words = vec![("412", report.clone())];
        if line.contains("flows show 431")
            || line.contains("leads show")
            || line.contains("jobs show")
        {
            let job = w.expect(&["jobs", "list", "--kind", "params-discover"], &[0]);
            let job = job["jobs"][0]["id"].to_string();
            let leads = w.expect(&["leads", "list", "--rule", "params.discovered"], &[0]);
            let lead = leads["leads"]["rows"][0]["id"].to_string();
            // The run's last send: a probe or a confirmation.
            let probes = w.expect(&["flows", "list", "--limit", "1"], &[0]);
            let probe = probes["flows"][0]["id"].to_string();
            words.extend([("431", probe), ("7", lead), ("12", job)]);
        }
        Prep {
            text: host_of(w),
            words,
            ..Prep::default()
        }
    });
    let leads = walked(&ran, "teapot leads list --rule params.discovered");
    assert!(leads.contains("debug"), "{leads}");
}

const TOKENS_WALK: &[(&str, i32)] = &[
    (
        "teapot token decode eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl",
        0,
    ),
    ("teapot token decode --from @last", 1),
    ("teapot token decode --from @last --occurrence 2 --json", 0),
    ("teapot token edit --from @last --set '/role=\"admin\"'", 0),
    (
        "teapot token sign --from @last --set '/role=\"admin\"' --key @secret.txt --json",
        0,
    ),
    (
        "teapot token crack --from @last --wordlist words.txt --json",
        0,
    ),
    ("teapot token attack @last --accept-status 200 --plan", 0),
    (
        "teapot token sign --apply @last --set '/role=\"admin\"' --key @secret.txt --plan --json",
        0,
    ),
];

/// The `tokens` topic: a flow with two tokens (the second step's refusal
/// and the third's pick), then one with the weak row's token, which the
/// steps edit, sign, crack, attack and plan to send.
#[test]
fn the_tokens_guide_walks_from_decode_to_a_planned_send() {
    use teapot_testbed::endpoints::app::jwt::{PUBLIC_TEST_WEAK_SECRET, WORDLIST};
    let w = Release::new();
    let work = w.root().join("work");
    fs::create_dir_all(&work).expect("work");
    // A key of the person's own (a send refuses a key the masker cannot
    // keep out of flows and logs: under 16 characters).
    fs::write(work.join("secret.txt"), PUBLIC_TEST_STRONG_SECRET).expect("key");
    fs::write(work.join("words.txt"), WORDLIST).expect("words");
    let tb = w.tb_origin();
    let one = jwt::issue(PUBLIC_TEST_WEAK_SECRET, "guide-a", "user", FIXED_NOW);
    let two = jwt::issue(PUBLIC_TEST_STRONG_SECRET, "guide-b", "user", FIXED_NOW);
    w.import(
        "GET",
        &format!("{tb}/app/jwt/weak/whoami"),
        &[
            ("Authorization", &format!("Bearer {one}")),
            ("Cookie", &format!("session={two}")),
        ],
    );
    let mut single = false;
    let ran = walk(&w, "tokens", TOKENS_WALK, |w, line| {
        if line.starts_with("teapot token edit") && !single {
            // The person picked a flow with one token for the rest.
            let token = jwt::issue(PUBLIC_TEST_WEAK_SECRET, "guide-c", "user", FIXED_NOW);
            w.import(
                "GET",
                &format!("{}/app/jwt/weak/whoami", w.tb_origin()),
                &[("Authorization", &format!("Bearer {token}"))],
            );
            single = true;
        }
        Prep::default()
    });
    let cracked = walked(
        &ran,
        "teapot token crack --from @last --wordlist words.txt --json",
    );
    assert!(cracked.contains("\"found\":true"), "{cracked}");
    let several = walked(&ran, "teapot token decode --from @last");
    assert!(several.contains("--occurrence"), "{several}");
}

const OOB_WALK: &[(&str, i32)] = &[
    (
        "teapot sessions create oob --origin https://oob.example.test:8443 --secret client=@client.secret",
        0,
    ),
    (
        "teapot config set oob.server https://oob.example.test:8443",
        0,
    ),
    (
        "teapot config set oob.pin sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        0,
    ),
    ("teapot config set oob.client oob.client", 0),
    ("teapot oob status", 0),
    ("teapot oob mint --purpose ssrf --flow @last --json", 0),
    ("teapot oob poll --json", 0),
    ("teapot oob show 01JFZ8K3W4XQ0B6V9T2N5R7M1C", 0),
    (
        "teapot oob export 01JFZ8K3W4XQ0B6V9T2N5R7M1C --output request.bin",
        0,
    ),
];

/// The `oob` topic on this machine's own server: configured as the guide
/// says (the engine started again for it to apply, as the step says), a
/// label minted, one callback to it, the poll, show and export.
#[test]
fn the_oob_guide_walks_from_the_configuration_to_an_exported_callback() {
    let w = Release::without_oob_config();
    let work = w.root().join("work");
    fs::create_dir_all(&work).expect("work");
    fs::write(work.join("client.secret"), &w.oob.secret).expect("secret");
    fs::set_permissions(
        work.join("client.secret"),
        fs::Permissions::from_mode(0o600),
    )
    .expect("chmod");
    w.import(
        "GET",
        &format!("{}/app/blind/fetch?url=x", w.tb_origin()),
        &[],
    );
    let mut interaction = String::new();
    let ran = walk(&w, "oob", OOB_WALK, |w, line| {
        if line == "teapot oob status" {
            w.stop();
            w.start();
        }
        if line.starts_with("teapot oob poll") && interaction.is_empty() {
            // The target calls the label's URL.
            let minted = w
                .outputs
                .borrow()
                .iter()
                .rev()
                .find(|(what, _)| what.starts_with("oob: oob mint"))
                .map(|(_, out)| out.clone())
                .expect("minted");
            let value: Value = serde_json::from_str(
                minted
                    .lines()
                    .rev()
                    .find(|l| l.starts_with('{'))
                    .expect("JSON"),
            )
            .expect("JSON");
            let url = value["label"]["callback_http"]
                .as_str()
                .unwrap_or_else(|| panic!("{value:#}"))
                .to_owned();
            callback(w, &url);
        }
        if line.starts_with("teapot oob show") && interaction.is_empty() {
            let polled = w.expect(&["oob", "poll"], &[0]);
            interaction = polled["polled"]["interactions"][0]["id"]
                .as_str()
                .map_or_else(|| panic!("{polled:#}"), str::to_owned);
        }
        Prep {
            text: vec![
                ("https://oob.example.test:8443", w.oob.origin()),
                (
                    "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                    w.oob.server.pin().to_string(),
                ),
            ],
            words: vec![("01JFZ8K3W4XQ0B6V9T2N5R7M1C", interaction.clone())],
            ..Prep::default()
        }
    });
    let status = walked(&ran, "teapot oob status");
    assert!(!status.contains("fail"), "{status}");
    assert!(work.join("request.bin").is_file());
}

/// One GET of `url` from the target's address, at the server's HTTP
/// listener (the name the URL gives is the server's own domain).
fn callback(w: &Release, url: &str) {
    use std::io::{Read as _, Write as _};
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let socket = std::net::TcpStream::connect(w.oob.server.http()).expect("connect");
    let mut stream =
        teapot_test_support::sock::bounded_within(socket, std::time::Duration::from_secs(30));
    let path = if path.is_empty() { "/" } else { path };
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .expect("write");
    let mut got = Vec::new();
    let _ = stream.read_to_end(&mut got);
}

const REMOTE_WALK: &[(&str, i32)] = &[
    ("teapot proxy start --detach", 0),
    (
        "teapot --remote user@jumpbox --project /srv/shop proxy status",
        0,
    ),
    (
        "teapot --remote user@jumpbox --project /srv/shop flows list",
        0,
    ),
    (
        "teapot --remote user@jumpbox --project /srv/shop findings export --output /srv/shop/report.md",
        0,
    ),
    (
        "teapot --remote user@jumpbox --project /srv/shop proxy status --json",
        0,
    ),
];

/// The `remote` topic through the fake ssh: the "jump box" is this
/// machine, its project the world's.
#[test]
fn the_remote_guide_walks_from_the_jump_box_engine_to_a_remote_export() {
    let w = Release::new();
    let ran = walk(&w, "remote", REMOTE_WALK, |w, line| {
        if line == "teapot proxy start --detach" {
            w.stop();
        }
        Prep {
            text: vec![
                ("user@jumpbox", "me@jump.test".to_owned()),
                ("/srv/shop", w.project().display().to_string()), // skip-guard: test data: a path given to the code under test, never looked up here
            ],
            ..Prep::default()
        }
    });
    let status = walked(
        &ran,
        "teapot --remote user@jumpbox --project /srv/shop proxy status",
    );
    assert!(status.contains("me@jump.test"), "{status}");
    assert!(w.project().join("report.md").is_file());
}

const PHONE_WALK: &[(&str, i32)] = &[
    ("teapot proxy start --detach --listen 192.168.1.20:8080", 0),
    ("teapot proxy setup --address 192.168.1.20 --minutes 5", 0),
    ("teapot proxy qr", 0),
    ("teapot ca show", 0),
    ("teapot proxy qr --fields proxy", 0),
    ("teapot proxy qr --fields proxy", 0),
    ("teapot ca install", 0),
    ("teapot proxy setup --stop", 0),
    ("teapot ca export ./teapot-ca.pem", 0),
    ("teapot ca removal", 0),
];

/// The `phone` topic on loopback (the LAN address is `127.0.0.1` here;
/// `m6_5_proxy_setup.rs` serves a non-loopback one in a private network
/// namespace). The setup step runs without a terminal, so it takes
/// `--yes`, as its comment says.
#[test]
fn the_phone_guide_walks_from_the_listener_to_the_exported_certificate() {
    let w = Release::new();
    let ran = walk(&w, "phone", PHONE_WALK, |w, line| {
        if line.starts_with("teapot proxy start") {
            w.stop();
        }
        Prep {
            text: vec![
                ("192.168.1.20:8080", "127.0.0.1:0".to_owned()),
                ("192.168.1.20", "127.0.0.1".to_owned()),
            ],
            append: if line.starts_with("teapot proxy setup --address") {
                vec!["--yes"]
            } else {
                vec![]
            },
            ..Prep::default()
        }
    });
    let proxy = walked(&ran, "teapot proxy qr --fields proxy");
    assert!(proxy.contains("127.0.0.1:"), "{proxy}");
    assert!(w.root().join("work/teapot-ca.pem").is_file());
}

/// Where each M6.5 command runs from a guide line, as a person reading
/// only the guide would run it: a topic walked here, or the file that
/// walks it.
const TRIAL: &[(&str, &str)] = &[
    ("api.import", "api"),
    ("api.diff", "api"),
    (
        "api.infer",
        "sitemap: `api infer` in drive() (the topic's other steps are M4's)",
    ),
    ("params.discover", "discover"),
    ("token.decode", "tokens"),
    ("token.edit", "tokens"),
    ("token.sign", "tokens"),
    ("token.crack", "tokens"),
    ("token.attack", "tokens"),
    (
        "baselines.save",
        "baselines: m6_5_baselines.rs walks steps 2 to 10",
    ),
    ("baselines.list", "baselines: m6_5_baselines.rs"),
    ("baselines.show", "baselines: m6_5_baselines.rs"),
    ("baselines.export", "baselines: m6_5_baselines.rs"),
    ("baselines.import", "baselines: m6_5_baselines.rs"),
    ("baselines.diff", "baselines: m6_5_baselines.rs"),
    ("proxy.setup", "phone"),
    ("proxy.qr", "phone"),
    (
        "upstream.override.list",
        "bot-protection: its other steps need Chromium; m6_5_override.rs runs `list` as printed and `clear` on an override it made",
    ),
    (
        "upstream.override.clear",
        "bot-protection: its other steps need Chromium; m6_5_override.rs runs `list` as printed and `clear` on an override it made",
    ),
    ("oob.status", "oob"),
    ("oob.mint", "oob"),
    ("oob.poll", "oob"),
    ("oob.show", "oob"),
    ("oob.export", "oob"),
];

/// Every M6.5 command is in the help-alone trial, and a command the trial
/// says a walk here runs is in that topic's walk table.
#[test]
fn every_m6_5_command_is_in_the_help_alone_trial() {
    let declared: std::collections::BTreeSet<&str> = crate::m6_surface::M6_5_DECLARATIONS
        .iter()
        .map(|(_, c)| *c)
        .collect();
    let trial: std::collections::BTreeSet<&str> = TRIAL.iter().map(|(c, _)| *c).collect();
    assert_eq!(
        declared, trial,
        "give each M6.5 command its place in the trial"
    );
    let walks: &[(&str, &[(&str, i32)])] = &[
        ("api", API_WALK),
        ("discover", DISCOVER_WALK),
        ("tokens", TOKENS_WALK),
        ("oob", OOB_WALK),
        ("phone", PHONE_WALK),
    ];
    let infos = teapot_api::commands::all().expect("registry");
    for (command, place) in TRIAL {
        let Some((_, table)) = walks.iter().find(|(name, _)| name == place) else {
            continue;
        };
        assert!(
            table.iter().any(|(line, _)| {
                teapot_api::commands::guide::command_of(&infos, line)
                    .is_some_and(|info| info.name() == *command)
            }),
            "{command}: no step of the {place} walk runs it"
        );
    }
}
