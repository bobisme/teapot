//! CLI tests of `macros record|stop|create --from`. Owner: bn-1752 (M4,
//! notes/m4-layout.md).
//!
//! The engine tests drive a real engine (`proxy start --detach` on a
//! loopback port, private XDG directories) with requests through its
//! listener to an origin this file runs on loopback: a checkout of three
//! requests with a nonce and a cart ID, a font and a telemetry beacon among
//! them, and a login whose password, cookie, bearer token, JSON token and
//! query token are markers that must reach no file, output, error or audit
//! row. The offline tests store flows through the real store writer and
//! snapshot `macros create --from`, whose output is fixed.

use std::fmt::Write as _;
use std::fs;
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::Value;
use teapot_core::flow::{
    Annotations, Body, ConnectionFacts, Destination, Flow, FlowHttpVersion, FlowId, FlowState,
    Headers, HttpVersion, Origin, Provenance, Request, RequestLine, Response, Scheme, StatusLine,
    Timing, WireBytes,
};
use teapot_store::blob::BlobConfig;
use teapot_store::export::redact::Redactor;
use teapot_store::macros::MacroDir;
use teapot_store::project::ProjectDir;
use teapot_store::queue::Sender;
use teapot_store::record::{BodyEnd, FlowStart, MessageHead, MessageKind, Record};
use teapot_store::writer::{Writer, WriterConfig};
use time::OffsetDateTime;

use crate::exit_codes::{code, stderr, stdout};

/// A hang guard, far above what any wait takes.
const GUARD: Duration = Duration::from_secs(45);

/// The checkout's values: random enough that correlation explains them.
const NONCE: &str = "n7Qx2LkP9vWmR4sT8yZb3cDf";
const CART: &str = "cart-5e8a1f9c3b7d2e64";

/// Credential markers: none may be printed, logged or written to a file.
const MARK_PASS: &str = "MARKpass7Qx2Lk9vWmR4sT8";
const MARK_SID: &str = "MARKsid0c4e9a1f7b3d5e8a2c6f";
const MARK_BEARER: &str = "MARKbearer5d8f1a3c7e9b2d4f6a";
const MARK_JSON: &str = "MARKjson8b2e4f6a1c3d5e7f9b";
const MARK_QUERY: &str = "MARKquery3f7a9c1e5b2d8f4a6c";
const MARKS: [&str; 5] = [MARK_PASS, MARK_SID, MARK_BEARER, MARK_JSON, MARK_QUERY];

// ---- The origin ----------------------------------------------------------------------

/// A small HTTP/1.1 origin on loopback, one request per connection.
struct Shop {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Shop {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => serve(stream),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for Shop {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn serve(mut stream: TcpStream) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let length: usize = head
        .lines()
        .find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < head_end + length {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let line = head.lines().next().unwrap_or_default();
    let mut parts = line.split(' ');
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let path = target.split('?').next().unwrap_or_default();
    let (status, extra, body): (&str, &str, String) = match (method, path) {
        ("GET", "/checkout") => (
            "200 OK",
            "content-type: text/html\r\n",
            format!(
                "<html><body><form method=\"post\" action=\"/cart\"><input type=\"hidden\" name=\"nonce\" value=\"{NONCE}\"><input name=\"item\" value=\"teapot\"></form></body></html>"
            ),
        ),
        ("GET", "/fonts/shop.woff2") => {
            ("200 OK", "content-type: font/woff2\r\n", "wOF2".to_owned())
        }
        ("POST", "/cart") => (
            "200 OK",
            "content-type: application/json\r\n",
            format!("{{\"cart\":\"{CART}\",\"items\":1}}"),
        ),
        ("POST", "/confirm") => (
            "200 OK",
            "content-type: application/json\r\n",
            "{\"order\":2001,\"status\":\"placed\"}".to_owned(),
        ),
        ("POST", "/beacon") => ("204 No Content", "", String::new()),
        ("POST", "/login") => ("302 Found", "location: /account\r\n", String::new()),
        ("GET", "/account") => (
            "200 OK",
            "content-type: application/json\r\n",
            "{\"name\":\"alice\"}".to_owned(),
        ),
        ("POST", "/api/save") => (
            "200 OK",
            "content-type: application/json\r\n",
            "{\"saved\":true}".to_owned(),
        ),
        _ => ("404 Not Found", "", String::new()),
    };
    let cookie = if path == "/login" {
        format!("set-cookie: sid={MARK_SID}; Path=/; HttpOnly\r\n")
    } else {
        String::new()
    };
    let reply = format!(
        "HTTP/1.1 {status}\r\n{extra}{cookie}content-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(reply.as_bytes());
}

// ---- The engine --------------------------------------------------------------------

struct World {
    tmp: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "p"] {
            fs::create_dir(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let world = Self { tmp };
        let store = world.project().join(".teapot");
        fs::create_dir_all(&store).expect("store dir");
        fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).expect("chmod");
        // The beacon is telemetry by the noise config.
        fs::write(
            store.join("config.toml"),
            "[noise]\nextra = [{ host = \"127.0.0.1\", path = \"/beacon\", class = \"telemetry\" }]\n",
        )
        .expect("config");
        world
    }

    fn project(&self) -> PathBuf {
        self.tmp.path().join("p")
    }

    fn run(&self, args: &[&str]) -> Output {
        let root = self.tmp.path();
        Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(args)
            .arg("--project")
            .arg(self.project())
            .env("HOME", root)
            .env("PATH", root.join("bin"))
            .env("XDG_RUNTIME_DIR", root.join("run"))
            .env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_STATE_HOME", root.join("state"))
            .env_remove("XDG_CACHE_HOME")
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("TEAPOT_PLAYPEN")
            .env_remove("TEAPOT_ENFORCED")
            .env_remove("TEAPOT_DETACHED")
            .env("NO_COLOR", "1")
            .current_dir(root)
            .stdin(Stdio::null())
            .output()
            .expect("teapot runs")
    }

    /// Runs `args --json`, wants `want`, returns the envelope (stdout on
    /// success, stderr on failure) and everything printed.
    fn json(&self, args: &[&str], want: i32) -> (Value, String) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        let printed = format!("{}{}", stdout(&out), stderr(&out));
        assert_eq!(code(&out), want, "{args:?}: {printed}");
        let text = if want == 0 {
            stdout(&out)
        } else {
            stderr(&out)
        };
        let last = text
            .lines()
            .rev()
            .find(|l| l.starts_with('{'))
            .unwrap_or_else(|| panic!("no json: {printed}"));
        let v = serde_json::from_str(last).unwrap_or_else(|e| panic!("{e}: {printed}"));
        (v, printed)
    }

    fn start(&self) -> Value {
        let (v, _) = self.json(
            &["proxy", "start", "--detach", "--listen", "127.0.0.1:0"],
            0,
        );
        assert_eq!(v["proxy"]["state"], "running", "{v:#}");
        v["proxy"]["engine"].clone()
    }

    fn stop(&self, engine: &Value) {
        self.json(&["proxy", "stop"], 0);
        let pid = engine["pid"].as_u64().expect("pid");
        wait_for("the engine to exit", || {
            !Path::new(&format!("/proc/{pid}")).exists()
        });
    }

    fn macro_file(&self, name: &str) -> String {
        fs::read_to_string(self.project().join(format!(".teapot/macros/{name}.toml")))
            .expect("macro file")
    }

    /// Waits until `n` flows are in the store and none is still live.
    fn flows(&self, n: usize) -> Vec<u64> {
        let began = Instant::now();
        loop {
            let (v, _) = self.json(&["flows", "list", "--order", "oldest"], 0);
            let rows = v["flows"].as_array().cloned().unwrap_or_default();
            let ids: Vec<u64> = rows.iter().filter_map(|r| r["id"].as_u64()).collect();
            if ids.len() == n && rows.iter().all(|r| r["state"] != "live") {
                return ids;
            }
            assert!(
                began.elapsed() < GUARD,
                "timed out waiting for {n} flows: {v:#}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for World {
    fn drop(&mut self) {
        // After a failed assertion: do not leave an engine behind.
        let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
    }
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(began.elapsed() < GUARD, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// One request through the proxy; the answer's status line.
fn send(
    engine: &Value,
    origin: SocketAddr,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> String {
    let listener = engine["listener"].as_str().expect("listener");
    let mut stream = TcpStream::connect(listener).expect("connect");
    stream.set_read_timeout(Some(GUARD)).expect("hang guard");
    let mut head = format!("{method} http://{origin}{target} HTTP/1.1\r\nhost: {origin}\r\n");
    for (n, v) in headers {
        let _ = write!(head, "{n}: {v}\r\n");
    }
    if !body.is_empty() || method == "POST" {
        let _ = write!(head, "content-length: {}\r\n", body.len());
    }
    head.push_str("connection: close\r\n\r\n");
    stream.write_all(head.as_bytes()).expect("write");
    stream.write_all(body.as_bytes()).expect("write body");
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).expect("read");
    String::from_utf8_lossy(&reply)
        .lines()
        .next()
        .unwrap_or_default()
        .to_owned()
}

/// The checkout through the proxy: the page, its font, the cart, a
/// beacon, the confirm (five flows).
fn shop_checkout(engine: &Value, shop: &Shop) {
    let at = shop.addr;
    let page = send(
        engine,
        at,
        "GET",
        "/checkout",
        &[("sec-fetch-dest", "document")],
        "",
    );
    assert!(page.contains("200"), "{page}");
    let font = send(
        engine,
        at,
        "GET",
        "/fonts/shop.woff2",
        &[("sec-fetch-dest", "font")],
        "",
    );
    assert!(font.contains("200"), "{font}");
    let cart = send(
        engine,
        at,
        "POST",
        "/cart",
        &[("content-type", "application/x-www-form-urlencoded")],
        &format!("nonce={NONCE}&item=teapot"),
    );
    assert!(cart.contains("200"), "{cart}");
    let beacon = send(
        engine,
        at,
        "POST",
        "/beacon",
        &[("content-type", "text/plain")],
        "v=1&ev=checkout",
    );
    assert!(beacon.contains("204"), "{beacon}");
    let confirm = send(
        engine,
        at,
        "POST",
        "/confirm",
        &[("content-type", "application/json")],
        &format!("{{\"cart\":\"{CART}\",\"qty\":2}}"),
    );
    assert!(confirm.contains("200"), "{confirm}");
}

fn dropped<'a>(v: &'a Value, reason: &str) -> Option<&'a Value> {
    v["recorded"]["dropped"]
        .as_array()?
        .iter()
        .find(|d| d["reason"] == reason)
}

/// The `Next:` command of an envelope, without the `--project` the CLI adds.
fn next_line(v: &Value) -> String {
    let message = v["advice"]
        .as_array()
        .and_then(|a| a.iter().find(|a| a["type"] == "next"))
        .and_then(|a| a["message"].as_str())
        .unwrap_or_else(|| panic!("no next: {v:#}"));
    message
        .split(" --project ")
        .next()
        .unwrap_or_default()
        .to_owned()
}

/// Runs `line` (a printed `teapot ...` command, without `--project`) in
/// `world` and wants exit `want`.
fn run_printed(world: &World, line: &str, want: i32) -> Output {
    let words: Vec<&str> = line.split_whitespace().collect();
    assert_eq!(words.first(), Some(&"teapot"), "{line}");
    let out = world.run(&words[1..]);
    assert_eq!(code(&out), want, "{line}: {}{}", stdout(&out), stderr(&out));
    out
}

/// bn-wg0a: the command a UI offers as the default action for the
/// envelope's advice (the TUI's Enter), by the one rule.
fn default_of(v: &Value) -> String {
    // The reply of the engine, read as a front end reads it (bn-1fva: a line
    // read as stored text is unverified and shows no text).
    let advice: Vec<teapot_api::registry::Advice> =
        teapot_api::registry::from_wire(v["advice"].clone()).expect("advice");
    teapot_api::registry::default_command(&advice)
        .unwrap_or_else(|| panic!("no default command: {v:#}"))
        .to_owned()
}

/// The advice of one type, if the envelope has it.
fn advice_of<'a>(v: &'a Value, kind: &str) -> Option<&'a Value> {
    v["advice"]
        .as_array()
        .and_then(|a| a.iter().find(|a| a["type"] == kind))
}

/// bn-32pm (the M4 exit's agent): the testbed checkout's basket and
/// confirm without the page before them, named confirm first. The steps
/// are in flow order and an advice says so (`steps-in-flow-order`); the
/// page's tokens are unexplained and an advice (`unexplained-values`)
/// gives the `flows list` that finds the page (run as printed: it lists
/// it) and the recording of the whole sequence (run as printed too).
fn without_the_page(world: &World, ids: &[u64]) {
    let (page, basket, confirm) = (ids[2], ids[3], ids[4]);
    let from = format!("{confirm},{basket}");
    let (v, _) = world.json(
        &[
            "macros",
            "create",
            "partial",
            "--from",
            &from,
            "--session",
            "alice",
            "--dry-run",
        ],
        0,
    );
    let steps: Vec<u64> = v["recorded"]["steps"]
        .as_array()
        .expect("steps")
        .iter()
        .filter_map(|s| s["flow"].as_u64())
        .collect();
    assert_eq!(steps, [basket, confirm], "{v:#}");
    let order = advice_of(&v, "steps-in-flow-order")
        .and_then(|a| a["message"].as_str())
        .unwrap_or_else(|| panic!("no steps-in-flow-order: {v:#}"));
    assert!(order.ends_with(&format!("; {basket},{confirm}")), "{order}");
    // In flow order already: no such advice.
    let (same, _) = world.json(
        &[
            "macros",
            "create",
            "partial",
            "--from",
            &format!("{basket},{confirm}"),
            "--session",
            "alice",
            "--dry-run",
        ],
        0,
    );
    assert!(
        advice_of(&same, "steps-in-flow-order").is_none(),
        "{same:#}"
    );

    let advice = advice_of(&v, "unexplained-values")
        .unwrap_or_else(|| panic!("no unexplained-values: {v:#}"));
    let find = advice["command"].as_str().expect("a command");
    // The CLI adds the project it ran in; this world adds its own.
    let find = find.split(" --project ").next().unwrap_or(find);
    assert_eq!(
        find, "teapot flows list res.body:checkout_token",
        "{advice:#}"
    );
    let message = advice["message"].as_str().expect("message");
    let record = "teapot macros record partial --session alice";
    assert!(message.ends_with(record), "{message}");
    // bn-wg0a: only the page's tokens, not alice's cookie, and the default
    // action stays the result's `next`, not this advice's command.
    assert!(
        !message.contains("(sid") && !message.contains(", sid"),
        "{message}"
    );
    let next = next_line(&v);
    let shown = default_of(&v);
    assert_eq!(
        shown.split(" --project ").next(),
        Some(next.as_str()),
        "{v:#}"
    );
    // Both run as printed: the list finds the page; the recording starts.
    let mut words: Vec<&str> = find.split_whitespace().skip(1).collect();
    words.push("--json");
    let out = world.run(&words);
    assert_eq!(code(&out), 0, "{find}: {}", stderr(&out));
    let listed: Value = serde_json::from_str(stdout(&out).trim()).expect("json");
    assert!(
        listed["flows"]
            .as_array()
            .expect("flows")
            .iter()
            .any(|f| f["id"] == page),
        "{find} does not list the page {page}: {listed:#}"
    );
    run_printed(world, record, 0);
    run_printed(world, "teapot macros stop --discard", 0);
}

fn audit_commands(root: &Path) -> Vec<(String, i64, String)> {
    let conn = teapot_store::open::open_read(&ProjectDir::new(root)).expect("open");
    teapot_store::audit::recent(&conn, 1000)
        .expect("rows")
        .into_iter()
        .map(|r| (r.command.clone(), i64::from(r.exit_code), format!("{r:?}")))
        .collect()
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one recording end to end: record, the requests, stop, create, the audit rows"
)]
fn a_recording_of_a_checkout_is_three_steps_with_a_rule_for_the_nonce_and_create_gives_the_same_file()
 {
    let world = World::new();
    let shop = Shop::start();
    let engine = world.start();

    // `stop` with no recording: exit 1, and it says why.
    let (err, _) = world.json(&["macros", "stop"], 1);
    assert_eq!(err["error"]["reason"], "no-recording", "{err:#}");

    let (rec, _) = world.json(&["macros", "record", "checkout"], 0);
    assert_eq!(rec["recording"]["name"], "checkout", "{rec:#}");
    assert_eq!(rec["recording"]["exists"], false);
    assert_eq!(rec["recording"]["max_flows"], 1000);
    // A second recording while one runs: exit 1 with the running one's name.
    let (err, printed) = world.json(&["macros", "record", "other"], 1);
    assert_eq!(err["error"]["reason"], "recording-running", "{err:#}");
    assert!(
        err["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("checkout")),
        "{printed}"
    );
    let text = world.run(&["macros", "record", "other"]);
    assert_eq!(code(&text), 1);
    assert!(stderr(&text).contains("checkout"), "{}", stderr(&text));
    // `proxy status` shows it.
    let (status, _) = world.json(&["proxy", "status"], 0);
    assert_eq!(
        status["proxy"]["health"]["macro_recording"]["name"], "checkout",
        "{status:#}"
    );

    shop_checkout(&engine, &shop);
    let ids = world.flows(5);

    let (v, printed) = world.json(&["macros", "stop"], 0);
    let r = &v["recorded"];
    assert_eq!(r["written"], true, "{v:#}");
    assert_eq!(r["flows"], 5, "{v:#}");
    let steps = r["steps"].as_array().expect("steps");
    assert_eq!(steps.len(), 3, "{v:#}");
    let flows: Vec<u64> = steps.iter().filter_map(|s| s["flow"].as_u64()).collect();
    assert_eq!(flows, [ids[0], ids[2], ids[4]], "{v:#}");
    let methods: Vec<&str> = steps.iter().filter_map(|s| s["method"].as_str()).collect();
    assert_eq!(methods, ["GET", "POST", "POST"]);
    assert_eq!(r["state_changing"], serde_json::json!([2, 3]));
    // The font: `static` by the class stored at capture (an asset when the
    // class does not say).
    assert_eq!(
        dropped(&v, "static")
            .or_else(|| dropped(&v, "asset"))
            .map(|d| d["flows"].clone()),
        Some(serde_json::json!([ids[1]])),
        "the font is left out: {v:#}"
    );
    assert_eq!(
        dropped(&v, "telemetry").map(|d| d["flows"].clone()),
        Some(serde_json::json!([ids[3]])),
        "the beacon is left out: {v:#}"
    );
    let rules: Vec<&str> = r["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        rules.iter().any(|l| l.contains("nonce")),
        "a rule for the nonce: {rules:?}"
    );
    assert!(
        rules.iter().any(|l| l.contains("cart")),
        "a rule for the cart: {rules:?}"
    );
    assert!(
        !printed.contains(NONCE) && !printed.contains(CART),
        "{printed}"
    );
    let recorded = world.macro_file("checkout");
    assert!(!recorded.contains(NONCE), "{recorded}");
    assert!(!recorded.contains(CART), "{recorded}");
    // It loads back as a valid macro.
    let loaded = MacroDir::of(&ProjectDir::new(world.project()))
        .load("checkout", &Redactor::standard())
        .expect("loads");
    assert_eq!(loaded.mac.steps.len(), 3);
    // The `Next:` line is the check of the file against the recorded flows,
    // and it runs as printed (with the engine, as the person would).
    let next = next_line(&v);
    assert_eq!(
        next,
        format!(
            "teapot macros check checkout --flows {},{},{}",
            ids[0], ids[2], ids[4]
        ),
        "{v:#}"
    );
    run_printed(&world, &next, 0);
    // The recording ended.
    let (err, _) = world.json(&["macros", "stop"], 1);
    assert_eq!(err["error"]["reason"], "no-recording");
    let (status, _) = world.json(&["proxy", "status"], 0);
    assert!(status["proxy"]["health"]["macro_recording"].is_null());

    // `create --from` on the same flows writes the same file.
    let from = ids.iter().map(u64::to_string).collect::<Vec<_>>().join(",");
    let (err, _) = world.json(&["macros", "create", "checkout", "--from", &from], 1);
    assert_eq!(err["error"]["reason"], "macro-exists", "{err:#}");
    let (v, _) = world.json(
        &[
            "macros",
            "create",
            "checkout",
            "--from",
            &from,
            "--replace",
            "--yes",
        ],
        0,
    );
    assert_eq!(v["recorded"]["replaced"], true, "{v:#}");
    assert_eq!(world.macro_file("checkout"), recorded);
    // A missing flow is named.
    let (err, _) = world.json(&["macros", "create", "x", "--from", "1,999999"], 1);
    assert_eq!(err["error"]["reason"], "no-such-flow");
    assert!(
        err["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("999999")),
        "{err:#}"
    );

    world.stop(&engine);
    // And offline, with no engine: the same file again.
    let (_, _) = world.json(
        &[
            "macros",
            "create",
            "checkout",
            "--from",
            &from,
            "--replace",
            "--yes",
        ],
        0,
    );
    assert_eq!(world.macro_file("checkout"), recorded);
    let rows = audit_commands(&world.project());
    for command in ["macros.record", "macros.stop", "macros.create"] {
        assert!(
            rows.iter().any(|(c, e, _)| c == command && *e == 0),
            "{command} is audited: {rows:?}"
        );
    }
    assert!(
        rows.iter().any(|(c, e, _)| c == "macros.record" && *e == 1),
        "the refused second record is audited: {rows:?}"
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "a login recording end to end, then every output and file searched"
)]
fn credentials_of_a_recording_reach_no_file_output_error_or_audit_row() {
    let world = World::new();
    let shop = Shop::start();
    let engine = world.start();
    let created = world.run(&["sessions", "create", "alice"]);
    assert_eq!(code(&created), 0, "{}", stderr(&created));
    let at = shop.addr;
    let mut printed = String::new();

    let (_, out) = world.json(&["macros", "record", "login"], 0);
    printed.push_str(&out);
    let login = send(
        &engine,
        at,
        "POST",
        "/login",
        &[("content-type", "application/x-www-form-urlencoded")],
        &format!("username=alice&password={MARK_PASS}"),
    );
    assert!(login.contains("302"), "{login}");
    let account = send(
        &engine,
        at,
        "GET",
        "/account",
        &[
            ("cookie", &format!("sid={MARK_SID}")),
            ("authorization", &format!("Bearer {MARK_BEARER}")),
        ],
        "",
    );
    assert!(account.contains("200"), "{account}");
    let save = send(
        &engine,
        at,
        "POST",
        &format!("/api/save?access_token={MARK_QUERY}"),
        &[
            ("cookie", &format!("sid={MARK_SID}")),
            ("content-type", "application/json"),
        ],
        &format!("{{\"token\":\"{MARK_JSON}\",\"item\":\"teapot\"}}"),
    );
    assert!(save.contains("200"), "{save}");
    world.flows(3);

    // Without a session the macro is not written: exit 1, the places and
    // the fix, never a value; the recording goes on.
    let (err, out) = world.json(&["macros", "stop"], 1);
    printed.push_str(&out);
    assert_eq!(
        err["error"]["reason"], "credentials-need-session",
        "{err:#}"
    );
    // bn-slr6: the fix runs as printed (the names to pass); the message
    // says where --session goes.
    assert!(
        err["error"]["fix"]
            .as_str()
            .is_some_and(|f| f.starts_with("teapot sessions list")),
        "{err:#}"
    );
    let message = err["error"]["message"].as_str().expect("message");
    assert!(
        message.contains("teapot macros stop --session NAME"),
        "{message}"
    );
    for place in [
        "form password",
        "header authorization",
        "query access_token",
    ] {
        assert!(message.contains(place), "{place}: {message}");
    }
    let text = world.run(&["macros", "stop"]);
    assert_eq!(code(&text), 1);
    printed.push_str(&stdout(&text));
    printed.push_str(&stderr(&text));
    assert!(!world.project().join(".teapot/macros/login.toml").exists());

    // A dry run with the session says what it would write, writes nothing
    // and keeps recording.
    let (dry, out) = world.json(&["macros", "stop", "--session", "alice", "--dry-run"], 0);
    printed.push_str(&out);
    assert_eq!(dry["recorded"]["written"], false, "{dry:#}");
    assert!(
        advice_of(&dry, "unexplained-values")
            .and_then(|a| a["message"].as_str())
            .is_none_or(|message| !message.contains("password")),
        "{dry:#}"
    );
    assert!(!world.project().join(".teapot/macros/login.toml").exists());

    let out = world.run(&["macros", "stop", "--session", "alice"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let shown = format!("{}{}", stdout(&out), stderr(&out));
    printed.push_str(&shown);
    assert!(shown.contains("login"), "{shown}");

    let file = world.macro_file("login");
    assert!(file.contains("{{secret:alice.password}}"), "{file}");
    assert!(file.contains("{{secret:alice.authorization}}"), "{file}");
    assert!(file.contains("{{session.cookie.sid}}"), "{file}");
    // It loads (a literal credential would be refused) and shows.
    let (shown_macro, out) = world.json(&["macros", "show", "login"], 0);
    printed.push_str(&out);
    let secrets = shown_macro["macro"]["secrets"].to_string();
    assert!(secrets.contains("alice.password"), "{secrets}");
    // The session got the recorded origin, and said so; its secrets are
    // named, never shown.
    let (session, out) = world.json(&["sessions", "show", "alice"], 0);
    printed.push_str(&out);
    let origins = session.to_string();
    assert!(
        origins.contains(&format!("http://127.0.0.1:{}", at.port())),
        "{session:#}"
    );

    world.stop(&engine);
    drop(shop);
    for mark in MARKS {
        assert!(!file.contains(mark), "the macro file holds {mark}: {file}");
        assert!(!printed.contains(mark), "output holds {mark}: {printed}");
        for (command, _, row) in audit_commands(&world.project()) {
            assert!(
                !row.contains(mark),
                "an audit row of {command} holds {mark}"
            );
        }
        let config =
            fs::read_to_string(world.project().join(".teapot/config.toml")).unwrap_or_default();
        assert!(!config.contains(mark), "config.toml holds {mark}");
    }
    // The values are where a session keeps them.
    let conn = teapot_store::open::open_read(&ProjectDir::new(world.project())).expect("open");
    let name = teapot_core::session::SessionName::new("alice").expect("name");
    let secret = teapot_core::session::SecretName::new("password").expect("secret name");
    let held = teapot_store::sessions::secret(&conn, &name, &secret)
        .expect("read")
        .expect("stored");
    assert_eq!(held.expose_secret(), MARK_PASS);
}

// ---- A running engine learns the filled session --------------------------------------

/// The cookie `stop` puts into the session's jar.
const PROBE_SID: &str = "PROBEsid4b8d2f6a1c9e3b7d5f";

/// The `Cookie` header the request of flow `id` carried.
fn sent_cookie(world: &World, id: u64) -> String {
    let reader =
        teapot_store::query::FlowReader::open(&ProjectDir::new(world.project())).expect("reader");
    let flow = reader.get(FlowId(id)).expect("read").expect("flow");
    flow.request
        .headers
        .iter()
        .filter(|h| h.name().eq_ignore_ascii_case(b"cookie"))
        .map(|h| String::from_utf8_lossy(h.value()).into_owned())
        .collect::<Vec<_>>()
        .join("; ")
}

#[test]
fn a_cookie_stop_puts_into_a_session_is_sent_by_the_next_run_without_a_restart() {
    let world = World::new();
    let shop = Shop::start();
    let engine = world.start();
    let at = shop.addr;
    let origin = format!("http://127.0.0.1:{}", at.port());
    let created = world.run(&["sessions", "create", "bob", "--origin", &origin]);
    assert_eq!(code(&created), 0, "{}", stderr(&created));
    // A run sends only to hosts in scope.
    let scoped = world.run(&["scope", "add", "127.0.0.1"]);
    assert_eq!(code(&scoped), 0, "{}", stderr(&scoped));

    // The engine uses session bob (empty jar) before the recording.
    let page = send(&engine, at, "GET", "/account", &[], "");
    assert!(page.contains("200"), "{page}");
    let first = world.flows(1);
    let from = first[0].to_string();
    world.json(
        &[
            "macros",
            "create",
            "warm",
            "--from",
            &from,
            "--session",
            "bob",
        ],
        0,
    );
    world.json(&["macros", "run", "warm", "--session", "bob", "--yes"], 0);
    let warmed = world.flows(2);
    assert_eq!(sent_cookie(&world, warmed[1]), "", "the jar was empty");

    // A recording with a cookie the session lacks: `stop` puts it into the
    // jar through the engine's session host.
    world.json(&["macros", "record", "probe", "--session", "bob"], 0);
    let cookie = format!("sid={PROBE_SID}");
    let page = send(&engine, at, "GET", "/account", &[("cookie", &cookie)], "");
    assert!(page.contains("200"), "{page}");
    world.flows(3);
    let (v, _) = world.json(&["macros", "stop"], 0);
    assert_eq!(
        v["recorded"]["cookies"],
        serde_json::json!([format!("sid for {origin}")]),
        "{v:#}"
    );

    // The same engine, no restart: the run sends the new cookie.
    world.json(&["macros", "run", "probe", "--session", "bob", "--yes"], 0);
    let ids = world.flows(4);
    assert_eq!(sent_cookie(&world, ids[3]), cookie);
    world.stop(&engine);
    drop(shop);
}

// ---- The testbed's checkout ---------------------------------------------------------

/// One answer through the proxy: status line, headers (lower-case names),
/// body.
struct Answer {
    status: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Answer {
    fn header(&self, name: &str) -> &str {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map_or("", |(_, v)| v.as_str())
    }

    /// The `value` of the input named `name` in the page.
    fn input(&self, name: &str) -> String {
        let marker = format!("name=\"{name}\" value=\"");
        let start = self
            .body
            .find(&marker)
            .unwrap_or_else(|| panic!("no {name}: {}", self.body))
            + marker.len();
        self.body[start..]
            .split('"')
            .next()
            .unwrap_or_default()
            .to_owned()
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("{e}: {}", self.body))
    }
}

/// [`send`], with the whole answer.
fn exchange(
    engine: &Value,
    origin: SocketAddr,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Answer {
    let listener = engine["listener"].as_str().expect("listener");
    let mut stream = TcpStream::connect(listener).expect("connect");
    stream.set_read_timeout(Some(GUARD)).expect("hang guard");
    let mut head = format!("{method} http://{origin}{target} HTTP/1.1\r\nhost: {origin}\r\n");
    for (n, v) in headers {
        let _ = write!(head, "{n}: {v}\r\n");
    }
    if !body.is_empty() || method == "POST" {
        let _ = write!(head, "content-length: {}\r\n", body.len());
    }
    head.push_str("connection: close\r\n\r\n");
    stream.write_all(head.as_bytes()).expect("write");
    stream.write_all(body.as_bytes()).expect("write body");
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).expect("read");
    let text = String::from_utf8_lossy(&reply).into_owned();
    let (top, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = top.lines();
    let status = lines.next().unwrap_or_default().to_owned();
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    Answer {
        status,
        headers,
        body: body.to_owned(),
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the testbed's login and checkout end to end, then the file, the rules, the check and two runs"
)]
fn the_testbed_checkout_records_as_three_steps_with_every_rotating_value_a_rule_and_checks() {
    // The testbed's counters are one per process: held while orders are
    // placed, so `orders_placed` rises by this test's orders alone.
    let _orders = crate::macros_run::ORDERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let world = World::new();
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let at = testbed.http_addr();
    let engine = world.start();

    // Log in through the proxy, before the recording: the session holds
    // the cookie.
    let page = exchange(
        &engine,
        at,
        "GET",
        "/app/login",
        &[("sec-fetch-dest", "document")],
        "",
    );
    assert!(page.status.contains("200"), "{}", page.status);
    let login_csrf = page.input("csrf_token");
    let login = exchange(
        &engine,
        at,
        "POST",
        "/app/login",
        &[("content-type", "application/x-www-form-urlencoded")],
        &format!(
            "username=alice&password=alice-pass-1&csrf_token={login_csrf}&next=%2Fapp%2Fcheckout"
        ),
    );
    assert!(login.status.contains("302"), "{}", login.status);
    let sid = login
        .header("set-cookie")
        .split(';')
        .next()
        .and_then(|c| c.strip_prefix("sid="))
        .unwrap_or_else(|| panic!("no sid: {:?}", login.headers))
        .to_owned();
    let cookie_file = world.tmp.path().join("sid.txt");
    fs::write(&cookie_file, &sid).expect("cookie file");
    let origin = format!("http://127.0.0.1:{}", at.port());
    let created = world.run(&[
        "sessions",
        "create",
        "alice",
        "--origin",
        &origin,
        "--domain",
        "127.0.0.1",
        "--cookie",
        &format!("sid=@{}", cookie_file.display()),
    ]);
    assert_eq!(code(&created), 0, "{}", stderr(&created));
    fs::remove_file(&cookie_file).expect("cookie file gone");
    let before = world.flows(2);

    world.json(&["macros", "record", "checkout", "--session", "alice"], 0);
    let cookie = format!("sid={sid}");
    let checkout = exchange(
        &engine,
        at,
        "GET",
        "/app/checkout",
        &[("cookie", &cookie), ("sec-fetch-dest", "document")],
        "",
    );
    assert!(checkout.status.contains("200"), "{}", checkout.status);
    let csrf1 = checkout.input("csrf_token");
    let token_a = checkout.input("checkout_token");
    assert_eq!(checkout.header("x-csrf-token"), csrf1);
    let basket = exchange(
        &engine,
        at,
        "POST",
        "/app/api/basket",
        &[
            ("cookie", &cookie),
            ("content-type", "application/json"),
            ("x-csrf-token", &csrf1),
        ],
        &format!("{{\"item\":\"teapot\",\"qty\":1,\"checkout_token\":\"{token_a}\"}}"),
    );
    assert!(
        basket.status.contains("200"),
        "{} {}",
        basket.status,
        basket.body
    );
    let csrf2 = basket.header("x-csrf-token").to_owned();
    let answer = basket.json();
    let basket_id = answer["basket_id"].as_str().expect("basket_id").to_owned();
    let token_b = answer["checkout_token"]
        .as_str()
        .expect("checkout_token")
        .to_owned();
    let confirm = exchange(
        &engine,
        at,
        "POST",
        "/app/checkout/confirm",
        &[
            ("cookie", &cookie),
            ("content-type", "application/json"),
            ("x-csrf-token", &csrf2),
            ("x-checkout-token", &token_b),
        ],
        &format!("{{\"basket_id\":\"{basket_id}\"}}"),
    );
    assert!(
        confirm.status.contains("200"),
        "{} {}",
        confirm.status,
        confirm.body
    );
    assert_eq!(confirm.json()["status"], "placed", "{}", confirm.body);
    let ids = world.flows(5);
    assert_eq!(ids[..2], before[..]);

    let (v, printed) = world.json(&["macros", "stop"], 0);
    let r = &v["recorded"];
    assert_eq!(r["written"], true, "{v:#}");
    let steps = r["steps"].as_array().expect("steps");
    assert_eq!(steps.len(), 3, "{v:#}");
    let flows: Vec<u64> = steps.iter().filter_map(|s| s["flow"].as_u64()).collect();
    assert_eq!(flows, ids[2..], "{v:#}");
    assert_eq!(r["state_changing"], serde_json::json!([2, 3]), "{v:#}");
    // Left unexplained: only the session's cookie (sent from the jar, as it
    // should be). Token B in step 3's `X-Checkout-Token` header has a rule:
    // correlation reads custom request headers (bn-25pv).
    let unexplained: Vec<(u64, &str, &str, &str)> = r["unexplained"]
        .as_array()
        .expect("unexplained")
        .iter()
        .filter(|u| u["kept"] != "session-cookie")
        .map(|u| {
            (
                u["step"].as_u64().unwrap_or_default(),
                u["location"].as_str().unwrap_or_default(),
                u["name"].as_str().unwrap_or_default(),
                u["kept"].as_str().unwrap_or_default(),
            )
        })
        .collect();
    assert_eq!(unexplained, [], "{v:#}");
    assert_eq!(r["secrets"], serde_json::json!([]), "{v:#}");
    // bn-wg0a: the session cookie is explained (the file takes it from the
    // session): no advice to record again; the default action is the check.
    assert!(
        r["unexplained"].as_array().is_some_and(|u| !u.is_empty()),
        "{v:#}"
    );
    assert!(advice_of(&v, "unexplained-values").is_none(), "{v:#}");
    assert!(
        next_line(&v).starts_with("teapot macros check checkout --flows "),
        "{v:#}"
    );
    assert!(
        default_of(&v).starts_with("teapot macros check checkout --flows "),
        "{v:#}"
    );
    without_the_page(&world, &ids);
    let rules: Vec<&str> = r["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let rule_to = |to: &str| rules.iter().any(|l| l.contains(to));
    // The csrf of the page (hidden field, meta or header) into step 2's header.
    assert!(
        rules
            .iter()
            .any(|l| l.contains("step 1") && l.contains("-> step 2 header x-csrf-token")),
        "{rules:?}"
    );
    // The renewed csrf of step 2's `X-CSRF-Token` answer into step 3.
    assert!(
        rules
            .iter()
            .any(|l| l.contains("step 2 header") && l.contains("-> step 3 header x-csrf-token")),
        "{rules:?}"
    );
    // Token A from the page into the basket's JSON; token B from the
    // basket's JSON into the confirm's header; the basket id into its JSON.
    assert!(rule_to("-> step 2 json $.checkout_token"), "{rules:?}");
    assert!(
        rules.iter().any(|l| l.contains("step 2 json_pointer")
            && l.contains("-> step 3 header x-checkout-token")),
        "{rules:?}"
    );
    assert!(rule_to("-> step 3 json $.basket_id"), "{rules:?}");
    let file = world.macro_file("checkout");
    assert!(!file.contains("{{secret:alice"), "{file}");
    // The header line is `[name, value]`, one item per line.
    let lines: Vec<&str> = file.lines().collect();
    let line = lines
        .iter()
        .position(|l| l.trim() == "\"x-checkout-token\",")
        .unwrap_or_else(|| panic!("no X-Checkout-Token header: {file}"));
    assert!(
        lines
            .get(line + 1)
            .is_some_and(|l| l.contains("{{checkout_token")),
        "{file}"
    );
    for (what, value) in [
        ("csrf 1", &csrf1),
        ("csrf 2", &csrf2),
        ("token A", &token_a),
        ("token B", &token_b),
        ("basket", &basket_id),
        ("sid", &sid),
    ] {
        assert!(!file.contains(value.as_str()), "{what} is literal: {file}");
    }
    assert!(file.contains("{{session.cookie.sid}}"), "{file}");
    assert!(!printed.contains(&sid), "{printed}");

    // The printed check runs and passes on the recorded flows.
    let next = next_line(&v);
    assert_eq!(
        next,
        format!(
            "teapot macros check checkout --flows {},{},{}",
            ids[2], ids[3], ids[4]
        )
    );
    run_printed(&world, &next, 0);

    // bn-36pg: the same file with the basket rule taken out and the old
    // basket id written literally in the confirm is stale: exit 3, named by
    // step, location and rule, the value nowhere.
    // Blocks (a header line, then lines up to a blank line) that name the
    // basket id: the rule that reads it and the substitution that fills it.
    let mut kept: Vec<&str> = Vec::new();
    let mut block: Vec<&str> = Vec::new();
    let mut dropped = 0;
    for line in file.lines().chain(std::iter::once("")) {
        if line.is_empty() || line.starts_with("[[") {
            let rule_or_sub = block
                .first()
                .is_some_and(|l| *l == "[[steps.extract]]" || *l == "[[steps.substitute]]");
            if rule_or_sub && block.iter().any(|l| l.contains("basket_id")) {
                dropped += 1;
            } else {
                kept.append(&mut block);
            }
            block.clear();
        }
        block.push(line);
    }
    kept.append(&mut block);
    assert_eq!(dropped, 2, "the rule and the substitution: {file}");
    let stale = kept.join("\n").replace("{{basket_id}}", &basket_id);
    assert!(stale.contains(&basket_id), "{file}");
    fs::write(
        world.project().join(".teapot/macros/stale.toml"),
        format!("{stale}\n"),
    )
    .expect("stale macro");
    let out = world.run(&[
        "macros",
        "check",
        "stale",
        "--flows",
        &format!("{},{},{}", ids[2], ids[3], ids[4]),
        "--json",
    ]);
    let stale_printed = format!("{}{}", stdout(&out), stderr(&out));
    assert_eq!(code(&out), 3, "{stale_printed}");
    let stale_check: Value = serde_json::from_str(stdout(&out).trim()).expect("json");
    let found = stale_check["checked"]["findings"]
        .as_array()
        .expect("findings");
    assert_eq!(found.len(), 1, "{stale_check:#}");
    assert_eq!(found[0]["kind"], "stale-literal", "{stale_check:#}");
    assert_eq!(found[0]["step"], 3, "{stale_check:#}");
    assert_eq!(found[0]["location"], "json", "{stale_check:#}");
    assert_eq!(found[0]["rule_step"], 2, "{stale_check:#}");
    assert!(!stale_printed.contains(&basket_id), "{stale_printed}");

    // The recorded macro really replays: two runs, two orders, each with a
    // fresh token B in its `X-Checkout-Token` (bn-25pv). A run sends only
    // to hosts in scope.
    let scoped = world.run(&["scope", "add", "127.0.0.1"]);
    assert_eq!(code(&scoped), 0, "{}", stderr(&scoped));

    // The parameter inventory and the shape keys do not read the custom
    // header: `params list` has no `x-checkout-token` row, and the confirm's
    // shape key is the one of the same request without that header.
    let mut headers_listed = Value::Null;
    wait_for("the site map to hold the checkout", || {
        let out = world.run(&["params", "list", "--location", "header", "--json"]);
        headers_listed = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        headers_listed.to_string().contains("\"x-csrf-token\"")
    });
    let names: Vec<&str> = headers_listed["params"]
        .as_array()
        .expect("params")
        .iter()
        .filter_map(|p| p["name"].as_str())
        .collect();
    assert!(names.contains(&"x-csrf-token"), "{headers_listed:#}");
    assert!(!names.contains(&"x-checkout-token"), "{headers_listed:#}");
    let confirm_body = format!("{{\"basket_id\":\"{basket_id}\"}}");
    let bare: teapot_core::flow::Headers =
        std::iter::once(("content-type", &b"application/json"[..])).collect();
    let want = teapot_core::shape::Shape::of(
        &teapot_core::shape::Input::new(
            b"POST",
            "http",
            "127.0.0.1",
            at.port(),
            b"/app/checkout/confirm",
        )
        .with_headers(&bare)
        .with_body(confirm_body.as_bytes()),
    );
    let mut shown = Value::Null;
    wait_for("the confirm's site map node", || {
        let out = world.run(&["sitemap", "show", "--json"]);
        shown = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        shown.to_string().contains("/app/checkout/confirm")
    });
    let node = shown["sitemap"]["rows"]
        .as_array()
        .and_then(|rows| {
            rows.iter().find(|r| {
                r["kind"] == "node" && r["path"] == "/app/checkout/confirm" && r["method"] == "POST"
            })
        })
        .unwrap_or_else(|| panic!("no confirm node: {shown:#}"));
    assert_eq!(node["shape_key"], want.key().to_string(), "{node:#}");

    let before = teapot_testbed::endpoints::app::state::counter("orders_placed");
    for n in 1..=2 {
        let (run, _) = world.json(
            &["macros", "run", "checkout", "--session", "alice", "--yes"],
            0,
        );
        assert_eq!(
            teapot_testbed::endpoints::app::state::counter("orders_placed"),
            before + n,
            "{run:#}"
        );
        let text = run.to_string();
        for (what, value) in [("token B", &token_b), ("sid", &sid)] {
            assert!(!text.contains(value.as_str()), "{what} in the run: {run:#}");
        }
    }

    // The RECORDED checkout passes `macros verify` (bn-1ocx; an M4 exit
    // item): two more runs, two more orders, no finding, the marker written.
    let (verified, _) = world.json(
        &[
            "macros",
            "verify",
            "checkout",
            "--session",
            "alice",
            "--yes",
        ],
        0,
    );
    let verified_text = verified.to_string();
    assert!(
        verified_text.contains("\"outcome\":\"verified\""),
        "{verified:#}"
    );
    assert!(verified_text.contains("\"findings\":[]"), "{verified:#}");
    assert_eq!(
        teapot_testbed::endpoints::app::state::counter("orders_placed"),
        before + 4,
        "{verified:#}"
    );
    for (what, value) in [("token B", &token_b), ("sid", &sid)] {
        assert!(
            !verified_text.contains(value.as_str()),
            "{what}: {verified:#}"
        );
    }
    assert!(world.macro_file("checkout").contains("[verified]"));
    world.stop(&engine);
    drop(testbed);
}

// ---- Offline: stored flows ------------------------------------------------------------

const T0: OffsetDateTime = time::macros::datetime!(2026-11-19 10:00:00 UTC);

struct Stored {
    method: &'static str,
    target: String,
    version: HttpVersion,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
    content_type: &'static str,
    reply: Vec<u8>,
}

fn stored(method: &'static str, target: &str) -> Stored {
    Stored {
        method,
        target: target.to_owned(),
        version: HttpVersion::Http11,
        headers: vec![("host", "shop.example.test".to_owned())],
        body: Vec::new(),
        content_type: "text/html",
        reply: Vec::new(),
    }
}

fn headers(pairs: &[(&str, String)]) -> Headers {
    let mut h = Headers::default();
    for (n, v) in pairs {
        h.push(n.as_bytes().to_vec(), v.as_bytes().to_vec());
    }
    h
}

fn flow_of(s: &Stored) -> Flow {
    let mut done = Timing::starting(T0);
    done.body_done = Some(T0 + time::Duration::milliseconds(20));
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
                target: WireBytes(s.target.as_bytes().to_vec()),
                version: s.version.clone(),
            }),
            headers: headers(&s.headers),
            body: (!s.body.is_empty()).then(|| Body::complete_bytes(s.body.clone())),
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: Vec::new(),
            timing: done.clone(),
        },
        request_sent: None,
        response: Some(Response {
            line: Some(StatusLine {
                version: HttpVersion::Http11,
                status: 200,
                reason: WireBytes(b"OK".to_vec()),
            }),
            headers: headers(&[("content-type", s.content_type.to_owned())]),
            body: Some(Body::complete_bytes(s.reply.clone())),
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
    let id = tx
        .start_flow_blocking(FlowStart::from_flow(flow))
        .expect("start");
    let send = |record| tx.send_blocking(record).expect("send");
    send(Record::Head(Box::new(MessageHead::from_request(
        id,
        MessageKind::Request,
        &flow.request,
    ))));
    if let Some(body) = flow.request.body.as_ref() {
        let end = BodyEnd::from_body(
            id,
            MessageKind::Request,
            body,
            flow.request.timing.body_done,
            None,
        )
        .expect("body");
        send(Record::Body(Box::new(end)));
    }
    if let Some(res) = flow.response.as_ref() {
        send(Record::Head(Box::new(MessageHead::from_response(
            id,
            MessageKind::Response,
            res,
        ))));
        if let Some(body) = res.body.as_ref() {
            let end =
                BodyEnd::from_body(id, MessageKind::Response, body, res.timing.body_done, None)
                    .expect("body");
            send(Record::Body(Box::new(end)));
        }
    }
    send(Record::FlowEnd(teapot_store::record::FlowEnd {
        flow: id,
        state: flow.state,
        ended_at: T0 + time::Duration::seconds(1),
        error: flow.error.clone(),
        tunnel: None,
    }));
}

/// A project at `<tmp>/p` holding `flows` (IDs from 1), engine lock let go.
fn offline(flows: &[Stored]) -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().join("p");
    let dir = ProjectDir::new(&root);
    let acquired = dir.acquire("test").expect("acquire");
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
    for s in flows {
        put(&tx, &flow_of(s));
    }
    drop(tx);
    // A hang guard, not a performance bound.
    let deadline = Instant::now() + Duration::from_secs(60);
    while writer.stats().queued_records != 0 || writer.stats().oldest_uncommitted.is_some() {
        assert!(Instant::now() < deadline, "the writer did not commit");
        std::thread::sleep(Duration::from_millis(2));
    }
    writer.shutdown().expect("shutdown");
    drop(acquired);
    (tmp, root)
}

fn run_offline(root: &Path, args: &[&str]) -> Output {
    let home = root.parent().expect("tmp").join("home");
    Command::new(env!("CARGO_BIN_EXE_teapot"))
        .args(args)
        .arg("--project")
        .arg(root)
        .env("HOME", &home)
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_STATE_HOME", home.join("state"))
        .env("XDG_RUNTIME_DIR", home.join("run"))
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env_remove("TEAPOT_FORMAT")
        .env("TERM", "xterm")
        .env("NO_COLOR", "1")
        .current_dir(root.parent().expect("tmp"))
        .stdin(Stdio::null())
        .output()
        .expect("teapot runs")
}

fn redact(root: &Path, text: &str) -> String {
    crate::test_support::normalize_temp_path(text, root, "<project>")
}

/// The stored checkout: page, font, cart, a report beacon, confirm.
fn stored_checkout() -> Vec<Stored> {
    let mut page = stored("GET", "/checkout");
    page.headers.push(("sec-fetch-dest", "document".to_owned()));
    page.reply = format!(
        "<form method=\"post\" action=\"/cart\"><input type=\"hidden\" name=\"nonce\" value=\"{NONCE}\"></form>"
    )
    .into_bytes();
    let mut font = stored("GET", "/fonts/shop.woff2");
    font.headers.push(("sec-fetch-dest", "font".to_owned()));
    font.content_type = "font/woff2";
    font.reply = b"wOF2".to_vec();
    let mut cart = stored("POST", "/cart");
    cart.headers.push((
        "content-type",
        "application/x-www-form-urlencoded".to_owned(),
    ));
    cart.body = format!("nonce={NONCE}&item=teapot").into_bytes();
    cart.content_type = "application/json";
    cart.reply = format!("{{\"cart\":\"{CART}\",\"items\":1}}").into_bytes();
    let mut beacon = stored("POST", "/beacon");
    beacon.headers.push(("sec-fetch-dest", "report".to_owned()));
    beacon.body = b"{}".to_vec();
    let mut confirm = stored("POST", "/confirm");
    confirm
        .headers
        .push(("content-type", "application/json".to_owned()));
    confirm.body = format!("{{\"cart\":\"{CART}\",\"qty\":2}}").into_bytes();
    confirm.content_type = "application/json";
    confirm.reply = b"{\"order\":2001}".to_vec();
    vec![page, font, cart, beacon, confirm]
}

#[test]
fn create_from_stored_flows_prints_steps_rules_and_what_was_left_out() {
    let (_tmp, root) = offline(&stored_checkout());
    let out = run_offline(
        &root,
        &["macros", "create", "checkout", "--from", "5,1,2,3,4,3"],
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = redact(&root, &stdout(&out));
    assert!(!text.contains(NONCE) && !text.contains(CART), "{text}");
    insta::assert_snapshot!("create-text", text);
    let first = fs::read_to_string(root.join(".teapot/macros/checkout.toml")).expect("file");
    insta::assert_snapshot!("create-file", first);

    // A dry run of the same: nothing written, the same steps; the JSON.
    let out = run_offline(
        &root,
        &[
            "macros",
            "create",
            "again",
            "--from",
            "1,2,3,4,5",
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let v: Value = serde_json::from_str(stdout(&out).trim()).expect("json");
    assert_eq!(v["recorded"]["written"], false);
    assert!(!root.join(".teapot/macros/again.toml").exists());
    let steady: Value =
        serde_json::from_str(&redact(&root, &v.to_string())).expect("redacted json");
    insta::assert_json_snapshot!("create-dry-run-json", steady);
}

#[test]
fn create_from_legacy_null_protocol_preserves_the_effective_http10_request_line() {
    let mut request = stored("GET", "/legacy");
    request.version = HttpVersion::Http10;
    let (_tmp, root) = offline(&[request]);

    let out = run_offline(&root, &["macros", "create", "legacy", "--from", "1"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = fs::read_to_string(root.join(".teapot/macros/legacy.toml")).expect("macro file");
    let mac = teapot_store::macros::parse(
        "legacy",
        Path::new("legacy.toml"),
        &text,
        &Redactor::standard(),
    )
    .expect("macro parses");
    assert_eq!(
        mac.mac.steps[0].request.http_version,
        Some(FlowHttpVersion::Http1_0)
    );
}

#[test]
fn create_without_a_session_for_a_cookie_is_refused_and_names_the_place() {
    let mut flows = stored_checkout();
    flows[2].headers.push(("cookie", format!("sid={MARK_SID}")));
    flows[2]
        .headers
        .push(("authorization", format!("Bearer {MARK_BEARER}")));
    let (_tmp, root) = offline(&flows);
    let out = run_offline(&root, &["macros", "create", "checkout", "--from", "1,3,5"]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    let text = redact(&root, &stderr(&out));
    for mark in MARKS {
        assert!(!text.contains(mark), "{text}");
    }
    insta::assert_snapshot!("create-needs-session-text", text);
    assert!(!root.join(".teapot/macros/checkout.toml").exists());
    // Unknown session: exit 1 with the fix that makes it.
    let out = run_offline(
        &root,
        &[
            "macros",
            "create",
            "checkout",
            "--from",
            "1,3,5",
            "--session",
            "bob",
            "--json",
        ],
    );
    assert_eq!(code(&out), 1);
    let err: Value = serde_json::from_str(stderr(&out).trim()).expect("json");
    assert_eq!(err["error"]["reason"], "no-such-session");
    assert!(
        err["error"]["fix"]
            .as_str()
            .is_some_and(|f| f.starts_with("teapot sessions create bob")),
        "{err:#}"
    );
}

#[test]
fn bad_names_bad_ids_and_bounds_are_usage_errors() {
    let (_tmp, root) = offline(&stored_checkout());
    for (args, reason) in [
        (
            vec!["macros", "create", "../x", "--from", "1"],
            "bad-macro-name",
        ),
        (vec!["macros", "create", "x", "--from", "a,b"], "bad-from"),
        (vec!["macros", "create", "x", "--from", ","], "bad-from"),
        (vec!["macros", "create", "x", "--from", "2"], "no-steps"),
    ] {
        let mut all = args.clone();
        all.push("--json");
        let out = run_offline(&root, &all);
        assert_eq!(code(&out), 1, "{args:?}: {}", stdout(&out));
        let err: Value = serde_json::from_str(stderr(&out).trim()).expect("json");
        assert_eq!(err["error"]["reason"], reason, "{args:?}: {err:#}");
    }
    let many: Vec<String> = (1..=300).map(|i| i.to_string()).collect();
    let out = run_offline(&root, &["macros", "create", "x", "--from", &many.join(",")]);
    assert_eq!(code(&out), 1);
    // `macros record` and `stop` need an engine.
    let out = run_offline(&root, &["macros", "record", "x"]);
    assert_ne!(code(&out), 0);
}

#[test]
fn create_from_selectors_makes_the_macro_of_the_flows_they_name() {
    // Flows 1..5 of the stored checkout: page, font, cart, beacon, confirm.
    let (_tmp, root) = offline(&stored_checkout());
    let made = |name: &str, from: &str| -> Value {
        let out = run_offline(
            &root,
            &[
                "macros",
                "create",
                name,
                "--from",
                from,
                "--dry-run",
                "--json",
            ],
        );
        assert_eq!(code(&out), 0, "{from}: {}", stderr(&out));
        serde_json::from_str(stdout(&out).trim()).expect("json")
    };
    let refused = |from: &str| -> String {
        let out = run_offline(
            &root,
            &["macros", "create", "far", "--from", from, "--json"],
        );
        assert_eq!(code(&out), 1, "{from}: {}", stdout(&out));
        let err: Value = serde_json::from_str(stderr(&out).trim()).expect("json");
        err["error"]["reason"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    };
    // `@last` is flow 5, the confirm. Alone it carries a cart value that only
    // flow 3 gives, so it is refused for want of a session, as its ID is.
    assert_eq!(refused("@last"), "credentials-need-session");
    assert_eq!(refused("@last"), refused("5"));
    // `@-n` counts back from the newest: `@-5` is flow 1, `@-2` flow 4. The
    // cart and confirm need the page's nonce, so all five flows make the macro.
    let back = made("back", "@-5,@-4,@-3,@-2,@last");
    let steps = &back["recorded"]["steps"];
    assert!(
        steps
            .as_array()
            .and_then(|s| s.last())
            .and_then(|s| s["url"].as_str())
            .is_some_and(|u| u.ends_with("/confirm")),
        "{back:#}"
    );
    assert_eq!(steps, &made("ids", "1,2,3,4,5")["recorded"]["steps"]);
    assert_eq!(
        steps,
        &made("mixed", "5,@-4,1,@-2,3")["recorded"]["steps"],
        "IDs and selectors mix, and the steps are in flow order"
    );
    // `@-5` is the oldest flow, the page.
    assert_eq!(
        made("oldest", "@-5")["recorded"]["steps"],
        made("one", "1")["recorded"]["steps"]
    );
    // A selector past the oldest flow names no flow.
    assert_eq!(refused("@-9"), "no-such-flow");
    assert!(!root.join(".teapot/macros/far.toml").exists());
}

#[test]
fn a_ten_megabyte_request_body_is_refused_with_its_flow_and_nothing_is_written() {
    let mut big = stored("POST", "/upload");
    big.headers
        .push(("content-type", "application/octet-stream".to_owned()));
    big.body = vec![b'a'; 10 * 1024 * 1024];
    let mut binary = stored("POST", "/blob");
    binary
        .headers
        .push(("content-type", "application/octet-stream".to_owned()));
    binary.body = vec![0xff, 0x02, 0xfe, 0x01, 0x80];
    let (_tmp, root) = offline(&[big, binary]);
    let out = run_offline(&root, &["macros", "create", "up", "--from", "1", "--json"]);
    assert_eq!(code(&out), 1);
    let err: Value = serde_json::from_str(stderr(&out).trim()).expect("json");
    assert_eq!(err["error"]["reason"], "body-too-large", "{err:#}");
    assert!(
        err["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("flow 1")),
        "{err:#}"
    );
    assert!(!root.join(".teapot/macros/up.toml").exists());
    // A binary body is no JSON, form or multipart: it cannot be proven free of
    // a credential, so no macro holds it (before bn-26rd round 8 it was
    // written as base64).
    let out = run_offline(&root, &["macros", "create", "blob", "--from", "2"]);
    assert_eq!(code(&out), 4, "{}", stderr(&out));
    assert!(stderr(&out).contains("literal-secret"), "{}", stderr(&out));
    assert!(!root.join(".teapot/macros/blob.toml").exists());
}

#[test]
fn hostile_bytes_in_a_flow_are_escaped_in_text_and_intact_in_json() {
    // A control byte in a captured URL: no macro can hold it, and the
    // refusal says so without printing it, in text and in JSON.
    let raw = stored("GET", "/a\u{1b}[31mred");
    // Percent-encoded, it is text a macro holds, and it is printed as is.
    let encoded = stored("GET", "/a%1b[31mred");
    let (_tmp, root) = offline(&[raw, encoded]);
    let out = run_offline(&root, &["macros", "create", "hostile", "--from", "1"]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    let text = format!("{}{}", stdout(&out), stderr(&out));
    assert!(!text.contains('\u{1b}'), "{text:?}");
    assert!(text.contains("macro-invalid"), "{text}");
    let out = run_offline(
        &root,
        &["macros", "create", "hostile", "--from", "1", "--json"],
    );
    assert_eq!(code(&out), 1);
    assert!(!stderr(&out).contains('\u{1b}'), "{:?}", stderr(&out));
    let out = run_offline(
        &root,
        &["macros", "create", "hostile", "--from", "2", "--json"],
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let v: Value = serde_json::from_str(stdout(&out).trim()).expect("json");
    assert_eq!(
        v["recorded"]["steps"][0]["url"],
        "https://shop.example.test/a%1b[31mred"
    );
}
