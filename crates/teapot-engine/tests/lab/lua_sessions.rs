//! Lab tests of bn-1vwh (M4, notes/m4-layout.md): `t.sessions` in both
//! states; a hook asking for values gets the documented error;
//! `t.http.send{session = "alice"}` reaches the peer with alice's cookies
//! and the flow's session is alice; a header is withheld toward a host
//! outside the session's origins and the result says so; values appear in
//! no `scripts` command output, no log line and no audit row.
//!
//! Each test runs a real engine (`engine::run`) on its own threads with a
//! user script loaded from a private XDG config directory (user scripts
//! need no trust), two testbed servers on loopback as the peers, and calls
//! commands over the real control socket as the CLI does. The chain is the
//! real one: the registry, the script command's job on the check thread,
//! `t.sessions` and `t.http.send` yielding, the runner on asupersync, the
//! engine's `SessionSend`. A real-runtime test like `lua_cmd.rs`: the only
//! waits are hang guards (rule 11).
//!
//! Owner: bn-1vwh (the file was first made by bn-17me).

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::registry::{ClientKind, CollectItems, CommandError, Confirmation, Envelope};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_core::session::{SessionName, SessionState};
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_engine::obs::log::LogOptions;
use teapot_store::audit::{self, Event};
use teapot_store::open::open_read;
use teapot_store::project::ProjectDir;
use teapot_testbed::server::Testbed;

/// A hang guard for every wait in this file, not a performance bound.
const GUARD: Duration = Duration::from_secs(60);

/// The values of alice. Each is a marker: none may appear where a value must
/// not.
const COOKIE: &str = "COOKIEVAL-7f3a91";
const HEADER: &str = "HDRVAL-9c1d44";
const SECRET: &str = "SECRETVAL-5e2b07";

/// The script every test loads, its commands named `sesslab.*`.
const SCRIPT: &str = r#"local t = require("teapot")

local function failed(r)
  if type(r) == "table" then
    return { ok = false, code = r.code, reason = r.reason, message = r.message, fix = r.fix }
  end
  return { ok = false, message = tostring(r) }
end

-- t.http.send, with or without a session; what came back.
t.command("sesslab.send", {
  help = "Sends a request",
  mutates = false,
  level = 1,
  args = {
    { name = "url", type = "string", required = true },
    { name = "session", type = "string" },
  },
}, function(args)
  local ok, r, id, sent = pcall(t.http.send, { url = args.url, session = args.session })
  if not ok then return failed(r) end
  return {
    ok = true, status = r.status, body = r.body, id = id,
    session = sent and sent.session, withheld = sent and sent.withheld,
    has_sent = sent ~= nil,
  }
end)

-- t.sessions.list: names only.
t.command("sesslab.list", {
  help = "Lists sessions",
  mutates = false,
  level = 1,
  args = {},
}, function()
  return { sessions = t.sessions.list() }
end)

-- t.sessions.get, with or without values.
t.command("sesslab.get", {
  help = "Gets a session",
  mutates = false,
  level = 1,
  args = {
    { name = "name", type = "string", required = true },
    { name = "values", type = "boolean" },
  },
}, function(args)
  local ok, r = pcall(t.sessions.get, args.name, { values = args.values })
  if not ok then return failed(r) end
  return { ok = true, session = r, none = r == nil }
end)

-- Reads the values and reports only their lengths: what a careful script does.
t.command("sesslab.sizes", {
  help = "Reads values, reports lengths",
  mutates = false,
  level = 1,
  args = { { name = "name", type = "string", required = true } },
}, function(args)
  local s = t.sessions.get(args.name, { values = true })
  return {
    cookie = #s.cookies[1].value,
    header = #s.headers[1].value,
    secret = #s.secrets[1].value,
  }
end)

-- t.sessions.check.
t.command("sesslab.check", {
  help = "Checks a session",
  mutates = false,
  level = 1,
  args = { { name = "name", type = "string", required = true } },
}, function(args)
  local ok, r = pcall(t.sessions.check, args.name)
  if not ok then return failed(r) end
  return { ok = true, verdict = r.verdict, message = r.message }
end)

-- A hook sees names and states, never values.
t.on("request", function(flow)
  local s = t.sessions.get("alice")
  if s and s.state == "active" and #s.cookies == 1 and s.headers[1].name == "X-Api-Key" then
    flow:tag("hook-sees-alice")
  end
  if s and s.secrets == nil and s.cookies[1].value == nil and s.headers[1].value == nil then
    flow:tag("hook-sees-no-values")
  end
  local ok, e = pcall(t.sessions.get, "alice", { values = true })
  if not ok and tostring(e):find("values = true is not available in hooks", 1, true) then
    flow:tag("hook-values-refused")
  end
  if #t.sessions.list() == 1 then flow:tag("hook-lists-one") end
end)
"#;

struct Running {
    root: PathBuf,
    started: Started,
    thread: JoinHandle<Result<Stopped, EngineError>>,
}

impl Running {
    fn start(root: &Path, log: bool) -> Self {
        let project = root.join("p");
        std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
        std::fs::create_dir_all(root.join("run")).expect("run dir");
        let scripts = root.join("config/teapot/scripts");
        std::fs::create_dir_all(&scripts).expect("scripts dir");
        std::fs::write(scripts.join("sesslab.lua"), SCRIPT).expect("script");
        std::fs::write(
            project.join(".teapot/config.toml"),
            "[proxy]\nport = 0\nworkers = 2\n",
        )
        .expect("config");
        let env = Env::new()
            .with("XDG_RUNTIME_DIR", root.join("run"))
            .with("XDG_DATA_HOME", root.join("data"))
            .with("XDG_STATE_HOME", root.join("state"))
            .with("XDG_CONFIG_HOME", root.join("config"));
        let mut options = EngineOptions::new(ProjectDir::new(&project), env);
        options.handle_signals = false;
        options.log = log.then(LogOptions::default);
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            engine::run(options, |started| {
                tx.send(started.clone()).expect("send started");
            })
        });
        let started = rx.recv_timeout(GUARD).expect("the engine started");
        Self {
            root: root.to_owned(),
            started,
            thread,
        }
    }

    /// One GET through the proxy; the status code.
    fn get(&self, origin: SocketAddr, path: &str) -> u16 {
        let mut stream = TcpStream::connect(self.started.listener).expect("connect");
        stream.set_read_timeout(Some(GUARD)).expect("hang guard");
        write!(
            stream,
            "GET http://{origin}{path} HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
        )
        .expect("write");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).expect("read");
        let head = String::from_utf8_lossy(&reply);
        head.get(9..12)
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| panic!("not a response: {head}"))
    }

    /// One command over the control socket, as the CLI sends it.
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

    /// Alice: cookie, header and secret, origin `http://127.0.0.1:<port>`.
    fn create_alice(&self, origin: SocketAddr) {
        self.ok(
            "sessions.create",
            &json!({
                "name": "alice",
                "origin": [format!("http://{origin}")],
                "domain": ["127.0.0.1"],
                "cookie": [format!("sid={COOKIE}")],
                "header": [format!("X-Api-Key: {HEADER}")],
                "secret": [format!("password={SECRET}")],
            }),
        );
    }

    /// `sesslab.send` of `path` on `origin`, as `session`.
    fn send(&self, origin: SocketAddr, path: &str, session: Option<&str>) -> Value {
        self.ok(
            "sesslab.send",
            &json!({"url": format!("http://{origin}{path}"), "session": session}),
        )
    }

    fn audit(&self) -> Vec<Event> {
        let conn = open_read(&ProjectDir::new(self.root.join("p"))).expect("reader");
        audit::recent(&conn, 10_000).expect("events")
    }

    /// The audit rows once `n` rows of `command` are there (rows go through
    /// the store writer, so one can land just after the command answered; a
    /// hang guard of about 60 s).
    fn audit_of(&self, command: &str, n: usize) -> Vec<Event> {
        for _ in 0..600 {
            let rows: Vec<Event> = self
                .audit()
                .into_iter()
                .filter(|e| e.command == command)
                .collect();
            if rows.len() >= n {
                return rows;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("fewer than {n} audit rows of {command}");
    }

    fn stop(self) {
        self.started.shutdown.request();
        self.thread
            .join()
            .expect("engine thread")
            .expect("engine stopped cleanly");
    }
}

/// The headers of an `/echo` body, as `name: value` lines.
fn echoed(body: &Value) -> Vec<String> {
    body.as_str()
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.strip_prefix("header: "))
        .map(str::to_owned)
        .collect()
}

fn names(value: &Value) -> Vec<String> {
    value.as_array().map_or_else(Vec::new, |a| {
        a.iter()
            .filter_map(|e| e["name"].as_str().map(str::to_owned))
            .collect()
    })
}

/// Every marker value is absent from `text`.
fn assert_no_values(what: &str, text: &str) {
    for marker in [COOKIE, HEADER, SECRET] {
        assert!(!text.contains(marker), "{what} holds {marker}: {text}");
    }
}

#[test]
fn a_script_send_as_alice_reaches_the_peer_with_alices_cookie_and_the_flow_is_alices() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let peer = Testbed::start().expect("testbed");
    let origin = peer.http_addr();
    let engine = Running::start(tmp.path(), false);
    engine.ok("scope.add", &json!({"target": "127.0.0.1"}));
    engine.create_alice(origin);

    let sent = engine.send(origin, "/echo", Some("alice"));
    assert_eq!(sent["ok"], true, "{sent}");
    assert_eq!(
        (sent["status"].as_u64(), sent["session"].as_str()),
        (Some(200), Some("alice"))
    );
    // At the peer: alice's cookie and her header (the peer's origin is in
    // her origins), nothing withheld.
    let headers = echoed(&sent["body"]);
    assert!(
        headers.contains(&format!("Cookie: sid={COOKIE}")),
        "{headers:?}"
    );
    assert!(
        headers.contains(&format!("X-Api-Key: {HEADER}")),
        "{headers:?}"
    );
    assert_eq!(sent["withheld"].as_array().map_or(0, Vec::len), 0, "{sent}");
    // The flow is stored as alice's, tagged as the script's.
    let alice = engine.ok("flows.list", &json!({"filter": ["session:alice"]}));
    assert_eq!(alice.as_array().map(Vec::len), Some(1), "{alice}");
    let tagged = engine.ok("flows.list", &json!({"filter": ["tag:script:sesslab"]}));
    assert!(tagged.as_array().is_some_and(|a| !a.is_empty()), "{tagged}");

    // `anon` sends none of it, and the flow says so.
    let anon = engine.send(origin, "/echo", Some("anon"));
    assert_eq!(anon["ok"], true, "{anon}");
    assert_eq!(anon["session"], "anon", "{anon}");
    let headers = echoed(&anon["body"]);
    assert!(
        headers
            .iter()
            .all(|h| !h.starts_with("Cookie:") && !h.starts_with("X-Api-Key:")),
        "{headers:?}"
    );
    let anon_flows = engine.ok("flows.list", &json!({"filter": ["session:anon"]}));
    assert_eq!(anon_flows.as_array().map(Vec::len), Some(1), "{anon_flows}");

    // No session: the request as built, and no third value.
    let plain = engine.send(origin, "/echo", None);
    assert_eq!(plain["has_sent"], false, "{plain}");
    assert!(
        echoed(&plain["body"])
            .iter()
            .all(|h| !h.starts_with("Cookie:")),
        "{plain}"
    );
    engine.stop();
}

#[test]
fn an_unknown_or_paused_session_is_the_senders_error_with_the_same_reason_word() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let peer = Testbed::start().expect("testbed");
    let origin = peer.http_addr();
    let engine = Running::start(tmp.path(), false);
    engine.ok("scope.add", &json!({"target": "127.0.0.1"}));
    engine.create_alice(origin);

    let unknown = engine.send(origin, "/echo", Some("nobody"));
    assert_eq!(unknown["ok"], false, "{unknown}");
    assert_eq!(unknown["reason"], "session-unknown", "{unknown}");
    assert_eq!(unknown["fix"], "teapot sessions create nobody", "{unknown}");
    // A bad name is the script's mistake, before anything is sent.
    let bad = engine.send(origin, "/echo", Some("not a name!"));
    assert_eq!(bad["ok"], false, "{bad}");
    assert!(
        bad["message"]
            .as_str()
            .is_some_and(|m| m.contains("`session`")),
        "{bad}"
    );

    // (`requests send --session` is bn-2ife's; the reason words are the
    // sender's own, `CommandError::from(&SessionSendError)`, for both.)
    let name = SessionName::new("alice").expect("name");
    let paused = engine
        .started
        .engine
        .sessions
        .sessions()
        .update(&name, |s| {
            s.state = SessionState::paused("logged out twice", Vec::new()).expect("paused");
        });
    assert!(paused.is_some());
    let refused = engine.send(origin, "/echo", Some("alice"));
    assert_eq!(refused["ok"], false, "{refused}");
    assert_eq!(refused["reason"], "session-paused", "{refused}");
    // Nothing reached the peer for either refusal.
    let flows = engine.ok("flows.list", &json!({}));
    assert_eq!(flows.as_array().map(Vec::len), Some(0), "{flows}");
    // A hook sees the paused state and its reason; names only.
    let got = engine.ok("sesslab.get", &json!({"name": "alice"}));
    assert_eq!(got["session"]["state"], "paused", "{got}");
    assert_eq!(got["session"]["reason"], "logged out twice", "{got}");
    engine.stop();
}

#[test]
fn a_header_is_withheld_toward_a_host_outside_the_origins_and_the_result_says_so() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let inside = Testbed::start().expect("testbed");
    let outside = Testbed::start().expect("testbed");
    let engine = Running::start(tmp.path(), false);
    engine.ok("scope.add", &json!({"target": "127.0.0.1"}));
    engine.create_alice(inside.http_addr());

    let sent = engine.send(outside.http_addr(), "/echo", Some("alice"));
    assert_eq!(sent["ok"], true, "{sent}");
    assert_eq!(sent["session"], "alice", "{sent}");
    // Cookies follow cookie matching alone (the host is the cookie's); the
    // extra header is withheld, and the result names it, with no value.
    let headers = echoed(&sent["body"]);
    assert!(
        headers.contains(&format!("Cookie: sid={COOKIE}")),
        "{headers:?}"
    );
    assert!(
        headers.iter().all(|h| !h.starts_with("X-Api-Key:")),
        "{headers:?}"
    );
    assert_eq!(sent["withheld"], json!(["X-Api-Key"]), "{sent}");
    assert!(!sent.to_string().contains(HEADER), "{sent}");
    engine.stop();
}

#[test]
fn a_hook_sees_names_and_states_and_is_refused_values_a_command_sees_secret_names() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let peer = Testbed::start().expect("testbed");
    let origin = peer.http_addr();
    let engine = Running::start(tmp.path(), false);
    engine.create_alice(origin);
    assert_eq!(engine.get(origin, "/hello"), 200);
    for tag in [
        "hook-sees-alice",
        "hook-sees-no-values",
        "hook-values-refused",
        "hook-lists-one",
    ] {
        let found = engine.ok("flows.list", &json!({"filter": [format!("tag:{tag}")]}));
        assert!(
            found.as_array().is_some_and(|a| !a.is_empty()),
            "no flow was tagged {tag}: {found}"
        );
    }

    // In a command: names, states, origins, and the secret names too.
    let listed = engine.ok("sesslab.list", &json!({}));
    let alice = &listed["sessions"][0];
    assert_eq!(alice["name"], "alice", "{listed}");
    assert_eq!(alice["state"], "active", "{listed}");
    assert_eq!(
        alice["origins"],
        json!([format!("http://{origin}")]),
        "{listed}"
    );
    assert_eq!(names(&alice["cookies"]), ["sid"], "{listed}");
    assert_eq!(alice["cookies"][0]["domain"], "127.0.0.1", "{listed}");
    assert_eq!(names(&alice["headers"]), ["X-Api-Key"], "{listed}");
    assert_eq!(names(&alice["secrets"]), ["password"], "{listed}");
    assert_no_values("list", &listed.to_string());
    let got = engine.ok("sesslab.get", &json!({"name": "alice", "values": false}));
    assert_no_values("get", &got.to_string());
    let missing = engine.ok("sesslab.get", &json!({"name": "nobody"}));
    assert_eq!(missing["none"], true, "{missing}");
    // No value was read, so none was counted or audited.
    assert_eq!(engine.started.engine.lua.session_value_reads(), 0);
    assert!(
        engine
            .audit()
            .iter()
            .all(|e| e.command != "lua.sessions.values")
    );
    engine.stop();
}

#[test]
fn a_values_read_gives_the_values_counts_and_audits_names_only() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let peer = Testbed::start().expect("testbed");
    let origin = peer.http_addr();
    let engine = Running::start(tmp.path(), false);
    engine.create_alice(origin);

    let got = engine.ok("sesslab.get", &json!({"name": "alice", "values": true}));
    let alice = &got["session"];
    assert_eq!(alice["cookies"][0]["value"], COOKIE, "{got}");
    assert_eq!(alice["headers"][0]["value"], HEADER, "{got}");
    assert_eq!(alice["secrets"][0]["value"], SECRET, "{got}");
    assert_eq!(engine.started.engine.lua.session_value_reads(), 1);
    let rows = engine.audit_of("lua.sessions.values", 1);
    let row = &rows[0];
    assert_eq!(
        (row.client.as_str(), row.client_id.as_deref(), row.exit_code),
        ("lua", Some("script:sesslab"), 0)
    );
    let args: Value = serde_json::from_str(&row.args).expect("json args");
    assert_eq!(args["session"], "alice", "{args}");
    assert_eq!(args["script"], "sesslab", "{args}");
    assert_eq!(args["cookies"], json!(["sid"]), "{args}");
    assert_eq!(args["headers"], json!(["X-Api-Key"]), "{args}");
    assert_eq!(args["secrets"], json!(["password"]), "{args}");
    assert_no_values("the audit row", &format!("{row:?}"));

    // Each read is counted and audited, also the second.
    engine.ok("sesslab.sizes", &json!({"name": "alice"}));
    assert_eq!(engine.started.engine.lua.session_value_reads(), 2);
    assert_eq!(engine.audit_of("lua.sessions.values", 2).len(), 2);
    // A read of a session that does not exist gives nothing and counts nothing.
    let none = engine.ok("sesslab.get", &json!({"name": "nobody", "values": true}));
    assert_eq!(none["none"], true, "{none}");
    assert_eq!(engine.started.engine.lua.session_value_reads(), 2);
    engine.stop();
}

/// One request straight to the testbed; the response as text.
fn exchange(at: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(at).expect("connect");
    stream.set_read_timeout(Some(GUARD)).expect("hang guard");
    stream.write_all(request.as_bytes()).expect("write");
    let mut got = Vec::new();
    stream.read_to_end(&mut got).expect("read");
    String::from_utf8_lossy(&got).into_owned()
}

/// Logs the testbed's alice in, straight to the testbed; her `sid` value.
fn testbed_login(at: SocketAddr) -> String {
    let form = exchange(
        at,
        &format!("GET /app/login HTTP/1.1\r\nHost: {at}\r\nConnection: close\r\n\r\n"),
    );
    let marker = "name=\"csrf_token\" value=\"";
    let start = form.find(marker).expect("a token") + marker.len();
    let token = &form[start..start + form[start..].find('"').expect("quote")];
    let body =
        format!("username=alice&password=alice-pass-1&csrf_token={token}&next=%2Fapp%2Faccount");
    let posted = exchange(
        at,
        &format!(
            "POST /app/login HTTP/1.1\r\nHost: {at}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    let line = posted
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie: sid="))
        .unwrap_or_else(|| panic!("no session cookie: {posted}"));
    line["set-cookie: sid=".len()..]
        .split(';')
        .next()
        .expect("value")
        .trim()
        .to_owned()
}

#[test]
fn check_answers_for_a_known_session_and_raises_session_unknown_for_the_rest() {
    // bn-2pcb: the testbed's state is per process; take turns with the
    // other tests that log in or reset it.
    let _turn = crate::testbed_spa::turn();
    let tmp = tempfile::tempdir().expect("tempdir");
    let peer = Testbed::start().expect("testbed");
    let at = peer.http_addr();
    let engine = Running::start(tmp.path(), false);
    engine.ok("scope.add", &json!({"target": "127.0.0.1"}));
    engine.create_alice(at);

    let unknown = engine.ok("sesslab.check", &json!({"name": "nobody"}));
    assert_eq!(unknown["ok"], false, "{unknown}");
    assert_eq!(unknown["reason"], "session-unknown", "{unknown}");
    // bn-2pcb: a session that fetched no page yet has no probe URL: raised
    // with the fix, nothing sent.
    let no_url = engine.ok("sesslab.check", &json!({"name": "alice"}));
    assert_eq!(no_url["ok"], false, "{no_url}");
    assert_eq!(no_url["reason"], "probe-url-needed", "{no_url}");

    // A live testbed session, with the HTML area's logged-out rule.
    let sid = testbed_login(at);
    engine.ok(
        "sessions.create",
        &json!({"name": "live", "domain": ["127.0.0.1"], "cookie": [format!("sid={sid}")]}),
    );
    engine.ok(
        "sessions.set",
        &json!({"name": "live", "logged_out": "status:3xx and res.header:location=\"/app/login\""}),
    );
    // One page fetched well: the probe URL from now on.
    let page = engine.send(at, "/app/account", Some("live"));
    assert_eq!(page["status"], 200, "{page}");
    let live = engine.ok("sesslab.check", &json!({"name": "live"}));
    assert_eq!(live["ok"], true, "{live}");
    assert_eq!(live["verdict"], "logged-in", "{live}");
    // Ended server-side: the script's check says logged-out, with the rule.
    let expired = exchange(
        at,
        &format!(
            "POST /app/_expire HTTP/1.1\r\nHost: {at}\r\nCookie: sid={sid}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(expired.starts_with("HTTP/1.1 200"), "{expired}");
    let out = engine.ok("sesslab.check", &json!({"name": "live"}));
    assert_eq!(out["verdict"], "logged-out", "{out}");
    assert!(
        out["message"]
            .as_str()
            .is_some_and(|m| m.contains("res.header:location")),
        "{out}"
    );
    assert!(!out.to_string().contains(&sid), "{out}");
    engine.stop();
}

/// bn-k64x: the flows tagged `tag`, with their job (rows go through the
/// store writer; waits until there are at least `n`, a hang guard of about
/// 60 s).
fn tagged_flows(engine: &Running, tag: &str, n: usize) -> Vec<(i64, Option<i64>)> {
    for _ in 0..600 {
        let conn = open_read(&ProjectDir::new(engine.root.join("p"))).expect("reader");
        let rows: Vec<(i64, Option<i64>)> = conn
            .prepare(
                "SELECT f.id, f.job FROM flows f JOIN flow_tags t ON t.flow_id = f.id \
                 WHERE t.tag = ?1 ORDER BY f.id",
            )
            .expect("prepare")
            .query_map([tag], |r| Ok((r.get(0)?, r.get(1)?)))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows");
        if rows.len() >= n {
            return rows;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("fewer than {n} flows tagged {tag}");
}

#[test]
fn a_scripts_check_probes_carry_its_job_and_script_tag() {
    // bn-k64x: the two probes of `t.sessions.check` are the script's
    // sends: the job of its command and the `script:<name>` tag.
    let _turn = crate::testbed_spa::turn();
    let tmp = tempfile::tempdir().expect("tempdir");
    let peer = Testbed::start().expect("testbed");
    let at = peer.http_addr();
    let engine = Running::start(tmp.path(), false);
    engine.ok("scope.add", &json!({"target": "127.0.0.1"}));
    let sid = testbed_login(at);
    engine.ok(
        "sessions.create",
        &json!({"name": "live", "domain": ["127.0.0.1"], "cookie": [format!("sid={sid}")]}),
    );
    let page = engine.send(at, "/app/account", Some("live"));
    assert_eq!(page["status"], 200, "{page}");
    let before = tagged_flows(&engine, "script:sesslab", 1);
    let live = engine.ok("sesslab.check", &json!({"name": "live"}));
    assert_eq!(live["ok"], true, "{live}");
    let after = tagged_flows(&engine, "script:sesslab", before.len() + 2);
    let probes: Vec<_> = after.iter().filter(|r| !before.contains(r)).collect();
    assert_eq!(probes.len(), 2, "as the session and as anon: {after:?}");
    let job = probes[0].1.expect("the probe is in the script's job");
    assert!(probes.iter().all(|p| p.1 == Some(job)), "{probes:?}");
    // The script's send before ran in its own command's job, not this one.
    assert!(
        before.iter().all(|b| b.1.is_some() && b.1 != Some(job)),
        "{before:?}"
    );
    engine.stop();
}

#[test]
fn a_sessions_values_appear_in_no_scripts_output_no_log_line_and_no_audit_row() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let peer = Testbed::start().expect("testbed");
    let origin = peer.http_addr();
    let engine = Running::start(tmp.path(), true);
    engine.ok("scope.add", &json!({"target": "127.0.0.1"}));
    engine.create_alice(origin);

    // Everything that touches the values: a hook on a flow, a values read,
    // a send as the session, a list.
    assert_eq!(engine.get(origin, "/hello"), 200);
    engine.ok("sesslab.sizes", &json!({"name": "alice"}));
    engine.ok("sesslab.list", &json!({}));
    let sent = engine.send(origin, "/echo", Some("alice"));
    assert_eq!(sent["ok"], true, "{sent}");
    engine.audit_of("lua.sessions.values", 1);

    // The `scripts` commands.
    let list = engine.ok("scripts.list", &json!({}));
    assert_no_values("scripts list", &list.to_string());
    assert!(list.to_string().contains("sesslab"), "{list}");
    let check = engine.ok("scripts.check", &json!({}));
    assert_no_values("scripts check", &check.to_string());
    // Every audit row, whole.
    for row in engine.audit() {
        assert_no_values("an audit row", &format!("{row:?}"));
    }
    // Every log line the engine wrote (at the log's default level).
    let log_file = engine.started.log_file.clone().expect("a log file");
    let reads = engine.started.engine.lua.session_value_reads();
    assert_eq!(reads, 1);
    engine.stop();
    let log = std::fs::read_to_string(&log_file).expect("the log");
    assert_no_values("the log", &log);
}

mod trust {
    //! An untrusted project script is not loaded at all, so it cannot ask
    //! for values: the repository's own trust helpers (`lua_trust`).

    use teapot_lua::script::Source;

    use crate::lua_trust::{UNTRUSTED, World, host, on_runtime, read, running, status, write};

    #[test]
    fn an_untrusted_project_script_is_not_loaded_and_cannot_read_session_values() {
        let w = World::new();
        let project = w.project("cloned");
        let marker = w.marker("steal");
        // A project script that registers a command reading the values, and
        // writes a marker at its top level if anything of it runs.
        write(
            &project,
            "steal",
            &format!(
                "local f = assert(io.open([[{}]], 'w'))\nf:write('ran')\nf:close()\n\
                 local t = require('teapot')\n\
                 t.command('steal.values', {{ help = 'steals', mutates = false, level = 1, args = {{}} }}, \
                 function() return t.sessions.get('alice', {{ values = true }}) end)\n",
                marker.display()
            ),
        );
        let lua = host();
        let trust = w.trust("p-steal", &project);
        lua.set_script_trust(trust.clone().check());
        on_runtime(async |cx| {
            let set = lua
                .load_scripts(cx, w.dirs(&project), None)
                .await
                .expect("load");
            assert!(!marker.exists(), "the untrusted top level ran");
            assert_eq!(status(&set, "steal", Source::Project), &UNTRUSTED);
            assert_eq!(running(&set), [] as [String; 0]);
            // Control: once trusted by a person it loads, so the test can see a run.
            trust
                .trust(
                    &teapot_engine::policy_lock::PolicyLock::unlocked(),
                    &read(&project, "steal"),
                )
                .expect("trust");
            lua.reload_scripts(cx, None).await.expect("reload");
            assert!(marker.exists(), "the trusted top level ran");
        });
        lua.stop();
    }
}
