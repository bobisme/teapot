//! bn-1r35 (M6.5, notes/m6-5-layout.md, plan 9.11): `api import URL` and
//! `api import --graphql URL` through a real engine, over the control
//! socket, against inline fixture listeners on loopback.
//!
//! Each listener is a plain TCP (or TLS) server of this file that counts
//! every request it reads, so "sent nothing" means the listener read no
//! request, whatever teapot reports. The pass lists only `127.0.0.1`, and
//! every flow the engine stores is checked to have gone there.
//!
//! The scope covers the document listener (`DOC`) and the TLS listener; the
//! second listener (`OTHER`) is in the pass but not in scope: a hop there is
//! a scope refusal.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use hallpass::StateDir;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{Value, json};
use teapot_api::registry::{ClientKind, CollectItems, CommandError, Confirmation};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_engine::clock::SystemClock;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_lab::pki::{LabPki, Variant};
use teapot_store::project::ProjectDir;
use teapot_test_support::sock::bounded_within;

/// A hang guard for every wait here, not a performance bound.
const GUARD: Duration = Duration::from_secs(60);

/// The reader's size limit (`Limits::DEFAULT.max_bytes`).
const MAX_BYTES: usize = 16 << 20;

// ---- Fixture listeners -------------------------------------------------------------

/// One request a listener read.
#[derive(Debug, Clone)]
struct Seen {
    method: String,
    path: String,
    head: String,
    body: Vec<u8>,
}

type Route = dyn Fn(&Seen) -> Vec<u8> + Send + Sync;

/// What a route returns for a body that never ends: a chunked `200` the
/// listener writes until the reader goes away.
const ENDLESS: &[u8] = b"<endless>";

/// What a listener read and wrote.
#[derive(Default)]
struct Counters {
    seen: Mutex<Vec<Seen>>,
    /// Body bytes of [`ENDLESS`] answers written, and whether each such
    /// write has ended (the reader closed).
    streamed: Mutex<(u64, u32)>,
}

/// A loopback listener that answers each request with `route` on a fresh
/// connection and counts what it read.
struct Fixture {
    addr: SocketAddr,
    counters: Arc<Counters>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Fixture {
    fn start(route: impl Fn(&Seen) -> Vec<u8> + Send + Sync + 'static) -> Self {
        Self::start_on(None, Arc::new(route))
    }

    fn start_tls(route: impl Fn(&Seen) -> Vec<u8> + Send + Sync + 'static) -> Self {
        let pki = LabPki::new(1735, SystemClock::shared()).expect("lab PKI");
        let mut config = pki
            .server_config("127.0.0.1", Variant::Valid)
            .expect("server TLS");
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Self::start_on(Some(Arc::new(config)), Arc::new(route))
    }

    fn start_on(tls: Option<Arc<ServerConfig>>, route: Arc<Route>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fixture");
        let addr = listener.local_addr().expect("fixture address");
        let counters = Arc::new(Counters::default());
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (seen, stop) = (Arc::clone(&counters), Arc::clone(&stop));
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if stop.load(Ordering::SeqCst) {
                        return;
                    }
                    let Ok(stream) = stream else { continue };
                    let (seen, route, tls) = (Arc::clone(&seen), Arc::clone(&route), tls.clone());
                    std::thread::spawn(move || serve(stream, tls, &*route, &seen));
                }
            })
        };
        Self {
            addr,
            counters,
            stop,
            thread: Some(thread),
        }
    }

    const fn port(&self) -> u16 {
        self.addr.port()
    }

    fn seen(&self) -> Vec<Seen> {
        self.counters
            .seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn count(&self) -> usize {
        self.seen().len()
    }

    /// The body bytes written for `n` endless answers, once all `n` have
    /// ended; a hang guard.
    fn streamed(&self, n: u32) -> u64 {
        let deadline = Instant::now() + GUARD;
        loop {
            let (bytes, ended) = *self
                .counters
                .streamed
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if ended >= n {
                return bytes;
            }
            assert!(Instant::now() < deadline, "an endless answer never ended");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn serve(stream: TcpStream, tls: Option<Arc<ServerConfig>>, route: &Route, seen: &Counters) {
    let stream = bounded_within(stream, GUARD);
    if let Some(config) = tls {
        let conn = ServerConnection::new(config).expect("server connection");
        exchange(&mut StreamOwned::new(conn, stream), route, seen);
    } else {
        let mut stream = stream;
        exchange(&mut stream, route, seen);
        let _ = stream.shutdown(Shutdown::Both);
    }
}

fn exchange(stream: &mut (impl Read + Write), route: &Route, counters: &Counters) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        if stream.read_exact(&mut byte).is_err() || head.len() > 64 * 1024 {
            return;
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let mut line = head.lines().next().unwrap_or_default().split(' ');
    let method = line.next().unwrap_or_default().to_owned();
    let path = line.next().unwrap_or_default().to_owned();
    let length = head
        .lines()
        .find_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    let mut body = vec![0; length];
    if stream.read_exact(&mut body).is_err() {
        return;
    }
    let request = Seen {
        method,
        path,
        head,
        body,
    };
    counters
        .seen
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(request.clone());
    let answer = route(&request);
    if answer == ENDLESS {
        let chunk = vec![b' '; 64 * 1024];
        let mut written = 0_u64;
        if stream
            .write_all(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n")
            .is_ok()
        {
            while stream.write_all(b"10000\r\n").is_ok()
                && stream.write_all(&chunk).is_ok()
                && stream.write_all(b"\r\n").is_ok()
            {
                written += chunk.len() as u64;
            }
        }
        {
            let mut streamed = counters
                .streamed
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            streamed.0 += written;
            streamed.1 += 1;
        }
        return;
    }
    // The reader may stop early (a body over the limit): ignore the error.
    let _ = stream.write_all(&answer);
    let _ = stream.flush();
}

fn reply(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n",
        body.len()
    );
    for (name, value) in headers {
        let _ = write!(out, "{name}: {value}\r\n");
    }
    out.push_str("\r\n");
    let mut out = out.into_bytes();
    out.extend_from_slice(body);
    out
}

fn ok_json(body: &[u8]) -> Vec<u8> {
    reply("200 OK", &[("content-type", "application/json")], body)
}

fn redirect(status: &str, location: &str) -> Vec<u8> {
    reply(status, &[("location", location)], b"")
}

fn not_found() -> Vec<u8> {
    reply("404 Not Found", &[], b"")
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    encoder.write_all(data).expect("gzip");
    encoder.finish().expect("gzip")
}

// ---- Documents ---------------------------------------------------------------------

/// An `OpenAPI` 3 description on `http://127.0.0.1:{port}`; `extra` is one
/// more path item (a new version), and `items_ref` a `$ref` for the item
/// schema.
fn openapi(port: u16, extra: Option<&str>, items_ref: &str) -> Vec<u8> {
    let mut paths = json!({
        "/v1/items": {
            "get": {"parameters": [{"name": "limit", "in": "query", "schema": {"type": "integer"}, "example": 10}]},
            "post": {"requestBody": {"content": {"application/json": {"schema": {"$ref": items_ref}}}}}
        },
        "/v1/items/{id}": {
            "get": {"parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}]}
        }
    });
    if let Some(extra) = extra {
        paths[extra] = json!({"delete": {}});
    }
    serde_json::to_vec(&json!({
        "openapi": "3.0.3",
        "info": {"title": "Items", "version": "1.0"},
        "servers": [{"url": format!("http://127.0.0.1:{port}")}],
        "paths": paths,
        "components": {"schemas": {"Item": {"type": "object", "properties": {"name": {"type": "string"}}}}}
    }))
    .expect("json")
}

const LOCAL_REF: &str = "#/components/schemas/Item";

/// A saved introspection result with one query and one mutation field.
const INTROSPECTION: &str = r#"{"data": {"__schema": {
  "queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"}, "subscriptionType": null,
  "types": [
    {"kind": "OBJECT", "name": "Query", "fields": [
      {"name": "order", "args": [{"name": "id", "type": {"kind": "NON_NULL", "ofType": {"kind": "SCALAR", "name": "ID"}}}]}
    ]},
    {"kind": "OBJECT", "name": "Mutation", "fields": [
      {"name": "cancelOrder", "args": [{"name": "id", "type": {"kind": "SCALAR", "name": "ID"}}]}
    ]}
  ]}}}"#;

// ---- The engine --------------------------------------------------------------------

struct Running {
    started: Started,
    thread: JoinHandle<Result<Stopped, EngineError>>,
    project: PathBuf,
}

impl Running {
    /// An engine whose pass lists `127.0.0.1` on `pass_ports`, and whose
    /// scope is `127.0.0.1` on `scope_ports`.
    fn start(root: &Path, pass_ports: &[u16], scope_ports: &[u16]) -> Self {
        let project = root.join("p");
        std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
        let mut config = "[proxy]\nport = 0\nworkers = 2\n".to_owned();
        for port in scope_ports {
            let _ = write!(config, "\n[[scope]]\nhost = \"127.0.0.1\"\nport = {port}\n");
        }
        std::fs::write(project.join(".teapot/config.toml"), config).expect("config");
        let run_dir = root.join("run");
        let state_dir = root.join("hallpass");
        for dir in [&run_dir, &state_dir] {
            std::fs::create_dir_all(dir).expect("dir");
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).expect("mode");
        }
        let ports: Vec<String> = pass_ports.iter().map(u16::to_string).collect();
        let pass = root.join("engagement.toml");
        std::fs::write(
            &pass,
            format!(
                "format = 1\nid = \"api-url\"\nname = \"API URL lab\"\n\
                 [approval]\nowner = \"Owner\"\nreference = \"lab\"\noperator = \"tester\"\n\
                 valid_from = \"2020-01-01T00:00:00Z\"\nvalid_until = \"2100-01-01T00:00:00Z\"\nrevoked = false\n\
                 [[destination]]\nlabel = \"loopback\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = [{}]\n\
                 [ceilings]\nrequests = 1000\n",
                ports.join(", ")
            ),
        )
        .expect("pass");
        std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).expect("mode");
        let env = Env::new()
            .with("XDG_RUNTIME_DIR", &run_dir)
            .with("XDG_DATA_HOME", root.join("data"))
            .with("XDG_STATE_HOME", root.join("state"));
        let mut options = EngineOptions::new(ProjectDir::new(&project), env);
        options.handle_signals = false;
        options.log = None;
        options.insecure = true;
        options.policy.pass = Some(pass);
        options.hallpass_state_dir = Some(StateDir::new(state_dir));
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            engine::run(options, |started| {
                tx.send(started.clone()).expect("send started engine");
            })
        });
        let started = rx.recv_timeout(GUARD).expect("engine started");
        Self {
            started,
            thread,
            project,
        }
    }

    fn call(&self, command: &str, args: &Value) -> Result<Value, CommandError> {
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
        .map(|reply| reply.value)
    }

    fn import(&self, args: &Value) -> Result<Value, CommandError> {
        self.call("api.import", args)
    }

    fn import_ok(&self, args: &Value) -> Value {
        self.import(args)
            .unwrap_or_else(|e| panic!("{args}: {} {}", e.reason(), e.message()))
    }

    fn import_err(&self, args: &Value) -> CommandError {
        match self.import(args) {
            Ok(value) => panic!("{args} was imported: {value:#}"),
            Err(error) => error,
        }
    }

    fn conn(&self) -> teapot_store::annotate::Connection {
        teapot_store::open::open_read(&ProjectDir::new(&self.project)).expect("open store")
    }

    /// A document's operations and parameters, as rows of text.
    fn operations(&self, document: u64) -> Vec<String> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare(
                "SELECT o.method || ' ' || ifnull(o.scheme, '') || '://' || ifnull(o.host, '') \
                 || ':' || ifnull(o.port, '') || o.template || ' ' || ifnull(o.graphql, '') \
                 || ' [' || ifnull((SELECT group_concat(x, ',') FROM (SELECT p.location || ':' \
                 || p.name || ':' || p.type || ':' || p.required || ':' || ifnull(p.example, '') \
                 AS x FROM api_parameters p WHERE p.operation = o.id ORDER BY p.location, \
                 p.name)), '') || ']' FROM api_operations o WHERE o.document = ?1 \
                 ORDER BY o.op_key",
            )
            .expect("prepare");
        let rows = stmt
            .query_map([i64::try_from(document).expect("id")], |r| {
                r.get::<_, String>(0)
            })
            .expect("query");
        rows.map(|r| r.expect("row")).collect()
    }

    /// `(source_kind, source, digest)` of every stored document.
    fn documents(&self) -> Vec<(i64, String, String, String)> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare("SELECT id, source_kind, source, digest FROM api_documents ORDER BY id")
            .expect("prepare");
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .expect("query");
        rows.map(|r| r.expect("row")).collect()
    }

    /// The destinations of the flows stored, once `n` are; a hang guard.
    fn flow_hosts(&self, n: usize) -> Vec<(String, u16)> {
        let deadline = Instant::now() + GUARD;
        loop {
            let conn = self.conn();
            let mut stmt = conn
                .prepare("SELECT host, port FROM flows ORDER BY id")
                .expect("prepare");
            let rows: Vec<(String, u16)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .expect("query")
                .map(|r| r.expect("row"))
                .collect();
            if rows.len() >= n {
                return rows;
            }
            assert!(
                Instant::now() < deadline,
                "only {} flows stored",
                rows.len()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Every flow stored went to loopback, and only to these ports.
    fn assert_loopback_only(&self, n: usize, ports: &[u16]) {
        for (host, port) in self.flow_hosts(n) {
            assert_eq!(host, "127.0.0.1");
            assert!(ports.contains(&port), "{port} not in {ports:?}");
        }
    }

    fn stop(self) {
        self.started.shutdown.request();
        self.thread
            .join()
            .expect("engine thread")
            .expect("engine stopped cleanly");
    }
}

/// The unseen rows of a `sitemap show`, sorted.
fn unseen(shown: &Value) -> Vec<String> {
    let mut rows: Vec<String> = shown["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .filter(|r| r["kind"] == "unseen")
        .map(|r| {
            format!(
                "{} {}{}",
                r["method"].as_str().unwrap_or_default(),
                r["path"].as_str().unwrap_or_default(),
                r["operation"]
                    .as_str()
                    .map_or_else(String::new, |g| format!(" {g}"))
            )
        })
        .collect();
    rows.sort();
    rows
}

fn id(value: &Value) -> u64 {
    value["document"].as_u64().expect("document id")
}

// ---- Tests -------------------------------------------------------------------------

/// A URL import stores what importing the same bytes from a file stores; a
/// redirect within the scope is followed, every hop judged; the redirect
/// limit holds; the operations stay `unseen` in the site map.
#[test]
fn a_url_import_matches_the_file_import_and_follows_an_allowed_redirect() {
    let dir = tempfile::tempdir().expect("tempdir");
    let doc_port = Arc::new(Mutex::new(0_u16));
    let port_of = Arc::clone(&doc_port);
    let doc = Fixture::start(move |seen| {
        let port = *port_of.lock().unwrap_or_else(PoisonError::into_inner);
        match seen.path.as_str() {
            "/openapi.json" => ok_json(&openapi(port, None, LOCAL_REF)),
            "/moved" => redirect("302 Found", "/openapi.json"),
            "/away" => redirect(
                "301 Moved Permanently",
                &format!("http://127.0.0.1:{port}/moved"),
            ),
            loop_path if loop_path.starts_with("/loop/") => {
                let n: u32 = loop_path[6..].parse().unwrap_or(0);
                redirect("307 Temporary Redirect", &format!("/loop/{}", n + 1))
            }
            _ => not_found(),
        }
    });
    *doc_port.lock().unwrap_or_else(PoisonError::into_inner) = doc.port();
    let engine = Running::start(dir.path(), &[doc.port()], &[doc.port()]);

    let file = dir.path().join("openapi.json");
    std::fs::write(&file, openapi(doc.port(), None, LOCAL_REF)).expect("file");
    let from_file = engine.import_ok(&json!({"file": file.display().to_string()}));
    assert_eq!(from_file["source"], "file");
    assert_eq!(from_file["requests"], 0);
    assert_eq!(doc.count(), 0, "a file import sends nothing");

    // Two redirects (an absolute one and a relative one), then the document.
    let url = format!("http://127.0.0.1:{}/away", doc.port());
    let from_url = engine.import_ok(&json!({"file": url}));
    assert_eq!(from_url["result"], "imported", "{from_url:#}");
    assert_eq!(from_url["source"], "url");
    assert_eq!(from_url["requests"], 3, "{from_url:#}");
    assert_eq!(from_url["flows"].as_array().map(Vec::len), Some(3));
    let paths: Vec<String> = doc.seen().iter().map(|s| s.path.clone()).collect();
    assert_eq!(paths, ["/away", "/moved", "/openapi.json"]);
    for seen in doc.seen() {
        assert_eq!(seen.method, "GET");
        let head = seen.head.to_ascii_lowercase();
        assert!(!head.contains("authorization:"), "{head}");
        assert!(!head.contains("cookie:"), "{head}");
    }
    for key in [
        "format",
        "spec_version",
        "digest",
        "size",
        "operations",
        "parameters",
        "placed",
        "hosts",
    ] {
        assert_eq!(from_url[key], from_file[key], "{key}");
    }
    assert_ne!(id(&from_url), id(&from_file));
    assert_eq!(
        engine.operations(id(&from_url)),
        engine.operations(id(&from_file))
    );
    assert_eq!(engine.operations(id(&from_url)).len(), 3);
    let documents = engine.documents();
    assert_eq!(documents[1].1, "url");
    assert_eq!(documents[1].2, url, "known by its URL");

    // The same URL again keeps the document's ID.
    let again = engine.import_ok(&json!({"file": url}));
    assert_eq!(again["result"], "unchanged");
    assert_eq!(id(&again), id(&from_url));

    // Schema import leaves the operations unseen: only the fetch reached
    // the listener, and it reached no documented operation.
    let shown = engine
        .call("sitemap.show", &json!({"host": "127.0.0.1"}))
        .expect("sitemap");
    assert_eq!(
        unseen(&shown),
        ["GET /v1/items", "GET /v1/items/{id}", "POST /v1/items"],
        "{shown:#}"
    );

    // The redirect limit: the first request and five redirects, then a
    // refusal; nothing is written.
    let before = engine.documents();
    let sent = doc.count();
    let error =
        engine.import_err(&json!({"file": format!("http://127.0.0.1:{}/loop/0", doc.port())}));
    assert_eq!(error.reason(), "too-many-redirects", "{}", error.message());
    assert_eq!(doc.count() - sent, 6);
    assert_eq!(engine.documents(), before);

    engine.assert_loopback_only(doc.count(), &[doc.port()]);
    engine.stop();
}

/// A hop out of scope, a redirect from https to http and an external
/// `$ref` each send nothing to the listener they name.
#[test]
fn a_denied_hop_or_an_external_ref_sends_nothing_to_the_second_listener() {
    let dir = tempfile::tempdir().expect("tempdir");
    let other = Fixture::start(|_| ok_json(b"{}"));
    let other_port = other.port();
    let doc_port = Arc::new(Mutex::new(0_u16));
    let port_of = Arc::clone(&doc_port);
    let doc = Fixture::start(move |seen| {
        let port = *port_of.lock().unwrap_or_else(PoisonError::into_inner);
        match seen.path.as_str() {
            "/off" => redirect(
                "302 Found",
                &format!("http://127.0.0.1:{other_port}/openapi.json"),
            ),
            "/ref.json" => ok_json(&openapi(
                port,
                None,
                &format!("http://127.0.0.1:{other_port}/schemas.json#/Item"),
            )),
            "/openapi.json" => ok_json(&openapi(port, None, LOCAL_REF)),
            _ => not_found(),
        }
    });
    *doc_port.lock().unwrap_or_else(PoisonError::into_inner) = doc.port();
    let doc_port = doc.port();
    let secure = Fixture::start_tls(move |seen| match seen.path.as_str() {
        "/down" => redirect(
            "302 Found",
            &format!("http://127.0.0.1:{doc_port}/openapi.json"),
        ),
        _ => not_found(),
    });
    let engine = Running::start(
        dir.path(),
        &[doc.port(), other.port(), secure.port()],
        &[doc.port(), secure.port()],
    );

    // The first request out of scope: refused, nothing sent.
    let error =
        engine.import_err(&json!({"file": format!("http://127.0.0.1:{other_port}/openapi.json")}));
    assert_eq!(error.reason(), "out-of-scope", "{}", error.message());
    assert_eq!(other.count(), 0);

    // A redirect out of scope: the first hop is sent, the second is not.
    let error = engine.import_err(&json!({"file": format!("http://127.0.0.1:{doc_port}/off")}));
    assert_eq!(error.reason(), "out-of-scope", "{}", error.message());
    assert!(
        error.message().starts_with("the redirect was not followed"),
        "{}",
        error.message()
    );
    assert!(
        error
            .fix()
            .is_some_and(|f| f.starts_with("teapot scope add")),
        "{:?}",
        error.fix()
    );
    assert_eq!(doc.count(), 1);
    assert_eq!(other.count(), 0);

    // https to http: refused before the hop, though it is in scope.
    let error =
        engine.import_err(&json!({"file": format!("https://127.0.0.1:{}/down", secure.port())}));
    assert_eq!(error.reason(), "request-unsendable", "{}", error.message());
    assert!(
        error.message().contains("from https to http"),
        "{}",
        error.message()
    );
    assert_eq!(secure.count(), 1);
    assert_eq!(doc.count(), 1, "the downgraded hop was not sent");

    // An external `$ref` is counted, never fetched.
    let imported =
        engine.import_ok(&json!({"file": format!("http://127.0.0.1:{doc_port}/ref.json")}));
    assert_eq!(imported["external_refs"], 1, "{imported:#}");
    assert_eq!(imported["requests"], 1);
    assert_eq!(doc.count(), 2);
    assert_eq!(other.count(), 0);
    assert_eq!(engine.documents().len(), 1, "only the last import wrote");

    engine.assert_loopback_only(3, &[doc.port(), secure.port()]);
    engine.stop();
}

/// Over the size limit (as sent, or once decoded), a bad status or a body
/// that does not parse: refused, and the version stored before is kept.
#[test]
fn a_size_cap_a_gzip_bomb_and_any_failure_keep_the_previous_version() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mode = Arc::new(Mutex::new(String::from("v1")));
    let doc_port = Arc::new(Mutex::new(0_u16));
    let (mode_of, port_of) = (Arc::clone(&mode), Arc::clone(&doc_port));
    let doc = Fixture::start(move |_| {
        let port = *port_of.lock().unwrap_or_else(PoisonError::into_inner);
        match mode_of
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_str()
        {
            "v1" => ok_json(&openapi(port, None, LOCAL_REF)),
            "v2" => ok_json(&openapi(port, Some("/v1/extra"), LOCAL_REF)),
            "v2-gzip" => reply(
                "200 OK",
                &[("content-encoding", "gzip")],
                &gzip(&openapi(port, Some("/v1/extra"), LOCAL_REF)),
            ),
            "large" => ok_json(&vec![b' '; MAX_BYTES + 4096]),
            "endless" => ENDLESS.to_vec(),
            "bomb" => reply(
                "200 OK",
                &[("content-encoding", "gzip")],
                &gzip(&vec![b' '; MAX_BYTES + 4096]),
            ),
            "500" => reply("500 Internal Server Error", &[], b"oops"),
            _ => ok_json(b"{\"openapi\": \"3.0.0\", \"paths\": "),
        }
    });
    *doc_port.lock().unwrap_or_else(PoisonError::into_inner) = doc.port();
    let engine = Running::start(dir.path(), &[doc.port()], &[doc.port()]);
    let url = format!("http://127.0.0.1:{}/openapi.json", doc.port());
    let set = |m: &str| *mode.lock().unwrap_or_else(PoisonError::into_inner) = m.to_owned();

    let first = engine.import_ok(&json!({"file": url}));
    let document = id(&first);
    let v1 = engine.operations(document);
    let stored = engine.documents();
    assert_eq!(v1.len(), 3);

    for (mode, reason) in [
        ("large", "api-doc-too-large"),
        ("endless", "api-doc-too-large"),
        ("bomb", "api-doc-too-large"),
        ("500", "api-fetch-status"),
        ("broken", "api-doc-invalid"),
    ] {
        set(mode);
        let error = engine.import_err(&json!({"file": url}));
        assert_eq!(error.reason(), reason, "{mode}: {}", error.message());
        assert!(
            error.message().contains("nothing was written"),
            "{}",
            error.message()
        );
        assert_eq!(engine.documents(), stored, "{mode}");
        assert_eq!(engine.operations(document), v1, "{mode}");
    }
    // Each failure was one request. The endless body was read to the limit
    // and no further: the reader closed, and the listener could write only
    // what the limit and the sockets' buffers took. The listener counts
    // whole chunks only: a reader that stops inside the chunk after the
    // limit fails that chunk's write, so exactly the limit is a pass
    // (bn-1r73r).
    assert_eq!(doc.count(), 6);
    let streamed = doc.streamed(1);
    assert!(
        streamed >= MAX_BYTES as u64 && streamed < 2 * MAX_BYTES as u64,
        "{streamed} bytes written"
    );

    // A new version, compressed, updates the document in place.
    set("v2-gzip");
    let updated = engine.import_ok(&json!({"file": url}));
    assert_eq!(updated["result"], "updated", "{updated:#}");
    assert_eq!(id(&updated), document);
    assert_eq!(engine.operations(document).len(), 4);
    set("v2");
    let plain = engine.import_ok(&json!({"file": url}));
    assert_eq!(
        plain["result"], "unchanged",
        "the same document, sent plain"
    );

    engine.assert_loopback_only(doc.count(), &[doc.port()]);
    engine.stop();
}

/// `--graphql URL`: one POST of the introspection query to that URL only,
/// the same operations as the saved result imported with `--server URL`,
/// unseen in the site map; a redirect is not followed.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine for the whole --graphql story: the fetch, the store, the refusals"
)]
fn graphql_introspection_imports_the_schema_of_the_endpoint() {
    let dir = tempfile::tempdir().expect("tempdir");
    let other = Fixture::start(|_| ok_json(INTROSPECTION.as_bytes()));
    let other_port = other.port();
    let api = Fixture::start(move |seen| {
        match (seen.method.as_str(), seen.path.as_str()) {
            ("POST", "/graphql") => ok_json(INTROSPECTION.as_bytes()),
            ("POST", "/moved") => redirect("307 Temporary Redirect", "/graphql"),
            ("POST", "/elsewhere") => redirect(
                "307 Temporary Redirect",
                &format!("http://127.0.0.1:{other_port}/graphql"),
            ),
            ("POST", "/off") => ok_json(br#"{"errors": [{"message": "introspection is off"}]}"#),
            ("POST", "/partial") => ok_json(
                br#"{"data":{"__schema":{"queryType":{"name":"Q"},"types":[{"name":"Q","fields":[{"name":"onlyPartial","args":[]}]}]}},"errors":[{"message":"introspection field failed"}]}"#,
            ),
            _ => not_found(),
        }
    });
    let engine = Running::start(
        dir.path(),
        &[api.port(), other.port()],
        &[api.port(), other.port()],
    );
    let endpoint = format!("http://127.0.0.1:{}/graphql", api.port());

    let asked = engine.import_ok(&json!({"file": endpoint, "graphql": true}));
    assert_eq!(asked["source"], "graphql", "{asked:#}");
    assert_eq!(asked["format"], "graphql");
    assert_eq!(asked["requests"], 1);
    let seen = api.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        (seen[0].method.as_str(), seen[0].path.as_str()),
        ("POST", "/graphql")
    );
    let body: Value = serde_json::from_slice(&seen[0].body).expect("a JSON body");
    assert!(
        body["query"]
            .as_str()
            .is_some_and(|q| q.contains("__schema")),
        "{body}"
    );
    assert!(body.get("operationName").is_none(), "{body}");
    assert!(
        seen[0]
            .head
            .to_ascii_lowercase()
            .contains("content-type: application/json")
    );

    let file = dir.path().join("schema.json");
    std::fs::write(&file, INTROSPECTION).expect("file");
    let saved = engine.import_ok(&json!({"file": file.display().to_string(), "server": endpoint}));
    assert_eq!(engine.operations(id(&asked)), engine.operations(id(&saved)));
    assert_eq!(engine.operations(id(&asked)).len(), 2);
    assert_eq!(engine.documents()[0].1, "graphql");

    let shown = engine
        .call("sitemap.show", &json!({"host": "127.0.0.1"}))
        .expect("sitemap");
    assert_eq!(
        unseen(&shown),
        [
            "POST /graphql mutation cancelOrder",
            "POST /graphql query order"
        ],
        "the introspection flow names no operation: {shown:#}"
    );

    // No redirect is followed, in scope or not.
    for path in ["/moved", "/elsewhere"] {
        let error = engine.import_err(&json!({
            "file": format!("http://127.0.0.1:{}{path}", api.port()),
            "graphql": true,
        }));
        assert_eq!(error.reason(), "api-fetch-status", "{}", error.message());
    }
    assert_eq!(api.count(), 3);
    assert_eq!(other.count(), 0);

    // Introspection turned off: refused, nothing written.
    let before = engine.documents();
    let error = engine.import_err(&json!({
        "file": format!("http://127.0.0.1:{}/off", api.port()),
        "graphql": true,
    }));
    assert_eq!(
        error.reason(),
        "graphql-not-introspection",
        "{}",
        error.message()
    );
    assert_eq!(engine.documents(), before);

    // A 200 with a partial schema and `errors` is no complete schema: refused,
    // the stored operations stay.
    let operations = engine.operations(id(&asked));
    let error = engine.import_err(&json!({
        "file": format!("http://127.0.0.1:{}/partial", api.port()),
        "graphql": true,
    }));
    assert_eq!(error.reason(), "api-doc-malformed", "{}", error.message());
    assert!(
        error.message().contains("introspection field failed"),
        "{}",
        error.message()
    );
    assert_eq!(engine.documents(), before);
    assert_eq!(engine.operations(id(&asked)), operations);

    // Arguments are checked before anything is sent.
    let sent = api.count();
    for (args, reason) in [
        (
            json!({"file": endpoint, "graphql": true, "server": endpoint}),
            "graphql-server-conflict",
        ),
        (
            json!({"file": "/tmp/schema.json", "graphql": true}),
            "graphql-needs-url",
        ),
        (
            json!({"file": format!("http://user:pw@127.0.0.1:{}/graphql", api.port())}),
            "invalid-url",
        ),
        (
            json!({"file": format!("{endpoint}?key=secret")}),
            "invalid-url",
        ),
    ] {
        let error = engine.import_err(&args);
        assert_eq!(error.reason(), reason, "{args}");
        assert!(!error.message().contains("secret"), "{}", error.message());
        assert!(!error.message().contains("pw@"), "{}", error.message());
    }
    assert_eq!(api.count(), sent);

    engine.assert_loopback_only(api.count(), &[api.port()]);
    engine.stop();
}
