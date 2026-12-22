//! Interoperability runs (bn-3mn, plan 14 "Interoperability"): real clients
//! through the built `teapot` binary against the testbed on loopback, each
//! request checked at both ends: the client got the testbed's answer, the
//! flow is in the project's store, and the testbed saw no request the proxy
//! did not record (so nothing went around it).
//!
//! - **CLI clients, in CI:** curl, Python (`urllib`, and `requests` when it
//!   is installed), Node (built-in `fetch`) and Bun (built-in `fetch`), each
//!   with a plain and a TLS request through `teapot run`. A client that is
//!   not installed is skipped with the reason printed.
//! - **Fake browser and fake playpen, in CI:** what can be asserted from the
//!   browser's arguments and environment alone: a headed browser under
//!   enforcement is refused (`no-display`) before anything starts, a headless
//!   one gets the zero-drop flags; an engine killed with SIGKILL leaves its
//!   browser and profile behind, and the next launch sweeps the profile.
//! - **Real Chromium, `#[ignore]`d** (see [`super::interop_lab`]): headless
//!   Chromium in a private network namespace, and under the real playpen.
//!
//! Every wait has a hang guard of at least 30 s; nothing asserts a
//! wall-clock duration. Each test ends by checking that no process it
//! started is left.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use teapot_store::lock::EngineLock;
use teapot_store::project::ProjectDir;
use teapot_test_support::facility::{Facility, needs_for_qualification, probe, qualifying};

/// No switch of its own before bn-1ct1r: `TEAPOT_REQUIRE_ALL_TESTS` (CI)
/// requires every client; this one does the same for this suite alone.
const REQUIRE_ALL_ENV: &str = "TEAPOT_INTEROP_REQUIRE_ALL";
use teapot_test_support::pipe::LineReader;
use teapot_test_support::procs;
use teapot_testbed::endpoints::plain::HELLO;
use teapot_testbed::server::Testbed;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::exit_codes::{code, stderr, stdout};

/// Hang guard for one wait.
pub const GUARD: Duration = Duration::from_secs(45);

/// Polls `done` until it holds, failing after [`GUARD`].
pub fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(began.elapsed() < GUARD, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Whether process `pid` holds a listening TCP socket on `port`, by socket
/// identity: a LISTEN entry in `/proc/net/tcp{,6}` whose inode is one of the
/// process's own `socket:[inode]` descriptors. No connect is made, so another
/// test's listener that was handed the freed port cannot be mistaken for the
/// process, and a process that is gone (or a zombie) holds none.
pub fn pid_listens_on(pid: u64, port: u16) -> bool {
    let mut inodes = std::collections::BTreeSet::new();
    if let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) {
        for fd in fds.flatten() {
            if let Ok(target) = fs::read_link(fd.path())
                && let Some(inode) = target
                    .to_str()
                    .and_then(|t| t.strip_prefix("socket:["))
                    .and_then(|t| t.strip_suffix(']'))
            {
                inodes.insert(inode.to_owned());
            }
        }
    }
    ["/proc/net/tcp", "/proc/net/tcp6"].iter().any(|table| {
        fs::read_to_string(table).is_ok_and(|text| {
            text.lines().skip(1).any(|line| {
                let cols: Vec<&str> = line.split_whitespace().collect();
                cols.len() > 9
                    && cols[3] == "0A"
                    && cols[1]
                        .rsplit_once(':')
                        .is_some_and(|(_, p)| u16::from_str_radix(p, 16) == Ok(port))
                    && inodes.contains(cols[9])
            })
        })
    })
}

/// Every JSON line of `text`.
pub fn json_lines(text: &str) -> Vec<Value> {
    text.lines()
        .filter(|l| l.starts_with('{'))
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
        .collect()
}

/// A scratch HOME, XDG directories and project, as `browser.rs` uses.
pub struct World {
    root: PathBuf,
    runtime: PathBuf,
    /// `XDG_CACHE_HOME`, when it is not `HOME/.cache`.
    cache: Option<PathBuf>,
    scratch: Option<tempfile::TempDir>,
}

impl World {
    pub fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut world = Self::at(tmp.path());
        world.scratch = Some(tmp);
        world
    }

    /// A world in the existing directory `root` (a lab run's scratch
    /// directory), which outlives it.
    pub fn at(root: &Path) -> Self {
        for dir in ["bin", "run", "p", "log"] {
            fs::create_dir_all(root.join(dir)).expect("dir");
        }
        fs::set_permissions(root.join("run"), fs::Permissions::from_mode(0o700)).expect("chmod");
        let world = Self {
            root: root.to_owned(),
            runtime: root.join("run"),
            cache: None,
            scratch: None,
        };
        world.config("[proxy]\nport = 0\n");
        world
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Uses `dir` (mode 0700, made by the caller) as `XDG_RUNTIME_DIR`: a
    /// socket path under a deep directory is longer than a Unix socket
    /// allows.
    pub fn with_runtime(mut self, dir: &Path) -> Self {
        dir.clone_into(&mut self.runtime);
        self
    }

    /// Uses `dir` as `XDG_CACHE_HOME` instead of `HOME/.cache`: Chromium's
    /// temp directory, in the profile, has a length limit too.
    pub fn with_cache(mut self, dir: &Path) -> Self {
        self.cache = Some(dir.to_owned());
        self
    }

    pub fn project(&self) -> PathBuf {
        self.root().join("p")
    }

    pub fn dir(&self) -> ProjectDir {
        ProjectDir::new(self.project())
    }

    /// The binary with the scratch HOME and XDG directories, `PATH` the
    /// test's own `bin` then the caller's (so the clients are found), and
    /// nothing inherited that would steer teapot or the clients.
    pub fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
        let path = format!(
            "{}:{}",
            self.root().join("bin").display(),
            // skip-guard: test data: a path given to the code under test, never looked up here
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned())
        );
        cmd.arg("--project")
            .arg(self.project())
            .args(args)
            .env("HOME", self.root())
            .env("PATH", path)
            .env("XDG_RUNTIME_DIR", &self.runtime)
            .env("XDG_DATA_HOME", self.root().join("data"))
            .env("XDG_STATE_HOME", self.root().join("state"))
            .env("FAKE_BROWSER_LOG", self.root().join("log"))
            .env(crate::fake_renderer::ENV, crate::fake_renderer::exe())
            .env_remove("XDG_CACHE_HOME")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("PLAYWRIGHT_BROWSERS_PATH")
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("TEAPOT_PLAYPEN")
            .env_remove("TEAPOT_ENFORCED")
            .env_remove("TEAPOT_DETACHED")
            .env_remove("SSL_CERT_FILE")
            .env_remove("NODE_USE_ENV_PROXY")
            .env_remove("NODE_OPTIONS")
            .env_remove("NO_COLOR")
            .current_dir(self.root())
            .stdin(Stdio::null());
        for proxy in [
            "http_proxy",
            "HTTP_PROXY",
            "https_proxy",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "all_proxy",
        ] {
            cmd.env_remove(proxy);
        }
        if let Some(cache) = &self.cache {
            cmd.env("XDG_CACHE_HOME", cache);
        }
        cmd
    }

    pub fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("teapot runs")
    }

    pub fn config(&self, text: &str) {
        let store = self.project().join(".teapot");
        fs::create_dir_all(&store).expect("store dir");
        fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).expect("chmod");
        fs::write(store.join("config.toml"), text).expect("config");
    }

    pub fn profiles(&self) -> PathBuf {
        self.cache
            .clone()
            .unwrap_or_else(|| self.root().join(".cache"))
            .join("teapot/browser-profiles")
    }

    pub fn engine_gone(&self) {
        assert_eq!(
            EngineLock::holder(&self.dir().lock_path()).expect("lock readable"),
            None,
            "an engine still holds the project"
        );
    }

    /// Processes whose command line names this world's directory.
    pub fn leftovers(&self) -> Vec<(u32, String)> {
        procs::mentioning(self.root())
    }

    pub fn assert_no_leftovers(&self) {
        procs::wait_none_left(self.root(), GUARD).expect("no process of the test is left");
    }

    /// `proxy start --detach --json` with `env`; the engine object.
    pub fn start_engine(&self, env: &[(&str, &Path)], extra: &[&str]) -> Value {
        let mut args = vec!["proxy", "start", "--detach", "--json"];
        args.extend_from_slice(extra);
        let mut cmd = self.command(&args);
        for (k, v) in env {
            cmd.env(k, v);
        }
        let out = cmd.output().expect("proxy start");
        assert_eq!(code(&out), 0, "{}\n{}", stdout(&out), stderr(&out));
        let value = json_lines(&stdout(&out)).pop().expect("envelope");
        assert_eq!(value["proxy"]["state"], "running", "{value:#}");
        value["proxy"]["engine"].clone()
    }

    pub fn stop_engine(&self) {
        let out = self.run(&["proxy", "stop", "--json"]);
        assert_eq!(code(&out), 0, "{}\n{}", stdout(&out), stderr(&out));
        self.engine_gone();
    }
}

impl Drop for World {
    fn drop(&mut self) {
        // After a failed assertion: nothing of the test may outlive it. A
        // lab's world (`at`) is left to the lab, whose own processes name
        // its directory too.
        if self.scratch.is_none() || self.leftovers().is_empty() {
            return;
        }
        let _ = self.run(&["proxy", "stop"]);
        procs::kill_mentioning(self.root());
    }
}

// ------------------------------------------------------------ CLI clients

/// One client: a name, the program it needs, and the command line that
/// fetches a URL (appended) and prints the body.
struct Client {
    name: &'static str,
    program: &'static str,
    args: &'static [&'static str],
    /// A command that must succeed for the client to count as installed.
    probe: &'static [&'static str],
    /// What a missing client is reported as (bn-1ct1r).
    facility: Facility,
}

/// Node's and Bun's fetch: prints the body, exits 1 on an error. A runtime
/// that does not hand `-e` its arguments (bun 1.2.0, bn-38jm1) exits 2 and
/// says so, instead of fetching whatever the last argument is.
const FETCH_JS: &str = "const u=process.argv[process.argv.length-1];if(!/^https?:\\/\\//.test(u)){console.error('the URL is not the last argument of -e: '+JSON.stringify(process.argv));process.exit(2)}fetch(u).then(r=>r.text()).then(t=>process.stdout.write(t)).catch(e=>{console.error(String(e),e&&e.cause?String(e.cause):'');process.exit(1)})";

const CLIENTS: &[Client] = &[
    Client {
        name: "curl",
        facility: Facility::Curl,
        program: "curl",
        args: &["-sS", "--fail", "--max-time", "30"],
        probe: &["--version"],
    },
    Client {
        name: "python-urllib",
        facility: Facility::Python3,
        program: "python3",
        args: &[
            "-I",
            "-c",
            "import sys,urllib.request;sys.stdout.write(urllib.request.urlopen(sys.argv[1],timeout=30).read().decode())",
        ],
        probe: &[
            "-I",
            "-c",
            "import sys,urllib.request;print('Python '+sys.version.split()[0])",
        ],
    },
    Client {
        name: "python-requests",
        facility: Facility::PythonRequests,
        program: "python3",
        args: &[
            "-I",
            "-c",
            "import sys,requests;r=requests.get(sys.argv[1],timeout=30);r.raise_for_status();sys.stdout.write(r.text)",
        ],
        probe: &[
            "-I",
            "-c",
            "import requests;print('requests '+requests.__version__)",
        ],
    },
    Client {
        name: "node-fetch",
        facility: Facility::Node,
        program: "node",
        args: &["-e", FETCH_JS],
        probe: &["--version"],
    },
    Client {
        name: "bun-fetch",
        facility: Facility::Bun,
        program: "bun",
        args: &["-e", FETCH_JS],
        probe: &["--version"],
    },
];

/// The client's version, once its facility said it is here (bn-1ct1r): a
/// failure now is a failure of the test.
fn installed(client: &Client) -> Result<String, String> {
    probe(client.facility)?;
    let out = Command::new(client.program)
        .args(client.probe)
        .stdin(Stdio::null())
        .output()
        .expect("its facility found it, so it runs");
    assert!(
        out.status.success(),
        "{} {:?}: {out:?}",
        client.program,
        client.probe
    );
    let version = String::from_utf8_lossy(&out.stdout);
    Ok(version.lines().next().unwrap_or("").trim().to_owned())
}

/// Flows the store holds for `port`: `(scheme, path, query, status)`.
fn flows_for(dir: &ProjectDir, port: u16) -> Vec<(String, String, String, i64)> {
    let conn = teapot_store::open::open_read(dir).expect("open");
    let mut stmt = conn
        .prepare(
            "SELECT coalesce(scheme,''), coalesce(path,''), coalesce(query,''), coalesce(status,0) \
             FROM flows WHERE port = ?1 ORDER BY id",
        )
        .expect("prepare");
    stmt.query_map([i64::from(port)], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
    })
    .expect("query")
    .map(|r| r.expect("row"))
    .collect()
}

/// Every installed client fetches `/hello` from the testbed over plain HTTP
/// and over TLS through `teapot run`; each answer is the testbed's, each
/// request is a captured flow with the right scheme and status, and the
/// testbed saw exactly the requests teapot recorded.
#[test]
fn curl_python_node_and_bun_through_teapot_run_plain_and_tls_are_captured() {
    let world = World::new();
    let testbed = Testbed::start().expect("testbed");
    let testbed_ca = world.root().join("testbed-ca.pem");
    fs::write(&testbed_ca, testbed.ca_pem()).expect("ca");
    // The engine verifies the testbed against its CA.
    world.start_engine(&[("SSL_CERT_FILE", &testbed_ca)], &[]);

    let (http, https) = (testbed.http_addr(), testbed.https_addr());
    let mut ran = Vec::new();
    for client in CLIENTS {
        let found = installed(client);
        let Some(version) = needs_for_qualification(REQUIRE_ALL_ENV, client.facility, found) else {
            continue;
        };
        eprintln!("interop: {} ({version})", client.name);
        for (scheme, addr) in [("http", http), ("https", https)] {
            let url = format!("{scheme}://{addr}/hello?client={}", client.name);
            let mut args = vec!["run", "--", client.program];
            args.extend_from_slice(client.args);
            args.push(&url);
            let out = world.run(&args);
            assert_eq!(
                code(&out),
                0,
                "{} {url}: {}\n{}",
                client.name,
                stdout(&out),
                stderr(&out)
            );
            assert_eq!(
                stdout(&out).as_bytes(),
                HELLO,
                "{} {url}: {}",
                client.name,
                stderr(&out)
            );
            ran.push((client.name, scheme, addr.port()));
        }
    }
    world.stop_engine();
    if qualifying(REQUIRE_ALL_ENV) {
        // Each client ran plain and TLS: a qualification counts every one.
        assert_eq!(ran.len(), 2 * CLIENTS.len(), "{ran:?}");
    }
    testbed.shutdown_and_check(&world, &ran);
    world.assert_no_leftovers();
}

/// Checks after the clients ran: one flow per request, and nothing the
/// testbed answered that teapot did not record.
trait CheckTestbed {
    fn shutdown_and_check(self, world: &World, ran: &[(&str, &str, u16)]);
}

impl CheckTestbed for Testbed {
    fn shutdown_and_check(self, world: &World, ran: &[(&str, &str, u16)]) {
        let seen: u64 = self.recorder().request_count();
        let tls_alpn: Vec<Option<String>> = self
            .recorder()
            .connections()
            .iter()
            .filter(|c| c.tls)
            .map(|c| c.alpn.clone())
            .collect();
        let (http, https) = (self.http_addr().port(), self.https_addr().port());
        self.shutdown();
        assert!(!ran.is_empty(), "no client is installed");
        let mut recorded = 0;
        for (scheme, port) in [("http", http), ("https", https)] {
            let flows = flows_for(&world.dir(), port);
            recorded += flows.len();
            for (name, s, p) in ran.iter().filter(|r| r.2 == port) {
                assert_eq!(*s, scheme);
                let query = format!("client={name}");
                let hits: Vec<_> = flows.iter().filter(|f| f.2 == query).collect();
                assert_eq!(hits.len(), 1, "{name} over {scheme} (port {p}): {flows:?}");
                assert_eq!(
                    (hits[0].0.as_str(), hits[0].1.as_str(), hits[0].3),
                    (scheme, "/hello", 200),
                    "{name}"
                );
            }
        }
        // Every request the testbed answered came through teapot.
        assert_eq!(
            seen, recorded as u64,
            "the testbed saw requests teapot did not record (a client went around the proxy)"
        );
        // teapot speaks HTTP/1.1 upstream (plan 1.3).
        assert!(
            tls_alpn.iter().all(|a| a.as_deref() == Some("http/1.1")),
            "{tls_alpn:?}"
        );
    }
}

// ----------------------------------------------- fake browser, fake playpen

/// A fake playpen (as `proxy.rs`): `--version`, `run --help`, `doctor`, and
/// `run ... --report R ... -- CMD`, which runs CMD with the environment kept
/// (as the real one does), passes SIGTERM on and writes a report.
const FAKE_PLAYPEN: &str = r#"#!/bin/sh
case "$1" in
--version) echo "playpen 0.1.0"; exit 0 ;;
version) echo '{"capabilities":["pass-broker-v1"],"hallpass_revision":"c49daca22181193d5b0299a6767336c96d3707f8"}'; exit 0 ;;
doctor) echo '{"ok":true,"checks":[{"name":"namespaces","ok":true,"detail":"fine"}]}'; exit 0 ;;
run)
  if [ "$2" = "--help" ]; then echo "Usage: playpen run --pass P --host H --expose D --report R --display -- CMD"; exit 0; fi
  shift
  report=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --pass) pass="$2"; shift 2 ;;
      --report) report="$2"; shift 2 ;;
      --pass-broker) shift ;;
      --display) echo "--display" >> "$FAKE_BROWSER_LOG/playpen-display"; shift ;;
      --) shift; break ;;
      *) shift 2 ;;
    esac
  done
  broker_script="${0%/*}/fake_pass_broker.py"
  export PLAYPEN_PASS_BROKER="${pass%/*}/fake-pass-$$.sock"
  /usr/bin/python3 "$broker_script" "$PLAYPEN_PASS_BROKER" "$pass" &
  broker_pid=$!
  trap 'kill "$broker_pid" 2>/dev/null; wait "$broker_pid" 2>/dev/null' EXIT
  probe=0
  while [ ! -S "$PLAYPEN_PASS_BROKER" ] && [ "$probe" -lt 50 ]; do
    /bin/sleep 0.02
    probe=$((probe+1))
  done
  [ -S "$PLAYPEN_PASS_BROKER" ] || exit 1
  "$@" &
  pid=$!
  trap 'kill -TERM $pid 2>/dev/null' TERM
  while :; do
    wait $pid
    code=$?
    kill -0 $pid 2>/dev/null || break
  done
  printf '{"outcome":"ran","exit_code":%d,"playpen_exit_status":%d,"dropped":{"packets":0,"destinations":[]}}' $code $code > "$report"
  exit $code ;;
esac
exit 1
"#;

/// The fake browser: records its argv and environment under
/// `$FAKE_BROWSER_LOG/<pid>/`, answers `DevTools` headless. With
/// `FAKE_BROWSER_HANG=1` it never sends the load event, and when its
/// `DevTools` pipe closes (the engine is gone) it records whether its proxy
/// still answers and stays alive, as an orphan, until killed.
const FAKE_BROWSER: &str = r#"#!/bin/bash
log="$FAKE_BROWSER_LOG/$$"
mkdir -p "$log"
printf '%s\n' "$0" "$@" > "$log/argv"
env > "$log/env"
proxy=""
for a in "$@"; do case "$a" in --proxy-server=http://*) proxy="${a#--proxy-server=http://}";; esac; done
while IFS= read -r -d '' msg <&3; do
  id=$(printf '%s' "$msg" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  method=$(printf '%s' "$msg" | sed -n 's/.*"method":"\([^"]*\)".*/\1/p')
  case "$method" in
    Browser.close) exit 0;;
    Page.navigate)
      if [ -n "$FAKE_BROWSER_HANG" ]; then
        printf '{"id":%s,"result":{"frameId":"F"}}\0' "$id" >&4
        touch "$log/navigated"
      else
        printf '{"id":%s,"result":{"frameId":"F"}}\0{"method":"Page.loadEventFired","sessionId":"S1","params":{}}\0' "$id" >&4
      fi;;
    Runtime.evaluate) printf '{"id":%s,"result":{"result":{"type":"string","value":"{\\"href\\":\\"https://fake.test/\\",\\"title\\":\\"fake page\\"}"}}}\0' "$id" >&4;;
    *) printf '{"id":%s,"result":{"targetId":"T1","sessionId":"S1"}}\0' "$id" >&4;;
  esac
done
# The DevTools pipe is closed: the engine is going away. A dying process
# closes its descriptors one by one, so the pipe can close before the
# listener does; the test checks the listener itself, from outside.
if [ -n "$FAKE_BROWSER_HANG" ]; then
  touch "$log/orphaned"
  exec sleep 300
fi
exit 0
"#;

fn install(world: &World, name: &str, text: &str) -> PathBuf {
    if name == "playpen" {
        fs::write(
            world.root().join("bin/fake_pass_broker.py"),
            include_str!("fake_pass_broker.py"),
        )
        .expect("fake broker");
    }
    let path = world.root().join("bin").join(name);
    // bn-3a3c: a fake browser starts its fake renderer first.
    let text = if name == "chromium" {
        crate::browser::with_renderer(text)
    } else {
        text.to_owned()
    };
    fs::write(&path, text).expect("write");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

/// The runs of the fake browser so far, oldest first.
fn browser_runs(world: &World) -> Vec<PathBuf> {
    let mut runs: Vec<PathBuf> = fs::read_dir(world.root().join("log"))
        .expect("log")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    runs.sort_by_key(|p| fs::metadata(p).and_then(|m| m.modified()).ok());
    runs
}

fn attach_pass(world: &World) {
    let now = OffsetDateTime::now_utc();
    let stamp = |at: OffsetDateTime| {
        at.replace_nanosecond(0)
            .expect("ns")
            .format(&Rfc3339)
            .expect("format")
    };
    let text = format!(
        "format = 1\nid = \"teapot-interop\"\nname = \"teapot interop tests\"\n\n[approval]\n\
         owner = \"teapot tests\"\nreference = \"bn-3mn\"\noperator = \"teapot tests\"\n\
         valid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
         [[destination]]\nlabel = \"doc\"\naddress = \"192.0.2.20\"\nprotocol = \"tcp\"\nports = 8080\n",
        stamp(now - time::Duration::hours(1)),
        stamp(now + time::Duration::days(1)),
    );
    let path = world.root().join("interop.pass.toml");
    fs::write(&path, text).expect("pass");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    world.config(&format!(
        "[proxy]\nport = 0\n[pass]\npath = \"{}\"\n",
        path.display()
    ));
}

/// Under enforcement the engine keeps the `DISPLAY` it inherited (playpen
/// keeps the environment) but the sandbox cannot reach the display: a
/// headed browser is refused with `no-display` before anything starts, and
/// playpen is not asked for `--display`. A headless one starts, with the
/// display variables cleared and every zero-drop and no-bypass flag.
#[test]
fn under_enforcement_a_headed_browser_is_refused_and_a_headless_one_gets_every_flag() {
    let world = World::new();
    install(&world, "playpen", FAKE_PLAYPEN);
    install(&world, "chromium", FAKE_BROWSER);
    attach_pass(&world);
    let mut cmd = world.command(&["proxy", "start", "--detach", "--json"]);
    cmd.env("DISPLAY", ":99")
        .env("WAYLAND_DISPLAY", "wayland-99");
    let out = cmd.output().expect("start");
    assert_eq!(code(&out), 0, "{}\n{}", stdout(&out), stderr(&out));
    let engine = json_lines(&stdout(&out)).pop().expect("envelope")["proxy"]["engine"].clone();
    assert_eq!(engine["enforced"], true, "{engine:#}");

    let out = world.run(&["browser", "https://fake.test/", "--json"]);
    assert_eq!(code(&out), 1, "{}\n{}", stdout(&out), stderr(&out));
    let error = json_lines(&stderr(&out)).pop().expect("error");
    assert_eq!(error["error"]["reason"], "no-display", "{error:#}");
    assert!(
        error["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("playpen")),
        "{error:#}"
    );
    assert!(browser_runs(&world).is_empty(), "a browser was started");
    assert!(!world.root().join("log/playpen-display").exists());

    let out = world.run(&["browser", "--headless", "https://fake.test/", "--json"]);
    assert_eq!(code(&out), 0, "{}\n{}", stdout(&out), stderr(&out));
    let runs = browser_runs(&world);
    assert_eq!(runs.len(), 1, "{runs:?}");
    let argv = fs::read_to_string(runs[0].join("argv")).expect("argv");
    for flag in [
        "--webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--disable-quic",
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
        "--proxy-bypass-list=<-loopback>",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-features=DnsOverHttps,OptimizationHints,MediaRouter,Translate,WebRtcHideLocalIpsWithMdns,PreconnectToSearch,NetworkTimeServiceQuerying,AutofillServerCommunication,SpareRendererForSitePerProcess",
    ] {
        assert!(argv.lines().any(|l| l == flag), "{flag} not in {argv}");
    }
    // bn-2bfz: the session's own loopback listener, not the main one.
    let main = format!(
        "--proxy-server=http://{}",
        engine["listener"].as_str().expect("listener")
    );
    assert!(
        argv.lines()
            .any(|l| l.starts_with("--proxy-server=http://127.0.0.1:") && l != main),
        "no session listener in {argv}"
    );
    assert!(
        !argv.lines().any(|l| l == "--no-sandbox"),
        "sandbox off: {argv}"
    );
    let env = fs::read_to_string(runs[0].join("env")).expect("env");
    assert!(
        !env.lines()
            .any(|l| l.starts_with("DISPLAY=") || l.starts_with("WAYLAND_DISPLAY=")),
        "{env}"
    );
    world.stop_engine();
    world.assert_no_leftovers();
}

/// SIGKILL to the engine while its browser runs: teapot cannot end the
/// browser (no parent-death signal without `unsafe`), so what is left is the
/// browser, now an orphan, and its profile. The orphan's proxy is gone
/// (connection refused). The next launch sweeps the profile; the orphan is
/// then killed by the test. (With a real Chromium, see `interop_lab`.)
#[test]
fn an_engine_killed_with_sigkill_leaves_its_browser_and_the_next_launch_sweeps_the_profile() {
    let world = World::new();
    install(&world, "chromium", FAKE_BROWSER);
    // The browser gets the engine's environment.
    let engine = world.start_engine(&[("FAKE_BROWSER_HANG", Path::new("1"))], &[]);
    let pid = engine["pid"]
        .as_u64()
        .unwrap_or_else(|| panic!("no pid in {engine:#}"));
    let engine_port: u16 = engine["listener"]
        .as_str()
        .and_then(|l| l.parse::<std::net::SocketAddr>().ok())
        .map_or_else(|| panic!("no listener in {engine:#}"), |a| a.port());
    // Before the kill the engine really does listen there (the check below
    // would pass vacuously on a wrong port otherwise).
    assert!(pid_listens_on(pid, engine_port), "{engine:#}");

    let mut client: Child = world
        .command(&["browser", "--headless", "https://fake.test/", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("browser");
    let lines = LineReader::spawn(client.stdout.take().expect("stdout"));
    let launched: Value =
        serde_json::from_str(&lines.expect_line_before(Instant::now() + GUARD, "the launch line"))
            .expect("json");
    let profile = PathBuf::from(launched["profile"].as_str().expect("profile"));
    let browser_pid = launched["pid"].as_u64().expect("browser pid");
    wait_for("the browser to navigate", || {
        browser_runs(&world)
            .first()
            .is_some_and(|r| r.join("navigated").exists())
    });

    let killed = Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .status()
        .expect("kill");
    assert!(killed.success());
    let run = browser_runs(&world).remove(0);
    wait_for("the browser to see its pipe close", || {
        run.join("orphaned").exists()
    });
    // The kernel closes a dying process's descriptors in turn, so the pipe
    // is seen closed before the listener is. Look at the listener only
    // once the engine has really exited: every thread gone or a zombie
    // (bn-35lx: a zombie leader alone is not enough, its other threads
    // can still hold the listener).
    wait_for("the killed engine to exit", || {
        fs::read_dir(format!("/proc/{pid}/task")).map_or(true, |tasks| {
            tasks.flatten().all(|task| {
                fs::read_to_string(task.path().join("stat")).map_or(true, |stat| {
                    stat.rsplit(") ")
                        .next()
                        .is_some_and(|r| r.starts_with('Z') || r.starts_with('X'))
                })
            })
        })
    });
    // The engine has exited, so it holds no listener. Checked by socket
    // identity, with no connect: the freed port may already belong to
    // another test's engine, which would answer.
    assert!(
        !pid_listens_on(pid, engine_port),
        "the dead engine's proxy port is still listened on by it"
    );
    let status = client.wait().expect("client");
    assert!(!status.success(), "the client of a killed engine succeeded");

    // What is left: the browser (alive) and its profile.
    assert!(
        Path::new(&format!("/proc/{browser_pid}")).exists(),
        "the orphan exited"
    );
    assert!(profile.exists(), "the profile is gone already");

    // The next launch (a new engine) sweeps the dead engine's profile.
    let out = world.run(&["browser", "--headless", "https://fake.test/", "--json"]);
    assert_eq!(code(&out), 0, "{}\n{}", stdout(&out), stderr(&out));
    assert!(!profile.exists(), "the stale profile was not swept");
    assert_eq!(fs::read_dir(world.profiles()).expect("profiles").count(), 0);
    world.engine_gone();
    let _ = Command::new("kill")
        .args(["-KILL", &browser_pid.to_string()])
        .status();
    world.assert_no_leftovers();
}
