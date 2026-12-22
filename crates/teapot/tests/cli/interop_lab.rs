//! Real headless Chromium through teapot (bn-3mn), `#[ignore]`d: run with
//! `cargo test -p teapot --test cli interop_lab -- --ignored --nocapture`
//! (or `scripts/interop/chromium.sh`).
//!
//! # A private network
//!
//! Without a pass teapot relays whatever the browser asks for, and Chromium
//! asks for some Google hosts on its own (spike 5: accounts.google.com,
//! android.clients.google.com). So the run happens where nothing can leave
//! the machine: a private user, network, PID and mount namespace with only
//! loopback up, made unprivileged with `unshare`:
//!
//! ```text
//! host (this test)
//!  └ unshare -Urnpm --fork --kill-child --mount-proc sh lab.sh
//!     └ mount --bind LAB/mnt /mnt; ip link set lo up
//!       unshare -U --map-user=UID role                         uid UID again
//!        ├ HTTP/1.1 testbed (127.0.0.1) and a decoy testbed
//!        ├ UDP sinks for STUN and for the Alt-Svc QUIC port
//!        └ teapot proxy start / browser --headless ... / proxy stop
//! ```
//!
//! In the role's user namespace only UID is mapped, so `/` and `/tmp` belong to
//! nobody it knows, and teapot refuses a temp directory for the browser there.
//! The one in the profile must do, and its path has a limit (62 bytes) that the
//! lab directory's own path is over. So the cache directory is `/mnt/XXXXXX`,
//! a directory of the lab bound to `/mnt` in the lab's mount namespace
//! (bn-ljjd8): the mount ends with the namespace, however the run ends.
//!
//! The PID namespace ends everything when the role ends (an orphaned
//! browser included). The role writes what it saw to `result.json`; this
//! test asserts on it and then checks that no process and no profile is left.
//!
//! # What is checked
//!
//! - HTTPS (and plain HTTP by a pinned name) loads with no certificate error
//!   and is captured; the sandbox is on (seccomp 2); the Chromium build is
//!   recorded.
//! - The broad lab uses HTTP/1.1 between Chromium and teapot and between
//!   teapot and the testbed. A separate lab verifies HTTP/2 on both legs.
//! - A WebSocket page works over `ws://` and `wss://`, and its messages are
//!   captured (`ws_messages`).
//! - An 8 MiB streamed response and a download work and are captured whole.
//! - A service worker's own fetch goes through the proxy.
//! - `Alt-Svc: h3`: no UDP reaches the advertised port and every fetch is
//!   `http/1.1` (QUIC off).
//! - WebRTC with a loopback STUN server: no datagram reaches it.
//! - A pinned name the browser cannot resolve loads: names are resolved by
//!   the proxy (the browser's resolver rule maps every name to nothing).
//! - Loopback targets are proxied, and no request reached the testbed or
//!   the decoy (which the page points at by preconnect, image, beacon and
//!   `no-cors` fetch) without teapot recording it.
//! - bn-2bfz: every request arrives on the browser session's own listener;
//!   idle for a minute and while browsing, nothing is dialled for a host the
//!   test did not navigate to, and each of the browser's own requests is a
//!   refused flow tagged `browser-own`. A table host browsed to
//!   (`accounts.google.com`, pinned to the testbed): a page on it loads, and
//!   the browser's own path on it (`/ListAccounts`) is refused inside
//!   interception, and no request on a path the table refuses reaches the
//!   testbed in the whole run (bn-2xy6: counted by request line at the
//!   testbed, so the tab's `/favicon.ico` for the refusal page, which is
//!   page traffic, is not taken for an own call; it must be a relayed flow).
//! - SIGKILL to the engine while the browser polls: what is left, that no
//!   request reaches the testbed after the proxy is gone (no direct
//!   fallback), the proxy port refuses, and the next launch sweeps the
//!   profile.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_engine::browser::gate::SANDBOX_UNVERIFIED;

/// The tag of a flow whose request as sent is a lower bound: more than the
/// record may have crossed (`relay::http1::sent::LOWER_BOUND_TAG`).
const SENT_LOWER_BOUND: &str = "request-sent-lower-bound";
use teapot_test_support::facility::{Facility, has, needs};
use teapot_test_support::pipe::{Line, LineReader};
use teapot_testbed::server::{Options, Testbed};

use crate::exit_codes::{code, stderr, stdout};
use crate::interop::{GUARD, World, json_lines, pid_listens_on, wait_for};
use teapot_test_support::sock::bounded;

/// Set to `interop-lab` in the role process.
const ROLE_ENV: &str = "TEAPOT_INTEROP_ROLE";

const HTTP2_PAGE: &str = "/interop/page?client=chromium-h2";

/// Hang guard for the whole lab run.
const RUN_GUARD: Duration = Duration::from_secs(600);

/// How long the orphan is watched after the engine is killed (a window for
/// it to try, not an assertion on time).
const ORPHAN_WATCH: Duration = Duration::from_secs(4);

/// Where Playwright keeps its browsers for this user.
fn playwright_dir() -> Option<PathBuf> {
    std::env::var_os("PLAYWRIGHT_BROWSERS_PATH")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache/ms-playwright")))
}

/// The newest Playwright Chromium, as teapot's discovery finds it.
fn chromium() -> Option<PathBuf> {
    let dir = playwright_dir()?;
    let env = teapot_core::dirs::Env::new()
        .with("PLAYWRIGHT_BROWSERS_PATH", &dir)
        .with("PATH", std::env::var_os("PATH").unwrap_or_default());
    teapot_engine::browser::discover::discover(&env).map(|f| f.executable)
}

/// Whether the lab can run here: a Chromium and unprivileged user, network,
/// PID and mount namespaces. Missing ones skip, or fail under
/// `TEAPOT_REQUIRE_ALL_TESTS=1` and `just browser-tests` (bn-1ct1r).
fn lab_runs_here() -> bool {
    let browser = chromium().ok_or_else(|| "no Chromium found (PATH or Playwright's)".to_owned());
    needs(Facility::Chromium, browser).is_some() && has(Facility::PidNamespaces)
}

/// Where the lab directory's `mnt` is bound in the lab's mount namespace.
const LAB_MOUNT: &str = "/mnt"; // skip-guard: a mount point, covered only inside the lab

/// The lab's own name under [`LAB_MOUNT`]: the random end of its directory.
fn lab_id(dir: &Path) -> &str {
    dir.file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.rsplit('-').next())
        .expect("a lab directory NAME-XXXXXX")
}

/// `XDG_CACHE_HOME` in the lab: short, and naming this lab only.
fn lab_cache(dir: &Path) -> PathBuf {
    Path::new(LAB_MOUNT).join(lab_id(dir))
}

/// Fails, with the reason, when the lab's mount would hide a file it needs.
fn assert_not_covered(needed: &[Option<&Path>]) {
    for path in needed.iter().flatten() {
        assert!(
            !path.starts_with(LAB_MOUNT),
            "the lab mounts over {LAB_MOUNT}, which holds {}",
            path.display()
        );
    }
}

/// After the lab, on the host: no process names the lab's directory or its
/// cache, and no browser profile is left.
fn assert_nothing_left(dir: &Path) {
    for path in [dir, &lab_cache(dir)] {
        teapot_test_support::procs::wait_none_left(path, GUARD)
            .expect("no process of the lab is left");
    }
    let cache = dir.join("mnt").join(lab_id(dir)).join("teapot");
    let profiles = cache.join("browser-profiles");
    // The browser ran, so its directory is there: the lab used this cache.
    let left = fs::read_dir(&profiles)
        .unwrap_or_else(|e| panic!("{}: {e}", profiles.display()))
        .count();
    assert_eq!(left, 0, "profiles left in {}", profiles.display());
}

fn id_of(flag: &str) -> String {
    let out = Command::new("id").arg(flag).output().expect("id");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn quote(args: &[OsString]) -> String {
    args.iter()
        .map(|a| teapot_api::shell::word(&a.to_string_lossy()))
        .collect::<Vec<_>>()
        .join(" ")
}

/// True when `unshare` with `outer` creates a pid namespace: `--pid` (or
/// `--pid=...`), or a short flag group holding `p` (such as `-Urnpm`).
fn creates_pid_namespace(outer: &[&str]) -> bool {
    outer.iter().any(|arg| {
        *arg == "--pid"
            || arg.starts_with("--pid=")
            || (arg.starts_with('-') && !arg.starts_with("--") && arg.contains('p'))
    })
}

/// bn-1zne: only the namespaced labs drop the test owner.
#[test]
fn only_a_lab_in_a_pid_namespace_drops_the_test_owner() {
    let namespaced = ["-Urnpm", "--fork", "--kill-child", "--mount-proc"];
    assert!(creates_pid_namespace(&namespaced), "chromium, chromium-h2");
    assert!(
        !creates_pid_namespace(&["-Urnm", "--kill-child"]),
        "playpen"
    );
    assert!(creates_pid_namespace(&["--pid", "--fork"]));
    assert!(creates_pid_namespace(&["--pid=/proc/1/ns/pid"]));
    assert!(!creates_pid_namespace(&["--propagation", "private"]));
}

/// Runs `entry` of this binary as a role in a fresh lab directory under
/// `name`, inside a private network; returns the directory once the role
/// wrote `result.json`. `outer` must make a mount namespace (`-m`), where the
/// lab's cache directory is mounted ([`lab_cache`]).
pub fn run_lab(
    name: &str,
    entry: &str,
    outer: &[&str],
    inner_script: impl FnOnce(&dyn Fn(&str) -> String) -> String,
) -> PathBuf {
    let base = Path::new(env!("CARGO_TARGET_TMPDIR")).join("interop-lab");
    fs::create_dir_all(&base).expect("mkdir");
    let dir = tempfile::Builder::new()
        .prefix(&format!("{name}-"))
        .tempdir_in(&base)
        .expect("tempdir")
        .keep();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod");
    fs::create_dir_all(dir.join("mnt").join(lab_id(&dir))).expect("cache dir");
    let exe = teapot_test_support::test_binary();
    assert_not_covered(&[Some(&dir), Some(&exe), chromium().as_deref()]);
    // bn-2sce: each role is bound to this test, except in a pid namespace,
    // where this test's pid means nothing (there `unshare --kill-child` and
    // the namespace's init end the roles).
    let bound = !creates_pid_namespace(outer);
    let role_of = |entry: &str| {
        let mut argv: Vec<OsString> = Vec::new();
        if bound {
            argv.push("env".into());
            argv.push(
                format!(
                    "{}={}",
                    teapot_test_support::PARENT_ENV,
                    teapot_test_support::binding(entry)
                )
                .into(),
            );
        }
        argv.extend([
            exe.clone().into(),
            "--exact".into(),
            entry.into(),
            "--ignored".into(),
            "--nocapture".into(),
            "--test-threads=1".into(),
            dir.clone().into(),
        ]);
        quote(&argv)
    };
    let role = role_of(entry);
    let inner_script = inner_script(&role_of);
    let script = format!(
        // Not `exec`: the shell stays, so its EXIT trap (the playpen lab's
        // origin) runs, and in a PID namespace it is init and reaps.
        // The mount is in the namespace `outer` made, never on the host.
        "set -eu\nmount --bind {} {LAB_MOUNT}\n{inner_script}\nunshare -U --map-user={} --map-group={} {role}\n",
        quote(&[dir.join("mnt").into()]),
        id_of("-u"),
        id_of("-g"),
    );
    fs::write(dir.join("lab.sh"), script).expect("script");
    let mut command = Command::new("unshare");
    command
        .args(outer)
        .arg("sh")
        .arg(dir.join("lab.sh"))
        .current_dir(&dir)
        .env(ROLE_ENV, "lab")
        // `role_of` binds each role; nothing ambient.
        .env_remove(teapot_test_support::PARENT_ENV);
    // bn-1zne: in a pid namespace no owner can be resolved (teapot would
    // refuse to run), and `unshare --kill-child` with the namespace's init
    // ends the lab. Without one, the lab's teapot is watched: this test, by
    // its explicit pid.
    // Without a pidfd (Linux before 5.3) no owner can be watched: none is
    // set, as before bn-1zne.
    if creates_pid_namespace(outer) || !teapot_engine::test_owner::pidfd_supported() {
        command.env_remove(teapot_engine::test_owner::TEST_OWNER_ENV);
    } else {
        command.env(
            teapot_engine::test_owner::TEST_OWNER_ENV,
            std::process::id().to_string(),
        );
    }
    let mut child = command
        .env("TEAPOT_INTEROP_DIR", &dir)
        .env(
            "PLAYWRIGHT_BROWSERS_PATH",
            playwright_dir().unwrap_or_default(),
        )
        .stdin(Stdio::null())
        .stdout(fs::File::create(dir.join("lab.out")).expect("log"))
        .stderr(fs::File::create(dir.join("lab.err")).expect("log"))
        .spawn()
        .expect("unshare");
    let began = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break status;
        }
        if began.elapsed() > RUN_GUARD {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the lab run did not end: see {}", dir.display());
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let log = |f: &str| fs::read_to_string(dir.join(f)).unwrap_or_default();
    eprintln!("--- lab.err (tail)\n{}", tail(&log("lab.err"), 4000));
    assert!(
        dir.join("result.json").exists(),
        "the role wrote no result ({status}); see {}\n{}",
        dir.display(),
        tail(&log("lab.err"), 4000)
    );
    dir
}

fn tail(text: &str, n: usize) -> &str {
    let cut = text.len().saturating_sub(n);
    let cut = (cut..text.len())
        .find(|i| text.is_char_boundary(*i))
        .unwrap_or(text.len());
    &text[cut..]
}

/// The lab directory when this process is the role.
pub fn role_dir() -> Option<PathBuf> {
    let dir = (std::env::var_os(ROLE_ENV)? == "lab")
        .then(|| std::env::args_os().last().map(PathBuf::from))
        .flatten()?;
    // A role must not outlive the test that started it (bn-2sce).
    teapot_test_support::exit_with_parent();
    Some(dir)
}

/// Counts datagrams arriving on a loopback UDP port until stopped.
struct UdpSink {
    addr: SocketAddr,
    count: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl UdpSink {
    fn start() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("udp");
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .expect("timeout");
        let addr = socket.local_addr().expect("addr");
        let count = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (c, s) = (Arc::clone(&count), Arc::clone(&stop));
        let thread = std::thread::spawn(move || {
            let mut buf = [0_u8; 2048];
            while !s.load(Ordering::SeqCst) {
                if socket.recv_from(&mut buf).is_ok() {
                    c.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        Self {
            addr,
            count,
            stop,
            thread: Some(thread),
        }
    }

    fn finish(mut self) -> u64 {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        self.count.load(Ordering::SeqCst)
    }
}

/// One `teapot browser --headless URL` run: what the command said.
fn browse(world: &World, url: &str) -> Value {
    browse_for(world, url, 60)
}

/// [`browse`] with a page load timeout of `timeout` seconds.
fn browse_for(world: &World, url: &str, timeout: u64) -> Value {
    let timeout = timeout.to_string();
    let out = world
        .command(&[
            "browser",
            "--headless",
            url,
            "--timeout",
            &timeout,
            "--json",
        ])
        // For an engine this command starts itself.
        .env(
            "PLAYWRIGHT_BROWSERS_PATH",
            playwright_dir().unwrap_or_default(),
        )
        .env("SSL_CERT_FILE", world.root().join("testbed-ca.pem"))
        .output()
        .expect("browser");
    let result = json_lines(&stdout(&out))
        .pop()
        .map_or(Value::Null, |v| v["browser"].clone());
    json!({
        "url": url,
        "exit": code(&out),
        "title": result["page"]["title"],
        "href": result["page"]["href"],
        "error": result["page"]["error"],
        "sandbox_verified": result["sandbox"]["verified"],
        "profile_removed": result["profile_removed"],
        "stderr": tail(&stderr(&out), 2000),
    })
}

/// Rows of `sql`, whose one column is a `json_array(...)` of the values.
fn query_rows(dir: &teapot_store::project::ProjectDir, sql: &str) -> Vec<Value> {
    let conn = teapot_store::open::open_read(dir).expect("open");
    let mut stmt = conn.prepare(sql).expect("prepare");
    stmt.query_map([], |r| r.get::<_, String>(0))
        .expect("query")
        .map(|r| serde_json::from_str(&r.expect("row")).expect("json row"))
        .collect()
}

/// Requests per listener port, as the testbed saw them.
fn requests_by_port(testbed: &Testbed) -> Value {
    let mut out = serde_json::Map::new();
    for c in testbed.recorder().connections() {
        let e = out.entry(c.local.port().to_string()).or_insert(json!(0));
        *e = json!(e.as_u64().unwrap_or(0) + c.requests);
    }
    Value::Object(out)
}

/// The request lines (`METHOD target`) per listener port, as the testbed
/// saw them; a connection whose lines were not all kept adds a line that no
/// flow can match, so the check below fails rather than guesses.
fn targets_by_port(testbed: &Testbed) -> Value {
    let mut out = serde_json::Map::new();
    for c in testbed.recorder().connections() {
        let e = out.entry(c.local.port().to_string()).or_insert(json!([]));
        let list = e.as_array_mut().expect("targets");
        list.extend(c.targets.iter().map(|t| json!(t)));
        let kept = c.targets.len() as u64;
        if c.requests > kept {
            list.push(json!(format!(
                "({} request lines on connection {} not kept)",
                c.requests - kept,
                c.id
            )));
        }
    }
    Value::Object(out)
}

/// bn-4ouw: checks, request line by request line (`METHOD target`, counted
/// with duplicates), that what reached the testbed is what teapot recorded.
/// `recorded` are the request lines of the flows that may have reached it;
/// `cut` the lines of those among them the sandbox gate cut, whose bytes may
/// or may not have arrived; `unwritten` (bn-9zj7) the lines of those among
/// them that record no request byte written, which need not have arrived.
/// For every line the testbed saw it between the recorded count less the
/// cut and unwritten counts and the recorded count: a request that did not
/// arrive never hides an arrival teapot did not record, as it could if only
/// the totals were compared.
fn check_request_lines(
    seen: &[String],
    recorded: &[String],
    cut: &[String],
    unwritten: &[String],
) -> Result<(), String> {
    use std::collections::BTreeMap;
    let count = |lines: &[String]| {
        let mut m: BTreeMap<String, u64> = BTreeMap::new();
        for l in lines {
            *m.entry(l.clone()).or_default() += 1;
        }
        m
    };
    let (seen, recorded, cut, unwritten) =
        (count(seen), count(recorded), count(cut), count(unwritten));
    let mut wrong = Vec::new();
    let mut lines: std::collections::BTreeSet<&String> = seen.keys().collect();
    lines.extend(recorded.keys());
    for line in lines {
        let s = seen.get(line).copied().unwrap_or(0);
        let r = recorded.get(line).copied().unwrap_or(0);
        let c = cut.get(line).copied().unwrap_or(0).min(r);
        let u = unwritten.get(line).copied().unwrap_or(0).min(r - c);
        if !(r - c - u..=r).contains(&s) {
            wrong.push(format!(
                "{line}: the testbed saw {s}, teapot recorded {r} ({c} of them cut by the sandbox gate, \
                 {u} with no request byte written)"
            ));
        }
    }
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(wrong.join("; "))
    }
}

#[test]
fn a_cut_that_did_not_arrive_never_hides_an_unrecorded_arrival() {
    let lines = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let recorded = lines(&["GET /page", "GET /favicon.ico", "GET /page"]);
    let cut = lines(&["GET /favicon.ico"]);
    // Everything arrived, or all but the cut one: both hold.
    check_request_lines(&recorded, &recorded, &cut, &[]).expect("all arrived");
    check_request_lines(&lines(&["GET /page", "GET /page"]), &recorded, &cut, &[])
        .expect("the cut one did not arrive");
    // The cut request did not arrive, and a request teapot did not record
    // did: the totals agree (3 of 3), the lines do not.
    let seen = lines(&["GET /page", "GET /page", "GET /secret"]);
    let err = check_request_lines(&seen, &recorded, &cut, &[]).expect_err("an unrecorded arrival");
    assert!(
        err.contains("GET /secret: the testbed saw 1, teapot recorded 0"),
        "{err}"
    );
    // A duplicate the testbed saw once more than teapot recorded fails too.
    let seen = lines(&["GET /page", "GET /page", "GET /page"]);
    assert!(check_request_lines(&seen, &recorded, &cut, &[]).is_err());
    // An uncut flow whose request did not arrive fails.
    assert!(check_request_lines(&lines(&["GET /favicon.ico"]), &recorded, &cut, &[]).is_err());
}

#[test]
fn a_flow_with_no_request_byte_written_need_not_arrive_and_hides_no_arrival() {
    let lines = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    // bn-9zj7 (CI run 48204859170): five /favicon.ico flows, three cut by
    // the sandbox gate, one that wrote no request byte (the browser ended
    // while it waited for its upstream connection), and the testbed saw one.
    let recorded = lines(&[
        "GET /page",
        "GET /favicon.ico",
        "GET /favicon.ico",
        "GET /favicon.ico",
        "GET /favicon.ico",
        "GET /favicon.ico",
    ]);
    let cut = lines(&["GET /favicon.ico", "GET /favicon.ico", "GET /favicon.ico"]);
    let unwritten = lines(&["GET /favicon.ico"]);
    let seen = lines(&["GET /page", "GET /favicon.ico"]);
    // Without the unwritten flow the bound fails, as it did on CI.
    let err = check_request_lines(&seen, &recorded, &cut, &[]).expect_err("one short");
    assert!(
        err.contains("GET /favicon.ico: the testbed saw 1, teapot recorded 5"),
        "{err}"
    );
    check_request_lines(&seen, &recorded, &cut, &unwritten).expect("the unwritten one");
    // It may still have arrived (its record held back at a cancel): all
    // five arriving holds too.
    let all = lines(&[
        "GET /page",
        "GET /favicon.ico",
        "GET /favicon.ico",
        "GET /favicon.ico",
        "GET /favicon.ico",
        "GET /favicon.ico",
    ]);
    check_request_lines(&all, &recorded, &cut, &unwritten).expect("all arrived");
    // A written, uncut flow must still arrive: with none of the five seen,
    // the one written and uncut favicon is missing.
    let err = check_request_lines(&lines(&["GET /page"]), &recorded, &cut, &unwritten)
        .expect_err("the written one is missing");
    assert!(err.contains("GET /favicon.ico: the testbed saw 0"), "{err}");
    // Never more than recorded: an unwritten flow hides no other arrival,
    // and no sixth favicon.
    let mut more = all.clone();
    more.push("GET /secret".to_owned());
    let err = check_request_lines(&more, &recorded, &cut, &unwritten).expect_err("unrecorded");
    assert!(
        err.contains("GET /secret: the testbed saw 1, teapot recorded 0"),
        "{err}"
    );
    let mut sixth = all;
    sixth.push("GET /favicon.ico".to_owned());
    assert!(check_request_lines(&sixth, &recorded, &cut, &unwritten).is_err());
    // An unwritten count larger than what is left after the cut never
    // lowers the bound below zero or past another line.
    check_request_lines(
        &lines(&["GET /page"]),
        &lines(&["GET /page"]),
        &[],
        &lines(&["GET /page", "GET /page"]),
    )
    .expect("clamped");
}

/// The request lines (`METHOD target`) the testbed parsed in `after` that it
/// had not parsed in `before` (two snapshots of one recorder).
fn targets_since(
    before: &[teapot_testbed::server::ConnRecord],
    after: &[teapot_testbed::server::ConnRecord],
) -> Vec<String> {
    let mut out = Vec::new();
    for conn in after {
        let seen = before
            .iter()
            .find(|b| b.id == conn.id)
            .map_or(0, |b| b.targets.len());
        out.extend(conn.targets.iter().skip(seen).cloned());
        let kept = conn.targets.len() as u64;
        if conn.requests > kept {
            out.push(format!(
                "({} more request lines on connection {} not kept)",
                conn.requests - kept,
                conn.id
            ));
        }
    }
    out
}

/// The request lines in `targets` whose path the own-traffic table refuses
/// on `host` (bn-2xy6: an own call that reached the origin).
fn own_calls_in(host: &str, targets: &[String]) -> Vec<String> {
    targets
        .iter()
        .filter(|t| {
            t.split_whitespace().nth(1).is_some_and(|target| {
                teapot_engine::browser::own_traffic::request_entry(host, target.as_bytes())
                    .is_some()
            })
        })
        .cloned()
        .collect()
}

/// The role: everything inside the private network.
#[test]
#[ignore = "a role of interop_lab::real_chromium_in_a_private_network, run by it"]
fn role_browser_lab() {
    let Some(dir) = role_dir() else { return }; // skip-guard: a role: runs only when its test sets its variable
    let result = std::panic::catch_unwind(|| lab_body(&dir));
    let value = match result {
        Ok(v) => v,
        Err(e) => {
            json!({"panic": e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_owned()))})
        }
    };
    fs::write(dir.join("result.json"), value.to_string()).expect("result");
}

/// The role for the focused real-Chromium HTTP/2 acceptance test.
#[test]
#[ignore = "a role of interop_lab::real_chromium_http2_in_a_private_network"]
fn role_http2_browser_lab() {
    let Some(dir) = role_dir() else { return }; // skip-guard: a role: runs only when its test sets its variable
    let result = std::panic::catch_unwind(|| http2_lab_body(&dir));
    let value = match result {
        Ok(v) => v,
        Err(e) => {
            json!({"panic": e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_owned()))})
        }
    };
    fs::write(dir.join("result.json"), value.to_string()).expect("result");
}

fn http2_lab_body(dir: &Path) -> Value {
    let runtime = tempfile::Builder::new()
        .prefix("tpi-h2-")
        .tempdir()
        .expect("runtime dir");
    let world = World::at(dir)
        .with_runtime(runtime.path())
        .with_cache(&lab_cache(dir));
    let chrome = chromium().expect("chromium");
    // skip-guard: a version for the lab's report
    let version = Command::new(&chrome).arg("--version").output().map_or_else(
        |_| String::new(),
        |output| String::from_utf8_lossy(&output.stdout).trim().to_owned(),
    );
    let testbed = Testbed::start_with(Options {
        offer_h2: true,
        ..Options::default()
    })
    .expect("HTTP/2 testbed");
    let ca = dir.join("testbed-ca.pem");
    fs::write(&ca, testbed.ca_pem()).expect("write testbed CA");
    let pw = playwright_dir().expect("playwright");
    world.config("[proxy]\nport = 0\nhttp2 = true\n");
    world.start_engine(
        &[("SSL_CERT_FILE", &ca), ("PLAYWRIGHT_BROWSERS_PATH", &pw)],
        &[],
    );
    let page = browse(
        &world,
        &format!("https://{}{HTTP2_PAGE}", testbed.https_addr()),
    );
    world.stop_engine();
    assert_eq!(page["exit"], 0, "browser run failed: {page:#}");
    assert_eq!(
        page["error"],
        Value::Null,
        "browser navigation failed: {page:#}"
    );

    let listed = world.run(&["flows", "list", "proto:h2", "--json"]);
    assert_eq!(code(&listed), 0, "{}", stderr(&listed));
    let list = json_lines(&stdout(&listed)).pop().expect("h2 list JSON");
    let rows = list["flows"].as_array().expect("flow rows");
    let page_id = rows
        .iter()
        .find(|row| row["path"] == "/interop/page")
        .and_then(|row| row["id"].as_u64())
        .unwrap_or_else(|| panic!("no HTTP/2 page flow: {page:#}\n{list:#}"));
    let shown = world.run(&["flows", "show", &page_id.to_string(), "--json"]);
    assert_eq!(code(&shown), 0, "{}", stderr(&shown));
    let flow = json_lines(&stdout(&shown)).pop().expect("flow show JSON");
    let target = format!("GET {HTTP2_PAGE}");
    let page_alpn: Vec<_> = testbed
        .recorder()
        .connections()
        .iter()
        .filter(|connection| connection.tls && connection.targets.contains(&target))
        .map(|connection| connection.alpn.clone())
        .collect();
    let run = json!({
        "browser": page,
        "flow": flow["flow"],
        "page_alpn": page_alpn,
        "chromium": chrome.display().to_string(),
        "version": version,
    });
    testbed.shutdown();
    run
}

#[allow(
    clippy::too_many_lines,
    reason = "one lab run, step by step, reads best in one place"
)]
fn lab_body(dir: &Path) -> Value {
    let runtime = tempfile::Builder::new()
        .prefix("tpi-")
        .tempdir()
        .expect("runtime dir");
    fs::set_permissions(runtime.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
    let world = World::at(dir)
        .with_runtime(runtime.path())
        .with_cache(&lab_cache(dir));
    let chrome = chromium().expect("chromium");
    // skip-guard: a version for the lab's report
    let version = Command::new(&chrome).arg("--version").output().map_or_else(
        |_| String::new(),
        |o| String::from_utf8_lossy(&o.stdout).trim().to_owned(),
    );
    let testbed = Testbed::start().expect("HTTP/1.1 testbed");
    let decoy = Testbed::start().expect("decoy");
    let ca = dir.join("testbed-ca.pem");
    fs::write(&ca, testbed.ca_pem()).expect("ca");
    let pw = playwright_dir().expect("playwright");
    let stun = UdpSink::start();
    let quic = UdpSink::start();
    let (http, https) = (testbed.http_addr(), testbed.https_addr());
    let project = world.project();
    let out = world.run(&["projects", "init", project.to_str().expect("utf-8")]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    world.config("[proxy]\nport = 0\nhttp2 = false\n");
    // bn-2bfz: accounts.google.com is the testbed too, for the section
    // that browses a table host.
    for pin in [
        "interop.teapot.test=127.0.0.1",
        "accounts.google.com=127.0.0.1",
    ] {
        let out = world.run(&["hosts", "add", pin]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
    }
    let engine = world.start_engine(
        &[("SSL_CERT_FILE", &ca), ("PLAYWRIGHT_BROWSERS_PATH", &pw)],
        &[],
    );

    let cases = [
        (
            "https",
            format!("https://{https}/interop/page?decoy={}", decoy.http_addr()),
        ),
        (
            "http-by-name",
            format!("http://interop.teapot.test:{}/interop/page", http.port()),
        ),
        ("wss", format!("https://{https}/interop/ws")),
        ("ws", format!("http://{http}/interop/ws")),
        (
            "large",
            format!("https://{https}/interop/large?bytes=8388608"),
        ),
        ("sw", format!("https://{https}/interop/sw")),
        (
            "altsvc",
            format!("https://{https}/interop/altsvc?port={}", quic.addr.port()),
        ),
        (
            "webrtc",
            format!("https://{https}/interop/webrtc?stun={}", stun.addr),
        ),
    ];
    let mut runs = serde_json::Map::new();
    for (name, url) in &cases {
        let run = browse(&world, url);
        eprintln!("lab: {name}: {run}");
        runs.insert((*name).to_owned(), run);
    }
    // bn-2bfz: a browser left alone for a minute on a page that does nothing.
    let idle = browse_for(
        &world,
        &format!("https://{https}/interop/idle?ms=60000"),
        120,
    );
    eprintln!("lab: idle: {idle}");
    runs.insert("idle".to_owned(), idle);
    world.stop_engine();

    let project = world.dir();
    // The last column (bn-9zj7) is the length of the request head as sent
    // (`request_sent`): 0 when no request byte was recorded written.
    let flows = query_rows(
        &project,
        "SELECT json_array(f.id, f.state, coalesce(f.scheme,''), coalesce(f.host,''), coalesce(f.port,0), coalesce(f.path,''), coalesce(f.query,''), coalesce(f.status,0), \
         (SELECT body_observed FROM messages m WHERE m.flow_id = f.id AND m.kind = 'response'), \
         (SELECT body_completeness FROM messages m WHERE m.flow_id = f.id AND m.kind = 'response'), \
         (SELECT count(*) FROM ws_messages w WHERE w.flow_id = f.id), \
         (SELECT group_concat(tag) FROM flow_tags t WHERE t.flow_id = f.id), \
         coalesce(f.error,''), json_extract(f.connection, '$.server_addr'), \
         json_extract(f.connection, '$.listener_addr'), coalesce(f.method,''), \
         coalesce((SELECT length(m.raw_head) FROM messages m WHERE m.flow_id = f.id AND m.kind = 'request_sent'), 0)) FROM flows f ORDER BY f.id",
    );
    let ws_payloads = query_rows(
        &project,
        "SELECT json_array(w.flow_id, w.direction, w.opcode, lower(hex(coalesce(b.inline, '')))) FROM ws_messages w JOIN blobs b ON b.hash = w.payload_hash ORDER BY w.flow_id, w.seq",
    );
    let alpn: Vec<Value> = testbed
        .recorder()
        .connections()
        .iter()
        // bn-4ouw: a TLS connection that carried no request is left out.
        // When a session ends, teapot closes the browser's sandbox gate
        // before it ends the browser, and a dial for a late request (the
        // tab's `/favicon.ico`) can be cut mid-handshake: the testbed then
        // records a TLS connection with no ALPN and no request. Every
        // connection a request went over must have settled on HTTP/1.1.
        .filter(|c| c.tls && c.requests > 0)
        .map(|c| json!(c.alpn))
        .collect();
    let seen = requests_by_port(&testbed);
    let decoy_seen = requests_by_port(&decoy);
    let seen_lines = targets_by_port(&testbed);
    let decoy_seen_lines = targets_by_port(&decoy);
    let testbed_connections: Vec<Value> = testbed
        .recorder()
        .connections()
        .iter()
        .map(|c| {
            json!({"id": c.id, "peer": c.peer.to_string(), "local": c.local.port(), "tls": c.tls,
                "alpn": c.alpn, "requests": c.requests, "targets": c.targets,
                "bytes_in": c.bytes_in, "bytes_out": c.bytes_out,
                "peer_closed": c.peer_closed, "ended": c.ended})
        })
        .collect();

    // ---- bn-2bfz: a table host a person browses to (accounts.google.com,
    // pinned to the testbed; `--insecure` because the testbed's certificate
    // names localhost only). A page on it loads; the browser's own path on
    // it is refused inside interception and never reaches the testbed.
    world.start_engine(
        &[("SSL_CERT_FILE", &ca), ("PLAYWRIGHT_BROWSERS_PATH", &pw)],
        &["--insecure"],
    );
    let table_page = browse(
        &world,
        &format!("https://accounts.google.com:{}/interop/page", https.port()),
    );
    let before_own = testbed.recorder().connections();
    let table_path = browse(
        &world,
        &format!(
            "https://accounts.google.com:{}/ListAccounts?gpsia=1",
            https.port()
        ),
    );
    // bn-2xy6: what reached the testbed while the own path was browsed, by
    // request line. The browser also asks for the page's `/favicon.ico` (the
    // refusal is a page it shows): that is the tab's own request to the
    // host the person browsed to, relayed like any page request.
    let during_own_path = targets_since(&before_own, &testbed.recorder().connections());
    world.stop_engine();
    let table_flows = query_rows(
        &project,
        "SELECT json_array(f.id, f.state, coalesce(f.path,''), coalesce(f.status,0), \
         (SELECT group_concat(tag) FROM flow_tags t WHERE t.flow_id = f.id), \
         json_extract(f.connection, '$.server_addr'), f.method, coalesce(f.query,'')) \
         FROM flows f WHERE f.host = 'accounts.google.com' ORDER BY f.id",
    );

    // ---- SIGKILL to the engine while the browser polls.
    let engine2 = world.start_engine(
        &[("SSL_CERT_FILE", &ca), ("PLAYWRIGHT_BROWSERS_PATH", &pw)],
        &[],
    );
    let engine_pid = engine2["pid"].as_u64().expect("pid");
    let listener: SocketAddr = engine2["listener"]
        .as_str()
        .expect("listener")
        .parse()
        .expect("addr");
    let mut client = world
        .command(&[
            "browser",
            "--headless",
            &format!("https://{https}/interop/poll?interval_ms=200"),
            "--timeout",
            "120",
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("browser");
    let lines = LineReader::spawn(client.stdout.take().expect("stdout"));
    let launched: Value = match lines.recv_until(Instant::now() + GUARD) {
        Line::Text(line) => serde_json::from_str(&line).unwrap_or(Value::Null),
        _ => Value::Null,
    };
    let profile = PathBuf::from(launched["profile"].as_str().unwrap_or("/nonexistent"));
    let browser_pid = launched["pid"].as_u64().unwrap_or(0);
    let ticks_before = testbed.recorder().request_count();
    wait_for("the page to poll through the proxy", || {
        testbed.recorder().request_count() >= ticks_before + 5
    });
    let killed = Command::new("kill")
        .args(["-KILL", &engine_pid.to_string()])
        .status()
        // skip-guard: the kill is the test step; its result is reported
        .is_ok_and(|s| s.success());
    let _ = client.wait();
    let at_kill = testbed.recorder().request_count();
    let watch_began = Instant::now();
    // The role is PID 1 of the lab's PID namespace, so an orphan that
    // exits stays a zombie here: "gone" is absent or state Z.
    let gone = || {
        fs::read_to_string(format!("/proc/{browser_pid}/stat")).map_or(true, |s| {
            s.rsplit_once(')')
                .is_some_and(|(_, r)| r.trim_start().starts_with('Z'))
        })
    };
    let mut browser_exited_by_itself = false;
    while watch_began.elapsed() < ORPHAN_WATCH {
        browser_exited_by_itself |= gone();
        std::thread::sleep(Duration::from_millis(100));
    }
    let after_watch = testbed.recorder().request_count();
    let left_processes: Vec<String> = teapot_test_support::procs::mentioning(&profile)
        .into_iter()
        .map(|(pid, line)| format!("{pid}: {}", tail(&line, 160)))
        .collect();
    // Whether the killed engine still holds its proxy listener, by socket
    // identity and with no connect: the freed port may already belong to
    // another test's engine, which would answer. Wait until every thread of
    // the engine is gone or a zombie first (a zombie leader alone can still
    // have threads holding the listener).
    let engine_exited = || {
        fs::read_dir(format!("/proc/{engine_pid}/task")).map_or(true, |tasks| {
            tasks.flatten().all(|task| {
                fs::read_to_string(task.path().join("stat")).map_or(true, |stat| {
                    stat.rsplit(") ")
                        .next()
                        .is_some_and(|r| r.starts_with('Z') || r.starts_with('X'))
                })
            })
        })
    };
    wait_for("the killed engine to exit", engine_exited);
    let proxy_after = if pid_listens_on(engine_pid, listener.port()) {
        "connected"
    } else {
        "closed"
    };
    // skip-guard: the product's own profile directory
    let profile_left = profile.exists();
    let swept_run = browse(&world, &format!("https://{https}/interop/page"));
    // skip-guard: the product's own profile directory
    let profile_after_next_launch = profile.exists();
    teapot_test_support::procs::kill_mentioning(&profile);
    world.engine_gone();

    let stun_count = stun.finish();
    let quic_count = quic.finish();
    let decoy_port = decoy.http_addr().port();
    // bn-2xy6: over the whole run (every section), the request lines that
    // reached the testbed on a path the table refuses on the table host.
    // Only the table-host section's names point there, and nothing else in
    // the lab asks for such a path, so any one of them is an own call that
    // left teapot.
    let own_reached = own_calls_in(
        "accounts.google.com",
        &targets_since(&[], &testbed.recorder().connections()),
    );
    testbed.shutdown();
    decoy.shutdown();
    json!({
        "chromium": chrome.display().to_string(),
        "version": version,
        "engine_listener": engine["listener"],
        "ports": {"http": http.port(), "https": https.port(), "decoy": decoy_port},
        "runs": runs,
        "flows": flows,
        "ws_payloads": ws_payloads,
        "alpn": alpn,
        "testbed_requests": seen,
        "testbed_request_lines": seen_lines,
        "decoy_request_lines": decoy_seen_lines,
        "testbed_connections": testbed_connections,
        "decoy_requests": decoy_seen,
        "stun_datagrams": stun_count,
        "quic_datagrams": quic_count,
        "table_host": {
            "page": table_page,
            "own_path": table_path,
            "own_path_reached_testbed": own_reached.len(),
            "own_calls_at_testbed": own_reached,
            "reached_during_own_path": during_own_path,
            "flows": table_flows,
        },
        "orphan": {
            "killed": killed,
            "browser_pid": browser_pid,
            "requests_at_kill": at_kill,
            "requests_after_watch": after_watch,
            "browser_exited_by_itself": browser_exited_by_itself,
            "left_processes": left_processes,
            "proxy_after": proxy_after,
            "profile_left": profile_left,
            "next_launch": swept_run,
            "profile_after_next_launch": profile_after_next_launch,
        },
    })
}

fn flows_where<'a>(result: &'a Value, f: impl Fn(&[Value]) -> bool + 'a) -> Vec<&'a Vec<Value>> {
    result["flows"]
        .as_array()
        .expect("flows")
        .iter()
        .filter_map(Value::as_array)
        .filter(|r| f(r))
        .collect()
}

#[test]
#[ignore = "drives a real Chromium in a private network namespace"]
#[allow(
    clippy::too_many_lines,
    reason = "every check of one lab run, in the order of the module docs"
)]
fn real_chromium_in_a_private_network() {
    if !lab_runs_here() {
        return;
    }
    let dir = run_lab(
        "chromium",
        "interop_lab::role_browser_lab",
        &["-Urnpm", "--fork", "--kill-child", "--mount-proc"],
        |_| "ip link set lo up".to_owned(),
    );
    let result: Value =
        serde_json::from_str(&fs::read_to_string(dir.join("result.json")).expect("result"))
            .expect("json");
    fs::write(dir.join("result.pretty.json"), format!("{result:#}")).expect("pretty");
    assert_eq!(result["panic"], Value::Null, "the role failed: {result:#}");
    eprintln!(
        "Chromium used: {} ({})",
        result["version"], result["chromium"]
    );
    eprintln!("full result: {}", dir.join("result.pretty.json").display());
    assert!(
        result["version"]
            .as_str()
            .is_some_and(|v| v.contains("Chrom")),
        "{result:#}"
    );

    let runs = &result["runs"];
    let title = |name: &str| runs[name]["title"].as_str().unwrap_or("").to_owned();
    for (name, run) in runs.as_object().expect("runs") {
        assert_eq!(run["exit"], 0, "{name}: {run:#}");
        assert_eq!(run["error"], Value::Null, "{name}: {run:#}");
        assert_eq!(run["sandbox_verified"], true, "{name}: {run:#}");
        assert_eq!(run["profile_removed"], true, "{name}: {run:#}");
    }
    // HTTPS with teapot's CA by key pin, HTTP/1.1 on both sides.
    assert!(
        title("https").starts_with("page:ok:proto=http/1.1:scheme=https:"),
        "{}",
        title("https")
    );
    assert!(
        title("http-by-name").starts_with("page:ok:proto=http/1.1:scheme=http:"),
        "{}",
        title("http-by-name")
    );
    let alpn = result["alpn"].as_array().expect("alpn");
    assert!(!alpn.is_empty(), "no TLS connection reached the testbed");
    assert!(
        alpn.iter().all(|a| a == "http/1.1"),
        "teapot chose another ALPN upstream: {alpn:?}"
    );
    eprintln!("Chromium interop verified HTTP/1.1 on both legs");
    // WebSocket, both schemes, messages captured.
    assert_eq!(
        title("ws"),
        format!("ws:ok:{}", teapot_testbed::endpoints::interop::WS_MESSAGE)
    );
    assert_eq!(title("wss"), title("ws"));
    let ws_flows = flows_where(&result, |r| r[5] == "/ws");
    assert_eq!(
        ws_flows.len(),
        2,
        "one WebSocket per page load: {ws_flows:?}"
    );
    for flow in &ws_flows {
        assert!(
            flow[10].as_i64().unwrap_or(0) >= 2,
            "messages not captured: {flow:?}"
        );
    }
    let payloads = result["ws_payloads"].as_array().expect("payloads");
    let ws_hex: String =
        teapot_testbed::endpoints::interop::WS_MESSAGE
            .bytes()
            .fold(String::new(), |mut out, b| {
                let _ = write!(out, "{b:02x}");
                out
            });
    assert!(
        payloads.iter().filter(|p| p[3] == ws_hex).count() >= 4,
        "{payloads:?}"
    );
    // Large streamed response and the download, whole.
    assert_eq!(title("large"), "large:ok:streamed=8388608");
    for from in ["from=stream", "from=download"] {
        let hits = flows_where(&result, |r| {
            r[5] == "/large" && r[6].as_str().is_some_and(|q| q.contains(from))
        });
        assert_eq!(hits.len(), 1, "{from}: {hits:?}");
        assert_eq!(hits[0][8], 8_388_608, "{from}: {:?}", hits[0]);
        assert_eq!(hits[0][9], "complete", "{from}: {:?}", hits[0]);
    }
    // The service worker's own fetch went through the proxy.
    assert!(title("sw").starts_with("sw:ok"), "{}", title("sw"));
    assert_eq!(flows_where(&result, |r| r[6] == "from=sw-install").len(), 1);
    // Chromium stays on HTTP/1.1 after the HTTP/3 advertisement.
    assert_eq!(
        title("altsvc"),
        "altsvc:ok:http/1.1,http/1.1,http/1.1,http/1.1"
    );
    assert_eq!(result["quic_datagrams"], 0);
    assert!(
        title("webrtc").starts_with("webrtc:done:"),
        "{}",
        title("webrtc")
    );
    assert_eq!(result["stun_datagrams"], 0, "STUN went around the proxy");
    // Loopback is proxied; nothing reached the testbed or the decoy that
    // teapot did not record.
    let ports = &result["ports"];
    for (key, seen_key, lines_key) in [
        ("http", "testbed_requests", "testbed_request_lines"),
        ("https", "testbed_requests", "testbed_request_lines"),
        ("decoy", "decoy_requests", "decoy_request_lines"),
    ] {
        let port = ports[key].as_u64().expect("port");
        let seen = result[seen_key][port.to_string()].as_u64().unwrap_or(0);
        assert!(seen > 0, "{key}: nothing reached it");
        let seen_lines: Vec<String> = result[lines_key][port.to_string()]
            .as_array()
            .map_or_default(|l| {
                l.iter()
                    .filter_map(|t| t.as_str().map(str::to_owned))
                    .collect()
            });
        let line = |r: &[Value]| {
            let (path, query) = (r[5].as_str().unwrap_or(""), r[6].as_str().unwrap_or(""));
            let method = r[15].as_str().unwrap_or("");
            if query.is_empty() {
                format!("{method} {path}")
            } else {
                format!("{method} {path}?{query}")
            }
        };
        // A flow in state `error` never reached the origin (the browser
        // dropped its tunnel before the TLS handshake ended, or the sandbox
        // gate closed before a request byte was written).
        let recorded: Vec<String> =
            flows_where(&result, |r| r[4].as_u64() == Some(port) && r[1] != "error")
                .into_iter()
                .map(|r| line(r))
                .collect();
        // bn-4ouw: a flow the sandbox gate cut after the upstream connection
        // took request bytes (the gate closes as each session ends, and the
        // tab may still be fetching its `/favicon.ico`) ends `interrupted`,
        // tagged so: over TLS the bytes may or may not have reached the
        // testbed. Each such flow may leave out its own request line, no
        // other.
        let cut: Vec<String> = flows_where(&result, |r| {
            r[4].as_u64() == Some(port)
                && r[1] == "interrupted"
                && r[11]
                    .as_str()
                    .is_some_and(|t| t.split(',').any(|t| t == SANDBOX_UNVERIFIED))
        })
        .into_iter()
        .map(|r| line(r))
        .collect();
        // bn-9zj7: a flow that records no request byte written (no request
        // as sent, and no tag saying more than the record may have crossed)
        // need not have reached the testbed: on CI (run 48204859170) a tab's
        // late `/favicon.ico` was still waiting for its upstream connection
        // (no server address) when the browser ended, and its flow was left
        // `live` with nothing written. It still counts toward the upper
        // bound, so it never hides an arrival teapot did not record.
        let unwritten: Vec<String> = flows_where(&result, |r| {
            r[4].as_u64() == Some(port)
                && r[1] != "error"
                && r[16].as_u64() == Some(0)
                && !r[11]
                    .as_str()
                    .is_some_and(|t| t.split(',').any(|t| t == SENT_LOWER_BOUND))
        })
        .into_iter()
        .map(|r| line(r))
        .collect();
        if !unwritten.is_empty() {
            eprintln!("{key}: flows with no request byte written: {unwritten:?}");
        }
        if let Err(wrong) = check_request_lines(&seen_lines, &recorded, &cut, &unwritten) {
            panic!(
                "{key} (port {port}): what reached the testbed is not what teapot recorded: \
                 {wrong}; testbed connections: {:#}",
                result["testbed_connections"]
            );
        }
    }
    let decoy_froms: Vec<&str> = flows_where(&result, |r| r[4] == ports["decoy"])
        .iter()
        .filter_map(|r| r[6].as_str())
        .collect();
    eprintln!("decoy requests through the proxy: {decoy_froms:?}");
    let background: Vec<String> = flows_where(&result, |r| {
        r[3] != "127.0.0.1" && r[3] != "interop.teapot.test"
    })
    .iter()
    .map(|r| {
        format!(
            "{} {}:{}{}?{} tags={} server={} error={}",
            r[1], r[3], r[4], r[5], r[6], r[11], r[13], r[12]
        )
    })
    .collect();
    eprintln!("the browser's own requests, all through the proxy: {background:?}");
    // bn-2bfz: every request came in on the session's own listener, not the
    // main one; nothing to a host the test did not navigate to was dialled,
    // and every such request that carried a path is a refused flow tagged
    // browser-own.
    let main = result["engine_listener"].as_str().expect("main listener");
    for flow in flows_where(&result, |_| true) {
        assert_ne!(
            flow[14].as_str(),
            Some(main),
            "a flow on the main listener: {flow:?}"
        );
    }
    for flow in flows_where(&result, |r| {
        r[3] != "127.0.0.1" && r[3] != "interop.teapot.test"
    }) {
        assert_eq!(
            flow[13],
            Value::Null,
            "dialled for the browser itself: {flow:?}"
        );
        if flow[5] != "" {
            assert_eq!(flow[1], "error", "{flow:?}");
            assert!(
                flow[11]
                    .as_str()
                    .is_some_and(|t| t.split(',').any(|t| t == "browser-own")),
                "not refused as the browser's own: {flow:?}"
            );
        }
    }
    assert_eq!(title("idle"), "idle:ok:60000", "{:#}", runs["idle"]);

    // bn-2bfz: a table host browsed to.
    let table = &result["table_host"];
    eprintln!("table host: {table:#}");
    assert!(
        table["page"]["title"]
            .as_str()
            .is_some_and(|t| t.starts_with("page:ok:proto=http/1.1:scheme=https:")),
        "a page on accounts.google.com did not load: {table:#}"
    );
    assert_eq!(
        table["own_path_reached_testbed"], 0,
        "an own call of the browser reached the testbed: {table:#}"
    );
    let table_flows = table["flows"].as_array().expect("flows");
    // bn-2xy6: what else reached the testbed while the own path was browsed
    // (the tab's `/favicon.ico`) is page traffic that teapot recorded and
    // relayed: each request line is one flow on the table host, sent, not
    // tagged browser-own.
    let mut relayed: Vec<&Value> = table_flows
        .iter()
        .filter(|f| {
            f[5] != Value::Null && !f[4].as_str().is_some_and(|t| t.contains("browser-own"))
        })
        .collect();
    for line in table["reached_during_own_path"]
        .as_array()
        .expect("reached_during_own_path")
    {
        let line = line.as_str().expect("line");
        let (method, target) = line.split_once(' ').expect("METHOD target");
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let at = relayed.iter().position(|f| {
            f[6].as_str()
                .is_some_and(|m| m.eq_ignore_ascii_case(method))
                && f[2] == path
                && f[7] == query
        });
        let Some(at) = at else {
            panic!("the testbed got `{line}` with no relayed page flow for it: {table:#}");
        };
        relayed.swap_remove(at);
    }
    let own: Vec<&Value> = table_flows
        .iter()
        .filter(|f| f[2] == "/ListAccounts")
        .collect();
    assert!(!own.is_empty(), "{table:#}");
    for f in &own {
        assert_eq!(f[1], "error", "{f}");
        assert!(
            f[4].as_str().is_some_and(|t| t.contains("browser-own")),
            "{f}"
        );
        assert_eq!(f[5], Value::Null, "dialled: {f}");
    }
    assert!(
        table_flows
            .iter()
            .any(|f| f[2] == "/interop/page" && f[1] == "complete" && f[5] != Value::Null),
        "{table:#}"
    );

    // SIGKILL to the engine.
    let orphan = &result["orphan"];
    eprintln!("after SIGKILL: {orphan:#}");
    assert_eq!(orphan["killed"], true);
    assert_eq!(
        orphan["requests_at_kill"], orphan["requests_after_watch"],
        "the orphaned browser reached the testbed without the proxy"
    );
    assert_ne!(orphan["proxy_after"], "connected");
    assert_eq!(orphan["next_launch"]["exit"], 0, "{orphan:#}");
    assert_eq!(
        orphan["profile_after_next_launch"], false,
        "the next launch did not sweep the profile"
    );

    // Nothing left: no process of the run, no profile.
    assert_nothing_left(&dir);
    assert!(
        !dir.join(".config").exists(),
        "the browser wrote the HOME's .config"
    );
    // Passed: the scratch directory goes (a failed run keeps it to look at).
    let _ = fs::remove_dir_all(&dir);
}

// ------------------------------------------------- under the real playpen

/// The origin in the enforce lab: the interop pages on 10.99.1.1:8080.
const LAB_ORIGIN: &str = "10.99.1.1:8080";

/// A STUN server address the pass does not list (nothing listens there).
const LAB_STUN: &str = "10.99.1.2:3478";

/// An address off the pass, for a refused navigation.
const LAB_OFF_PASS: &str = "10.99.1.3:8080";

/// Answers one request with an interop page, `/hello`, or `404`.
fn answer(conn: TcpStream) {
    use std::io::{Read as _, Write as _};
    let mut conn = bounded(conn);
    let mut head = Vec::new();
    let mut buf = [0_u8; 2048];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < 16 * 1024 {
        match conn.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&buf[..n]),
        }
    }
    let line = String::from_utf8_lossy(&head);
    let target = line.split_whitespace().nth(1).unwrap_or("/").to_owned();
    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
    let page = teapot_testbed::endpoints::interop::render(path, query).unwrap_or_else(|| {
        let (status, body) = if path == "/hello" {
            (200, teapot_testbed::endpoints::plain::HELLO.to_vec())
        } else {
            (404, b"not found\n".to_vec())
        };
        teapot_testbed::endpoints::interop::Page {
            status,
            headers: vec![("Content-Type".into(), "text/plain".into())],
            body,
            delay: Duration::ZERO,
        }
    });
    std::thread::sleep(page.delay);
    let mut out = teapot_testbed::server::status_line(page.status);
    for (n, v) in &page.headers {
        let _ = write!(out, "{n}: {v}\r\n");
    }
    let _ = write!(
        out,
        "Content-Length: {}
Connection: close

",
        page.body.len()
    );
    let _ = conn.write_all(out.as_bytes());
    let _ = conn.write_all(&page.body);
}

/// The enforce lab's origin role.
#[test]
#[ignore = "a role of interop_lab::real_chromium_under_playpen, run by it"]
fn role_playpen_origin() {
    let Some(dir) = role_dir() else { return }; // skip-guard: a role: runs only when its test sets its variable
    let listener = std::net::TcpListener::bind(LAB_ORIGIN).expect("bind the origin");
    fs::write(dir.join("origin.ready"), "").expect("ready");
    for conn in listener.incoming().flatten() {
        std::thread::spawn(move || answer(conn));
    }
}

/// A focused Chromium check for HTTP/2 on the browser and testbed legs.
#[test]
#[ignore = "drives a real Chromium through HTTP/2 in a private network namespace"]
fn real_chromium_http2_in_a_private_network() {
    if !lab_runs_here() {
        return;
    }
    let dir = run_lab(
        "chromium-h2",
        "interop_lab::role_http2_browser_lab",
        &["-Urnpm", "--fork", "--kill-child", "--mount-proc"],
        |_| "ip link set lo up\ntest \"$(ip -o link show | wc -l)\" -eq 1".to_owned(),
    );
    let result: Value =
        serde_json::from_str(&fs::read_to_string(dir.join("result.json")).expect("result"))
            .expect("json");
    assert_eq!(result["panic"], Value::Null, "the role failed: {result:#}");
    assert!(
        result["version"]
            .as_str()
            .is_some_and(|v| v.contains("Chrom")),
        "{result:#}"
    );
    let browser = &result["browser"];
    assert_eq!(browser["sandbox_verified"], true, "{result:#}");
    assert_eq!(browser["profile_removed"], true, "{result:#}");
    assert!(
        browser["title"]
            .as_str()
            .is_some_and(|title| title.starts_with("page:ok:proto=h2:scheme=https::sub=200:")),
        "{result:#}"
    );
    assert_eq!(result["flow"]["http_version"], "HTTP/2", "{result:#}");
    let request_line = result["flow"]["request_head"]
        .as_str()
        .and_then(|head| head.lines().next());
    assert_eq!(
        request_line,
        Some(format!("GET {HTTP2_PAGE} HTTP/2").as_str()),
        "{result:#}"
    );
    assert!(
        result["flow"]["response_head"]
            .as_str()
            .is_some_and(|head| head.starts_with("HTTP/2 200")),
        "{result:#}"
    );
    let alpn = result["page_alpn"].as_array().expect("testbed page ALPN");
    assert!(
        !alpn.is_empty() && alpn.iter().all(|protocol| protocol == "h2"),
        "testbed must record the browser page on HTTP/2: {result:#}"
    );
    eprintln!(
        "Chromium used: {} ({}) verified HTTP/2 on both legs",
        result["version"], result["chromium"]
    );
    assert_nothing_left(&dir);
    let _ = fs::remove_dir_all(&dir);
}

/// The enforce lab's client role: `teapot browser` under the real playpen.
#[test]
#[ignore = "a role of interop_lab::real_chromium_under_playpen, run by it"]
fn role_playpen_client() {
    let Some(dir) = role_dir() else { return }; // skip-guard: a role: runs only when its test sets its variable
    let result = std::panic::catch_unwind(|| playpen_body(&dir));
    let value = match result {
        Ok(v) => v,
        Err(e) => {
            json!({"panic": e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_owned()))})
        }
    };
    fs::write(dir.join("result.json"), value.to_string()).expect("result");
}

fn write_lab_pass(dir: &Path) -> PathBuf {
    use time::OffsetDateTime;
    use time::format_description::well_known::Rfc3339;
    let now = OffsetDateTime::now_utc();
    let stamp = |at: OffsetDateTime| {
        at.replace_nanosecond(0)
            .expect("ns")
            .format(&Rfc3339)
            .expect("format")
    };
    let text = format!(
        "format = 1\nid = \"teapot-interop-lab\"\nname = \"teapot interop lab\"\n\n[approval]\n\
         owner = \"teapot tests (lab namespace only)\"\nreference = \"bn-3mn\"\n\
         operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
         [[destination]]\nlabel = \"origin\"\naddress = \"10.99.1.1\"\nprotocol = \"tcp\"\nports = 8080\n",
        stamp(now - time::Duration::hours(1)),
        stamp(now + time::Duration::hours(2)),
    );
    let path = dir.join("lab.pass.toml");
    fs::write(&path, text).expect("pass");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    path
}

fn playpen_body(dir: &Path) -> Value {
    let runtime = tempfile::Builder::new()
        .prefix("tpp-")
        .tempdir()
        .expect("runtime dir");
    fs::set_permissions(runtime.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
    let world = World::at(dir)
        .with_runtime(runtime.path())
        .with_cache(&lab_cache(dir));
    let playpen = std::env::var_os("TEAPOT_PLAYPEN").expect("TEAPOT_PLAYPEN");
    let pw = playwright_dir().expect("playwright");
    // Playpen keeps the pass directory read-only to the command. The lab
    // directory is its working directory, so the pass needs its own directory.
    let pass_dir = tempfile::tempdir().expect("pass dir");
    let pass = write_lab_pass(pass_dir.path());
    let project = world.project();
    let out = world.run(&["projects", "init", project.to_str().expect("utf-8")]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    world.config(&format!(
        "[proxy]\nport = 0\n[pass]\npath = \"{}\"\n",
        pass.display()
    ));
    let out = world.run(&["hosts", "add", "origin.lab.test=10.99.1.1"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let report_path = project.join(".teapot/playpen-report.json");
    let run = |args: &[&str], display: bool| {
        let _ = fs::remove_file(&report_path);
        let mut cmd = world.command(args);
        cmd.env("TEAPOT_PLAYPEN", &playpen)
            .env("PLAYWRIGHT_BROWSERS_PATH", &pw);
        if display {
            // A display nothing serves: a mistake here cannot open a window.
            cmd.env("DISPLAY", ":99");
        }
        let out = cmd.output().expect("teapot");
        let result = json_lines(&stdout(&out))
            .pop()
            .map_or(Value::Null, |v| v["browser"].clone());
        // The detached launcher keeps playpen's report after the engine it
        // ran has stopped, which can be just after this command returns.
        let began = Instant::now();
        while !report_path.exists() && began.elapsed() < Duration::from_secs(30) {
            std::thread::sleep(Duration::from_millis(50));
        }
        let report: Value = fs::read_to_string(&report_path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or(Value::Null);
        let value = json!({
            "args": args,
            "exit": code(&out),
            "title": result["page"]["title"],
            "error": result["page"]["error"],
            "sandbox_verified": result["sandbox"]["verified"],
            "engine_started": result["engine_started"],
            "stderr": tail(&stderr(&out), 3000),
            "report": report,
        });
        eprintln!("lab: {value}");
        value
    };
    let webrtc = format!("http://origin.lab.test:8080/interop/webrtc?stun={LAB_STUN}&wait_ms=8000");
    let clean = "http://origin.lab.test:8080/interop/page".to_owned();
    let off = format!("http://{LAB_OFF_PASS}/interop/page");
    let runs = json!({
        "clean": run(&["--enforce", "browser", "--headless", &clean, "--timeout", "60", "--json"], false),
        "webrtc": run(&["--enforce", "browser", "--headless", &webrtc, "--timeout", "60", "--json"], false),
        "off_pass": run(&["--enforce", "browser", "--headless", &off, "--timeout", "60", "--json"], false),
        "headed": run(&["--enforce", "browser", &clean, "--json"], true),
    });
    let flows = query_rows(
        &world.dir(),
        "SELECT json_array(f.id, f.state, coalesce(f.host,''), coalesce(f.port,0), coalesce(f.path,''), coalesce(f.status,0), \
         (SELECT group_concat(tag) FROM flow_tags t WHERE t.flow_id = f.id)) FROM flows f ORDER BY f.id",
    );
    let off_body = query_rows(
        &world.dir(),
        "SELECT json_array(f.id, CAST(coalesce(b.inline,'') AS TEXT)) FROM flows f JOIN messages m ON m.flow_id = f.id AND m.kind = 'response_sent' \
         LEFT JOIN blobs b ON b.hash = m.body_hash WHERE f.host = '10.99.1.3'",
    );
    world.engine_gone();
    let playpen_version = Command::new(&playpen)
        .arg("--version")
        .output()
        // skip-guard: a version for the lab's report
        .map_or_else(
            |_| String::new(),
            |o| String::from_utf8_lossy(&o.stdout).trim().to_owned(),
        );
    json!({"runs": runs, "flows": flows, "off_pass_bodies": off_body, "playpen": playpen_version})
}

/// Why the playpen lab cannot run here.
/// Real Chromium under the real playpen (the bn-1a5 hand-over): the WebRTC
/// page gathers with a STUN server off the pass and playpen drops nothing;
/// a clean page load drops nothing (background traffic included); an
/// off-pass navigation is refused by teapot with its page, the flow is
/// recorded, and nothing is dropped; a headed browser is refused
/// (`no-display`). The lab is `enforce.rs`'s: a private network with the
/// origin on 10.99.1.1. Needs `TEAPOT_PLAYPEN`.
#[test]
#[ignore = "drives a real Chromium under the real playpen"]
fn real_chromium_under_playpen() {
    if !lab_runs_here() || !has(Facility::Playpen) {
        return;
    }
    let dir = run_lab(
        "playpen",
        "interop_lab::role_playpen_client",
        &["-Urnm", "--kill-child"],
        |role_of| {
            format!(
                "ip link set lo up\n\
             ip link add d0 type dummy\nip addr add 10.99.0.1/24 dev d0\nip link set d0 up\n\
             ip link add d1 type dummy\nip addr add 10.99.1.1/32 dev d1\nip link set d1 up\n\
             ip route add default via 10.99.0.254 dev d0 onlink\n\
             {origin} > \"$TEAPOT_INTEROP_DIR/origin.log\" 2>&1 &\n\
             opid=$!\n\
             trap 'kill $opid 2>/dev/null; wait $opid 2>/dev/null || true' EXIT\n\
             i=0; while [ ! -e \"$TEAPOT_INTEROP_DIR/origin.ready\" ] && [ $i -lt 450 ]; do sleep 0.1; i=$((i+1)); done",
                origin = role_of("interop_lab::role_playpen_origin"),
            )
        },
    );
    let result: Value =
        serde_json::from_str(&fs::read_to_string(dir.join("result.json")).expect("result"))
            .expect("json");
    fs::write(dir.join("result.pretty.json"), format!("{result:#}")).expect("pretty");
    eprintln!("full result: {}", dir.join("result.pretty.json").display());
    assert_eq!(result["panic"], Value::Null, "the role failed: {result:#}");
    let runs = &result["runs"];
    for name in ["clean", "webrtc", "off_pass"] {
        let run = &runs[name];
        assert_eq!(run["exit"], 0, "{name}: {run:#}");
        assert_eq!(run["sandbox_verified"], true, "{name}: {run:#}");
        let report = &run["report"];
        assert_ne!(*report, Value::Null, "{name}: no playpen report: {run:#}");
        assert_eq!(
            report["dropped"]["packets"], 0,
            "{name}: playpen dropped packets: {report:#}"
        );
    }
    assert!(
        runs["clean"]["title"]
            .as_str()
            .is_some_and(|t| t.starts_with("page:ok:")),
        "{:#}",
        runs["clean"]
    );
    assert!(
        runs["webrtc"]["title"]
            .as_str()
            .is_some_and(|t| t.starts_with("webrtc:done:")),
        "{:#}",
        runs["webrtc"]
    );
    // Off the pass: teapot answered the browser itself, and recorded it.
    let off: Vec<&Value> = result["flows"]
        .as_array()
        .expect("flows")
        .iter()
        .filter(|f| f[2] == "10.99.1.3")
        .collect();
    assert!(
        !off.is_empty(),
        "no flow for the off-pass navigation: {result:#}"
    );
    // The browser was sent teapot's own 403 naming the refused address;
    // nothing reached any origin (no response was received).
    let bodies = result["off_pass_bodies"].as_array().expect("bodies");
    assert!(
        bodies.iter().any(|b| b[1]
            .as_str()
            .is_some_and(|t| t.starts_with("teapot: 403 Forbidden")
                && t.contains("address-not-listed")
                && t.contains("10.99.1.3"))),
        "{bodies:?}"
    );
    for f in &off {
        assert_eq!(f[5], 0, "a response was received from off the pass: {f}");
    }
    eprintln!(
        "off-pass page title: {}; flows: {off:?}",
        runs["off_pass"]["title"]
    );
    // Headed under enforcement: refused before anything starts.
    let headed = &runs["headed"];
    assert_eq!(headed["exit"], 1, "{headed:#}");
    assert!(
        headed["stderr"]
            .as_str()
            .is_some_and(|e| e.contains("no-display")),
        "{headed:#}"
    );
    assert_nothing_left(&dir);
    let _ = fs::remove_dir_all(&dir);
}
