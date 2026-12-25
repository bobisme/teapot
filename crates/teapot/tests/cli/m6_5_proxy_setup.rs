//! CLI tests of `proxy setup` (bn-1wcr, M6.5, notes/m6-5-layout.md, plan
//! 4, 9.5, 13), and the bone's `SURFACE`.
//!
//! Through the real binary, with a detached engine:
//!
//! - without a terminal and without `--yes` it is refused with the fix and
//!   nothing is bound;
//! - at a terminal (`script(1)`) a "no" binds nothing, a "yes" serves;
//! - `--yes --json` prints the URL once; the page and the certificate come by
//!   it; `proxy status` shows the address and the expiry, never the URL;
//!   `proxy stop` closes it;
//! - on a non-loopback address in a private network namespace (`unshare`,
//!   a dummy interface with `10.77.0.1` and `fd77::1`, nothing reaches the
//!   real network): the page and the certificate by the direct URL, IPv4 and
//!   IPv6. Where unprivileged namespaces are refused it is skipped with a
//!   note; `docs/phone-setup.md` has the manual check on a real LAN.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use serde_json::Value;
use teapot_test_support::facility::{Facility, has};
use teapot_test_support::refused::RefusedPort;

use crate::authz_compare::teapot_command;
use crate::exit_codes::{code, stderr, stdout};
use crate::m5_surface::Surface;
use teapot_test_support::sock::bounded_within;

/// The surface of `proxy setup` (`m6_surface.rs`).
pub const SURFACE: Surface = Surface {
    bone: "bn-1wcr",
    commands: &["proxy.setup"],
    structural_only: &[(
        "proxy.setup",
        "it needs a running engine and opens a listener; m6_5_proxy_setup.rs and lab/m6_5_setup.rs check its output",
    )],
    example_exits: &[
        // A scratch project runs no engine: each example says so (exit 2).
        ("teapot proxy setup --address 192.168.1.20", 2),
        (
            "teapot proxy setup --address 192.168.1.20:8090 --minutes 5 --yes",
            2,
        ),
        ("teapot proxy setup --stop", 2),
    ],
    no_captured: &[(
        "proxy.setup",
        "teapot's own URL, addresses, times and the CA fingerprint; never a byte a peer sent",
    )],
    ..Surface::EMPTY
};

/// A hang guard, not a performance bound.
pub const GUARD: Duration = Duration::from_secs(60);

/// A project with a detached engine (bn-2id7 reuses it for `proxy qr`).
pub struct World {
    tmp: tempfile::TempDir,
}

impl World {
    /// A project with a detached engine on loopback.
    pub fn new() -> Self {
        Self::in_dir(tempfile::tempdir().expect("tempdir"))
    }

    pub fn in_dir(tmp: tempfile::TempDir) -> Self {
        Self::configured(tmp, None)
    }

    /// [`World::in_dir`] with `config` appended to the project's
    /// `config.toml` before the engine starts.
    pub fn configured(tmp: tempfile::TempDir, config: Option<&str>) -> Self {
        Self::listening(tmp, config, "127.0.0.1:0")
    }

    /// [`World::configured`] with the proxy listening on `listen`.
    pub fn listening(tmp: tempfile::TempDir, config: Option<&str>, listen: &str) -> Self {
        for dir in ["bin", "run"] {
            fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let w = Self { tmp };
        let out = w.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        if let Some(config) = config {
            let path = w.project().join(".teapot/config.toml");
            let mut text = fs::read_to_string(&path).unwrap_or_default();
            text.push_str(config);
            fs::write(&path, text).expect("config");
        }
        let out = w.run(&["proxy", "start", "--detach", "--listen", listen]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        w
    }

    pub fn root(&self) -> &Path {
        self.tmp.path()
    }

    pub fn project(&self) -> PathBuf {
        self.root().join("p")
    }

    pub fn command(&self, args: &[&str]) -> Command {
        teapot_command(self.root(), &self.project(), args)
    }

    pub fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("teapot runs")
    }

    /// `--json`: the exit code and the envelope (stdout, or stderr on error).
    pub fn json(&self, args: &[&str]) -> (i32, Value) {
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
        let value = serde_json::from_str(last)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {} {}", stdout(&out), stderr(&out)));
        (code(&out), value)
    }

    pub fn status(&self) -> Value {
        let (exit, value) = self.json(&["proxy", "status"]);
        assert_eq!(exit, 0, "{value:#}");
        value["proxy"].clone()
    }

    pub fn stop(&self) {
        let out = self.run(&["proxy", "stop", "--timeout", "10"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    }

    /// `teapot {args}` on a terminal (`script(1)`) answering `input`; bounded
    /// by `timeout`, so a question nobody answers ends.
    fn on_a_terminal(&self, args: &[&str], input: &[u8]) -> Output {
        let template = self.command(args);
        let mut words = vec![format!(
            "exec timeout --kill-after=1s 20s {}",
            teapot_api::shell::word(env!("CARGO_BIN_EXE_teapot"))
        )];
        words.extend(
            template
                .get_args()
                .map(|a| teapot_api::shell::word(&a.to_string_lossy())),
        );
        let mut run = Command::new("script");
        run.args(["-qec", &words.join(" "), "/dev/null"])
            .current_dir(self.root());
        for (name, value) in template.get_envs() {
            match value {
                Some(value) => run.env(name, value),
                None => run.env_remove(name),
            };
        }
        // `script` itself needs a PATH; teapot's is the test's empty `bin`.
        run.env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = run.spawn().expect("script runs");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(input)
            .expect("answer");
        child.wait_with_output().expect("script output")
    }
}

/// `GET path` on a fresh connection: status and body.
pub fn get(addr: SocketAddr, path: &str) -> (u16, Vec<u8>) {
    let stream = TcpStream::connect_timeout(&addr, GUARD).expect("connect");
    let mut stream = bounded_within(stream, GUARD);
    stream
        .write_all(format!("GET {path} HTTP/1.1\r\nHost: phone\r\n\r\n").as_bytes())
        .expect("write");
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply);
    let at = reply
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no head in {reply:?}"));
    let status = String::from_utf8_lossy(&reply[..at])
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("status");
    (status, reply[at + 4..].to_vec())
}

pub fn split_url(url: &str) -> (SocketAddr, String) {
    let rest = url.strip_prefix("http://").expect("http URL");
    let (authority, path) = rest.split_at(rest.find('/').expect("path"));
    (authority.parse().expect("socket address"), path.to_owned())
}

/// The URL in `text`: the first `http://` word.
fn url_in(text: &str) -> Option<String> {
    let at = text.find("http://")?;
    let url: String = text[at..]
        .chars()
        .take_while(|c| !c.is_whitespace() && *c != '"')
        .collect();
    Some(url)
}

#[test]
fn without_a_terminal_and_without_yes_it_is_refused_and_binds_nothing() {
    let w = World::new();
    // Held for the test (bn-sby1): if the engine bound it, the bind would
    // fail and the refusal below would be another one.
    let held = RefusedPort::new();
    let address = held.addr().to_string();
    let out = w.run(&["proxy", "setup", "--address", &address]);
    assert_eq!(code(&out), 1, "{}{}", stdout(&out), stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains("confirmation-required") || err.contains("--yes"),
        "{err}"
    );
    assert!(
        err.contains(&format!("teapot proxy setup --address {address} --yes")),
        "the fix is the whole call: {err}"
    );
    held.assert_refusing();
    assert_eq!(w.status()["setup"]["active"], false);
    w.stop();
}

/// bn-2l728: a proxy on every IPv4 address has none to give a device that
/// opens the setup page over IPv6, so no page is served there.
#[test]
fn a_setup_address_the_proxy_has_no_address_for_is_refused_and_binds_nothing() {
    let world = World::listening(tempfile::tempdir().expect("tempdir"), None, "0.0.0.0:0");
    let (exit, error) = world.json(&["proxy", "setup", "--address", "::1", "--yes"]);
    assert_eq!(exit, 1, "{error:#}");
    assert_eq!(error["error"]["reason"], "invalid-address", "{error:#}");
    let message = error["error"]["message"].as_str().expect("a message");
    assert!(message.contains("IP family"), "{message}");
    assert_eq!(world.status()["setup"]["active"], false);
    let (exit, value) = world.json(&["proxy", "setup", "--address", "127.0.0.1", "--yes"]);
    assert_eq!(exit, 0, "{value:#}");
    let (exit, qr) = world.json(&["proxy", "qr"]);
    assert_eq!(exit, 0, "{qr:#}");
    assert!(qr.to_string().contains("\"proxy\":\"127.0.0.1:"), "{qr:#}");
    world.stop();
}

#[test]
fn at_a_terminal_no_binds_nothing_and_yes_serves() {
    let w = World::new();
    // Port 0: the engine picks the port and the URL reports it (bn-sby1).
    let address = "127.0.0.1:0";
    let args = ["proxy", "setup", "--address", address];
    let out = w.on_a_terminal(&args, b"n\n");
    let shown = format!("{}{}", stdout(&out), stderr(&out));
    assert_ne!(code(&out), 0, "{shown}");
    assert!(
        shown.contains(&format!("will open a listener on {address}")),
        "{shown}"
    );
    assert!(shown.contains("[y/N]"), "{shown}");
    assert!(url_in(&shown).is_none(), "{shown}");
    assert_eq!(w.status()["setup"]["active"], false, "nothing was bound");

    let out = w.on_a_terminal(&args, b"y\n");
    let shown = format!("{}{}", stdout(&out), stderr(&out));
    assert_eq!(code(&out), 0, "{shown}");
    let url = url_in(&shown).unwrap_or_else(|| panic!("no URL in {shown}"));
    let (addr, path) = split_url(&url);
    assert_ne!(addr.port(), 0, "{url}");
    assert_eq!(get(addr, &path).0, 200);
    assert_eq!(w.status()["setup"]["address"], addr.to_string());
    w.stop();
}

#[test]
fn yes_prints_the_url_once_and_status_shows_only_the_address() {
    let w = World::new();
    let (exit, value) = w.json(&[
        "proxy",
        "setup",
        "--address",
        "127.0.0.1",
        "--minutes",
        "3",
        "--yes",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let setup = &value["setup"];
    assert_eq!(setup["state"], "serving", "{value:#}");
    let url = setup["url"].as_str().expect("url");
    let (addr, path) = split_url(url);
    let secret = path.trim_matches('/');
    let (status, page) = get(addr, &path);
    assert_eq!(status, 200);
    assert!(String::from_utf8_lossy(&page).contains(setup["ca_sha256"].as_str().expect("fp")));
    let (status, pem) = get(addr, &format!("{path}ca.pem"));
    assert_eq!(status, 200);
    assert!(pem.starts_with(b"-----BEGIN CERTIFICATE-----"));
    // The proxy is on loopback: the reply says the device cannot use it yet.
    assert!(value.to_string().contains("proxy-on-loopback"), "{value:#}");

    let status = w.status();
    assert_eq!(status["setup"]["active"], true);
    assert_eq!(status["setup"]["address"], addr.to_string());
    assert_eq!(status["setup"]["expires_at"], setup["expires_at"]);
    assert!(!status.to_string().contains(secret), "{status:#}");
    let text = stdout(&w.run(&["proxy", "status"]));
    assert!(text.contains(&addr.to_string()), "{text}");
    assert!(!text.contains(secret), "{text}");
    let fields = stdout(&w.run(&["proxy", "status", "--fields", "setup"]));
    assert!(!fields.contains(secret), "{fields}");

    w.stop();
    assert!(TcpStream::connect(addr).is_err(), "closed with the engine");
}

/// Every file under `dir` that holds `needle`.
pub fn files_holding(dir: &Path, needle: &[u8]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_owned()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if fs::read(&path)
                .is_ok_and(|bytes| bytes.windows(needle.len()).any(|w| w == needle))
            {
                out.push(path);
            }
        }
    }
    out
}

/// One request on a fresh connection; the raw reply.
fn exchange(addr: SocketAddr, request: &str) -> String {
    let stream = TcpStream::connect_timeout(&addr, GUARD).expect("connect");
    let mut stream = bounded_within(stream, GUARD);
    stream.write_all(request.as_bytes()).expect("write");
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply);
    String::from_utf8_lossy(&reply).into_owned()
}

/// The reviewer's reproducer (th-1a1rcs): a client that already uses the
/// proxy asks it for the setup URL. The proxy refuses it as a loop and
/// stores the refused flow; with trace logging on it logs the target. The
/// secret is in none of it: the stored flows, the trace log, the audit rows
/// and every other file under the test's root, project.db and its WAL
/// included.
#[test]
fn proxied_requests_for_the_setup_url_store_and_log_no_secret() {
    let w = World::configured(
        tempfile::tempdir().expect("tempdir"),
        Some("\n[log]\nlevel = \"trace\"\n"),
    );
    let (exit, value) = w.json(&["proxy", "setup", "--address", "127.0.0.1", "--yes"]);
    assert_eq!(exit, 0, "{value:#}");
    let url = value["setup"]["url"].as_str().expect("url").to_owned();
    let (addr, path) = split_url(&url);
    let secret = path.trim_matches('/').to_owned();
    let proxy: SocketAddr = w.status()["engine"]["listener"]
        .as_str()
        .expect("listener")
        .parse()
        .expect("proxy address");

    let mut sent = 0;
    for file in ["", "ca.pem", "ca.der", "ca.crt", "?again"] {
        for method in ["GET", "HEAD"] {
            let reply = exchange(
                proxy,
                &format!(
                    "{method} http://{addr}{path}{file} HTTP/1.1\r\nHost: {addr}\r\n\
                     Referer: {url}\r\nX-Note: {secret}\r\n\r\n"
                ),
            );
            assert!(
                reply.starts_with("HTTP/1.1 403"),
                "{method} {file}: {reply}"
            );
            if method == "GET" {
                assert!(reply.contains("loop-detected"), "{reply}");
            }
            assert!(
                !reply.contains(&secret),
                "the refusal does not echo it: {reply}"
            );
            sent += 1;
        }
    }

    // The refused flows are stored, with the secret masked.
    let (exit, listed) = w.json(&["flows", "list", "is:refused", "--limit", "100"]);
    assert_eq!(exit, 0, "{listed:#}");
    let listing = listed.to_string();
    assert!(!listing.contains(&secret), "{listing}");
    assert!(
        listing.matches("[REDACTED-").count() >= sent,
        "every refused flow is there, masked: {listing}"
    );
    // The setup listener still serves the real URL: masking changed no
    // secret, only what was stored.
    assert_eq!(get(addr, &path).0, 200);

    w.stop();
    let log = w.root().join("state");
    assert!(
        files_holding(&log, b"[REDACTED-")
            .iter()
            .any(|p| p.to_string_lossy().ends_with(".log")),
        "the trace log has the request lines, masked"
    );
    assert!(
        files_holding(&w.project(), b"proxy.setup")
            .iter()
            .any(|p| p.to_string_lossy().contains("project.db")),
        "the audit row of proxy.setup is in the store"
    );
    let holding = files_holding(w.root(), secret.as_bytes());
    assert!(holding.is_empty(), "the secret is in {holding:?}");
}

// ---- A non-loopback address, in a private network namespace -------------------------

/// The role's lab directory, when this process is the role.
const ROLE_DIR_ENV: &str = "TEAPOT_SETUP_LAB_DIR";

#[test]
fn a_non_loopback_address_serves_the_page_in_a_private_network() {
    if !has(Facility::NetNamespaces) {
        return;
    }
    let base = Path::new(env!("CARGO_TARGET_TMPDIR")).join("setup-lab");
    fs::create_dir_all(&base).expect("mkdir");
    let dir = tempfile::Builder::new()
        .prefix("netns-")
        .tempdir_in(&base)
        .expect("tempdir");
    let exe = std::env::current_exe().expect("test binary");
    let uid = String::from_utf8_lossy(&Command::new("id").arg("-u").output().expect("id").stdout)
        .trim()
        .to_owned();
    let gid = String::from_utf8_lossy(&Command::new("id").arg("-g").output().expect("id").stdout)
        .trim()
        .to_owned();
    // Inside: a dummy link with a non-loopback address of each family, then
    // the role as the test's own user again.
    let script = format!(
        "set -eu\n\
         ip link set lo up\n\
         ip link add d0 type dummy\n\
         ip addr add 10.77.0.1/24 dev d0\n\
         ip -6 addr add fd77::1/64 dev d0 nodad\n\
         ip link set d0 up\n\
         exec unshare -U --map-user={uid} --map-group={gid} '{}' --exact \
         m6_5_proxy_setup::netns_role --ignored --nocapture --test-threads=1\n",
        exe.display()
    );
    let out = Command::new("unshare")
        .args(["-Urn", "sh", "-c", &script])
        .env(ROLE_DIR_ENV, dir.path())
        .stdin(Stdio::null())
        .output()
        .expect("unshare");
    let result = fs::read_to_string(dir.path().join("result.json")).unwrap_or_else(|_| {
        panic!(
            "the role wrote no result ({}):\n{}\n{}",
            out.status,
            stdout(&out),
            stderr(&out)
        )
    });
    let result: Value = serde_json::from_str(&result).expect("result");
    for family in ["v4", "v6"] {
        let r = &result[family];
        assert_eq!(r["page"], 200, "{family}: {result:#}");
        assert_eq!(r["pem"], true, "{family}: {result:#}");
        assert_eq!(r["guessed"], 404, "{family}: {result:#}");
        assert_eq!(r["status_address"], r["address"], "{family}: {result:#}");
        assert_eq!(r["closed"], true, "{family}: {result:#}");
    }
    assert!(
        result["v6"]["url"]
            .as_str()
            .is_some_and(|u| u.starts_with("http://[fd77::1]:")),
        "{result:#}"
    );
    assert_eq!(result["proxy_listener_kept"], true, "{result:#}");
}

/// The role of [`a_non_loopback_address_serves_the_page_in_a_private_network`],
/// inside the namespace.
#[test]
#[ignore = "a role of m6_5_proxy_setup::a_non_loopback_address_serves_the_page_in_a_private_network, run by it"]
fn netns_role() {
    let Some(dir) = std::env::var_os(ROLE_DIR_ENV).map(PathBuf::from) else {
        return; // skip-guard: a role: runs only when its test sets its variable
    };
    // A short path: the control socket's must fit in 107 bytes.
    let w = World::in_dir(tempfile::tempdir().expect("tempdir"));
    let listener_before = w.status()["engine"]["listener"].clone();
    let mut result = serde_json::Map::new();
    for (family, address) in [("v4", "10.77.0.1"), ("v6", "fd77::1")] {
        let (exit, value) = w.json(&["proxy", "setup", "--address", address, "--yes"]);
        assert_eq!(exit, 0, "{value:#}");
        let url = value["setup"]["url"].as_str().expect("url").to_owned();
        let (addr, path) = split_url(&url);
        let (page, _) = get(addr, &path);
        let (_, pem) = get(addr, &format!("{path}ca.pem"));
        let (guessed, _) = get(addr, "/0000000000000000000000000000000000000000000/");
        let status_address = w.status()["setup"]["address"].clone();
        let (exit, _) = w.json(&["proxy", "setup", "--stop"]);
        assert_eq!(exit, 0);
        result.insert(
            family.to_owned(),
            serde_json::json!({
                "url": url,
                "address": addr.to_string(),
                "page": page,
                "pem": pem.starts_with(b"-----BEGIN CERTIFICATE-----"),
                "guessed": guessed,
                "status_address": status_address,
                "closed": TcpStream::connect(addr).is_err(),
            }),
        );
    }
    result.insert(
        "proxy_listener_kept".to_owned(),
        Value::Bool(w.status()["engine"]["listener"] == listener_before),
    );
    w.stop();
    fs::write(
        dir.join("result.json"),
        serde_json::to_vec(&Value::Object(result)).expect("json"),
    )
    .expect("result");
}
