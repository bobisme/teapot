//! CLI tests of `sessions check`. Owner: bn-2pcb (M4, notes/m4-layout.md).
//!
//! The built binary, a real engine (`proxy start --detach`) on loopback,
//! private HOME and XDG directories, a pass that lists only the testbed's
//! loopback port, and the testbed in this process. alice's cookie is a real
//! testbed login (read from a file); the test logs her out server-side
//! (`POST /app/_expire`) and checks again.
//!
//! - Text and JSON output and the exit codes, snapshotted: refused before
//!   scope (4, nothing spent), an unknown session and no probe URL (1), the
//!   dry run (2 units stated, nothing sent), a check with no rule (a rule
//!   proposed, not written), `--save` (written to config.toml), `logged-in`
//!   and `logged-out` (exit 0 both).
//! - Every JSON output matches the schema `teapot schema` publishes.
//! - The cookie's value is in no output.
//!
//! Every wait has a hang guard of 30 s or more; nothing asserts a wall-clock
//! duration. The engine is stopped through `Drop`; everything goes to
//! `127.0.0.1`.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use serde_json::Value;
use teapot_api::commands::all;
use teapot_api::registry::error_schema;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::exit_codes::{code, stderr, stdout};
use crate::json_schema::check;

/// Hang guard for one exchange with the testbed.
const GUARD: Duration = Duration::from_secs(30);

struct World {
    tmp: tempfile::TempDir,
    testbed: SocketAddr,
    /// Everything the binary printed, for the "no value" check.
    seen: std::cell::RefCell<Vec<String>>,
}

impl World {
    fn new(testbed: SocketAddr) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "p"] {
            fs::create_dir(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let world = Self {
            tmp,
            testbed,
            seen: std::cell::RefCell::new(Vec::new()),
        };
        world.write_pass();
        let (exit, value) = world.json(&[
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--pass",
            &world.pass_path().to_string_lossy(),
        ]);
        assert_eq!(exit, 0, "{value:#}");
        world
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

    fn write_pass(&self) {
        let stamp = |at: OffsetDateTime| {
            at.replace_nanosecond(0)
                .expect("ns")
                .format(&Rfc3339)
                .expect("format")
        };
        let now = OffsetDateTime::now_utc();
        let text = format!(
            "format = 1\nid = \"teapot-sessions-check-cli\"\nname = \"teapot sessions check cli tests\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-2pcb\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"testbed\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = {}\n",
            stamp(now - time::Duration::hours(1)),
            stamp(now + time::Duration::days(1)),
            self.testbed.port(),
        );
        let path = self.pass_path();
        fs::write(&path, text).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    fn run(&self, args: &[&str]) -> Output {
        let out = Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(args)
            .arg("--project")
            .arg(self.project())
            .env("HOME", self.root())
            .env("PATH", self.root().join("bin"))
            .env("XDG_RUNTIME_DIR", self.root().join("run"))
            .env("XDG_DATA_HOME", self.root().join("data"))
            .env("XDG_STATE_HOME", self.root().join("state"))
            .env_remove("XDG_CACHE_HOME")
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("TEAPOT_PLAYPEN")
            .env_remove("TEAPOT_ENFORCED")
            .env_remove("TEAPOT_DETACHED")
            .env("TERM", "xterm")
            .env("NO_COLOR", "1")
            .current_dir(self.root())
            .stdin(Stdio::null())
            .output()
            .expect("teapot runs");
        self.seen
            .borrow_mut()
            .push(format!("{}{}", stdout(&out), stderr(&out)));
        out
    }

    /// Runs with `--json`: the exit code and the envelope.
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

    /// A `sessions check` as JSON, with `want` as the exit code, checked
    /// against the published schema.
    fn check(&self, args: &[&str], want: i32) -> Value {
        let mut all = vec!["sessions", "check"];
        all.extend_from_slice(args);
        let (exit, value) = self.json(&all);
        assert_eq!(exit, want, "{all:?}: {value:#}");
        let infos = all_infos();
        let info = infos
            .iter()
            .find(|i| i.name() == "sessions.check")
            .expect("registered");
        let schema = if exit == 0 {
            info.schema().result.clone()
        } else {
            error_schema()
        };
        let errors = check(&schema, &value);
        assert!(errors.is_empty(), "{all:?}: {errors:#?}\n{value:#}");
        value
    }

    /// A `sessions check` as text, with `want` as the exit code.
    fn text(&self, args: &[&str], want: i32) -> String {
        let mut all = vec!["sessions", "check"];
        all.extend_from_slice(args);
        let out = self.run(&all);
        assert_eq!(
            code(&out),
            want,
            "{all:?}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        if want == 0 {
            stdout(&out)
        } else {
            stderr(&out)
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.testbed)
    }

    /// The text with what changes between runs replaced: the paths, the
    /// testbed's port and every RFC 3339 time.
    fn steady(&self, text: &str) -> String {
        let text = text
            .replace(&self.root().to_string_lossy().into_owned(), "<root>")
            .replace(&format!(":{}", self.testbed.port()), ":<port>");
        let bytes = text.as_bytes();
        let mut out = String::with_capacity(text.len());
        let mut i = 0;
        while i < bytes.len() {
            let stamp = i + 19 <= bytes.len()
                && bytes[i..i + 4].iter().all(u8::is_ascii_digit)
                && bytes[i + 4] == b'-'
                && bytes[i + 10] == b'T'
                && bytes[i + 13] == b':';
            if stamp {
                out.push_str("<time>");
                i += 19;
                while i < bytes.len() && !matches!(bytes[i], b' ' | b'"' | b',' | b'\n' | b')') {
                    i += 1;
                }
            } else {
                let c = text[i..].chars().next().expect("a char");
                out.push(c);
                i += c.len_utf8();
            }
        }
        out
    }

    /// An envelope as pretty JSON, steadied; the body similarity (it
    /// depends on a CSRF counter other tests share) is shown as present.
    fn pretty(&self, value: &Value) -> String {
        let mut value = value.clone();
        if let Some(check) = value.get_mut("check")
            && check["body_similarity"].is_number()
        {
            check["body_similarity"] = Value::String("<similarity>".to_owned());
        }
        self.steady(&serde_json::to_string_pretty(&value).expect("json"))
    }

    fn flows(&self) -> usize {
        let (exit, value) = self.json(&["flows", "list"]);
        assert_eq!(exit, 0, "{value:#}");
        value["flows"].as_array().map_or(0, Vec::len)
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
    }
}

fn all_infos() -> Vec<teapot_api::registry::CommandInfo> {
    all().expect("the declarations are valid")
}

// ---- the testbed, spoken to directly ------------------------------------------------

/// One request to the testbed; the response as text.
fn exchange(at: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(at).expect("connect");
    stream.set_read_timeout(Some(GUARD)).expect("timeout");
    stream.write_all(request.as_bytes()).expect("write");
    let mut got = Vec::new();
    stream.read_to_end(&mut got).expect("read");
    String::from_utf8_lossy(&got).into_owned()
}

/// Logs alice in; her `sid` value.
fn log_in(at: SocketAddr) -> String {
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
    assert!(posted.starts_with("HTTP/1.1 302"), "{posted}");
    let line = posted
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie: sid="))
        .expect("a session cookie");
    let value = &line["set-cookie: sid=".len()..];
    value.split(';').next().expect("value").trim().to_owned()
}

/// Ends the testbed session `sid`.
fn expire(at: SocketAddr, sid: &str) {
    let out = exchange(
        at,
        &format!(
            "POST /app/_expire HTTP/1.1\r\nHost: {at}\r\nCookie: sid={sid}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
}

// ---- the test ------------------------------------------------------------------------------

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine, one session: every outcome of the command in the order a person meets them"
)]
fn every_outcome_in_text_and_json_with_its_exit_code_and_no_value_printed() {
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let at = testbed.http_addr();
    let w = World::new(at);
    let sid = log_in(at);
    fs::write(w.root().join("sid.txt"), format!("{sid}\n")).expect("sid file");
    let made = w.json(&[
        "sessions",
        "create",
        "alice",
        "--domain",
        "127.0.0.1",
        "--cookie",
        "sid=@sid.txt",
    ]);
    assert_eq!(made.0, 0, "{:#}", made.1);
    let account = w.url("/app/account");

    // Refused by scope (it is empty): exit 4, nothing sent or spent.
    let refused = w.check(&["alice", "--url", &account], 4);
    insta::assert_snapshot!("check_refused_json", w.pretty(&refused));
    assert_eq!(w.flows(), 0);
    // An unknown session, and no probe URL: exit 1, with the fix.
    let unknown = w.check(&["carol", "--url", &account], 1);
    insta::assert_snapshot!("check_unknown_json", w.pretty(&unknown));
    let no_url = w.text(&["alice"], 1);
    insta::assert_snapshot!("check_no_url_text", w.steady(&no_url));

    let (exit, value) = w.json(&["scope", "add", "127.0.0.1"]);
    assert_eq!(exit, 0, "{value:#}");

    // The dry run states the 2 units and sends nothing.
    let dry = w.text(&["alice", "--url", &account, "--dry-run"], 0);
    insta::assert_snapshot!("check_dry_run_text", w.steady(&dry));
    assert!(dry.contains("2 units"), "{dry}");
    let dry = w.check(&["alice", "--url", &account, "--dry-run"], 0);
    assert_eq!(dry["check"]["units"], 2, "{dry:#}");
    assert_eq!(w.flows(), 0, "a dry run sends nothing");

    // No rule: unknown, and a rule proposed with why; not written.
    let proposed = w.check(&["alice", "--url", &account], 0);
    insta::assert_snapshot!("check_no_rule_json", w.pretty(&proposed));
    assert_eq!(proposed["check"]["state"], "unknown");
    assert_eq!(proposed["check"]["units"], 2);
    assert_eq!(
        proposed["check"]["proposed"],
        "status:3xx and res.header:location=\"/app/login\""
    );
    let config = || fs::read_to_string(w.project().join(".teapot/config.toml")).unwrap_or_default();
    assert!(!config().contains("logged-out"), "{}", config());
    assert_eq!(w.flows(), 2);

    // --save writes it.
    let saved = w.text(&["alice", "--url", &account, "--save"], 0);
    insta::assert_snapshot!("check_save_text", w.steady(&saved));
    assert!(config().contains("logged-out = "), "{}", config());

    // With the rule: logged-in, exit 0.
    let fine = w.text(&["alice", "--url", &account], 0);
    insta::assert_snapshot!("check_logged_in_text", w.steady(&fine));
    let fine = w.check(&["alice", "--url", &account], 0);
    assert_eq!(fine["check"]["state"], "logged-in", "{fine:#}");
    assert_eq!(fine["check"]["rule_matches_anon"], true);

    // Expired server-side: logged-out with the rule, exit 0 still.
    expire(at, &sid);
    let out = w.text(&["alice", "--url", &account], 0);
    insta::assert_snapshot!("check_logged_out_text", w.steady(&out));
    let out = w.check(&["alice", "--url", &account], 0);
    insta::assert_snapshot!("check_logged_out_json", w.pretty(&out));
    assert_eq!(out["check"]["state"], "logged-out", "{out:#}");
    assert_eq!(out["check"]["matched"], out["check"]["rule"]);

    // The cookie's value was printed nowhere.
    for printed in w.seen.borrow().iter() {
        assert!(!printed.contains(&sid), "{printed}");
    }
}
