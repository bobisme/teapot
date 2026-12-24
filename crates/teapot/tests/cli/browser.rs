//! Process tests of `teapot browser` and `teapot run` (bn-1a5): the built
//! binary, real engines on loopback, a private HOME and XDG directories in a
//! temporary directory, and a fake browser on `PATH` that records its
//! arguments, environment, pipe wiring and profile modes and exits (headed)
//! or answers `DevTools` until `Browser.close` (headless). One `#[ignore]`d
//! test drives a real Chromium.
//!
//! Every wait has a hang guard of at least 30 s; nothing asserts a
//! wall-clock duration. Each test ends by checking that no process it
//! started is left.

use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};
use teapot_test_support::facility::{Facility, has};
use teapot_test_support::pipe::{read_all, read_all_within};

use serde_json::Value;
use teapot_store::lock::EngineLock;
use teapot_store::project::ProjectDir;

use crate::exit_codes::{code, stderr, stdout};
use crate::interop::pid_listens_on;
use teapot_test_support::sock::bounded_within;

/// Hang guard for one wait.
const GUARD: Duration = Duration::from_secs(45);

/// Switches that turn Chromium's sandbox off: none may ever be passed.
const SANDBOX_OFF: &[&str] = &[
    "--no-sandbox",
    "--disable-setuid-sandbox",
    "--disable-namespace-sandbox",
    "--disable-seccomp-filter-sandbox",
    "--disable-gpu-sandbox",
    "--no-zygote-sandbox",
    "--no-zygote",
    "--single-process",
];

/// The fake browser: starts its fake renderer
/// (`crate::fake_renderer::SPAWN`, bn-3a3c), records under
/// `$FAKE_BROWSER_LOG/<pid>/`, and answers `DevTools` on fds 3 and 4.
/// Headed, it is closed (exits) two seconds after its initial page is
/// attached. With `FAKE_BROWSER_CDP=1`, a headed run serves one complete
/// page load first.
const FAKE_BROWSER: &str = r#"#!/bin/bash
log=/dev/null
if [ -n "$FAKE_BROWSER_LOG" ]; then
  log="$FAKE_BROWSER_LOG/$$"
  mkdir -p "$log"
  printf '%s\n' "$0" "$@" > "$log/argv"
  env > "$log/env"
  { readlink /proc/$$/fd/3; readlink /proc/$$/fd/4; } > "$log/fds"
  udd=""
  for a in "$@"; do case "$a" in --user-data-dir=*) udd="${a#--user-data-dir=}";; esac; done
  root="$(dirname "$udd")"
  stat -L -c '%a %n' "$root" "$root"/* > "$log/modes"
fi
closes=0
if ! printf '%s\n' "$@" | grep -qx -- '--headless=new' && [ "$FAKE_BROWSER_CDP" != 1 ]; then closes=1; fi
if true; then
  while IFS= read -r -d '' msg <&3; do
    id=$(printf '%s' "$msg" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
    method=$(printf '%s' "$msg" | sed -n 's/.*"method":"\([^"]*\)".*/\1/p')
    [ "$log" = /dev/null ] || echo "$method" >> "$log/cdp"
    case "$method" in
      Browser.close) exit 0;;
      Target.getTargets) printf '{"id":%s,"result":{"targetInfos":[{"targetId":"T0","type":"page","url":"about:blank"}]}}\0' "$id" >&4;;
      Page.navigate) printf '{"id":%s,"result":{"frameId":"F"}}\0{"method":"Page.loadEventFired","sessionId":"S1","params":{}}\0' "$id" >&4;;
      Runtime.evaluate) printf '{"id":%s,"result":{"result":{"type":"string","value":"{\\"href\\":\\"https://fake.test/\\",\\"title\\":\\"fake page\\"}"}}}\0' "$id" >&4; if [ "$FAKE_BROWSER_CDP" = 1 ]; then (trap '' HUP TERM; sleep 5 & wait) >&4 & exit 0; fi;;
      *) printf '{"id":%s,"result":{"targetId":"T1","sessionId":"S1"}}\0' "$id" >&4;;
    esac
    if [ "$closes" = 1 ] && [ "$method" = Page.enable ]; then sleep 2; exit 0; fi
  done
  exit 0
fi
exit 0
"#;

/// `script` with its fake renderer started first (bn-3a3c).
pub fn with_renderer(script: &str) -> String {
    let (shebang, rest) = script.split_once('\n').expect("a shebang line");
    format!("{shebang}\n{}\n{rest}", crate::fake_renderer::SPAWN)
}

struct World {
    tmp: tempfile::TempDir,
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(began.elapsed() < GUARD, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "p", "log"] {
            fs::create_dir(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let world = Self { tmp };
        // Any free port: tests run in parallel.
        world.config("[proxy]\nport = 0\n");
        world
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn project(&self) -> PathBuf {
        self.root().join("p")
    }

    fn dir(&self) -> ProjectDir {
        ProjectDir::new(self.project())
    }

    fn fake_browser(&self) -> PathBuf {
        let path = self.root().join("bin/chromium");
        fs::write(&path, with_renderer(FAKE_BROWSER)).expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
        path
    }

    /// The binary with a private HOME and XDG directories (no
    /// `XDG_CACHE_HOME`: profiles go under `$HOME/.cache/teapot`), `PATH`
    /// the test's own `bin` then the system's (for `sh`, `sed`, `curl`),
    /// and the project given.
    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
        // `--project` first: after `run --` it would be the command's.
        cmd.arg("--project").arg(self.project()).args(args);
        self.environment(&mut cmd);
        cmd
    }

    /// [`World::command`] without the `--project` it adds: `args` name one.
    fn bare(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
        cmd.args(args);
        self.environment(&mut cmd);
        cmd
    }

    /// The world's environment for `cmd`.
    fn environment(&self, cmd: &mut Command) {
        let path = format!("{}:/usr/bin:/bin", self.root().join("bin").display());
        cmd.env("HOME", self.root())
            .env("PATH", path)
            .env("XDG_RUNTIME_DIR", self.root().join("run"))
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
            .env_remove("NO_COLOR")
            .env_remove("TEAPOT_ENGINE_LOG")
            .current_dir(self.root())
            .stdin(Stdio::null());
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("teapot runs")
    }

    fn config(&self, text: &str) {
        let store = self.project().join(".teapot");
        fs::create_dir_all(&store).expect("store dir");
        fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).expect("chmod");
        fs::write(store.join("config.toml"), text).expect("config");
    }

    /// The one recorded run of the fake browser.
    fn log(&self, file: &str) -> String {
        let runs: Vec<PathBuf> = fs::read_dir(self.root().join("log"))
            .expect("log")
            .flatten()
            .map(|e| e.path())
            .collect();
        assert_eq!(runs.len(), 1, "{runs:?}");
        fs::read_to_string(runs[0].join(file)).unwrap_or_default()
    }

    fn profiles(&self) -> PathBuf {
        self.root().join(".cache/teapot/browser-profiles")
    }

    fn engine_gone(&self) {
        assert_eq!(
            EngineLock::holder(&self.dir().lock_path()).expect("lock readable"),
            None,
            "an engine still holds the project"
        );
    }

    fn assert_no_leftovers(&self) {
        teapot_test_support::procs::wait_none_left(self.root(), GUARD)
            .expect("no process of the test is left");
    }
}

/// Every JSON line of `text`.
fn json_lines(text: &str) -> Vec<Value> {
    text.lines()
        .filter(|l| l.starts_with('{'))
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
        .collect()
}

fn ca_pin(world: &World) -> String {
    let out = world.run(&["ca", "show", "--json"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let value = json_lines(&stdout(&out)).pop().expect("envelope");
    let pin = value
        .pointer("/ca/spki_pin")
        .or_else(|| value.pointer("/ca/certificate/spki_pin"))
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("no spki_pin in {value:#}"));
    pin.to_owned()
}

#[test]
#[allow(clippy::too_many_lines, reason = "one end-to-end scenario")]
fn headless_browser_starts_an_engine_loads_through_it_and_leaves_nothing() {
    let world = World::new();
    let exe = world.fake_browser();
    let out = world.run(&["browser", "--headless", "https://fake.test/", "--json"]);
    assert_eq!(code(&out), 0, "{}\n{}", stdout(&out), stderr(&out));
    // One stream item (the launch), then the one final envelope.
    let lines = json_lines(&stdout(&out));
    assert_eq!(lines.len(), 2, "{lines:#?}");
    let launched = &lines[0];
    let result = &lines[1]["browser"];
    assert_eq!(result["launched"], *launched);
    assert_eq!(result["page"]["title"], "fake page");
    assert_eq!(result["page"]["error"], Value::Null);
    assert_eq!(result["ended_by"], "teapot");
    assert_eq!(result["profile_removed"], true);
    assert_eq!(result["engine_started"], true);
    assert_eq!(launched["found_by"], "path");
    assert_eq!(launched["executable"], exe.display().to_string());

    // The exact flags, recorded by the browser itself.
    let argv: Vec<String> = world.log("argv").lines().map(str::to_owned).collect();
    assert_eq!(argv[0], exe.display().to_string(), "exec'd, not wrapped");
    let launch_args: Vec<String> = serde_json::from_value(launched["args"].clone()).expect("args");
    assert_eq!(argv[1..], launch_args[..]);
    let profile = PathBuf::from(launched["profile"].as_str().expect("profile"));
    assert!(
        profile.starts_with(world.profiles()),
        "{}",
        profile.display()
    );
    let proxy = launched["proxy"].as_str().expect("proxy");
    assert!(proxy.starts_with("http://127.0.0.1:"), "{proxy}");
    let pin = ca_pin(&world);
    assert_eq!(launched["spki_pin"], pin);
    let expected: Vec<String> = [
        "--remote-debugging-pipe".to_owned(),
        format!("--user-data-dir={}", profile.join("profile").display()),
        format!("--proxy-server={proxy}"),
        "--proxy-bypass-list=<-loopback>".to_owned(),
        format!("--ignore-certificate-errors-spki-list={pin}"),
        "--webrtc-ip-handling-policy=disable_non_proxied_udp".to_owned(),
        "--disable-background-networking".to_owned(),
        "--disable-component-update".to_owned(),
        "--disable-sync".to_owned(),
        "--no-first-run".to_owned(),
        "--no-default-browser-check".to_owned(),
        "--disable-default-apps".to_owned(),
        "--disable-domain-reliability".to_owned(),
        "--disable-client-side-phishing-detection".to_owned(),
        "--metrics-recording-only".to_owned(),
        "--disable-component-extensions-with-background-pages".to_owned(),
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".to_owned(),
        "--disable-quic".to_owned(),
        "--disable-features=DnsOverHttps,OptimizationHints,MediaRouter,Translate,WebRtcHideLocalIpsWithMdns,PreconnectToSearch,NetworkTimeServiceQuerying,AutofillServerCommunication,SpareRendererForSitePerProcess".to_owned(),
        "--headless=new".to_owned(),
        "--disable-gpu".to_owned(),
        // The page is loaded over CDP, not from the command line (bn-3mn).
        "about:blank".to_owned(),
    ]
    .into();
    assert_eq!(argv[1..], expected[..]);
    for arg in &argv {
        let name = arg.split('=').next().unwrap_or("");
        assert!(!SANDBOX_OFF.contains(&name), "{arg}");
    }

    // fds 3 and 4 are the DevTools pipes; the profile tree was 0700; the
    // browser's HOME and XDG directories are inside it; no display.
    let fds = world.log("fds");
    assert_eq!(
        fds.lines().filter(|l| l.starts_with("pipe:")).count(),
        2,
        "{fds}"
    );
    for line in world.log("modes").lines() {
        let (mode, path) = line.split_once(' ').expect("mode path");
        if !path.ends_with("/owner") && !path.ends_with("/lock") && !path.ends_with("/outer") {
            assert_eq!(mode, "700", "{line}");
        }
    }
    let env = world.log("env");
    for (name, sub) in [
        ("HOME", "home"),
        ("XDG_CONFIG_HOME", "config"),
        ("XDG_CACHE_HOME", "cache"),
        ("XDG_DATA_HOME", "data"),
    ] {
        let want = format!("{name}={}", profile.join(sub).display());
        assert!(env.lines().any(|l| l == want), "{want} not in {env}");
    }
    // bn-gncm4: the browser's TMPDIR is the profile's `tmp` (or the short
    // directory it links to), so Chromium's singleton directory goes with it.
    let tmpdir = env
        .lines()
        .find_map(|l| l.strip_prefix("TMPDIR="))
        .unwrap_or_else(|| panic!("no TMPDIR in {env}"));
    let tmpdir = std::path::Path::new(tmpdir);
    assert!(
        tmpdir == profile.join("tmp")
            || tmpdir
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("tp-")),
        "{}",
        tmpdir.display()
    );
    assert!(fs::symlink_metadata(tmpdir).is_err(), "temp directory left");
    assert!(!env.lines().any(|l| l.starts_with("DISPLAY=")));

    // The profile is gone, the engine this command started is stopped, and
    // no process is left.
    assert!(fs::symlink_metadata(&profile).is_err(), "profile left");
    assert_eq!(
        fs::read_dir(world.profiles()).expect("profiles").count(),
        0,
        "profiles left"
    );
    world.engine_gone();
    world.assert_no_leftovers();
}

#[test]
fn browser_prints_only_the_final_result_in_text_and_pretty() {
    let world = World::new();
    world.fake_browser();
    let mut shown = Vec::new();
    for format in ["text", "pretty"] {
        let out = world.run(&[
            "browser",
            "--headless",
            "https://fake.test/",
            "--format",
            format,
            "--no-color",
            "--fields",
            "ended_by,engine_started,page,profile_removed",
        ]);
        let printed = stdout(&out);
        assert_eq!(code(&out), 0, "{printed}\n{}", stderr(&out));
        assert!(printed.starts_with("ended_by  "), "{printed}");
        let printed = crate::test_support::normalize_temp_path(&printed, world.root(), "<tmp>");
        shown.push(format!("--format {format}\n{printed}"));
        world.engine_gone();
    }
    insta::assert_snapshot!("browser-completed-text", shown.join("\n"));
    world.assert_no_leftovers();
}

#[test]
fn headed_browser_reuses_a_running_engine_and_keeps_it() {
    let world = World::new();
    world.fake_browser();
    // The engine has a display (the browser takes the engine's).
    let out = world
        .command(&["proxy", "start", "--detach", "--json"])
        .env("DISPLAY", ":99")
        .env("FAKE_BROWSER_CDP", "1")
        .output()
        .expect("start");
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let engine = json_lines(&stdout(&out)).pop().expect("envelope")["proxy"]["engine"].clone();

    let out = world
        .command(&["browser", "https://fake.test/", "--json"])
        .env("FAKE_BROWSER_CDP", "1")
        .output()
        .expect("browser");
    assert_eq!(
        code(&out),
        0,
        "{}\n{}\nCDP:\n{}",
        stdout(&out),
        stderr(&out),
        world.log("cdp")
    );
    let result = json_lines(&stdout(&out)).pop().expect("envelope")["browser"].clone();
    assert_eq!(result["ended_by"], "browser");
    assert_eq!(result["engine_started"], false);
    assert_eq!(result["profile_removed"], true);
    // bn-2bfz: the session's own listener, not the engine's main one.
    let proxy = result["launched"]["proxy"].as_str().expect("proxy");
    assert!(proxy.starts_with("http://127.0.0.1:"), "{proxy}");
    assert_ne!(
        proxy,
        format!("http://{}", engine["listener"].as_str().expect("listener"))
    );
    let argv = world.log("argv");
    assert!(!argv.lines().any(|l| l.starts_with("--headless")), "{argv}");
    assert_eq!(argv.lines().last(), Some("about:blank"));
    let cdp = world.log("cdp");
    assert!(cdp.lines().any(|method| method == "Target.setAutoAttach"));
    assert!(cdp.lines().any(|method| method == "Page.navigate"));
    assert!(world.log("env").lines().any(|l| l == "DISPLAY=:99"));

    // The engine is still there; stop it.
    assert!(
        EngineLock::holder(&world.dir().lock_path())
            .expect("lock")
            .is_some()
    );
    let out = world.run(&["proxy", "stop"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    world.engine_gone();
    world.assert_no_leftovers();
}

#[test]
fn project_browser_config_needs_approval_and_sandbox_switches_are_refused() {
    let world = World::new();
    let exe = world.fake_browser();
    world.config(&format!(
        "[proxy]\nport = 0\n[browser]\npath = \"{}\"\n",
        exe.display()
    ));
    let out = world.run(&["browser", "--headless", "https://fake.test/", "--json"]);
    assert_eq!(code(&out), 4, "{}\n{}", stdout(&out), stderr(&out));
    let error = json_lines(&stderr(&out)).pop().expect("error");
    assert_eq!(
        error["error"]["reason"], "browser-config-not-approved",
        "{error:#}"
    );
    // bn-3rgp: the fix is the exact command that approves these values with
    // no terminal; the message names the typed form too.
    let fix = error["error"]["fix"].as_str().expect("fix").to_owned();
    assert!(
        fix.starts_with(&format!(
            "teapot browser approve {} --digest ",
            exe.display()
        )) && fix.contains(" --yes"),
        "{error:#}"
    );
    assert!(
        error["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("--approve-config")),
        "{error:#}"
    );
    // The typed form needs a person: with no terminal it is refused.
    let out = world.run(&[
        "browser",
        "--headless",
        "--approve-config",
        "https://fake.test/",
    ]);
    assert_eq!(code(&out), 4, "{}", stderr(&out));
    assert!(!world.root().join("state/teapot/approvals").exists());
    // Nothing ran, and the engine started for the attempts is gone.
    assert_eq!(
        fs::read_dir(world.root().join("log")).expect("log").count(),
        0
    );
    world.engine_gone();

    // The fix as printed, with no terminal, approves them; then the browser
    // runs (bn-3rgp).
    let words: Vec<&str> = fix
        .strip_prefix("teapot ")
        .expect("a teapot command")
        .split_whitespace()
        .collect();
    let out = world.run(&words);
    assert_eq!(code(&out), 0, "{}\n{}", stdout(&out), stderr(&out));
    assert!(world.root().join("state/teapot/approvals").exists());
    let out = world.run(&["browser", "--headless", "https://fake.test/", "--json"]);
    assert_eq!(code(&out), 0, "{}\n{}", stdout(&out), stderr(&out));
    let result = json_lines(&stdout(&out)).pop().expect("envelope")["browser"].clone();
    assert_eq!(result["launched"]["found_by"], "config", "{result:#}");
    world.engine_gone();
    // A changed browser.args lapses the approval.
    world.config(&format!(
        "[proxy]\nport = 0\n[browser]\npath = \"{}\"\nargs = [\"--lang=de\"]\n",
        exe.display()
    ));
    let out = world.run(&["browser", "--headless", "https://fake.test/", "--json"]);
    assert_eq!(code(&out), 4, "{}", stderr(&out));
    assert!(stderr(&out).contains("browser-config-not-approved"));
    world.engine_gone();
    // The old command now names values that are not in config: refused.
    let out = world.run(&words);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    assert!(stderr(&out).contains("digest-changed"), "{}", stderr(&out));
    fs::remove_dir_all(world.root().join("log")).expect("rm log");
    fs::create_dir(world.root().join("log")).expect("log");

    // A sandbox switch in browser.args is refused by config itself.
    world.config("[proxy]\nport = 0\n[browser]\nargs = [\"--no-sandbox\"]\n");
    let out = world.run(&["browser", "--headless", "https://fake.test/", "--json"]);
    assert_ne!(code(&out), 0);
    assert!(stderr(&out).contains("sandbox"), "{}", stderr(&out));
    assert_eq!(
        fs::read_dir(world.root().join("log")).expect("log").count(),
        0
    );
    world.engine_gone();
    world.assert_no_leftovers();
}

/// bn-3rgp (review): doctor inside a running engine (its database has a
/// write-ahead log) takes the project ID from the engine, finds the
/// approval and probes the configured browser.
#[test]
fn doctor_in_a_running_engine_finds_the_approval_and_probes_the_browser() {
    let world = World::new();
    let exe = world.fake_browser();
    let exe_text = exe.display().to_string();
    world.config(&format!(
        "[proxy]\nport = 0\n[browser]\npath = \"{exe_text}\"\n"
    ));
    // The engine makes the project; approving goes through it.
    let out = world.run(&["proxy", "start", "--detach", "--json"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(
        world.project().join(".teapot/project.db-wal").exists(),
        "a running engine keeps its WAL"
    );
    // The digest, from the refusal of a wrong one.
    approve_browser(&world, &exe_text);

    let out = world.run(&["doctor", "--json"]);
    let value: Value = json_lines(&stdout(&out)).pop().expect("envelope");
    let browser = value["checks"]
        .as_array()
        .and_then(|a| a.iter().find(|c| c["id"] == "browser"))
        .unwrap_or_else(|| panic!("no browser check: {value}"))
        .clone();
    let detail = browser["detail"].as_str().expect("detail");
    assert!(detail.contains(&exe_text), "{browser}");
    assert!(
        !detail.contains("not approved") && !detail.contains("not checked"),
        "{browser}"
    );
    // The fake was run with --version.
    let probed = fs::read_dir(world.root().join("log"))
        .expect("log")
        .flatten()
        .any(|run| {
            fs::read_to_string(run.path().join("argv"))
                .is_ok_and(|argv| argv.lines().any(|l| l == "--version"))
        });
    assert!(probed, "doctor did not probe the approved browser");
    let out = world.run(&["proxy", "stop"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    world.engine_gone();
    world.assert_no_leftovers();
}

/// bn-3mc2: a detached engine hands its children none of its own markers
/// (`TEAPOT_ENGINE_LOG`, `TEAPOT_DETACHED`,
/// `TEAPOT_ENGINE_INSTANCE`) and a `/dev/null` standard input,
/// so a child that is itself a teapot starts and does its work instead of
/// failing closed on a lock that is not its own.
///
/// The engine runs the approved browser with `--version` (what `doctor`
/// does in the engine, `RealSystem::version_of`); this browser is a script
/// that records what it was given and then starts a second, detached engine
/// for another project with the same binary.
#[test]
fn a_child_teapot_of_a_detached_engine_starts_and_does_its_work() {
    let world = World::new();
    let out = world.root().join("child-out");
    fs::create_dir(&out).expect("out dir");
    let other = world.root().join("other-project");
    fs::create_dir(&other).expect("other project");
    let browser = world.root().join("bin/chromium-teapot");
    fs::write(
        &browser,
        format!(
            r#"#!/bin/sh
case "$1" in --version) ;; *) exit 0 ;; esac
{{
  echo "log=${{TEAPOT_ENGINE_LOG-unset}}"
  echo "detached=${{TEAPOT_DETACHED-unset}}"
  echo "instance=${{TEAPOT_ENGINE_INSTANCE-unset}}"
  echo "stdin=$(readlink /proc/$$/fd/0)"
}} > "{out}/env"
"{teapot}" --project "{other}" proxy start --detach --listen 127.0.0.1:0 --json \
  > "{out}/start.out" 2> "{out}/start.err" < /dev/null
echo $? > "{out}/start.code"
echo "Chromium 120.0.0.0"
"#,
            out = out.display(),
            teapot = env!("CARGO_BIN_EXE_teapot"),
            other = other.display(),
        ),
    )
    .expect("write");
    fs::set_permissions(&browser, fs::Permissions::from_mode(0o755)).expect("chmod");
    let exe_text = browser.display().to_string();
    world.config(&format!(
        "[proxy]\nport = 0\n[browser]\npath = \"{exe_text}\"\n"
    ));
    let run = world.run(&["proxy", "start", "--detach", "--json"]);
    assert_eq!(code(&run), 0, "{}", stderr(&run));
    approve_browser(&world, &exe_text);

    let doctor = world.run(&["doctor", "--json"]);
    assert!(
        !stdout(&doctor).is_empty(),
        "doctor answered: {}",
        stderr(&doctor)
    );
    let seen = fs::read_to_string(out.join("env")).expect("the browser was probed");
    assert_eq!(
        seen, "log=unset\ndetached=unset\ninstance=unset\nstdin=/dev/null\n",
        "the child saw the engine's markers or standard input"
    );
    let start_code = fs::read_to_string(out.join("start.code")).expect("the child teapot ran");
    let start_err = fs::read_to_string(out.join("start.err")).unwrap_or_default();
    assert_eq!(
        start_code.trim(),
        "0",
        "the child teapot failed: {start_err}"
    );
    let started = json_lines(&fs::read_to_string(out.join("start.out")).expect("start.out"))
        .pop()
        .expect("envelope");
    assert_eq!(started["proxy"]["state"], "running", "{started}");

    // Both engines stop, and nothing is left.
    let stop_other = world
        .bare(&["--project", &other.display().to_string(), "proxy", "stop"])
        .output()
        .expect("stop");
    assert_eq!(code(&stop_other), 0, "{}", stderr(&stop_other));
    let stop = world.run(&["proxy", "stop"]);
    assert_eq!(code(&stop), 0, "{}", stderr(&stop));
    world.engine_gone();
    world.assert_no_leftovers();
}

/// Approves the browser at `exe_text` for the world's project, through its
/// running engine (the digest comes from the refusal of a wrong one).
fn approve_browser(world: &World, exe_text: &str) {
    let zeros = "0".repeat(64);
    let out = world.run(&[
        "browser", "approve", exe_text, "--digest", &zeros, "--yes", "--json",
    ]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    let error = json_lines(&stderr(&out)).pop().expect("error");
    let message = error["error"]["message"].as_str().expect("message");
    let digest = message
        .split("have the digest ")
        .nth(1)
        .and_then(|rest| rest.get(..64))
        .unwrap_or_else(|| panic!("no digest in {message}"))
        .to_owned();
    let out = world.run(&[
        "browser", "approve", exe_text, "--digest", &digest, "--yes", "--json",
    ]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
}

#[test]
fn no_browser_found_is_exit_2_with_the_fix() {
    let world = World::new();
    let out = world
        .command(&["browser", "--headless", "https://fake.test/", "--json"])
        // bn-2358: only the world's own `bin` (empty: no fake browser is
        // written in this test), so no browser is found on any machine.
        // With `/usr/bin` on PATH the CI runner's Chrome was found: the
        // test then ran a real headless browser against fake.test for 19 s
        // and checked nothing.
        .env("PATH", self_bin(&world))
        .output()
        .expect("runs");
    let error = json_lines(&stderr(&out))
        .pop()
        .unwrap_or_else(|| panic!("no error envelope: {}", stderr(&out)));
    assert_eq!(error["error"]["reason"], "browser-not-found", "{error:#}");
    assert_eq!(code(&out), 2);
    assert!(
        error["error"]["fix"]
            .as_str()
            .is_some_and(|f| f.contains("browser.path")),
        "{error:#}"
    );
    world.engine_gone();
    world.assert_no_leftovers();
}

/// The world's `bin` directory, as a `PATH`.
fn self_bin(world: &World) -> PathBuf {
    world.root().join("bin")
}

/// The run envelope `teapot run --json` leaves on standard error.
fn run_result(out: &Output) -> Value {
    json_lines(&stderr(out))
        .into_iter()
        .rev()
        .find(|v| v.get("run").is_some())
        .unwrap_or_else(|| panic!("no run envelope: {}", stderr(out)))["run"]
        .clone()
}

#[test]
fn run_sets_the_variables_for_the_child_only_and_passes_its_exit_status() {
    let world = World::new();
    let dump = world.root().join("child.env");
    let script = format!("env > {}; echo out; exit 7", dump.display());
    let out = world
        .command(&["run", "--json", "--", "/bin/sh", "-c", &script]) // skip-guard: test data: a path given to the code under test, never looked up here
        .env("NO_PROXY", "example.com")
        .env("no_proxy", "example.com")
        .output()
        .expect("runs");
    assert_eq!(code(&out), 7, "{}", stderr(&out));
    // The child owns standard output; teapot's result is on standard error.
    assert_eq!(stdout(&out), "out\n");
    let result = run_result(&out);
    assert_eq!(result["exit_code"], 7);
    assert_eq!(result["engine_started"], true);
    let proxy = result["proxy"].as_str().expect("proxy").to_owned();
    let ca = result["ca_file"].as_str().expect("ca").to_owned();
    assert!(proxy.starts_with("http://127.0.0.1:"), "{proxy}");
    assert_eq!(
        Path::new(&ca),
        world.root().join("data/teapot/ca/teapot-ca.pem")
    );

    let env = fs::read_to_string(&dump).expect("child env");
    for name in ["http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY"] {
        assert!(
            env.lines().any(|l| l == format!("{name}={proxy}")),
            "{name} in {env}"
        );
    }
    for name in [
        "SSL_CERT_FILE",
        "CURL_CA_BUNDLE",
        "REQUESTS_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
    ] {
        assert!(
            env.lines().any(|l| l == format!("{name}={ca}")),
            "{name} in {env}"
        );
    }
    assert!(
        !env.lines()
            .any(|l| l.starts_with("NO_PROXY=") || l.starts_with("no_proxy=")),
        "{env}"
    );
    // teapot's own environment is untouched: the engine it started is gone
    // and the child's variables named nothing teapot uses afterwards.
    world.engine_gone();
    world.assert_no_leftovers();
}

#[test]
fn run_reports_signals_as_128_plus_and_passes_sigterm_on() {
    let world = World::new();
    // skip-guard: test data: a path given to the code under test, never looked up here
    let out = world.run(&["run", "--", "/bin/sh", "-c", "kill -TERM $$"]);
    assert_eq!(code(&out), 143, "{}", stderr(&out));

    // A long command, and SIGTERM to teapot: passed on, the command ends.
    let marker = world.root().join("started");
    let script = format!("touch {}; exec sleep 30", marker.display());
    let mut child = world
        .command(&["run", "--json", "--", "/bin/sh", "-c", &script]) // skip-guard: test data: a path given to the code under test, never looked up here
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    wait_for("the command to start", || marker.exists());
    let pid = child.id().to_string();
    let killed = Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .expect("kill");
    assert!(killed.success());
    let began = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break status;
        }
        assert!(began.elapsed() < GUARD, "teapot run did not end");
        std::thread::sleep(Duration::from_millis(25));
    };
    let err = child.stderr.take().map_or_else(String::new, read_all);
    assert_eq!(status.code(), Some(143), "{err}");
    assert!(err.contains("\"signal\":15"), "{err}");
    world.engine_gone();
    world.assert_no_leftovers();
}

#[test]
fn run_curl_over_https_is_captured() {
    if !has(Facility::Curl) {
        return;
    }
    let world = World::new();
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let origin = testbed.https_addr();
    // The engine verifies the origin against the testbed's CA.
    let testbed_ca = world.root().join("testbed-ca.pem");
    fs::write(&testbed_ca, testbed.ca_pem()).expect("ca");
    let url = format!("https://{origin}/hello");
    let out = world
        .command(&["run", "--", "curl", "-sS", "--max-time", "30", &url])
        .env("SSL_CERT_FILE", &testbed_ca)
        .output()
        .expect("runs");
    assert_eq!(code(&out), 0, "{}\n{}", stdout(&out), stderr(&out));
    assert!(!stdout(&out).is_empty(), "{}", stderr(&out));
    testbed.shutdown();

    // The flow is in the store.
    let conn = teapot_store::open::open_read(&world.dir()).expect("open");
    let (count, scheme, status): (i64, Option<String>, Option<i64>) = conn
        .query_row(
            "SELECT count(*), max(scheme), max(status) FROM flows WHERE port = ?1",
            [i64::from(origin.port())],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .expect("query");
    assert_eq!(
        (count, scheme.as_deref(), status),
        (1, Some("https"), Some(200))
    );
    world.engine_gone();
    world.assert_no_leftovers();
}

/// A real Chromium, headless: the page loads through the proxy with no
/// certificate error, the renderers run seccomp mode 2, the profile is
/// gone, and nothing is written under `$HOME/.config`. Run with
/// `cargo test -p teapot --test cli browser::real -- --ignored`; it uses
/// Playwright's Chromium (`$PLAYWRIGHT_BROWSERS_PATH` or
/// `~/.cache/ms-playwright`) or one on `PATH`.
#[test]
#[ignore = "drives a real Chromium"]
fn real_chromium_loads_a_page_with_its_sandbox_on() {
    let world = World::new();
    let real_home = std::env::var_os("HOME").map(PathBuf::from).expect("HOME");
    let playwright = std::env::var_os("PLAYWRIGHT_BROWSERS_PATH")
        .map_or_else(|| real_home.join(".cache/ms-playwright"), PathBuf::from);
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let testbed_ca = world.root().join("testbed-ca.pem");
    fs::write(&testbed_ca, testbed.ca_pem()).expect("ca");
    let url = format!("https://{}/hello", testbed.https_addr());
    let path = format!(
        "{}:{}",
        world.root().join("bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = world
        .command(&["browser", "--headless", &url, "--json"])
        .env("PATH", path)
        .env("PLAYWRIGHT_BROWSERS_PATH", &playwright)
        .env("SSL_CERT_FILE", &testbed_ca)
        .env_remove("FAKE_BROWSER_LOG")
        .output()
        .expect("runs");
    testbed.shutdown();
    assert_eq!(code(&out), 0, "{}\n{}", stdout(&out), stderr(&out));
    let result = json_lines(&stdout(&out)).pop().expect("envelope")["browser"].clone();
    eprintln!("{result:#}");
    assert_eq!(result["page"]["error"], Value::Null, "{result:#}");
    assert!(
        result["page"]["href"]
            .as_str()
            .is_some_and(|h| h.starts_with("https://"))
    );
    assert_eq!(result["sandbox"]["verified"], true, "{result:#}");
    assert!(
        result["sandbox"]["renderers"]
            .as_array()
            .is_some_and(|r| !r.is_empty() && r.iter().all(|r| r["seccomp"] == 2)),
        "{result:#}"
    );
    assert_eq!(result["profile_removed"], true);
    let profile = PathBuf::from(result["launched"]["profile"].as_str().expect("profile"));
    assert!(fs::symlink_metadata(&profile).is_err());
    // Nothing under the test HOME's .config (crashpad, NSS) or .pki.
    assert!(
        !world.root().join(".config").exists(),
        ".config was written"
    );
    assert!(!world.root().join(".pki").exists(), ".pki was written");
    // The flow of the page is captured.
    let conn = teapot_store::open::open_read(&world.dir()).expect("open");
    let count: i64 = conn
        .query_row(
            "SELECT count(*) FROM flows WHERE scheme = 'https'",
            [],
            |r| r.get(0),
        )
        .expect("query");
    assert!(count >= 1, "no https flow captured");
    world.engine_gone();
    world.assert_no_leftovers();
}

// ------------------------------------------- bn-2bfz: the session's listener

/// A fake headless browser that, when told to navigate, sends requests
/// through its `--proxy-server` with curl (to the testbed on
/// `$FAKE_OWN_PORT`, by names pinned to it), writes each result to its log,
/// writes `ready`, and answers the navigation once `go` exists (so the test
/// can look at the engine while the session runs).
const FAKE_OWN_BROWSER: &str = r#"#!/bin/bash
log="$FAKE_BROWSER_LOG/$$"
mkdir -p "$log"
printf '%s\n' "$0" "$@" > "$log/argv"
proxy=""
for a in "$@"; do case "$a" in --proxy-server=*) proxy="${a#--proxy-server=}";; esac; done
port="$FAKE_OWN_PORT"
c() { name=$1; shift; curl -sS --max-time 20 -o "$log/$name.body" -w '%{http_connect} %{http_code}' -x "$proxy" "$@" > "$log/$name" 2>"$log/$name.err"; }
while IFS= read -r -d '' msg <&3; do
  id=$(printf '%s' "$msg" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  method=$(printf '%s' "$msg" | sed -n 's/.*"method":"\([^"]*\)".*/\1/p')
  case "$method" in
    Browser.close) exit 0;;
    Page.navigate)
      if [ -n "$port" ]; then
        c connect_host -p "http://clients2.google.com:$port/hello"
        c plain_host "http://clients2.google.com:$port/hello"
        c plain_path "http://accounts.google.com:$port/ListAccounts?gpsia=1"
        c plain_other -H 'Upgrade-Insecure-Requests: 1' "http://accounts.google.com:$port/hello"
        c tunnel_path -p "http://accounts.google.com:$port/ListAccounts"
      fi
      if [ -n "$FAKE_OWN_TLS_PORT" ]; then
        u="https://accounts.google.com:$FAKE_OWN_TLS_PORT"
        curl -sS --max-time 20 -k -x "$proxy" -w '%{http_code}' -o /dev/null \
          -H 'Sec-Fetch-Site: none' -H 'Sec-Fetch-Mode: navigate' -H 'Sec-Fetch-Dest: document' \
          -H 'Upgrade-Insecure-Requests: 1' "$u/ListAccounts?gpsia=1" > "$log/tls_nav" 2>"$log/tls_nav.err"
        curl -sS --max-time 20 -k -x "$proxy" -w '%{http_code} %{num_connects};' \
          -o /dev/null "$u/favicon.ico" -o /dev/null "$u/ListAccounts?gpsia=1" -o /dev/null "$u/favicon.ico" \
          > "$log/tls_seq" 2>"$log/tls_seq.err"
      fi
      printf '%s\n' "$proxy" > "$log/proxy"
      touch "$log/ready"
      i=0; while [ ! -e "$log/go" ] && [ $i -lt 600 ]; do sleep 0.1; i=$((i+1)); done
      printf '{"id":%s,"result":{"frameId":"F"}}\0{"method":"Page.loadEventFired","sessionId":"S1","params":{}}\0' "$id" >&4;;
    Runtime.evaluate) printf '{"id":%s,"result":{"result":{"type":"string","value":"{\\"href\\":\\"https://fake.test/\\",\\"title\\":\\"fake page\\"}"}}}\0' "$id" >&4;;
    *) printf '{"id":%s,"result":{"targetId":"T1","sessionId":"S1"}}\0' "$id" >&4;;
  esac
done
exit 0
"#;

impl World {
    fn fake_own_browser(&self) {
        let path = self.root().join("bin/chromium");
        fs::write(&path, with_renderer(FAKE_OWN_BROWSER)).expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    /// `proxy start --detach --json` with `env` and `extra`; the engine.
    fn start_engine(&self, env: &[(&str, String)], extra: &[&str]) -> Value {
        let mut args = vec!["proxy", "start", "--detach", "--json"];
        args.extend_from_slice(extra);
        let mut cmd = self.command(&args);
        for (k, v) in env {
            cmd.env(k, v);
        }
        let out = cmd.output().expect("start");
        assert_eq!(code(&out), 0, "{}\n{}", stdout(&out), stderr(&out));
        json_lines(&stdout(&out)).pop().expect("envelope")["proxy"]["engine"].clone()
    }

    /// The one run directory of the fake browser, once it is `ready`.
    fn ready_run(&self) -> PathBuf {
        let mut run = None;
        wait_for("the fake browser to send its requests", || {
            run = fs::read_dir(self.root().join("log")).ok().and_then(|d| {
                d.flatten()
                    .map(|e| e.path())
                    .find(|p| p.join("ready").exists())
            });
            run.is_some()
        });
        run.expect("run")
    }

    fn health(&self) -> Value {
        let out = self.run(&["proxy", "status", "--json"]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        json_lines(&stdout(&out)).pop().expect("envelope")["proxy"]["health"].clone()
    }

    /// Rows of `sql` (one `json_array(...)` column) from the project store.
    ///
    /// bn-3obc: the engine's writer commits capture in batches, so a flow
    /// whose client already has its answer may not be in the file yet. A
    /// command through the engine sees it (`flows list` first waits for every
    /// record the engine has accepted to commit, bn-3akz); this direct read
    /// is not such a command, so with an engine running it asks for that
    /// wait first. With none running, everything is committed.
    fn rows(&self, sql: &str) -> Vec<Value> {
        if EngineLock::holder(&self.dir().lock_path())
            .expect("lock readable")
            .is_some()
        {
            let out = self.run(&["flows", "list", "--limit", "1", "--json"]);
            assert_eq!(code(&out), 0, "{}", stderr(&out));
        }
        let conn = teapot_store::open::open_read(&self.dir()).expect("open");
        let mut stmt = conn.prepare(sql).expect("prepare");
        stmt.query_map([], |r| r.get::<_, String>(0))
            .expect("query")
            .map(|r| serde_json::from_str(&r.expect("row")).expect("json"))
            .collect()
    }
}

fn read(run: &Path, name: &str) -> String {
    fs::read_to_string(run.join(name)).unwrap_or_default()
}

/// The browser gets a loopback listener of its own; on it (only), the
/// browser's own service calls are refused, recorded `browser-own` and never
/// dialled: a `CONNECT` to a table host, a plain request to one, a table path
/// on a user-facing host (plain and inside a tunnel); a navigation to a
/// non-table path on that host (bn-1hox: with the header a real Chromium
/// sends on one, `Upgrade-Insecure-Requests: 1`) is forwarded. The same
/// `CONNECT` on the main listener reaches
/// the origin. Status lists the listener and the count while the session
/// runs; afterwards the listener is gone. The origin is the testbed, which
/// stands in for the Google hosts through `[hosts]` pins: nothing leaves the
/// machine.
#[test]
#[allow(clippy::too_many_lines, reason = "one session, checked step by step")]
fn the_browser_listener_refuses_its_own_calls_and_only_there() {
    if !has(Facility::Curl) {
        return;
    }
    let world = World::new();
    world.fake_own_browser();
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let port = testbed.http_addr().port();
    world.config(
        "[proxy]\nport = 0\n[hosts]\n\"clients2.google.com\" = \"127.0.0.1\"\n\"accounts.google.com\" = \"127.0.0.1\"\n",
    );
    let engine = world.start_engine(&[("FAKE_OWN_PORT", port.to_string())], &[]);
    let main = engine["listener"].as_str().expect("listener").to_owned();
    let engine_pid = engine["pid"].as_u64().expect("engine pid");

    let mut client = world
        .command(&["browser", "--headless", "https://fake.test/", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("browser");
    let run = world.ready_run();
    let proxy = read(&run, "proxy").trim().to_owned();
    let session: std::net::SocketAddr = proxy
        .strip_prefix("http://")
        .expect("http proxy")
        .parse()
        .expect("addr");
    assert_ne!(
        session.to_string(),
        main,
        "the browser uses the main listener"
    );
    assert!(session.ip().is_loopback(), "{session}");

    // Once the client has its refusal, a flows list on the running engine
    // must see that very CONNECT, without waiting or polling for capture.
    let mut socket = bounded_within(
        std::net::TcpStream::connect(session).expect("connect to browser listener"),
        GUARD,
    );
    socket
        .write_all(
            b"CONNECT clients2.google.com:444 HTTP/1.1\r\nHost: clients2.google.com:444\r\n\r\n",
        )
        .expect("write CONNECT");
    let mut reply = Vec::new();
    socket.read_to_end(&mut reply).expect("read refusal");
    assert!(String::from_utf8_lossy(&reply).starts_with("HTTP/1.1 403"));
    let listed = world.run(&[
        "flows",
        "list",
        "host:clients2.google.com",
        "port:444",
        "--json",
    ]);
    assert_eq!(code(&listed), 0, "{}", stderr(&listed));
    let listed: Value = serde_json::from_str(&stdout(&listed)).expect("flows JSON");
    let flows = listed["flows"].as_array().expect("flows");
    assert_eq!(flows.len(), 1, "{listed}");
    assert_eq!(flows[0]["refused"], "browser-own-traffic", "{listed}");

    // On the session's listener.
    assert_eq!(
        read(&run, "connect_host"),
        "403 000",
        "{}",
        read(&run, "connect_host.err")
    );
    assert_eq!(read(&run, "plain_host"), "000 403");
    assert_eq!(read(&run, "plain_path"), "000 403");
    assert_eq!(read(&run, "tunnel_path"), "200 403");
    let body = read(&run, "plain_path.body");
    assert!(
        body.starts_with("teapot: 403 Forbidden") && body.contains("code: browser-own-traffic"),
        "{body}"
    );
    assert!(body.contains("fix: "), "{body}");
    assert_eq!(read(&run, "plain_other"), "000 200");
    assert_eq!(
        read(&run, "plain_other.body"),
        String::from_utf8_lossy(teapot_testbed::endpoints::plain::HELLO)
    );
    assert_eq!(
        testbed.recorder().request_count(),
        1,
        "only the non-table path reached the origin"
    );

    // Status, while the session runs.
    let health = world.health();
    let listeners = health["browser"]["listeners"]
        .as_array()
        .expect("listeners");
    assert_eq!(listeners.len(), 1, "{health:#}");
    assert_eq!(listeners[0]["listener"], session.to_string());
    assert_eq!(listeners[0]["refuse_own_traffic"], true);
    assert_eq!(listeners[0]["refused_own_traffic"], 5, "{health:#}");

    // The same CONNECT on the main listener is not the browser's: relayed.
    let out = Command::new("curl")
        .args(["-sS", "--max-time", "20", "-p", "-x"])
        .arg(format!("http://{main}"))
        .arg(format!("http://clients2.google.com:{port}/hello"))
        .output()
        .expect("curl");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, teapot_testbed::endpoints::plain::HELLO);
    assert_eq!(testbed.recorder().request_count(), 2);

    // The session ends: its listener closes, the count stays in the total.
    fs::write(run.join("go"), "").expect("go");
    let out = read_all_within(client.stdout.take().expect("stdout"), GUARD);
    let status = client.wait().expect("wait");
    assert!(status.success(), "{out}");
    let result = json_lines(&out).pop().expect("envelope")["browser"].clone();
    assert_eq!(result["refused_own_traffic"], 5, "{result:#}");
    assert_eq!(result["launched"]["proxy"], proxy);
    let health = world.health();
    assert_eq!(
        health["browser"]["listeners"],
        serde_json::json!([]),
        "{health:#}"
    );
    assert_eq!(health["browser"]["refused_own_traffic"], 5);
    // The health listing above is the engine's own word that the listener is
    // closed; this is the kernel's. A connect would prove nothing (the port
    // may have been handed to another test's engine), so ask whether the
    // engine process itself still holds a listening socket on the port.
    assert!(
        !pid_listens_on(engine_pid, session.port()),
        "the engine still listens on the session's port {session}"
    );

    // Five flows tagged browser-own, in state error, none dialled; the
    // forwarded one and the main listener's are complete.
    let refused = world.rows(
        "SELECT json_array(f.state, f.host, coalesce(f.path,''), json_extract(f.connection, '$.server_addr')) FROM flows f \
         WHERE EXISTS (SELECT 1 FROM flow_tags t WHERE t.flow_id = f.id AND t.tag = 'browser-own') ORDER BY f.id",
    );
    assert_eq!(refused.len(), 5, "{refused:?}");
    for row in &refused {
        assert_eq!(row[0], "error", "{row}");
        assert_eq!(row[3], Value::Null, "dialled: {row}");
    }
    let complete = world.rows(
        "SELECT json_array(f.host, f.path) FROM flows f WHERE f.state = 'complete' ORDER BY f.id",
    );
    assert_eq!(complete.len(), 2, "{complete:?}");
    world.run(&["proxy", "stop"]);
    testbed.shutdown();
    world.engine_gone();
    world.assert_no_leftovers();
}

/// bn-2xy6: what a real browser does on a table host it was sent to, inside
/// interception (HTTPS): the person opens `/ListAccounts` (a navigation,
/// refused by the table: the tab shows the refusal), then on one kept-alive
/// connection the tab's `/favicon.ico`, the browser's own `/ListAccounts`,
/// the favicon again. The origin receives the two favicon requests and never
/// the own path, judged by the request lines the origin parsed (not by a
/// count, which cannot tell the tab's requests from the browser's own);
/// teapot records the favicons as relayed page flows and the own path, both
/// times, as a refused, undialled `browser-own` flow. bn-1hox: the
/// navigation is what makes the host a page host, so its favicon is page
/// traffic.
#[test]
fn an_own_path_between_page_requests_inside_interception_never_reaches_the_origin() {
    if !has(Facility::Curl) {
        return;
    }
    let world = World::new();
    world.fake_own_browser();
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    world.config("[proxy]\nport = 0\n[hosts]\n\"accounts.google.com\" = \"127.0.0.1\"\n");
    // `--insecure`: the testbed's certificate names localhost only.
    let _ = world.start_engine(
        &[("FAKE_OWN_TLS_PORT", testbed.https_addr().port().to_string())],
        &["--insecure"],
    );
    let mut client = world
        .command(&["browser", "--headless", "https://fake.test/", "--json"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("browser");
    let run = world.ready_run();
    assert_eq!(
        read(&run, "tls_nav"),
        "403",
        "{}",
        read(&run, "tls_nav.err")
    );
    // The testbed's 404 for the favicon, teapot's 403 on the same
    // connection (curl did not connect again), the testbed's 404. teapot
    // closes a connection after a refusal, so whether the last one reuses
    // it is not asserted.
    let seq = read(&run, "tls_seq");
    let answers: Vec<&str> = seq.split(';').filter(|s| !s.is_empty()).collect();
    assert!(
        answers.len() == 3
            && answers[0] == "404 1"
            && answers[1] == "403 0"
            && answers[2].starts_with("404 "),
        "{seq}: {}",
        read(&run, "tls_seq.err")
    );
    fs::write(run.join("go"), "").expect("go");
    assert!(client.wait().expect("wait").success());
    let lines: Vec<String> = testbed
        .recorder()
        .connections()
        .into_iter()
        .flat_map(|c| c.targets)
        .collect();
    assert_eq!(
        lines,
        ["GET /favicon.ico", "GET /favicon.ico"],
        "the origin got the own path, or lost a page request"
    );
    let flows = world.rows(
        "SELECT json_array(f.state, coalesce(f.path,''), coalesce(f.status,0), \
         (SELECT group_concat(tag) FROM flow_tags t WHERE t.flow_id = f.id), \
         json_extract(f.connection, '$.server_addr')) FROM flows f \
         WHERE f.host = 'accounts.google.com' ORDER BY f.id",
    );
    assert_eq!(flows.len(), 4, "{flows:?}");
    for (row, path) in flows.iter().zip([
        "/ListAccounts",
        "/favicon.ico",
        "/ListAccounts",
        "/favicon.ico",
    ]) {
        assert_eq!(row[1], path, "{flows:?}");
        let own = row[3].as_str().is_some_and(|t| t.contains("browser-own"));
        if path == "/ListAccounts" {
            assert!(own && row[0] == "error", "not refused: {row}");
            assert_eq!(row[4], Value::Null, "dialled: {row}");
        } else {
            assert!(!own && row[0] == "complete", "not relayed: {row}");
            assert_eq!(row[2], 404, "{row}");
            assert_ne!(row[4], Value::Null, "not dialled: {row}");
        }
    }
    world.run(&["proxy", "stop"]);
    testbed.shutdown();
    world.engine_gone();
    world.assert_no_leftovers();
}

/// A table host that the pass lists is a target: on the session's listener
/// it is relayed like any other request. `refuse-own-traffic = false` turns
/// the table off.
#[test]
fn a_table_host_the_pass_lists_is_relayed_and_the_table_can_be_turned_off() {
    if !has(Facility::Curl) {
        return;
    }
    let world = World::new();
    world.fake_own_browser();
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let port = testbed.http_addr().port();
    // accounts.google.com is pinned off the pass (nothing listens on
    // 127.0.0.2): its table paths are still refused.
    world.config(
        "[proxy]\nport = 0\n[hosts]\n\"clients2.google.com\" = \"127.0.0.1\"\n\"accounts.google.com\" = \"127.0.0.2\"\n",
    );
    let now = time::OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("ns");
    let stamp = |at: time::OffsetDateTime| {
        at.format(&time::format_description::well_known::Rfc3339)
            .expect("format")
    };
    let pass = world.root().join("own.pass.toml");
    fs::write(
        &pass,
        format!(
            "format = 1\nid = \"teapot-own-traffic\"\nname = \"teapot own-traffic test\"\n\n[approval]\n\
             owner = \"teapot tests\"\nreference = \"bn-2bfz\"\noperator = \"teapot tests\"\n\
             valid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"testbed\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = {port}\n",
            stamp(now - time::Duration::hours(1)),
            stamp(now + time::Duration::days(1)),
        ),
    )
    .expect("pass");
    fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).expect("chmod");
    let pass = pass.display().to_string();
    let env = [("FAKE_OWN_PORT", port.to_string())];
    let _ = world.start_engine(&env, &["--pass", &pass]);
    let mut client = world
        .command(&["browser", "--headless", "https://fake.test/", "--json"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("browser");
    let run = world.ready_run();
    // Listed: relayed, CONNECT and plain alike. Not listed: refused.
    assert_eq!(
        read(&run, "connect_host"),
        "200 200",
        "{}",
        read(&run, "connect_host.err")
    );
    assert_eq!(read(&run, "plain_host"), "000 200");
    assert_eq!(read(&run, "plain_path"), "000 403");
    assert_eq!(read(&run, "tunnel_path"), "200 403");
    fs::write(run.join("go"), "").expect("go");
    assert!(client.wait().expect("wait").success());
    assert_eq!(world.health()["browser"]["refused_own_traffic"], 2);
    world.run(&["proxy", "stop"]);
    world.engine_gone();
    fs::remove_dir_all(&run).expect("clean log");

    // The table off: an unlisted table host is relayed (here to the pinned
    // testbed), with no pass.
    world.config(
        "[proxy]\nport = 0\n[hosts]\n\"clients2.google.com\" = \"127.0.0.1\"\n\"accounts.google.com\" = \"127.0.0.2\"\n[browser]\nrefuse-own-traffic = false\n",
    );
    let _ = world.start_engine(&env, &[]);
    let mut client = world
        .command(&["browser", "--headless", "https://fake.test/", "--json"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("browser");
    let run = world.ready_run();
    assert_eq!(read(&run, "plain_host"), "000 200");
    assert_eq!(read(&run, "plain_path"), "000 502", "relayed, to nothing");
    let health = world.health();
    assert_eq!(
        health["browser"]["listeners"][0]["refuse_own_traffic"], false,
        "{health:#}"
    );
    fs::write(run.join("go"), "").expect("go");
    assert!(client.wait().expect("wait").success());
    world.run(&["proxy", "stop"]);
    testbed.shutdown();
    world.engine_gone();
    world.assert_no_leftovers();
}

// ------------------------------- bn-1hox: default deny for unknown own calls

/// A fake headless browser that, when told to navigate, makes through its
/// `--proxy-server` (with curl, to the testbed on `$FAKE_PAGE_PORT` and
/// `$FAKE_PAGE_TLS_PORT`, by names pinned to it) the browser-own calls and
/// the page traffic of the bn-1hox measurement (`browser::own_traffic`
/// module docs), each with the headers Chrome for Testing 147 sent for it.
/// Each result goes to its log; then `ready`, and the navigation is
/// answered once `go` exists.
const FAKE_PAGE_BROWSER: &str = r#"#!/bin/bash
log="$FAKE_BROWSER_LOG/$$"
mkdir -p "$log"
proxy=""
for a in "$@"; do case "$a" in --proxy-server=*) proxy="${a#--proxy-server=}";; esac; done
h="http://vendor.test:$FAKE_PAGE_PORT"
t="$FAKE_PAGE_TLS_PORT"
p="https://page.test:$t"
c() { name=$1; shift; curl -sS -k --max-time 20 -o "$log/$name.body" -w '%{http_connect} %{http_code}' -x "$proxy" "$@" > "$log/$name" 2>"$log/$name.err"; }
bg=(-H 'Sec-Fetch-Site: none' -H 'Sec-Fetch-Mode: no-cors' -H 'Sec-Fetch-Dest: empty')
while IFS= read -r -d '' msg <&3; do
  id=$(printf '%s' "$msg" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  method=$(printf '%s' "$msg" | sed -n 's/.*"method":"\([^"]*\)".*/\1/p')
  case "$method" in
    Browser.close) exit 0;;
    Page.navigate)
      # The browser's own calls to a host in no table, before any page.
      c own_plain "$h/vendor/plain"
      c own_tunnel -p "$h/vendor/tunnel"
      c own_tls "${bg[@]}" "https://vendor.test:$t/vendor/tls"
      # The page: a navigation, its favicon, its XHR, an asset on an
      # in-scope host, one on an out-of-scope host, a font the stylesheet
      # on that host asks for, and a bare request to the in-scope host.
      c nav -H 'Sec-Fetch-Site: none' -H 'Sec-Fetch-Mode: navigate' -H 'Sec-Fetch-Dest: document' \
        -H 'Sec-Fetch-User: ?1' -H 'Upgrade-Insecure-Requests: 1' "$p/page"
      c favicon -H 'Sec-Fetch-Site: same-origin' -H 'Sec-Fetch-Mode: no-cors' -H 'Sec-Fetch-Dest: image' \
        -H "Referer: $p/page" "$p/favicon.ico"
      c xhr -H 'Sec-Fetch-Site: same-origin' -H 'Sec-Fetch-Mode: cors' -H 'Sec-Fetch-Dest: empty' \
        -H "Referer: $p/page" "$p/api/data"
      c asset_in_scope -H 'Sec-Fetch-Site: cross-site' -H 'Sec-Fetch-Mode: no-cors' -H 'Sec-Fetch-Dest: image' \
        -H "Referer: $p/" "https://cdn.test:$t/asset/in-scope.png"
      c asset_out_of_scope -H 'Sec-Fetch-Site: cross-site' -H 'Sec-Fetch-Mode: no-cors' -H 'Sec-Fetch-Dest: style' \
        -H "Referer: $p/" "https://other.test:$t/asset/out-of-scope.css"
      c font -H 'Sec-Fetch-Site: cross-site' -H 'Sec-Fetch-Mode: no-cors' -H 'Sec-Fetch-Dest: font' \
        -H "Referer: https://other.test:$t/" "https://font.test:$t/font.woff2"
      c in_scope_bare "https://cdn.test:$t/bare-in-scope"
      # After browsing: an own call again, one that names an extension as
      # its origin, and a pass-through tunnel (ignore-hosts) to a host no
      # page used.
      c own_after "${bg[@]}" "https://vendor.test:$t/vendor/after"
      c own_extension -H 'Origin: chrome-extension://abcdefgh' "https://vendor.test:$t/vendor/extension"
      c own_blind "https://vendor2.test:$t/vendor/blind"
      printf '%s\n' "$proxy" > "$log/proxy"
      touch "$log/ready"
      i=0; while [ ! -e "$log/go" ] && [ $i -lt 600 ]; do sleep 0.1; i=$((i+1)); done
      printf '{"id":%s,"result":{"frameId":"F"}}\0{"method":"Page.loadEventFired","sessionId":"S1","params":{}}\0' "$id" >&4;;
    Runtime.evaluate) printf '{"id":%s,"result":{"result":{"type":"string","value":"{\\"href\\":\\"https://page.test/\\",\\"title\\":\\"fake page\\"}"}}}\0' "$id" >&4;;
    *) printf '{"id":%s,"result":{"targetId":"T1","sessionId":"S1"}}\0' "$id" >&4;;
  esac
done
exit 0
"#;

/// bn-1hox: on the session's listener, with no pass, a call of the
/// browser's own to a host that is in no table and that no page led to is
/// refused (plain, inside a tunnel, inside interception with the headers
/// Chromium's background calls carry, after browsing, with an extension's
/// `Origin`, and as a pass-through tunnel), recorded `browser-own` and
/// `browser-own-unknown`, never dialled, and listed in the result with the
/// fix; nothing of it reaches the peer (counted by request line at the
/// testbed, which stands in for every host). The page's traffic is relayed:
/// the navigation, its favicon and XHR, an asset on an in-scope host, an
/// asset on an out-of-scope host (ordinary policy: relayed traffic is not
/// scope-bound, and no pass is attached), a font that stylesheet asks for,
/// and a bare request to the in-scope host (a declared target).
#[test]
#[allow(clippy::too_many_lines, reason = "one session, checked step by step")]
fn an_unknown_own_call_is_refused_and_page_traffic_is_relayed() {
    if !has(Facility::Curl) {
        return;
    }
    let world = World::new();
    let path = world.root().join("bin/chromium");
    fs::write(&path, with_renderer(FAKE_PAGE_BROWSER)).expect("write");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    // Every name is the testbed; cdn.test is in scope; vendor2.test is a
    // pass-through host.
    world.config(
        "ignore-hosts = [\"vendor2.test\"]\n[proxy]\nport = 0\n[hosts]\n\
         \"page.test\" = \"127.0.0.1\"\n\"cdn.test\" = \"127.0.0.1\"\n\"other.test\" = \"127.0.0.1\"\n\
         \"font.test\" = \"127.0.0.1\"\n\"vendor.test\" = \"127.0.0.1\"\n\"vendor2.test\" = \"127.0.0.1\"\n\
         \n[[scope]]\nhost = \"cdn.test\"\n",
    );
    // `--insecure`: the testbed's certificate names localhost only.
    let env = [
        ("FAKE_PAGE_PORT", testbed.http_addr().port().to_string()),
        (
            "FAKE_PAGE_TLS_PORT",
            testbed.https_addr().port().to_string(),
        ),
    ];
    let _ = world.start_engine(&env, &["--insecure"]);
    let mut client = world
        .command(&["browser", "--headless", "https://page.test/", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("browser");
    let run = world.ready_run();
    let answer = |name: &str| {
        format!(
            "{} ({})",
            read(&run, name),
            read(&run, &format!("{name}.err"))
        )
    };

    // Refused: teapot's 403 (inside the tunnel for the CONNECTs).
    assert!(
        read(&run, "own_plain") == "000 403",
        "{}",
        answer("own_plain")
    );
    for name in ["own_tunnel", "own_tls", "own_after", "own_extension"] {
        assert!(read(&run, name) == "200 403", "{name}: {}", answer(name));
    }
    let body = read(&run, "own_plain.body");
    assert!(
        body.contains("code: browser-own-traffic")
            && body.contains("unknown browser call to vendor.test refused")
            && body.contains("teapot scope add vendor.test"),
        "{body}"
    );
    // The pass-through tunnel: the 200, then closed before any byte.
    assert!(
        read(&run, "own_blind").starts_with("200 000"),
        "{}",
        answer("own_blind")
    );
    // Relayed: the testbed's answers.
    for name in [
        "nav",
        "favicon",
        "xhr",
        "asset_in_scope",
        "asset_out_of_scope",
        "font",
        "in_scope_bare",
    ] {
        let got = read(&run, name);
        assert!(
            got.starts_with("200 ") && got != "200 403" && got != "200 000",
            "{name}: {}",
            answer(name)
        );
    }

    // At the peer: exactly the page's requests, none of the own calls, and
    // no connection that carried no request.
    let connections = testbed.recorder().connections();
    let mut lines: Vec<String> = connections.iter().flat_map(|c| c.targets.clone()).collect();
    lines.sort();
    assert_eq!(
        lines,
        [
            "GET /api/data",
            "GET /asset/in-scope.png",
            "GET /asset/out-of-scope.css",
            "GET /bare-in-scope",
            "GET /favicon.ico",
            "GET /font.woff2",
            "GET /page",
        ],
        "an own call reached the origin, or a page request was lost"
    );
    assert!(
        connections.iter().all(|c| c.requests > 0),
        "a connection was dialled for no request: {connections:?}"
    );

    // Status, while the session runs: six calls refused.
    let health = world.health();
    assert_eq!(
        health["browser"]["listeners"][0]["refused_own_traffic"], 6,
        "{health:#}"
    );

    fs::write(run.join("go"), "").expect("go");
    let out = read_all_within(client.stdout.take().expect("stdout"), GUARD);
    assert!(client.wait().expect("wait").success(), "{out}");
    let envelope = json_lines(&out).pop().expect("envelope");
    let result = &envelope["browser"];
    assert_eq!(result["refused_own_traffic"], 6, "{result:#}");
    assert_eq!(
        result["refused_unknown_hosts"],
        serde_json::json!(["vendor.test", "vendor2.test"]),
        "{result:#}"
    );
    let advice = envelope["advice"].to_string();
    assert!(
        advice.contains("browser-unknown-call-refused")
            && advice.contains("vendor.test, vendor2.test")
            && advice.contains("teapot scope add vendor.test"),
        "{advice}"
    );

    // The flows: every refused one tagged both ways, in state error, never
    // dialled; every page one complete and dialled.
    let refused = world.rows(
        "SELECT json_array(f.state, f.host, coalesce(f.path,''), json_extract(f.connection, '$.server_addr'), \
         (SELECT group_concat(tag) FROM flow_tags t WHERE t.flow_id = f.id)) FROM flows f \
         WHERE EXISTS (SELECT 1 FROM flow_tags t WHERE t.flow_id = f.id AND t.tag = 'browser-own') ORDER BY f.id",
    );
    assert_eq!(refused.len(), 6, "{refused:?}");
    for row in &refused {
        assert_eq!(row[0], "error", "{row}");
        assert!(
            row[1].as_str().is_some_and(|h| h.starts_with("vendor")),
            "{row}"
        );
        assert_eq!(row[3], Value::Null, "dialled: {row}");
        assert!(
            row[4]
                .as_str()
                .is_some_and(|t| t.contains("browser-own-unknown")),
            "{row}"
        );
    }
    let page = world.rows(
        "SELECT json_array(f.state, f.host, json_extract(f.connection, '$.server_addr')) FROM flows f \
         WHERE f.host NOT LIKE 'vendor%' AND f.path IS NOT NULL ORDER BY f.id",
    );
    assert_eq!(page.len(), 7, "{page:?}");
    for row in &page {
        assert_eq!(row[0], "complete", "{row}");
        assert_ne!(row[2], Value::Null, "not dialled: {row}");
    }
    world.run(&["proxy", "stop"]);
    testbed.shutdown();
    world.engine_gone();
    world.assert_no_leftovers();
}

/// bn-1bpsq: `proxy stop` ends a `teapot browser` session itself: the command
/// says why, and the browser is gone.
#[test]
fn proxy_stop_ends_an_open_browser_session_and_its_command_says_why() {
    let world = World::new();
    world.fake_own_browser();
    world.config("[proxy]\nport = 0\n");
    world.start_engine(&[], &[]);
    let client = world
        .command(&["browser", "--headless", "https://fake.test/", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("browser");
    // It waits in its page load from here on.
    world.ready_run();
    let stopped = world.run(&["proxy", "stop"]);
    assert_eq!(code(&stopped), 0, "{}", stderr(&stopped));
    let out = client.wait_with_output().expect("the browser command ends");
    let said = format!("{}\n{}", stdout(&out), stderr(&out));
    assert_eq!(code(&out), 4, "{said}");
    assert!(said.contains("engine-stopping"), "{said}");
    world.engine_gone();
    world.assert_no_leftovers();
}
