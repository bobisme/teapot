//! Tests of the browser session with a fake browser (a script that records
//! its arguments, environment and pipe wiring, and speaks just enough
//! `DevTools` to load a page headless), of the doctor checks with a fake
//! machine, and of the error mapping.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;

use teapot_api::commands::browser::{PageLoad, Renderer};
use teapot_store::config::browser::SANDBOX_OFF;

use std::sync::{Arc, Mutex};

use super::*;
use crate::browser::cdp::CdpError;
use crate::browser::discover::FoundBy;
use crate::browser::sandbox::RendererReader;
use crate::commands::doctor::{ReactorSource, System};

/// A fake Chromium. `$FAKE_BROWSER_LOG/<pid>/` gets `argv` (one per line),
/// `env`, `fds` (what fds 3 and 4 are) and `modes` (of the profile tree).
/// Headless, or with `FAKE_BROWSER_CDP=1`, it answers `DevTools` on fds 3/4
/// until `Browser.close`; otherwise headed exits at once.
pub const FAKE_BROWSER: &str = r#"#!/bin/bash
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
if printf '%s\n' "$@" | grep -qx -- '--headless=new' || [ "$FAKE_BROWSER_CDP" = 1 ]; then
  while IFS= read -r -d '' msg <&3; do
    id=$(printf '%s' "$msg" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
    method=$(printf '%s' "$msg" | sed -n 's/.*"method":"\([^"]*\)".*/\1/p')
    [ "$log" = /dev/null ] || echo "$method" >> "$log/cdp"
    [ "$log" = /dev/null ] || echo "$msg" >> "$log/cdp-json"
    case "$method" in
      Browser.close) exit 0;;
      Target.getTargets) printf '{"id":%s,"result":{"targetInfos":[{"targetId":"T0","type":"page","url":"about:blank"}]}}\0' "$id" >&4;;
      Page.navigate) [ -z "$FAKE_BROWSER_NAVIGATE_DELAY" ] || sleep "$FAKE_BROWSER_NAVIGATE_DELAY"; printf '{"id":%s,"result":{"frameId":"F"}}\0{"method":"Page.loadEventFired","sessionId":"S1","params":{}}\0' "$id" >&4;;
      Runtime.evaluate)
        printf '{"id":%s,"result":{"result":{"type":"string","value":"{\\"href\\":\\"https://fake.test/\\",\\"title\\":\\"fake page\\"}"}}}\0' "$id" >&4
        if [ "$FAKE_BROWSER_POPUP" = 1 ]; then
          printf '{"method":"Target.attachedToTarget","params":{"sessionId":"S2","targetInfo":{"type":"page"},"waitingForDebugger":true}}\0' >&4
        fi
        ;;
      *) printf '{"id":%s,"result":{"targetId":"T1","sessionId":"S1"}}\0' "$id" >&4;;
    esac
    if [ -n "$FAKE_BROWSER_EXIT_AFTER" ] && [ "$method" = "$FAKE_BROWSER_EXIT_AFTER" ]; then exit 0; fi
  done
  exit 0
fi
exit 0
"#;

/// A browser that cannot start its sandbox.
const NO_SANDBOX_BROWSER: &str = "#!/bin/sh\necho '[1:1:FATAL:zygote_host_impl_linux.cc(127)] No usable sandbox! Update your kernel' >&2\nexit 1\n";

/// A headed process that ignores graceful termination. Session stop must
/// kill and reap it rather than detaching after a timeout.
const STUBBORN_BROWSER: &str = "#!/bin/sh\ntrap '' TERM\nwhile :; do sleep 1; done\n";

/// How long a test waits for something a running session is to do, before it
/// calls the session hung. A deadline, not a count of rounds: the fake browser
/// forks several programs for each command, so on a loaded machine it is slow
/// but still moves forward. It must be clearly longer than the session's own
/// timeout of one `DevTools` step (30 s, `Fixture::spec`), so a step that
/// hangs is reported by the session (`Done`, with its reason) and this ends
/// only a session that stays open without doing what the test waits for. It is
/// shorter than nextest's five minutes, so the test still says what it saw.
const BACKSTOP: Duration = Duration::from_secs(120);

struct Fixture {
    tmp: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tmp");
        fs::create_dir(tmp.path().join("log")).expect("log");
        fs::create_dir(tmp.path().join("bin")).expect("bin");
        Self { tmp }
    }

    fn exe(&self, name: &str, script: &str) -> PathBuf {
        let path = self.tmp.path().join("bin").join(name);
        fs::write(&path, script).expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
        path
    }

    fn cache(&self) -> PathBuf {
        self.tmp.path().join("cache/teapot")
    }

    /// The one recorded run of the fake.
    fn log(&self, file: &str) -> String {
        let runs: Vec<PathBuf> = fs::read_dir(self.tmp.path().join("log"))
            .expect("log")
            .flatten()
            .map(|e| e.path())
            .collect();
        assert_eq!(runs.len(), 1, "{runs:?}");
        fs::read_to_string(runs[0].join(file)).unwrap_or_default()
    }

    fn live_log(&self, pid: u32, file: &str) -> String {
        let path = self.tmp.path().join("log").join(pid.to_string()).join(file);
        match fs::read_to_string(&path) {
            Ok(log) => log,
            // Launched reports the spawned PID before the fake creates its log.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(error) => panic!("read {}: {error}", path.display()),
        }
    }

    fn wait_for_cdp(&self, session: &mut Session, file: &str, observed: impl Fn(&str) -> bool) {
        let mut pid = None;
        let mut log = String::new();
        let clock = SystemClock::shared();
        let deadline = clock.monotonic() + BACKSTOP;
        while clock.monotonic() < deadline {
            match session.try_next() {
                Some(SessionEvent::Launched(launched)) => pid = Some(launched.pid),
                Some(SessionEvent::Done(result)) => {
                    panic!("browser ended before the expected CDP command: {result:?}")
                }
                None => {}
            }
            if let Some(pid) = pid {
                log = self.live_log(pid, file);
                if log.lines().any(&observed) {
                    return;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let pid = pid.expect("browser never launched");
        panic!("browser {pid} did not record the expected CDP command in {file}: {log}");
    }

    fn spec(&self, exe: PathBuf, headless: bool) -> SessionSpec {
        let profile = Profile::create(&self.cache()).expect("profile");
        let proxy = std::net::SocketAddr::from(([127, 0, 0, 1], 18080));
        let url = headless.then(|| "https://fake.test/".to_owned());
        SessionSpec {
            launch: LaunchSpec {
                executable: exe,
                found_by: FoundBy::Path,
                profile,
                proxy,
                spki_pin: "PIN".to_owned(),
                headless,
                config_args: Vec::new(),
                start_url: None,
                purpose: Purpose::Browse,
                extra_env: Vec::new(),
                clock: SystemClock::shared(),
            },
            url,
            timeout: Duration::from_secs(30),
            capture_capability: None,
            keep_open: false,
            gate: SandboxGate::new(),
            watch: Renderers::sandboxed(self).watch(),
        }
    }
}

/// A fake renderer reader (bn-3a3c): the renderers it shows are set by the
/// test, and each reading records whether the gate was open and what the
/// fake browser's `DevTools` log held at that moment.
#[derive(Clone)]
struct Renderers {
    log: PathBuf,
    gate: Arc<Mutex<Option<SandboxGate>>>,
    shown: Arc<Mutex<Vec<Vec<Renderer>>>>,
    reads: Arc<Mutex<Vec<Read>>>,
}

/// One reading of the fake reader.
#[derive(Debug, Clone)]
struct Read {
    gate_open: bool,
    cdp: String,
    passed: bool,
    /// The thread that read.
    thread: std::thread::ThreadId,
}

const SANDBOXED: Renderer = Renderer {
    pid: 4_000_001,
    seccomp: 2,
};
const UNSANDBOXED: Renderer = Renderer {
    pid: 4_000_002,
    seccomp: 0,
};

impl Renderers {
    /// Shows each of `steps` once, in order, then the last one for good.
    fn steps(fx: &Fixture, steps: Vec<Vec<Renderer>>) -> Self {
        Self {
            log: fx.tmp.path().join("log"),
            gate: Arc::default(),
            shown: Arc::new(Mutex::new(steps)),
            reads: Arc::default(),
        }
    }

    fn sandboxed(fx: &Fixture) -> Self {
        Self::steps(fx, vec![vec![SANDBOXED]])
    }

    /// From now on shows `renderers`.
    fn show(&self, renderers: Vec<Renderer>) {
        self.then(vec![renderers]);
    }

    /// From now on shows each of `steps` once, then the last for good.
    fn then(&self, steps: Vec<Vec<Renderer>>) {
        *self.shown.lock().expect("shown") = steps;
    }

    /// Readings are checked against `gate`.
    fn watching(self, gate: &SandboxGate) -> Self {
        *self.gate.lock().expect("gate") = Some(gate.clone());
        self
    }

    fn watch(&self) -> SandboxWatch {
        let me = self.clone();
        SandboxWatch {
            reader: RendererReader::new(move |root| me.read(root)),
            settle: Duration::from_millis(200),
            gate_wait: Duration::from_secs(5),
            poll: Duration::from_millis(5),
            watcher_spawn_fails: false,
        }
    }

    fn read(&self, root: u32) -> Vec<Renderer> {
        let gate_open = self
            .gate
            .lock()
            .expect("gate")
            .as_ref()
            .is_some_and(SandboxGate::is_open);
        let cdp =
            fs::read_to_string(self.log.join(root.to_string()).join("cdp")).unwrap_or_default();
        let shown = {
            let mut steps = self.shown.lock().expect("shown");
            if steps.len() > 1 {
                steps.remove(0)
            } else {
                steps[0].clone()
            }
        };
        let passed = !shown.is_empty() && shown.iter().all(|r| r.seccomp == 2);
        self.reads.lock().expect("reads").push(Read {
            gate_open,
            cdp,
            passed,
            thread: std::thread::current().id(),
        });
        shown
    }

    fn reads(&self) -> Vec<Read> {
        self.reads.lock().expect("reads").clone()
    }

    /// The readings up to and including the first that passed the gate:
    /// none saw the gate open or a navigation in the `DevTools` log.
    fn nothing_before_the_gate(&self) -> usize {
        let reads = self.reads();
        let first_pass = reads.iter().position(|r| r.passed);
        let before = first_pass.map_or(reads.len(), |i| i + 1);
        for (i, read) in reads[..before].iter().enumerate() {
            assert!(!read.gate_open, "read {i}: the gate was open: {reads:?}");
            assert!(
                !read.cdp.lines().any(|m| m == "Page.navigate"),
                "read {i}: navigated before the gate: {reads:?}"
            );
        }
        before
    }
}

fn done(
    events: Vec<SessionEvent>,
) -> (
    Option<BrowserLaunched>,
    Result<BrowserClosed, (LaunchError, bool)>,
) {
    let mut launched = None;
    for event in events {
        match event {
            SessionEvent::Launched(l) => launched = Some(l),
            SessionEvent::Done(r) => return (launched, *r),
        }
    }
    panic!("no result");
}

/// The fake inherits this process's environment plus what the session
/// sets; the log directory comes through `FAKE_BROWSER_LOG`.
fn with_log(fixture: &Fixture, mut spec: SessionSpec) -> SessionSpec {
    spec.launch.extra_env.push((
        "FAKE_BROWSER_LOG".to_owned(),
        fixture.tmp.path().join("log"),
    ));
    spec
}

#[test]
fn headless_loads_over_the_pipe_and_removes_the_profile() {
    let fx = Fixture::new();
    let exe = fx.exe("chromium", FAKE_BROWSER);
    let spec = with_log(&fx, fx.spec(exe.clone(), true));
    let profile_root = spec.launch.profile.root().to_owned();
    let (launched, result) = done(Session::start(spec).wait());
    let closed = result.map_err(|(e, _)| e).expect("session");
    let launched = launched.expect("launched");
    assert_eq!(closed.launched, launched);
    assert_eq!(closed.ended_by, "teapot");
    assert_eq!(closed.exit_code, Some(0));
    assert!(closed.profile_removed);
    assert!(fs::symlink_metadata(&profile_root).is_err(), "profile left");
    assert_eq!(
        closed.page,
        Some(PageLoad {
            url: "https://fake.test/".to_owned(),
            href: Some("https://fake.test/".to_owned()),
            title: Some("fake page".to_owned()),
            error: None,
        })
    );
    // The fake reader's renderer is under the filter: the gate passed.
    assert!(closed.sandbox.verified, "{:?}", closed.sandbox);

    // The browser was exec'd (argv[0] is it, not the shell), with exactly
    // the flags, fds 3 and 4 as pipes, the profile's HOME and XDG
    // directories, and no display.
    let argv: Vec<String> = fx.log("argv").lines().map(str::to_owned).collect();
    assert_eq!(argv[0], exe.display().to_string());
    assert_eq!(argv[1..], launched.args[..]);
    assert!(
        argv.iter()
            .all(|a| !SANDBOX_OFF.contains(&a.split('=').next().unwrap_or("")))
    );
    let fds = fx.log("fds");
    assert_eq!(
        fds.lines().filter(|l| l.starts_with("pipe:")).count(),
        2,
        "{fds}"
    );
    let env = fx.log("env");
    for (name, sub) in [
        ("HOME", "home"),
        ("XDG_CONFIG_HOME", "config"),
        ("XDG_CACHE_HOME", "cache"),
        ("XDG_DATA_HOME", "data"),
    ] {
        let want = format!("{name}={}", profile_root.join(sub).display());
        assert!(env.lines().any(|l| l == want), "{want} not in {env}");
    }
    // bn-gncm4: the browser's TMPDIR is the profile's `tmp` (or a short
    // `tp-<id>` directory named from the profile's id), so Chromium's singleton directory goes with it.
    let tmpdir = env
        .lines()
        .find_map(|l| l.strip_prefix("TMPDIR="))
        .unwrap_or_else(|| panic!("no TMPDIR in {env}"));
    let tmpdir = std::path::Path::new(tmpdir);
    assert!(
        tmpdir == profile_root.join("tmp")
            || tmpdir
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("tp-")),
        "{}",
        tmpdir.display()
    );
    assert!(fs::symlink_metadata(tmpdir).is_err(), "temp directory left");
    assert!(
        !env.lines()
            .any(|l| l.starts_with("DISPLAY=") || l.starts_with("WAYLAND_DISPLAY="))
    );
    let modes = fx.log("modes");
    // The profile and its eight entries: `tmp` when the profile's path is
    // short enough for the browser's socket, else the `outer` record.
    assert_eq!(modes.lines().count(), 9, "{modes}");
    for line in modes.lines() {
        let (mode, path) = line.split_once(' ').expect("mode path");
        if !path.ends_with("/owner") && !path.ends_with("/lock") && !path.ends_with("/outer") {
            assert_eq!(mode, "700", "{line}");
        }
    }
    assert_eq!(
        fx.log("cdp").lines().collect::<Vec<_>>(),
        [
            "Target.createTarget",
            "Target.attachToTarget",
            "Page.enable",
            "Page.navigate",
            "Runtime.evaluate",
            "Browser.close"
        ]
    );
}

#[test]
fn live_cdp_log_can_start_after_the_launch_pid_is_known() {
    let fx = Fixture::new();
    let pid = 42;
    assert!(
        fx.live_log(pid, "cdp").is_empty(),
        "child has not logged yet"
    );

    let run = fx.tmp.path().join("log").join(pid.to_string());
    fs::create_dir(&run).expect("fake browser log directory");
    assert!(fx.live_log(pid, "cdp").is_empty(), "no CDP commands yet");

    fs::write(run.join("cdp"), "Runtime.evaluate\n").expect("first CDP command");
    assert_eq!(fx.live_log(pid, "cdp"), "Runtime.evaluate\n");
}

#[test]
fn persistent_headless_session_survives_first_load_until_cancelled() {
    let fx = Fixture::new();
    let exe = fx.exe("chromium", FAKE_BROWSER);
    let mut spec = with_log(&fx, fx.spec(exe, true));
    spec.keep_open = true;
    let profile = spec.launch.profile.root().to_owned();
    let mut session = Session::start(spec);
    fx.wait_for_cdp(&mut session, "cdp", |line| line == "Runtime.evaluate");
    assert!(
        session.try_next().is_none(),
        "session ended after first load"
    );

    session.terminate_and_wait();
    assert!(
        fs::symlink_metadata(profile).is_err(),
        "profile survived stop"
    );
}

#[test]
fn persistent_headless_session_arms_and_resumes_a_target_after_first_load() {
    let fx = Fixture::new();
    let exe = fx.exe("chromium", FAKE_BROWSER);
    let mut spec = with_log(&fx, fx.spec(exe, true));
    spec.keep_open = true;
    spec.capture_capability = Some(teapot_core::session::Secret::new("private-test-capability"));
    spec.launch
        .extra_env
        .push(("FAKE_BROWSER_POPUP".to_owned(), PathBuf::from("1")));
    let mut session = Session::start(spec);
    fx.wait_for_cdp(&mut session, "cdp-json", |line| {
        line.contains("Runtime.runIfWaitingForDebugger") && line.contains("S2")
    });
    session.terminate_and_wait();
}

#[test]
fn headed_waits_for_the_browser_and_removes_the_profile() {
    let fx = Fixture::new();
    let exe = fx.exe("chromium", FAKE_BROWSER);
    let mut spec = with_log(&fx, fx.spec(exe, false));
    // It answers `DevTools` until its initial page is attached, then the
    // person closes it.
    for (name, value) in [
        ("FAKE_BROWSER_CDP", "1"),
        ("FAKE_BROWSER_EXIT_AFTER", "Page.enable"),
    ] {
        spec.launch
            .extra_env
            .push((name.to_owned(), PathBuf::from(value)));
    }
    let root = spec.launch.profile.root().to_owned();
    let (_, result) = done(Session::start(spec).wait());
    let closed = result.map_err(|(e, _)| e).expect("session");
    assert_eq!(closed.ended_by, "browser");
    assert_eq!(closed.page, None);
    assert!(closed.profile_removed);
    assert!(fs::symlink_metadata(&root).is_err());
    assert!(fx.log("argv").lines().any(|l| l == "about:blank"));
    assert!(closed.sandbox.verified, "{:?}", closed.sandbox);
}

// ---- bn-3a3c: the sandbox gate before any navigation -----------------------------------

/// Waits until `ready`; panics when the session ends first, or at
/// [`BACKSTOP`].
fn wait_until(session: &mut Session, mut ready: impl FnMut() -> bool) {
    let clock = SystemClock::shared();
    let deadline = clock.monotonic() + BACKSTOP;
    while clock.monotonic() < deadline {
        if ready() {
            return;
        }
        if let Some(SessionEvent::Done(result)) = session.try_next() {
            panic!("session ended early: {result:?}");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("not ready in time");
}

#[test]
fn headless_navigates_only_after_a_sandboxed_renderer_is_seen() {
    let fx = Fixture::new();
    let exe = fx.exe("chromium", FAKE_BROWSER);
    let mut spec = with_log(&fx, fx.spec(exe, true));
    let gate = spec.gate.clone();
    // No renderer for three readings, then one under the filter.
    let renderers =
        Renderers::steps(&fx, vec![vec![], vec![], vec![], vec![SANDBOXED]]).watching(&gate);
    spec.watch = renderers.watch();
    let (_, result) = done(Session::start(spec).wait());
    let closed = result.map_err(|(e, _)| e).expect("session");
    assert!(closed.page.is_some_and(|p| p.error.is_none()));
    assert_eq!(renderers.nothing_before_the_gate(), 4);
    // The gate opened, the page was asked for after it, and the gate is
    // closed again with the browser gone.
    let reads = renderers.reads();
    assert!(reads.iter().skip(4).any(|r| r.gate_open), "{reads:?}");
    assert!(fx.log("cdp").lines().any(|m| m == "Page.navigate"));
    assert!(!gate.is_open());
}

#[test]
fn headless_with_no_renderer_fails_closed_without_navigating() {
    let fx = Fixture::new();
    let exe = fx.exe("chromium", FAKE_BROWSER);
    let mut spec = with_log(&fx, fx.spec(exe, true));
    let gate = spec.gate.clone();
    let renderers = Renderers::steps(&fx, vec![vec![]]).watching(&gate);
    spec.watch = SandboxWatch {
        gate_wait: Duration::from_millis(300),
        ..renderers.watch()
    };
    let root = spec.launch.profile.root().to_owned();
    let (_, result) = done(Session::start(spec).wait());
    let (error, removed) = result.expect_err("no renderer: refused");
    assert!(matches!(error, LaunchError::SandboxOff { .. }), "{error:?}");
    assert!(renderers.nothing_before_the_gate() > 1);
    assert!(!fx.log("cdp").lines().any(|m| m == "Page.navigate"));
    assert!(!gate.is_open());
    assert!(removed);
    assert!(fs::symlink_metadata(&root).is_err());
    let command = launch_error(&error, removed);
    assert_eq!(command.reason(), "browser-sandbox-off");
    assert_eq!(command.fix(), Some(SANDBOX_FIX));
}

#[test]
fn headless_with_an_unsandboxed_renderer_is_ended_before_any_navigation() {
    let fx = Fixture::new();
    let exe = fx.exe("chromium", FAKE_BROWSER);
    let mut spec = with_log(&fx, fx.spec(exe, true));
    let gate = spec.gate.clone();
    let renderers = Renderers::steps(&fx, vec![vec![UNSANDBOXED]]).watching(&gate);
    spec.watch = SandboxWatch {
        gate_wait: Duration::from_millis(300),
        ..renderers.watch()
    };
    let (_, result) = done(Session::start(spec).wait());
    let (error, _) = result.expect_err("unsandboxed: refused");
    let LaunchError::SandboxOff { report, .. } = &error else {
        panic!("{error:?}");
    };
    assert!(report.detail.contains("mode 0"), "{report:?}");
    renderers.nothing_before_the_gate();
    let methods: Vec<String> = fx.log("cdp").lines().map(str::to_owned).collect();
    assert!(!methods.iter().any(|m| m == "Page.navigate"), "{methods:?}");
    assert_eq!(methods.last().map(String::as_str), Some("Browser.close"));
    assert!(!gate.is_open());
}

#[test]
fn headed_with_a_url_navigates_only_after_the_gate() {
    let fx = Fixture::new();
    let exe = fx.exe("chromium", FAKE_BROWSER);
    let mut spec = with_log(&fx, fx.spec(exe, false));
    spec.url = Some("https://fake.test/".to_owned());
    spec.launch
        .extra_env
        .push(("FAKE_BROWSER_CDP".to_owned(), PathBuf::from("1")));
    let gate = spec.gate.clone();
    let renderers = Renderers::steps(&fx, vec![vec![], vec![], vec![SANDBOXED]]).watching(&gate);
    spec.watch = renderers.watch();
    let mut session = Session::start(spec);
    fx.wait_for_cdp(&mut session, "cdp", |m| m == "Runtime.evaluate");
    assert_eq!(renderers.nothing_before_the_gate(), 3);
    assert!(gate.is_open());
    session.terminate_and_wait();
    assert!(!gate.is_open());
    let methods: Vec<String> = fx.log("cdp").lines().map(str::to_owned).collect();
    assert_eq!(
        methods[..4],
        [
            "Target.getTargets",
            "Target.attachToTarget",
            "Page.enable",
            "Page.navigate"
        ]
    );
}

#[test]
fn headed_without_a_url_gates_manual_browsing_and_ends_on_an_unsandboxed_renderer() {
    let fx = Fixture::new();
    let exe = fx.exe("chromium", FAKE_BROWSER);
    let mut spec = with_log(&fx, fx.spec(exe, false));
    spec.launch
        .extra_env
        .push(("FAKE_BROWSER_CDP".to_owned(), PathBuf::from("1")));
    let gate = spec.gate.clone();
    let renderers = Renderers::steps(&fx, vec![vec![], vec![SANDBOXED]]).watching(&gate);
    spec.watch = renderers.watch();
    let mut session = Session::start(spec);
    // The person can browse only once the initial page's renderer passed.
    wait_until(&mut session, || gate.is_open());
    assert_eq!(renderers.nothing_before_the_gate(), 2);
    // A new tab's renderer runs without the filter: the gate closes and the
    // browser is ended.
    renderers.show(vec![SANDBOXED, UNSANDBOXED]);
    let events = session.wait();
    let (_, result) = done(events);
    let (error, removed) = result.expect_err("ended");
    let LaunchError::SandboxOff { report, .. } = &error else {
        panic!("{error:?}");
    };
    assert!(report.detail.contains("pid 4000002 mode 0"), "{report:?}");
    assert!(!gate.is_open());
    assert!(removed);
    assert_eq!(
        launch_error(&error, removed).fix(),
        Some(crate::browser::sandbox::SANDBOX_PARTIAL_FIX)
    );
    let methods: Vec<String> = fx.log("cdp").lines().map(str::to_owned).collect();
    assert!(!methods.iter().any(|m| m == "Page.navigate"), "{methods:?}");
}

#[test]
fn terminating_a_session_kills_and_reaps_the_browser_process() {
    let fx = Fixture::new();
    let exe = fx.exe("chromium", STUBBORN_BROWSER);
    let spec = fx.spec(exe, false);
    let profile = spec.launch.profile.root().to_owned();
    let mut session = Session::start(spec);
    let pid = loop {
        match session.try_next() {
            Some(SessionEvent::Launched(launched)) => break launched.pid,
            Some(SessionEvent::Done(result)) => panic!("browser ended early: {result:?}"),
            None => std::thread::sleep(Duration::from_millis(10)),
        }
    };
    assert!(Path::new(&format!("/proc/{pid}")).exists());

    session.terminate_and_wait();

    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "pid {pid} survived stop"
    );
    assert!(
        fs::symlink_metadata(profile).is_err(),
        "profile survived stop"
    );
}

#[test]
fn headed_capture_reports_an_early_closed_devtools_pipe() {
    let fx = Fixture::new();
    let exe = fx.exe("chromium", FAKE_BROWSER);
    let mut spec = with_log(&fx, fx.spec(exe, false));
    spec.capture_capability = Some(Secret::new("early-close-capability"));
    let root = spec.launch.profile.root().to_owned();
    let (launched, result) = done(Session::start(spec).wait());

    assert!(launched.is_some(), "the launch remains observable");
    let (error, removed) = result.expect_err("closed DevTools pipe");
    assert!(
        matches!(
            error,
            LaunchError::Exited { .. } | LaunchError::Cdp(CdpError::Closed)
        ),
        "{error:?}"
    );
    assert!(removed);
    assert!(fs::symlink_metadata(&root).is_err());
    let command = launch_error(&error, removed);
    assert!(
        matches!(command.reason(), "browser-exited" | "browser-devtools"),
        "{command:?}"
    );
    assert_eq!(command.fix(), Some("teapot doctor"));
}

#[test]
fn headed_without_a_url_arms_the_initial_page_before_user_navigation() {
    let fx = Fixture::new();
    let exe = fx.exe("chromium", FAKE_BROWSER);
    let mut spec = with_log(&fx, fx.spec(exe, false));
    spec.capture_capability = Some(Secret::new("no-url-capability-marker"));
    spec.launch
        .extra_env
        .push(("FAKE_BROWSER_CDP".to_owned(), PathBuf::from("1")));
    let mut session = Session::start(spec);
    let mut armed = false;
    let mut launched = None;
    let started = SystemClock::shared();
    let deadline = started.monotonic() + BACKSTOP;
    while started.monotonic() < deadline {
        while let Some(event) = session.try_next() {
            match event {
                SessionEvent::Launched(value) => launched = Some(value),
                SessionEvent::Done(result) => panic!("browser ended before arming: {result:?}"),
            }
        }
        let cdp = fs::read_dir(fx.tmp.path().join("log"))
            .ok()
            .and_then(|mut runs| runs.next())
            .and_then(Result::ok)
            .and_then(|run| fs::read_to_string(run.path().join("cdp")).ok())
            .unwrap_or_default();
        if cdp.lines().any(|method| method == "Target.setAutoAttach") {
            armed = true;
            break;
        }
        assert!(
            !session.vanished(),
            "browser session vanished before arming"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(armed, "initial page was not armed");
    let launched = launched.expect("launch item");
    assert_eq!(
        launched.clearance_capture_window_seconds,
        Some(crate::clearance::capture::CAPABILITY_LIFETIME.as_secs())
    );
    assert_eq!(
        launched.clearance_capture_rearm.as_deref(),
        Some(crate::clearance::capture::REARM_INSTRUCTION)
    );
    drop(session);
    let methods: Vec<_> = fx.log("cdp").lines().map(str::to_owned).collect();
    assert_eq!(
        &methods[..6],
        [
            "Target.getTargets",
            "Target.attachToTarget",
            "Page.enable",
            "Network.enable",
            "Network.setExtraHTTPHeaders",
            "Target.setAutoAttach"
        ]
    );
    assert!(!methods.iter().any(|method| method == "Page.navigate"));
}

#[test]
fn capture_window_warning_names_expiry_and_rearm_command() {
    let warning = capture_window_advice();
    assert_eq!(warning.level, AdviceLevel::Warn);
    assert_eq!(warning.kind, "browser-clearance-capture-window");
    assert_eq!(warning.command.as_deref(), Some("teapot browser"));
    assert!(
        warning.message.contains("300 seconds"),
        "{}",
        warning.message
    );
    assert!(
        warning
            .message
            .contains("close this browser and run `teapot browser` again"),
        "{}",
        warning.message
    );
}

#[test]
fn a_browser_without_its_sandbox_is_refused_and_cleaned_up() {
    let fx = Fixture::new();
    let exe = fx.exe("chromium", NO_SANDBOX_BROWSER);
    let spec = fx.spec(exe, true);
    let root = spec.launch.profile.root().to_owned();
    let (_, result) = done(Session::start(spec).wait());
    let (error, removed) = result.expect_err("refused");
    assert!(
        matches!(error, LaunchError::SandboxUnavailable { .. }),
        "{error:?}"
    );
    assert!(removed);
    assert!(fs::symlink_metadata(&root).is_err());
    let command = launch_error(&error, removed);
    assert_eq!(command.reason(), "browser-sandbox-unavailable");
    assert!(
        command
            .fix()
            .is_some_and(|f| f.contains("never runs a browser with its sandbox off"))
    );
}

#[test]
fn a_cancelled_session_ends_a_headed_browser() {
    let fx = Fixture::new();
    // Headed and never exits by itself.
    let exe = fx.exe("chromium", "#!/bin/sh\nexec sleep 60\n");
    let spec = fx.spec(exe, false);
    let root = spec.launch.profile.root().to_owned();
    let mut session = Session::start(spec);
    let mut pid = None;
    let started = SystemClock::shared();
    let deadline = started.monotonic() + BACKSTOP;
    while started.monotonic() < deadline {
        if let Some(SessionEvent::Launched(l)) = session.try_next() {
            pid = Some(l.pid);
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let pid = pid.expect("launched");
    drop(session);
    assert!(fs::symlink_metadata(&root).is_err(), "profile left");
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists()
            || fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| s.contains(") Z ")),
        "browser left"
    );
}

#[test]
fn spki_pin_is_base64_sha256() {
    assert_eq!(
        spki_pin(b""),
        "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
    );
}

#[test]
fn urls_and_headless_are_checked() {
    let headless = BrowserArgs {
        headless: true,
        ..BrowserArgs::default()
    };
    assert_eq!(
        check_url(&headless).expect_err("url").reason(),
        "headless-needs-url"
    );
    let file = BrowserArgs {
        url: Some("file:///etc/passwd".to_owned()),
        ..BrowserArgs::default()
    };
    assert_eq!(
        check_url(&file).expect_err("scheme").reason(),
        "invalid-url"
    );
    assert!(check_url(&BrowserArgs::default()).is_ok());
    let env = Env::new();
    assert_eq!(
        check_display(&env, false, false)
            .expect_err("display")
            .reason(),
        "no-display"
    );
    assert!(check_display(&env, true, true).is_ok());
    assert!(check_display(&env.clone().with("DISPLAY", ":0"), false, false).is_ok());
    // Under enforcement the inherited DISPLAY names a socket the sandbox
    // cannot reach (bn-3mn).
    for display in [("DISPLAY", ":0"), ("WAYLAND_DISPLAY", "wayland-1")] {
        let error = check_display(&env.clone().with(display.0, display.1), false, true)
            .expect_err("headed under enforcement");
        assert_eq!(error.reason(), "no-display");
        assert!(error.to_string().contains("playpen"), "{error}");
    }
}

#[test]
fn a_failed_page_load_is_an_error_naming_it() {
    let fx = Fixture::new();
    let launched = BrowserLaunched {
        pid: 1,
        executable: "/x".to_owned(),
        found_by: "path".to_owned(),
        profile: fx.tmp.path().display().to_string(),
        proxy: "http://127.0.0.1:1".to_owned(),
        spki_pin: "P".to_owned(),
        headless: true,
        args: Vec::new(),
        clearance_capture_window_seconds: None,
        clearance_capture_rearm: None,
    };
    let closed = BrowserClosed {
        launched,
        exit_code: Some(0),
        signal: None,
        ended_by: "teapot".to_owned(),
        page: Some(PageLoad {
            url: "https://t.test/".to_owned(),
            href: None,
            title: None,
            error: Some("net::ERR_CERT_AUTHORITY_INVALID".to_owned()),
        }),
        sandbox: crate::browser::sandbox::report(vec![Renderer { pid: 2, seccomp: 2 }]),
        profile_removed: true,
        engine_started: false,
        refused_own_traffic: 0,
        refused_unknown_hosts: Vec::new(),
    };
    let err = finish(Ok(closed.clone()), Vec::new()).expect_err("page error");
    assert_eq!(err.reason(), "page-load-failed");
    assert!(err.message().contains("ERR_CERT_AUTHORITY_INVALID"));
    let mut fine = closed;
    fine.page = None;
    let reply = finish(Ok(fine), Vec::new()).expect("ok");
    assert!(reply.value.sandbox.verified);
}

// ---- doctor ---------------------------------------------------------------

struct Machine {
    sandbox: Result<SandboxReport, String>,
}

impl System for Machine {
    fn os(&self) -> &'static str {
        "linux"
    }
    fn kernel(&self) -> Option<String> {
        Some("6.8.0".to_owned())
    }
    fn free_bytes(&self, _path: &Path) -> std::io::Result<u64> {
        Ok(u64::MAX)
    }
    fn nofile_soft(&self) -> u64 {
        u64::MAX
    }
    fn version_of(&self, _exe: &Path, _limits: &ProbeLimits) -> Result<String, String> {
        Ok("Chromium 147.0.7727.15".to_owned())
    }
    fn browser_sandbox(
        &self,
        _exe: &Path,
        _env: &Env,
        _limits: &ProbeLimits,
    ) -> Result<SandboxReport, String> {
        self.sandbox.clone()
    }
}

fn cx(fx: &Fixture, sandbox: Result<SandboxReport, String>) -> DoctorCx {
    DoctorCx {
        env: Env::new()
            .with("HOME", fx.tmp.path())
            .with("PATH", fx.tmp.path().join("bin")),
        cwd: fx.tmp.path().to_owned(),
        project: None,
        pass: None,
        clock: SystemClock::shared(),
        reactor: ReactorSource::Probe {
            platform_reactor: false,
        },
        engine: None,
        ca_store: None,
        system: Box::new(Machine { sandbox }),
        probe: ProbeLimits::default(),
    }
}

#[test]
fn doctor_browser_checks_pass_and_fail() {
    let fx = Fixture::new();
    let good = crate::browser::sandbox::report(vec![Renderer { pid: 9, seccomp: 2 }]);
    // No browser: both warn with the install fix.
    let none = cx(&fx, Ok(good.clone()));
    for check in [&BrowserCheck as &dyn Check, &BrowserSandboxCheck] {
        let out = check.run(&none);
        assert_eq!(out.status, CheckStatus::Warn, "{out:?}");
        assert_eq!(out.fix.as_deref(), Some(NOT_FOUND_FIX));
    }
    fx.exe("chromium", FAKE_BROWSER);
    let ok = BrowserCheck.run(&cx(&fx, Ok(good.clone())));
    assert_eq!(ok.status, CheckStatus::Ok, "{ok:?}");
    assert!(ok.detail.contains("Chromium 147"), "{ok:?}");
    let sandboxed = BrowserSandboxCheck.run(&cx(&fx, Ok(good)));
    assert_eq!(sandboxed.status, CheckStatus::Ok, "{sandboxed:?}");
    assert!(sandboxed.detail.contains("seccomp mode 2"), "{sandboxed:?}");
    let refused = BrowserSandboxCheck.run(&cx(&fx, Err("No usable sandbox!".to_owned())));
    assert_eq!(refused.status, CheckStatus::Warn, "{refused:?}");
    assert_eq!(refused.fix.as_deref(), Some(SANDBOX_FIX));
    let unverified =
        BrowserSandboxCheck.run(&cx(&fx, Ok(crate::browser::sandbox::report(Vec::new()))));
    assert_eq!(unverified.status, CheckStatus::Warn, "{unverified:?}");
}

#[test]
fn the_real_probe_leaves_nothing_on_disk() {
    let fx = Fixture::new();
    let exe = fx.exe("chromium", FAKE_BROWSER);
    // The probe's env names the cache directory (under this HOME); the
    // fake records nothing without FAKE_BROWSER_LOG.
    let env = Env::new().with("HOME", fx.tmp.path().join("home"));
    fs::create_dir(fx.tmp.path().join("home")).expect("home");
    // The gate waits for a renderer for half of the limit, at most 10 s. So
    // the limit is short; a long one is tried only where the machine was too
    // slow for the probe to get there. Every try must leave nothing.
    let mut secs = 4;
    let error = loop {
        let limits = ProbeLimits {
            timeout: Duration::from_secs(secs),
            ..ProbeLimits::default()
        };
        let report = probe_sandbox(&exe, &env, &limits);
        // Nothing made under HOME is left (no .cache/teapot/browser-profiles).
        let left: Vec<_> = fs::read_dir(fx.tmp.path().join("home"))
            .expect("home")
            .flatten()
            .map(|e| e.path())
            .collect();
        assert_eq!(left, Vec::<PathBuf>::new(), "{secs} s: {report:?}");
        // The fake has no renderers: the gate fails closed (bn-3a3c).
        let error = report.expect_err("no renderer: not verified");
        if secs == 120 || !error.contains("did not finish") {
            break error;
        }
        eprintln!("set-up not reached: {secs} s were too short for the probe");
        secs = 120;
    };
    assert!(error.contains("no renderer was seen"), "{error}");
}

// ---- a hung probe (bn-9lrq) -------------------------------------------------

/// A browser that hangs: it records its pid, then sleeps and never speaks
/// `DevTools`. `--version` answers, so only the sandbox probe hangs.
fn hung_browser(pid_file: &Path) -> String {
    format!(
        "#!/bin/sh\n[ \"$1\" = --version ] && {{ echo 'Chromium 147.0.0.0'; exit 0; }}\necho $$ > '{}'\nexec sleep 600\n",
        pid_file.display()
    )
}

fn pid_alive(pid: &str) -> bool {
    Path::new("/proc").join(pid.trim()).exists()
}

#[test]
fn a_hung_probe_is_killed_at_its_timeout() {
    let fx = Fixture::new();
    let pid_file = fx.tmp.path().join("browser.pid");
    let exe = fx.exe("chromium", &hung_browser(&pid_file));
    let env = Env::new().with("HOME", fx.tmp.path().join("home"));
    fs::create_dir(fx.tmp.path().join("home")).expect("home");
    let limits = ProbeLimits {
        timeout: Duration::from_secs(2),
        ..ProbeLimits::default()
    };
    let clock = SystemClock::shared();
    let started = clock.monotonic();
    let error = probe_sandbox(&exe, &env, &limits).expect_err("a hung browser is no sandbox");
    assert!(error.contains("did not finish"), "{error}");
    assert!(
        clock.monotonic().saturating_sub(started) < Duration::from_secs(20),
        "the probe is bounded by its own timeout, not by DevTools steps: {:?}",
        clock.monotonic().saturating_sub(started)
    );
    let pid = fs::read_to_string(&pid_file).expect("the fake browser ran");
    assert!(
        !pid_alive(&pid),
        "the hung browser (pid {pid}) must be killed and reaped when the probe times out"
    );
}

#[test]
fn cancelling_a_probe_kills_its_browser() {
    let fx = Fixture::new();
    let pid_file = fx.tmp.path().join("browser.pid");
    let exe = fx.exe("chromium", &hung_browser(&pid_file));
    let env = Env::new().with("HOME", fx.tmp.path().join("home"));
    fs::create_dir(fx.tmp.path().join("home")).expect("home");
    let limits = ProbeLimits::default();
    let cancel = std::sync::Arc::clone(&limits.cancel);
    let waiter = std::thread::spawn(move || probe_sandbox(&exe, &env, &limits));
    while !pid_file.exists() {
        std::thread::sleep(Duration::from_millis(20));
    }
    cancel.store(true, std::sync::atomic::Ordering::SeqCst);
    let error = waiter.join().expect("probe thread").expect_err("cancelled");
    assert!(error.contains("cancelled"), "{error}");
    let pid = fs::read_to_string(&pid_file).expect("pid");
    assert!(!pid_alive(&pid), "pid {pid} outlived the cancelled probe");
}

static SANDBOX_ONLY: &[&dyn Check] = &[&BrowserSandboxCheck];

/// With one runtime worker, a probe that hangs for seconds must not stop
/// another request: it runs on a thread of its own.
#[test]
fn a_hung_probe_leaves_the_runtime_responsive() {
    use crate::commands::doctor::run_checks_off_runtime;
    use asupersync::runtime::RuntimeBuilder;
    let clock = SystemClock::shared();
    let fx = Fixture::new();
    let pid_file = fx.tmp.path().join("browser.pid");
    fx.exe("chromium", &hung_browser(&pid_file));
    let mut doctor_cx = cx(&fx, Err(String::new()));
    doctor_cx.system = Box::new(crate::commands::doctor::RealSystem);
    doctor_cx.probe.timeout = Duration::from_secs(3);
    let runtime = RuntimeBuilder::multi_thread()
        .worker_threads(1)
        .build()
        .expect("runtime");
    let (ping_took, doctor_took, checks) = runtime.block_on(async move {
        let cx = asupersync::Cx::current().expect("cx");
        let (c1, c2) = (clock.clone(), clock.clone());
        let started = clock.monotonic();
        let mut doctor = cx
            .spawn(move |_| async move {
                let checks = run_checks_off_runtime(doctor_cx, SANDBOX_ONLY).await;
                (c1.monotonic().saturating_sub(started), checks)
            })
            .expect("spawn");
        // Another engine request, once the probe is under way.
        while !pid_file.exists() {
            sleep(cx.now(), Duration::from_millis(10)).await;
        }
        let asked = clock.monotonic();
        let mut ping = cx
            .spawn(move |tcx| async move {
                sleep(tcx.now(), Duration::from_millis(50)).await;
                c2.monotonic().saturating_sub(asked)
            })
            .expect("spawn");
        let ping_took = ping.join(&cx).await.expect("ping");
        let (doctor_took, checks) = doctor.join(&cx).await.expect("doctor");
        (ping_took, doctor_took, checks)
    });
    let checks = checks.expect("checks");
    assert_eq!(checks[0].status, CheckStatus::Warn, "{checks:?}");
    assert!(checks[0].detail.contains("did not finish"), "{checks:?}");
    assert!(
        doctor_took >= Duration::from_secs(3),
        "the probe ran to its timeout: {doctor_took:?}"
    );
    assert!(
        ping_took < Duration::from_secs(2),
        "another request waited {ping_took:?} behind the probe"
    );
}

// ---- cancellation covers the whole check loop (bn-9lrq) -----------------------

/// A browser whose `--version` hangs too: every start records its pid and
/// sleeps.
fn hung_everything(pid_file: &Path) -> String {
    format!(
        "#!/bin/sh\necho $$ >> '{}'\nexec sleep 600\n",
        pid_file.display()
    )
}

static BOTH: &[&dyn Check] = &[&BrowserCheck, &BrowserSandboxCheck];

fn real_cx(fx: &Fixture) -> DoctorCx {
    let mut doctor_cx = cx(fx, Err(String::new()));
    doctor_cx.system = Box::new(crate::commands::doctor::RealSystem);
    doctor_cx
}

/// Polls `fut` once with a waker that does nothing, then drops it: the
/// request goes away mid-flight.
fn poll_once_then_drop<F: std::future::Future>(fut: F) {
    let mut fut = Box::pin(fut);
    let mut task = std::task::Context::from_waker(std::task::Waker::noop());
    // Ready is possible too: the worker may already have finished.
    let _ = fut.as_mut().poll(&mut task);
    drop(fut);
}

/// Whether `pid` is gone within a few seconds (the drop's joiner thread and
/// the worker's kill and reap are bounded, not instant).
fn gone_soon(pid: &str) -> bool {
    for _ in 0..500 {
        if !pid_alive(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

/// A leader that prints its version, starts a `sleep` that keeps its stdout
/// open, records the sleep's pid, and exits.
fn leaves_a_holder(pid_file: &Path) -> String {
    format!(
        "#!/bin/sh\nsleep 600 &\necho $! > '{}'\necho 'Chromium 147.0.0.0'\nexit 0\n",
        pid_file.display()
    )
}

fn on_runtime(work: impl FnOnce() + Send + 'static) {
    asupersync::runtime::RuntimeBuilder::multi_thread()
        .worker_threads(1)
        .build()
        .expect("runtime")
        .block_on(async move { work() });
}

#[test]
fn dropping_the_checks_during_a_hung_version_kills_the_child_and_joins_the_worker() {
    let fx = Fixture::new();
    let pid_file = fx.tmp.path().join("browser.pid");
    fx.exe("chromium", &hung_everything(&pid_file));
    let doctor_cx = real_cx(&fx);
    let waiting = pid_file.clone();
    on_runtime(move || {
        let mut fut = Box::pin(crate::commands::doctor::run_checks_off_runtime(
            doctor_cx, BOTH,
        ));
        let mut task = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(fut.as_mut().poll(&mut task).is_pending());
        while !waiting.exists() {
            std::thread::sleep(Duration::from_millis(20));
        }
        // BrowserCheck's `--version` is the child that hangs.
        drop(fut);
    });
    let pids = fs::read_to_string(&pid_file).expect("pids");
    assert_eq!(pids.lines().count(), 1, "only `--version` ran: {pids}");
    // The worker kills and reaps the child within the bound after the drop.
    assert!(gone_soon(pids.trim()), "pid {pids} outlived the request");
}

#[test]
fn dropping_the_checks_before_any_browser_work_spawns_nothing() {
    let fx = Fixture::new();
    let pid_file = fx.tmp.path().join("browser.pid");
    fx.exe("chromium", &hung_everything(&pid_file));
    let doctor_cx = real_cx(&fx);
    doctor_cx
        .probe
        .cancel
        .store(true, std::sync::atomic::Ordering::SeqCst);
    on_runtime(move || {
        poll_once_then_drop(crate::commands::doctor::run_checks_off_runtime(
            doctor_cx, BOTH,
        ));
    });
    assert!(!pid_file.exists(), "a cancelled run started a browser");
}

#[test]
fn a_cancelled_run_starts_no_check() {
    let fx = Fixture::new();
    let pid_file = fx.tmp.path().join("browser.pid");
    fx.exe("chromium", &hung_everything(&pid_file));
    let doctor_cx = real_cx(&fx);
    doctor_cx
        .probe
        .cancel
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let ran = crate::commands::doctor::run_checks(&doctor_cx, BOTH);
    assert_eq!(ran.len(), 0, "{ran:?}");
    assert!(!pid_file.exists());
}

#[test]
fn a_descendant_holding_stdout_is_killed_at_the_version_timeout() {
    let fx = Fixture::new();
    let pid_file = fx.tmp.path().join("holder.pid");
    let exe = fx.exe("chromium", &leaves_a_holder(&pid_file));
    let clock = SystemClock::shared();
    let started = clock.monotonic();
    let version = crate::commands::doctor::RealSystem
        .version_of(&exe, &ProbeLimits::default())
        .expect("the leader exited 0 and printed its version");
    assert!(version.contains("Chromium 147"), "{version}");
    assert!(
        clock.monotonic().saturating_sub(started) < Duration::from_secs(20),
        "bounded by the version timeout"
    );
    let pid = fs::read_to_string(&pid_file).expect("pid");
    assert!(
        gone_soon(pid.trim()),
        "the descendant {pid} outlived the call"
    );
}

#[test]
fn cancelling_a_version_check_kills_a_descendant_holding_stdout() {
    let fx = Fixture::new();
    let pid_file = fx.tmp.path().join("holder.pid");
    let exe = fx.exe("chromium", &leaves_a_holder(&pid_file));
    let limits = ProbeLimits::default();
    let cancel = std::sync::Arc::clone(&limits.cancel);
    let clock = SystemClock::shared();
    let started = clock.monotonic();
    let waiter =
        std::thread::spawn(move || crate::commands::doctor::RealSystem.version_of(&exe, &limits));
    while !pid_file.exists() {
        std::thread::sleep(Duration::from_millis(20));
    }
    cancel.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = waiter.join().expect("version thread");
    assert!(
        clock.monotonic().saturating_sub(started) < Duration::from_secs(4),
        "cancel returned before the timeout"
    );
    let pid = fs::read_to_string(&pid_file).expect("pid");
    assert!(
        gone_soon(pid.trim()),
        "the descendant {pid} outlived the cancel"
    );
}

#[test]
fn dropping_the_checks_never_blocks_the_runtime_and_ends_the_descendant() {
    let fx = Fixture::new();
    let pid_file = fx.tmp.path().join("holder.pid");
    fx.exe("chromium", &leaves_a_holder(&pid_file));
    let doctor_cx = real_cx(&fx);
    let waiting = pid_file.clone();
    let clock = SystemClock::shared();
    let dropped_in = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("runtime")
        .block_on(async move {
            let mut fut = Box::pin(crate::commands::doctor::run_checks_off_runtime(
                doctor_cx, BOTH,
            ));
            let mut task = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(fut.as_mut().poll(&mut task).is_pending());
            while !waiting.exists() {
                std::thread::sleep(Duration::from_millis(20));
            }
            let at = clock.monotonic();
            drop(fut);
            clock.monotonic().saturating_sub(at)
        });
    assert!(
        dropped_in < Duration::from_secs(4), // the version check ends itself at 5 s
        "the drop blocked for {dropped_in:?}"
    );
    let pid = fs::read_to_string(&pid_file).expect("pid");
    assert!(
        gone_soon(pid.lines().next().unwrap_or("").trim()),
        "descendant outlived the drop"
    );
}

#[test]
fn a_capped_version_output_still_kills_a_stdout_holding_descendant() {
    let fx = Fixture::new();
    let pid_file = fx.tmp.path().join("holder.pid");
    let script = format!(
        "#!/bin/sh\nsleep 600 &\necho $! > '{}'\nhead -c 6000 /dev/zero | tr '\\0' x\nexit 0\n",
        pid_file.display()
    );
    let exe = fx.exe("chromium", &script);
    let clock = SystemClock::shared();
    let started = clock.monotonic();
    let error = crate::commands::doctor::RealSystem
        .version_of(&exe, &ProbeLimits::default())
        .expect_err("output over the cap is not a version");
    assert!(error.contains("not usable"), "{error}");
    assert!(
        clock.monotonic().saturating_sub(started) < Duration::from_secs(20),
        "bounded"
    );
    let pid = fs::read_to_string(&pid_file).expect("pid");
    assert!(
        gone_soon(pid.trim()),
        "the descendant {pid} outlived the call"
    );
}

#[test]
fn a_descendant_that_closed_stdout_is_killed_when_the_leader_exits() {
    let fx = Fixture::new();
    let pid_file = fx.tmp.path().join("quiet.pid");
    let script = format!(
        "#!/bin/sh\nsleep 600 >/dev/null 2>&1 &\necho $! > '{}'\necho 'Chromium 147.0.0.0'\nexit 0\n",
        pid_file.display()
    );
    let exe = fx.exe("chromium", &script);
    let version = crate::commands::doctor::RealSystem
        .version_of(&exe, &ProbeLimits::default())
        .expect("version");
    assert!(version.contains("Chromium 147"), "{version}");
    let pid = fs::read_to_string(&pid_file).expect("pid");
    assert!(
        gone_soon(pid.trim()),
        "the descendant {pid} outlived the call"
    );
}

/// A leader that prints its version, starts a `setsid` `sleep` that keeps
/// stdout open (outside the leader's group), records its pid, and exits.
fn leaves_an_escaped_holder(pid_file: &Path) -> String {
    format!(
        "#!/bin/sh\nsetsid sleep 600 &\necho $! > '{}'\necho $$ > '{}.leader'\necho 'Chromium 147.0.0.0'\nexit 0\n",
        pid_file.display(),
        pid_file.display()
    )
}

/// The test's own cleanup of the holder no group kill reaches.
fn kill_holder(pid_file: &Path) {
    if let Ok(pid) = fs::read_to_string(pid_file) {
        let _ = std::process::Command::new("kill").arg(pid.trim()).status();
    }
}

#[test]
fn an_escaped_stdout_holder_cannot_hold_the_version_call_past_its_bound() {
    let fx = Fixture::new();
    let pid_file = fx.tmp.path().join("escaped.pid");
    let exe = fx.exe("chromium", &leaves_an_escaped_holder(&pid_file));
    let clock = SystemClock::shared();
    let started = clock.monotonic();
    let result = crate::commands::doctor::RealSystem.version_of(&exe, &ProbeLimits::default());
    let took = clock.monotonic().saturating_sub(started);
    kill_holder(&pid_file);
    assert!(took < Duration::from_secs(15), "took {took:?}");
    assert!(
        result.is_ok_and(|v| v.contains("Chromium 147")),
        "the leader exited 0 with a version"
    );
}

#[test]
fn dropping_the_checks_with_an_escaped_holder_returns_at_once_and_the_worker_ends() {
    let fx = Fixture::new();
    let pid_file = fx.tmp.path().join("escaped.pid");
    fx.exe("chromium", &leaves_an_escaped_holder(&pid_file));
    let doctor_cx = real_cx(&fx);
    let clock = SystemClock::shared();
    let waiting = pid_file.clone();
    let dropped_in = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("runtime")
        .block_on(async move {
            let mut fut = Box::pin(crate::commands::doctor::run_checks_off_runtime(
                doctor_cx, BOTH,
            ));
            let mut task = std::task::Context::from_waker(std::task::Waker::noop());
            let _ = fut.as_mut().poll(&mut task);
            while !waiting.exists()
                || fs::read_to_string(&waiting).is_ok_and(|p| p.trim().is_empty())
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            let at = clock.monotonic();
            drop(fut);
            clock.monotonic().saturating_sub(at)
        });
    assert!(
        dropped_in < Duration::from_secs(4), // the version check ends itself at 5 s
        "blocked {dropped_in:?}"
    );
    // The worker saw the cancel and returned; the only process left is the
    // escaped holder, which the test removes.
    std::thread::sleep(Duration::from_millis(300));
    kill_holder(&pid_file);
}

/// The state letter of `pid` in `/proc/<pid>/stat`, when it exists.
fn proc_state(pid: &str) -> Option<char> {
    let stat = fs::read_to_string(Path::new("/proc").join(pid.trim()).join("stat")).ok()?;
    stat.rsplit_once(')')?.1.trim_start().chars().next()
}

/// While the leader has exited but the pipe is held, the leader stays a
/// zombie: its PID (and so its group ID) is not free for reuse until the
/// group has been killed (bn-9lrq).
#[test]
fn the_leader_stays_unreaped_until_its_group_is_killed() {
    let fx = Fixture::new();
    let pid_file = fx.tmp.path().join("escaped.pid");
    let leader_file = fx.tmp.path().join("escaped.pid.leader");
    let exe = fx.exe("chromium", &leaves_an_escaped_holder(&pid_file));
    let worker = std::thread::spawn(move || {
        crate::commands::doctor::RealSystem.version_of(&exe, &ProbeLimits::default())
    });
    // The leader writes its PID, then exits. A leader reaped too early never
    // shows as a zombie. The bound is a hang guard only.
    let clock = SystemClock::shared();
    let deadline = clock.monotonic() + Duration::from_secs(30);
    let leader = loop {
        let leader = fs::read_to_string(&leader_file).unwrap_or_default();
        if !leader.trim().is_empty() && proc_state(&leader) == Some('Z') {
            break leader;
        }
        assert!(
            !worker.is_finished() && clock.monotonic() < deadline,
            "the exited leader must stay a zombie while the loop still runs"
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    let result = worker.join().expect("version thread");
    kill_holder(&pid_file);
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(proc_state(&leader), None, "the leader was reaped on return");
}

/// bn-3a3c, th-ipnd1r: a renderer without its filter that starts while a
/// page operation runs closes the gate while the operation is still
/// running (the browser's watcher), not after it returns.
#[test]
fn a_renderer_without_its_filter_mid_navigation_closes_the_gate_before_the_navigation_returns() {
    let fx = Fixture::new();
    let exe = fx.exe("chromium", FAKE_BROWSER);
    let mut spec = with_log(&fx, fx.spec(exe, true));
    // The fake answers `Page.navigate` two seconds late.
    spec.launch
        .extra_env
        .push(("FAKE_BROWSER_NAVIGATE_DELAY".to_owned(), PathBuf::from("2")));
    let gate = spec.gate.clone();
    let renderers = Renderers::sandboxed(&fx).watching(&gate);
    spec.watch = renderers.watch();
    let mut session = Session::start(spec);
    fx.wait_for_cdp(&mut session, "cdp", |m| m == "Page.navigate");
    assert!(gate.is_open());
    let ticket = gate.ticket().expect("open");
    renderers.show(vec![SANDBOXED, UNSANDBOXED]);
    wait_until(&mut session, || !gate.is_open());
    let methods = fx.log("cdp");
    assert!(
        !methods.lines().any(|m| m == "Runtime.evaluate"),
        "the navigation had returned before the gate closed: {methods}"
    );
    assert!(!ticket.valid(), "a connection of the open gate survives");
    let (_, result) = done(session.wait());
    let (error, removed) = result.expect_err("ended");
    assert!(matches!(error, LaunchError::SandboxOff { .. }), "{error:?}");
    assert!(removed);
    assert!(!gate.is_open());
}

/// bn-3a3c, th-ipnd1r: the reading that shows a renderer without its
/// filter closes the gate before the settling reads it again, so every
/// reading of the settling sees the gate closed; when the renderer shows
/// its filter the gate opens in a new generation, and a connection of the
/// old generation stays dead.
#[test]
fn a_reading_without_the_filter_closes_the_gate_before_settling_and_reopens_a_new_generation() {
    let fx = Fixture::new();
    let exe = fx.exe("chromium", FAKE_BROWSER);
    let mut spec = with_log(&fx, fx.spec(exe, false));
    spec.launch
        .extra_env
        .push(("FAKE_BROWSER_CDP".to_owned(), PathBuf::from("1")));
    let gate = spec.gate.clone();
    let renderers = Renderers::sandboxed(&fx).watching(&gate);
    spec.watch = renderers.watch();
    let mut session = Session::start(spec);
    wait_until(&mut session, || gate.is_open());
    let old = gate.ticket().expect("open");
    let before = renderers.reads().len();
    // A renderer just started: three readings without its filter, then
    // with it.
    let starting = vec![SANDBOXED, UNSANDBOXED];
    renderers.then(vec![
        starting.clone(),
        starting.clone(),
        starting,
        vec![SANDBOXED],
    ]);
    wait_until(&mut session, || gate.is_open() && !old.valid());
    let reads = renderers.reads();
    let after = &reads[before..];
    let failed = after
        .iter()
        .position(|r| !r.passed)
        .expect("a reading without the filter");
    let detector = after[failed].thread;
    let settling: Vec<&Read> = after[failed + 1..]
        .iter()
        .filter(|r| r.thread == detector)
        .collect();
    let end = settling
        .iter()
        .position(|r| r.passed)
        .expect("a passing reading");
    assert!(end >= 1, "no settling read: {after:?}");
    for (i, read) in settling[..=end].iter().enumerate() {
        assert!(
            !read.gate_open,
            "settling read {i} saw the gate open: {after:?}"
        );
    }
    let new = gate.ticket().expect("reopened");
    assert!(new.valid());
    assert!(!old.valid(), "the old generation came back");
    session.terminate_and_wait();
    assert!(!gate.is_open());
    assert!(!new.valid());
}

/// bn-3a3c, th-c9r3rj: a sandbox watcher that cannot start fails the
/// launch: the listener never listens, no navigation is sent, and the
/// browser is ended.
#[test]
fn a_watcher_that_cannot_start_fails_the_launch_before_any_navigation() {
    struct Listens(std::sync::atomic::AtomicUsize);
    impl crate::browser::gate::Activation for Listens {
        fn activate(&self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        fn deactivate(&self) {}
    }
    let fx = Fixture::new();
    let exe = fx.exe("chromium", FAKE_BROWSER);
    let mut spec = with_log(&fx, fx.spec(exe, true));
    let gate = spec.gate.clone();
    let listener = Arc::new(Listens(std::sync::atomic::AtomicUsize::new(0)));
    let weak: std::sync::Weak<dyn crate::browser::gate::Activation> =
        Arc::downgrade(&(Arc::clone(&listener) as Arc<dyn crate::browser::gate::Activation>));
    gate.attach(weak);
    let renderers = Renderers::sandboxed(&fx).watching(&gate);
    spec.watch = SandboxWatch {
        watcher_spawn_fails: true,
        ..renderers.watch()
    };
    let (_, result) = done(Session::start(spec).wait());
    let (error, removed) = result.expect_err("no watcher: refused");
    assert!(
        matches!(error, LaunchError::SandboxUnwatched { .. }),
        "{error:?}"
    );
    assert_eq!(
        listener.0.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the listener listened"
    );
    assert!(renderers.reads().iter().all(|r| !r.gate_open));
    let methods: Vec<String> = fx.log("cdp").lines().map(str::to_owned).collect();
    assert!(!methods.iter().any(|m| m == "Page.navigate"), "{methods:?}");
    assert_eq!(methods.last().map(String::as_str), Some("Browser.close"));
    assert!(!gate.is_open());
    assert!(removed);
    let command = launch_error(&error, removed);
    assert_eq!(command.reason(), "browser-watcher-failed");
}
