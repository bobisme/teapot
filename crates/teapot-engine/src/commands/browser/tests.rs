//! Tests of the browser session with a fake browser (a script that records
//! its arguments, environment and pipe wiring, and speaks just enough
//! `DevTools` to load a page headless), of the doctor checks with a fake
//! machine, and of the error mapping.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;

use teapot_api::commands::browser::{PageLoad, Renderer};
use teapot_store::config::browser::SANDBOX_OFF;

use super::*;
use crate::browser::discover::FoundBy;
use crate::commands::doctor::{ReactorSource, System};

/// A fake Chromium. `$FAKE_BROWSER_LOG/<pid>/` gets `argv` (one per line),
/// `env`, `fds` (what fds 3 and 4 are) and `modes` (of the profile tree).
/// Headless, it answers `DevTools` on fds 3/4 until `Browser.close`; headed,
/// it exits at once.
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
  stat -c '%a %n' "$root" "$root"/* > "$log/modes"
fi
if printf '%s\n' "$@" | grep -qx -- '--headless=new'; then
  while IFS= read -r -d '' msg <&3; do
    id=$(printf '%s' "$msg" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
    method=$(printf '%s' "$msg" | sed -n 's/.*"method":"\([^"]*\)".*/\1/p')
    [ "$log" = /dev/null ] || echo "$method" >> "$log/cdp"
    case "$method" in
      Browser.close) exit 0;;
      Page.navigate) printf '{"id":%s,"result":{"frameId":"F"}}\0{"method":"Page.loadEventFired","sessionId":"S1","params":{}}\0' "$id" >&4;;
      Runtime.evaluate) printf '{"id":%s,"result":{"result":{"type":"string","value":"{\\"href\\":\\"https://fake.test/\\",\\"title\\":\\"fake page\\"}"}}}\0' "$id" >&4;;
      *) printf '{"id":%s,"result":{"targetId":"T1","sessionId":"S1"}}\0' "$id" >&4;;
    esac
  done
  exit 0
fi
exit 0
"#;

/// A browser that cannot start its sandbox.
const NO_SANDBOX_BROWSER: &str = "#!/bin/sh\necho '[1:1:FATAL:zygote_host_impl_linux.cc(127)] No usable sandbox! Update your kernel' >&2\nexit 1\n";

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

    fn spec(&self, exe: PathBuf, headless: bool) -> SessionSpec {
        let profile = Profile::create(&self.cache()).expect("profile");
        let proxy = std::net::SocketAddr::from(([127, 0, 0, 1], 18080));
        let url = headless.then(|| "https://fake.test/".to_owned());
        let args = flags::chromium_args(&FlagInput {
            profile: &profile.user_data_dir(),
            proxy,
            spki_pin: "PIN",
            headless,
            extra: &[],
            url: url.as_deref(),
        })
        .expect("args");
        SessionSpec {
            executable: exe,
            found_by: FoundBy::Path,
            args,
            profile,
            headless,
            url,
            timeout: Duration::from_secs(30),
            proxy: flags::proxy_url(proxy),
            spki_pin: "PIN".to_owned(),
            extra_env: Vec::new(),
            clock: SystemClock::shared(),
        }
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
    spec.extra_env.push((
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
    let profile_root = spec.profile.root().to_owned();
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
    // A fake has no renderers: not verified, and said so.
    assert!(!closed.sandbox.verified);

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
    assert!(
        !env.lines()
            .any(|l| l.starts_with("DISPLAY=") || l.starts_with("WAYLAND_DISPLAY="))
    );
    let modes = fx.log("modes");
    assert_eq!(modes.lines().count(), 8, "{modes}");
    for line in modes.lines() {
        let (mode, path) = line.split_once(' ').expect("mode path");
        if !path.ends_with("/owner") && !path.ends_with("/lock") {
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
fn headed_waits_for_the_browser_and_removes_the_profile() {
    let fx = Fixture::new();
    let exe = fx.exe("chromium", FAKE_BROWSER);
    let spec = with_log(&fx, fx.spec(exe, false));
    let root = spec.profile.root().to_owned();
    let (_, result) = done(Session::start(spec).wait());
    let closed = result.map_err(|(e, _)| e).expect("session");
    assert_eq!(closed.ended_by, "browser");
    assert_eq!(closed.page, None);
    assert!(closed.profile_removed);
    assert!(fs::symlink_metadata(&root).is_err());
    assert!(fx.log("argv").lines().any(|l| l == "about:blank"));
}

#[test]
fn a_browser_without_its_sandbox_is_refused_and_cleaned_up() {
    let fx = Fixture::new();
    let exe = fx.exe("chromium", NO_SANDBOX_BROWSER);
    let spec = fx.spec(exe, true);
    let root = spec.profile.root().to_owned();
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
    let root = spec.profile.root().to_owned();
    let mut session = Session::start(spec);
    let mut pid = None;
    for _ in 0..600 {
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
    fn version_of(&self, _exe: &Path) -> Result<String, String> {
        Ok("Chromium 147.0.7727.15".to_owned())
    }
    fn browser_sandbox(&self, _exe: &Path, _env: &Env) -> Result<SandboxReport, String> {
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
    let report = probe_sandbox(&exe, &env);
    // The fake has no renderers: a report, not verified.
    assert!(report.is_ok_and(|r| !r.verified));
    // Nothing made under HOME is left (no .cache/teapot/browser-profiles).
    let left: Vec<_> = fs::read_dir(fx.tmp.path().join("home"))
        .expect("home")
        .flatten()
        .map(|e| e.path())
        .collect();
    assert_eq!(left, Vec::<PathBuf>::new());
}
