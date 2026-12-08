//! Tests of bn-11yf (M4, notes/m4-layout.md): the browser crawl's job core
//! against a fake browser (a stub process, `sleep`, in a process group of
//! its own; a fake `DevTools` peer on the pipe pair; a fake procfs with the
//! stub's renderers), on a real runtime with a real job. Each lifetime path
//! (completion, `crawl stop`, engine shutdown, a time budget, a crash, a
//! hang) asserts that no process (by the PID the launcher recorded) and no
//! profile directory is left. The sandbox refusal, the relaunch bound and
//! the report are checked too.
//!
//! The real-Chromium tests (ignored, headless) are in `crate::testbed_spa`
//! and the CLI suite.

use std::io::{BufRead as _, BufReader, PipeWriter, Write as _};
use std::net::SocketAddr;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use asupersync::Cx;
use asupersync::runtime::RuntimeBuilder;
use serde_json::{Value, json};
use teapot_api::commands::crawl::{BrowserCrawl, CrawlReport};
use teapot_api::commands::sessions::{SessionSource, SessionUsed};
use teapot_core::crawl::Options;
use teapot_core::discover::Url;
use teapot_engine::browser::cdp::{self, Cdp, Pipes};
use teapot_engine::browser::launch::{LaunchError, LiveBrowser};
use teapot_engine::browser::profile::Profile;
use teapot_engine::browser::sandbox::SandboxGate;
use teapot_engine::clock::SystemClock;
use teapot_engine::crawl::browser::driver::DriverConfig;
use teapot_engine::crawl::browser::explore::ExploreConfig;
use teapot_engine::crawl::browser::{self, BrowserEnv, BrowserPlan, Launcher, MAX_RELAUNCHES};
use teapot_engine::crawl::http::{CrawlFailure, Live, blank};
use teapot_engine::jobs::JobSpec;
use teapot_engine::stop::JobId;
use teapot_store::config::jobs::JobLimits;

use crate::jobs::{OPEN, pass_text, world};

/// Only a hang guard (WORKER rule 11): no test waits on its own for longer.
const HANG_GUARD: Duration = Duration::from_secs(60);

/// What the fake browser does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Answers everything; pages load and go quiet.
    Normal,
    /// Pages load but a request stays in flight: never quiet (each load
    /// waits the explorer's `quiet_max`).
    Busy,
    /// Never answers `Page.navigate`; ends when its process is gone.
    Hang,
    /// Its process dies at the first `Page.navigate`.
    Crash,
    /// bn-3v94: the job listener's sandbox gate closes during the first
    /// `Page.navigate` and opens again in a new generation (what the
    /// census does when it trips on a renderer it has not verified yet and
    /// then settles), and that navigation fails as Chromium reports a
    /// proxy connection the gate dropped. Later pages load.
    GateTrip,
    /// As [`Mode::GateTrip`], at every `Page.navigate`.
    GateTripAlways,
    /// Every `Page.navigate` fails (the target did not answer); the gate
    /// stays open.
    NavError,
}

/// The renderers the fake procfs shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Renderers {
    Sandboxed,
    Unsandboxed,
    None,
}

/// One message as the browser frames it.
fn frame(value: &Value) -> Vec<u8> {
    let mut bytes = value.to_string().into_bytes();
    bytes.push(0);
    bytes
}

fn ev(method: &str, params: &Value) -> Vec<u8> {
    frame(&json!({"method": method, "sessionId": "S1", "params": params}))
}

fn write_all(writer: &Mutex<Option<PipeWriter>>, bytes: &[u8]) {
    let mut w = writer.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(w) = w.as_mut() {
        let _ = w.write_all(bytes);
    }
}

/// The stub's state is gone or a zombie.
fn dead(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).map_or(true, |s| {
        s.rsplit(')')
            .next()
            .is_some_and(|r| r.trim_start().starts_with('Z'))
    })
}

fn signal(pid: u32, signal: rustix::process::Signal) {
    // Only the stub this test started, by its PID.
    if let Some(pid) = i32::try_from(pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
    {
        let _ = rustix::process::kill_process(pid, signal);
    }
}

/// What `Page.navigate` answers when the navigation failed.
fn failed_navigation(error: &str) -> Value {
    json!({"frameId": "F1", "loaderId": "L1", "errorText": error})
}

/// The fake `DevTools` peer of one stub.
fn peer(
    mode: Mode,
    pid: u32,
    child_commands: std::io::PipeReader,
    child_messages: PipeWriter,
    seen: &Mutex<Vec<String>>,
    gate: &SandboxGate,
) {
    let mut navigations = 0_usize;
    let writer = Arc::new(Mutex::new(Some(child_messages)));
    let watched = Arc::clone(&writer);
    std::thread::spawn(move || {
        // A real browser owns its pipe; this fake's peer is a separate
        // thread, so close its end when the stub process actually exits.
        for _ in 0..(HANG_GUARD.as_millis() / 20) {
            if dead(pid) {
                watched
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take();
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    });
    let mut reader = BufReader::new(child_commands);
    loop {
        let mut raw = Vec::new();
        if reader.read_until(0, &mut raw).unwrap_or(0) == 0 {
            return;
        }
        raw.pop();
        let Ok(msg) = serde_json::from_slice::<Value>(&raw) else {
            return;
        };
        let method = msg["method"].as_str().unwrap_or("").to_owned();
        seen.lock().expect("seen").push(method.clone());
        let mut after: Vec<Vec<u8>> = Vec::new();
        let result = match method.as_str() {
            "Target.createTarget" => json!({"targetId": "T1"}),
            "Target.attachToTarget" => json!({"sessionId": "S1"}),
            "Page.getFrameTree" => {
                json!({"frameTree": {"frame": {"id": "F1", "url": "about:blank"}}})
            }
            "Page.createIsolatedWorld" => json!({"executionContextId": 7}),
            "Runtime.callFunctionOn" => {
                let op = msg
                    .pointer("/params/arguments/0/value")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let value = match op {
                    "install" => json!({"installed": true}),
                    "mutations" => json!({"mutations": 0, "installed": true}),
                    _ => json!({}),
                };
                json!({"result": {"type": "string", "value": value.to_string()}})
            }
            "Page.navigate" => match mode {
                Mode::Hang => {
                    // Never answers; gone with the process.
                    while !dead(pid) {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    return;
                }
                Mode::Crash => {
                    signal(pid, rustix::process::Signal::KILL);
                    return;
                }
                Mode::GateTrip | Mode::GateTripAlways
                    if mode == Mode::GateTripAlways || navigations == 0 =>
                {
                    navigations += 1;
                    gate.close();
                    gate.open();
                    failed_navigation("net::ERR_EMPTY_RESPONSE")
                }
                Mode::NavError => failed_navigation("net::ERR_CONNECTION_REFUSED"),
                Mode::Normal | Mode::Busy | Mode::GateTrip | Mode::GateTripAlways => {
                    after.push(ev(
                        "Page.frameNavigated",
                        &json!({"frame": {"id": "F1", "url": msg["params"]["url"]}}),
                    ));
                    after.push(ev("Page.loadEventFired", &json!({"timestamp": 1.0})));
                    if mode == Mode::Busy {
                        after.push(ev(
                            "Network.requestWillBeSent",
                            &json!({"requestId": "R-forever", "type": "Fetch"}),
                        ));
                    }
                    json!({"frameId": "F1", "loaderId": "L1"})
                }
            },
            "Network.setCookie" => json!({"success": true}),
            "Browser.close" => {
                signal(pid, rustix::process::Signal::TERM);
                return;
            }
            _ => json!({}),
        };
        let mut out = json!({"id": msg["id"], "result": result});
        if let Some(session) = msg.get("sessionId") {
            out["sessionId"] = session.clone();
        }
        write_all(&writer, &frame(&out));
        for m in &after {
            write_all(&writer, m);
        }
    }
}

/// What every fake launch recorded.
#[derive(Default)]
struct Record {
    pids: Mutex<Vec<u32>>,
    profiles: Mutex<Vec<PathBuf>>,
    seen: Arc<Mutex<Vec<String>>>,
    launches: AtomicUsize,
}

struct Fake {
    mode: Mode,
    /// The job listener's gate, as the crawl's [`BrowserEnv::gate`].
    gate: SandboxGate,
    renderers: Renderers,
    dir: PathBuf,
    record: Arc<Record>,
    next_renderer: AtomicU32,
}

impl Launcher for Fake {
    fn launch(&mut self, _proxy: SocketAddr) -> Result<LiveBrowser, (LaunchError, bool)> {
        let n = self.record.launches.fetch_add(1, Ordering::SeqCst);
        let profile = Profile::create(&self.dir.join("cache")).expect("profile");
        self.record
            .profiles
            .lock()
            .expect("profiles")
            .push(profile.root().to_owned());
        let Pipes {
            child_commands,
            child_messages,
            commands,
            messages,
        } = cdp::pipes().expect("pipes");
        let child = Command::new("sleep")
            .arg("600")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .expect("stub");
        let pid = child.id();
        self.record.pids.lock().expect("pids").push(pid);
        let procfs = self.dir.join(format!("proc-{n}"));
        if self.renderers == Renderers::None {
            std::fs::create_dir_all(&procfs).expect("procfs");
        } else {
            let renderer = self.next_renderer.fetch_add(1, Ordering::SeqCst);
            let entry = procfs.join(renderer.to_string());
            std::fs::create_dir_all(&entry).expect("procfs");
            std::fs::write(
                entry.join("stat"),
                format!("{renderer} (chrome) S {pid} 1 1\n"),
            )
            .expect("stat");
            std::fs::write(entry.join("cmdline"), b"chrome\0--type=renderer\0").expect("cmdline");
            let mode = if self.renderers == Renderers::Sandboxed {
                2
            } else {
                0
            };
            std::fs::write(
                entry.join("status"),
                format!("Name:\tchrome\nSeccomp:\t{mode}\n"),
            )
            .expect("status");
        }
        let seen = Arc::clone(&self.record.seen);
        let mode = self.mode;
        let gate = self.gate.clone();
        std::thread::spawn(move || peer(mode, pid, child_commands, child_messages, &seen, &gate));
        let clock = SystemClock::shared();
        Ok(LiveBrowser::from_parts(
            child,
            Cdp::new(commands, messages, clock.clone()),
            Some(profile),
            clock,
        )
        .with_procfs(procfs)
        // The fake procfs never changes, so waiting cannot change its result.
        .with_sandbox_settle(Duration::ZERO))
    }
}

fn on_runtime<T>(scenario: impl AsyncFnOnce(&Cx) -> T) -> T {
    let rt = RuntimeBuilder::new()
        .worker_threads(2)
        .build()
        .expect("runtime");
    rt.block_on(async move {
        let cx = Cx::current().expect("cx");
        scenario(&cx).await
    })
}

/// How the test ends the job, if it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// The crawl ends by itself.
    Itself,
    /// `crawl stop` once the browser runs.
    Stop,
    /// Engine shutdown once the browser runs.
    Shutdown,
}

struct Ran {
    report: CrawlReport,
    failure: Option<CrawlFailure>,
    record: Arc<Record>,
}

fn plan(seeds: &[&str], watchdog: Duration, explore: ExploreConfig) -> BrowserPlan {
    BrowserPlan {
        seeds: seeds.iter().map(|s| Url::parse(s).expect("seed")).collect(),
        options: Options::default(),
        explore,
        max_actions: 100,
        max_time: Duration::from_secs(600),
        cookies: Vec::new(),
        driver: DriverConfig {
            call_timeout: Duration::from_secs(120),
            load_timeout: Duration::from_secs(120),
        },
        watchdog,
        open_timeout: Duration::from_secs(30),
        shown: BrowserCrawl {
            executable: "/fake/chromium".to_owned(),
            ..BrowserCrawl::default()
        },
        carried_pages: 0,
    }
}

fn quick() -> ExploreConfig {
    ExploreConfig {
        quiet_idle: Duration::from_millis(50),
        quiet_max: Duration::from_secs(1),
        ..ExploreConfig::default()
    }
}

fn crawl(mode: Mode, renderers: Renderers, end: End, spec: JobSpec, plan: BrowserPlan) -> Ran {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tmp");
    let path = dir.path().to_owned();
    let record = Arc::new(Record::default());
    let gate = SandboxGate::new();
    let launcher = Fake {
        mode,
        gate: gate.clone(),
        renderers,
        dir: path.clone(),
        record: Arc::clone(&record),
        next_renderer: AtomicU32::new(3_900_000),
    };
    let watched = Arc::clone(&record);
    let (report, failure) = on_runtime(async move |cx: &Cx| {
        let w = world(&path, &pass_text(OPEN, None), JobLimits::default(), false);
        let handle = w.jobs.start(cx, spec).await.expect("job");
        let job = handle.job_ref();
        let id = job.id().0;
        let used = SessionUsed {
            name: None,
            source: SessionSource::None,
        };
        let base = blank(
            used,
            Vec::new(),
            settings(),
            teapot_api::registry::CommandLine::fixed("teapot sitemap show"),
        );
        let live = Live::register(id, base);
        let env = BrowserEnv {
            proxy: SocketAddr::from(([127, 0, 0, 1], 9)),
            scope: Arc::new(|url: &Url| url.host_str() == Some("app.test")),
            clock: SystemClock::shared(),
            logged_out: Box::new(|| None),
            headers: Box::new(|| None),
            gate,
        };
        let jobs = w.jobs.clone();
        let stopper = watched;
        let stopper = (end != End::Itself).then(|| {
            std::thread::spawn(move || {
                // Once the browser loads a page; bounded by the hang guard.
                let polls = HANG_GUARD.as_millis() / 25;
                for _ in 0..polls {
                    if stopper
                        .seen
                        .lock()
                        .expect("seen")
                        .iter()
                        .any(|m| m == "Page.navigate")
                    {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                match end {
                    End::Stop => {
                        jobs.stop_job(JobId(id), "teapot crawl stop");
                    }
                    End::Shutdown => {
                        jobs.shutdown("engine stopping");
                    }
                    End::Itself => {}
                }
            })
        });
        let ran = browser::run_in_job(cx, env, &job, plan, Box::new(launcher), &live).await;
        if let Some(stopper) = stopper {
            stopper.join().expect("stopper");
        }
        let _ = handle.finish(json!({}));
        Live::unregister(id);
        ran
    });
    drop(dir);
    Ran {
        report,
        failure,
        record,
    }
}

fn settings() -> teapot_api::commands::crawl::CrawlSettings {
    teapot_api::commands::crawl::CrawlSettings {
        mode: "browser".to_owned(),
        max_requests: 100,
        max_time_secs: 600,
        depth: 3,
        max_pages: 100,
        rate: None,
        forms: "get".to_owned(),
        robots: "list".to_owned(),
        include_destructive: false,
    }
}

/// No process the launcher started and no profile it made is left.
fn nothing_left(ran: &Ran) {
    let pids = ran.record.pids.lock().expect("pids").clone();
    assert!(!pids.is_empty(), "a browser was launched");
    for pid in pids {
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "browser pid {pid} is left"
        );
    }
    for profile in ran.record.profiles.lock().expect("profiles").iter() {
        assert!(
            std::fs::symlink_metadata(profile).is_err(),
            "profile {} is left",
            profile.display()
        );
    }
    let browser = ran.report.browser.as_ref().expect("browser report");
    assert_eq!(browser.cleaned_up, Some(true), "{browser:?}");
    assert_eq!(browser.pid, None);
}

fn methods(ran: &Ran) -> Vec<String> {
    ran.record.seen.lock().expect("seen").clone()
}

#[test]
fn a_completed_crawl_leaves_no_browser_and_no_profile_and_reports_the_sandbox() {
    let ran = crawl(
        Mode::Normal,
        Renderers::Sandboxed,
        End::Itself,
        JobSpec::new("crawl", json!({})),
        plan(
            &["http://app.test/a", "http://app.test/b"],
            HANG_GUARD,
            quick(),
        ),
    );
    assert_eq!(ran.failure, None);
    nothing_left(&ran);
    let browser = ran.report.browser.as_ref().expect("browser");
    assert_eq!(browser.pages_explored, 2);
    assert!(browser.states >= 2, "{browser:?}");
    let sandbox = browser.sandbox.as_ref().expect("sandbox report");
    assert!(sandbox.verified, "{sandbox:?}");
    assert!(sandbox.renderers.iter().all(|r| r.seccomp == 2));
    assert_eq!(ran.record.launches.load(Ordering::SeqCst), 1);
    // Downloads denied, new windows watched, service workers bypassed,
    // all before the first navigation; the tab before them all.
    let seen = methods(&ran);
    let at = |m: &str| {
        seen.iter()
            .position(|s| s == m)
            .unwrap_or_else(|| panic!("{m} not sent: {seen:?}"))
    };
    assert!(at("Target.createTarget") < at("Browser.setDownloadBehavior"));
    assert!(at("Browser.setDownloadBehavior") < at("Page.navigate"));
    assert!(at("Target.setDiscoverTargets") < at("Page.navigate"));
    assert!(at("Network.setBypassServiceWorker") < at("Page.navigate"));
    assert_eq!(ran.report.pages, 2);
}

/// bn-2jcp: a crawl that switched from HTTP mode in the same job counts the
/// pages the HTTP part read (the seed's fetch) with its own.
#[test]
fn pages_an_http_part_of_the_job_read_are_carried_into_the_browser_crawl() {
    let mut carried = plan(&["http://app.test/a"], HANG_GUARD, quick());
    carried.carried_pages = 1;
    let ran = crawl(
        Mode::Normal,
        Renderers::Sandboxed,
        End::Itself,
        JobSpec::new("crawl", json!({})),
        carried,
    );
    assert_eq!(ran.failure, None);
    let browser = ran.report.browser.as_ref().expect("browser");
    assert_eq!(browser.pages_explored, 1);
    assert_eq!(ran.report.pages, 2);
}

#[test]
fn a_stopped_crawl_ends_its_browser_and_removes_its_profile() {
    let ran = crawl(
        Mode::Busy,
        Renderers::Sandboxed,
        End::Stop,
        JobSpec::new("crawl", json!({})),
        plan(
            &["http://app.test/"],
            HANG_GUARD,
            ExploreConfig {
                quiet_max: Duration::from_secs(5),
                ..quick()
            },
        ),
    );
    assert_eq!(ran.failure, None);
    nothing_left(&ran);
}

#[test]
fn engine_shutdown_ends_the_browser_and_removes_its_profile() {
    let ran = crawl(
        Mode::Busy,
        Renderers::Sandboxed,
        End::Shutdown,
        JobSpec::new("crawl", json!({})),
        plan(
            &["http://app.test/"],
            HANG_GUARD,
            ExploreConfig {
                quiet_max: Duration::from_secs(5),
                ..quick()
            },
        ),
    );
    assert_eq!(ran.failure, None);
    nothing_left(&ran);
}

#[test]
fn a_time_budget_end_ends_the_browser_and_removes_its_profile() {
    let ran = crawl(
        Mode::Busy,
        Renderers::Sandboxed,
        End::Itself,
        JobSpec::new("crawl", json!({})).max_time(Duration::from_secs(2)),
        plan(
            &["http://app.test/"],
            HANG_GUARD,
            ExploreConfig {
                quiet_max: Duration::from_secs(5),
                ..quick()
            },
        ),
    );
    assert_eq!(ran.failure, None);
    nothing_left(&ran);
}

#[test]
fn a_hung_browser_is_killed_by_its_pid_and_the_crawl_says_why() {
    let ran = crawl(
        Mode::Hang,
        Renderers::Sandboxed,
        End::Itself,
        JobSpec::new("crawl", json!({})),
        plan(&["http://app.test/"], Duration::from_secs(1), quick()),
    );
    let failure = ran.failure.clone().expect("failed");
    assert_eq!(failure.reason, "browser-hung", "{failure:?}");
    let pid = ran.record.pids.lock().expect("pids")[0];
    assert!(
        failure.message.contains(&format!("pid {pid}")),
        "{failure:?}"
    );
    nothing_left(&ran);
}

#[test]
fn a_browser_that_keeps_crashing_is_started_again_three_times_then_the_crawl_fails() {
    let seeds: Vec<String> = (0..8).map(|i| format!("http://app.test/p{i}")).collect();
    let seeds: Vec<&str> = seeds.iter().map(String::as_str).collect();
    let ran = crawl(
        Mode::Crash,
        Renderers::Sandboxed,
        End::Itself,
        JobSpec::new("crawl", json!({})),
        plan(&seeds, HANG_GUARD, quick()),
    );
    let failure = ran.failure.clone().expect("failed");
    assert_eq!(failure.reason, "browser-lost", "{failure:?}");
    let launches = ran.record.launches.load(Ordering::SeqCst);
    assert_eq!(launches as u64, MAX_RELAUNCHES + 1);
    assert_eq!(
        ran.report.browser.as_ref().map(|b| b.relaunches),
        Some(MAX_RELAUNCHES)
    );
    nothing_left(&ran);
}

#[test]
fn a_renderer_without_seccomp_is_refused_before_any_page() {
    for renderers in [Renderers::Unsandboxed, Renderers::None] {
        let ran = crawl(
            Mode::Normal,
            renderers,
            End::Itself,
            JobSpec::new("crawl", json!({})),
            plan(&["http://app.test/"], HANG_GUARD, quick()),
        );
        let failure = ran.failure.clone().expect("refused");
        assert_eq!(
            failure.reason, "browser-sandbox-off",
            "{renderers:?}: {failure:?}"
        );
        assert!(
            failure.message.contains("never"),
            "the fix is named: {failure:?}"
        );
        assert!(
            !methods(&ran).iter().any(|m| m == "Page.navigate"),
            "no page was asked for: {:?}",
            methods(&ran)
        );
        let browser = ran.report.browser.as_ref().expect("browser");
        let sandbox = browser.sandbox.as_ref().expect("the report");
        assert!(!sandbox.verified);
        assert_eq!(
            ran.record.launches.load(Ordering::SeqCst),
            1,
            "never launched another way"
        );
        nothing_left(&ran);
    }
}

#[test]
fn the_action_budget_holds_across_pages() {
    // No elements on the fake pages: no action is ever spent, and with a
    // budget of zero left after the first page the crawl ends at once.
    let mut p = plan(
        &["http://app.test/a", "http://app.test/b"],
        HANG_GUARD,
        quick(),
    );
    p.max_actions = 0;
    let ran = crawl(
        Mode::Normal,
        Renderers::Sandboxed,
        End::Itself,
        JobSpec::new("crawl", json!({})),
        p,
    );
    assert_eq!(ran.failure, None);
    let browser = ran.report.browser.as_ref().expect("browser");
    assert_eq!(browser.pages_explored, 1, "{browser:?}");
    assert_eq!(browser.actions, 0);
    nothing_left(&ran);
}

fn navigations(ran: &Ran) -> usize {
    methods(ran)
        .iter()
        .filter(|m| *m == "Page.navigate")
        .count()
}

/// The listed cut pages' addresses.
fn cut_pages(browser: &BrowserCrawl) -> Vec<String> {
    browser
        .sandbox_cut
        .iter()
        .map(|c| c.page.as_str().to_owned())
        .collect()
}

/// bn-3v94, review cr-1vush6: the sandbox gate closed while the first
/// page's navigation ran (the census tripped, then settled and opened the
/// gate again), so the navigation's bytes were refused. The page is not
/// loaded again (one navigation a page): it is not counted as explored, it
/// is failed, counted in `cut.sandbox_pages` and listed. The next page,
/// under a gate that held, is explored.
#[test]
fn a_page_the_sandbox_gate_cut_is_not_retried_and_is_reported() {
    let ran = crawl(
        Mode::GateTrip,
        Renderers::Sandboxed,
        End::Itself,
        JobSpec::new("crawl", json!({})),
        plan(
            &["http://app.test/a", "http://app.test/b"],
            HANG_GUARD,
            quick(),
        ),
    );
    assert_eq!(ran.failure, None);
    nothing_left(&ran);
    let browser = ran.report.browser.as_ref().expect("browser");
    assert_eq!(navigations(&ran), 2, "no page is loaded again");
    assert_eq!(browser.pages_explored, 1, "{browser:?}");
    assert_eq!(ran.report.pages, 1);
    assert_eq!(ran.report.failed, 1);
    assert_eq!(ran.report.cut.sandbox_pages, 1);
    assert_eq!(cut_pages(browser), ["http://app.test/a"]);
    assert_eq!(browser.sandbox_cut_omitted, 0);
    // The fake sends nothing through the job.
    assert!(!browser.sandbox_cut[0].may_have_sent);
}

/// bn-3v94: more cut pages than the list holds: the list keeps the first
/// [`LISTED`], `sandbox_cut_omitted` counts the rest, and
/// `cut.sandbox_pages` is the total, so no cut is dropped silently.
#[test]
fn more_cut_pages_than_the_list_holds_are_counted_in_the_total() {
    use teapot_api::commands::crawl::LISTED;
    let seeds: Vec<String> = (0..LISTED + 2)
        .map(|i| format!("http://app.test/p{i}"))
        .collect();
    let seeds: Vec<&str> = seeds.iter().map(String::as_str).collect();
    let ran = crawl(
        Mode::GateTripAlways,
        Renderers::Sandboxed,
        End::Itself,
        JobSpec::new("crawl", json!({})),
        plan(&seeds, HANG_GUARD, quick()),
    );
    assert_eq!(ran.failure, None);
    nothing_left(&ran);
    let browser = ran.report.browser.as_ref().expect("browser");
    let total = LISTED + 2;
    assert_eq!(navigations(&ran), total, "no page is loaded again");
    assert_eq!(browser.pages_explored, 0);
    assert_eq!(ran.report.failed, total as u64);
    assert_eq!(ran.report.cut.sandbox_pages, total as u64);
    assert_eq!(browser.sandbox_cut.len(), LISTED);
    assert_eq!(browser.sandbox_cut_omitted, 2);
}

/// bn-3v94: a page whose navigation failed with the gate open all along
/// (the target did not answer) is failed, not explored, and not listed as
/// a gate cut.
#[test]
fn a_page_whose_navigation_failed_is_failed_not_explored() {
    let ran = crawl(
        Mode::NavError,
        Renderers::Sandboxed,
        End::Itself,
        JobSpec::new("crawl", json!({})),
        plan(&["http://app.test/a"], HANG_GUARD, quick()),
    );
    assert_eq!(ran.failure, None);
    nothing_left(&ran);
    let browser = ran.report.browser.as_ref().expect("browser");
    assert_eq!(browser.pages_explored, 0, "{browser:?}");
    assert_eq!(ran.report.pages, 0);
    assert_eq!(ran.report.failed, 1);
    assert_eq!(ran.report.cut.sandbox_pages, 0);
    assert!(browser.sandbox_cut.is_empty(), "{browser:?}");
}
