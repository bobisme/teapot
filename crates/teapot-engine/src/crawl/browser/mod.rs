//! Browser-mode crawl.
//!
//! Plan 9.1, 9.5. `crawl start --mode browser` opens a job listener
//! (`crate::jobs::listener`: every request the browser makes is judged by
//! the gate, admitted and spent in the job, or refused and listed with a
//! `X-Teapot-Refused` code; Chromium's own background traffic is refused by
//! the own-traffic table and counted, never spent), launches Chromium on it
//! through the one launch path ([`crate::browser::launch::LiveBrowser`]:
//! the flags come from `flags::chromium_args`, never from a caller), and
//! explores each page the frontier hands out.
//!
//! # One browser, in this order
//!
//! 1. Launch ([`Launcher`]): a fresh 0700 profile under the cache directory.
//! 2. A blank tab (`cdp::open_page`), then the one sandbox gate
//!    (`LiveBrowser::pass_sandbox_gate`, bn-3a3c): at least one renderer
//!    must show, and every renderer must run seccomp mode 2, before teapot
//!    asks for any page (bn-1nz3). Until then the job listener's gate
//!    ([`BrowserEnv::gate`]) is closed and it lets no connection through.
//!    Otherwise the browser is ended and the crawl fails
//!    `browser-sandbox-off` with the report. There is no other way to run.
//! 3. Hostile-page settings: downloads denied
//!    (`Browser.setDownloadBehavior`), new windows reported and closed at
//!    once (`Target.setDiscoverTargets`; the driver closes every page
//!    target with an opener), service workers bypassed
//!    (`Network.setBypassServiceWorker`). Permission prompts are denied by
//!    the crawl's fixed switch (`launch::CRAWL_ARGS`). Dialogs are
//!    dismissed by the driver.
//! 4. `Driver::new(..).on_end(kill the process group by PID)`, `attach`,
//!    then the session's cookies (`set_cookies`, CDP `Network.setCookie`):
//!    only the cookies the session's jar would send to a seed origin
//!    ([`cookies_for`]), never its headers. A session's extra headers (a
//!    bearer token) are added by the job's listener to the requests for the
//!    session's origins (bn-3pp4, [`auth`]); the browser never holds them.
//! 5. Explore each page ([`explore::Explorer`]); its routes go back to the
//!    frontier (`Frontier::push_rendered`), which applies scope, depth, the
//!    avoid list and `--max-pages`. After each page the sandbox is read
//!    again (`need_one`): a renderer the page started without its filter
//!    closes the gate and ends the crawl the same way. The gate is also
//!    closed whenever a browser ends, so a relaunched browser passes it
//!    anew. A page during which the gate closed, even if it opened again
//!    before the page ended (its epoch changed, `SandboxGate::epoch`), may
//!    have had its requests refused, some after others reached the
//!    target. It is not loaded again (a reload would repeat them), and it
//!    is not counted as explored but as failed (`cut.sandbox_pages`,
//!    listed in `browser.sandbox_cut`; bn-3v94). A page whose navigation failed for another reason is
//!    counted as failed too, not listed there. A crawl the gate cut never
//!    reads as a complete crawl of a small site.
//!
//! A browser lost mid-page (crashed, closed its pipe, stopped answering
//! the driver) is ended and a new one launched the same way for the next
//! URL, at most [`MAX_RELAUNCHES`] times; the next loss fails the crawl
//! `browser-lost`.
//!
//! # The two halves
//!
//! The driver and the explorer block, so the crawl runs on a plain thread
//! of its own ("teapot-crawl-browser"); the job's task polls it every
//! [`POLL`] without blocking the runtime (the job listener is served on the
//! same runtime). The task ends the browser, by the PID the launcher
//! recorded ([`crate::browser::launch::Killer`]), when:
//!
//! - the job ends for any reason (`crawl stop`, `teapot stop`, a budget,
//!   the pass window, engine shutdown): the job's `ending()`;
//! - the session's logged-out rule matched a document answer on the job
//!   listener (`Sessions::listener_logged_out`): the crawl fails
//!   `session-logged-out` with the evidence. The browser crawl has no
//!   re-login (M4);
//! - the origin answered `401` to the session's headers on the job
//!   listener (`Sessions::listener_headers`, bn-3pp4): the crawl fails
//!   `session-header-rejected` with the URL; the listener already refuses
//!   every later request to the session's origins;
//! - the thread showed no sign of life for [`WATCHDOG`] (counted in polls):
//!   the crawl fails `browser-hung`, naming the PID killed.
//!
//! Killing the browser closes its pipe, so whatever the thread waits on
//! returns, and the thread ends the browser (`LiveBrowser::finish`, which
//! reaps it) and removes its profile, also when it was killed. If the task
//! itself is dropped (the runtime stops), a guard does the same and waits
//! (bounded) for the thread.
//!
//! # Budgets
//!
//! `--max-requests` and `--max-time` are the job's: each browser request is
//! admitted at the listener, so the result's request count is what reached
//! the network. `--max-actions` and `--max-time` hold across pages through
//! the explorer's `Budget`; `--max-pages` and `--depth` through the
//! frontier. The per-page caps are the explorer's (16 states, 100 actions,
//! 120 s a page); the caps hit are counted in the result.
//!
//! # What the page says
//!
//! Everything read from a page is the target's: bounded by the driver and
//! the explorer, escaped by the text output, kept as it is in JSON. Page
//! text decides nothing except through the avoid list and the caps.
//!
//! Owner: bn-11yf. `driver.rs` is bn-2x2x's, `explore.rs` bn-1gy3's. M4,
//! notes/m4-layout.md.

pub mod auth;
pub mod driver;
pub mod explore;
pub mod visit;
pub mod watch;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use asupersync::Cx;
use asupersync::time::sleep;
use serde_json::json;
use teapot_api::commands::crawl::{
    AvoidedAction, BrowserCrawl, CrawlReport, LISTED, LoggedOutSeen, ReasonCount, RefusedSeen,
    SandboxCutPage,
};
use teapot_core::cookie::CookieRequest;
use teapot_core::crawl::{Expect, Frontier, Item, Method, Options, Summary};
use teapot_core::discover::Url;
use teapot_core::redact::{RecordedText, RecordedUrl};
use teapot_core::session::{SessionName, SessionRef};

use self::driver::{
    Activity, CookieParam, Driver, DriverConfig, DriverError, Elements, FormRequest, Navigation,
    Pace, PageDriver, Quiet, Routes,
};
use self::explore::{AvoidList, Budget, ExploreConfig, Explorer, PageReport, SkipReason};
use crate::browser::cdp::{self, Cdp, CdpError};
use crate::browser::discover::FoundBy;
use crate::browser::gate::CloseCause;
use crate::browser::launch::{Killer, LaunchError, LaunchSpec, LiveBrowser, Purpose};
use crate::browser::profile::Profile;
use crate::browser::sandbox::{SANDBOX_FIX, SandboxGate, sandbox_off_fix};
use crate::clock::SharedClock;
use crate::crawl::http::{CrawlFailure, Live, summary_fields};
use crate::jobs::JobRef;
use crate::sessions::stage::HEADER_REJECTED;
use crate::sessions::{ListenerHeaders, ListenerLoggedOut, Sessions};

/// How often the job's task looks at the crawl thread.
pub const POLL: Duration = Duration::from_millis(50);

/// How long the crawl thread may show no sign of life before its browser
/// is killed (`browser-hung`).
///
/// A sign of life is a driver call begun or ended. This is longer than any
/// single bounded wait of the thread (a load: 30 s; a launch's blank tab:
/// [`OPEN_TIMEOUT`]).
pub const WATCHDOG: Duration = Duration::from_secs(60);

/// How many times a lost browser is started again in one crawl.
pub const MAX_RELAUNCHES: u64 = 3;

/// How long the blank tab of a new browser may take.
pub const OPEN_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a stopping crawl's thread gets to end its browser and remove
/// its profile after the kill.
pub const JOIN_WAIT: Duration = Duration::from_secs(20);

/// How long one browser-wide setting (downloads, targets) may take.
const SETTING_TIMEOUT: Duration = Duration::from_secs(10);

/// Bytes of a page URL kept in a list of the result.
const SHOWN: usize = 512;

/// A URL as the result keeps it (bn-1nc4): recorded whole, then cut to
/// [`SHOWN`] bytes.
fn clip(url: &str) -> RecordedUrl {
    RecordedUrl::record_cut(url, SHOWN)
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Starts browsers for the crawl. Production: [`Chromium`]. Lab tests give
/// a stub process with a fake `DevTools` peer.
pub trait Launcher: Send {
    /// One new browser using `proxy`.
    ///
    /// # Errors
    ///
    /// Why it could not start (nothing runs; the bool: the profile was
    /// removed).
    fn launch(&mut self, proxy: SocketAddr) -> Result<LiveBrowser, (LaunchError, bool)>;
}

/// The real browser: the one launch path with [`Purpose::Crawl`], a fresh
/// profile each time.
#[derive(Debug)]
pub struct Chromium {
    /// The browser.
    pub executable: PathBuf,
    /// How it was found.
    pub found_by: FoundBy,
    /// Where profiles go.
    pub cache: PathBuf,
    /// The CA pin.
    pub spki_pin: String,
    /// Headless (only `--headed` says no).
    pub headless: bool,
    /// The approved `browser.args`.
    pub config_args: Vec<String>,
    /// `XAUTHORITY` for a headed browser.
    pub extra_env: Vec<(String, PathBuf)>,
    /// The engine clock.
    pub clock: SharedClock,
}

impl Launcher for Chromium {
    fn launch(&mut self, proxy: SocketAddr) -> Result<LiveBrowser, (LaunchError, bool)> {
        let profile = Profile::create(&self.cache).map_err(|e| {
            (
                LaunchError::Spawn {
                    executable: self.executable.display().to_string(),
                    why: format!("cannot make the browser profile: {e}"),
                },
                true,
            )
        })?;
        LiveBrowser::launch(LaunchSpec {
            executable: self.executable.clone(),
            found_by: self.found_by,
            profile,
            proxy,
            spki_pin: self.spki_pin.clone(),
            headless: self.headless,
            config_args: self.config_args.clone(),
            start_url: None,
            purpose: Purpose::Crawl,
            extra_env: self.extra_env.clone(),
            clock: self.clock.clone(),
        })
    }
}

/// The scope test of the explorer and the frontier.
pub type ScopeFn = Arc<dyn Fn(&Url) -> bool + Send + Sync>;

/// What one browser crawl does.
pub struct BrowserPlan {
    /// The URLs to start from (in scope).
    pub seeds: Vec<Url>,
    /// The frontier's options (`[crawl]` and the flags); its `avoid` is the
    /// explorer's too.
    pub options: Options,
    /// The explorer's per-page settings (`[crawl] quiet-max`, forms).
    pub explore: ExploreConfig,
    /// `--max-actions`.
    pub max_actions: u64,
    /// `--max-time`, for the explorer's crawl deadline.
    pub max_time: Duration,
    /// The session's cookies for the seeds' origins ([`cookies_for`]).
    pub cookies: Vec<CookieParam>,
    /// The driver's deadlines.
    pub driver: DriverConfig,
    /// [`WATCHDOG`] (lab tests: shorter).
    pub watchdog: Duration,
    /// [`OPEN_TIMEOUT`].
    pub open_timeout: Duration,
    /// The browser part of the report as it starts (executable, flags).
    pub shown: BrowserCrawl,
    /// Pages the same job read in HTTP mode before this crawl (the mode
    /// guess's seed fetch, bn-2jcp), counted in the report's `pages`; 0 for
    /// a crawl that is browser mode from the start.
    pub carried_pages: u64,
}

impl std::fmt::Debug for BrowserPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserPlan")
            .field("seeds", &self.seeds)
            .field("max_actions", &self.max_actions)
            .field("cookies", &self.cookies.len())
            .finish_non_exhaustive()
    }
}

/// Where the crawl runs.
pub struct BrowserEnv {
    /// The job listener: the browser's `--proxy-server`.
    pub proxy: SocketAddr,
    /// The scope test.
    pub scope: ScopeFn,
    /// The engine clock.
    pub clock: SharedClock,
    /// The logged-out answers seen on the job listener (production:
    /// `Sessions::listener_logged_out(proxy)`).
    pub logged_out: Box<dyn Fn() -> Option<ListenerLoggedOut> + Send + Sync>,
    /// bn-3pp4: what the job listener did with the session's headers
    /// (production: `Sessions::listener_headers(proxy)`; `None` for a
    /// session without headers).
    pub headers: Box<dyn Fn() -> Option<ListenerHeaders> + Send + Sync>,
    /// bn-3a3c: the job listener's sandbox gate. Each browser passes it on
    /// its blank tab before the first page; it is closed again while no
    /// verified browser runs.
    pub gate: SandboxGate,
}

/// The session's cookies a browser crawl from `seeds` starts with.
///
/// Those the jar of `session` would send to each seed URL and to each
/// seed's origin root, each once. Never the session's headers. The only
/// place a cookie value is read for the browser.
#[must_use]
pub fn cookies_for(
    sessions: &Sessions,
    session: Option<&SessionRef>,
    seeds: &[Url],
) -> Vec<CookieParam> {
    let Some(SessionRef::Named(name)) = session else {
        return Vec::new();
    };
    jar_cookies(sessions, name, seeds)
}

fn jar_cookies(sessions: &Sessions, name: &SessionName, seeds: &[Url]) -> Vec<CookieParam> {
    let now = sessions.now();
    let mut urls: Vec<Url> = Vec::new();
    for seed in seeds {
        urls.push(seed.clone());
        let mut root = seed.clone();
        root.set_path("/");
        root.set_query(None);
        root.set_fragment(None);
        urls.push(root);
    }
    sessions
        .with(name, |s| {
            let mut out: Vec<CookieParam> = Vec::new();
            for url in &urls {
                let Ok(request) = CookieRequest::from_url(url) else {
                    continue;
                };
                for c in s.jar.matching(&request, now) {
                    let same = |p: &CookieParam| {
                        p.name == c.name
                            && p.path == c.path
                            && p.domain.trim_start_matches('.') == c.domain
                    };
                    if out.iter().any(same) || out.len() >= driver::MAX_COOKIES {
                        continue;
                    }
                    out.push(CookieParam {
                        name: c.name.clone(),
                        value: c.value.expose_secret().to_owned(),
                        domain: if c.host_only {
                            c.domain.clone()
                        } else {
                            format!(".{}", c.domain)
                        },
                        path: c.path.clone(),
                        secure: c.secure,
                        http_only: c.http_only,
                        same_site: match c.same_site {
                            teapot_core::cookie::SameSite::Strict => Some(driver::SameSite::Strict),
                            teapot_core::cookie::SameSite::Lax => Some(driver::SameSite::Lax),
                            teapot_core::cookie::SameSite::None => Some(driver::SameSite::None),
                            _ => None,
                        },
                        expires: c.expires.map(time::OffsetDateTime::unix_timestamp),
                    });
                }
            }
            out
        })
        .unwrap_or_default()
}

// ---- shared between the thread and the task --------------------------------------------

/// What the thread has found so far.
#[derive(Debug, Default)]
struct Progress {
    /// Pages an HTTP part of the same job read before ([`BrowserPlan::carried_pages`]).
    carried_pages: u64,
    browser: BrowserCrawl,
    summary: Option<Summary>,
    pages_failed: u64,
    avoided: Vec<AvoidedAction>,
    skipped: BTreeMap<&'static str, u64>,
    caps: BTreeMap<String, u64>,
    never_quiet: Vec<RecordedUrl>,
    /// bn-3v94: pages the sandbox gate cut, in all and the first listed.
    sandbox_pages: u64,
    sandbox_cut: Vec<SandboxCutPage>,
}

struct Shared {
    cancel: AtomicBool,
    /// Bumped at every sign of life of the thread.
    beat: AtomicU64,
    killer: Mutex<Option<Killer>>,
    progress: Mutex<Progress>,
    failure: Mutex<Option<CrawlFailure>>,
    /// Every browser was reaped and every profile removed (so far).
    clean: AtomicBool,
    /// The job listener's sandbox gate ([`BrowserEnv::gate`]).
    gate: SandboxGate,
    /// bn-3v94: the job's requests sent so far (`JobCounters::sent`).
    sent: Box<dyn Fn() -> u64 + Send + Sync>,
}

impl Shared {
    fn beat(&self) {
        self.beat.fetch_add(1, Ordering::Relaxed);
    }

    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }

    /// Stops the thread: no more driver calls, and the browser killed by
    /// its PID. Returns the PID killed, if one was.
    fn stop(&self) -> Option<u32> {
        self.cancel.store(true, Ordering::Release);
        locked(&self.killer)
            .as_ref()
            .filter(|k| k.kill())
            .map(Killer::pid)
    }

    fn fail(&self, failure: CrawlFailure) {
        let mut slot = locked(&self.failure);
        if slot.is_none() {
            *slot = Some(failure);
        }
    }
}

// ---- the thread -----------------------------------------------------------------------

/// The driver as the explorer uses it: each call is a sign of life, and a
/// stopped crawl makes no more calls.
struct Watched<'a> {
    driver: &'a mut Driver,
    shared: &'a Shared,
}

impl Watched<'_> {
    fn guard(&self) -> Result<(), DriverError> {
        self.shared.beat();
        if self.shared.cancelled() {
            Err(DriverError::Ended)
        } else {
            Ok(())
        }
    }

    fn done<T>(&self, result: Result<T, DriverError>) -> Result<T, DriverError> {
        self.shared.beat();
        result
    }
}

impl PageDriver for Watched<'_> {
    fn navigate(&mut self, url: &str) -> Result<Navigation, DriverError> {
        self.guard()?;
        let r = self.driver.navigate(url);
        self.done(r)
    }
    fn wait_quiet(&mut self, idle: Duration, max: Duration) -> Result<Quiet, DriverError> {
        self.guard()?;
        let r = self.driver.wait_quiet(idle, max);
        self.done(r)
    }
    fn interactive_elements(&mut self) -> Result<Elements, DriverError> {
        self.guard()?;
        let r = self.driver.interactive_elements();
        self.done(r)
    }
    fn routes(&mut self) -> Result<Routes, DriverError> {
        self.guard()?;
        let r = self.driver.routes();
        self.done(r)
    }
    fn forms_from(&mut self, start: usize) -> Result<Routes, DriverError> {
        self.guard()?;
        let r = self.driver.forms_from(start);
        self.done(r)
    }
    fn routes_from(&mut self, start: usize) -> Result<Routes, DriverError> {
        self.guard()?;
        let r = self.driver.routes_from(start);
        self.done(r)
    }
    fn click(&mut self, selector: &str) -> Result<(), DriverError> {
        self.guard()?;
        let r = self.driver.click(selector);
        self.done(r)
    }
    fn fill(&mut self, selector: &str, value: &str) -> Result<(), DriverError> {
        self.guard()?;
        let r = self.driver.fill(selector, value);
        self.done(r)
    }
    fn submit(&mut self, selector: &str) -> Result<(), DriverError> {
        self.guard()?;
        let r = self.driver.submit(selector);
        self.done(r)
    }
    fn form_request(&mut self, selector: &str) -> Result<FormRequest, DriverError> {
        self.guard()?;
        let r = self.driver.form_request(selector);
        self.done(r)
    }
    fn back(&mut self) -> Result<bool, DriverError> {
        self.guard()?;
        let r = self.driver.back();
        self.done(r)
    }
    fn take_activity(&mut self) -> Result<Activity, DriverError> {
        self.guard()?;
        let r = self.driver.take_activity();
        self.done(r)
    }
}

/// One running browser of the crawl.
struct Running {
    browser: LiveBrowser,
    driver: Driver,
}

pub(crate) fn launch_failure(error: &LaunchError, removed: bool) -> CrawlFailure {
    let mut message = error.to_string();
    if !removed {
        message.push_str("; the profile directory could not be removed");
    }
    let reason = match error {
        LaunchError::SandboxUnavailable { .. } => {
            message.push_str("; ");
            message.push_str(SANDBOX_FIX);
            "browser-sandbox-unavailable"
        }
        LaunchError::SandboxOff { report, .. } => {
            message.push_str("; ");
            message.push_str(sandbox_off_fix(report));
            "browser-sandbox-off"
        }
        LaunchError::SandboxUnwatched { .. } => {
            message.push_str("; ");
            message.push_str(crate::commands::browser::WATCHER_FIX);
            "browser-watcher-failed"
        }
        LaunchError::Spawn { .. } => "browser-start-failed",
        LaunchError::Exited { .. } => "browser-exited",
        LaunchError::Cdp(_) => "browser-devtools",
    };
    CrawlFailure {
        reason: reason.to_owned(),
        message,
    }
}

/// Ends `browser` and records whether it left nothing behind.
fn end_browser(mut browser: LiveBrowser, shared: &Shared) {
    // No verified browser runs from here until the next one passes.
    shared.gate.close_for(&CloseCause::Ended);
    let ended = browser.finish();
    let reaped = browser.killer().reaped();
    if !(ended.profile_removed && reaped) {
        shared.clean.store(false, Ordering::Release);
    }
    drop(browser);
    *locked(&shared.killer) = None;
    locked(&shared.progress).browser.pid = None;
}

fn end_running(running: Running, shared: &Shared) {
    let Running {
        browser,
        mut driver,
    } = running;
    let closed = driver.windows_closed();
    // Browser.close, then the process group killed by its PID (on_end).
    driver.end();
    drop(driver);
    {
        let mut progress = locked(&shared.progress);
        progress.browser.windows_closed = progress.browser.windows_closed.saturating_add(closed);
    }
    end_browser(browser, shared);
}

/// A browser-wide setting; a browser that refuses one is not crawled with.
fn setting(
    cdp: &mut Cdp,
    method: &str,
    params: &serde_json::Value,
    session: Option<&str>,
) -> Result<(), CdpError> {
    cdp.call(method, params, session, SETTING_TIMEOUT)
        .map(|_| ())
}

/// Steps 2 and 3 of the module docs on a launched browser: the blank tab,
/// the one sandbox gate (no page is asked for before it passed), and the
/// hostile-page settings. The tab's session ID and the sandbox report.
///
/// Shared by the crawl ([`start`]) and a browser visit (bn-32o40,
/// [`visit`]), so both pass the gate the same way. `beat` is called
/// between the steps.
///
/// # Errors
///
/// Why the browser cannot be used; a [`LaunchError::SandboxOff`] carries
/// its report. Nothing was navigated; the caller ends the browser.
pub(crate) fn ready_tab(
    browser: &mut LiveBrowser,
    gate: &SandboxGate,
    open_timeout: Duration,
    beat: &dyn Fn(),
) -> Result<(String, teapot_api::commands::browser::SandboxReport), LaunchError> {
    let Some(cdp) = browser.cdp() else {
        return Err(LaunchError::Cdp(CdpError::Closed));
    };
    let session = match cdp::open_page(cdp, open_timeout) {
        Ok(session) => session,
        Err(e) => return Err(browser.failure(e)),
    };
    beat();
    // Fail closed before the first navigation (bn-1nz3): the one gate
    // (bn-3a3c), which also lets the job listener pass target traffic.
    let report = browser.pass_sandbox_gate(gate)?;
    beat();
    let settings = browser.cdp().map_or(Err(CdpError::Closed), |cdp| {
        setting(
            cdp,
            "Browser.setDownloadBehavior",
            &json!({"behavior": "deny"}),
            None,
        )?;
        setting(
            cdp,
            "Target.setDiscoverTargets",
            &json!({"discover": true}),
            None,
        )?;
        setting(
            cdp,
            "Network.enable",
            &json!({"maxPostDataSize": 0}),
            Some(&session),
        )?;
        setting(
            cdp,
            "Network.setBypassServiceWorker",
            &json!({"bypass": true}),
            Some(&session),
        )
    });
    if let Err(e) = settings {
        return Err(browser.failure(e));
    }
    Ok((session, report))
}

/// Launches one browser and readies it (module docs, steps 1-4).
fn start(
    launcher: &mut dyn Launcher,
    proxy: SocketAddr,
    plan: &BrowserPlan,
    clock: &SharedClock,
    shared: &Shared,
) -> Result<Running, CrawlFailure> {
    shared.beat();
    let mut browser = launcher
        .launch(proxy)
        .map_err(|(e, removed)| launch_failure(&e, removed))?;
    *locked(&shared.killer) = Some(browser.killer());
    {
        let mut progress = locked(&shared.progress);
        progress.browser.pid = Some(browser.pid());
        if !browser.args().is_empty() {
            progress.browser.args = browser.args().to_vec();
        }
    }
    tracing::info!(pid = browser.pid(), "crawl browser launched");
    let fail = |mut browser: LiveBrowser, error: LaunchError, shared: &Shared| {
        let removed = browser.finish().profile_removed;
        end_browser(browser, shared);
        launch_failure(&error, removed)
    };
    let session = match ready_tab(&mut browser, &shared.gate, plan.open_timeout, &|| {
        shared.beat();
    }) {
        Ok((session, report)) => {
            locked(&shared.progress).browser.sandbox = Some(report);
            session
        }
        Err(error) => {
            if let LaunchError::SandboxOff { report, .. } = &error {
                locked(&shared.progress).browser.sandbox = Some(report.clone());
            }
            return Err(fail(browser, error, shared));
        }
    };
    let Some(cdp) = browser.take_cdp() else {
        return Err(fail(browser, LaunchError::Cdp(CdpError::Closed), shared));
    };
    let killer = browser.killer();
    let mut driver = Driver::new(cdp, session, clock.clone(), Pace::real(), plan.driver).on_end(
        Box::new(move || {
            killer.kill();
        }),
    );
    let ready = driver
        .attach()
        .and_then(|()| driver.set_cookies(&plan.cookies));
    shared.beat();
    if let Err(e) = ready {
        driver.end();
        drop(driver);
        let removed = browser.finish().profile_removed;
        end_browser(browser, shared);
        let mut message = format!("the browser could not be readied: {e}");
        if !removed {
            message.push_str("; the profile directory could not be removed");
        }
        return Err(CrawlFailure {
            reason: "browser-devtools".to_owned(),
            message,
        });
    }
    Ok(Running { browser, driver })
}

const fn skip_word(reason: SkipReason) -> &'static str {
    match reason {
        SkipReason::DestructiveLabel => "destructive-label",
        SkipReason::PostForm => "post-form",
        SkipReason::Disabled => "disabled",
        SkipReason::NotVisible => "not-visible",
        SkipReason::OutOfScope => "out-of-scope",
    }
}

/// One page into the progress. `cut`: the sandbox gate closed while the
/// page ran (bn-3v94), so its requests may have been refused.
///
/// A page counts as explored only when it loaded and the gate held for it
/// all along; otherwise it counts as failed, as a page whose browser was
/// lost does, and a gate cut is listed. Whatever it did record (states,
/// actions, avoided actions) is kept either way.
fn record(progress: &mut Progress, page: &PageReport, cut: Option<SandboxCutPage>) {
    let gate_cut = cut.is_some();
    let b = &mut progress.browser;
    let explored = !gate_cut && !page.not_loaded();
    if explored {
        b.pages_explored = b.pages_explored.saturating_add(1);
    }
    b.states = b.states.saturating_add(page.states.len() as u64);
    b.actions = b.actions.saturating_add(page.actions.len() as u64);
    b.routes_dropped = b.routes_dropped.saturating_add(page.routes_dropped);
    b.dialogs = b
        .dialogs
        .saturating_add(page.actions.iter().map(|a| a.dialogs).sum::<u64>());
    if page.failure.is_some() || !explored {
        progress.pages_failed = progress.pages_failed.saturating_add(1);
    }
    if let Some(cut) = cut {
        progress.sandbox_pages = progress.sandbox_pages.saturating_add(1);
        if progress.sandbox_cut.len() < LISTED {
            progress.sandbox_cut.push(cut);
        } else {
            b.sandbox_cut_omitted = b.sandbox_cut_omitted.saturating_add(1);
        }
    }
    let counts = &page.skipped_counts;
    b.avoided_actions_count = b
        .avoided_actions_count
        .saturating_add(counts.destructive_label);
    for (reason, n) in [
        (SkipReason::PostForm, counts.post_form),
        (SkipReason::Disabled, counts.disabled),
        (SkipReason::NotVisible, counts.not_visible),
        (SkipReason::OutOfScope, counts.out_of_scope),
    ] {
        if n > 0 {
            let count = progress.skipped.entry(skip_word(reason)).or_insert(0);
            *count = count.saturating_add(n);
        }
    }
    for skip in page
        .skipped
        .iter()
        .filter(|s| s.reason == SkipReason::DestructiveLabel)
    {
        if progress.avoided.len() >= LISTED {
            break;
        }
        progress.avoided.push(AvoidedAction {
            page: page.url.clone().cut(SHOWN),
            selector: skip.selector.clone(),
            label: skip.label.clone(),
            rule: skip.rule.clone().unwrap_or_default(),
            source: None,
        });
    }
    for cap in &page.caps {
        let name = serde_json::to_value(cap)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        let count = progress.caps.entry(name).or_insert(0);
        *count = count.saturating_add(1);
    }
    if page.never_quiet {
        b.never_quiet_count = b.never_quiet_count.saturating_add(1);
        if progress.never_quiet.len() < LISTED {
            progress.never_quiet.push(page.url.clone().cut(SHOWN));
        }
    }
}

/// The crawl thread's body (module docs). Its failure goes to `shared`.
/// A page's routes into the frontier, after the destinations it refused: a
/// refusal holds for the whole crawl.
fn queue_routes<S: Fn(&Url) -> bool>(frontier: &mut Frontier<S>, item: &Item, page: &PageReport) {
    for (url, rule) in &page.refused_routes {
        if let Ok(url) = Url::parse(url) {
            frontier.refuse(&url, rule);
        }
    }
    for route in &page.routes {
        frontier.push_rendered(item, route, "route");
    }
    if page.link_evidence_incomplete {
        frontier.set_link_evidence_incomplete();
    }
}

/// Explores the page of `item` (bn-3v94): the page, and the record of the
/// sandbox gate's cut when the gate's epoch changed while it ran (or it
/// began closed).
///
/// A close of the gate while the page ran (the census saw a renderer it
/// had not verified, or its watcher fell behind) refused whatever the page
/// sent then, even when the gate opened again before the page ended. The
/// page is not loaded again (review cr-1vush6): a navigation can have made
/// requests that acted on the target (a redirect's earlier hop), and a
/// reload would repeat them. The cut is reported instead.
fn explore_gated(
    explorer: &mut Explorer,
    run: &mut Running,
    shared: &Shared,
    item: &Item,
    scope: &dyn explore::Scope,
    budget: &mut Budget,
) -> (PageReport, Option<SandboxCutPage>) {
    let sent = (shared.sent)();
    let epoch = shared.gate.epoch();
    let page = {
        let mut watched = Watched {
            driver: &mut run.driver,
            shared,
        };
        explorer.explore(&mut watched, item.url.as_str(), scope, budget)
    };
    if SandboxGate::epoch_open(epoch) && shared.gate.epoch() == epoch {
        return (page, None);
    }
    tracing::warn!(
        url = %item.recorded_url(),
        "the browser sandbox gate closed while the page ran; it is not counted as explored"
    );
    let cut = SandboxCutPage {
        page: page.url.clone().cut(SHOWN),
        generation: epoch >> 1,
        may_have_sent: (shared.sent)() > sent,
    };
    (page, Some(cut))
}

fn crawl(
    plan: &BrowserPlan,
    launcher: &mut dyn Launcher,
    env: &ThreadEnv,
    shared: &Shared,
) -> Option<CrawlFailure> {
    let scope = Arc::clone(&env.scope);
    let in_scope = move |url: &Url| scope(url);
    let mut frontier = match Frontier::new(plan.options.clone(), in_scope) {
        Ok(f) => f,
        Err(e) => {
            return Some(CrawlFailure {
                reason: "bad-option".to_owned(),
                message: e.to_string(),
            });
        }
    };
    for seed in &plan.seeds {
        frontier.seed(seed);
    }
    let avoid = AvoidList::from_avoid(plan.options.avoid.clone());
    let mut explorer = Explorer::new(plan.explore, avoid, env.clock.clone())
        .with_boundary(Arc::clone(&env.boundary));
    let mut budget = Budget {
        actions: plan.max_actions,
        deadline: Some(env.clock.monotonic().saturating_add(plan.max_time)),
    };
    let scope = Arc::clone(&env.scope);
    let explore_scope = move |url: &Url| scope(url);
    let mut running: Option<Running> = None;
    let mut relaunches = 0_u64;
    let failure = loop {
        if shared.cancelled() {
            break None;
        }
        let Some(item) = frontier.next() else {
            break None;
        };
        if item.expect != Expect::Page || item.method != Method::Get {
            continue;
        }
        let run = match running.as_mut() {
            Some(run) => run,
            None => match start(launcher, env.proxy, plan, &env.clock, shared) {
                Ok(run) => running.insert(run),
                Err(failure) => break Some(failure),
            },
        };
        let (page, cut_record) = explore_gated(
            &mut explorer,
            run,
            shared,
            &item,
            &explore_scope,
            &mut budget,
        );
        queue_routes(&mut frontier, &item, &page);
        {
            let mut progress = locked(&shared.progress);
            record(&mut progress, &page, cut_record);
            progress.summary = Some(frontier.summary());
        }
        if page.link_evidence_incomplete {
            break Some(crate::crawl::http::link_evidence_failure(&item));
        }
        if shared.cancelled() {
            break None;
        }
        if page.browser_lost || !run.driver.is_live() {
            if let Some(lost) = running.take() {
                end_running(lost, shared);
            }
            relaunches += 1;
            locked(&shared.progress).browser.relaunches = relaunches.min(MAX_RELAUNCHES);
            if relaunches > MAX_RELAUNCHES {
                break Some(CrawlFailure {
                    reason: "browser-lost".to_owned(),
                    message: format!(
                        "the browser was lost {relaunches} times (last at {}: {}); it is started \
                         again at most {MAX_RELAUNCHES} times",
                        clip(&item.shown_url()),
                        page.failure.as_deref().unwrap_or("it stopped answering")
                    ),
                });
            }
            tracing::warn!(relaunches, "the crawl browser was lost; starting another");
            continue;
        }
        // Whatever the page started is read too; a renderer without its
        // filter closes the gate.
        match run.browser.recheck_sandbox(&shared.gate, true) {
            Ok(report) => locked(&shared.progress).browser.sandbox = Some(report),
            Err(error) => {
                if let LaunchError::SandboxOff { report, .. } = &error {
                    locked(&shared.progress).browser.sandbox = Some(report.clone());
                }
                break Some(launch_failure(&error, true));
            }
        }
        if budget.actions == 0 || budget.deadline.is_some_and(|d| env.clock.monotonic() >= d) {
            break None;
        }
    };
    if let Some(run) = running.take() {
        end_running(run, shared);
    }
    locked(&shared.progress).summary = Some(frontier.summary());
    failure
}

struct ThreadEnv {
    proxy: SocketAddr,
    scope: ScopeFn,
    clock: SharedClock,
    boundary: Arc<crate::jobs::StateBoundary>,
}

// ---- the task -------------------------------------------------------------------------

/// Stops and joins the thread when the task ends or is dropped.
struct ThreadGuard {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl ThreadGuard {
    fn finished(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }

    fn join(&mut self) {
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            tracing::error!("the crawl browser thread panicked");
            self.shared.clean.store(false, Ordering::Release);
        }
    }
}

impl Drop for ThreadGuard {
    fn drop(&mut self) {
        if self.thread.is_none() {
            return;
        }
        self.shared.stop();
        // Bounded: the killed browser closes its pipe, so the thread ends.
        let polls = JOIN_WAIT.as_millis() / POLL.as_millis();
        for _ in 0..polls {
            if self.finished() {
                break;
            }
            std::thread::sleep(POLL);
        }
        if self.finished() {
            self.join();
        } else {
            tracing::warn!("the crawl browser thread did not end in time");
        }
    }
}

fn polls(of: Duration) -> u64 {
    u64::try_from(of.as_millis() / POLL.as_millis().max(1))
        .unwrap_or(u64::MAX)
        .max(1)
}

/// The report from the thread's progress, the job's numbers and (bn-3pp4)
/// what the listener did with the session's headers.
fn fill(report: &mut CrawlReport, shared: &Shared, job: &JobRef, env: &BrowserEnv) {
    let counters = job.counters();
    let (by_reason, listed) = job.refusals();
    let progress = locked(&shared.progress);
    if let Some(summary) = &progress.summary {
        summary_fields(report, summary);
    }
    let mut browser = progress.browser.clone();
    browser.requests = counters.sent;
    browser.own_traffic = counters.own_traffic_refused;
    browser.refused = listed
        .iter()
        .take(LISTED)
        .map(|r| RefusedSeen {
            reason: r.reason.clone(),
            what: r.what.clone(),
        })
        .collect();
    browser.avoided_actions.clone_from(&progress.avoided);
    // What the listener refused on its own: a script's fetch, a submit the
    // page made (bn-2ixs).
    if let Some(boundary) = job.state_boundary() {
        for (url, rule) in boundary.hits() {
            browser.avoided_actions_count = browser.avoided_actions_count.saturating_add(1);
            if browser.avoided_actions.len() < LISTED {
                // bn-1nc4: the boundary keeps the URL recorded whole, then
                // cut; it is cut again here, as recorded text.
                browser.avoided_actions.push(AvoidedAction {
                    page: RecordedUrl::default(),
                    selector: RecordedText::default(),
                    label: RecordedText::from(url.cut(SHOWN)),
                    rule,
                    source: Some("boundary".to_owned()),
                });
            }
        }
    }
    browser.skipped_actions = progress
        .skipped
        .iter()
        .map(|(reason, count)| ReasonCount {
            reason: (*reason).to_owned(),
            count: *count,
        })
        .collect();
    browser.caps = progress
        .caps
        .iter()
        .map(|(reason, count)| ReasonCount {
            reason: reason.clone(),
            count: *count,
        })
        .collect();
    browser.never_quiet.clone_from(&progress.never_quiet);
    browser.sandbox_cut.clone_from(&progress.sandbox_cut);
    report.cut.sandbox_pages = progress.sandbox_pages;
    browser.session_headers = (env.headers)().as_ref().map(auth::headers_used);
    report.pages = browser
        .pages_explored
        .saturating_add(progress.carried_pages);
    report.failed = progress.pages_failed;
    drop(progress);
    report.blocked = counters.blocked;
    report.units = counters.units;
    report.refused_total = counters.refused;
    report.backend_refused = job.backend_refusals().listed();
    report.refused_by_reason = by_reason
        .into_iter()
        .take(LISTED)
        .map(|(reason, count)| ReasonCount { reason, count })
        .collect();
    report.browser = Some(browser);
}

/// What the task saw at one poll that ends the crawl.
fn watch(
    env: &BrowserEnv,
    job: &JobRef,
    shared: &Shared,
    report: &mut CrawlReport,
    beats: &mut (u64, u64),
    watchdog: u64,
) -> bool {
    if job.ending().is_some() {
        shared.stop();
        return true;
    }
    if let Some(seen) = (env.logged_out)() {
        let killed = shared.stop();
        let url = RecordedUrl::record(&seen.url);
        tracing::warn!(job = job.id().0, ?killed, url = %url, "the crawl's session answered logged out; the browser was ended");
        report.logged_out = Some(LoggedOutSeen {
            url: url.clone(),
            flow: None,
            status: seen.status,
            rule: seen.rule.clone(),
        });
        shared.fail(CrawlFailure {
            reason: "session-logged-out".to_owned(),
            message: format!(
                "the session answered logged out at {} (rule {}); the browser crawl has no \
                 re-login",
                url, seen.rule
            ),
        });
        return true;
    }
    // bn-3pp4: the origin rejected the session's headers.
    if let Some(rejected) = (env.headers)().and_then(|h| h.rejected) {
        let killed = shared.stop();
        let url = teapot_api::registry::url_for_record(&rejected.url);
        tracing::warn!(job = job.id().0, ?killed, url = %url, "the origin rejected the crawl's session header; the browser was ended");
        shared.fail(CrawlFailure {
            reason: HEADER_REJECTED.to_owned(),
            message: format!(
                "the origin answered {} at {} to the session's header; the crawl stopped and \
                 sent nothing more to the session's origins",
                rejected.status, url
            ),
        });
        return true;
    }
    let beat = shared.beat.load(Ordering::Relaxed);
    if beat == beats.0 {
        beats.1 += 1;
    } else {
        *beats = (beat, 0);
    }
    if beats.1 < watchdog {
        return false;
    }
    let killed = shared.stop();
    let pid = killed.map_or_else(|| "no browser".to_owned(), |p| format!("pid {p}"));
    tracing::warn!(job = job.id().0, %pid, "the crawl browser hung; it was killed");
    shared.fail(CrawlFailure {
        reason: "browser-hung".to_owned(),
        message: format!(
            "the browser showed no sign of life for {} s; it was killed ({pid})",
            plan_secs(watchdog)
        ),
    });
    true
}

/// Runs the browser crawl inside `job` (module docs) and keeps `live` up to
/// date.
///
/// As `crate::crawl::http::run_in_job`, nothing is started or ended here:
/// the caller finishes or fails the job with what this returns.
pub async fn run_in_job(
    cx: &Cx,
    env: BrowserEnv,
    job: &JobRef,
    plan: BrowserPlan,
    launcher: Box<dyn Launcher>,
    live: &Live,
) -> (CrawlReport, Option<CrawlFailure>) {
    let mut report = live.snapshot();
    let boundary = Arc::new(crate::jobs::StateBoundary::new(
        plan.options.avoid.clone(),
        plan.seeds.iter().map(|u| u.as_str().to_owned()).collect(),
        plan.options.forms == teapot_core::crawl::FormsMode::All,
    ));
    job.set_state_boundary(Arc::clone(&boundary));
    let watchdog = polls(plan.watchdog);
    let shared = Arc::new(Shared {
        cancel: AtomicBool::new(false),
        beat: AtomicU64::new(0),
        killer: Mutex::new(None),
        progress: Mutex::new(Progress {
            carried_pages: plan.carried_pages,
            browser: plan.shown.clone(),
            ..Progress::default()
        }),
        failure: Mutex::new(None),
        clean: AtomicBool::new(true),
        gate: env.gate.clone(),
        sent: {
            let job = job.clone();
            Box::new(move || job.counters().sent)
        },
    });
    // Closed until the first browser passes it.
    env.gate.close_for(&CloseCause::Ended);
    let thread_env = ThreadEnv {
        proxy: env.proxy,
        scope: Arc::clone(&env.scope),
        clock: env.clock.clone(),
        boundary,
    };
    let thread = {
        let shared = Arc::clone(&shared);
        let mut launcher = launcher;
        std::thread::Builder::new()
            .name("teapot-crawl-browser".to_owned())
            .spawn(move || {
                if let Some(failure) = crawl(&plan, launcher.as_mut(), &thread_env, &shared) {
                    shared.fail(failure);
                }
            })
    };
    let thread = match thread {
        Ok(thread) => thread,
        Err(e) => {
            return (
                report,
                Some(CrawlFailure {
                    reason: "internal".to_owned(),
                    message: format!("cannot start the crawl browser thread: {e}"),
                }),
            );
        }
    };
    let mut guard = ThreadGuard {
        shared: Arc::clone(&shared),
        thread: Some(thread),
    };
    let mut beats = (0_u64, 0_u64);
    let mut stopping: Option<u64> = None;
    let join_polls = polls(JOIN_WAIT);
    loop {
        if guard.finished() {
            break;
        }
        if stopping.is_none() {
            if watch(&env, job, &shared, &mut report, &mut beats, watchdog) {
                stopping = Some(0);
            }
        } else if let Some(n) = stopping.as_mut() {
            *n += 1;
            if *n >= join_polls {
                break;
            }
            // Kill again: a browser the thread had just launched.
            shared.stop();
        }
        fill(&mut report, &shared, job, &env);
        live.set(&report);
        sleep(cx.now(), POLL).await;
    }
    if guard.finished() {
        guard.join();
    }
    let done = guard.thread.is_none();
    drop(guard);
    fill(&mut report, &shared, job, &env);
    if let Some(browser) = report.browser.as_mut() {
        browser.cleaned_up = Some(done && shared.clean.load(Ordering::Acquire));
        browser.pid = None;
    }
    live.set(&report);
    let failure = locked(&shared.failure).clone();
    (report, failure)
}

fn plan_secs(watchdog_polls: u64) -> u64 {
    let ms = u64::try_from(POLL.as_millis()).unwrap_or(u64::MAX);
    watchdog_polls.saturating_mul(ms) / 1000
}
