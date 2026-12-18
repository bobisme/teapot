//! One browser visit in its job (bn-32o40, bn-34q2l): `teapot browser
//! visit`.
//!
//! The same browser as the crawl's (module docs of [`super`]): one launch
//! path ([`super::Launcher`], `Purpose::Crawl` flags, the sandbox switches
//! refused), a fresh profile, the job's listener as its proxy, the one
//! sandbox gate passed on the blank tab before any page
//! ([`super::ready_tab`]), downloads denied, new windows closed, service
//! workers bypassed, dialogs dismissed. What it adds:
//!
//! 1. No cookie goes into the browser: the job's listener applies the
//!    session (`ListenerUse::Apply`, `jobs::listener::SessionBound`), and
//!    every request outside the visit's origin is refused there
//!    (`JobRef::set_origin_limit`, set by the caller).
//! 2. The watch ([`super::watch`]) is started before the first navigation:
//!    `Runtime.enable` and the sentinel binding.
//! 3. The actions, in order. A failed action does not stop the next; an
//!    action that cannot start (the deadline passed, the visit was stopped,
//!    the browser was lost) and every one after it is `not-run`.
//! 4. The verifier's call (`--call`) from the visit's own isolated world.
//! 5. The sandbox read again, and the gate's epoch compared with the one at
//!    the first navigation: a gate that closed meanwhile may have refused
//!    some of the page's requests, so the visit fails
//!    (`browser-sandbox-gate-cut`) rather than read as a clean one.
//! 6. The browser ended, reaped, its profile removed.
//!
//! The thread blocks on the driver; the job's task polls it every
//! [`super::POLL`] and kills the browser by its PID when the job ends (a
//! stop, a budget) or the visit runs past its deadline and
//! [`HARD_GRACE`].
//!
//! Owner: bn-32o40.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use asupersync::Cx;
use asupersync::time::sleep;
use teapot_api::commands::browser::SandboxReport;
use teapot_api::commands::browser_visit::{VerifierCall, VisitAction, status};
use teapot_core::discover::Url;
use teapot_core::redact::RecordedUrl;

use super::driver::{Driver, DriverConfig, DriverError, Pace, PageDriver as _};
use super::watch::Watch;
use super::{JOIN_WAIT, Launcher, POLL, launch_failure, locked, ready_tab};
use crate::browser::gate::CloseCause;
use crate::browser::launch::{Killer, LaunchError, LiveBrowser};
use crate::browser::sandbox::SandboxGate;
use crate::clock::SharedClock;
use crate::crawl::http::CrawlFailure;
use crate::jobs::JobRef;

/// How long past its deadline a visit's browser may still run before the
/// job's task kills it (a driver call already waiting for its reply).
pub const HARD_GRACE: Duration = Duration::from_secs(20);

/// How long the verifier's call may take to be reported.
pub const VERIFIER_WAIT: Duration = Duration::from_secs(2);

/// Bytes of a URL kept in an action.
const SHOWN: usize = 2_048;

/// One action of the list (the first navigation included).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Load the URL in the top frame.
    Navigate(Url),
    /// Click the element the CSS selector names.
    Click(String),
    /// Let the page run for this long.
    Wait(Duration),
}

impl Action {
    const fn word(&self) -> &'static str {
        match self {
            Self::Navigate(_) => "navigate",
            Self::Click(_) => "click",
            Self::Wait(_) => "wait",
        }
    }

    fn value(&self) -> String {
        match self {
            Self::Navigate(url) => RecordedUrl::record_cut(url.as_str(), SHOWN).into_string(),
            Self::Click(selector) => selector.clone(),
            Self::Wait(d) => d.as_millis().to_string(),
        }
    }
}

/// What one visit does.
#[derive(Debug, Clone)]
pub struct VisitPlan {
    /// The actions, the first navigation first.
    pub actions: Vec<Action>,
    /// The sentinel binding's name.
    pub binding: Option<String>,
    /// The verifier's argument (`--call`).
    pub call: Option<String>,
    /// `--max-calls`.
    pub max_calls: usize,
    /// `--max-arg-bytes`.
    pub max_arg_bytes: usize,
    /// `--timeout`: the whole visit, from the first navigation.
    pub timeout: Duration,
    /// The blank tab's deadline.
    pub open_timeout: Duration,
    /// The driver's deadlines.
    pub driver: DriverConfig,
}

/// Where a visit runs.
pub struct VisitEnv {
    /// The job's listener: the browser's `--proxy-server`.
    pub proxy: SocketAddr,
    /// The listener's sandbox gate.
    pub gate: SandboxGate,
    /// The engine clock.
    pub clock: SharedClock,
}

/// What a visit did.
#[derive(Debug, Default)]
pub struct VisitOutcome {
    /// Each action.
    pub actions: Vec<VisitAction>,
    /// The watch (none when the browser never got that far).
    pub watch: Option<Watch>,
    /// The verifier's call.
    pub verifier: Option<VerifierCall>,
    /// The last sandbox report.
    pub sandbox: Option<SandboxReport>,
    /// The browser was reaped and its profile removed.
    pub cleaned_up: bool,
    /// Why the visit could not go on.
    pub failure: Option<CrawlFailure>,
}

struct Shared {
    cancel: AtomicBool,
    killer: Mutex<Option<Killer>>,
    outcome: Mutex<Option<VisitOutcome>>,
}

impl Shared {
    fn stop(&self) {
        self.cancel.store(true, Ordering::Release);
        if let Some(killer) = locked(&self.killer).as_ref() {
            killer.kill();
        }
    }

    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }
}

fn not_run(index: usize, action: &Action, why: &str) -> VisitAction {
    VisitAction {
        index: index as u64,
        action: action.word().to_owned(),
        value: action.value(),
        status: status::NOT_RUN.to_owned(),
        error: Some(why.to_owned()),
        loaded: None,
    }
}

fn failure(reason: &str, message: impl Into<String>) -> CrawlFailure {
    CrawlFailure {
        reason: reason.to_owned(),
        message: message.into(),
    }
}

/// Ends the browser, closing the gate first; true when it left nothing.
fn end_browser(mut browser: LiveBrowser, gate: &SandboxGate, shared: &Shared) -> bool {
    gate.close_for(&CloseCause::Ended);
    let ended = browser.finish();
    let reaped = browser.killer().reaped();
    drop(browser);
    *locked(&shared.killer) = None;
    ended.profile_removed && reaped
}

/// One action on the driver.
fn act(driver: &mut Driver, index: usize, action: &Action, left: Duration) -> VisitAction {
    let mut done = VisitAction {
        index: index as u64,
        action: action.word().to_owned(),
        value: action.value(),
        status: status::PERFORMED.to_owned(),
        error: None,
        loaded: None,
    };
    let result: Result<(), DriverError> = match action {
        Action::Navigate(url) => match driver.navigate(url.as_str()) {
            Ok(nav) => {
                done.loaded = Some(nav.loaded);
                nav.error.map_or(Ok(()), |error| {
                    status::FAILED.clone_into(&mut done.status);
                    done.error = Some(error);
                    Ok(())
                })
            }
            Err(e) => Err(e),
        },
        Action::Click(selector) => driver.click(selector),
        Action::Wait(d) => {
            if *d > left {
                let paused = driver.pause(left);
                status::FAILED.clone_into(&mut done.status);
                done.error = Some("the visit's deadline came first".to_owned());
                paused
            } else {
                driver.pause(*d)
            }
        }
    };
    if let Err(e) = result {
        status::FAILED.clone_into(&mut done.status);
        done.error = Some(e.to_string());
    }
    done
}

/// The thread's body (module docs).
#[allow(
    clippy::too_many_lines,
    reason = "the visit's steps in the order the module docs give them"
)]
fn visit(
    plan: &VisitPlan,
    launcher: &mut dyn Launcher,
    env: &VisitEnv,
    shared: &Shared,
) -> VisitOutcome {
    let mut out = VisitOutcome::default();
    let skip_all = |out: &mut VisitOutcome, why: &str| {
        out.actions = plan
            .actions
            .iter()
            .enumerate()
            .map(|(i, a)| not_run(i, a, why))
            .collect();
        if plan.binding.is_some() && plan.call.is_some() {
            out.verifier = Some(VerifierCall {
                status: status::NOT_RUN.to_owned(),
                error: Some(why.to_owned()),
                arrived: false,
            });
        }
    };
    let mut browser = match launcher.launch(env.proxy) {
        Ok(browser) => browser,
        Err((error, removed)) => {
            skip_all(&mut out, "the browser did not start");
            out.cleaned_up = removed;
            out.failure = Some(launch_failure(&error, removed));
            return out;
        }
    };
    *locked(&shared.killer) = Some(browser.killer());
    tracing::info!(pid = browser.pid(), "visit browser launched");
    let session = match ready_tab(&mut browser, &env.gate, plan.open_timeout, &|| ()) {
        Ok((session, report)) => {
            out.sandbox = Some(report);
            session
        }
        Err(error) => {
            if let LaunchError::SandboxOff { report, .. } = &error {
                out.sandbox = Some(report.clone());
            }
            skip_all(&mut out, "the browser could not be used");
            let clean = end_browser(browser, &env.gate, shared);
            out.cleaned_up = clean;
            out.failure = Some(launch_failure(&error, clean));
            return out;
        }
    };
    let Some(cdp) = browser.take_cdp() else {
        skip_all(&mut out, "the browser could not be used");
        out.cleaned_up = end_browser(browser, &env.gate, shared);
        out.failure = Some(launch_failure(&LaunchError::Cdp(cdp_closed()), true));
        return out;
    };
    let killer = browser.killer();
    let mut driver = Driver::new(cdp, session, env.clock.clone(), Pace::real(), plan.driver)
        .on_end(Box::new(move || {
            killer.kill();
        }));
    let ready = driver
        .attach()
        .and_then(|()| driver.watch(plan.binding.as_deref(), plan.max_calls, plan.max_arg_bytes));
    if let Err(e) = ready {
        skip_all(&mut out, "the browser could not be readied");
        out.watch = driver.take_watch();
        driver.end();
        drop(driver);
        out.cleaned_up = end_browser(browser, &env.gate, shared);
        out.failure = Some(failure(
            "browser-devtools",
            format!("the browser could not be readied: {e}"),
        ));
        return out;
    }
    let epoch = env.gate.epoch();
    driver.watch_from_now();
    let start = env.clock.monotonic();
    let deadline = start.saturating_add(plan.timeout);
    let mut stopped: Option<&'static str> = None;
    for (index, action) in plan.actions.iter().enumerate() {
        let now = env.clock.monotonic();
        if stopped.is_none() {
            stopped = if shared.cancelled() {
                Some("the visit was stopped")
            } else if now >= deadline {
                Some("the visit's deadline passed")
            } else if !driver.is_live() {
                Some("the browser was lost")
            } else {
                None
            };
        }
        if let Some(why) = stopped {
            out.actions.push(not_run(index, action, why));
            continue;
        }
        out.actions.push(act(
            &mut driver,
            index,
            action,
            deadline.saturating_sub(now),
        ));
    }
    if let (Some(_), Some(arg)) = (&plan.binding, &plan.call) {
        let left = deadline.saturating_sub(env.clock.monotonic());
        let not_run = |why: &str| VerifierCall {
            status: status::NOT_RUN.to_owned(),
            error: Some(why.to_owned()),
            arrived: false,
        };
        out.verifier = Some(match stopped {
            Some(why) => not_run(why),
            None if left.is_zero() || !driver.is_live() || shared.cancelled() => {
                not_run("the visit ended before the call")
            }
            None => match driver.call_from_verifier(arg, VERIFIER_WAIT.min(left)) {
                Ok(arrived) => VerifierCall {
                    status: status::PERFORMED.to_owned(),
                    error: None,
                    arrived,
                },
                Err(e) => VerifierCall {
                    status: status::FAILED.to_owned(),
                    error: Some(e.to_string()),
                    arrived: false,
                },
            },
        });
    }
    let lost = !driver.is_live();
    out.watch = driver.take_watch();
    // What the page started is read again; a renderer without its filter
    // fails the visit, as it ends a crawl.
    if !lost && !shared.cancelled() {
        match browser.recheck_sandbox(&env.gate, true) {
            Ok(report) => out.sandbox = Some(report),
            Err(error) => {
                if let LaunchError::SandboxOff { report, .. } = &error {
                    out.sandbox = Some(report.clone());
                }
                out.failure = Some(launch_failure(&error, true));
            }
        }
    }
    if out.failure.is_none() && env.gate.epoch() != epoch {
        out.failure = Some(failure(
            "browser-sandbox-gate-cut",
            "the browser's sandbox gate closed while the visit ran, so some of the page's \
             requests may have been refused; the visit is not a clean one",
        ));
    }
    if out.failure.is_none() {
        if let Some(why) = stopped.filter(|w| w.contains("deadline")) {
            out.failure = Some(failure(
                "visit-deadline",
                format!(
                    "{why} ({} s); the actions after it were not run",
                    plan.timeout.as_secs()
                ),
            ));
        } else if lost || stopped == Some("the browser was lost") {
            out.failure = Some(failure(
                "browser-lost",
                "the browser stopped answering or its page went away during the visit",
            ));
        }
    }
    driver.end();
    drop(driver);
    out.cleaned_up = end_browser(browser, &env.gate, shared);
    out
}

const fn cdp_closed() -> crate::browser::cdp::CdpError {
    crate::browser::cdp::CdpError::Closed
}

/// Runs one visit inside `job` and returns what it did. Nothing is started
/// or ended here: the caller finishes or fails the job.
pub async fn run_in_job(
    cx: &Cx,
    env: VisitEnv,
    job: &JobRef,
    plan: VisitPlan,
    launcher: Box<dyn Launcher>,
) -> VisitOutcome {
    let shared = Arc::new(Shared {
        cancel: AtomicBool::new(false),
        killer: Mutex::new(None),
        outcome: Mutex::new(None),
    });
    // Closed until the browser passes it.
    env.gate.close_for(&CloseCause::Ended);
    let clock = env.clock.clone();
    let hard = clock
        .monotonic()
        .saturating_add(plan.open_timeout)
        .saturating_add(plan.timeout)
        .saturating_add(HARD_GRACE);
    let thread = {
        let shared = Arc::clone(&shared);
        let mut launcher = launcher;
        std::thread::Builder::new()
            .name("teapot-browser-visit".to_owned())
            .spawn(move || {
                let outcome = visit(&plan, launcher.as_mut(), &env, &shared);
                *locked(&shared.outcome) = Some(outcome);
            })
    };
    let thread = match thread {
        Ok(thread) => thread,
        Err(e) => {
            return VisitOutcome {
                failure: Some(failure(
                    "internal",
                    format!("cannot start the visit's browser thread: {e}"),
                )),
                cleaned_up: true,
                ..VisitOutcome::default()
            };
        }
    };
    let mut killed: Option<&'static str> = None;
    let mut after_kill = 0_u128;
    while !thread.is_finished() {
        if killed.is_none() {
            if job.ending().is_some() {
                killed = Some("stopped");
            } else if clock.monotonic() >= hard {
                killed = Some("hung");
            }
            if killed.is_some() {
                shared.stop();
            }
        } else {
            after_kill += 1;
            if after_kill > JOIN_WAIT.as_millis() / POLL.as_millis() {
                break;
            }
            // A browser the thread had only just launched.
            shared.stop();
        }
        sleep(cx.now(), POLL).await;
    }
    let joined = thread.is_finished() && thread.join().is_ok();
    let mut outcome = locked(&shared.outcome).take().unwrap_or_default();
    if !joined {
        tracing::warn!("the visit's browser thread did not end in time");
        outcome.cleaned_up = false;
    }
    if killed == Some("hung") {
        outcome.failure = Some(failure(
            "browser-hung",
            "the visit ran past its deadline and the browser was killed",
        ));
    }
    outcome
}
