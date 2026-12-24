//! Window checks (plan 9.5): no work the window would not cover.
//!
//! Nothing originated is started that the pass's window would not cover,
//! and the engine stops its own originated traffic [`SELF_STOP_LEAD`]
//! before `valid_until`.
//!
//! # Needed time
//!
//! Every originated request passes its total timeout as hallpass's `needed`
//! time ([`RequestTime::needed`]: upstream connect, plus response head, plus
//! the body's idle timeout, as `[proxy]` configures them), so a request that
//! could still be running when the window closes is never sent. A command
//! that sends N requests checks once before it starts with N times that
//! ([`Window::check_many`]), then per request.
//!
//! [`Window::check`] asks `Pass::check_window(now, needed)` of the pass
//! loaded at start and of the latest valid pass the watch applied (both must
//! allow, as every gate question), so hallpass's own refusal comes back
//! verbatim: `window-too-short` with the window end and the time left,
//! `expired`, `revoked`, `not-yet-valid`. Then teapot's own rule: the work
//! must also end before the self-stop (below), since the self-stop would cut
//! it there; that refusal is `window-too-short` too and names the self-stop
//! moment, the window end and the time left. With no pass attached there is
//! no window and the check allows (`pass.required` is the gate's
//! `check_request`).
//!
//! # The self-stop
//!
//! [`Window::self_stop`] runs for the engine's life, enforced or not, when
//! the engine has a pass (without one there is no window, and the engine
//! does not start it: bn-1528). At
//! `valid_until - 2 s` (the earliest `valid_until` of the start and the
//! current pass, [`Gate::window_end`]) it issues the stop path's one-shot
//! `window-ending` stop ([`StopController::stop`]): every ticket of
//! originated work in flight is cancelled and its flow ends `interrupted`.
//! Under playpen it also asks the engine to shut down, as bn-wzw's
//! `enforce::shutdown` did, because playpen's SIGTERM comes 38 ms after
//! `valid_until`. It re-reads [`Gate::window_end`] at least every
//! [`RESCHEDULE_PERIOD`] (the watch's own re-read period), so an edit that
//! moves `valid_until` earlier moves the self-stop earlier; a later
//! `valid_until` is a widening and is ignored until restart.
//!
//! From the self-stop moment on, [`ending`] refuses: the stop path's
//! admission and `teapot resume` (`crate::stop`) and every [`Window::check`].
//! That is a pure function of the clock and the window end, so it holds
//! exactly from `valid_until - 2 s` even if the task wakes late, and it
//! cannot be lifted (`valid_until` never moves later in a running engine).
//! At `valid_until` the gate latches the end of the window itself
//! (`expired`, not resumable; bn-1ih and bn-2iq's timers at `valid_until`
//! cut tickets and leases there): this module adds no second timer at
//! `valid_until`.
//!
//! # The API for senders (bn-2gv, bn-1he, bn-g4f)
//!
//! ```text
//! let ticket = ctx.window.admit(Work::new(WorkKind::Replay, label), ctx.window.per_request().needed())?;
//! // ... resolve, scope, pass gate, allocator, then send under `ticket` ...
//! ```
//!
//! [`Window::admit`] is the stop path's admission followed by
//! [`Window::check`]; a refusal is [`Refused`] (exit 4).
//!
//! Owner: bn-33l.

use std::future::poll_fn;
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use crate::text::stamp;
use asupersync::Cx;
use asupersync::signal::ShutdownReceiver;
use asupersync::time::sleep;
use hallpass::time::{Duration as PassDuration, OffsetDateTime};
use serde::Serialize;
use teapot_api::registry::{CommandLine, ErrorClass, Failure};
use teapot_store::config::proxy::ProxySettings;

use super::decide::{Gate, State};
use super::refusal::{Refusal, RefusalCode};
use crate::clock::SharedClock;
pub use crate::enforce::shutdown::SELF_STOP_LEAD;
use crate::enforce::shutdown::self_stop_message;
use crate::engine::EngineShutdown;
use crate::stop::{Interruption, StopController, StopReason, StopRefused, Ticket, Work};

/// The longest the self-stop sleeps before it reads the window end again:
/// the watch's re-read period, so an earlier `valid_until` is seen within
/// one period of the watch applying it.
pub const RESCHEDULE_PERIOD: Duration = super::watch::RECHECK_PERIOD;

/// The time one originated request may take: its total timeout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestTime {
    /// Upstream connect: lookup, attempts and TLS.
    pub connect: Duration,
    /// From the request written to the final response head.
    pub head: Duration,
    /// The body's idle timeout.
    pub body_idle: Duration,
}

impl RequestTime {
    /// The timeouts `[proxy]` configures (`upstream-connect-timeout-secs`,
    /// `upstream-response-timeout-secs`, `upstream-idle-timeout-secs`).
    #[must_use]
    pub const fn from_proxy(proxy: &ProxySettings) -> Self {
        Self {
            connect: proxy.upstream_connect_timeout,
            head: proxy.upstream_response_timeout,
            body_idle: proxy.upstream_idle_timeout,
        }
    }

    /// The `needed` time of one request: the sum.
    #[must_use]
    pub const fn needed(&self) -> Duration {
        self.connect
            .saturating_add(self.head)
            .saturating_add(self.body_idle)
    }

    /// The `needed` time of `n` requests one after another.
    #[must_use]
    pub const fn times(&self, n: u32) -> Duration {
        self.needed().saturating_mul(n)
    }
}

impl Default for RequestTime {
    fn default() -> Self {
        Self::from_proxy(&ProxySettings::default())
    }
}

/// The window does not cover the work (exit 4, `reason` the refusal code:
/// `window-too-short`, `expired`, `revoked`, `not-yet-valid`, or a latched
/// stop's code).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}", refusal.line())]
pub struct WindowRefused {
    /// The refusal, with the window end and the time left.
    pub refusal: Box<Refusal>,
}

impl Failure for WindowRefused {
    fn class(&self) -> ErrorClass {
        ErrorClass::Refused
    }

    fn reason(&self) -> &'static str {
        self.refusal.code.as_str()
    }

    fn fix(&self) -> Option<CommandLine> {
        self.refusal.fix.clone()
    }
}

/// [`Window::admit`] refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// The stop path refused admission (a latched pass stop, or the
    /// self-stop holds).
    #[error(transparent)]
    Stopped(#[from] StopRefused),
    /// The window does not cover the work.
    #[error(transparent)]
    Window(#[from] WindowRefused),
}

impl Failure for Refused {
    fn class(&self) -> ErrorClass {
        ErrorClass::Refused
    }

    fn reason(&self) -> &'static str {
        match self {
            Self::Stopped(e) => e.reason(),
            Self::Window(e) => e.reason(),
        }
    }

    fn fix(&self) -> Option<CommandLine> {
        match self {
            Self::Stopped(e) => e.fix(),
            Self::Window(e) => e.fix(),
        }
    }
}

/// The window as `pass show` and `proxy status` show it
/// (`super::status::GateStatus::window`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WindowStatus {
    /// The window end in force: the earliest `valid_until` of the start and
    /// the current pass.
    pub valid_until: String,
    /// When the engine stops its originated traffic: [`SELF_STOP_LEAD`]
    /// before `valid_until`.
    pub self_stop_at: String,
    /// Whole seconds until then; 0 once it has passed.
    pub self_stop_in_secs: u64,
    /// True from the self-stop on: no originated work is admitted.
    pub ending: bool,
}

impl WindowStatus {
    /// The status for a window ending at `until`, at `now`.
    #[must_use]
    pub fn at(until: OffsetDateTime, now: OffsetDateTime) -> Self {
        let stop_at = self_stop_moment(until);
        let left = stop_at - now;
        Self {
            valid_until: stamp(until),
            self_stop_at: stamp(stop_at),
            self_stop_in_secs: u64::try_from(left.whole_seconds()).unwrap_or(0),
            ending: !left.is_positive(),
        }
    }
}

/// [`SELF_STOP_LEAD`] as the pass's duration type.
fn lead() -> PassDuration {
    PassDuration::try_from(SELF_STOP_LEAD).unwrap_or(PassDuration::ZERO)
}

/// `until` less [`SELF_STOP_LEAD`].
fn self_stop_moment(until: OffsetDateTime) -> OffsetDateTime {
    until.checked_sub(lead()).unwrap_or(until)
}

fn pass_duration(d: Duration) -> PassDuration {
    PassDuration::try_from(d).unwrap_or(PassDuration::MAX)
}

/// A span for messages: `30 s`, `1.5 s`, `0 s`.
fn span(d: PassDuration) -> String {
    if !d.is_positive() {
        return "0 s".to_owned();
    }
    let ms = d.whole_milliseconds();
    if ms % 1000 == 0 {
        format!("{} s", ms / 1000)
    } else {
        let fraction = format!("{:03}", ms % 1000);
        format!("{}.{} s", ms / 1000, fraction.trim_end_matches('0'))
    }
}

const fn too_short() -> RefusalCode {
    RefusalCode::Pass(hallpass::RefusalCode::WindowTooShort)
}

/// The refusal once the self-stop moment has passed.
fn ending_refusal(now: OffsetDateTime, until: OffsetDateTime) -> Refusal {
    Refusal::new(
        too_short(),
        format!(
            "teapot stopped originated traffic at {}, {} s before the approval window ends (valid until {}, {} left); nothing more is sent under this engine's pass",
            stamp(self_stop_moment(until)),
            SELF_STOP_LEAD.as_secs(),
            stamp(until),
            span(until - now),
        ),
    )
}

/// The self-stop holds at `now` (module docs): the stop path's admission
/// and `teapot resume` are refused with reason `window-ending`, which cannot
/// be lifted. `None` with no pass, or before `valid_until - 2 s`.
#[must_use]
pub fn ending(gate: &Gate, now: OffsetDateTime) -> Option<StopRefused> {
    let until = gate.window_end()?;
    (now >= self_stop_moment(until)).then(|| StopRefused {
        reason: StopReason::WindowEnding,
        refusal: Box::new(ending_refusal(now, until)),
        resumable: false,
    })
}

/// The window checks and the self-stop (module docs). Clone it freely;
/// clones share the gate and the stop path.
#[derive(Debug, Clone)]
pub struct Window {
    gate: Gate,
    stop: StopController,
    clock: SharedClock,
    per_request: RequestTime,
}

impl Window {
    /// The window of `gate`'s pass, stopping through `stop`, with
    /// `per_request` as one request's time.
    #[must_use]
    pub const fn new(
        gate: Gate,
        stop: StopController,
        clock: SharedClock,
        per_request: RequestTime,
    ) -> Self {
        Self {
            gate,
            stop,
            clock,
            per_request,
        }
    }

    /// One request's time, as configured.
    #[must_use]
    pub const fn per_request(&self) -> RequestTime {
        self.per_request
    }

    /// When the self-stop is due: `None` with no pass.
    #[must_use]
    pub fn self_stop_at(&self) -> Option<OffsetDateTime> {
        self.gate.window_end().map(self_stop_moment)
    }

    /// Checks that the window covers work that may take up to `needed`
    /// from now (module docs). Refusals are counted with the gate's.
    ///
    /// # Errors
    ///
    /// [`WindowRefused`].
    pub fn check(&self, needed: Duration) -> Result<(), WindowRefused> {
        self.window_check(needed).map_err(|refusal| WindowRefused {
            refusal: Box::new(self.gate.refuse(refusal)),
        })
    }

    /// [`Window::check`] for `n` requests of `per_request` each, before a
    /// multi-request command starts; each request is then checked alone.
    ///
    /// # Errors
    ///
    /// [`WindowRefused`].
    pub fn check_many(&self, per_request: Duration, n: u32) -> Result<(), WindowRefused> {
        self.check(per_request.saturating_mul(n))
    }

    /// The stop path's generation now ([`StopController::generation`]): a
    /// multi-request command reads it before its first request and ends
    /// when it moves ([`Window::stopped_since`], bn-3e5).
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.stop.generation()
    }

    /// The engine-wide stop that came after `generation`, as it reaches
    /// work that has written nothing yet; `None` when there was none. An
    /// operator stop latches nothing, so a `--times N` command checks this
    /// between its requests: it is one piece of work, and a stop ends it
    /// (bn-3e5).
    #[must_use]
    pub fn stopped_since(&self, generation: u64) -> Option<Interruption> {
        if self.stop.generation() == generation {
            return None;
        }
        let last = self
            .stop
            .status()
            .history
            .into_iter()
            .rev()
            .find(|r| r.generation > generation);
        let (reason, message, at) = last.map_or_else(
            || (StopReason::Operator, String::new(), String::new()),
            |r| (r.reason, r.message, r.at),
        );
        Some(Interruption {
            reason,
            message,
            at,
            sent_before_stop: 0,
            sent_before_stop_known: true,
        })
    }

    /// The stop path's admission ([`StopController::admit`]), then
    /// [`Window::check`] with `needed`.
    ///
    /// # Errors
    ///
    /// [`Refused`]; nothing stays registered.
    pub fn admit(&self, work: Work, needed: Duration) -> Result<Ticket, Refused> {
        let ticket = self.stop.admit(work)?;
        self.check(needed)?;
        Ok(ticket)
    }

    fn window_check(&self, needed: Duration) -> Result<(), Refusal> {
        let now = self.clock.now_utc();
        let wanted = pass_duration(needed);
        let until = {
            let mut state = self.gate.lock();
            match &mut *state {
                State::Unbound => return Ok(()),
                State::Failed { refusal, .. } => return Err(refusal.clone()),
                State::Bound(bound) => {
                    bound.observe_window(now);
                    if let Some(stop) = &bound.stop {
                        return Err(stop.refusal.clone());
                    }
                    for pass in [&bound.start.pass, &bound.current.pass] {
                        pass.check_window(now, wanted)
                            .map_err(|r| Refusal::from_hallpass(&r, None, None))?;
                    }
                    bound
                        .start
                        .pass
                        .approval
                        .valid_until
                        .min(bound.current.pass.approval.valid_until)
                }
            }
        };
        let left = self_stop_moment(until) - now;
        if !left.is_positive() {
            return Err(ending_refusal(now, until));
        }
        if left <= wanted {
            return Err(Refusal::new(
                too_short(),
                format!(
                    "the work may take up to {}, but teapot stops originated traffic at {}, {} s before the approval window ends (valid until {}), and only {} remain until then; do less, or ask the owner for a new written approval",
                    span(wanted),
                    stamp(self_stop_moment(until)),
                    SELF_STOP_LEAD.as_secs(),
                    stamp(until),
                    span(left),
                ),
            ));
        }
        Ok(())
    }

    /// Issues the `window-ending` stop now (module docs), unless a pass
    /// stop is latched already (it cancelled everything when it latched).
    /// Runs `then` once everything is cancelled, before anything is logged.
    fn fire(&self, until: OffsetDateTime, then: impl FnOnce()) {
        if self.stop.latched().is_some() {
            return then();
        }
        self.stop.stop_then(
            StopReason::WindowEnding,
            format!(
                "the pass's window ends at {}; teapot stops originated traffic {} s early",
                stamp(until),
                SELF_STOP_LEAD.as_secs()
            ),
            then,
        );
    }

    /// The self-stop (module docs): runs until it fires or `stop`
    /// completes, and returns at once with no pass. When it fires it issues
    /// the `window-ending` stop, then calls `then` with the window end and
    /// returns what `then` returns: the engine passes
    /// [`shut_down_before_playpen`] under playpen (its result is
    /// `engine::Stopped::self_stop`, exit 4) and nothing otherwise.
    pub async fn self_stop<F>(&self, cx: &Cx, then: F, mut stop: ShutdownReceiver) -> Option<String>
    where
        F: FnOnce(OffsetDateTime) -> Option<String>,
    {
        let mut stopped = pin!(async move { stop.wait().await });
        loop {
            let until = self.gate.window_end()?;
            let left = self_stop_moment(until) - self.clock.now_utc();
            if !left.is_positive() {
                let mut why = None;
                self.fire(until, || why = then(until));
                return why;
            }
            let wait = Duration::try_from(left)
                .unwrap_or(Duration::ZERO)
                .min(RESCHEDULE_PERIOD);
            let mut tick = pin!(sleep(cx.now(), wait));
            let done = poll_fn(|task| {
                if stopped.as_mut().poll(task).is_ready() {
                    return Poll::Ready(true);
                }
                tick.as_mut().poll(task).map(|()| false)
            })
            .await;
            if done || cx.is_cancel_requested() {
                return None;
            }
        }
    }
}

/// Under playpen (bn-wzw): asks `shutdown` and returns why
/// ([`self_stop_message`]), unless a shutdown was asked already.
#[must_use]
pub fn shut_down_before_playpen(
    shutdown: &EngineShutdown,
    until: OffsetDateTime,
) -> Option<String> {
    if shutdown.is_requested() {
        return None;
    }
    let message = self_stop_message(until);
    shutdown.request();
    let why = message.clone();
    crate::end_watch::say(move || {
        tracing::warn!("{why}");
        eprintln!("teapot: {why}");
    });
    Some(message)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, mpsc};

    use super::*;
    use crate::gate::GateSettings;
    use crate::gate::load::{PassLocation, PassSource};
    use crate::stop::WorkKind;
    use time::macros::datetime;

    /// Seconds after the start of 2030.
    #[derive(Debug)]
    struct Seconds(AtomicU64);

    impl crate::clock::Clock for Seconds {
        fn now_utc(&self) -> OffsetDateTime {
            datetime!(2030-01-01 00:00 UTC) + self.monotonic()
        }

        fn monotonic(&self) -> Duration {
            Duration::from_secs(self.0.load(Ordering::SeqCst))
        }
    }

    /// bn-1bpsq: under playpen the end of the pass's window cuts and asks for
    /// the engine's end while the log does not answer, also when it finds the
    /// pass ended already, which the gate logs.
    #[test]
    fn the_windows_end_asks_for_the_shutdown_though_the_log_is_stuck() {
        for at in [59, 61] {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("a.pass.toml");
            let text = "format = 1\nid = \"w\"\nname = \"w\"\n\n[approval]\n\
                 owner = \"Owner\"\nreference = \"r\"\noperator = \"o\"\n\
                 valid_from = \"2030-01-01T00:00:00Z\"\nvalid_until = \"2030-01-01T00:01:00Z\"\n\
                 revoked = false\n\n[[destination]]\nlabel = \"d\"\naddress = \"192.0.2.20\"\n\
                 protocol = \"tcp\"\nports = [81]\n";
            std::fs::write(&path, text).expect("pass");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("mode");
            let seconds = Arc::new(Seconds(AtomicU64::new(1)));
            let clock: SharedClock = seconds.clone();
            let location = PassLocation {
                path,
                source: PassSource::Flag,
            };
            let gate =
                crate::gate::load::open(Some(&location), GateSettings::default(), clock.clone());
            let stop = StopController::new(gate.clone(), clock.clone());
            let ticket = stop
                .admit(Work::new(WorkKind::Send, "in flight"))
                .expect("admitted");
            let window = Window::new(gate.clone(), stop, clock, RequestTime::default());
            seconds.0.store(at, Ordering::SeqCst);

            // A log that answers nobody until the test is over.
            let (release, held) = mpsc::channel::<()>();
            let held = std::sync::Mutex::new(held);
            let stuck = tracing_subscriber::fmt()
                .with_writer(move || {
                    let _ = held.lock().map(|held| held.recv());
                    std::io::sink()
                })
                .finish();
            let shutdown = EngineShutdown::new();
            let asked = shutdown.clone();
            let run = std::thread::spawn(move || {
                tracing::subscriber::with_default(stuck, || {
                    asupersync::runtime::RuntimeBuilder::current_thread()
                        .build()
                        .expect("runtime")
                        .block_on(async move {
                            let cx = Cx::current().expect("context");
                            let never = asupersync::signal::ShutdownController::new();
                            let then = |until| shut_down_before_playpen(&asked, until);
                            window.self_stop(&cx, then, never.subscribe()).await
                        })
                })
            });
            let clock = crate::clock::SystemClock::shared();
            let began = clock.monotonic();
            while !shutdown.is_requested() {
                let waited = clock.monotonic().saturating_sub(began);
                assert!(
                    waited < Duration::from_secs(20),
                    "{at}: no end was asked for"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(gate.window_end().is_some(), "the gate answers");
            if at == 59 {
                let cut = ticket.interruption().expect("cut");
                assert_eq!(cut.reason, StopReason::WindowEnding);
            }
            drop(release);
            assert!(run.join().expect("self-stop").is_some());
        }
    }

    #[test]
    fn needed_is_the_total_timeout() {
        let t = RequestTime {
            connect: Duration::from_secs(10),
            head: Duration::from_secs(30),
            body_idle: Duration::from_secs(60),
        };
        assert_eq!(t.needed(), Duration::from_secs(100));
        assert_eq!(t.times(3), Duration::from_secs(300));
        let p = ProxySettings::default();
        assert_eq!(
            RequestTime::default().needed(),
            p.upstream_connect_timeout + p.upstream_response_timeout + p.upstream_idle_timeout
        );
    }

    #[test]
    fn the_status_counts_down_to_the_self_stop() {
        let until = datetime!(2030-01-01 00:01:00 UTC);
        let s = WindowStatus::at(until, datetime!(2030-01-01 00:00:00 UTC));
        assert_eq!(s.valid_until, "2030-01-01T00:01:00Z");
        assert_eq!(s.self_stop_at, "2030-01-01T00:00:58Z");
        assert_eq!(s.self_stop_in_secs, 58);
        assert!(!s.ending);
        let s = WindowStatus::at(until, datetime!(2030-01-01 00:00:59 UTC));
        assert_eq!(s.self_stop_in_secs, 0);
        assert!(s.ending);
    }

    #[test]
    fn spans_read_plainly() {
        assert_eq!(span(PassDuration::seconds(30)), "30 s");
        assert_eq!(span(PassDuration::milliseconds(1500)), "1.5 s");
        assert_eq!(span(PassDuration::milliseconds(-5)), "0 s");
    }
}
