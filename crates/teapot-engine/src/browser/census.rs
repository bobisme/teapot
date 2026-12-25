//! The renderers a browser runs, watched for its whole life (bn-3a3c,
//! review cr-11s8az th-ipnd1r).
//!
//! # Close first
//!
//! A reading that shows a renderer without seccomp mode 2 (or one whose
//! mode cannot be read) closes the browser's [`SandboxGate`] in the reader,
//! before anything else happens. Only then does the settling start
//! ([`sandbox::settle`], up to [`sandbox::SETTLE`], for a renderer just
//! forked that has not installed its filter yet): it runs with the gate
//! closed. When every renderer is then verified the gate opens again in a
//! new generation, so no connection from before the close comes back;
//! otherwise it stays closed and the browser's owner ends the browser.
//!
//! # Who reads
//!
//! - The [`Sentinel`]: a thread per gated browser, started when the
//!   browser passes the gate and stopped when it ends. Every [`WATCH_POLL`]
//!   it reads every process under the browser in full, while the page
//!   operations (a navigation, a crawl page, the person browsing) run.
//! - Every gated byte ([`SandboxGate::renderers_hold`]): before a byte goes
//!   upstream and before a byte goes back to the browser, the gate asks the
//!   [`RendererCensus`]. It lists the browser's descendants again unless no
//!   process was created on the machine since its last full reading (the
//!   last PID `/proc/loadavg` shows is unchanged), and every PID must be
//!   one it verified: seccomp mode 2, or not a renderer (a zygote, the GPU
//!   process) and still not one (a zygote's child renames itself without a
//!   new PID, so those are read again every time). A PID it has not
//!   verified is read there; one without its filter closes the gate before
//!   the byte moves. Measured as for [`WATCH_POLL`]: 0.19 ms a check that
//!   lists again, 0.06 ms on average back to back on a busy machine (where
//!   other programs start processes all the time, so some checks list
//!   again); a small HTTP/1 exchange asks two to four times (one per write:
//!   request head and body, response head and body).
//! - The owner's check after each page operation
//!   ([`Sentinel::recheck`]), a second line.
//!
//! # The watcher is a precondition (th-c9r3rj)
//!
//! The gate opens only once the watcher's thread runs and its first full
//! reading held ([`Sentinel::start`]); a thread that cannot start fails
//! the launch and the browser is ended. For the rest of the browser's
//! life every full reading that holds is a heartbeat, and a cheap check
//! (every gated byte) does not hold once the last one is older than four
//! polls ([`HEARTBEAT_STALE`], 100 ms): a watcher that hangs or is starved
//! closes the gate before the next byte. A watcher whose thread ends any
//! other way than by [`Sentinel::stop`] (a panic) closes the gate in a
//! drop guard and makes the failure sticky, as a renderer without its
//! filter does.
//!
//! # What is left
//!
//! Content Chromium already holds (buffered, or in its cache) can be
//! committed to a renderer started after the last reading without a byte
//! crossing the proxy; the watcher sees that renderer at its next poll,
//! so the window is at most [`WATCH_POLL`] (plus one reading). The same
//! bound covers a process whose PID the kernel had handed out, but not yet
//! linked to its parent, when a full listing ran: the cheap check that
//! follows does not list again until another PID is handed out, and the
//! watcher's next full listing sees it.
//!
//! Owner: bn-3a3c.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use teapot_api::commands::browser::SandboxReport;

use super::gate::{Census, CloseCause, SandboxGate};
use super::sandbox::{self, RendererReader};
use crate::clock::SharedClock;

/// How often the [`Sentinel`] reads every process under its browser.
///
/// Measured on the development machine (Playwright's Chromium, build 1217,
/// headless on `about:blank`: 9 processes under the browser, which runs 42
/// threads): a full reading takes about 0.19 ms, so 40 readings a second
/// cost about 0.8 % of one core.
pub const WATCH_POLL: Duration = Duration::from_millis(25);

/// How old the last full reading may be before a gated byte is refused:
/// four [`WATCH_POLL`]s (100 ms). A watcher that died, hangs or is starved
/// of CPU for longer closes the gate at the next byte.
pub const HEARTBEAT_STALE: Duration = Duration::from_millis(100);

/// How long [`Sentinel::start`] waits for the watcher's first reading,
/// beyond the settling that reading may take.
pub const FIRST_READING_WAIT: Duration = Duration::from_secs(2);

/// What one process under the browser is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Gone between the listing and the reading.
    Gone,
    /// Under seccomp mode 2: it cannot leave it.
    Filtered,
    /// Without a filter, and not a renderer (it may become one: a zygote's
    /// child renames itself).
    Other,
    /// A renderer without its filter, or a process that could not be read.
    Unverified(Unread),
}

/// Why a process is [`Kind::Unverified`], for the close's log (bn-gwd3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unread {
    /// Its `status` could not be read.
    Status,
    /// Its `status` has no `Seccomp:` line.
    NoSeccomp,
    /// Its `cmdline` could not be read (seccomp mode then).
    Cmdline(u8),
    /// A renderer in this seccomp mode (not 2).
    Renderer(u8),
}

/// What a census reading that does not hold names: the process and why.
fn unverified(pid: u32, why: Unread) -> CloseCause {
    CloseCause::Census(match why {
        Unread::Status => format!("pid {pid}: its status could not be read"),
        Unread::NoSeccomp => format!("pid {pid}: its status shows no seccomp mode"),
        Unread::Cmdline(mode) => {
            format!("pid {pid}: its command line could not be read; seccomp mode {mode}")
        }
        Unread::Renderer(mode) => {
            format!("pid {pid}: a renderer in seccomp mode {mode}, not 2 (no filter yet)")
        }
    })
}

/// What the census verified at its last full reading.
#[derive(Debug, Default)]
struct Known {
    /// The machine's last PID then (`/proc/loadavg`).
    last_pid: Option<u64>,
    /// Processes under seccomp mode 2.
    filtered: BTreeSet<u32>,
    /// Processes without a filter that were not renderers.
    others: BTreeSet<u32>,
}

/// The renderers under one browser, as a [`Census`] for its gate (module
/// docs).
#[derive(Debug)]
pub struct RendererCensus {
    reader: RendererReader,
    root: u32,
    known: Mutex<Known>,
    /// A reading did not hold, so the gate was closed; cleared when a
    /// settling verifies every renderer again.
    tripped: AtomicBool,
    /// The watcher's heartbeat, once a [`Sentinel`] armed it.
    heartbeat: Mutex<Option<Heartbeat>>,
}

/// When the census last read every process in full and held, and how old
/// that may be before a cheap check no longer holds (module docs, "The
/// watcher is a precondition").
struct Heartbeat {
    clock: SharedClock,
    stale_after: Duration,
    last: Option<Duration>,
}

impl std::fmt::Debug for Heartbeat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Heartbeat")
            .field("stale_after", &self.stale_after)
            .field("last", &self.last)
            .finish_non_exhaustive()
    }
}

impl RendererCensus {
    /// The census of the browser whose PID is `root`, read through
    /// `reader`. It has verified nothing yet.
    #[must_use]
    pub fn new(reader: RendererReader, root: u32) -> Self {
        Self {
            reader,
            root,
            known: Mutex::default(),
            tripped: AtomicBool::new(false),
            heartbeat: Mutex::new(None),
        }
    }

    /// From now on a cheap check holds only while a full reading held in
    /// the last `stale_after` ([`HEARTBEAT_STALE`] in the product); none
    /// has yet.
    fn arm(&self, clock: SharedClock, stale_after: Duration) {
        *self.lock_heartbeat() = Some(Heartbeat {
            clock,
            stale_after,
            last: None,
        });
    }

    fn lock_heartbeat(&self) -> MutexGuard<'_, Option<Heartbeat>> {
        self.heartbeat
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the heartbeat is fresh (always while not armed).
    ///
    /// # Errors
    ///
    /// [`CloseCause::HeartbeatStale`] with the last full reading's age.
    fn fresh(&self) -> Result<(), CloseCause> {
        let Some((gap, limit)) = self.lock_heartbeat().as_ref().map(|beat| {
            let gap = beat
                .last
                .map(|last| beat.clock.monotonic().saturating_sub(last));
            (gap, beat.stale_after)
        }) else {
            return Ok(());
        };
        if gap.is_some_and(|gap| gap <= limit) {
            Ok(())
        } else {
            Err(CloseCause::HeartbeatStale { gap, limit })
        }
    }

    fn beat(&self) {
        if let Some(beat) = self.lock_heartbeat().as_mut() {
            beat.last = Some(beat.clock.monotonic());
        }
    }

    /// Whether a reading did not hold since the last settling verified the
    /// browser.
    #[must_use]
    pub fn tripped(&self) -> bool {
        self.tripped.load(Ordering::SeqCst)
    }

    /// The PIDs it verified at its last full reading (seccomp mode 2).
    #[must_use]
    pub fn verified(&self) -> Vec<u32> {
        self.lock().filtered.iter().copied().collect()
    }

    fn lock(&self) -> MutexGuard<'_, Known> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn reading_holds(&self, full: bool) -> Result<(), CloseCause> {
        let Some(procfs) = self.reader.procfs_root() else {
            // A reader without a procfs (tests): its renderers, read now.
            return self
                .reader
                .read(self.root)
                .iter()
                .find(|r| r.seccomp != 2)
                .map_or(Ok(()), |r| {
                    Err(unverified(r.pid, Unread::Renderer(r.seccomp)))
                });
        };
        let mut known = self.lock();
        if !full
            && let Some(last) = last_pid(procfs)
            && known.last_pid == Some(last)
        {
            // No process was created since the full reading: only a
            // process that was no renderer can have become one.
            let others: Vec<u32> = known.others.iter().copied().collect();
            for pid in others {
                match kind(procfs, pid) {
                    Kind::Gone => {
                        known.others.remove(&pid);
                    }
                    Kind::Other => {}
                    Kind::Filtered => {
                        known.others.remove(&pid);
                        known.filtered.insert(pid);
                    }
                    Kind::Unverified(why) => {
                        known.last_pid = None;
                        return Err(unverified(pid, why));
                    }
                }
            }
            return Ok(());
        }
        // Read before the listing: a process created after it changes it.
        let last = last_pid(procfs);
        let mut fresh = Known {
            last_pid: last,
            ..Known::default()
        };
        let mut holds = Ok(());
        for (pid, kind) in classify_tree(procfs, self.root) {
            match kind {
                Kind::Gone => {}
                Kind::Filtered => {
                    fresh.filtered.insert(pid);
                }
                Kind::Other => {
                    fresh.others.insert(pid);
                }
                Kind::Unverified(why) => {
                    if holds.is_ok() {
                        holds = Err(unverified(pid, why));
                    }
                }
            }
        }
        if holds.is_err() {
            fresh.last_pid = None;
        }
        *known = fresh;
        holds
    }
}

impl Census for RendererCensus {
    fn holds(&self, full: bool) -> bool {
        self.verdict(full).is_ok()
    }

    fn verdict(&self, full: bool) -> Result<(), CloseCause> {
        // A cheap check trusts the last full reading only while the
        // watcher keeps reading: a dead or starved watcher fails it.
        let checked =
            if full { Ok(()) } else { self.fresh() }.and_then(|()| self.reading_holds(full));
        match checked {
            Ok(()) if full => self.beat(),
            Ok(()) => {}
            Err(_) => self.tripped.store(true, Ordering::SeqCst),
        }
        checked
    }
}

/// The last PID the machine handed out, from `<procfs>/loadavg`.
fn last_pid(procfs: &Path) -> Option<u64> {
    fs::read_to_string(procfs.join("loadavg"))
        .ok()?
        .split_whitespace()
        .last()?
        .parse()
        .ok()
}

/// Every process under `root` and what it is: through `task/*/children`
/// where the procfs has them (one small read per thread), else through
/// every process's parent link (a fake procfs).
///
/// Nothing below a process under seccomp mode 2 is listed: a filter is
/// inherited by every child and kept across `execve`, so its descendants
/// are filtered too. That skips the renderers' and utilities' threads.
fn classify_tree(procfs: &Path, root: u32) -> Vec<(u32, Kind)> {
    let root_dir = procfs.join(root.to_string());
    if !root_dir.exists() {
        return Vec::new();
    }
    if !root_dir.join("task").exists() {
        return sandbox::descendants_in(procfs, root)
            .into_iter()
            .map(|pid| (pid, kind(procfs, pid)))
            .collect();
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut stack = vec![root];
    while let Some(pid) = stack.pop() {
        let Ok(tasks) = fs::read_dir(procfs.join(pid.to_string()).join("task")) else {
            continue;
        };
        for task in tasks.flatten() {
            let Ok(children) = fs::read_to_string(task.path().join("children")) else {
                continue;
            };
            for child in children
                .split_whitespace()
                .filter_map(|c| c.parse::<u32>().ok())
            {
                if seen.insert(child) {
                    let kind = kind(procfs, child);
                    if matches!(kind, Kind::Other | Kind::Unverified(_)) {
                        stack.push(child);
                    }
                    out.push((child, kind));
                }
            }
        }
    }
    out
}

/// What the process `pid` is now.
fn kind(procfs: &Path, pid: u32) -> Kind {
    let dir = procfs.join(pid.to_string());
    let gone_or_unverified = |why| {
        if dir.exists() {
            Kind::Unverified(why)
        } else {
            Kind::Gone
        }
    };
    let Ok(status) = fs::read_to_string(dir.join("status")) else {
        return gone_or_unverified(Unread::Status);
    };
    let mode = match sandbox::seccomp_mode(&status) {
        Some(2) => return Kind::Filtered,
        Some(mode) => mode,
        None => return Kind::Unverified(Unread::NoSeccomp),
    };
    let Ok(cmdline) = fs::read(dir.join("cmdline")) else {
        return gone_or_unverified(Unread::Cmdline(mode));
    };
    if sandbox::is_renderer(&cmdline) {
        Kind::Unverified(Unread::Renderer(mode))
    } else {
        Kind::Other
    }
}

/// How a watched browser failed its sandbox for good.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failed {
    /// The last reading.
    pub report: SandboxReport,
    /// How long the settling read again.
    pub waited: Duration,
}

#[derive(Debug)]
struct Shared {
    census: Arc<RendererCensus>,
    gate: SandboxGate,
    settle: Duration,
    clock: SharedClock,
    stop: AtomicBool,
    /// One settling at a time (the watcher, or the owner's check).
    recovering: Mutex<()>,
    failed: Mutex<Option<Failed>>,
}

impl Shared {
    fn failed(&self) -> Option<Failed> {
        self.failed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Reads the renderers; one that is not verified (or, with `need_one`,
    /// none at all, or a census that tripped) closes the gate first, then
    /// settles with it closed (module docs), and opens it again in a new
    /// generation when every renderer is verified.
    fn recheck(&self, need_one: bool) -> Result<SandboxReport, Failed> {
        self.settle_closed(need_one, true)
    }

    /// [`Self::recheck`]; with `reopen` false a settling that verifies
    /// every renderer leaves the gate closed (the watcher's first reading:
    /// the gate has not opened yet, and only the launch opens it).
    fn settle_closed(&self, need_one: bool, reopen: bool) -> Result<SandboxReport, Failed> {
        let _one = self
            .recovering
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(failed) = self.failed() {
            self.gate
                .close_for(&CloseCause::Unverified(failed.report.detail.clone()));
            return Err(failed);
        }
        let reader = &self.census.reader;
        let root = self.census.root;
        let first = sandbox::report(reader.read(root));
        let unverified = sandbox::any_unsandboxed(&first.renderers)
            || (need_one && first.renderers.is_empty())
            || self.census.tripped();
        if !unverified {
            return Ok(first);
        }
        // Close first. A census that tripped closed the gate already, and
        // its close logged why (bn-gwd3).
        self.census.tripped.store(true, Ordering::SeqCst);
        self.gate
            .close_for(&CloseCause::Unverified(first.detail.clone()));
        tracing::warn!(pid = root, detail = %first.detail, "the browser sandbox gate is closed while the renderers are read again");
        let began = self.clock.monotonic();
        loop {
            let waited = self.clock.monotonic().saturating_sub(began);
            let settled = sandbox::settle(
                reader,
                root,
                need_one,
                self.settle.saturating_sub(waited),
                &*self.clock,
                &mut std::thread::sleep,
            );
            let waited = self.clock.monotonic().saturating_sub(began);
            if self.stop.load(Ordering::SeqCst) {
                return Err(Failed {
                    report: settled.report,
                    waited,
                });
            }
            if !settled.passed {
                let failed = Failed {
                    report: settled.report,
                    waited,
                };
                *self.failed.lock().unwrap_or_else(PoisonError::into_inner) = Some(failed.clone());
                tracing::warn!(pid = root, detail = %failed.report.detail, "a browser renderer stayed without the sandbox; the gate stays closed and the browser is ended");
                return Err(failed);
            }
            // The census reads everything once more before the gate opens.
            if self.census.holds(true) {
                self.census.tripped.store(false, Ordering::SeqCst);
                if reopen {
                    self.gate.open();
                    tracing::info!(pid = root, renderers = ?self.census.verified(), "browser sandbox verified again; the gate opens in a new generation");
                }
                return Ok(settled.report);
            }
            if waited >= self.settle {
                let failed = Failed {
                    report: settled.report,
                    waited,
                };
                *self.failed.lock().unwrap_or_else(PoisonError::into_inner) = Some(failed.clone());
                return Err(failed);
            }
            std::thread::sleep(sandbox::RECHECK);
        }
    }

    /// The watcher's loop (module docs): whether its first full reading
    /// held goes to `first`; it ends only when stopped.
    ///
    /// bn-uto7: a first reading that does not hold settles with the gate
    /// closed, as every later one does, and the gate stays closed: a
    /// renderer Chromium forks between the launch's census and this
    /// reading may not have installed its filter yet, and refusing it at
    /// once failed browser launches on the nightly runner
    /// (`browser-watcher-failed`).
    fn watch(&self, poll: Duration, first: &mpsc::Sender<bool>) {
        let _alive = WatcherAlive(self);
        let held = self.census.holds(true) || self.settle_closed(true, false).is_ok();
        let _ = first.send(held);
        while !self.stop.load(Ordering::SeqCst) {
            #[cfg(test)]
            tests::watcher_seam(self.census.root);
            let unverified =
                self.census.tripped() || (self.gate.is_open() && !self.gate.renderers_hold(true));
            if unverified && self.failed().is_none() {
                let _ = self.recheck(false);
            }
            std::thread::park_timeout(poll);
        }
    }

    /// The watcher is gone while the browser runs: the gate closes and
    /// stays closed, as for a renderer without its filter.
    fn watcher_lost(&self) {
        let failed = Failed {
            report: SandboxReport {
                verified: false,
                renderers: Vec::new(),
                detail:
                    "the browser's sandbox watcher stopped, so its renderers are no longer read"
                        .to_owned(),
            },
            waited: Duration::ZERO,
        };
        self.failed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert(failed);
        self.census.tripped.store(true, Ordering::SeqCst);
        self.gate.close_for(&CloseCause::WatcherFailed(
            "its thread ended while the browser runs".to_owned(),
        ));
        tracing::error!(
            pid = self.census.root,
            "the browser's sandbox watcher stopped; the gate is closed and the browser is ended"
        );
    }
}

/// Closes the gate for good when the watcher's thread ends other than by
/// [`Sentinel::stop`]: a panic unwinds through it.
struct WatcherAlive<'a>(&'a Shared);

impl Drop for WatcherAlive<'_> {
    fn drop(&mut self) {
        if !self.0.stop.load(Ordering::SeqCst) || std::thread::panicking() {
            self.0.watcher_lost();
        }
    }
}

/// The thread that watches a gated browser's renderers for its whole life
/// (module docs).
#[derive(Debug)]
pub struct Sentinel {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl Sentinel {
    /// Sets `census` on `gate`, starts the watcher reading every `poll`,
    /// and returns once its first full reading held. A reading that does
    /// not hold closes the gate, then settles for up to `settle` (the first
    /// one too, with the gate left closed: only the caller opens it). From now
    /// on a gated byte is refused when the watcher's last full reading is
    /// older than four `poll`s ([`HEARTBEAT_STALE`] in the product). The
    /// caller opens the gate only on `Ok`. `fail_spawn` makes the thread
    /// fail to start (tests).
    ///
    /// # Errors
    ///
    /// Why the watcher is not running: its thread could not start, or its
    /// first reading did not hold, even after settling, or did not come
    /// within `settle` plus [`FIRST_READING_WAIT`]. The gate is closed and
    /// carries no census.
    pub fn start(
        census: Arc<RendererCensus>,
        gate: SandboxGate,
        settle: Duration,
        clock: SharedClock,
        poll: Duration,
        fail_spawn: bool,
    ) -> Result<Self, String> {
        census.arm(clock.clone(), poll.saturating_mul(4));
        let census_for_gate: Arc<dyn Census> = census.clone();
        gate.set_census(Some(census_for_gate));
        let shared = Arc::new(Shared {
            census,
            gate,
            settle,
            clock,
            stop: AtomicBool::new(false),
            recovering: Mutex::new(()),
            failed: Mutex::new(None),
        });
        let refuse = |why: String| {
            shared.stop.store(true, Ordering::SeqCst);
            shared
                .gate
                .close_for(&CloseCause::WatcherFailed(why.clone()));
            shared.gate.set_census(None);
            tracing::error!(%why, "the browser's sandbox watcher is not running; the gate stays closed");
            Err(why)
        };
        let (first_tx, first_rx) = mpsc::channel();
        let watcher = Arc::clone(&shared);
        let spawned = if fail_spawn {
            Err(std::io::Error::other(
                "the test made the thread fail to start",
            ))
        } else {
            std::thread::Builder::new()
                .name("teapot-browser-sentinel".to_owned())
                .spawn(move || watcher.watch(poll, &first_tx))
        };
        let thread = match spawned {
            Ok(thread) => thread,
            Err(e) => return refuse(format!("its thread could not start: {e}")),
        };
        match first_rx.recv_timeout(settle.saturating_add(FIRST_READING_WAIT)) {
            Ok(true) => Ok(Self {
                shared,
                thread: Some(thread),
            }),
            // The thread is not waited for: it may hang. Stopped, it ends
            // at its next turn; the gate is closed either way.
            Ok(false) => refuse(
                "its first reading showed a renderer that stayed without its filter".to_owned(),
            ),
            Err(_) => refuse(format!(
                "its first reading did not come within {} ms",
                settle.saturating_add(FIRST_READING_WAIT).as_millis()
            )),
        }
    }

    /// The gate it watches for.
    #[must_use]
    pub fn gate(&self) -> &SandboxGate {
        &self.shared.gate
    }

    /// The owner's check after a page operation: reads the renderers;
    /// one not verified closes the gate first, then settles (module docs).
    ///
    /// # Errors
    ///
    /// [`Failed`] when the settling did not verify every renderer (or
    /// already had not): the gate stays closed and the browser is to be
    /// ended.
    pub fn recheck(&self, need_one: bool) -> Result<SandboxReport, Failed> {
        self.shared.recheck(need_one)
    }

    /// Whether the browser failed its sandbox for good.
    #[must_use]
    pub fn failed(&self) -> Option<Failed> {
        self.shared.failed()
    }

    /// Stops the watcher and waits for it, then closes the gate and takes
    /// the census off it: the browser is ending.
    pub fn stop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            let _ = thread.join();
        }
        self.shared.gate.close_for(&CloseCause::Ended);
        self.shared.gate.set_census(None);
    }
}

impl Drop for Sentinel {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::process::{Child, Command, Stdio};

    use std::collections::BTreeMap;

    use teapot_api::commands::browser::Renderer;

    use super::*;
    use crate::clock::SystemClock;

    /// What the watcher of the census with this root does at the top of its
    /// next turn (tests' seam; other roots are not touched).
    enum Seam {
        Panic,
        /// Waits while the flag is set.
        Pause(Arc<AtomicBool>),
    }

    static SEAMS: Mutex<BTreeMap<u32, Seam>> = Mutex::new(BTreeMap::new());

    pub(super) fn watcher_seam(root: u32) {
        let seam = SEAMS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&root);
        let pause = match seam {
            None => return,
            Some(Seam::Panic) => panic!("the test panics the watcher"),
            Some(Seam::Pause(flag)) => flag,
        };
        while pause.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn seam(root: u32, seam: Seam) {
        SEAMS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(root, seam);
    }

    /// A gate opened by a watched census over a fake reader that always
    /// shows one sandboxed renderer, as `pass_sandbox_gate` opens it.
    fn watched(root: u32) -> (SandboxGate, Sentinel) {
        let census = Arc::new(RendererCensus::new(
            RendererReader::new(|_| vec![Renderer { pid: 9, seccomp: 2 }]),
            root,
        ));
        let gate = SandboxGate::new();
        let sentinel = Sentinel::start(
            census,
            gate.clone(),
            Duration::from_millis(200),
            SystemClock::shared(),
            WATCH_POLL,
            false,
        )
        .expect("the watcher runs");
        gate.open();
        (gate, sentinel)
    }

    fn eventually(what: &str, done: impl Fn() -> bool) {
        let clock = SystemClock::shared();
        let began = clock.monotonic();
        while !done() {
            assert!(
                clock.monotonic().saturating_sub(began) < Duration::from_secs(5),
                "never: {what}"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// th-c9r3rj: a watcher that panics mid-session closes the gate for
    /// good: the next gated byte is refused, and the failure is sticky.
    #[test]
    fn a_watcher_that_panics_closes_the_gate_before_the_next_write() {
        let root = 4_200_001;
        let (gate, sentinel) = watched(root);
        let ticket = gate.ticket().expect("open");
        assert!(ticket.allowed());
        seam(root, Seam::Panic);
        eventually("the watcher died", || {
            sentinel
                .thread
                .as_ref()
                .is_some_and(JoinHandle::is_finished)
        });
        assert!(!gate.is_open(), "a dead watcher left the gate open");
        // bn-gwd3: the close names the watcher.
        assert!(
            matches!(ticket.closed_by(), Some(CloseCause::WatcherFailed(_))),
            "{:?}",
            ticket.closed_by()
        );
        assert!(!ticket.allowed(), "a write passed after the watcher died");
        assert!(sentinel.failed().is_some(), "the failure is not sticky");
        assert!(sentinel.recheck(false).is_err());
        assert!(!gate.is_open());
    }

    /// Releases a paused watcher however the test ends, so dropping the
    /// sentinel never waits on it.
    struct Release(Arc<AtomicBool>);

    impl Drop for Release {
        fn drop(&mut self) {
            self.0.store(false, Ordering::SeqCst);
        }
    }

    /// th-c9r3rj: a watcher that stops reading (paused by the seam) lets
    /// its heartbeat go stale: the next gated byte after four polls is
    /// refused and closes the gate.
    #[test]
    fn a_stalled_watcher_refuses_the_next_write_once_its_heartbeat_is_stale() {
        let root = 4_200_002;
        let (gate, sentinel) = watched(root);
        let ticket = gate.ticket().expect("open");
        let paused = Arc::new(AtomicBool::new(true));
        let release = Release(Arc::clone(&paused));
        seam(root, Seam::Pause(Arc::clone(&paused)));
        eventually("the watcher paused", || {
            !SEAMS
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains_key(&root)
        });
        std::thread::sleep(HEARTBEAT_STALE + WATCH_POLL);
        assert!(gate.is_open(), "nothing closed the gate yet");
        assert!(!ticket.allowed(), "a write passed with a stale heartbeat");
        assert!(!gate.is_open(), "the refusal did not close the gate");
        drop(release);
        // The watcher, running again, verifies and opens a new generation.
        eventually("reopened", || gate.is_open());
        assert!(!ticket.valid());
        drop(sentinel);
    }

    /// bn-gwd3: the browser's end (the sentinel stopped) closes the gate as
    /// an end, not as a sandbox failure.
    #[test]
    fn a_stopped_sentinel_closes_the_gate_as_the_browser_s_end() {
        let (gate, mut sentinel) = watched(4_200_003);
        let ticket = gate.ticket().expect("open");
        let lines = crate::browser::gate::engine_log_lines(|| sentinel.stop());
        assert!(!gate.is_open());
        assert_eq!(ticket.closed_by(), Some(CloseCause::Ended));
        let close = lines
            .iter()
            .find(|l| l["message"] == "the browser sandbox gate closed")
            .expect("the close is logged");
        assert_eq!(close["level"], "INFO");
        assert_eq!(close["cause"], "the browser is ending");
    }

    /// A clock tests move by hand.
    #[derive(Debug, Default)]
    struct HandClock(Mutex<Duration>);

    impl HandClock {
        fn advance(&self, by: Duration) {
            *self.0.lock().expect("lock") += by;
        }
    }

    impl crate::clock::Clock for HandClock {
        fn now_utc(&self) -> time::OffsetDateTime {
            time::macros::datetime!(2026-12-08 12:00:00 UTC)
        }
        fn monotonic(&self) -> Duration {
            *self.0.lock().expect("lock")
        }
    }

    /// bn-gwd3: a cheap check after the heartbeat went stale fails with the
    /// measured age of the last full reading (or none, before the first),
    /// and the close it causes logs it.
    #[test]
    fn a_stale_heartbeat_names_the_age_of_the_last_full_reading() {
        let census = Arc::new(RendererCensus::new(
            RendererReader::new(|_| vec![Renderer { pid: 9, seccomp: 2 }]),
            1,
        ));
        let clock = Arc::new(HandClock::default());
        let shared: SharedClock = clock.clone();
        census.arm(shared, HEARTBEAT_STALE);
        assert_eq!(
            census.verdict(false),
            Err(CloseCause::HeartbeatStale {
                gap: None,
                limit: HEARTBEAT_STALE
            }),
            "no full reading yet"
        );
        assert_eq!(census.verdict(true), Ok(()), "a full reading beats");
        clock.advance(HEARTBEAT_STALE);
        assert_eq!(census.verdict(false), Ok(()), "at the limit: fresh");
        clock.advance(Duration::from_millis(37));
        let stale = CloseCause::HeartbeatStale {
            gap: Some(HEARTBEAT_STALE + Duration::from_millis(37)),
            limit: HEARTBEAT_STALE,
        };
        assert_eq!(census.verdict(false), Err(stale.clone()));
        assert!(census.tripped());

        let gate = SandboxGate::new();
        let as_census: Arc<dyn Census> = census;
        gate.set_census(Some(as_census));
        gate.open();
        let ticket = gate.ticket().expect("open");
        let lines = crate::browser::gate::engine_log_lines(|| assert!(!ticket.allowed()));
        assert_eq!(ticket.closed_by(), Some(stale));
        assert_eq!(lines.len(), 1, "{lines:#?}");
        assert_eq!(lines[0]["level"], "WARN");
        assert_eq!(lines[0]["generation"], 1);
        assert_eq!(
            lines[0]["cause"],
            "the sandbox watcher's heartbeat is stale: its last full reading is 137 ms old (limit 100 ms)"
        );
    }

    /// th-c9r3rj: a watcher whose thread cannot start leaves the gate
    /// closed, with no census, and says why.
    #[test]
    fn a_watcher_that_cannot_start_leaves_the_gate_closed() {
        let census = Arc::new(RendererCensus::new(RendererReader::new(|_| Vec::new()), 1));
        let gate = SandboxGate::new();
        let started = Sentinel::start(
            census,
            gate.clone(),
            Duration::from_millis(200),
            SystemClock::shared(),
            WATCH_POLL,
            true,
        );
        let why = started.expect_err("no thread, no watcher");
        assert!(why.contains("could not start"), "{why}");
        assert!(!gate.is_open());
    }

    /// bn-uto7: a renderer forked between the launch's census and the
    /// watcher's first reading has not installed its filter yet. The first
    /// reading settles with the gate closed, as every later one does: the
    /// watcher starts once the renderer has its filter, and the gate is
    /// still closed (only the launch opens it).
    #[test]
    fn a_first_reading_settles_a_renderer_that_installs_its_filter_late() {
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&reads);
        let census = Arc::new(RendererCensus::new(
            RendererReader::new(move |_| {
                // Two readings without the filter, then with it.
                let seccomp = if counted.fetch_add(1, Ordering::SeqCst) < 2 {
                    0
                } else {
                    2
                };
                vec![Renderer { pid: 9, seccomp }]
            }),
            1,
        ));
        let gate = SandboxGate::new();
        let mut sentinel = Sentinel::start(
            Arc::clone(&census),
            gate.clone(),
            Duration::from_secs(2),
            SystemClock::shared(),
            WATCH_POLL,
            false,
        )
        .expect("the renderer installed its filter within the settling");
        assert!(reads.load(Ordering::SeqCst) > 2, "it settled");
        assert!(!gate.is_open(), "the watcher's start opened the gate");
        assert!(!census.tripped());
        assert!(sentinel.failed().is_none());
        sentinel.stop();
    }

    /// bn-uto7: not vacuous: a renderer that stays without its filter
    /// through the settling still refuses the watcher, and the gate stays
    /// closed.
    #[test]
    fn a_first_reading_refuses_a_renderer_that_stays_without_its_filter() {
        let census = Arc::new(RendererCensus::new(
            RendererReader::new(|_| vec![Renderer { pid: 9, seccomp: 0 }]),
            1,
        ));
        let gate = SandboxGate::new();
        let started = Sentinel::start(
            census,
            gate.clone(),
            Duration::from_millis(200),
            SystemClock::shared(),
            WATCH_POLL,
            false,
        );
        let why = started.expect_err("a renderer without its filter");
        assert!(why.contains("stayed without its filter"), "{why}");
        assert!(!gate.is_open());
    }

    /// A process tree under a test-owned root: each line on the root's
    /// standard input starts one child of that type: `renderer` (by its command
    /// line, without a filter) or another process. Killed on drop.
    struct Tree(Child);

    impl Tree {
        fn new() -> Self {
            // The type is read, not written here: a child that has forked and
            // not yet run `exec` still has the root's command line, and with
            // the word in it would be a renderer.
            let script = r#"while read kind; do sh -c 'sleep 60; :' "--type=$kind" & done"#;
            let child = Command::new("sh")
                .arg("-c")
                .arg(script)
                .stdin(Stdio::piped())
                .process_group(0)
                .spawn()
                .expect("sh");
            let root = fs::read(format!("/proc/{}/cmdline", child.id())).expect("cmdline");
            assert!(!sandbox::is_renderer(&root), "the root is no renderer");
            Self(child)
        }

        fn pid(&self) -> u32 {
            self.0.id()
        }

        fn start(&mut self, kind: &str) {
            let stdin = self.0.stdin.as_mut().expect("stdin");
            writeln!(stdin, "{kind}").expect("write");
        }

        /// Waits (bounded) until `n` processes are under the root.
        fn wait_for(&self, n: usize) {
            let clock = crate::clock::SystemClock::shared();
            let began = clock.monotonic();
            while sandbox::descendants_in(Path::new("/proc"), self.pid()).len() < n {
                assert!(
                    clock.monotonic().saturating_sub(began) < Duration::from_secs(5),
                    "no {n} children"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        /// Waits (bounded) until the tree is whole and still: each of the
        /// `n` children started has run `exec` and forked its `sleep`
        /// (`sh -c 'sleep 60; :'` cannot skip the fork), so `n` pairs stand
        /// and nothing forks or execs again for the next minute. Before
        /// that, a child is a copy of the root, then a shell that has not
        /// forked yet, and two readings of `/proc` can see different trees.
        fn wait_for_settled(&self, n: usize) {
            let clock = crate::clock::SystemClock::shared();
            let began = clock.monotonic();
            loop {
                let all = sandbox::descendants_in(Path::new("/proc"), self.pid());
                let sleeping = all
                    .iter()
                    .filter(|pid| {
                        fs::read(format!("/proc/{pid}/cmdline"))
                            .is_ok_and(|c| c.starts_with(b"sleep\0"))
                    })
                    .count();
                if sleeping == n && all.len() == 2 * n {
                    return;
                }
                assert!(
                    clock.monotonic().saturating_sub(began) < Duration::from_secs(5),
                    "no settled tree of {n} children"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        /// Waits (bounded) until a renderer runs under the root: its fork
        /// has run `exec` (before that it is a copy of the root).
        fn wait_for_renderer(&self) {
            let clock = crate::clock::SystemClock::shared();
            let began = clock.monotonic();
            while sandbox::renderers_in(Path::new("/proc"), self.pid()).is_empty() {
                assert!(
                    clock.monotonic().saturating_sub(began) < Duration::from_secs(5),
                    "no renderer"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            if let Ok(pid) = i32::try_from(self.0.id())
                && let Some(pid) = rustix::process::Pid::from_raw(pid)
            {
                let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
            }
            let _ = self.0.wait();
        }
    }

    use std::os::unix::process::CommandExt as _;

    /// Real `/proc`: the children files list the tree, a process that is no
    /// renderer passes, and a renderer without a filter that starts after a
    /// verified reading fails the next cheap check (a new PID forces a full
    /// reading; a process that was no renderer is read again) and trips the
    /// census.
    #[test]
    fn a_new_renderer_without_its_filter_fails_the_next_check() {
        let mut tree = Tree::new();
        let census = RendererCensus::new(RendererReader::proc(), tree.pid());
        assert!(census.holds(true), "an empty tree holds");
        tree.start("utility");
        tree.wait_for(1);
        assert!(census.holds(false), "a utility process holds");
        assert!(census.holds(true));
        assert!(!census.tripped());
        tree.start("renderer");
        tree.wait_for_renderer();
        // bn-gwd3: the reading names the renderer it could not verify.
        let renderer = sandbox::renderers_in(Path::new("/proc"), tree.pid())[0].pid;
        assert_eq!(
            census.verdict(false),
            Err(CloseCause::Census(format!(
                "pid {renderer}: a renderer in seccomp mode 0, not 2 (no filter yet)"
            ))),
            "the new renderer was not seen"
        );
        assert!(census.tripped());
        assert!(!census.holds(true));
    }

    /// The children files and the parent links agree on the tree.
    #[test]
    fn the_children_files_list_what_the_parent_links_list() {
        let mut tree = Tree::new();
        tree.start("utility");
        tree.start("renderer");
        // The root is this test's own child, so only its own processes are
        // under it; the readings are taken once the tree stands still.
        tree.wait_for_settled(2);
        let mut fast: Vec<u32> = classify_tree(Path::new("/proc"), tree.pid())
            .into_iter()
            .map(|(pid, _)| pid)
            .collect();
        let mut slow = sandbox::descendants_in(Path::new("/proc"), tree.pid());
        fast.sort_unstable();
        slow.sort_unstable();
        assert_eq!(fast.len(), 4, "two shells and their two sleeps");
        assert_eq!(fast, slow);
        assert_eq!(classify_tree(Path::new("/proc"), u32::MAX), []);
    }

    /// A reader without a procfs (tests) is read whole every time: one
    /// renderer without a filter fails, mode 2 or none passes.
    #[test]
    fn a_reader_without_a_procfs_is_read_every_time() {
        let shown = Arc::new(Mutex::new(vec![Renderer { pid: 7, seccomp: 2 }]));
        let read = Arc::clone(&shown);
        let census = RendererCensus::new(
            RendererReader::new(move |_| read.lock().expect("lock").clone()),
            1,
        );
        assert!(census.holds(false));
        shown
            .lock()
            .expect("lock")
            .push(Renderer { pid: 8, seccomp: 0 });
        assert_eq!(
            census.verdict(false),
            Err(CloseCause::Census(
                "pid 8: a renderer in seccomp mode 0, not 2 (no filter yet)".to_owned()
            ))
        );
        assert!(census.tripped());
        shown.lock().expect("lock").clear();
        assert!(census.holds(false));
    }

    /// The cost of a check against a running process tree (the figures in
    /// [`WATCH_POLL`] came from a Chromium): set `TEAPOT_CENSUS_ROOT` to its
    /// root PID (`cargo test -p teapot-engine --lib
    /// census::tests::cost -- --ignored --nocapture`).
    #[test]
    #[ignore = "a measurement: set TEAPOT_CENSUS_ROOT to the root PID of a process tree"]
    fn cost() {
        let Some(root) = std::env::var("TEAPOT_CENSUS_ROOT")
            .ok()
            .and_then(|p| p.parse().ok())
        else {
            eprintln!("TEAPOT_CENSUS_ROOT is not set");
            return; // skip-guard: a measurement run by hand with TEAPOT_CENSUS_ROOT
        };
        let census = RendererCensus::new(RendererReader::proc(), root);
        let processes = classify_tree(Path::new("/proc"), root).len();
        for full in [true, false] {
            let rounds = 2000_u32;
            let clock = crate::clock::SystemClock::shared();
            let began = clock.monotonic();
            for _ in 0..rounds {
                let _ = census.holds(full);
            }
            let each = clock.monotonic().saturating_sub(began) / rounds;
            eprintln!("{processes} processes, full={full}: {each:?} a check");
        }
    }
}
