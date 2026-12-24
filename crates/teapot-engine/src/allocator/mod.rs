//! The shared request allocator (plan 5.4, 9.5 Ceilings).
//!
//! teapot spends one hallpass counter, `requests`, one unit per request it
//! originates. A hallpass spend locks, re-reads the pass, verifies the whole
//! ledger and syncs: right for a few spends, far too slow per request. So
//! the engine keeps **one** allocator for all work, which draws units from
//! hallpass in blocks and hands out exact units. One allocator rather than
//! one per command, so several small commands share a block instead of each
//! stranding most of one.
//!
//! # Who draws units (decided 2026-11-19)
//!
//! - Requests teapot generates: `flows replay`, `requests send` (M2), later
//!   crawl, scan and fuzz: [`Origin::Generated`], one unit each.
//! - A relayed request whose destination changed (`map-remote`, an intercept
//!   edit of the destination): [`Origin::Relayed`] with
//!   `destination_changed: true`, one unit.
//! - A content edit by a rule or the intercept editor, destination unchanged:
//!   none. Edited requests still pass the scope check and the pass check.
//!
//! # The API (for bn-2gv, bn-g4f, bn-1he and later jobs)
//!
//! ```no_run
//! # use teapot_engine::allocator::{Allocator, Draw, Origin};
//! # async fn replay(cx: &asupersync::Cx, allocator: &Allocator) -> Result<(), Box<dyn std::error::Error>> {
//! // `flows replay --times 20`: all 20 units before the first connection,
//! // or none and the command is refused (exit 4, `ceiling-reached`).
//! let mut units = allocator.reserve(cx, Draw::units(20)).await?;
//! for _ in 0..20 {
//!     units.use_one()?; // immediately before writing the request head
//!     // ... send one request ...
//! }
//! // A rule stage: one unit only when the destination changed.
//! let units = allocator
//!     .reserve(cx, Draw::origin(Origin::Relayed { destination_changed: true }))
//!     .await?;
//! # drop(units); Ok(()) }
//! ```
//!
//! [`Units`] not used go back to the allocator when dropped, for the next
//! requester. The ledger's debit is final and includes units available to
//! the allocator for later use.
//!
//! # What the operator sees (bn-3akz)
//!
//! hallpass counts a block as spent when it is drawn, and its spends are
//! final: it has no refund or release (its DESIGN.md, "Recorded spends are
//! final"). So the ledger's tally is not "units used". The status splits it:
//! `spent` is the last observed ledger tally less `in_hand` and `unused`.
//! It includes units reserved for requests and other recorded spending.
//! `in_hand` is drawn and available to hand out (still in `left`), and
//! `unused` is what earlier engines drew and never used that this engine
//! could not take into hand (normally 0, below). A refused request never
//! reserves: every check runs before [`Allocator::reserve`].
//!
//! # Units an earlier engine never used (bn-isq4)
//!
//! When the engine stops, whatever is in hand is noted in the project
//! ([`stranded`]). The next engine of the same project bound to the same
//! pass (path and id) takes them over at start
//! ([`Allocator::take_over_noted`]): the note is rewritten without them and
//! synced *before* they are put in hand, so a crash can lose them but never
//! make one usable twice ([`stranded`] lists every crash point). They are
//! `carried` in the status, used before any block is drawn. The ledger
//! already counts them, so the ceiling cannot be passed; a ceiling lowered
//! below them leaves the excess `unused`. At an unchanged ceiling, carrying
//! units forward keeps them available across clean start/stop cycles.
//! A kill -9 or a crash can still lose the
//! units in hand, usually what is left of one block. The allocator sizes
//! blocks using the drawable balance it last observed. When it sees 20
//! drawable units, a single-unit reservation can draw a block of two.
//! Below 20 it draws at most one. A larger reservation can draw enough
//! for the full request (bn-vqs4, [`block_size`]). Units a reservation
//! gave back unused are in hand too.
//!
//! # Rules the allocator keeps
//!
//! - **No `requests` ceiling, or no pass: nothing is spent.** That is decided
//!   from the ceiling list of the pass loaded at start, not from hallpass's
//!   `unknown-counter`. [`Units::is_metered`] is then `false`.
//! - **Blocks** of [`BLOCK`], never more than a tenth of what is left to
//!   draw (at least 1), and never less than what the requester is short.
//! - **The total loaded at start bounds every draw.** A raised ceiling is
//!   ignored until restart. A lowered one applies at the next block spend:
//!   hallpass reads it under the ledger lock, refuses with
//!   `ceiling-reached`, and the allocator retries once with what it is
//!   short.
//! - **`expect_digest`** is the digest of the pass the watch last accepted
//!   ([`Gate::current_pass`]). A `pass-changed` refusal means an edit landed
//!   between the watch and the spend: the gate re-reads and judges it at
//!   once ([`watch::judge_now`]: a recheck, then the same flush of pooled
//!   connections the watch's timer runs, [`Allocator::on_pass_change`]) and the spend is retried once with the new
//!   digest, so a comment-only edit does not stop spending.
//! - **A block spend is a second path for revocation**: hallpass re-checks
//!   the window and revocation under its lock. A window refusal (or a spend
//!   error) makes the gate re-read the pass, and the stop controller acts on
//!   the stop it latches ([`StopController::sync`]): every originated ticket
//!   is cancelled.
//! - **Ceiling reached**: the reservation fails with hallpass's refusal
//!   message, exit 4, reason `ceiling-reached`; for a job's draw
//!   ([`Draw::in_job`]) the live job is stopped.
//! - Spends run on the spend thread ([`thread`]), never on an async worker.
//!
//! Remaining units (what the ledger has left under the total loaded at
//! start, plus units drawn and not yet handed out) are in [`Allocator::status`]
//! for `proxy status` (`health.requests`) and `pass show` (the `requests`
//! ceiling's `left`).
//!
//! # Dedicated units of a referenced send (bn-6e58)
//!
//! A `requests send --ref REF` takes no unit from the shared block: each
//! request it writes is its own hallpass debit of one unit
//! ([`Allocator::dedicated`], [`dedicated`]), under a caller reference
//! derived from REF, with `require_new_ref`, the digest the gate accepted and
//! the target when it is known. The debit runs where a block spend runs (the
//! spend thread), one at a time with them, and is refused exactly as a block
//! spend is (a lowered or reached ceiling, a changed pass, a window refusal,
//! which the gate then latches). It counts against the same `requests`
//! ceiling: hallpass decides it under its lock, the total loaded at start
//! bounds it, and the status's `spent` and `left` include it (the ledger's
//! tally grows by one and nothing goes in hand). Units in hand are not used
//! for it. A dedicated unit not used is never given back to the block: it
//! was charged to the reference.
//!
//! Owner: bn-ppz.

pub mod book;
mod broker;
pub mod dedicated;
pub(crate) mod evidence;
#[cfg(test)]
mod moved_tests;
pub mod spender;
pub mod stranded;
pub mod thread;

use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use asupersync::Cx;
use asupersync::channel::oneshot;
use hallpass::{Charge, RefusalCode, SpendRequest, Target};
use serde::Serialize;
use teapot_api::registry::{ArgClass, CommandLine, ErrorClass, Failure};
use teapot_store::project::ProjectDir;

pub use book::{BLOCK, Book, Plan, block_size};
pub use dedicated::{ChargeLog, Dedicated, DedicatedCharge, ReservedUnits, UnitSource};
pub use spender::{BatchUnitOutcome, HallpassSpender, SpendBatchOutcome, Spender, StateDirSpender};
pub use thread::SpendThread;

use crate::clock::SharedClock;
use crate::gate::Gate;
use crate::gate::load::PassPlace;
use crate::gate::watch::{self, Recheck};
use crate::stop::{JobId, JobStopScope, StopController, StopReason, StopRefused};

/// The hallpass counter teapot spends.
pub const COUNTER: &str = "requests";
/// The note recorded with every block spend. Fixed text: never a label or
/// anything captured.
pub const NOTE: &str = "teapot: a block of request units";
/// How many spends one reservation makes at most before it gives up: one
/// block normally, one retry each for a lowered ceiling and a changed pass,
/// and room for blocks taken by other processes spending the same ledger.
const ATTEMPTS: usize = 6;

/// Where a request comes from, which decides whether it draws a unit
/// (module docs, decided 2026-11-19).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// A request teapot generates (replay, send, crawl, scan, fuzz).
    Generated,
    /// A request a client was sending, edited by a rule or the intercept
    /// editor.
    Relayed {
        /// The edit sent it to another destination (`map-remote`, an edited
        /// host or port).
        destination_changed: bool,
    },
}

impl Origin {
    /// The units one such request draws: 1, or 0 for a content edit.
    #[must_use]
    pub const fn units(self) -> u64 {
        match self {
            Self::Generated
            | Self::Relayed {
                destination_changed: true,
            } => 1,
            Self::Relayed {
                destination_changed: false,
            } => 0,
        }
    }
}

/// One reservation: how many units, and the job it is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Draw {
    /// Units wanted, all or none.
    pub units: u64,
    /// The job, if any: an exhausted ceiling stops its live registration.
    pub job: Option<JobId>,
}

impl Draw {
    /// `n` units, in no job.
    #[must_use]
    pub const fn units(n: u64) -> Self {
        Self {
            units: n,
            job: None,
        }
    }

    /// One unit: a single replay or send.
    #[must_use]
    pub const fn one() -> Self {
        Self::units(1)
    }

    /// What one request of `origin` draws (0 or 1).
    #[must_use]
    pub const fn origin(origin: Origin) -> Self {
        Self::units(origin.units())
    }

    /// The same draw, for `job`.
    #[must_use]
    pub const fn in_job(mut self, job: JobId) -> Self {
        self.job = Some(job);
        self
    }
}

/// A reservation could not be met. Nothing may be sent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AllocError {
    /// Not enough units left: hallpass's refusal message, or the same words
    /// when the allocator knew it without asking.
    #[error("{message}")]
    CeilingReached {
        /// The refusal, in words.
        message: String,
    },
    /// hallpass refused the block spend for another reason (the pass on
    /// disk no longer has a `requests` ceiling, the pass changed twice, a
    /// window refusal the gate did not latch).
    #[error("{message}")]
    Refused {
        /// hallpass's code.
        code: RefusalCode,
        /// hallpass's message.
        message: String,
    },
    /// A pass stop is latched (revoked, expired, unreadable, invalid,
    /// another approval), found at this spend or before it.
    #[error(transparent)]
    Stopped(#[from] StopRefused),
    /// hallpass could not decide (damaged or missing ledger, unusable state
    /// directory, failed write): treated as not permitted.
    #[error(
        "the request ceiling could not be checked, so nothing was sent; check the ledger before continuing: {0}"
    )]
    Spend(String),
    /// hallpass will not record on the ledger until its operator recovers
    /// it with the hallpass command line (a ledger with entries but no
    /// witness in this state directory, a ledger changed, lost or damaged, a
    /// damaged witness): nothing was recorded. teapot never adopts or
    /// repairs a ledger itself; `fix` names the hallpass step.
    #[error(
        "the request ceiling could not be checked, so nothing was sent; check the ledger before continuing: {message}"
    )]
    LedgerRecovery {
        /// hallpass's error, in its words (what happened and the next step).
        message: String,
        /// The hallpass command that starts the recovery.
        fix: CommandLine,
    },
    /// The spend thread's queue is full.
    #[error("too many reservations are waiting for the spend thread; nothing was sent")]
    Busy,
    /// The spend thread is gone (the engine is stopping).
    #[error("the request allocator has stopped; nothing was sent")]
    Closed,
    /// The waiting task was cancelled.
    #[error("cancelled while waiting for request units; nothing was sent")]
    Cancelled,
    /// [`Units::use_one`] with none left: a caller's bug, never a send.
    #[error("no request unit is left in this reservation; nothing was sent")]
    Exhausted,
    /// bn-6e58: hallpass recorded a referenced send's debit, and the send's
    /// record could not take it, so the request is not sent. The ledger
    /// holds the charge; `requests lookup` finds it.
    #[error(
        "the request unit was debited to the reference, but the send's record could not take it ({0}), so nothing was sent"
    )]
    Unrecorded(String),
}

impl AllocError {
    /// A hallpass error that left nothing decided. The ledger states that
    /// only an operator can settle get the hallpass command that starts it
    /// (hallpass's own message says the rest); any other error is
    /// [`AllocError::Spend`].
    #[must_use]
    pub fn from_hallpass(error: &hallpass::Error, pass: &Path) -> Self {
        Self::worded(error, error.to_string(), pass)
    }

    /// The same for a pass read at `place.path`, named as the operator can
    /// reach it (bn-v362f).
    fn at(error: &hallpass::Error, place: &PassPlace) -> Self {
        Self::worded(error, place.name_in(&error.to_string()), &place.shown)
    }

    fn worded(error: &hallpass::Error, message: String, pass: &Path) -> Self {
        let pass_path = pass.to_string_lossy();
        let fix = match error {
            hallpass::Error::LedgerUnwitnessed { .. }
            | hallpass::Error::LedgerChanged { .. }
            | hallpass::Error::LedgerMissing(_) => CommandLine::with_classed(
                "hallpass ledger adopt --pass {} --preview",
                &[(ArgClass::Filter, &pass_path)],
            ),
            hallpass::Error::LedgerCorrupt { .. }
            | hallpass::Error::LedgerElsewhere(_)
            | hallpass::Error::LedgerForeign { .. }
            | hallpass::Error::LedgerClockMix { .. }
            | hallpass::Error::WitnessUnavailable { .. } => CommandLine::with_classed(
                "hallpass doctor --pass {}",
                &[(ArgClass::Filter, &pass_path)],
            ),
            _ => return Self::Spend(message),
        };
        Self::LedgerRecovery { message, fix }
    }
}

impl Failure for AllocError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::CeilingReached { .. } | Self::Refused { .. } | Self::Exhausted => {
                ErrorClass::Refused
            }
            Self::Stopped(stop) => stop.class(),
            Self::Spend(_)
            | Self::LedgerRecovery { .. }
            | Self::Busy
            | Self::Closed
            | Self::Cancelled
            | Self::Unrecorded(_) => ErrorClass::System,
        }
    }

    fn reason(&self) -> &'static str {
        match self {
            Self::CeilingReached { .. } => "ceiling-reached",
            Self::Refused { code, .. } => code.as_str(),
            Self::Stopped(stop) => stop.reason(),
            Self::Spend(_) | Self::LedgerRecovery { .. } => "spend-failed",
            Self::Busy => "allocator-busy",
            Self::Closed => "allocator-closed",
            Self::Cancelled => "cancelled",
            Self::Exhausted => "no-unit",
            Self::Unrecorded(_) => "ref-unrecorded",
        }
    }

    fn fix(&self) -> Option<CommandLine> {
        match self {
            Self::Stopped(stop) => stop.fix(),
            Self::CeilingReached { .. } => Some(CommandLine::fixed("teapot pass show")),
            Self::LedgerRecovery { fix, .. } => Some(fix.clone()),
            // bn-6e58: hallpass's own codes, the new ones of a dedicated
            // debit included, get their fix line.
            Self::Refused { code, .. } => {
                crate::gate::refusal::hallpass_fix(*code).map(CommandLine::fixed)
            }
            _ => None,
        }
    }
}

/// Units handed to one requester. Use one with [`Units::use_one`]
/// immediately before each request goes out; the rest go back to the
/// allocator when this is dropped.
#[must_use = "units not used go back to the allocator when dropped"]
#[derive(Debug)]
pub struct Units {
    left: u64,
    meter: Option<Arc<Meter>>,
    /// bn-6e58: a referenced send's own debit: never given back to the
    /// block (it was charged to the reference).
    dedicated: bool,
}

impl Units {
    /// Units still to use.
    #[must_use]
    pub const fn left(&self) -> u64 {
        self.left
    }

    /// Whether the pass meters requests (`false`: no `requests` ceiling, or
    /// no pass; nothing was spent).
    #[must_use]
    pub const fn is_metered(&self) -> bool {
        self.meter.is_some()
    }

    /// bn-ubh3: takes `n` of the units still to use into a reservation of
    /// their own (a race reserves all its units at once, then hands one to
    /// each request). Takes what is left when fewer than `n` remain. The
    /// pieces go back to the allocator separately when dropped.
    pub fn split(&mut self, n: u64) -> Self {
        let n = n.min(self.left);
        self.left -= n;
        Self {
            left: n,
            meter: self.meter.clone(),
            dedicated: self.dedicated,
        }
    }

    /// Uses one unit.
    ///
    /// # Errors
    ///
    /// [`AllocError::Exhausted`] when none is left: send nothing.
    pub const fn use_one(&mut self) -> Result<(), AllocError> {
        if self.left == 0 {
            return Err(AllocError::Exhausted);
        }
        self.left -= 1;
        Ok(())
    }
}

impl Drop for Units {
    fn drop(&mut self) {
        if let Some(meter) = &self.meter
            && self.left > 0
            && !self.dedicated
        {
            meter.book().give_back(self.left);
        }
    }
}

/// bn-6e58: what hallpass recorded for one dedicated debit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Debited {
    /// The ledger sequence.
    pub seq: u64,
    /// The pass digest it was decided under (`sha256:...`).
    pub digest: String,
    /// The pass's id.
    pub pass_id: String,
    /// The target recorded (`ADDR:PORT/PROTO`), if any.
    pub target: Option<String>,
}

/// Remaining units, for `proxy status` (`health.requests`) and `pass show`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RequestsStatus {
    /// The counter (`requests`).
    pub counter: &'static str,
    /// The total in the pass loaded at start: the bound for this engine.
    pub total_at_start: u64,
    /// The total in force: the start total, or a lower one an edit brought.
    pub total: u64,
    /// The last observed ledger tally less `in_hand` and `unused`. Includes
    /// units claimed for pending requests as well as units used. `None`
    /// until the ledger could be read.
    pub spent: Option<u64>,
    /// The ledger's tally as last seen: `spent` + `in_hand` + `unused`
    /// (hallpass counts a block as spent when it is drawn). `None` until
    /// the ledger could be read.
    pub ledger: Option<u64>,
    /// Units earlier engines of this project drew for this pass and never
    /// used, that this engine did not take into hand: normally 0, because
    /// the engine takes them at start (`carried`). Non-zero when the note
    /// could not be rewritten, or the ceiling was lowered below them; they
    /// are then noted again at stop. hallpass spends are final (it has no
    /// refund), so these count against the ceiling: not in `left`, and not
    /// in `spent` either, because no request used them.
    pub unused: u64,
    /// Units this engine started with in hand (bn-isq4): an earlier engine
    /// of this project drew them and never used them. Excluded from `drawn`.
    pub carried: u64,
    /// Units drawn or carried and available to hand out. A fill can claim
    /// units before they count as `handed`. Whatever is still in hand when
    /// the engine stops is noted for the next engine.
    pub in_hand: u64,
    /// Units teapot can still send: what the ledger has left under `total`,
    /// plus `in_hand`. `None` until the ledger could be read.
    pub left: Option<u64>,
    /// Units this engine drew from hallpass in blocks.
    pub drawn: u64,
    /// Block spends this engine made. Each spend can cover several requests
    /// with one ledger write.
    pub blocks: u64,
    /// Units this engine handed to requests (less those given back unused):
    /// the requests this engine sent, or is sending now.
    pub handed: u64,
}

/// Where block spends run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendOn {
    /// On the spend thread (production).
    Thread,
    /// On the caller, synchronously: for the lab runtime, which starts no OS
    /// threads and would see a task waiting on one as a deadlock. Never in
    /// production: a spend would block an async worker.
    Caller,
}

/// The metered state: the book, the pass and how to spend.
#[derive(Debug)]
pub(crate) struct Meter {
    pass: PathBuf,
    book: Mutex<Book>,
    /// Held across a whole fill, so block spends are one at a time and a
    /// requester queued behind a spend claims from its block.
    spending: Mutex<()>,
    spender: Arc<dyn Spender>,
    gate: Gate,
    stop: StopController,
    clock: SharedClock,
    /// What the watch's timer runs after a change (bn-1pcz); set once by the
    /// engine.
    on_change: OnceLock<PassChanged>,
}

/// What follows a recheck that changed something: the engine's flush of the
/// pooled connections the gate no longer admits.
struct PassChanged(Box<dyn Fn(&Recheck) + Send + Sync>);

impl std::fmt::Debug for PassChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PassChanged")
    }
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Meter {
    fn book(&self) -> MutexGuard<'_, Book> {
        locked(&self.book)
    }

    /// Meets a reservation of `n` units the fast path could not, spending
    /// blocks as needed (module docs). Runs on the spend thread, or on the
    /// caller in [`SpendOn::Caller`]. On success the `n` units are handed
    /// out; on failure nothing is.
    pub(crate) fn fill(&self, n: u64, job: Option<JobStopScope>) -> Result<(), AllocError> {
        let _one_at_a_time = locked(&self.spending);
        let mut claimed = 0;
        let result = self.fill_claiming(n, &mut claimed);
        match result {
            Ok(()) => self.book().hand_out(n),
            Err(ref error) => {
                self.book().unclaim(claimed);
                if let (AllocError::CeilingReached { message }, Some(job)) = (error, job) {
                    self.stop.stop_reserved_job(job, message);
                }
            }
        }
        result
    }

    fn fill_claiming(&self, n: u64, claimed: &mut u64) -> Result<(), AllocError> {
        let mut digest_retried = false;
        let mut ceiling_retried = false;
        for _ in 0..ATTEMPTS {
            let block = {
                let mut book = self.book();
                *claimed += book.claim(n - *claimed);
                match book.plan(n - *claimed) {
                    Plan::Take => return Ok(()),
                    Plan::Short => {
                        return Err(AllocError::CeilingReached {
                            message: book.short_message(n, *claimed),
                        });
                    }
                    Plan::Draw(block) => block,
                }
            };
            // No target (a block pays for requests the gate checks one by
            // one), no caller reference, a zero duration ("now"), and no lock
            // timeout on the handle (the spend thread waits for the locks).
            let request = unit_request(
                Charge::new(COUNTER, block),
                NOTE,
                self.gate.current_pass().map(|p| p.digest),
            );
            let outcome = match self.gate.broker().map_or_else(
                || self.charge(|pass, now| self.spender.spend(pass, &request, now)),
                |broker| broker::block(broker, &request).map_err(|e| self.failed(&e)),
            ) {
                Ok(outcome) => outcome,
                Err(error) => {
                    tracing::warn!(error = %error, "request block spend failed");
                    self.judge_pass()?;
                    return Err(error);
                }
            };
            for warning in self.named(outcome.warnings) {
                tracing::warn!("hallpass: {warning}");
            }
            let Some(refusal) = outcome.refusal else {
                let mut book = self.book();
                let balance = outcome.balance.ok_or_else(|| {
                    AllocError::Spend("block recorded without a balance".to_owned())
                })?;
                book.credit(block, balance.spent, balance.total);
                tracing::debug!(block, spent = balance.spent, "request block drawn");
                // Claimed under the same lock, so no fast path takes the
                // block from under this fill.
                *claimed += book.claim(n - *claimed);
                drop(book);
                if *claimed == n {
                    return Ok(());
                }
                continue;
            };
            match refusal.code {
                RefusalCode::PassChanged if !digest_retried => {
                    // An edit between the watch and this spend: judge it now,
                    // then retry once with the digest the gate accepted.
                    digest_retried = true;
                    self.judge_pass()?;
                }
                RefusalCode::CeilingReached if !ceiling_retried => {
                    // Lowered, or spent elsewhere: retry once with the truth.
                    ceiling_retried = true;
                    if let Some(balance) = outcome.balance {
                        self.book().observe(balance.spent, balance.total);
                    }
                }
                RefusalCode::CeilingReached => {
                    if let Some(balance) = outcome.balance {
                        self.book().observe(balance.spent, balance.total);
                    }
                    return Err(AllocError::CeilingReached {
                        message: refusal.message,
                    });
                }
                RefusalCode::Revoked
                | RefusalCode::Expired
                | RefusalCode::NotYetValid
                | RefusalCode::WindowTooShort
                | RefusalCode::PassChanged => {
                    // The second path for revocation: hallpass saw it under
                    // its lock; the gate latches it and every ticket stops.
                    self.judge_pass()?;
                    return Err(AllocError::Refused {
                        code: refusal.code,
                        message: refusal.message,
                    });
                }
                code => {
                    return Err(AllocError::Refused {
                        code,
                        message: refusal.message,
                    });
                }
            }
        }
        Err(AllocError::Spend(
            "the pass or the ledger kept changing during the reservation".to_owned(),
        ))
    }

    /// bn-6e58: one dedicated debit of one unit under `caller_ref` (module
    /// docs), with `target` recorded when given. Runs on the spend thread,
    /// or on the caller in [`SpendOn::Caller`], one at a time with block
    /// fills.
    ///
    /// # Errors
    ///
    /// As a block fill: nothing was recorded, except for
    /// [`AllocError::Spend`], after which hallpass may or may not hold it.
    pub(crate) fn debit(
        &self,
        caller_ref: &str,
        note: &'static str,
        target: Option<Target>,
    ) -> Result<Debited, AllocError> {
        let _one_at_a_time = locked(&self.spending);
        if matches!(self.book().plan(1), Plan::Short) {
            return Err(AllocError::CeilingReached {
                message: self.book().dedicated_short_message(),
            });
        }
        let mut digest_retried = false;
        for _ in 0..ATTEMPTS {
            let request = referenced_request(
                caller_ref,
                note,
                target,
                self.gate.current_pass().map(|p| p.digest),
            );
            let outcome = match self.gate.broker().map_or_else(
                || self.charge(|pass, now| self.spender.spend_charges(pass, &request, now)),
                |broker| broker::referenced(broker, &request).map_err(|e| self.failed(&e)),
            ) {
                Ok(outcome) => outcome,
                Err(error) => {
                    tracing::warn!(error = %error, "a referenced send's debit failed");
                    self.judge_pass()?;
                    return Err(error);
                }
            };
            for warning in self.named(outcome.warnings) {
                tracing::warn!("hallpass: {warning}");
            }
            if let Some(charge) = outcome.balance {
                self.book().observe(charge.spent, charge.total);
            }
            let Some(refusal) = outcome.refusal else {
                let Some(seq) = outcome.seq else {
                    return Err(AllocError::Spend(
                        "hallpass recorded the debit without a ledger sequence".to_owned(),
                    ));
                };
                tracing::debug!(seq, "referenced send's unit debited");
                return Ok(Debited {
                    seq,
                    digest: outcome.digest,
                    pass_id: outcome.pass_id,
                    target: target.map(|t| t.to_string()),
                });
            };
            match refusal.code {
                RefusalCode::PassChanged if !digest_retried => {
                    digest_retried = true;
                    self.judge_pass()?;
                }
                RefusalCode::CeilingReached => {
                    return Err(AllocError::CeilingReached {
                        message: refusal.message,
                    });
                }
                RefusalCode::Revoked
                | RefusalCode::Expired
                | RefusalCode::NotYetValid
                | RefusalCode::WindowTooShort
                | RefusalCode::PassChanged => {
                    self.judge_pass()?;
                    return Err(AllocError::Refused {
                        code: refusal.code,
                        message: refusal.message,
                    });
                }
                code => {
                    return Err(AllocError::Refused {
                        code,
                        message: refusal.message,
                    });
                }
            }
        }
        Err(AllocError::Spend(
            "the pass kept changing during the debit".to_owned(),
        ))
    }

    /// Atomically debits every referenced unit of one compound job.
    ///
    /// Hallpass commits either every distinct caller reference in one
    /// ledger record or none of them. This runs under the allocator's spend
    /// lock so scalar debits and shared-block fills cannot race its budget
    /// observation.
    #[allow(
        clippy::too_many_lines,
        reason = "one atomic Hallpass decision mirrors scalar debit's complete refusal handling"
    )]
    fn debit_batch(
        &self,
        caller_refs: &[String],
        note: &'static str,
        targets: &[Option<Target>],
    ) -> Result<Vec<Debited>, AllocError> {
        if caller_refs.len() != targets.len() || caller_refs.is_empty() {
            return Err(AllocError::Spend(
                "an atomic referenced-unit batch has inconsistent inputs".to_owned(),
            ));
        }
        let wanted = u64::try_from(caller_refs.len()).map_err(|_| {
            AllocError::Spend("an atomic referenced-unit batch is too large".to_owned())
        })?;
        let _one_at_a_time = locked(&self.spending);
        if matches!(self.book().plan(wanted), Plan::Short) {
            return Err(AllocError::CeilingReached {
                message: self.book().short_message(wanted, 0),
            });
        }
        let mut digest_retried = false;
        for _ in 0..ATTEMPTS {
            let expected_digest = self.gate.current_pass().map(|p| p.digest);
            let units: Vec<SpendRequest> = caller_refs
                .iter()
                .zip(targets)
                .map(|(caller_ref, target)| {
                    referenced_request(caller_ref, note, *target, expected_digest)
                })
                .collect();
            let outcome = match self.gate.broker().map_or_else(
                || self.charge(|pass, now| self.spender.spend_charges_batch(pass, &units, now)),
                |broker| broker::batch(broker, &units).map_err(|e| self.failed(&e)),
            ) {
                Ok(outcome) => outcome,
                Err(error) => {
                    tracing::warn!(error = %error, "a referenced job's atomic debit batch failed");
                    self.judge_pass()?;
                    return Err(error);
                }
            };
            for warning in self.named(outcome.warnings) {
                tracing::warn!("hallpass: {warning}");
            }
            if let Some(balance) = outcome.balance {
                self.book().observe(balance.spent, balance.total);
            }
            let Some(refusal) = outcome.refusal else {
                if outcome.units.len() != caller_refs.len() {
                    return Err(AllocError::Spend(
                        "hallpass committed an atomic batch with an unexpected unit count"
                            .to_owned(),
                    ));
                }
                let digest = outcome.digest;
                let pass_id = outcome.pass_id;
                let mut debited = Vec::with_capacity(outcome.units.len());
                for ((unit, caller_ref), target) in
                    outcome.units.into_iter().zip(caller_refs).zip(targets)
                {
                    if unit.caller_ref != *caller_ref
                        || unit.receipt.caller_ref.as_deref() != Some(caller_ref)
                    {
                        return Err(AllocError::Spend(
                            "hallpass committed an atomic batch in an unexpected reference order"
                                .to_owned(),
                        ));
                    }
                    debited.push(Debited {
                        seq: unit.seq,
                        digest: digest.clone(),
                        pass_id: pass_id.clone(),
                        target: target.map(|target| target.to_string()),
                    });
                }
                tracing::debug!(
                    units = debited.len(),
                    "referenced job's units debited atomically"
                );
                return Ok(debited);
            };
            match refusal.code {
                RefusalCode::PassChanged if !digest_retried => {
                    digest_retried = true;
                    self.judge_pass()?;
                }
                RefusalCode::CeilingReached => {
                    return Err(AllocError::CeilingReached {
                        message: refusal.message,
                    });
                }
                RefusalCode::Revoked
                | RefusalCode::Expired
                | RefusalCode::NotYetValid
                | RefusalCode::WindowTooShort
                | RefusalCode::PassChanged => {
                    self.judge_pass()?;
                    return Err(AllocError::Refused {
                        code: refusal.code,
                        message: refusal.message,
                    });
                }
                code => {
                    return Err(AllocError::Refused {
                        code,
                        message: refusal.message,
                    });
                }
            }
        }
        Err(AllocError::Spend(
            "the pass kept changing during the atomic debit batch".to_owned(),
        ))
    }

    /// One charge beside the pass where it is now (bn-v362f). When that place
    /// cannot be told, nothing is charged.
    fn charge<T, U: From<T>>(
        &self,
        spend: impl FnOnce(&Path, time::OffsetDateTime) -> Result<T, hallpass::Error>,
    ) -> Result<U, AllocError> {
        let place = self
            .gate
            .pass_place()
            .map_err(|refusal| AllocError::Spend(refusal.message))?;
        spend(&place.path, self.clock.now_utc())
            .map(Into::into)
            .map_err(|error| AllocError::at(&error, &place))
    }

    /// hallpass's warnings with the pass's place as an operator names it.
    fn named(&self, mut warnings: Vec<String>) -> Vec<String> {
        if !warnings.is_empty()
            && let Ok(place) = self.gate.pass_place()
        {
            for warning in &mut warnings {
                *warning = place.name_in(warning);
            }
        }
        warnings
    }

    /// An error of the broker, which knows the pass by the path of the start.
    fn failed(&self, error: &hallpass::Error) -> AllocError {
        AllocError::from_hallpass(error, &self.pass)
    }

    /// bn-6e58: the target a dedicated debit records for `destination`: an
    /// IP literal the pass in force permits with no name. A host name is
    /// resolved only later (the connector asks the gate about every
    /// address), and a destination that lists names wants the name: both
    /// are debited with no target, the gate's checks unchanged.
    fn target_of(&self, destination: &teapot_core::flow::Destination) -> Option<Target> {
        let ip: std::net::IpAddr = destination.host.parse().ok()?;
        let target = Target::tcp(ip.to_canonical(), destination.port).ok()?;
        let pass = self.gate.current_pass()?;
        matches!(
            pass.pass
                .permits(&target, self.clock.now_utc(), time::Duration::ZERO),
            hallpass::Decision::Allowed { .. }
        )
        .then_some(target)
    }

    /// Asks the gate to re-read the pass now and the stop controller to act
    /// on a stop it latched.
    ///
    /// # Errors
    ///
    /// [`AllocError::Stopped`] when a pass stop is latched now.
    fn judge_pass(&self) -> Result<(), AllocError> {
        let hook = self.on_change.get();
        let _ = watch::judge_now(&self.gate, &mut |recheck| {
            if let Some(hook) = hook {
                (hook.0)(recheck);
            }
            ControlFlow::Continue(())
        });
        self.stop.sync();
        match self.gate.latched_stop() {
            Some(stop) => Err(AllocError::Stopped(StopRefused {
                reason: StopReason::of_gate_stop(&stop),
                refusal: Box::new(stop.refusal.clone()),
                resumable: stop.resumable,
            })),
            None => Ok(()),
        }
    }
}

enum Mode {
    /// Unmetered, with access to past receipts.
    Off(Arc<dyn Spender>),
    /// Units come from the meter, spent on the thread or the caller.
    On {
        meter: Arc<Meter>,
        thread: Option<SpendThread>,
    },
}

/// The engine's request allocator (module docs). Clone it freely; clones
/// share state.
#[derive(Clone)]
pub struct Allocator {
    mode: Arc<Mode>,
}

impl std::fmt::Debug for Allocator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Allocator")
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

impl Allocator {
    /// An allocator that meters nothing: no pass, or no `requests` ceiling.
    #[must_use]
    pub fn off() -> Self {
        Self::off_with(Arc::new(HallpassSpender))
    }

    fn off_with(spender: Arc<dyn Spender>) -> Self {
        Self {
            mode: Arc::new(Mode::Off(spender)),
        }
    }

    /// The engine's allocator (start-up): `hallpass::spend` on its own
    /// thread when the pass loaded at start has a `requests` ceiling, else
    /// [`Allocator::off`]. If the thread cannot start, spends run on the
    /// caller (slower, still correct) and a warning says so.
    #[must_use]
    pub fn start(gate: &Gate, stop: &StopController, clock: &SharedClock) -> Self {
        let spender: Arc<dyn Spender> = Arc::new(HallpassSpender);
        Self::with(gate, stop, clock, spender, SpendOn::Thread)
    }

    /// An allocator over `gate`'s start pass with a given spender, spending
    /// where `on` says. Only receipt lookups use `spender` when there is
    /// no start pass or it has no `requests` ceiling.
    #[must_use]
    pub fn with(
        gate: &Gate,
        stop: &StopController,
        clock: &SharedClock,
        spender: Arc<dyn Spender>,
        on: SpendOn,
    ) -> Self {
        let Some(start) = gate.start_pass() else {
            return Self::off_with(spender);
        };
        let Some(&total) = start.pass.ceilings.get(COUNTER) else {
            tracing::info!("the pass sets no `requests` ceiling: no request units are spent");
            return Self::off_with(spender);
        };
        let spent = gate.broker().map_or_else(
            || {
                let place = gate.pass_place().ok()?;
                crate::gate::load::tally_at(&place.path, start.digest)
                    .map(|tally| tally.spent(COUNTER))
            },
            |broker| broker.counter_spent(&start, COUNTER).ok().flatten(),
        );
        let meter = Arc::new(Meter {
            pass: start.path.clone(),
            book: Mutex::new(Book::new(total, spent)),
            spending: Mutex::new(()),
            spender,
            gate: gate.clone(),
            stop: stop.clone(),
            clock: clock.clone(),
            on_change: OnceLock::new(),
        });
        let thread = match on {
            SpendOn::Caller => None,
            SpendOn::Thread => match SpendThread::start(Arc::clone(&meter)) {
                Ok(thread) => Some(thread),
                Err(error) => {
                    tracing::warn!(error = %error, "the spend thread did not start; request blocks are spent on the caller");
                    None
                }
            },
        };
        Self {
            mode: Arc::new(Mode::On { meter, thread }),
        }
    }

    /// Sets what runs after a recheck that a block spend forced changed
    /// something: the same flush the watch's timer runs (bn-1pcz). The first
    /// call wins; nothing when requests are not metered.
    pub fn on_pass_change(&self, hook: impl Fn(&Recheck) + Send + Sync + 'static) {
        if let Mode::On { meter, .. } = &*self.mode {
            let _ = meter.on_change.set(PassChanged(Box::new(hook)));
        }
    }

    /// Whether requests are metered (the pass has a `requests` ceiling).
    #[must_use]
    pub fn is_metered(&self) -> bool {
        matches!(*self.mode, Mode::On { .. })
    }

    /// Reserves `draw.units` units, all or none, before anything is
    /// resolved or dialled. Units in hand are taken at once; otherwise the
    /// spend thread draws a block (module docs). A draw of 0 units, or any
    /// draw when nothing is metered, returns at once and spends nothing.
    ///
    /// # Errors
    ///
    /// [`AllocError`]; nothing was handed out, and nothing may be sent.
    pub async fn reserve(&self, cx: &Cx, draw: Draw) -> Result<Units, AllocError> {
        let n = draw.units;
        let (meter, thread) = match &*self.mode {
            Mode::Off(_) => {
                return Ok(Units {
                    left: n,
                    meter: None,
                    dedicated: false,
                });
            }
            Mode::On { meter, thread } => (meter, thread),
        };
        let granted = || Units {
            left: n,
            meter: Some(Arc::clone(meter)),
            dedicated: false,
        };
        if n == 0 || meter.book().take(n) {
            return Ok(granted());
        }
        // The worker may outlive its caller. Bind any ceiling stop to the
        // job's life ticket before handing off the reservation.
        let job = draw.job.and_then(|job| meter.stop.job_stop_scope(job));
        let Some(thread) = thread else {
            return meter.fill(n, job).map(|()| granted());
        };
        let (tx, mut rx) = oneshot::channel();
        thread.submit(thread::Job::Fill(thread::Request {
            wanted: n,
            job,
            reply: tx,
        }))?;
        match rx.recv(cx).await {
            Ok(Ok(())) => Ok(granted()),
            Ok(Err(error)) => Err(error),
            // The thread gives the units back if it grants them later.
            Err(oneshot::RecvError::Cancelled) => Err(AllocError::Cancelled),
            Err(_) => Err(AllocError::Closed),
        }
    }

    /// bn-6e58: one unit for the next request of the referenced send
    /// `units`, to `destination`, as its own hallpass debit (module docs),
    /// written to the send's record before it is returned. Called where
    /// [`Self::reserve`] would be, after every other check. When nothing is
    /// metered, nothing is debited (the send's record says why).
    ///
    /// # Errors
    ///
    /// [`AllocError`]; nothing may be sent. [`AllocError::Unrecorded`]: the
    /// debit was made and the record could not take it.
    pub async fn dedicated(
        &self,
        cx: &Cx,
        units: &Dedicated,
        destination: &teapot_core::flow::Destination,
    ) -> Result<Units, AllocError> {
        let Mode::On { meter, thread } = &*self.mode else {
            return Ok(Units {
                left: 1,
                meter: None,
                dedicated: true,
            });
        };
        let Some(n) = units.take() else {
            return Err(AllocError::Spend(
                "a referenced job exhausted its request ordinal space".to_owned(),
            ));
        };
        units
            .attempting(cx, n)
            .await
            .map_err(AllocError::Unrecorded)?;
        let Some(caller_ref) = units.derived(n) else {
            return Err(AllocError::Spend(format!(
                "one referenced send asked for more than {} request units",
                dedicated::MAX_ORDINAL + 1
            )));
        };
        let target = meter.target_of(destination);
        let result = match thread {
            None => meter.debit(&caller_ref, units.note(), target),
            Some(thread) => {
                let (tx, mut rx) = oneshot::channel();
                thread.submit(thread::Job::Debit(thread::Debit {
                    caller_ref: caller_ref.clone(),
                    note: units.note(),
                    target,
                    reply: tx,
                }))?;
                match rx.recv(cx).await {
                    Ok(result) => result,
                    Err(oneshot::RecvError::Cancelled) => Err(AllocError::Cancelled),
                    Err(_) => Err(AllocError::Closed),
                }
            }
        };
        if let (Err(AllocError::CeilingReached { message }), Some(job)) = (&result, units.job()) {
            meter
                .stop
                .stop_job(job, StopReason::CeilingReached, message.clone());
        }
        let debited = result?;
        let charge = dedicated::DedicatedCharge {
            n,
            reference: caller_ref,
            seq: debited.seq,
            digest: debited.digest,
            amount: 1,
            target: debited.target,
        };
        units
            .log(cx, charge)
            .await
            .map_err(AllocError::Unrecorded)?;
        Ok(Units {
            left: 1,
            meter: Some(Arc::clone(meter)),
            dedicated: true,
        })
    }

    /// Atomically debits `destinations.len()` units for a compound
    /// referenced job and returns them as one owned reservation.
    ///
    /// The job's durable high-water is synced before Hallpass sees the
    /// batch. Every committed receipt is then recorded before any unit is
    /// returned, so a record failure or cancellation sends nothing and job
    /// lookup can recover the complete charged range.
    ///
    /// # Errors
    ///
    /// The ordinal range or durable intent cannot be reserved, Hallpass
    /// refuses or cannot decide the whole batch, the waiter is cancelled,
    /// or a committed charge cannot be recorded.
    pub async fn dedicated_batch(
        &self,
        cx: &Cx,
        units: &Dedicated,
        destinations: &[Option<&teapot_core::flow::Destination>],
    ) -> Result<Units, AllocError> {
        let count = destinations.len();
        let count = u64::try_from(count).map_err(|_| {
            AllocError::Spend("an atomic referenced-unit batch is too large".to_owned())
        })?;
        if count == 0 {
            return Ok(Units {
                left: 0,
                meter: None,
                dedicated: true,
            });
        }
        let Mode::On { meter, thread } = &*self.mode else {
            return Ok(Units {
                left: count,
                meter: None,
                dedicated: true,
            });
        };
        let batch_len = usize::try_from(count).map_err(|_| {
            AllocError::Spend("an atomic referenced-unit batch is too large".to_owned())
        })?;
        let Some(ordinals) = units.take_many(batch_len) else {
            return Err(AllocError::Spend(
                "a referenced job exhausted its request ordinal space".to_owned(),
            ));
        };
        let Some(&high) = ordinals.last() else {
            return Err(AllocError::Spend(
                "an atomic referenced-unit batch reserved no ordinal".to_owned(),
            ));
        };
        units
            .attempting(cx, high)
            .await
            .map_err(AllocError::Unrecorded)?;
        let caller_refs: Vec<String> = ordinals
            .iter()
            .map(|&n| {
                units.derived(n).ok_or_else(|| {
                    AllocError::Spend("a referenced batch has an invalid ordinal".to_owned())
                })
            })
            .collect::<Result<_, _>>()?;
        let targets: Vec<Option<Target>> = destinations
            .iter()
            .map(|destination| destination.and_then(|destination| meter.target_of(destination)))
            .collect();
        let result = match thread {
            None => meter.debit_batch(&caller_refs, units.note(), &targets),
            Some(thread) => {
                let (tx, mut rx) = oneshot::channel();
                thread.submit(thread::Job::DebitBatch(thread::DebitBatch {
                    caller_refs: caller_refs.clone(),
                    note: units.note(),
                    targets: targets.clone(),
                    reply: tx,
                }))?;
                match rx.recv(cx).await {
                    Ok(result) => result,
                    Err(oneshot::RecvError::Cancelled) => Err(AllocError::Cancelled),
                    Err(_) => Err(AllocError::Closed),
                }
            }
        };
        if let (Err(AllocError::CeilingReached { message }), Some(job)) = (&result, units.job()) {
            meter
                .stop
                .stop_job(job, StopReason::CeilingReached, message.clone());
        }
        let debited = result?;
        if debited.len() != ordinals.len() {
            return Err(AllocError::Spend(
                "an atomic referenced-unit batch returned an unexpected unit count".to_owned(),
            ));
        }
        for ((n, reference), debit) in ordinals.into_iter().zip(caller_refs).zip(debited) {
            units
                .log(
                    cx,
                    dedicated::DedicatedCharge {
                        n,
                        reference,
                        seq: debit.seq,
                        digest: debit.digest,
                        amount: 1,
                        target: debit.target,
                    },
                )
                .await
                .map_err(AllocError::Unrecorded)?;
        }
        Ok(Units {
            left: count,
            meter: Some(Arc::clone(meter)),
            dedicated: true,
        })
    }

    /// bn-6e58: reads dedicated debit receipts from the state directory
    /// configured at startup, even if the current run is unmetered.
    #[must_use]
    pub fn spender(&self) -> Arc<dyn Spender> {
        match &*self.mode {
            Mode::On { meter, .. } => Arc::clone(&meter.spender),
            Mode::Off(spender) => Arc::clone(spender),
        }
    }

    /// At engine start, before anything can reserve: takes over the units
    /// earlier engines of `project` drew for the pass at `pass` (with `id`)
    /// and never used (bn-isq4, module docs). The note is rewritten without
    /// them and synced first ([`stranded::take`]); only then are they put in
    /// hand. Returns the units put in hand. Nothing, and the note left as
    /// it is, when requests are not metered or the ledger could not be read
    /// (the stop then notes only what is in hand: those units are lost,
    /// never used twice). If the note cannot be rewritten, its units are
    /// not used and are counted `unused`, to be noted again at stop.
    pub fn take_over_noted(&self, project: &ProjectDir, pass: &Path, id: &str) -> u64 {
        let Mode::On { meter, .. } = &*self.mode else {
            return 0;
        };
        if !meter.book().ledger_known() {
            return 0;
        }
        match stranded::take(project, pass, id) {
            Ok(0) => 0,
            Ok(units) => {
                let carried = meter.book().carry(units);
                tracing::info!(
                    noted = units,
                    carried,
                    "request units an earlier engine drew and never used are in hand"
                );
                carried
            }
            Err(error) => {
                tracing::warn!(%error, "the unused request units are not used by this engine");
                meter.book().set_stranded(error.units);
                0
            }
        }
    }

    /// Records `n` units earlier engines of this project drew for this pass
    /// and never used, which this engine does not use, so `spent` does not
    /// count them ([`Allocator::take_over_noted`] when the note cannot be
    /// rewritten). Nothing when requests are not metered.
    pub fn note_unused(&self, n: u64) {
        if let Mode::On { meter, .. } = &*self.mode {
            meter.book().set_stranded(n);
        }
    }

    /// At engine stop, once nothing can reserve any more: the units no
    /// request used (those still in hand, carried ones included, and any
    /// noted units this engine did not take), for [`stranded::write`].
    /// `None` when nothing is metered.
    #[must_use]
    pub fn unused_at_stop(&self) -> Option<u64> {
        self.status().map(|s| s.unused + s.in_hand)
    }

    /// Units teapot can still send, or `None` when nothing is metered or
    /// the ledger has not been read yet.
    #[must_use]
    pub fn left(&self) -> Option<u64> {
        self.status().and_then(|s| s.left)
    }

    /// The remaining units for status, or `None` when nothing is metered.
    #[must_use]
    pub fn status(&self) -> Option<RequestsStatus> {
        match &*self.mode {
            Mode::Off(_) => None,
            Mode::On { meter, .. } => Some(meter.book().status()),
        }
    }
}

/// One unit of `charge` with teapot's `note`, checked against the pass bytes
/// of `digest` when given. No target, no caller reference, and a zero
/// duration: the unit is for "now".
fn unit_request(charge: Charge, note: &str, digest: Option<hallpass::Digest>) -> SpendRequest {
    let request = SpendRequest::new(charge).note(note);
    match digest {
        Some(digest) => request.digest(digest),
        None => request,
    }
}

/// bn-6e58: one unit of `requests` under `caller_ref`, refused when the
/// reference was used before. A `target` is checked against the pass and
/// recorded in the receipt.
fn referenced_request(
    caller_ref: &str,
    note: &str,
    target: Option<Target>,
    digest: Option<hallpass::Digest>,
) -> SpendRequest {
    let request = unit_request(Charge::new(COUNTER, 1), note, digest)
        .caller_ref(caller_ref)
        .require_new_ref();
    match target {
        Some(target) => request.to(target),
        None => request,
    }
}
