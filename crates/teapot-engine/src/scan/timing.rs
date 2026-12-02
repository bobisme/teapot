//! The timing lane's measurement: `ctx:timing` (plan 9.2; m5-plan-fixes
//! fixes 11 and 12).
//!
//! `ctx:timing{ control = p0, delays = { {p1, s1}, {p2, s2} } }` confirms a
//! suspected delay **alone**. The engine side
//! (`crate::lua::ops::check`) takes the host's exclusive timing lane
//! ([`crate::jobs::JobRef::timing_lane`], bn-2umc: every job's other
//! requests to the host wait, one probe at a time), then drives a
//! [`Measurement`] here: it asks for the next probe, sends it through the
//! lane's admission and the session sender (never retried), and records
//! the answer time. This module holds no I/O, so the same code is driven by
//! the engine and, in the lab, by a simulated host over a hundred seeds.
//!
//! # The measurement
//!
//! 1. **Latency**: [`LATENCY_SAMPLES`] controls give the host's own answer
//!    time: the median and the spread (largest minus smallest) of every
//!    control taken.
//! 2. The **tolerance** is the spread, at least [`MIN_TOLERANCE`] and at
//!    least a quarter of the shorter delay ([`RELATIVE_TOLERANCE`]: three or
//!    four controls can underestimate a noisy host's spread). The
//!    smaller delay must be at least twice the tolerance, and the two
//!    delays at least twice the tolerance apart; otherwise the host's own
//!    noise could explain the difference and the verdict is
//!    `inconclusive` (`spread-too-wide`, `delays-too-close`) without one
//!    delay payload sent.
//! 3. **Rounds**: a control and the two delays in a seeded random order,
//!    [`ROUNDS`] times. A round passes when each delay's answer exceeds the
//!    reference (the median of every control taken, this round's
//!    included) by at least its asked delay minus the tolerance, and the
//!    longer delay
//!    exceeds the shorter by at least their difference minus the
//!    tolerance (they order correctly). The first round that fails ends
//!    the measurement: `not-confirmed`.
//! 4. **Relayed traffic** cannot be held (the proxy cannot hold a browser).
//!    The lane counts relayed requests to the host; a phase (the latency
//!    controls or a round) during which the count rose is discarded and
//!    taken again, once per measurement ([`REPEATS`]). A phase still
//!    disturbed after that is kept, and a confirmation then has confidence
//!    `tentative` instead of `firm`; the detail says how many phases were
//!    disturbed. Passthrough `CONNECT` tunnels are not counted as relayed
//!    traffic (the lane sees only requests through `relay::http1`): the
//!    detail says so.
//! 5. Every answer must be a whole answer: a challenged or egress-blocked
//!    answer is never a timing (`inconclusive`, `blocked`), nor is a probe
//!    with no whole answer (`no-answer`: a peer that never answers, answers
//!    slowly for ever or closes mid-answer ends at the probe's wait) or a
//!    lane that ran out (`lane-expired`). A refusal is `refused` with its
//!    word.
//!
//! At most [`PROBES`] requests: 3 controls, 2 rounds of 3, and one repeated
//! phase of at most 3. The scan's estimate counts that much for every work
//! item of a check that declares `timing = true` (`CheckReg::spec`), and
//! the run's timing allowance holds it.
//!
//! # Bounds
//!
//! A delay is above 0 and at most [`MAX_DELAY`] (10 s); a probe waits at
//! most its delay plus [`SLACK`] for its answer head and between body
//! reads, never more than the proxy's configured response timeout, and is
//! cut [`GRACE`] after that whatever the peer does; the lane is asked for
//! [`hold_for`] (never more than the lane's own 60 s cap). So one
//! `ctx:timing` holds a host for at most a minute and sends at most twelve
//! requests to it.
//!
//! Owner: bn-bgg0 (M5, notes/m5-layout.md).

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::time::Duration;

use serde_json::{Value, json};

use teapot_lua::api::check_ctx::{CheckResponse, ResponseClass, TimingResult};

use crate::jobs::lanes::MAX_HOLD;

/// The longest delay a check may ask for.
pub const MAX_DELAY: Duration = teapot_lua::api::check_ctx::MAX_TIMING_DELAY;

/// Controls of the latency phase.
pub const LATENCY_SAMPLES: usize = 3;

/// Rounds of a control and the two delays.
pub const ROUNDS: usize = 2;

/// Phases a measurement may take again because relayed traffic shared the
/// host.
pub const REPEATS: u32 = 1;

/// The most requests one measurement sends.
pub const PROBES: u32 = teapot_lua::api::check_ctx::TIMING_PROBES;

/// The requests of a measurement with no repeat: what a run's allowance
/// must hold before the lane is taken.
pub const BASE_PROBES: u32 = 9;

/// The least tolerance, whatever the host's spread.
pub const MIN_TOLERANCE: Duration = Duration::from_millis(50);

/// The tolerance is at least the shorter delay divided by this.
///
/// A few controls can underestimate a noisy host's spread, and a delay
/// probe that drew the host's fastest answer must still count.
pub const RELATIVE_TOLERANCE: u32 = 4;

/// What a probe waits beyond its asked delay.
pub const SLACK: Duration = Duration::from_secs(5);

/// After its wait, a probe is cut this much later whatever the peer does
/// (a body that drips for ever).
pub const GRACE: Duration = Duration::from_secs(1);

/// What the detail says of traffic the lane does not see.
pub const NOT_SEEN: &str =
    "passthrough CONNECT tunnels to the host are not counted as relayed traffic";

/// One probe: the control, or delay `i` (as the check gave them).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// The payload that asks for no delay.
    Control,
    /// Delay 0 or 1.
    Delay(usize),
}

/// Why a measurement stopped before its verdict could be judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Interrupted {
    /// A challenged or egress-blocked answer: never a timing.
    Blocked,
    /// No whole answer within the probe's wait.
    NoAnswer,
    /// The lane ran out (its hold ended).
    LaneExpired,
    /// A probe was refused: the word.
    Refused(String),
}

impl Interrupted {
    /// The reason word.
    #[must_use]
    pub fn word(&self) -> &str {
        match self {
            Self::Blocked => "blocked",
            Self::NoAnswer => "no-answer",
            Self::LaneExpired => crate::jobs::lanes::LANE_EXPIRED,
            Self::Refused(word) => word,
        }
    }
}

/// The verdict's kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Every round passed.
    Confirmed,
    /// A round failed.
    NotConfirmed,
    /// The host's noise or an interrupted probe leaves no answer.
    Inconclusive,
    /// A probe was refused.
    Refused,
}

impl Outcome {
    /// The stable word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::NotConfirmed => "not-confirmed",
            Self::Inconclusive => "inconclusive",
            Self::Refused => "refused",
        }
    }
}

/// What a measurement concluded, with the numbers it used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// The kind.
    pub outcome: Outcome,
    /// Why it is not confirmed (a word), or `None`.
    pub reason: Option<String>,
    /// In words, with the numbers.
    pub message: String,
    /// A confirmation that kept a phase relayed traffic disturbed.
    pub tentative: bool,
    /// The numbers (module doc), JSON.
    pub detail: Value,
}

/// One kept round: the answer times.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Round {
    control: Duration,
    delays: [Duration; 2],
    disturbed: bool,
}

/// One round judged.
struct Judged {
    reference: Duration,
    needed: [Duration; 2],
    ok: [bool; 2],
    order_ok: bool,
}

impl Judged {
    const fn passed(&self) -> bool {
        self.ok[0] && self.ok[1] && self.order_ok
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Latency,
    Round,
}

/// A measurement in progress (module doc). Drive it with [`Self::next`]
/// and [`Self::record`] (or [`Self::interrupt`]) until `next` gives
/// `None`, then read [`Self::verdict`].
#[derive(Debug, Clone)]
pub struct Measurement {
    delays: [Duration; 2],
    seed: u64,
    /// Requests it may send (at most [`PROBES`]).
    allowance: u32,
    phase: Option<Phase>,
    queue: VecDeque<Probe>,
    asked: Option<Probe>,
    taken: Vec<(Probe, Duration)>,
    taken_disturbed: bool,
    latency: Vec<Duration>,
    rounds: Vec<Round>,
    repeats_left: u32,
    disturbed: u32,
    kept_disturbed: bool,
    started: u64,
    sent: u32,
    interrupted: Option<Interrupted>,
}

impl Measurement {
    /// A measurement of `delays` (as the check gave them), its round
    /// orders drawn from `seed`, sending at most `allowance` requests
    /// (capped at [`PROBES`]; below [`BASE_PROBES`] it never confirms).
    #[must_use]
    pub fn new(delays: [Duration; 2], seed: u64, allowance: u32) -> Self {
        Self {
            delays,
            seed,
            allowance: allowance.min(PROBES),
            phase: None,
            queue: VecDeque::new(),
            asked: None,
            taken: Vec::new(),
            taken_disturbed: false,
            latency: Vec::new(),
            rounds: Vec::new(),
            repeats_left: REPEATS,
            disturbed: 0,
            kept_disturbed: false,
            started: 0,
            sent: 0,
            interrupted: None,
        }
    }

    /// Requests sent so far.
    #[must_use]
    pub const fn sent(&self) -> u32 {
        self.sent
    }

    /// The next probe to send, or `None`: the measurement is over.
    pub fn next_probe(&mut self) -> Option<Probe> {
        if self.interrupted.is_some() || self.sent >= self.allowance {
            return None;
        }
        if self.queue.is_empty() && self.phase.is_none() {
            if self.latency.len() < LATENCY_SAMPLES {
                self.start(Phase::Latency);
            } else if self.rounds.len() < ROUNDS && self.ends_early().is_none() {
                self.start(Phase::Round);
            } else {
                return None;
            }
        }
        let probe = self.queue.pop_front()?;
        self.asked = Some(probe);
        Some(probe)
    }

    fn start(&mut self, phase: Phase) {
        let size = match phase {
            Phase::Latency => LATENCY_SAMPLES,
            Phase::Round => 3,
        };
        // A phase that does not fit the allowance is not begun.
        if self.sent + u32::try_from(size).unwrap_or(u32::MAX) > self.allowance {
            return;
        }
        self.phase = Some(phase);
        self.taken.clear();
        self.taken_disturbed = false;
        self.queue = match phase {
            Phase::Latency => std::iter::repeat_n(Probe::Control, LATENCY_SAMPLES).collect(),
            Phase::Round => shuffled(self.seed, self.started).into_iter().collect(),
        };
        self.started += 1;
    }

    /// Records the answer time of the probe [`Self::next`] gave;
    /// `disturbed`: relayed traffic reached the host while it was in
    /// flight.
    pub fn record(&mut self, elapsed: Duration, disturbed: bool) {
        let (Some(probe), Some(phase)) = (self.asked.take(), self.phase) else {
            return;
        };
        self.sent += 1;
        self.taken.push((probe, elapsed));
        self.taken_disturbed |= disturbed;
        if !self.queue.is_empty() {
            return;
        }
        self.phase = None;
        // A repeat must leave room for every phase still to come.
        let still = match phase {
            Phase::Latency => ROUNDS * 3,
            Phase::Round => ROUNDS.saturating_sub(self.rounds.len() + 1) * 3,
        };
        let needs = u32::try_from(self.taken.len() + still).unwrap_or(u32::MAX);
        let can_repeat = self.repeats_left > 0 && self.sent + needs <= self.allowance;
        if self.taken_disturbed {
            self.disturbed += 1;
            if can_repeat {
                self.repeats_left -= 1;
                return;
            }
            self.kept_disturbed = true;
        }
        match phase {
            Phase::Latency => self.latency = self.taken.iter().map(|(_, e)| *e).collect(),
            Phase::Round => {
                let at = |p: Probe| {
                    self.taken
                        .iter()
                        .find(|(q, _)| *q == p)
                        .map_or(Duration::ZERO, |(_, e)| *e)
                };
                self.rounds.push(Round {
                    control: at(Probe::Control),
                    delays: [at(Probe::Delay(0)), at(Probe::Delay(1))],
                    disturbed: self.taken_disturbed,
                });
            }
        }
    }

    /// The probe [`Self::next`] gave was not answered as a timing (it was
    /// sent unless `reason` is a refusal): the measurement ends.
    pub fn interrupt(&mut self, reason: Interrupted) {
        if self.asked.take().is_some() && !matches!(reason, Interrupted::Refused(_)) {
            self.sent += 1;
        }
        self.queue.clear();
        self.phase = None;
        self.interrupted = Some(reason);
    }

    /// Every control kept: the latency phase's and each round's.
    fn controls(&self) -> Vec<Duration> {
        let mut all = self.latency.clone();
        all.extend(self.rounds.iter().map(|r| r.control));
        all
    }

    /// The median and the spread of the controls.
    fn latency_of(&self) -> (Duration, Duration) {
        let mut all = self.controls();
        all.sort_unstable();
        let (Some(first), Some(last)) = (all.first(), all.last()) else {
            return (Duration::ZERO, Duration::ZERO);
        };
        let n = all.len();
        let median = if n % 2 == 1 {
            all[n / 2]
        } else {
            (all[n / 2 - 1] + all[n / 2]) / 2
        };
        (median, last.saturating_sub(*first))
    }

    fn tolerance(&self) -> Duration {
        let (small, _) = self.order();
        self.latency_of()
            .1
            .max(MIN_TOLERANCE)
            .max(self.delays[small] / RELATIVE_TOLERANCE)
    }

    /// The smaller and the larger delay's index.
    const fn order(&self) -> (usize, usize) {
        if self.delays[0].as_nanos() <= self.delays[1].as_nanos() {
            (0, 1)
        } else {
            (1, 0)
        }
    }

    /// Why the host's noise rules out these delays, if it does.
    fn too_noisy(&self) -> Option<(&'static str, String)> {
        let tolerance = self.tolerance();
        let (small, large) = self.order();
        let (s, l) = (self.delays[small], self.delays[large]);
        if s < tolerance * 2 {
            return Some((
                "spread-too-wide",
                format!(
                    "the host's answer times spread over {} ms, so a delay must be at least {} ms to tell; the shorter delay asked is {} ms",
                    ms(self.latency_of().1),
                    ms(tolerance * 2),
                    ms(s)
                ),
            ));
        }
        if l.saturating_sub(s) < tolerance * 2 {
            return Some((
                "delays-too-close",
                format!(
                    "the two delays are {} ms apart; with this host's spread they must be at least {} ms apart",
                    ms(l.saturating_sub(s)),
                    ms(tolerance * 2)
                ),
            ));
        }
        None
    }

    fn judge(&self, round: &Round) -> Judged {
        let tolerance = self.tolerance();
        let (median, _) = self.latency_of();
        let reference = median;
        let needed = self.delays.map(|d| reference + d.saturating_sub(tolerance));
        let ok = [round.delays[0] >= needed[0], round.delays[1] >= needed[1]];
        let (small, large) = self.order();
        let gap = self.delays[large].saturating_sub(self.delays[small]);
        let order_ok = round.delays[large] >= round.delays[small] + gap.saturating_sub(tolerance);
        Judged {
            reference,
            needed,
            ok,
            order_ok,
        }
    }

    /// Why the measurement ends before its last round, if it does.
    fn ends_early(&self) -> Option<(Outcome, &'static str, String)> {
        if self.latency.len() == LATENCY_SAMPLES
            && let Some((word, why)) = self.too_noisy()
        {
            return Some((Outcome::Inconclusive, word, why));
        }
        for (i, round) in self.rounds.iter().enumerate() {
            let judged = self.judge(round);
            if !judged.passed() {
                let word = if judged.ok.iter().any(|ok| *ok) {
                    "not-scaled"
                } else {
                    "no-delay"
                };
                let why = if word == "no-delay" {
                    format!(
                        "round {}: neither delay exceeded the control by its delay minus {} ms",
                        i + 1,
                        ms(self.tolerance())
                    )
                } else {
                    format!(
                        "round {}: the answers did not scale with the delays asked (each must exceed the control by its delay minus {} ms, the longer after the shorter)",
                        i + 1,
                        ms(self.tolerance())
                    )
                };
                return Some((Outcome::NotConfirmed, word, why));
            }
        }
        None
    }

    /// The verdict (module doc), with the numbers it used.
    #[must_use]
    pub fn verdict(&self) -> Verdict {
        let (outcome, reason, why) = self.outcome();
        let tentative = outcome == Outcome::Confirmed && self.kept_disturbed;
        let (median, spread) = self.latency_of();
        let mut message = format!(
            "timing {}: host latency median {} ms, spread {} ms over {} controls; tolerance {} ms; delays asked {} ms and {} ms",
            outcome.as_str(),
            ms(median),
            ms(spread),
            self.controls().len(),
            ms(self.tolerance()),
            ms(self.delays[0]),
            ms(self.delays[1]),
        );
        if !why.is_empty() {
            let _ = write!(message, ". {why}");
        }
        if self.disturbed > 0 {
            let _ = write!(
                message,
                ". Relayed traffic reached the host during {} phase(s){}",
                self.disturbed,
                if tentative {
                    "; a disturbed phase was kept, so the confirmation is tentative"
                } else {
                    "; each was taken again"
                }
            );
        }
        Verdict {
            outcome,
            reason: reason.map(str::to_owned),
            detail: self.detail(outcome, reason),
            message,
            tentative,
        }
    }

    fn outcome(&self) -> (Outcome, Option<&str>, String) {
        if let Some((outcome, word, why)) = self.ends_early() {
            return (outcome, Some(word), why);
        }
        if let Some(stop) = &self.interrupted {
            let outcome = if matches!(stop, Interrupted::Refused(_)) {
                Outcome::Refused
            } else {
                Outcome::Inconclusive
            };
            let why = match stop {
                Interrupted::Blocked => {
                    "a probe was answered by a challenge (or egress-blocked): never a timing"
                        .to_owned()
                }
                Interrupted::NoAnswer => {
                    "a probe got no whole answer within its wait; it is not sent again".to_owned()
                }
                Interrupted::LaneExpired => {
                    "the timing lane's hold ended before the measurement did".to_owned()
                }
                Interrupted::Refused(word) => format!("a probe was refused ({word})"),
            };
            return (outcome, Some(stop.word()), why);
        }
        if self.latency.len() < LATENCY_SAMPLES || self.rounds.len() < ROUNDS {
            return (
                Outcome::Inconclusive,
                Some("payload-ceiling"),
                format!(
                    "the run's timing allowance ({} requests) ended the measurement",
                    self.allowance
                ),
            );
        }
        (Outcome::Confirmed, None, String::new())
    }

    fn detail(&self, outcome: Outcome, reason: Option<&str>) -> Value {
        let (median, spread) = self.latency_of();
        let rounds: Vec<Value> = self
            .rounds
            .iter()
            .map(|round| {
                let judged = self.judge(round);
                let delays: Vec<Value> = (0..2)
                    .map(|i| {
                        json!({
                            "asked_ms": ms(self.delays[i]),
                            "ms": ms(round.delays[i]),
                            "excess_ms": signed_ms(round.delays[i], judged.reference),
                            "needed_ms": ms(judged.needed[i].saturating_sub(judged.reference)),
                            "ok": judged.ok[i],
                        })
                    })
                    .collect();
                json!({
                    "control_ms": ms(round.control),
                    "reference_ms": ms(judged.reference),
                    "delays": delays,
                    "order_ok": judged.order_ok,
                    "passed": judged.passed(),
                    "disturbed": round.disturbed,
                })
            })
            .collect();
        json!({
            "verdict": outcome.as_str(),
            "reason": reason,
            "delays_ms": [ms(self.delays[0]), ms(self.delays[1])],
            "latency": {
                "median_ms": ms(median),
                "spread_ms": ms(spread),
                "controls": self.controls().len(),
            },
            "tolerance_ms": ms(self.tolerance()),
            "rounds": rounds,
            "sent": self.sent,
            "disturbed": self.disturbed,
            "repeated": self.repeats_left < REPEATS,
            "not_seen": NOT_SEEN,
        })
    }
}

/// Milliseconds, whole.
fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// `a - b` in milliseconds, negative when `b` is larger.
fn signed_ms(a: Duration, b: Duration) -> i64 {
    let a = i64::try_from(a.as_millis()).unwrap_or(i64::MAX);
    let b = i64::try_from(b.as_millis()).unwrap_or(i64::MAX);
    a.saturating_sub(b)
}

/// One step of `SplitMix64`.
const fn splitmix64(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// A round's order: the control and the two delays, shuffled from `seed`
/// and the phase number `n`.
fn shuffled(seed: u64, n: u64) -> [Probe; 3] {
    let mut items = [Probe::Control, Probe::Delay(0), Probe::Delay(1)];
    let mut state = splitmix64(seed ^ n.wrapping_mul(0xD6E8_FEB8_6659_FD93));
    for i in (1..items.len()).rev() {
        state = splitmix64(state);
        let span = u64::try_from(i + 1).unwrap_or(u64::MAX);
        let j = usize::try_from(state % span).unwrap_or(0);
        items.swap(i, j);
    }
    items
}

/// The seed of a measurement: mixed from the run's Lua job id and how many
/// timing probes the run sent before, so two runs differ.
#[must_use]
pub fn seed_of(job: u64, before: u32) -> u64 {
    splitmix64(job ^ (u64::from(before) << 32))
}

/// What a probe asking for `asked` waits for its answer head and between
/// body reads: the delay plus [`SLACK`], at most `cap` (the proxy's
/// response timeout).
#[must_use]
pub fn wait_for(asked: Duration, cap: Duration) -> Duration {
    (asked + SLACK).min(cap)
}

/// The hold a measurement of `delays` asks the lane for: every probe at
/// its longest wait plus [`GRACE`], at most the lane's [`MAX_HOLD`].
#[must_use]
pub fn hold_for(delays: [Duration; 2], cap: Duration) -> Duration {
    let longest = wait_for(delays[0].max(delays[1]), cap) + GRACE;
    longest.saturating_mul(PROBES).min(MAX_HOLD)
}

/// bn-36jp: the hold of a screened measurement: [`hold_for`] and the
/// screen's own wait plus [`GRACE`], at most [`MAX_HOLD`].
#[must_use]
pub fn screened_hold(delays: [Duration; 2], cap: Duration) -> Duration {
    (hold_for(delays, cap) + wait_for(delays[0], cap) + GRACE).min(MAX_HOLD)
}

/// bn-36jp: the verdict of a screen that asked for `delay`.
///
/// `None` when the point is a suspect (an answer that took at least half
/// the delay) and the measurement goes on; otherwise the result the check
/// gets, with the lane let go. The measurement never accepts less than half
/// the shorter delay (a larger tolerance is inconclusive), so a point it
/// could confirm is never screened out.
#[must_use]
pub fn screen_passes(r: &CheckResponse, delay: Duration) -> Option<TimingResult> {
    let threshold = delay / 2;
    let (reason, message) = match r.class {
        ResponseClass::Answered if r.elapsed >= threshold => return None,
        ResponseClass::Answered => (
            "screen-fast",
            format!(
                "the screen answered in {} ms, under half its {} ms delay: not a suspect, nothing measured",
                ms(r.elapsed),
                ms(delay)
            ),
        ),
        ResponseClass::Blocked => (
            "screen-blocked",
            "the screen was challenged: nothing measured".to_owned(),
        ),
        ResponseClass::Unknown => (
            "screen-no-answer",
            "the screen got no answer: nothing measured".to_owned(),
        ),
        ResponseClass::Refused => (
            "screen-refused",
            "the screen was not sent: nothing measured".to_owned(),
        ),
    };
    Some(TimingResult {
        verdict: TimingResult::NOT_SUSPECTED.to_owned(),
        detail: json!({
            "verdict": TimingResult::NOT_SUSPECTED,
            "reason": reason,
            "screen_ms": ms(r.elapsed),
            "threshold_ms": ms(threshold),
        }),
        reason: Some(reason.to_owned()),
        message,
        confidence: None,
        evidence: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    /// Drives a measurement against a host answering `base(i)` plus the
    /// asked delay (when `honours`); the verdict and the probes sent.
    fn drive(
        delays: [Duration; 2],
        honours: bool,
        mut base: impl FnMut(u64) -> Duration,
        mut disturbed: impl FnMut(u32) -> bool,
    ) -> (Verdict, Vec<Probe>) {
        let mut m = Measurement::new(delays, 7, PROBES);
        let mut sent = Vec::new();
        let mut i = 0;
        while let Some(p) = m.next_probe() {
            let extra = match p {
                Probe::Delay(d) if honours => delays[d],
                _ => Duration::ZERO,
            };
            m.record(base(i) + extra, disturbed(m.sent()));
            sent.push(p);
            i += 1;
        }
        (m.verdict(), sent)
    }

    #[test]
    fn a_steady_sleeper_confirms_in_nine_probes() {
        let (v, sent) = drive([300 * MS, 600 * MS], true, |_| 5 * MS, |_| false);
        assert_eq!(v.outcome, Outcome::Confirmed, "{}", v.message);
        assert!(!v.tentative);
        assert_eq!(sent.len(), 9);
        assert_eq!(v.detail["tolerance_ms"], 75, "a quarter of 300 ms");
        assert_eq!(v.detail["rounds"].as_array().map(Vec::len), Some(2));
    }

    #[test]
    fn a_steady_host_that_ignores_the_payload_is_not_confirmed_after_one_round() {
        let (v, sent) = drive([300 * MS, 600 * MS], false, |_| 5 * MS, |_| false);
        assert_eq!(v.outcome, Outcome::NotConfirmed);
        assert_eq!(v.reason.as_deref(), Some("no-delay"));
        assert_eq!(sent.len(), 6, "the second round is never sent");
    }

    #[test]
    fn delays_inside_the_spread_are_inconclusive_before_any_delay_is_sent() {
        let (v, sent) = drive(
            [200 * MS, 400 * MS],
            true,
            |i| [100, 400, 250][usize::try_from(i % 3).unwrap_or(0)] * MS,
            |_| false,
        );
        assert_eq!(v.outcome, Outcome::Inconclusive);
        assert_eq!(v.reason.as_deref(), Some("spread-too-wide"));
        assert_eq!(sent, [Probe::Control; 3]);
    }

    #[test]
    fn a_disturbed_phase_is_taken_again_once_then_kept_as_tentative() {
        // Only the first phase disturbed: taken again, firm.
        let (v, sent) = drive([300 * MS, 600 * MS], true, |_| 5 * MS, |n| n == 1);
        assert_eq!(v.outcome, Outcome::Confirmed);
        assert!(!v.tentative);
        assert_eq!(sent.len(), 12);
        assert_eq!(v.detail["disturbed"], 1);
        assert_eq!(v.detail["repeated"], true);
        // Every phase disturbed: one repeat, then kept; tentative.
        let (v, sent) = drive([300 * MS, 600 * MS], true, |_| 5 * MS, |_| true);
        assert_eq!(v.outcome, Outcome::Confirmed);
        assert!(v.tentative, "{}", v.message);
        assert_eq!(sent.len(), 12);
        assert!(v.message.contains("tentative"), "{}", v.message);
    }

    #[test]
    fn an_allowance_too_small_for_a_repeat_keeps_the_disturbed_phase() {
        let mut m = Measurement::new([300 * MS, 600 * MS], 1, BASE_PROBES);
        while let Some(p) = m.next_probe() {
            let extra = match p {
                Probe::Delay(d) => [300 * MS, 600 * MS][d],
                Probe::Control => Duration::ZERO,
            };
            m.record(5 * MS + extra, true);
        }
        assert_eq!(m.sent(), BASE_PROBES);
        let v = m.verdict();
        assert_eq!(v.outcome, Outcome::Confirmed);
        assert!(v.tentative);
    }

    #[test]
    fn an_interrupted_probe_ends_the_measurement() {
        for (stop, outcome, word) in [
            (Interrupted::Blocked, Outcome::Inconclusive, "blocked"),
            (Interrupted::NoAnswer, Outcome::Inconclusive, "no-answer"),
            (
                Interrupted::Refused("out-of-scope".to_owned()),
                Outcome::Refused,
                "out-of-scope",
            ),
        ] {
            let mut m = Measurement::new([300 * MS, 600 * MS], 1, PROBES);
            assert_eq!(m.next_probe(), Some(Probe::Control));
            m.record(5 * MS, false);
            assert!(m.next_probe().is_some());
            m.interrupt(stop);
            assert_eq!(m.next_probe(), None);
            let v = m.verdict();
            assert_eq!((v.outcome, v.reason.as_deref()), (outcome, Some(word)));
        }
    }

    #[test]
    fn rounds_are_shuffled_and_hold_every_probe() {
        let mut seen = std::collections::BTreeSet::new();
        for seed in 0..32 {
            let order = shuffled(seed, 0);
            assert!(order.contains(&Probe::Control));
            assert!(order.contains(&Probe::Delay(0)));
            assert!(order.contains(&Probe::Delay(1)));
            seen.insert(format!("{order:?}"));
        }
        assert!(seen.len() > 3, "{seen:?}");
    }

    #[test]
    fn the_probe_counts_add_up() {
        assert_eq!(
            u32::try_from(LATENCY_SAMPLES + ROUNDS * 3).ok(),
            Some(BASE_PROBES)
        );
        assert_eq!(BASE_PROBES + 3 * REPEATS, PROBES);
    }

    #[test]
    fn the_hold_and_the_waits_are_bounded() {
        let cap = Duration::from_secs(120);
        assert_eq!(wait_for(MAX_DELAY, cap), MAX_DELAY + SLACK);
        assert_eq!(hold_for([MAX_DELAY, MAX_DELAY / 2], cap), MAX_HOLD);
        let two = Duration::from_secs(2);
        assert_eq!(wait_for(Duration::from_millis(600), two), two);
        assert_eq!(hold_for([300 * MS, 600 * MS], two), (two + GRACE) * PROBES);
    }
}
