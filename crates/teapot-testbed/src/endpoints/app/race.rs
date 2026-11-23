//! The race and timing endpoints (plan 12, M5).
//!
//! A one-time coupon that checks, waits, then marks (a window between the
//! two), a safe coupon that is atomic, a jitter endpoint (100 to 400 ms from
//! a seeded sequence) with a parameter that looks injectable, a sleeper that
//! sleeps for an injected `SLEEP(n)`, and a per-user record endpoint for the
//! baseline (`teapot_core::baseline`). Catalogue rows: `EXPECTED`, `CLEAN`
//! and `BASELINE` here; the first two are chained by `crate::catalogue`.
//!
//! Owner: bn-22hg (M5, notes/m5-layout.md).
//!
//! # Everything is simulated
//!
//! This is a deliberately flawed target for tests, on loopback. All state is
//! in memory (one lock, never held across an `await`) and a reset
//! (`POST /app/_reset`) clears it. No command runs, no file is opened from a
//! request, no outbound request is made, and no database exists: `SLEEP(n)`
//! is text this module reads out of a query value and turns into a pause.
//!
//! # Time
//!
//! Every wait is [`Conn::pause`], on the connection's own timer: virtual
//! time under the lab runtime, real time on a socket. Nothing here reads the
//! wall clock. The record endpoint's times come from a per-request step, not
//! from a clock.
//!
//! # The coupon race
//!
//! `POST /app/race/coupon/{id}/redeem` is the flaw. A coupon is made on its
//! first use (any `id` of 1 to 32 letters, digits, `-` or `_`; at most
//! [`MAX_COUPONS`] per kind) and is good once. The handler checks that the
//! coupon is unused, waits [`WINDOW_MS`] (the check-then-use gap; `?window_ms=`
//! sets another, at most [`MAX_WINDOW_MS`]), then marks it used. So:
//!
//! - One request at a time: exactly one `200`, every later one a `409`.
//! - N requests that arrive inside one window (the lab can put them all at
//!   the same virtual instant): all N pass the check, so N `200`s.
//! - A request that arrives after the first one's window has passed gets a
//!   `409`.
//!
//! `POST /app/race/safe-coupon/{id}/redeem` is the control: it checks and
//! marks in one step under the lock and then does the same wait, so it
//! answers exactly one `200` however the requests interleave. The counters
//! are per coupon id (read them at `GET /app/_race/coupon/{id}`), so a test
//! that picks its own id is not touched by another test in the process.
//!
//! # The jitter
//!
//! `GET /app/race/jitter?q=...` answers after a delay of [`JITTER_MIN_MS`] to
//! [`JITTER_MAX_MS`] ms that depends on nothing the client sends: not on `q`,
//! not on `SLEEP(5)` inside it. The delay of the request that takes index `i`
//! (the first request after a reset takes 0, the next 1, and so on, in the
//! order the requests reach the handler) is `jitter_ms(seed, i)` with
//! `seed = seed_for("jitter")` (see [`jitter_ms`] and [`seed_for`]). `GET /app/_race/jitter` shows the seed,
//! the next index and the delays the next requests will get. It is the clean
//! contrast for the sleeper: a timing check must not fire on it.
//!
//! bn-nrr8: `POST /app/_race/jitter?seed=S` picks lab seed `S` for the
//! **lane** of the request's `Host` (each testbed listener is its own
//! `127.0.0.1:PORT`, so its own lane): the jitter requests with that `Host`
//! then get `jitter_ms(seed_for("jitter") ^ S, i)` (the seeds of
//! `teapot-engine/tests/lab/scan_timing.rs`) with their own index from 0,
//! and `GET /app/_race/jitter` with that `Host` shows the lane. So several
//! seeds can be driven at once, one listener each. A `Host` with no lane
//! uses the endpoint's own sequence and index, as before; a reset drops
//! every lane. At most [`MAX_JITTER_LANES`] lanes (another is refused, 429).
//!
//! # The sleeper
//!
//! `GET /app/race/sleep?q=...` really waits when `q` holds `SLEEP(n)`
//! (any letter case, `n` in seconds with an optional fraction, so
//! `x' AND SLEEP(0.2)-- ` waits 200 ms), and not otherwise. The wait is cut
//! to [`MAX_SLEEP`]. Percent escapes and `+` in `q` are decoded first.
//!
//! # The record endpoint (the baseline's case)
//!
//! `GET /app/race/record/{user}` answers the record of `alice`, `bob` or
//! `admin` as JSON. The owner, the item and the amount never change for a
//! user; three fields change on their own:
//!
//! - `fetched_at`, an RFC 3339 time, is [`T0`] plus [`TICK_SECS`] seconds per
//!   step. The first request of a user (step 0) is at `00:00:40`, the second
//!   at `00:01:00`: the minute rolls over between two requests, and every
//!   third request after that rolls it again.
//! - `issued_epoch` is the same instant in epoch seconds, and the response's
//!   `Date` header is that instant too (a real HTTP date, not the clock).
//! - `request_id` is `req-` and the step divided by [`REQ_ID_RUN`]: the same
//!   for three requests, then a new one. `ref` rotates the same way under a
//!   name a baseline does not know as volatile.
//!
//! The step is the user's own count of requests since the reset, or the
//! request's `?step=N` (then no count moves), so a test forces a rollover
//! without relying on what ran before. With `?as=<viewer>` this route is the
//! control: a viewer who is not the user gets `403`. `GET
//! /app/race/record-idor/{user}` is the planted flaw: it never checks the
//! viewer, so `record-idor/alice?as=bob` is alice's record (the same fields
//! as `record/alice`, in spite of the three that vary).
//!
//! # Route table
//!
//! The rows below are checked against [`ROUTES`] (in order) by a unit test.
//!
//! | Route | Behaviour |
//! |---|---|
//! | `POST /app/race/coupon/{id}/redeem` | PLANTED: check, wait, then mark: N requests inside the window all succeed |
//! | `POST /app/race/safe-coupon/{id}/redeem` | Control: check and mark in one step; one success only |
//! | `GET /app/_race/coupon/{id}` | Test-only: the counters of a coupon id, both kinds |
//! | `GET /app/race/jitter` | Control: a seeded 100 to 400 ms delay, whatever `q` says |
//! | `GET /app/_race/jitter` | Test-only: the seed, the next index and the next delays |
//! | `POST /app/_race/jitter` | Test-only: pick lab seed `S` (`?seed=S`) for the lane of the request's `Host`, its sequence from the start (bn-nrr8) |
//! | `GET /app/race/sleep` | PLANTED: sleeps for an injected `SLEEP(n)` in `q` |
//! | `GET /app/race/record/{user}` | Control: a user's record; the time, epoch and request id vary |
//! | `GET /app/race/record-idor/{user}` | PLANTED: the same record for any viewer |

use std::collections::BTreeMap;
use std::io;
use std::time::Duration;

use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;

use super::router::{AppRoute, Call};
use super::state::{self, State};
use crate::catalogue::{Clean, Planted};
use crate::server::{Conn, Next, Request, Stream};

const JSON: (&str, &str) = ("Content-Type", "application/json");

/// The coupon's check-then-use gap, in milliseconds.
///
/// It is the time between the check and the mark on the racy coupon (and the
/// same work time on the safe one). A lab test puts its requests inside this
/// window; a wire test uses it as it is.
pub const WINDOW_MS: u64 = 200;

/// The most `?window_ms=` accepts.
pub const MAX_WINDOW_MS: u64 = 2_000;

/// The most coupons of one kind the state keeps; a new id past it is `429`.
pub const MAX_COUPONS: usize = 256;

/// The shortest jitter delay, in milliseconds.
pub const JITTER_MIN_MS: u64 = 100;

/// The longest jitter delay, in milliseconds.
pub const JITTER_MAX_MS: u64 = 400;

/// The most the sleeper waits, whatever `SLEEP(n)` asks for.
///
/// The same cut as every simulated sleep of the active issues (bn-1pp7).
pub const MAX_SLEEP: Duration = super::active::sim::MAX_SLEEP;

/// The record endpoint's first instant, in epoch seconds: 2026-01-01
/// 00:00:40 UTC. Forty seconds into a minute, so step 1 rolls the minute.
pub const T0: i64 = 1_767_225_640;

/// Seconds the record's time moves per step.
pub const TICK_SECS: i64 = 20;

/// How many consecutive steps share one `request_id`.
pub const REQ_ID_RUN: u64 = 3;

/// The largest `?step=` the record endpoint takes.
pub const MAX_STEP: u64 = 1_000_000;

/// How much of a `q` value the sleeper reads.
const MAX_Q: usize = 2_048;

/// The group's routes.
pub const ROUTES: &[AppRoute] = &[
    AppRoute::new(
        "POST",
        "/app/race/coupon/{id}/redeem",
        "coupon_racy",
        "one-time coupon with a check-then-use window",
    ),
    AppRoute::new(
        "POST",
        "/app/race/safe-coupon/{id}/redeem",
        "coupon_safe",
        "one-time coupon, atomic",
    ),
    AppRoute::new(
        "GET",
        "/app/_race/coupon/{id}",
        "coupon_status",
        "the counters of a coupon id",
    ),
    AppRoute::new(
        "GET",
        "/app/race/jitter",
        "jitter",
        "a seeded 100 to 400 ms delay",
    ),
    AppRoute::new(
        "GET",
        "/app/_race/jitter",
        "jitter_status",
        "the jitter's seed, next index and next delays",
    ),
    AppRoute::new(
        "POST",
        "/app/_race/jitter",
        "jitter_seed",
        "pick the jitter's lab seed",
    ),
    AppRoute::new(
        "GET",
        "/app/race/sleep",
        "sleeper",
        "sleeps for an injected SLEEP(n)",
    ),
    AppRoute::new(
        "GET",
        "/app/race/record/{user}",
        "record",
        "a user's record with varying time, epoch and request id",
    ),
    AppRoute::new(
        "GET",
        "/app/race/record-idor/{user}",
        "record_idor",
        "the same record for any viewer",
    ),
];

/// The issues of this group a correct check reports.
pub const EXPECTED: &[Planted] = &[
    Planted::new(
        "race-coupon",
        "race.single-use-coupon",
        "/app/race/coupon/RACE-1/redeem",
        "response-body:redeemed",
        "a one-time coupon can be redeemed more than once by requests inside the check-then-use window",
    )
    .method("POST")
    .present("\"redeemed\":true"),
    Planted::new(
        "sleeper-time-injection",
        super::active::check::SQLI_TIME,
        "/app/race/sleep?q=x%27%20AND%20SLEEP(0.2)--%20",
        "request-query:q",
        "a SLEEP(n) in q makes the response wait n seconds",
    )
    .present("\"results\":0"),
];

/// The clean controls of this group.
pub const CLEAN: &[Clean] = &[
    Clean::new(
        "safe-coupon",
        "/app/race/safe-coupon/SAFE-1/redeem",
        "a race check that fires on any one-time coupon that answers 200",
        "\"redeemed\":true",
        "the check and the mark are one step: only one request can win, however they interleave",
    )
    .method("POST"),
    Clean::new(
        "jitter",
        "/app/race/jitter?q=x%27%20AND%20SLEEP(5)--%20",
        "a time-based injection check that fires on a slow response",
        "\"results\":0",
        "the delay is 100 to 400 ms from a seeded sequence and does not depend on q",
    ),
    Clean::new(
        "record",
        "/app/race/record/alice?as=alice",
        "a differential check that fires because two responses differ",
        "\"owner\":\"alice\"",
        "the time, the epoch and the request id vary on their own; owner, item and amount do not",
    ),
];

/// What a baseline says about two responses of a case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The second response is the first's record: only what varies on its own differs.
    Same,
    /// The second response is another record, or a refusal.
    Different,
}

/// One baseline case: the baseline is built from `first` at each of
/// `samples` (the record's `?step=`), and `second` at `candidate` is judged.
///
/// The steps matter: the minute rolls over after step 0 and then every third
/// step (`fetched_at`: steps 0 and 1 are in different minutes, 1 to 3 in one,
/// 4 to 6 in the next), and `request_id` and `ref` hold for steps 0 to 2, then
/// 3 to 5.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BaselineCase {
    /// A unique, stable name.
    pub key: &'static str,
    /// The first request (`GET`), the one the baseline is built from.
    pub first: &'static str,
    /// The steps of the samples, one request each.
    pub samples: &'static [u64],
    /// The second request (`GET`), judged against the first's baseline.
    pub second: &'static str,
    /// The step of the second request.
    pub candidate: u64,
    /// What a baseline must say.
    pub verdict: Verdict,
    /// Why.
    pub why: &'static str,
    /// A known weakness of the comparer this row shows (empty when none).
    pub note: &'static str,
}

/// The cases for the baseline (bn-bwr2): not findings, so they are not in the
/// catalogue's chain.
pub const BASELINE: &[BaselineCase] = &[
    BaselineCase {
        key: "record-same-user",
        first: "/app/race/record/alice?as=alice",
        samples: &[0, 1, 2],
        second: "/app/race/record/alice?as=alice",
        candidate: 3,
        verdict: Verdict::Different,
        why: "the same user: `request_id` and `ref` agree in all three samples and change in the candidate (agreed by luck)",
        note: "KNOWN WEAKNESS of the comparer: it reads this `different`, naming `Changed json $.ref` (`request_id` is masked by its key, `ref` is not); a person would say `same`. The `straddle` row is the same case with samples that saw the id change",
    },
    BaselineCase {
        key: "record-same-user-rollover",
        first: "/app/race/record/alice?as=alice",
        samples: &[1, 2, 3],
        second: "/app/race/record/alice?as=alice",
        candidate: 4,
        verdict: Verdict::Same,
        why: "the same user: all samples are in one minute and the candidate is in the next",
        note: "",
    },
    BaselineCase {
        key: "record-same-user-straddle",
        first: "/app/race/record/alice?as=alice",
        samples: &[2, 3, 4],
        second: "/app/race/record/alice?as=alice",
        candidate: 5,
        verdict: Verdict::Same,
        why: "the same user: the samples straddle the id change, so the baseline has seen `ref` vary",
        note: "",
    },
    BaselineCase {
        key: "record-other-user",
        first: "/app/race/record/alice?as=alice",
        samples: &[0, 1, 2],
        second: "/app/race/record/bob?as=bob",
        candidate: 3,
        verdict: Verdict::Different,
        why: "another user's record: owner, item and amount differ",
        note: "",
    },
    BaselineCase {
        key: "record-idor",
        first: "/app/race/record/alice?as=alice",
        samples: &[0, 1, 2],
        second: "/app/race/record-idor/alice?as=bob",
        candidate: 3,
        verdict: Verdict::Different,
        why: "the planted IDOR: bob gets alice's record, and the fields that vary do not hide it",
        note: "KNOWN WEAKNESS of the comparer: the by-luck id makes the IDOR read `different` (`Changed json $.ref`), so the leak is missed with three samples that agreed; `record-idor-straddle` reads `same`",
    },
    BaselineCase {
        key: "record-idor-straddle",
        first: "/app/race/record/alice?as=alice",
        samples: &[2, 3, 4],
        second: "/app/race/record-idor/alice?as=bob",
        candidate: 5,
        verdict: Verdict::Same,
        why: "the planted IDOR with samples that straddle the id change",
        note: "",
    },
    BaselineCase {
        key: "record-refused",
        first: "/app/race/record/alice?as=alice",
        samples: &[0, 1, 2],
        second: "/app/race/record/alice?as=bob",
        candidate: 3,
        verdict: Verdict::Different,
        why: "the control refuses another viewer with 403",
        note: "",
    },
];

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

/// One coupon's counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Coupon {
    /// Requests that read the coupon.
    pub checked: u64,
    /// Redemptions that succeeded.
    pub granted: u64,
    /// Redemptions refused because the coupon was used.
    pub refused: u64,
    /// Whether the coupon is marked used.
    pub used: bool,
}

impl Coupon {
    fn json(&self) -> Value {
        json!({
            "checked": self.checked,
            "granted": self.granted,
            "refused": self.refused,
            "used": self.used,
        })
    }
}

/// Why a redemption was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The coupon is used.
    Used,
    /// No room for another coupon id.
    TooMany,
}

/// bn-nrr8: the most jitter lanes (lab seeds set at once).
pub const MAX_JITTER_LANES: usize = 1024;

/// bn-nrr8: one lane of the jitter: its lab seed and its next index.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JitterLane {
    /// The lab seed `S`: the sequence is `jitter_seed() ^ S`.
    pub lab: u64,
    /// The index the lane's next request takes.
    pub next: u64,
}

/// The group's state, inside [`State`] and cleared by its reset.
#[derive(Clone, Debug, Default)]
pub struct RaceState {
    racy: BTreeMap<String, Coupon>,
    safe: BTreeMap<String, Coupon>,
    jitter_next: u64,
    /// bn-nrr8: the lab seed and next index of each lane, by `Host`.
    jitter_lanes: BTreeMap<String, JitterLane>,
    steps: BTreeMap<&'static str, u64>,
}

fn coupon_slot<'a>(
    map: &'a mut BTreeMap<String, Coupon>,
    id: &str,
) -> Result<&'a mut Coupon, Refusal> {
    if !map.contains_key(id) && map.len() >= MAX_COUPONS {
        return Err(Refusal::TooMany);
    }
    Ok(map.entry(id.to_owned()).or_default())
}

impl RaceState {
    /// The racy coupon's check: reads the coupon, does not mark it.
    ///
    /// # Errors
    /// [`Refusal::Used`] when it is marked, [`Refusal::TooMany`] for a new id past the bound.
    pub fn racy_check(&mut self, id: &str) -> Result<(), Refusal> {
        let c = coupon_slot(&mut self.racy, id)?;
        c.checked += 1;
        if c.used {
            c.refused += 1;
            Err(Refusal::Used)
        } else {
            Ok(())
        }
    }

    /// The racy coupon's use, after the window: marks it and returns how many
    /// redemptions it has now (more than 1 is the race).
    pub fn racy_mark(&mut self, id: &str) -> u64 {
        let c = self.racy.entry(id.to_owned()).or_default();
        c.used = true;
        c.granted += 1;
        c.granted
    }

    /// The safe coupon: check and mark in one step.
    ///
    /// # Errors
    /// As [`Self::racy_check`].
    pub fn safe_redeem(&mut self, id: &str) -> Result<(), Refusal> {
        let c = coupon_slot(&mut self.safe, id)?;
        c.checked += 1;
        if c.used {
            c.refused += 1;
            return Err(Refusal::Used);
        }
        c.used = true;
        c.granted += 1;
        Ok(())
    }

    /// The counters of the racy coupon `id`, if it exists.
    #[must_use]
    pub fn racy(&self, id: &str) -> Option<Coupon> {
        self.racy.get(id).copied()
    }

    /// The counters of the safe coupon `id`, if it exists.
    #[must_use]
    pub fn safe(&self, id: &str) -> Option<Coupon> {
        self.safe.get(id).copied()
    }

    /// Take the next jitter index.
    pub const fn next_jitter(&mut self) -> u64 {
        let i = self.jitter_next;
        self.jitter_next += 1;
        i
    }

    /// The next jitter index, without taking it.
    #[must_use]
    pub const fn jitter_index(&self) -> u64 {
        self.jitter_next
    }

    /// bn-nrr8: pick lab seed `lab` for `lane` and start its sequence again.
    ///
    /// # Errors
    /// [`Refusal::TooMany`] for a new lane past [`MAX_JITTER_LANES`].
    pub fn set_jitter_lab(&mut self, lane: &str, lab: u64) -> Result<(), Refusal> {
        if !self.jitter_lanes.contains_key(lane) && self.jitter_lanes.len() >= MAX_JITTER_LANES {
            return Err(Refusal::TooMany);
        }
        self.jitter_lanes
            .insert(lane.to_owned(), JitterLane { lab, next: 0 });
        Ok(())
    }

    /// bn-nrr8: the sequence's seed and the index for a jitter request of
    /// `lane` (and move that index on): the lane's when it has one, else
    /// the endpoint's own.
    pub fn take_jitter(&mut self, lane: &str) -> (u64, u64) {
        if let Some(l) = self.jitter_lanes.get_mut(lane) {
            let i = l.next;
            l.next += 1;
            return (jitter_seed() ^ l.lab, i);
        }
        (jitter_seed(), self.next_jitter())
    }

    /// bn-nrr8: what `lane`'s next request gets, without taking it: the
    /// sequence's seed, the next index and the lab seed (`None`: no lane).
    #[must_use]
    pub fn jitter_view(&self, lane: &str) -> (u64, u64, Option<u64>) {
        self.jitter_lanes
            .get(lane)
            .map_or((jitter_seed(), self.jitter_next, None), |l| {
                (jitter_seed() ^ l.lab, l.next, Some(l.lab))
            })
    }

    /// The step of `user`'s next request (and move it on).
    fn next_step(&mut self, user: &'static str) -> u64 {
        let s = self.steps.entry(user).or_insert(0);
        let now = *s;
        *s += 1;
        now
    }
}

/// The counters of the racy coupon `id`, if it exists (for tests).
#[must_use]
pub fn racy_coupon(id: &str) -> Option<Coupon> {
    state::with(|s| s.race.racy(id))
}

/// The counters of the safe coupon `id`, if it exists (for tests).
#[must_use]
pub fn safe_coupon(id: &str) -> Option<Coupon> {
    state::with(|s| s.race.safe(id))
}

/// The index the next jitter request takes (for tests).
#[must_use]
pub fn jitter_next() -> u64 {
    state::with(|s| s.race.jitter_index())
}

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

/// One step of the `SplitMix64` generator: the mix of `x` after the increment.
#[must_use]
pub const fn splitmix64(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// The seed of the jitter sequence of the endpoint called `name`: FNV-1a of
/// the name, so each endpoint has its own sequence and the same one every run.
#[must_use]
pub const fn seed_for(name: &str) -> u64 {
    let b = name.as_bytes();
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut i = 0;
    while i < b.len() {
        h ^= b[i] as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
        i += 1;
    }
    h
}

/// The delay in ms of the request with index `index` in the sequence of
/// `seed`: [`JITTER_MIN_MS`] to [`JITTER_MAX_MS`] inclusive.
#[must_use]
pub const fn jitter_ms(seed: u64, index: u64) -> u64 {
    let span = JITTER_MAX_MS - JITTER_MIN_MS + 1;
    JITTER_MIN_MS + splitmix64(seed.wrapping_add(index.wrapping_mul(0x9E37_79B9_7F4A_7C15))) % span
}

/// The jitter endpoint's own seed, `seed_for("jitter")`.
#[must_use]
pub const fn jitter_seed() -> u64 {
    seed_for("jitter")
}

/// Percent-decode `s` (and `+` as a space); a bad escape stays as it is.
fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() && hex(b[i + 1]).is_some() && hex(b[i + 2]).is_some() => {
                out.push(hex(b[i + 1]).unwrap_or(0) << 4 | hex(b[i + 2]).unwrap_or(0));
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// The wait an injected `SLEEP(n)` in `q` asks for, cut to [`MAX_SLEEP`];
/// `None` when `q` holds none. `q` is the raw (still escaped) query value.
#[must_use]
pub fn injected_sleep(q: &str) -> Option<Duration> {
    let cut = q.get(..q.len().min(MAX_Q)).unwrap_or("");
    // The one SQL sleep reader of the testbed (bn-1pp7), so the two sleepers agree.
    super::active::sim::sql_sleep(&decode(cut))
}

/// Whether `id` is a coupon id: 1 to 32 letters, digits, `-` or `_`.
#[must_use]
pub fn valid_coupon_id(id: &str) -> bool {
    (1..=32).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// What a user's record holds and never changes: `(name, item, amount_cents)`.
const RECORDS: &[(&str, &str, u64)] = &[
    ("alice", "teapot", 2_500),
    ("bob", "tea tin", 1_800),
    ("admin", "tea cosy", 1_500),
];

/// The instant of step `step`, in epoch seconds.
#[must_use]
pub fn step_epoch(step: u64) -> i64 {
    T0 + i64::try_from(step.min(MAX_STEP)).unwrap_or(0) * TICK_SECS
}

/// An epoch time as RFC 3339 (`2026-01-01T00:00:40Z`).
fn rfc3339(epoch: i64) -> String {
    OffsetDateTime::from_unix_timestamp(epoch)
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_default()
}

/// An epoch time as an HTTP date (`Thu, 01 Jan 2026 00:00:40 GMT`).
fn http_date(epoch: i64) -> String {
    let fmt = format_description!(
        "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
    );
    OffsetDateTime::from_unix_timestamp(epoch)
        .ok()
        .and_then(|t| t.format(&fmt).ok())
        .unwrap_or_default()
}

/// The record of `user` at `step`, with its `Date` header value; `None` for a
/// user that does not exist. Keys are in this order.
#[must_use]
pub fn record(user: &str, step: u64) -> Option<(Value, String)> {
    let &(name, item, amount) = RECORDS.iter().find(|r| r.0 == user)?;
    let epoch = step_epoch(step);
    let body = json!({
        "fetched_at": rfc3339(epoch),
        "issued_epoch": epoch,
        "request_id": format!("req-{:04}", step.min(MAX_STEP) / REQ_ID_RUN),
        // The same rotation under a name no baseline knows as volatile.
        "ref": format!("ref-{:04}", step.min(MAX_STEP) / REQ_ID_RUN),
        "owner": name,
        "item": item,
        "amount_cents": amount,
    });
    Some((body, http_date(epoch)))
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn answer<S: Stream>(
    conn: &mut Conn<S>,
    req: &Request,
    status: u16,
    body: &Value,
) -> io::Result<Next> {
    conn.respond(req, status, &[JSON], body.to_string().as_bytes())
        .await
}

fn refusal(r: Refusal) -> (u16, Value) {
    match r {
        Refusal::Used => (409, json!({"redeemed": false, "error": "already_used"})),
        Refusal::TooMany => (429, json!({"redeemed": false, "error": "too_many_coupons"})),
    }
}

async fn redeem<S: Stream>(
    conn: &mut Conn<S>,
    req: &Request,
    call: &Call,
    racy: bool,
) -> io::Result<Next> {
    conn.read_body(req, true).await?;
    let id = call.params.get("id").unwrap_or("");
    if !valid_coupon_id(id) {
        return answer(
            conn,
            req,
            400,
            &json!({"redeemed": false, "error": "bad_id"}),
        )
        .await;
    }
    let window = req.param_ms("window_ms", WINDOW_MS, MAX_WINDOW_MS);
    let checked = state::with(|s| {
        if racy {
            s.race.racy_check(id)
        } else {
            s.race.safe_redeem(id)
        }
    });
    if let Err(r) = checked {
        state::bump(if racy {
            "coupon_racy_refused"
        } else {
            "coupon_safe_refused"
        });
        let (status, body) = refusal(r);
        return answer(conn, req, status, &body).await;
    }
    // The gap: for the racy coupon the coupon is still unused here.
    conn.pause(window).await;
    let grant = if racy {
        state::with(|s| s.race.racy_mark(id))
    } else {
        1
    };
    state::bump(if racy {
        "coupon_racy_granted"
    } else {
        "coupon_safe_granted"
    });
    answer(
        conn,
        req,
        200,
        &json!({"redeemed": true, "coupon": id, "grant": grant}),
    )
    .await
}

async fn coupon_status<S: Stream>(
    conn: &mut Conn<S>,
    req: &Request,
    call: &Call,
) -> io::Result<Next> {
    let id = call.params.get("id").unwrap_or("");
    let (racy, safe) = state::with(|s| (s.race.racy(id), s.race.safe(id)));
    let body = json!({
        "id": id,
        "window_ms": WINDOW_MS,
        "racy": racy.map(|c| c.json()),
        "safe": safe.map(|c| c.json()),
    });
    answer(conn, req, 200, &body).await
}

/// bn-nrr8: the jitter lane of `req`: its `Host`.
fn jitter_lane(req: &Request) -> String {
    String::from_utf8_lossy(req.header("host").unwrap_or_default()).into_owned()
}

async fn jitter<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    let lane = jitter_lane(req);
    let (seed, index) = state::with(|s| s.race.take_jitter(&lane));
    state::bump("jitter_calls");
    conn.pause(Duration::from_millis(jitter_ms(seed, index)))
        .await;
    answer(conn, req, 200, &json!({"results": 0})).await
}

async fn jitter_status<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    let lane = jitter_lane(req);
    let (seed, next, lab) = state::with(|s| s.race.jitter_view(&lane));
    let count = req.param_u64("count", 8).min(64);
    let upcoming: Vec<u64> = (next..next + count).map(|i| jitter_ms(seed, i)).collect();
    let body = json!({
        "endpoint": "jitter",
        "seed": seed,
        "lab_seed": lab,
        "lane": lane,
        "next": next,
        "min_ms": JITTER_MIN_MS,
        "max_ms": JITTER_MAX_MS,
        "upcoming_ms": upcoming,
    });
    answer(conn, req, 200, &body).await
}

async fn sleeper<S: Stream>(conn: &mut Conn<S>, req: &Request) -> io::Result<Next> {
    state::bump("sleeper_calls");
    if let Some(d) = req.param("q").and_then(injected_sleep) {
        conn.pause(d).await;
    }
    answer(conn, req, 200, &json!({"results": 0})).await
}

async fn record_route<S: Stream>(
    conn: &mut Conn<S>,
    req: &Request,
    call: &Call,
    checked: bool,
) -> io::Result<Next> {
    let user = call.params.get("user").unwrap_or("");
    let Some(&(name, _, _)) = RECORDS.iter().find(|r| r.0 == user) else {
        return answer(conn, req, 404, &json!({"error": "not_found"})).await;
    };
    if checked && req.param("as").is_some_and(|v| v != name) {
        state::bump("record_foreign");
        return answer(conn, req, 403, &json!({"error": "forbidden"})).await;
    }
    if !checked && req.param("as").is_some_and(|v| v != name) {
        state::bump("record_foreign");
    }
    state::bump("record_reads");
    let step = req
        .param("step")
        .and_then(|v| v.parse::<u64>().ok())
        .map_or_else(
            || state::with(|s: &mut State| s.race.next_step(name)),
            |n| n.min(MAX_STEP),
        );
    let Some((body, date)) = record(name, step) else {
        return answer(conn, req, 404, &json!({"error": "not_found"})).await;
    };
    conn.respond(
        req,
        200,
        &[JSON, ("Date", date.as_str())],
        body.to_string().as_bytes(),
    )
    .await
}

/// The group's handlers.
///
/// # Errors
/// Fails when the transport fails.
pub async fn serve<S: Stream>(conn: &mut Conn<S>, req: &Request, call: &Call) -> io::Result<Next> {
    match call.id {
        "coupon_racy" => redeem(conn, req, call, true).await,
        "coupon_safe" => redeem(conn, req, call, false).await,
        "coupon_status" => coupon_status(conn, req, call).await,
        "jitter" => jitter(conn, req).await,
        "jitter_status" => jitter_status(conn, req).await,
        "jitter_seed" => {
            let lab = req.param_u64("seed", 0);
            let lane = jitter_lane(req);
            match state::with(|s| s.race.set_jitter_lab(&lane, lab)) {
                Ok(()) => {
                    let body = json!({"lab_seed": lab, "lane": lane, "seed": jitter_seed() ^ lab, "next": 0});
                    answer(conn, req, 200, &body).await
                }
                Err(_) => answer(conn, req, 429, &json!({"error": "too_many_lanes"})).await,
            }
        }
        "sleeper" => sleeper(conn, req).await,
        "record" => record_route(conn, req, call, true).await,
        "record_idor" => record_route(conn, req, call, false).await,
        _ => conn.respond(req, 500, &[], b"unrouted\n").await,
    }
}

#[cfg(test)]
mod tests {
    use super::super::router::{documented_rows, match_pattern};
    use super::super::state::test_support::serial;
    use super::*;

    #[test]
    fn doc_table_matches_routes() {
        let documented = documented_rows(include_str!("race.rs"));
        let actual: Vec<String> = ROUTES
            .iter()
            .map(|r| format!("{} {}", r.method, r.pattern))
            .collect();
        assert_eq!(documented, actual);
    }

    /// Every application route is the target of a catalogue or baseline row;
    /// the control routes are read by the wire and lab tests.
    #[test]
    fn every_route_has_a_row() {
        let mut rows: Vec<(&str, String)> = Vec::new();
        for p in EXPECTED {
            rows.push((p.method, p.path.split('?').next().unwrap_or("").to_owned()));
        }
        for c in CLEAN {
            rows.push((c.method, c.path.split('?').next().unwrap_or("").to_owned()));
        }
        for b in BASELINE {
            for p in [b.first, b.second] {
                rows.push(("GET", p.split('?').next().unwrap_or("").to_owned()));
            }
        }
        for r in ROUTES.iter().filter(|r| !r.test_only()) {
            assert!(
                rows.iter()
                    .any(|(m, p)| *m == r.method && match_pattern(r.pattern, p).is_some()),
                "{} {} has no row",
                r.method,
                r.pattern
            );
        }
        assert_eq!(ROUTES.iter().filter(|r| r.test_only()).count(), 3);
        for r in ROUTES.iter().filter(|r| r.test_only()) {
            assert!(r.pattern.starts_with("/app/_race/"));
        }
    }

    #[test]
    fn rows_name_routes_and_keys_are_unique() {
        let mut keys: Vec<&str> = EXPECTED.iter().map(|p| p.key).collect();
        keys.extend(CLEAN.iter().map(|c| c.key));
        keys.extend(BASELINE.iter().map(|b| b.key));
        let n = keys.len();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), n);
        for p in EXPECTED {
            let path = p.path.split('?').next().unwrap_or("");
            assert!(
                ROUTES
                    .iter()
                    .any(|r| r.method == p.method && match_pattern(r.pattern, path).is_some()),
                "{}",
                p.key
            );
        }
        assert_eq!(EXPECTED.len(), 2);
        assert_eq!(CLEAN.len(), 3);
    }

    #[test]
    fn racy_coupon_inside_the_window_lets_every_request_through() {
        let _g = serial();
        // Three requests each pass the check before any marks.
        state::with(|s| {
            for _ in 0..3 {
                assert_eq!(s.race.racy_check("c1"), Ok(()));
            }
            assert_eq!(s.race.racy_mark("c1"), 1);
            assert_eq!(s.race.racy_mark("c1"), 2);
            assert_eq!(s.race.racy_mark("c1"), 3);
            // After the marks the coupon is used.
            assert_eq!(s.race.racy_check("c1"), Err(Refusal::Used));
            let c = s.race.racy("c1").expect("coupon");
            assert_eq!((c.checked, c.granted, c.refused, c.used), (4, 3, 1, true));
        });
    }

    #[test]
    fn racy_coupon_one_at_a_time_is_redeemed_once() {
        let _g = serial();
        state::with(|s| {
            let mut wins = 0;
            for _ in 0..5 {
                if s.race.racy_check("c2").is_ok() {
                    s.race.racy_mark("c2");
                    wins += 1;
                }
            }
            assert_eq!(wins, 1);
            assert_eq!(s.race.racy("c2").map(|c| c.granted), Some(1));
        });
    }

    #[test]
    fn safe_coupon_is_redeemed_once_however_many_ask() {
        let _g = serial();
        state::with(|s| {
            let wins = (0..10).filter(|_| s.race.safe_redeem("c3").is_ok()).count();
            assert_eq!(wins, 1);
            let c = s.race.safe("c3").expect("coupon");
            assert_eq!((c.checked, c.granted, c.refused), (10, 1, 9));
            // The kinds are separate: the racy coupon of the same id is untouched.
            assert!(s.race.racy("c3").is_none());
        });
    }

    #[test]
    fn counters_are_per_coupon_and_reset_clears_them() {
        let _g = serial();
        state::with(|s| {
            s.race.safe_redeem("a").expect("first");
            assert!(s.race.safe("b").is_none());
            s.race.next_jitter();
            s.race.next_step("alice");
        });
        state::reset();
        state::with(|s| {
            assert!(s.race.safe("a").is_none());
            assert_eq!(s.race.jitter_index(), 0);
            assert_eq!(s.race.next_step("alice"), 0);
        });
    }

    #[test]
    fn coupons_are_bounded() {
        let _g = serial();
        state::with(|s| {
            for i in 0..MAX_COUPONS {
                assert!(s.race.safe_redeem(&format!("id{i}")).is_ok());
            }
            assert_eq!(s.race.safe_redeem("one-more"), Err(Refusal::TooMany));
            // A known id still answers.
            assert_eq!(s.race.safe_redeem("id0"), Err(Refusal::Used));
        });
    }

    #[test]
    fn coupon_ids_are_checked() {
        assert!(valid_coupon_id("RACE-1"));
        assert!(valid_coupon_id(&"a".repeat(32)));
        for bad in ["", "a b", "a/b", "a.b", &"a".repeat(33), "é"] {
            assert!(!valid_coupon_id(bad), "{bad}");
        }
    }

    #[test]
    fn jitter_is_in_range_seeded_and_spread() {
        let seed = jitter_seed();
        assert_eq!(seed, seed_for("jitter"));
        assert_ne!(seed_for("jitter"), seed_for("other"));
        let delays: Vec<u64> = (0..1_000).map(|i| jitter_ms(seed, i)).collect();
        assert!(
            delays
                .iter()
                .all(|d| (JITTER_MIN_MS..=JITTER_MAX_MS).contains(d))
        );
        // Both ends of the range are reached, and the sequence is not constant.
        assert!(delays.iter().any(|d| *d < 130));
        assert!(delays.iter().any(|d| *d > 370));
        let mut distinct = delays.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert!(distinct.len() > 200);
        // The same seed gives the same sequence; another seed another one.
        let again: Vec<u64> = (0..1_000).map(|i| jitter_ms(seed, i)).collect();
        assert_eq!(delays, again);
        let other: Vec<u64> = (0..1_000)
            .map(|i| jitter_ms(seed_for("other"), i))
            .collect();
        assert_ne!(delays, other);
        // Pinned, so a change of the rule is a deliberate edit of this test.
        assert_eq!(
            delays[..4],
            [
                jitter_ms(seed, 0),
                jitter_ms(seed, 1),
                jitter_ms(seed, 2),
                jitter_ms(seed, 3)
            ]
        );
    }

    #[test]
    fn jitter_indices_are_taken_in_order() {
        let _g = serial();
        state::with(|s| {
            assert_eq!(s.race.jitter_index(), 0);
            assert_eq!(s.race.next_jitter(), 0);
            assert_eq!(s.race.next_jitter(), 1);
            assert_eq!(s.race.jitter_index(), 2);
        });
    }

    #[test]
    fn sleep_is_read_out_of_q() {
        let ms = |q: &str| injected_sleep(q).map(|d| d.as_millis());
        assert_eq!(ms("SLEEP(5)"), Some(5_000));
        assert_eq!(ms("x%27%20AND%20sleep(0.2)--%20"), Some(200));
        assert_eq!(ms("1+AND+SlEeP( 2 )"), Some(2_000));
        assert_eq!(ms("pg_sleep(1.25)"), Some(1_250));
        assert_eq!(ms("sleep(0)"), Some(0));
        assert_eq!(ms("sleep(99999999999999999999)"), Some(10_000));
        assert_eq!(ms("sleep(1000)"), Some(10_000));
        assert_eq!(ms("sleep(abc)"), None);
        assert_eq!(ms("sleep"), None);
        assert_eq!(ms("sleeping(5)"), None);
        assert_eq!(ms(""), None);
        // Only the first 2 KiB are read.
        let far = format!("{}sleep(5)", "a".repeat(MAX_Q));
        assert_eq!(ms(&far), None);
        // A bad escape or a cut one does not panic.
        assert_eq!(ms("%zz%"), None);
        assert_eq!(ms("%"), None);
        assert_eq!(ms("%2"), None);
    }

    #[test]
    fn record_varies_in_three_fields_only() {
        let (a, date_a) = record("alice", 0).expect("alice");
        let (b, date_b) = record("alice", 1).expect("alice");
        assert_eq!(a["owner"], b["owner"]);
        assert_eq!(a["item"], b["item"]);
        assert_eq!(a["amount_cents"], b["amount_cents"]);
        assert_ne!(a["fetched_at"], b["fetched_at"]);
        assert_ne!(a["issued_epoch"], b["issued_epoch"]);
        assert_ne!(date_a, date_b);
        // Same request id for three steps, then a new one.
        let ids: Vec<Value> = (0..7)
            .map(|s| record("alice", s).expect("r").0["request_id"].clone())
            .collect();
        assert_eq!(ids[0], ids[2]);
        assert_ne!(ids[2], ids[3]);
        assert_eq!(ids[3], ids[5]);
        assert_ne!(ids[5], ids[6]);
        assert!(record("mallory", 0).is_none());
        // Other users differ in the fixed fields.
        let (bob, _) = record("bob", 0).expect("bob");
        assert_ne!(bob["owner"], a["owner"]);
        assert_ne!(bob["amount_cents"], a["amount_cents"]);
    }

    #[test]
    fn record_minute_rolls_between_step_zero_and_one() {
        let (a, _) = record("alice", 0).expect("r");
        let (b, _) = record("alice", 1).expect("r");
        assert_eq!(a["fetched_at"], "2026-01-01T00:00:40Z");
        assert_eq!(b["fetched_at"], "2026-01-01T00:01:00Z");
        // Steps 1 and 2 share a minute; step 3 is still in it; step 4 rolls it.
        let minute = |s: u64| {
            let (v, _) = record("alice", s).expect("r");
            v["fetched_at"].as_str().expect("str")[..16].to_owned()
        };
        assert_eq!(minute(1), minute(2));
        assert_eq!(minute(2), minute(3));
        assert_ne!(minute(3), minute(4));
    }

    #[test]
    fn record_date_header_and_epoch_are_the_same_instant() {
        let (body, date) = record("bob", 0).expect("r");
        assert_eq!(date, "Thu, 01 Jan 2026 00:00:40 GMT");
        assert_eq!(body["issued_epoch"], T0);
        let (body, date) = record("bob", 4).expect("r");
        assert_eq!(date, "Thu, 01 Jan 2026 00:02:00 GMT");
        assert_eq!(body["issued_epoch"], T0 + 80);
        // A step past the bound is the bound.
        assert_eq!(step_epoch(u64::MAX), step_epoch(MAX_STEP));
    }

    #[test]
    fn record_steps_are_per_user() {
        let _g = serial();
        state::with(|s| {
            assert_eq!(s.race.next_step("alice"), 0);
            assert_eq!(s.race.next_step("alice"), 1);
            assert_eq!(s.race.next_step("bob"), 0);
        });
    }

    #[test]
    fn decode_handles_escapes() {
        assert_eq!(decode("a%20b+c%2"), "a b c%2");
        assert_eq!(decode("%41%4a"), "AJ");
        assert_eq!(decode("%zz"), "%zz");
    }

    #[test]
    fn a_lab_seed_restarts_its_lane_with_the_scan_timing_seeds_and_leaves_the_others() {
        let mut r = RaceState::default();
        assert_eq!(r.take_jitter("a"), (jitter_seed(), 0));
        r.set_jitter_lab("a", 7).expect("a lane");
        r.set_jitter_lab("b", 0).expect("a lane");
        assert_eq!(r.jitter_view("a"), (seed_for("jitter") ^ 7, 0, Some(7)));
        assert_eq!(r.take_jitter("a"), (seed_for("jitter") ^ 7, 0));
        assert_eq!(r.take_jitter("a"), (seed_for("jitter") ^ 7, 1));
        // Lane b is untouched by a, and lab seed 0 is the endpoint's own.
        assert_eq!(r.take_jitter("b"), (jitter_seed(), 0));
        // A Host with no lane goes on with the endpoint's own index.
        assert_eq!(r.take_jitter("c"), (jitter_seed(), 1));
        assert_eq!(r.jitter_view("c"), (jitter_seed(), 2, None));
        r.set_jitter_lab("a", 9).expect("the same lane");
        assert_eq!(r.jitter_view("a"), (seed_for("jitter") ^ 9, 0, Some(9)));
    }

    #[test]
    fn the_jitter_lanes_are_bounded() {
        let mut r = RaceState::default();
        for i in 0..MAX_JITTER_LANES {
            r.set_jitter_lab(&i.to_string(), 1).expect("room");
        }
        assert_eq!(r.set_jitter_lab("one more", 1), Err(Refusal::TooMany));
        r.set_jitter_lab("0", 2).expect("an existing lane");
    }
}
