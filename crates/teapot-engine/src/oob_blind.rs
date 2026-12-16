//! The blind checks: active checks that prove a flaw by a callback to the
//! project's out-of-band server (bn-283t, plan 9.12, notes/oob-layout.md
//! section 10, docs/oob.md "Blind checks").
//!
//! # Labels
//!
//! A check that declares `oob = true` calls `ctx:oob()`. [`label_for`] mints
//! one label per point, check and scan job through the engine binding
//! (`crate::commands::oob::mint_label`, the path of `teapot oob mint`) and
//! records it with the job, the check, the endpoint's flow and the point,
//! the address the server saw the mint come from (teapot's own egress), the
//! engine's time just before the request was written and the server's time
//! of the mint, and the finding a match records ([`Blind`]). The first
//! refusal in a scan is kept: every later call of that scan refuses with it
//! at once, so an unreachable server is asked once.
//!
//! bn-76hd: each point also gets a control label, minted with it: the
//! path-fetch control of the scourge ADR (flow B, SSRF-02). The label of
//! the point names its control (`Blind::control`), the control is marked
//! (`Blind::is_control`), and both carry the scan's window
//! (`Blind::window_ns`, `scan start --oob-window`).
//!
//! # Sends
//!
//! `ctx:send` of a payload that holds the label (in any case) is recorded
//! with its flow and its write times ([`record_send`], [`WriteSpan`]):
//! bn-bpe4, when the write that sent the request whole ran, not when the
//! send was admitted (before the connection was made). bn-2xo4j: two times.
//! `began` is read just before the first byte is written: the target can
//! read the request and call back before the engine's task runs again
//! after its write, so only a time read before it bounds `before-send` (a
//! time read after judged genuine callbacks `before-send` on a loaded
//! machine). `finished` is read after the last byte: the window opens there,
//! so a slow write does not use it up (review th-fgv1yb). A send that lacks
//! either is `write-unknown`; one is never taken for the other
//! ([`crate::replay::WriteClock`], [`first_write`]).
//!
//! bn-76hd (review th-366m2l): the control goes in the same carrier as the
//! payload. Every request that carries the point's label also carries the
//! control label's callback names ([`control_params`]), in a part of the
//! point's carrier no application acts on, and in the query
//! (`crate::lua::ops::check`, `with_control`):
//!
//! | The point's carrier | Where the control goes |
//! |---|---|
//! | query, path segment | extra query parameters ([`CONTROL_PARAMS`]) |
//! | form body | extra form fields |
//! | JSON body | extra keys in the object that holds the point |
//! | XML body | a comment after the document's root element |
//! | multipart body | extra parts |
//! | cookie | extra cookies |
//! | header | extra headers ([`control_header`]) |
//! | a value inside another | the carrier of the outermost value |
//!
//! Anything on the path that scans that carrier for URLs or names sees the
//! control's beside the payload's. Before the run's first payload the
//! engine also sends the request as captured, the point holding its
//! captured value, with the control written the same way: a path that
//! fetches only the first URL it sees, or only in a request new to it,
//! calls that one. Each of these is recorded as a send of the control label
//! (a payload also as a send of the point's label). A control that cannot
//! be written (a JSON point in no object, a multipart body without its
//! boundary, a callback name an XML comment cannot hold, a coded body) or
//! sent refuses the payload: nothing that carries the label goes without
//! it, and the scan counts the point as not tested
//! (`ScanOob::uncontrolled`).
//!
//! # Verdicts
//!
//! Each interaction of a check's label is judged once ([`verdict`]), the
//! first rule that applies deciding:
//!
//! 1. `control`: it is an interaction of a control label. It decides
//!    nothing itself; it makes the point's interactions `path-fetch`.
//! 2. `no-send`: no send that carried the label was recorded.
//! 3. `no-control`: the label names no control, a send of the label was
//!    not also a send of the control, or the control's own request was not
//!    recorded (a label of an older build): undecided.
//! 4. `path-fetch`: the point's control label was called, from any source,
//!    by the time the point is judged: something on the path (a proxy,
//!    scanner or link unfurler) fetches the URLs it sees. Undecided, never
//!    a finding.
//! 5. `unknown-source`: its source address does not read, so it cannot be
//!    told from teapot's own.
//! 6. `source-excluded`: it came from the excluded set: the address the
//!    server saw the mint come from (teapot itself, or a target that shares
//!    teapot's egress: the same host, or the same NAT), or a network of
//!    `oob.excluded-sources` kept with the label when it was minted
//!    (bn-9ys7f, scourge ADR SSRF-04). Undecided, never a finding, and
//!    shown (`OobBlind::inconclusive`; `same_egress` for the egress,
//!    `excluded_listed` for the list). One rule decides both ([`exclusion`]).
//!    bn-9ys7f: only a verified source is excluded. A source the server
//!    did not verify (DNS over UDP, whose source address anyone can forge)
//!    or did not report on is judged as if it came from elsewhere, and its
//!    finding says the source is a claim (and, when the claim names an
//!    excluded address, which: `excluded_claim`), so a forged datagram
//!    that claims teapot's egress cannot hide a callback.
//! 7. `before-send`: it certainly arrived before the first send that
//!    carried the label began to be written. The server's clock is read
//!    against the engine's with the mint's three times ("Clock" below): the
//!    interaction is before the send only when even the least the server's
//!    clock can run ahead puts it there (`received + 1 µs <= first began +
//!    least`).
//! 8. `after-window`: it arrived later than the window after the first
//!    send finished being written, read with the most the server's clock
//!    can run ahead (`received > first finished + most + window`).
//! 9. Else the check's finding at the endpoint and point, once the point
//!    is decided ("Deciding" below), its evidence the label's sends, its
//!    detail the interaction (protocol, source, time, raw digest and
//!    length). A finding a poll after the scan's end records is marked
//!    `late`. Until the point is decided the interaction is `pending`.
//!
//! # Deciding
//!
//! bn-76hd (review th-3jbqc1): the control can be called later than the
//! payload (an unfurler's queue, a slow DNS path), so no finding is
//! recorded while a control call that counts could still come, and nothing
//! is recorded and then retracted. An interaction rule 9 would make a
//! finding is `pending` until then: counted and listed
//! (`OobBlind::pending`, `inconclusive`), with no verdict written, so the
//! next collection judges it again. It is decided by the first collection
//! that listed every interaction the server holds (no `--label`, `--since`
//! or `--until`, not cut) and asked for its first page, on the engine's
//! clock, after `first finished + (most - least) + window + delay`
//! ([`decide_after`]). The server's clock was then past the window's end
//! (`first finished + most + window` on it) by at least the delay, the most
//! the server takes to store an interaction after its time
//! ([`storage_delay`]: a request's time is its first byte and it is stored
//! within the read timeout; an HTTPS connection that sends no request is
//! stored when the handshake and idle timeouts have run out), so every
//! interaction of the control label in the window is in the listing. If
//! the control was called, rule 4 makes the point `path-fetch`; else the
//! interaction is the finding. A control call after that is past the window
//! and decides nothing.
//!
//! bn-9ys7f: it does mark the finding doubtful. A finding whose point's
//! control has an interaction judged `control` gets `doubt`
//! (`control-late`, the control's time, interaction, label and source).
//! Nothing is withdrawn: the verdict, the state and the severity stay, and
//! a doubtful finding still fails `--fail-on`. The poll's (or scan's)
//! tally counts it (`doubted`).
//!
//! bn-25qzi: the doubt is derived from the store, in one place
//! ([`store::judge`]): every verdict write marks what it implies, so the
//! later of a finding's verdict and its control's verdict marks the
//! finding, whatever the order or the process. A finding and its verdict
//! are one write ([`record`]), and a settle first searches every called
//! control never searched ([`doubt_unclaimed`]: what an older build that
//! stopped between the two writes left).
//!
//! # Clock
//!
//! The mint gives four times: the engine's just before the request was
//! written (`asked_ns`), the server's when the request's first byte arrived
//! (`arrived_ns`) and when it made the answer, after the label was stored
//! (`replied_ns`; both to the microsecond, rounded down), and the engine's
//! just after the answer was read (`answered_ns`). The request arrived
//! after it was written and the answer was made before it was read, so the
//! server's clock runs ahead of the engine's by at least `replied_ns -
//! answered_ns` ([`least_ahead`]) and at most `arrived_ns - asked_ns + 1 µs`
//! ([`most_ahead`]). The two differ by the mint's round trip less the
//! server's own work on it (`replied_ns - arrived_ns`).
//!
//! bn-9ys7f: before, the server gave one time, the mint's (`server_ns`),
//! and the bounds differed by the whole round trip. One time cannot narrow
//! them, wherever it is taken: it moves both bounds by the same amount.
//! Two times, the arrival and the answer, take the server's work out. A
//! mint answer whose times do not fit (`arrived` after the mint or the
//! answer, or more server time than round trip) is refused
//! ([`mint_times_fit`]). A label kept before has both set to its one time.
//!
//! bn-76hd: `before-send` uses the least, so a callback the target really
//! made after the send is never judged before it, however close the
//! collector is to the target or however slow the mint was. (bn-283t used
//! the most: a callback that came sooner after the send than the mint's
//! one-way time was lost, which a target next to the collector does every
//! time, and the cmdi test did under load.) The cost: an interaction within
//! one mint round trip before the first recorded send counts as after it.
//! Only a party that saw the label before that send can make it, and the
//! label is given out only by the run's own sends: a check that sends it in
//! a form [`carries`] does not see (encoded) and then as written could make
//! the encoded send's callback a finding whose evidence is the later send.
//!
//! The scan judges its own labels at its end ([`end_stage`]); `teapot oob
//! poll` judges the labels of every scan that ended. Nothing here holds or
//! writes the client secret.
//!
//! # The scan's end
//!
//! bn-76hd (review th-1oib1o): a point is decided by time, not by what came:
//! once a whole collection that started after its [`decide_after`] has run
//! (the decide time needs only the label's sends, its window and the
//! server's storage delay). A point with no decide time (no send, or no
//! clock bounds) can never give a finding, so it is decided. The end reads
//! the storage delay, then waits until every point of the scan is past its
//! decide time, `--oob-wait` runs out or the scan is stopped, whichever is
//! first, and collects once: a collection before the decide times would
//! decide nothing. With no `--oob-wait` the bound is the window, the delay
//! and [`teapot_api::commands::scan::OOB_WAIT_MARGIN`], at most
//! [`teapot_api::commands::scan::OOB_WAIT_MAX`]. The points still undecided
//! by that collection ([`ScanOob::undecided`], whether or not a callback
//! came) make the scan incomplete (`oob-pending`, `scan::run::conclude`);
//! a later poll decides them and does not change the scan's result.
//!
//! Owner: bn-283t.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use asupersync::Cx;
use serde::{Deserialize, Serialize};
use serde_json::json;
use teapot_api::commands::oob::{BLIND_LISTED, OobBlind, OobInconclusive};
use teapot_api::commands::scan::{OOB_WAIT_MARGIN, OOB_WAIT_MAX, ScanOob};
use teapot_api::registry::{Advice, AdviceLevel, CommandError};
use teapot_core::findings::{
    Confidence, Endpoint, Evidence, EvidenceRole, FindingSource, PointRef, Severity,
};
use teapot_core::points::Point;
use teapot_lua::api::check::CheckReg;
use teapot_lua::api::check_ctx::OobResult;
use teapot_store::config::oob::SourceNet;
use teapot_store::findings::FindingError;
use teapot_store::oob::{self as store, InteractionRow, Jobs, LabelRow, SendRow, VerdictRow};

use crate::commands::findings::reader;
use crate::commands::oob::{LabelAsk, collect_ours, mint_label, nanos, store_error, write_in};
use crate::engine::EngineCtx;
use crate::findings::clean;
use crate::findings::{CheckInfo, CheckReport, Then, point_ref};
use crate::jobs::JobRef;
use crate::oob::Api;

/// `ctx:oob` of a check that does not declare `oob = true`.
pub const NOT_DECLARED: &str = "oob-not-declared";
/// The mint answer does not say where the request came from.
pub const NO_EGRESS: &str = "oob-no-egress";
/// The scan's incomplete reason when it minted labels and could not
/// collect their callbacks at its end.
pub const UNPOLLED: &str = "oob-unpolled";
/// bn-76hd: the advice when a callback came from teapot's own egress.
pub const SAME_EGRESS: &str = "oob-same-egress";
/// bn-76hd: the advice when a control label was called.
pub const PATH_FETCH: &str = "oob-path-fetch";
/// bn-76hd: the advice when points wait for their window to close, and the
/// incomplete reason of a scan that ended with one (`scan::run::conclude`).
pub const PENDING: &str = "oob-pending";
/// bn-76hd: the advice when points were not tested for want of a control.
pub const UNCONTROLLED: &str = "oob-uncontrolled";
/// bn-9ys7f: the advice when a callback came from `oob.excluded-sources`.
pub const EXCLUDED_SOURCE: &str = "oob-excluded-source";
/// bn-9ys7f: the advice when a control called late made findings doubtful.
pub const CONTROL_LATE: &str = "oob-control-late";

/// Most bytes of a check's description or remediation a label keeps.
const MAX_TEXT: usize = 4096;
/// Most interactions judged in one read of the store.
const BATCH: usize = 200;
/// Most reads of the store one settle makes (`BATCH` each).
const MAX_ROUNDS: usize = 500;
/// Most sends a finding's evidence names.
const MAX_EVIDENCE: usize = 8;
/// The server writes its times to the microsecond, rounded down: each may
/// be up to this much early.
const SERVER_ROUNDING_NS: i64 = 1_000;
/// The step of the end's wait: a stop ends it within this.
const WAIT_STEP: Duration = Duration::from_millis(200);
/// bn-76hd: added to the server's timeouts in its storage delay
/// ([`storage_delay`]): the store's own write after the timeouts.
const STORE_SLACK: Duration = Duration::from_secs(2);
/// Most bytes of the server's health answer read.
const MAX_HEALTH: usize = 1024 * 1024;

/// bn-76hd: the names a path-fetch control is written under: query
/// parameters, form fields, JSON keys, multipart parts and cookies, and in
/// an XML comment (module docs, "Sends").
///
/// Each holds one of the control label's callback names (the HTTP URL, the
/// label host URL, the HTTPS URL, the DNS name), when the server has it. No
/// application reads them; a path that fetches every URL or looks up every
/// name it sees in that carrier does.
pub const CONTROL_PARAMS: [&str; 4] = [
    "teapot_oob_http",
    "teapot_oob_host",
    "teapot_oob_https",
    "teapot_oob_dns",
];

/// The verdict on one interaction (`oob_verdicts.verdict`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// The check's finding.
    Finding,
    /// bn-76hd: from an excluded source: the address the server saw the
    /// mint come from (teapot's own egress, or a target sharing it), or
    /// (bn-9ys7f) a network of `oob.excluded-sources`.
    SourceExcluded(Excluded),
    /// Before the first send that carried the label.
    BeforeSend,
    /// bn-76hd: after the window from the first send.
    AfterWindow,
    /// The label was never sent.
    NoSend,
    /// The source does not read.
    UnknownSource,
    /// bn-76hd: the point's control label was called too.
    PathFetch,
    /// bn-76hd: an interaction of a control label.
    Control,
    /// bn-76hd: the label has no sent control.
    NoControl,
    /// bn-bpe4: a send that carried the label has no known write time.
    WriteUnknown,
}

impl Verdict {
    /// The word the store keeps.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Finding => "finding",
            Self::SourceExcluded(_) => "source-excluded",
            Self::BeforeSend => "before-send",
            Self::AfterWindow => "after-window",
            Self::NoSend => "no-send",
            Self::UnknownSource => "unknown-source",
            Self::PathFetch => "path-fetch",
            Self::Control => "control",
            Self::NoControl => "no-control",
            Self::WriteUnknown => "write-unknown",
        }
    }

    /// The verdicts that leave a point undecided and are shown as such.
    #[must_use]
    pub const fn inconclusive(self) -> bool {
        matches!(
            self,
            Self::SourceExcluded(_) | Self::PathFetch | Self::NoControl | Self::WriteUnknown
        )
    }
}

/// bn-9ys7f: which part of the excluded set a source is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Excluded {
    /// The address the server saw the mint come from: teapot's egress.
    Egress,
    /// A network of `oob.excluded-sources`, kept with the label.
    Listed,
}

impl Excluded {
    /// The word a finding's detail and the docs use.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Egress => "egress",
            Self::Listed => "excluded-sources",
        }
    }
}

/// bn-9ys7f: what [`exclusion`] says of an interaction's source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exclusion {
    /// The source, or the label's egress, does not read.
    Unread,
    /// Not in the excluded set.
    Outside,
    /// A verified source in the excluded set.
    Excluded(Excluded),
    /// An unverified source (or one the server did not report on) that
    /// claims an address in the excluded set: a claim never excludes.
    Claimed(Excluded),
}

/// bn-76hd: what the store says of a label's control when one of the
/// label's interactions is judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlState {
    /// The label is itself a control.
    IsControl,
    /// It names no control, a send of it was not also a send of its
    /// control, or the control's own request was not recorded.
    Missing,
    /// The control was sent and nothing called it.
    Quiet,
    /// Something called the control.
    Called,
}

/// The IP of an interaction's `source` (`ip:port`, or an IP alone).
fn source_ip(source: &str) -> Option<IpAddr> {
    source
        .parse::<SocketAddr>()
        .map(|a| a.ip())
        .or_else(|_| source.parse::<IpAddr>())
        .ok()
        .map(|ip| ip.to_canonical())
}

/// The most the server's clock can run ahead of the engine's, from the
/// mint's times (module docs, "Clock"); `None` when the label does not have
/// them.
fn most_ahead(label: &LabelRow) -> Option<i64> {
    let (asked, arrived) = (label.asked_ns?, label.arrived_ns?);
    Some(
        arrived
            .saturating_sub(asked)
            .saturating_add(SERVER_ROUNDING_NS),
    )
}

/// bn-76hd: the least the server's clock can run ahead of the engine's
/// (negative when it runs behind); `None` when the label does not have the
/// times.
fn least_ahead(label: &LabelRow) -> Option<i64> {
    let (replied, answered) = (label.replied_ns?, label.answered_ns?);
    Some(replied.saturating_sub(answered))
}

/// bn-9ys7f: whether a mint answer's server times fit the mint.
///
/// See the module docs, "Clock". The request arrived no later than the
/// mint and the answer, and the server's time between arrival and answer is no more
/// than the engine's round trip from `asked` to `answered` (each server
/// time may be up to [`SERVER_ROUNDING_NS`] early). Times that do not fit
/// would narrow the bounds past what holds, so the mint is refused.
#[must_use]
pub const fn mint_times_fit(
    asked: i64,
    arrived: i64,
    minted: i64,
    replied: i64,
    answered: i64,
) -> bool {
    arrived <= minted
        && minted <= replied
        && asked <= answered
        && replied.saturating_sub(arrived)
            <= answered
                .saturating_sub(asked)
                .saturating_add(SERVER_ROUNDING_NS)
}

/// bn-76hd: whether a send at `sent_ns` (engine clock) may have come before
/// an interaction received at `received_ns` (server clock, rounded down to
/// the microsecond), the server running ahead by at least `least`.
const fn may_precede(sent_ns: i64, least: i64, received_ns: i64) -> bool {
    sent_ns.saturating_add(least) < received_ns.saturating_add(SERVER_ROUNDING_NS)
}

/// bn-76hd: the header a control's name `param` (one of
/// [`CONTROL_PARAMS`]) is written under at a header point:
/// `teapot-oob-http`, ... (a proxy may drop a header name with `_`).
#[must_use]
pub fn control_header(param: &str) -> String {
    param.replace('_', "-")
}

/// bn-76hd: whether the control's sends `control` cover a label's sends
/// `sends`: each send of the label was also a send of the control (the
/// same flow), and the control has one more, its own request (module docs,
/// "Sends").
fn controlled(sends: &[SendRow], control: &[SendRow]) -> bool {
    let flows: HashSet<u64> = control.iter().map(|c| c.flow).collect();
    let own: HashSet<u64> = sends.iter().map(|s| s.flow).collect();
    sends.iter().all(|s| flows.contains(&s.flow)) && control.iter().any(|c| !own.contains(&c.flow))
}

/// bn-bpe4: when the first send that carried a label was written whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstWrite {
    /// No send carried the label.
    NoSend,
    /// A send that carried it has no write interval, or half of one: the
    /// window has no bound.
    Unknown,
    /// The earliest write of its sends (engine clock, Unix nanos).
    At(WriteSpan),
}

/// bn-2xo4j: the two bounds of a label's send window (module docs,
/// "Sends").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteSpan {
    /// The earliest time a send's write began (before its first byte): a
    /// callback certainly before it is `before-send`.
    pub began: i64,
    /// The earliest time a send's write finished (after its last byte):
    /// the window opens there, so a callback certainly later than it and
    /// the window is `after-window`.
    pub finished: i64,
}

impl WriteSpan {
    /// A send's write interval as the sender reported it
    /// ([`crate::replay::WriteClock`]), in Unix nanos: what a send records.
    #[must_use]
    pub fn of(written: &crate::replay::WriteSpan) -> Self {
        Self {
            began: nanos(written.began),
            finished: nanos(written.finished),
        }
    }
}

/// bn-bpe4: the bounds of a label's send window from its `sends` (module
/// docs, "Sends"): the earliest began and finished times, when every send
/// has both. bn-2xo4j: one is never taken for the other.
#[must_use]
pub fn first_write(sends: &[SendRow]) -> FirstWrite {
    let mut first: Option<WriteSpan> = None;
    for s in sends {
        let (Some(began), Some(finished)) = (s.began_ns, s.written_ns) else {
            return FirstWrite::Unknown;
        };
        first = Some(first.map_or(WriteSpan { began, finished }, |f| WriteSpan {
            began: f.began.min(began),
            finished: f.finished.min(finished),
        }));
    }
    first.map_or(FirstWrite::NoSend, FirstWrite::At)
}

/// bn-76hd: what a collection can decide (module docs, "Deciding").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decide {
    /// The engine's time just before the collection asked for its first
    /// page. Only a collection that listed every interaction decides.
    pub listed_ns: i64,
    /// The server's storage delay ([`storage_delay`]), in nanoseconds.
    pub delay_ns: i64,
}

/// bn-76hd: whether a whole collection that started at `listed_ns` decides
/// a point whose decide time is `at` ([`decide_after`]): the one rule for
/// [`settle`] and the scan's end.
#[must_use]
pub const fn decided(listed_ns: i64, at: i64) -> bool {
    listed_ns > at
}

/// bn-76hd: the engine's time after which a collection decides a point.
///
/// The point's label is `label`, with recorded sends `sends` and window
/// `window_ns`, on a server whose storage delay is `delay_ns`:
/// `first finished + (most - least) + window + delay` (module docs,
/// "Deciding"). `None` when the label lacks its times, its window, its
/// sends or (bn-bpe4) a send's write time (none of its interactions is
/// then a finding).
#[must_use]
pub fn decide_after(
    label: &LabelRow,
    sends: &[SendRow],
    window_ns: Option<i64>,
    delay_ns: i64,
) -> Option<i64> {
    // bn-2xo4j: the window opens when the first write finished.
    let FirstWrite::At(WriteSpan {
        finished: first, ..
    }) = first_write(sends)
    else {
        return None;
    };
    let spread = most_ahead(label)?.saturating_sub(least_ahead(label)?);
    Some(
        first
            .saturating_add(spread)
            .saturating_add(window_ns?)
            .saturating_add(delay_ns),
    )
}

/// bn-76hd: the server's storage delay from the limits of its health
/// answer: the most time after an interaction's own time before the
/// server has stored it, plus [`STORE_SLACK`] (module docs, "Deciding").
/// A request is stored within `read-timeout-ms` of its first byte; with an
/// HTTPS listener (`https-handshake-ms` is listed), a connection that
/// sends no request is stored once `https-handshake-ms` and
/// `idle-timeout-ms` have run out. `None` when the read or idle timeout is
/// not listed.
fn delay_of(limits: &[teapot_oob::wire::Limit]) -> Option<i64> {
    let ms = |name: &str| limits.iter().find(|l| l.name == name).map(|l| l.value);
    let read = ms("read-timeout-ms")?;
    let idle = ms("idle-timeout-ms")?;
    let tls = ms("https-handshake-ms").map_or(0, |handshake| handshake.saturating_add(idle));
    let worst = Duration::from_millis(read.max(tls)).saturating_add(STORE_SLACK);
    i64::try_from(worst.as_nanos()).ok()
}

/// bn-76hd: the server's storage delay, in nanoseconds, read from its
/// health (module docs, "Deciding").
///
/// # Errors
///
/// The server's refusal or failure; `oob-no-delay` when its health does
/// not give the timeouts the delay is made of: no point can then be
/// decided.
pub async fn storage_delay(cx: &Cx, api: &Api<'_>) -> Result<i64, CommandError> {
    let (answer, _) = api
        .call(cx, "GET", teapot_oob::wire::HEALTH, b"", MAX_HEALTH)
        .await?;
    if answer.status != 200 {
        return Err(crate::commands::oob::api_error(
            &answer,
            "was asked for its health",
        ));
    }
    serde_json::from_slice::<teapot_oob::wire::Health>(&answer.body)
        .ok()
        .and_then(|health| delay_of(&health.limits))
        .ok_or_else(|| {
            CommandError::system(
                "oob-no-delay",
                "the server's health does not give its read and idle timeouts, so the blind checks cannot know when it has stored every callback of a window: no point was decided",
            )
            .with_fix("teapot oob status")
        })
}

/// bn-9ys7f: the one exclusion rule (module docs, "Verdicts", rule 6):
/// where interaction `i`'s source stands against `label`'s excluded set,
/// its egress and the networks `listed` kept with it.
///
/// Every place the verdict reads a source address goes through here. Only
/// a verified source (`source_verified` true) is excluded; an unverified or
/// unreported one that names an excluded address is [`Exclusion::Claimed`],
/// which excludes nothing.
#[must_use]
pub fn exclusion(label: &LabelRow, listed: &[SourceNet], i: &InteractionRow) -> Exclusion {
    let Some(source) = source_ip(&i.source) else {
        return Exclusion::Unread;
    };
    let Some(egress) = label
        .egress
        .as_deref()
        .and_then(|e| e.parse::<IpAddr>().ok())
        .map(|ip| ip.to_canonical())
    else {
        return Exclusion::Unread;
    };
    let by = if source == egress {
        Excluded::Egress
    } else if listed.iter().any(|net| net.contains(source)) {
        Excluded::Listed
    } else {
        return Exclusion::Outside;
    };
    if i.source_verified == Some(true) {
        Exclusion::Excluded(by)
    } else {
        Exclusion::Claimed(by)
    }
}

/// The verdict on interaction `i` of `label`, whose recorded sends are
/// `sends`, whose control is in `control`, whose window is `window_ns` and
/// whose listed excluded networks are `listed` (module docs, "Verdicts").
#[must_use]
pub fn verdict(
    label: &LabelRow,
    sends: &[SendRow],
    control: ControlState,
    window_ns: Option<i64>,
    listed: &[SourceNet],
    i: &InteractionRow,
) -> Verdict {
    if control == ControlState::IsControl {
        return Verdict::Control;
    }
    let first = match first_write(sends) {
        FirstWrite::NoSend => return Verdict::NoSend,
        FirstWrite::Unknown => return Verdict::WriteUnknown,
        FirstWrite::At(span) => span,
    };
    match control {
        ControlState::IsControl | ControlState::Quiet => {}
        ControlState::Missing => return Verdict::NoControl,
        ControlState::Called => return Verdict::PathFetch,
    }
    match exclusion(label, listed, i) {
        Exclusion::Unread => return Verdict::UnknownSource,
        Exclusion::Excluded(by) => return Verdict::SourceExcluded(by),
        Exclusion::Outside | Exclusion::Claimed(_) => {}
    }
    let (Some(least), Some(most)) = (least_ahead(label), most_ahead(label)) else {
        return Verdict::BeforeSend;
    };
    // bn-2xo4j: before the send means before its write began; the window
    // runs from when it finished, so a slow write does not eat it.
    if !may_precede(first.began, least, i.received_ns) {
        return Verdict::BeforeSend;
    }
    let last_counted = first.finished.saturating_add(most);
    match window_ns {
        Some(window) if i.received_ns <= last_counted.saturating_add(window) => Verdict::Finding,
        _ => Verdict::AfterWindow,
    }
}

// ---- What a label carries ---------------------------------------------------------

/// The finding a blind label records on a match (`LabelRow::blind`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Blind {
    /// The check's id.
    pub check: String,
    /// Its title.
    pub title: String,
    /// What is wrong.
    pub description: String,
    /// How to fix it.
    pub remediation: String,
    /// Its declared severity.
    pub severity: String,
    /// Its declared confidence.
    pub confidence: String,
    /// The endpoint.
    pub endpoint: Endpoint,
    /// The point.
    pub point: PointRef,
    /// The session the scan ran as, by name.
    pub session: Option<String>,
    /// bn-76hd: on a point's label, its control label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control: Option<String>,
    /// bn-76hd: this label is a control: it is sent where no application
    /// reads it, and any interaction of it makes the point's undecided.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_control: bool,
    /// bn-76hd: the window of a callback, in nanoseconds after the first
    /// send (`scan start --oob-window`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_ns: Option<i64>,
    /// bn-9ys7f: `oob.excluded-sources` when the label was minted: a
    /// verified callback from one of them is `source-excluded`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded: Vec<SourceNet>,
}

fn cut(text: &str) -> String {
    teapot_core::redact::cut_for_message(text, MAX_TEXT)
}

impl Blind {
    fn of(check: &CheckReg, endpoint: &Endpoint, point: &Point, session: Option<&str>) -> Self {
        Self {
            check: check.id.clone(),
            title: cut(&check.title),
            description: cut(check.description.as_deref().unwrap_or_default()),
            remediation: cut(check.remediation.as_deref().unwrap_or_default()),
            severity: check.severity.as_str().to_owned(),
            confidence: check.confidence.as_str().to_owned(),
            endpoint: endpoint.clone(),
            point: point_ref(point),
            session: session.map(str::to_owned),
            control: None,
            is_control: false,
            window_ns: None,
            excluded: Vec::new(),
        }
    }

    /// The endpoint as one line: method and `scheme://host:port/template`.
    fn endpoint_line(&self) -> String {
        let e = &self.endpoint;
        format!(
            "{} {}://{}:{}{}",
            e.method, e.scheme, e.host, e.port, e.template
        )
    }

    fn info(&self) -> Result<CheckInfo, CommandError> {
        let bad = bad_blind;
        Ok(CheckInfo {
            id: self.check.clone(),
            title: self.title.clone(),
            description: self.description.clone(),
            remediation: self.remediation.clone(),
            severity: self.severity.parse::<Severity>().map_err(|_| bad())?,
            confidence: self.confidence.parse::<Confidence>().map_err(|_| bad())?,
            source: FindingSource::Active,
        })
    }
}

// ---- One scan's labels --------------------------------------------------------------

/// A point's label and its path-fetch control (module docs, "Labels").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Labels {
    /// The label the payloads carry.
    pub label: OobResult,
    /// The control label, sent where no application reads it.
    pub control: OobResult,
}

/// What one scan job minted and sent.
struct JobState {
    /// The first refusal: every later `ctx:oob` of the job gives it.
    refused: Option<(String, String)>,
    /// The labels by check, flow and point.
    labels: HashMap<(String, u64, String), Arc<Labels>>,
    /// bn-76hd: `--oob-window`, set when the scan starts ([`begin`]).
    window: Duration,
    minted: u64,
    sends: u64,
    controls: u64,
    uncontrolled: u64,
    /// bn-3gsw1: the job's identity lane, when its session declares a
    /// probe (`crate::oob_identity`).
    identity: Option<crate::oob_identity::Lane>,
}

/// The label caches of the running scan jobs. bn-bpe4: an entry exists only
/// while its job's [`JobLabels`] does: [`begin`] makes it and the guard's
/// drop removes it, so the map holds at most one entry per live scan job.
static JOBS: LazyLock<Mutex<HashMap<u64, JobState>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn jobs() -> std::sync::MutexGuard<'static, HashMap<u64, JobState>> {
    JOBS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `f` on job `job`'s cache; `None` when the job holds none (it never
/// began, or its [`JobLabels`] was dropped). Never makes an entry.
fn with_job<R>(job: u64, f: impl FnOnce(&mut JobState) -> R) -> Option<R> {
    jobs().get_mut(&job).map(f)
}

/// bn-bpe4: the refusal of a `ctx:oob` whose scan job holds no label
/// cache: it ended (its [`JobLabels`] was dropped) or never began one.
pub const NO_SCAN: &str = "oob-no-scan";

/// bn-bpe4: scan job `job`'s label cache (module docs, "Labels"), owned by
/// the scan job (`scan::run::run_in_job` holds it for its whole run).
///
/// Dropping it removes the cache, on every way the job's run ends: it
/// returns (done, failed, stopped), its future is dropped (a hard cancel),
/// or it panics (the unwind drops it). Before, the entry was removed only
/// at the scan's oob stage, so a cancelled or panicked scan left it until
/// the process exited.
#[derive(Debug)]
#[must_use = "dropping it forgets the job's labels"]
pub struct JobLabels {
    job: u64,
}

impl JobLabels {
    /// What the job minted, sent and was refused so far.
    #[must_use]
    pub fn tally(&self) -> JobTally {
        with_job(self.job, |s| JobTally {
            minted: s.minted,
            sends: s.sends,
            controls: s.controls,
            uncontrolled: s.uncontrolled,
            refused: s.refused.as_ref().map(|(reason, _)| reason.clone()),
        })
        .unwrap_or_default()
    }
}

impl Drop for JobLabels {
    fn drop(&mut self) {
        jobs().remove(&self.job);
    }
}

/// Starts job `job`'s label cache (bn-76hd: its labels carry `window`,
/// `scan start --oob-window`). The cache lives as long as the guard.
pub fn begin(job: u64, window: Duration) -> JobLabels {
    jobs().insert(
        job,
        JobState {
            refused: None,
            labels: HashMap::new(),
            window,
            minted: 0,
            sends: 0,
            controls: 0,
            uncontrolled: 0,
            identity: None,
        },
    );
    JobLabels { job }
}

/// bn-bpe4: whether job `job` holds a label cache now.
#[must_use]
pub fn has_cache(job: u64) -> bool {
    jobs().contains_key(&job)
}

/// bn-76hd: a point of job `job` whose control could not be written or
/// sent: nothing carrying its label went (`ScanOob::uncontrolled`).
pub fn uncontrolled(job: u64) {
    with_job(job, |s| s.uncontrolled += 1);
}

/// bn-3gsw1: gives job `job` its identity lane (`crate::oob_identity`):
/// each of its sends that carries a label is bracketed from now on. Does
/// nothing when the job holds no label cache.
pub fn set_lane(job: u64, lane: crate::oob_identity::Lane) {
    with_job(job, |s| s.identity = Some(lane));
}

/// bn-3gsw1: `f` on job `job`'s identity lane; `None` when it has none.
pub fn with_lane<R>(job: u64, f: impl FnOnce(&mut crate::oob_identity::Lane) -> R) -> Option<R> {
    with_job(job, |s| s.identity.as_mut().map(f)).flatten()
}

/// What one scan job minted, sent and was refused (its end takes it).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JobTally {
    /// Labels minted (controls not counted).
    pub minted: u64,
    /// Payload sends that carried a label.
    pub sends: u64,
    /// bn-76hd: control sends.
    pub controls: u64,
    /// bn-76hd: points not tested for want of a control.
    pub uncontrolled: u64,
    /// The first refusal's word.
    pub refused: Option<String>,
}

/// What a `ctx:oob` mints for.
pub struct Ask<'a> {
    /// The scan job.
    pub job: &'a JobRef,
    /// The check.
    pub check: &'a CheckReg,
    /// The endpoint's flow.
    pub flow: u64,
    /// The endpoint.
    pub endpoint: &'a Endpoint,
    /// The point.
    pub point: &'a Point,
}

/// The label of one check at one point in one scan job and its control,
/// minted the first time (module docs, "Labels").
///
/// # Errors
///
/// The refusal's reason word and message: the job's first refusal, once one
/// was made.
pub async fn label_for(
    cx: &Cx,
    engine: &EngineCtx,
    ask: &Ask<'_>,
) -> Result<Arc<Labels>, (String, String)> {
    let job = ask.job.id().0;
    let key = (
        ask.check.id.clone(),
        ask.flow,
        ask.point.id.as_str().to_owned(),
    );
    let known = with_job(job, |s| {
        if let Some(refusal) = &s.refused {
            return Some(Err(refusal.clone()));
        }
        s.labels.get(&key).map(|l| Ok(Arc::clone(l)))
    });
    let no_scan = || {
        (
            NO_SCAN.to_owned(),
            "the scan job that would own this label has no label cache (it ended)".to_owned(),
        )
    };
    match known {
        None => return Err(no_scan()),
        Some(Some(known)) => return known,
        Some(None) => {}
    }
    let window = with_job(job, |s| s.window).ok_or_else(no_scan)?;
    let window_ns = i64::try_from(window.as_nanos()).unwrap_or(i64::MAX);
    let minted = async {
        let control = mint(cx, engine, ask, None, window_ns).await?;
        let label = mint(cx, engine, ask, Some(&control.label), window_ns).await?;
        Ok::<_, CommandError>(Labels { label, control })
    };
    match minted.await {
        // bn-bpe4: a job whose cache went while the mint ran keeps nothing.
        Ok(labels) => with_job(job, |s| {
            s.minted += 1;
            let labels = Arc::new(labels);
            s.labels.insert(key, Arc::clone(&labels));
            Ok(labels)
        })
        .unwrap_or_else(|| Err(no_scan())),
        Err(error) => {
            let (reason, message) = (error.reason().to_owned(), error.message().to_owned());
            tracing::debug!(job, %reason, "a blind check's label was refused");
            with_job(job, |s| {
                s.refused
                    .get_or_insert_with(|| (reason.clone(), message.clone()));
            });
            Err((reason, message))
        }
    }
}

/// Mints one label for `ask`: the point's (naming its `control`) or, with
/// no `control`, the control itself.
async fn mint(
    cx: &Cx,
    engine: &EngineCtx,
    ask: &Ask<'_>,
    control: Option<&str>,
    window_ns: i64,
) -> Result<OobResult, CommandError> {
    let api = Api::prepare(engine)?;
    let mut blind = Blind::of(ask.check, ask.endpoint, ask.point, ask.job.session());
    blind.control = control.map(str::to_owned);
    blind.is_control = control.is_none();
    blind.window_ns = Some(window_ns);
    blind.excluded.clone_from(&api.binding.excluded);
    let blind = serde_json::to_string(&blind)
        .map_err(|e| CommandError::system("internal", e.to_string()))?;
    let role = if control.is_none() { "control " } else { "" };
    let purpose: String = format!("{role}{} {}", ask.check.id, ask.point.id.as_str())
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let purpose = teapot_core::redact::cut_for_message(&purpose, teapot_oob::wire::MAX_PURPOSE);
    let (row, urls) = mint_label(
        cx,
        &api,
        LabelAsk {
            purpose: Some(purpose),
            job: Some(ask.job.id().0),
            check: Some(ask.check.id.clone()),
            flow: Some(ask.flow),
            point: Some(cut(ask.point.id.as_str())),
            blind: Some(blind),
        },
    )
    .await?;
    Ok(OobResult {
        label: row.label,
        http: Some(urls.http),
        host: urls.host,
        https: urls.https,
        dns: urls.dns,
        refused: None,
        message: None,
    })
}

/// True when `payload` holds `label`, in any case.
#[must_use]
pub fn carries(payload: &[u8], label: &str) -> bool {
    let label = label.as_bytes();
    !label.is_empty()
        && payload
            .windows(label.len())
            .any(|w| w.eq_ignore_ascii_case(label))
}

/// Records that `flow` of job `job` carried `labels`, in one write.
///
/// bn-bpe4, bn-2xo4j: the write that sent the request whole began and
/// finished as `written` says (engine clock), `None` when either is not
/// known (module docs, "Sends").
/// A payload's carries the point's label and its control's; `control`
/// marks the control's own request.
///
/// bn-3gsw1: `bracket` is the send's identity bracket
/// (`crate::oob_identity`), kept with it in the same write, so a send of a
/// job with a probe is never recorded without one.
///
/// # Errors
///
/// The store.
#[allow(
    clippy::too_many_arguments,
    reason = "the send's job, labels, flow, write time, role and bracket"
)]
pub async fn record_send(
    cx: &Cx,
    engine: &EngineCtx,
    job: u64,
    labels: &[String],
    flow: u64,
    written: Option<WriteSpan>,
    control: bool,
    bracket: Option<store::Bracket>,
) -> Result<(), CommandError> {
    let send = move |flow| SendRow {
        flow,
        began_ns: written.map(|w| w.began),
        written_ns: written.map(|w| w.finished),
    };
    let labels = labels.to_vec();
    let recorded_ns = nanos(engine.clock.now_utc());
    write_in(cx, engine, move |tx| {
        for label in &labels {
            store::insert_send(tx, label, send(flow), recorded_ns).map_err(|e| store_error(&e))?;
            if let Some(bracket) = &bracket {
                store::bracket_send(tx, label, flow, bracket).map_err(|e| store_error(&e))?;
            }
        }
        Ok(())
    })
    .await?;
    with_job(job, |s| {
        if control {
            s.controls += 1;
        } else {
            s.sends += 1;
        }
    });
    Ok(())
}

/// bn-76hd: the names and values of `control`'s path-fetch control: each
/// of its callback names the server has, under [`CONTROL_PARAMS`].
#[must_use]
pub fn control_params(control: &OobResult) -> Vec<(String, String)> {
    [
        control.http.as_ref(),
        control.host.as_ref(),
        control.https.as_ref(),
        control.dns.as_ref(),
    ]
    .into_iter()
    .zip(CONTROL_PARAMS)
    .filter_map(|(value, name)| value.map(|v| (name.to_owned(), v.clone())))
    .collect()
}

// ---- Judging ----------------------------------------------------------------------

/// What one settle judged (`OobBlind`), counting each finding once
/// whatever the list holds (review th-1y5eqv) and showing each undecided
/// point once per label and verdict.
#[derive(Default)]
struct Tally {
    out: OobBlind,
    /// Every finding counted, not only the listed ones.
    counted: HashSet<i64>,
    /// The undecided entries kept or omitted: label and verdict.
    shown: HashSet<(String, &'static str)>,
    /// The latest `decide_after` of a pending interaction (engine nanos).
    latest: Option<i64>,
}

impl Tally {
    /// Counts a verdict written.
    const fn verdict(&mut self, v: Verdict) {
        let out = &mut self.out;
        out.judged += 1;
        match v {
            Verdict::Finding => {}
            Verdict::SourceExcluded(by) => {
                out.source_excluded += 1;
                match by {
                    Excluded::Egress => {
                        out.same_egress = true;
                        out.excluded_egress += 1;
                    }
                    Excluded::Listed => out.excluded_listed += 1,
                }
            }
            Verdict::BeforeSend => out.before_send += 1,
            Verdict::AfterWindow => out.after_window += 1,
            Verdict::NoSend => out.no_send += 1,
            Verdict::UnknownSource => out.unknown_source += 1,
            Verdict::PathFetch => out.path_fetch += 1,
            Verdict::Control => out.control += 1,
            Verdict::NoControl => out.no_control += 1,
            Verdict::WriteUnknown => out.write_unknown += 1,
        }
    }

    /// Counts finding `id`, once.
    fn finding(&mut self, id: i64, late: bool) {
        if !self.counted.insert(id) {
            return;
        }
        let out = &mut self.out;
        out.findings += 1;
        if late {
            out.late += 1;
        }
        if out.finding_ids.len() < BLIND_LISTED {
            out.finding_ids.push(id);
        }
    }

    /// bn-9ys7f: counts finding `id` made doubtful by a late control.
    fn doubted(&mut self, id: i64) {
        let out = &mut self.out;
        out.doubted += 1;
        if out.doubted_ids.len() < BLIND_LISTED {
            out.doubted_ids.push(id);
        }
    }

    /// bn-3gsw1: counts finding `id` recorded doubtful by its scan's
    /// identity probe.
    fn identity_doubted(&mut self, id: i64) {
        let out = &mut self.out;
        out.identity_doubted += 1;
        if out.identity_doubted_ids.len() < BLIND_LISTED {
            out.identity_doubted_ids.push(id);
        }
    }

    /// Shows the point of `label` as undecided by `v`, once.
    fn inconclusive(&mut self, label: &str, blind: &Blind, v: Verdict) {
        self.show(label, blind, v.as_str(), None);
    }

    /// bn-76hd: counts an interaction left pending and shows its point,
    /// once; `after` is when a collection can decide it (engine nanos).
    fn pending(&mut self, label: &str, blind: &Blind, after: Option<i64>) {
        self.out.pending += 1;
        if after > self.latest {
            self.latest = after;
            self.out.decide_after = after.and_then(rfc3339);
        }
        let after = after.and_then(rfc3339);
        self.show(label, blind, PENDING_WORD, after);
    }

    fn show(
        &mut self,
        label: &str,
        blind: &Blind,
        word: &'static str,
        decide_after: Option<String>,
    ) {
        if !self.shown.insert((label.to_owned(), word)) {
            return;
        }
        let out = &mut self.out;
        if out.inconclusive.len() >= BLIND_LISTED {
            out.inconclusive_omitted += 1;
            return;
        }
        out.inconclusive.push(OobInconclusive {
            verdict: word.to_owned(),
            check: blind.check.clone(),
            endpoint: cut(&blind.endpoint_line()),
            point: cut(&blind.point.id),
            label: label.to_owned(),
            decide_after,
        });
    }
}

/// bn-76hd: the word of a pending point in `OobBlind::inconclusive`. Not a
/// verdict: nothing is stored for it.
const PENDING_WORD: &str = "pending";

/// Engine nanos as RFC 3339 (UTC).
fn rfc3339(ns: i64) -> Option<String> {
    time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ns))
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
}

fn bad_blind() -> CommandError {
    CommandError::system("store-error", "a blind label's finding does not read")
}

/// The finding a blind label records on a match, as stored.
fn blind_of(label: &LabelRow) -> Result<Blind, CommandError> {
    label
        .blind
        .as_deref()
        .and_then(|b| serde_json::from_str(b).ok())
        .ok_or_else(bad_blind)
}

/// What the store says of `blind`'s control, the label's own sends being
/// `sends` (module docs, "Verdicts").
fn control_state(
    conn: &teapot_store::annotate::Connection,
    blind: &Blind,
    sends: &[SendRow],
) -> Result<ControlState, CommandError> {
    if blind.is_control {
        return Ok(ControlState::IsControl);
    }
    let Some(control) = &blind.control else {
        return Ok(ControlState::Missing);
    };
    let control_sends = store::sends(conn, control).map_err(|e| store_error(&e))?;
    if !controlled(sends, &control_sends) {
        return Ok(ControlState::Missing);
    }
    Ok(
        if store::called(conn, control).map_err(|e| store_error(&e))? {
            ControlState::Called
        } else {
            ControlState::Quiet
        },
    )
}

/// Judges each interaction of the check labels `jobs` names, once.
///
/// Oldest first, only those with no verdict yet, recording a finding for
/// each match the collection `decide` can decide and leaving the others
/// pending (module docs, "Deciding"); `decide` is `None` for a collection
/// that did not list every interaction, which decides no finding. `late`
/// marks a poll after the scan's end. The interactions must have been
/// collected first, the control labels' with them.
///
/// # Errors
///
/// The store, the recorder.
pub async fn settle(
    cx: &Cx,
    api: &Api<'_>,
    jobs: Jobs,
    late: bool,
    decide: Option<Decide>,
) -> Result<OobBlind, CommandError> {
    let ctx = api.ctx();
    let (origin, pin) = (api.binding.origin.clone(), api.binding.pin_text());
    let mut tally = Tally::default();
    // bn-25qzi: a called control whose points' findings were never
    // searched (an older build stopped between the control's verdict and
    // its search) is searched now, from the store. Every verdict written below carries its own doubt
    // ([`store::judge`]).
    for id in doubt_unclaimed(cx, ctx, &origin, &pin, jobs).await? {
        tally.doubted(id);
    }
    // Past the last interaction read: a pending one stays unjudged.
    let mut after: Option<(i64, String)> = None;
    for _ in 0..MAX_ROUNDS {
        let batch = {
            let conn = reader(ctx)?;
            let after = after.as_ref().map(|(ns, id)| (*ns, id.as_str()));
            store::unjudged(&conn, &origin, &pin, jobs, after, BATCH)
                .map_err(|e| store_error(&e))?
        };
        let Some((_, last)) = batch.last() else {
            break;
        };
        after = Some((last.received_ns, last.id.clone()));
        for (label, interaction) in batch {
            let blind = blind_of(&label)?;
            let (sends, control) = {
                let conn = reader(ctx)?;
                let sends = store::sends(&conn, &label.label).map_err(|e| store_error(&e))?;
                let control = control_state(&conn, &blind, &sends)?;
                (sends, control)
            };
            let v = verdict(
                &label,
                &sends,
                control,
                blind.window_ns,
                &blind.excluded,
                &interaction,
            );
            if v == Verdict::Finding {
                let at = decide.and_then(|d| {
                    decide_after(&label, &sends, blind.window_ns, d.delay_ns)
                        .map(|at| (d.listed_ns, at))
                });
                match at {
                    Some((listed, at)) if decided(listed, at) => {}
                    _ => {
                        tally.pending(&label.label, &blind, at.map(|(_, at)| at));
                        continue;
                    }
                }
            }
            let row = VerdictRow {
                interaction: interaction.id.clone(),
                label: label.label.clone(),
                verdict: v.as_str().to_owned(),
                finding: None,
                late,
                at: nanos(ctx.clock.now_utc()),
            };
            let judged = if v == Verdict::Finding {
                record(cx, ctx, &label, &blind, &sends, &interaction, row)
                    .await?
                    .map(|(id, judged)| (Some(id), judged))
            } else {
                write_in(cx, ctx, move |tx| {
                    store::judge(tx, &row).map_err(|e| store_error(&e))
                })
                .await?
                .map(|judged| (None, judged))
            };
            let Some((finding, judged)) = judged else {
                // Judged by another settle in the meantime.
                continue;
            };
            tally.verdict(v);
            if let Some(id) = finding {
                tally.finding(id, late);
            }
            // bn-3gsw1: the identity doubt, written with the finding and
            // its verdict ([`store::judge`]).
            if let Some(id) = judged.identity {
                tally.identity_doubted(id);
            }
            if v.inconclusive() {
                tally.inconclusive(&label.label, &blind, v);
            }
            for id in judged.doubted {
                tally.doubted(id);
            }
        }
    }
    Ok(tally.out)
}

/// bn-25qzi: marks the findings of at most [`BATCH`] called controls of
/// `jobs` on `server` with `pin` that were never searched
/// ([`store::unclaimed_controls`]) doubtful, in one write, and returns the
/// ones it marked.
///
/// A control's verdict and its search are one write ([`store::judge`]), so
/// this finds controls only in a store an older build left (one that
/// stopped between the two writes). Review th-3ap2ir: it reads first and
/// asks for the writer only when there is one, so a settle with nothing to
/// recover needs no writer, as before. Review th-1omtp1: one settle
/// searches at most [`BATCH`] controls; the rest stay unclaimed in the
/// store and the next settle goes on with them.
async fn doubt_unclaimed(
    cx: &Cx,
    ctx: &EngineCtx,
    server: &str,
    pin: &str,
    jobs: Jobs,
) -> Result<Vec<i64>, CommandError> {
    let any = store::unclaimed_controls(&reader(ctx)?, server, pin, jobs, 1)
        .map_err(|e| store_error(&e))?;
    if any.is_empty() {
        return Ok(Vec::new());
    }
    let at = nanos(ctx.clock.now_utc());
    let (server, pin) = (server.to_owned(), pin.to_owned());
    write_in(cx, ctx, move |tx| {
        store::doubt_unclaimed(tx, &server, &pin, jobs, at, BATCH).map_err(|e| store_error(&e))
    })
    .await
}

/// bn-gg3q: what a finding says when its interaction's source address is
/// not verified (DNS over UDP, or a DNS row from before teapot kept the
/// transport).
pub const SOURCE_CLAIM: &str = "the source address is a claim, not proof: a DNS query over UDP can be sent with any source address, so it does not show who sent it (the label it carried still shows that a party that saw it asked)";

/// bn-gg3q, review th-1nz0xr: what a finding says when the server did not
/// report whether its interaction's source is verified (an older server).
pub const SOURCE_UNREPORTED: &str = "source not reported by the server: it did not say whether the source address was verified, so it is unknown, not a claim";

/// bn-bpe4: most interactions a blind finding's detail keeps. Every
/// interaction of the finding is counted (`interaction_count`); the first
/// this many judged are kept (`interactions`).
pub const KEPT_INTERACTIONS: usize = 8;

/// bn-bpe4: most bytes of one kept interaction, written as JSON, whatever
/// the server sent.
///
/// Each text field is scrubbed whole and then cut to its own bound in
/// written (escaped) bytes ([`kept_text`]), the rest are numbers, flags and
/// fixed words. With [`KEPT_INTERACTIONS`] that is at most 32 KiB of the 64 KiB a
/// detail may hold (`teapot_store::findings::MAX_JSON`), so the list never
/// pushes the detail past its bound. Test
/// `a_kept_interaction_is_bounded_whatever_the_server_sent`.
pub const MAX_KEPT_BYTES: usize = 4096;
// The list at its most, with the rest of a detail, stays far under the
// detail's bound.
const _: () = assert!(KEPT_INTERACTIONS * MAX_KEPT_BYTES <= teapot_store::findings::MAX_JSON / 2);

/// bn-bpe4: written bytes a kept interaction's longer text fields (method,
/// target, host, SNI, note, DNS name) keep at most. The whole request is in
/// the raw export (`teapot oob show --raw`), named by `raw_sha256`.
const KEPT_TEXT: usize = 256;

/// bn-bpe4: the bytes `c` takes in a JSON string as `serde_json` writes it.
const fn json_len(c: char) -> usize {
    match c {
        '"' | '\\' | '\u{8}' | '\u{c}' | '\n' | '\r' | '\t' => 2,
        c if (c as u32) < 0x20 => 6,
        c => c.len_utf8(),
    }
}

/// bn-bpe4 (review th-zpzef8): longest text a kept field is scrubbed from
/// whole.
///
/// Past it the field is withheld ([`clean::WITHHELD`]), never cut first: a cut
/// can split a credential from the delimiter the redactor needs
/// (`user:secret@host` cut before its `@`). Four times the cleaner's
/// string bound (`findings::clean::MAX_STRING`), the most it scans whole.
/// The server's longest field, a target, is under 24 KiB; a host is at
/// most 8 KiB.
pub const SCRUB_WHOLE: usize = clean::SCAN_FACTOR * clean::MAX_STRING;

/// bn-bpe4 (review th-zpzef8): one text field of a kept interaction, and
/// whether it was shortened, by the cleaner's one rule
/// ([`clean::kept`], bn-s7kt3): withheld whole over [`SCRUB_WHOLE`], else
/// scrubbed whole (`scrub`, the recorder's redactor) and only then cut to
/// `max` written bytes ([`json_cut`]), and withheld when scrubbing the cut
/// text again would change it. So the detail's later cleaning leaves every
/// kept field as it is, and the entry stays within its bound.
fn kept_text(scrub: &dyn Fn(&str) -> String, value: &str, max: usize) -> (String, bool) {
    clean::kept(scrub, value, SCRUB_WHOLE, &|t| json_cut(t, max))
}

/// bn-bpe4: `text` cut so that, written as a JSON string, its content takes
/// at most `max` bytes; whether it was cut. Only [`kept_text`] calls it,
/// on scrubbed text.
fn json_cut(text: &str, max: usize) -> (String, bool) {
    let mut used = 0;
    for (at, c) in text.char_indices() {
        used += json_len(c);
        if used > max {
            return (text[..at].to_owned(), true);
        }
    }
    (text.to_owned(), false)
}

/// bn-gg3q: a finding's record of its interaction: every field the server
/// gave, and, when the source is not verified (DNS over UDP), that it is a
/// claim ([`SOURCE_CLAIM`]), or when the server did not say, that it is
/// unknown ([`SOURCE_UNREPORTED`]).
///
/// bn-bpe4: one entry of the detail's `interactions`, at most
/// [`MAX_KEPT_BYTES`] written: each text field is scrubbed whole with
/// `scrub` and then cut to a bound ([`kept_text`]), and `shortened` names
/// the fields cut or withheld here (`cut` names those the server cut).
fn interaction_detail(i: &InteractionRow, scrub: &dyn Fn(&str) -> String) -> serde_json::Value {
    let mut shortened: Vec<&'static str> = Vec::new();
    let mut text = |name: &'static str, value: &str, max: usize| {
        let (kept, cut) = kept_text(scrub, value, max);
        if cut {
            shortened.push(name);
        }
        kept
    };
    let id = text("id", &i.id, 32);
    let protocol = text("protocol", &i.protocol, 16);
    let source = text("source", &i.source, 64);
    let received_at = text("received_at", &i.received_at, 64);
    let method = text("method", &i.method, KEPT_TEXT);
    let target = text("target", &i.target, KEPT_TEXT);
    let host = i.host.as_deref().map(|h| text("host", h, KEPT_TEXT));
    let raw_sha256 = text("raw_sha256", &i.raw_sha256, 64);
    let sni = i.sni.as_deref().map(|v| text("sni", v, KEPT_TEXT));
    let dns = i.dns.as_ref().map(|d| {
        json!({
            "name": text("dns.name", &d.name, KEPT_TEXT),
            "qtype": d.qtype,
            "type_name": text("dns.type_name", &d.type_name, 16),
            "qclass": d.qclass,
            "transport": text("dns.transport", &d.transport, 8),
        })
    });
    let note = i.note.as_deref().map(|v| text("note", v, KEPT_TEXT));
    let cut: Vec<String> = i
        .cut
        .iter()
        .take(teapot_oob::wire::CUT_FIELDS.len())
        .map(|c| text("cut", c, 16))
        .collect();
    shortened.dedup();
    json!({
        "id": id,
        "protocol": protocol,
        "source": source,
        "received_at": received_at,
        "method": method,
        "target": target,
        "host": host,
        "raw_sha256": raw_sha256,
        "raw_len": i.raw_len,
        "source_verified": i.source_verified,
        "source_claim": match i.source_verified {
            Some(true) => None,
            Some(false) => Some(SOURCE_CLAIM),
            None => Some(SOURCE_UNREPORTED),
        },
        "sni": sni,
        "dns": dns,
        "note": note,
        "no_request": i.no_request,
        "request_unmatched": i.request_unmatched,
        "cut": cut,
        "shortened": shortened,
    })
}

/// Records the finding of a matched interaction; its id.
async fn record(
    cx: &Cx,
    ctx: &EngineCtx,
    label: &LabelRow,
    blind: &Blind,
    sends: &[SendRow],
    i: &InteractionRow,
    row: VerdictRow,
) -> Result<Option<(i64, store::Judged)>, CommandError> {
    let late = row.late;
    let info = blind.info()?;
    // A finding's label has its times and (bn-bpe4) every send its write
    // times (`verdict`). bn-2xo4j: a send is evidence when its write began
    // before the callback may have come; its time is when it finished.
    let least = least_ahead(label).unwrap_or(i64::MAX);
    let mut before: Vec<(u64, i64, i64)> = sends
        .iter()
        .filter_map(|s| Some((s.flow, s.began_ns?, s.written_ns?)))
        .filter(|&(_, began, _)| may_precede(began, least, i.received_ns))
        .collect();
    before.sort_by_key(|&(flow, began, written)| (written, began, flow));
    let first = before.first().copied();
    let at = |ns: i64| {
        time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ns))
            .ok()
            .and_then(|t| {
                t.format(&time::format_description::well_known::Rfc3339)
                    .ok()
            })
    };
    let mut report = CheckReport::new(blind.endpoint.clone());
    report.point = Some(blind.point.clone());
    report.session.clone_from(&blind.session);
    report.job = label.job;
    report.evidence = before
        .iter()
        .take(MAX_EVIDENCE)
        .map(|&(flow, _, written)| Evidence {
            flow: Some(teapot_core::flow::FlowId(flow)),
            role: EvidenceRole::Evidence,
            note: json!({"carried": "label", "sent_at": at(written)}),
        })
        .collect();
    report.detail = json!({
        "label": label.label,
        "point": blind.point.id,
        "sent": first.map(|(flow, began, written)| {
            json!({"flow": flow, "at": at(written), "began": at(began)})
        }),
        "sends": sends.len(),
        "interactions": [interaction_detail(i, &|t| ctx.findings.scrub_text(t))],
        "interaction_count": 1,
        "egress": label.egress,
        "excluded_sources": blind.excluded,
        "excluded_claim": match exclusion(label, &blind.excluded, i) {
            Exclusion::Claimed(by) => Some(by.as_str()),
            Exclusion::Unread | Exclusion::Outside | Exclusion::Excluded(_) => None,
        },
        "late": late,
        "control": blind.control,
        "window_secs": blind.window_ns.map(|w| w / 1_000_000_000),
        "matched_by": "an interaction with the label, from a verified address outside the excluded set (teapot's own egress and oob.excluded-sources) or from an unverified one, after the first send that carried it and within the window, the point's control label (sent with every payload, in the same carrier) uncalled when the window had closed",
    });
    // bn-bpe4: a callback merged into a finding is counted and, among its
    // first `KEPT_INTERACTIONS`, kept in its detail, scrubbed as the detail
    // is, once: in the verdict's own write.
    let kept = ctx
        .findings
        .clean_detail(&interaction_detail(i, &|t| ctx.findings.scrub_text(t)));
    // bn-25qzi: the finding, its verdict and the doubt the verdict implies
    // are one write ([`store::judge`]): a crash or another settle cannot
    // come between them. A verdict another settle wrote first undoes the
    // finding's write.
    let then: Then<store::Judged> = Arc::new(move |tx, recorded| {
        let row = VerdictRow {
            finding: Some(recorded.id),
            ..row.clone()
        };
        let Some(judged) = store::judge(tx, &row).map_err(finding_error)? else {
            return Ok(None);
        };
        store::keep_interaction(tx, recorded.id, &kept, KEPT_INTERACTIONS)
            .map_err(finding_error)?;
        Ok(Some(judged))
    });
    let linked = ctx
        .findings
        .record_linked(cx, &info, report, then)
        .await
        .map_err(|e| CommandError::system(e.reason(), format!("a blind finding: {e}")))?;
    Ok(linked.map(|(outcome, judged)| (outcome.recorded.id, judged)))
}

/// bn-25qzi: an out-of-band store error inside a finding's write.
fn finding_error(e: store::OobStoreError) -> FindingError {
    match e {
        store::OobStoreError::Sqlite(e) => FindingError::Sql(e),
        store::OobStoreError::Doubt(e) => e,
        other => FindingError::Invalid(other.to_string()),
    }
}

/// bn-76hd: what a scan's or a poll's verdicts tell the operator.
///
/// A target that shares teapot's egress (`oob-same-egress`), a path that
/// fetches the URLs it sees (`oob-path-fetch`), labels with no control
/// (`oob-no-control`), points still waiting for their window
/// (`oob-pending`).
#[must_use]
pub fn advice(blind: &OobBlind) -> Vec<Advice> {
    let mut out = Vec::new();
    if blind.same_egress {
        out.push(Advice::new(
            AdviceLevel::Warn,
            SAME_EGRESS,
            format!(
                "{} callback(s) came from the address the out-of-band server sees teapot's own requests come from: the target shares teapot's egress (the same host, or the same NAT), so the blind checks cannot tell its callbacks from teapot's and recorded no finding for them (source-excluded, listed in inconclusive). Scan from a host with another egress address to decide",
                blind.excluded_egress
            ),
        ));
    }
    if blind.excluded_listed > 0 {
        out.push(Advice::new(
            AdviceLevel::Info,
            EXCLUDED_SOURCE,
            format!(
                "{} callback(s) came from a network of oob.excluded-sources (kept with each label when it was minted): they are judged as teapot's own egress is, so no finding was recorded for them (source-excluded, listed in inconclusive)",
                blind.excluded_listed
            ),
        ));
    }
    if blind.doubted > 0 {
        out.push(
            Advice::new(
                AdviceLevel::Warn,
                CONTROL_LATE,
                format!(
                    "{} finding(s) were marked doubtful (doubt: control-late): the point's control label, sent with every payload where no application reads it, was called after the finding was decided, so something on the path may fetch the URLs it sees. The findings stay as they were and still fail --fail-on; see `teapot findings show ID`",
                    blind.doubted
                ),
            )
            .with_command("teapot findings list"),
        );
    }
    if blind.identity_doubted > 0 {
        out.push(
            Advice::new(
                AdviceLevel::Warn,
                crate::oob_identity::IDENTITY_DOUBT,
                format!(
                    "{} finding(s) were recorded doubtful by the identity bracket of a send that carried their label (doubt: session-drift, identity-probe-failed or identity-unread): the session the scan sent as may not have been the same principal right before and right after that send. The findings stay as they were and still fail --fail-on; see `teapot findings show ID`",
                    blind.identity_doubted
                ),
            )
            .with_command("teapot findings list"),
        );
    }
    if blind.path_fetch > 0 || blind.control > 0 {
        out.push(Advice::new(
            AdviceLevel::Warn,
            PATH_FETCH,
            format!(
                "{} interaction(s) came to a control label, sent with each payload in the same part of the request but where no application acts on it: something on the path (a proxy, a scanner, a link unfurler) fetches the URLs it sees, so {} callback(s) of those points cannot be decided and no finding was recorded for them (path-fetch, listed in inconclusive)",
                blind.control, blind.path_fetch
            ),
        ));
    }
    if blind.no_control > 0 {
        out.push(Advice::new(
            AdviceLevel::Info,
            "oob-no-control",
            format!(
                "{} callback(s) came to labels whose sends did not all carry their path-fetch control (minted by an older teapot): they were not judged findings",
                blind.no_control
            ),
        ));
    }
    if blind.pending > 0 {
        let when = blind.decide_after.as_deref().map_or_else(
            || {
                "run `teapot oob poll` with no --label, --since or --until to decide them"
                    .to_owned()
            },
            |at| format!("run `teapot oob poll` after {at} to decide them"),
        );
        out.push(Advice::new(
            AdviceLevel::Info,
            PENDING,
            format!(
                "{} callback(s) would be findings, but a point is decided only once its window has closed and the server has stored every callback of it, so the control label can still be seen: no verdict was written (pending, listed in inconclusive); {when}",
                blind.pending
            ),
        )
        .with_command("teapot oob poll"));
    }
    out
}

/// bn-76hd: what a scan's blind checks tell the operator.
///
/// [`advice`] on what its end judged, the points it did not decide
/// (`oob-pending`: they make the scan incomplete, so it warns, with the
/// latest decide time), and the points it did not test
/// (`oob-uncontrolled`).
#[must_use]
pub fn scan_advice(oob: &ScanOob) -> Vec<Advice> {
    let mut out: Vec<Advice> = oob
        .matched
        .as_ref()
        .map_or_else(Vec::new, advice)
        .into_iter()
        .filter(|a| a.kind != PENDING && a.kind != crate::oob_identity::IDENTITY_DOUBT)
        .collect();
    // bn-3gsw1: what the identity probe found, said once.
    if let Some(advice) = oob.identity.as_ref().and_then(crate::oob_identity::advice) {
        out.push(advice);
    }
    if oob.undecided > 0 {
        let when = oob.decide_after.as_deref().map_or_else(
            || "run `teapot oob poll`".to_owned(),
            |at| format!("run `teapot oob poll` after {at}"),
        );
        let came = oob.matched.as_ref().map_or(0, |m| m.pending);
        out.push(
            Advice::new(
                AdviceLevel::Warn,
                PENDING,
                format!(
                    "{} blind point(s) were not decided by the scan's end, whose window and the server's storage delay had not passed, so a callback may still make a finding; {came} callback(s) already wait as pending. The scan is incomplete: {when} to decide them, and its reply gives their findings; this scan's result stays incomplete. A longer --oob-wait decides them within the scan ({PENDING})",
                    oob.undecided
                ),
            )
            .with_command("teapot oob poll"),
        );
    }
    if oob.uncontrolled > 0 {
        out.push(Advice::new(
            AdviceLevel::Warn,
            UNCONTROLLED,
            format!(
                "{} point(s) were not tested by the blind checks: the path-fetch control could not be written into the point's part of the request (a JSON value in no object, a multipart body without its boundary, a coded body) or was not sent, and no payload goes without it",
                oob.uncontrolled
            ),
        ));
    }
    out
}

// ---- The scan's end -----------------------------------------------------------------

/// bn-76hd: the points of a scan not decided by a collection: how many,
/// and the latest decide time among them (engine nanos).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Open {
    count: u64,
    latest: Option<i64>,
}

/// bn-76hd: of points whose decide times are `times` ([`decide_after`];
/// `None`: it can never give a finding, so it is decided), those a whole
/// collection that started at `listed_ns` does not decide.
fn open_of(times: impl IntoIterator<Item = Option<i64>>, listed_ns: i64) -> Open {
    let mut open = Open::default();
    for at in times.into_iter().flatten() {
        if !decided(listed_ns, at) {
            open.count += 1;
            open.latest = open.latest.max(Some(at));
        }
    }
    open
}

/// bn-76hd: the points (controls not counted) of job `job` that a whole
/// collection started at `listed_ns` does not decide, on a server whose
/// storage delay is `delay_ns` (module docs, "The scan's end").
fn open_points(
    api: &Api<'_>,
    job: u64,
    delay_ns: i64,
    listed_ns: i64,
) -> Result<Open, CommandError> {
    let conn = reader(api.ctx())?;
    let (origin, pin) = (&api.binding.origin, api.binding.pin_text());
    let labels = store::job_labels(&conn, origin, &pin, job).map_err(|e| store_error(&e))?;
    let mut times = Vec::with_capacity(labels.len());
    for label in &labels {
        let blind = blind_of(label)?;
        if blind.is_control {
            continue;
        }
        let sends = store::sends(&conn, &label.label).map_err(|e| store_error(&e))?;
        times.push(decide_after(label, &sends, blind.window_ns, delay_ns));
    }
    Ok(open_of(times, listed_ns))
}

/// bn-76hd: the most the end waits with no `--oob-wait`: the window, the
/// storage delay and the margin, within the flag's maximum.
fn default_wait(window: Duration, delay_ns: i64) -> Duration {
    let delay = Duration::from_nanos(u64::try_from(delay_ns).unwrap_or(0));
    window
        .saturating_add(delay)
        .saturating_add(Duration::from_secs(OOB_WAIT_MARGIN))
        .min(Duration::from_secs(OOB_WAIT_MAX))
}

/// bn-76hd: waits until the engine's clock is past `latest` (every point
/// can then be decided), `bound` has passed or the job is ending, whichever
/// is first; the time waited.
async fn wait_for(
    cx: &Cx,
    engine: &EngineCtx,
    job: &JobRef,
    bound: Duration,
    latest: Option<i64>,
) -> Duration {
    let mut waited = Duration::ZERO;
    let Some(at) = latest else {
        return waited;
    };
    while waited < bound && job.ending().is_none() {
        let now = nanos(engine.clock.now_utc());
        if decided(now, at) {
            break;
        }
        let left = u64::try_from(at.saturating_sub(now))
            .unwrap_or(0)
            .saturating_add(1);
        let step = WAIT_STEP
            .min(bound.saturating_sub(waited))
            .min(Duration::from_nanos(left));
        asupersync::time::sleep(cx.now(), step).await;
        waited += step;
    }
    waited
}

/// The scan's last stage: waits, collects once and judges the job's labels.
///
/// It waits for its points to be decidable (module docs, "The scan's
/// end"). Fills `oob` (labels, sends, `wait_secs`, `polled`, `matched`,
/// `undecided`, `decide_after`, `reason`).
///
/// `wait`: `--oob-wait`; `None`: the default bound ([`default_wait`]).
/// bn-3gsw1: the identity part is what the job's brackets found.
pub async fn end_stage(
    cx: &Cx,
    engine: &EngineCtx,
    job: &JobRef,
    labels: &JobLabels,
    wait: Option<Duration>,
    oob: &mut ScanOob,
) {
    if let Some(part) = with_lane(job.id().0, |lane| lane.part()) {
        oob.identity = Some(part);
    }
    let tally = labels.tally();
    oob.labels = tally.minted;
    oob.sends = tally.sends;
    oob.controls = tally.controls;
    oob.uncontrolled = tally.uncontrolled;
    if let Some(reason) = tally.refused {
        "unavailable".clone_into(&mut oob.state);
        oob.reason = Some(reason);
    }
    if tally.minted == 0 {
        return;
    }
    let id = job.id().0;
    let window = Duration::from_secs(oob.window_secs);
    let mut waited = Duration::ZERO;
    let settled = async {
        let api = Api::prepare(engine)?;
        let delay_ns = storage_delay(cx, &api).await?;
        let bound = wait.unwrap_or_else(|| default_wait(window, delay_ns));
        let latest = open_points(&api, id, delay_ns, i64::MIN)?.latest;
        waited = wait_for(cx, engine, job, bound, latest).await;
        let listed_ns = nanos(engine.clock.now_utc());
        let (_, whole) = collect_ours(cx, &api).await?;
        let decide = whole.then_some(Decide {
            listed_ns,
            delay_ns,
        });
        let matched = settle(cx, &api, Jobs::Only(id), false, decide).await?;
        let open = if whole {
            open_points(&api, id, delay_ns, listed_ns)?
        } else {
            Open::default()
        };
        Ok::<_, CommandError>((matched, whole, open))
    }
    .await;
    oob.wait_secs = waited.as_secs();
    match settled {
        Ok((matched, whole, open)) => {
            oob.polled = whole;
            if !whole {
                oob.reason = Some("oob-poll-cut".to_owned());
            }
            oob.undecided = open.count;
            oob.decide_after = open.latest.and_then(rfc3339);
            oob.matched = Some(matched);
        }
        Err(error) => {
            tracing::debug!(job = id, reason = %error.reason(), "the scan could not collect its callbacks");
            oob.polled = false;
            oob.reason = Some(error.reason().to_owned());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::clean::WITHHELD;

    fn label(egress: &str, asked: i64, server: i64, answered: i64) -> LabelRow {
        LabelRow {
            label: "a".repeat(26),
            server: "https://oob.test:8443".to_owned(),
            pin: "sha256:00".to_owned(),
            purpose: None,
            job: Some(1),
            check: Some("ssrf.oob".to_owned()),
            flow: Some(1),
            point: Some("q:url".to_owned()),
            callback_http: "http://oob.test/a/".to_owned(),
            minted_at: String::new(),
            created_at: 0,
            egress: Some(egress.to_owned()),
            asked_ns: Some(asked),
            server_ns: Some(server),
            arrived_ns: Some(server),
            replied_ns: Some(server),
            answered_ns: Some(answered),
            blind: None,
            callback_host: None,
            callback_https: None,
            callback_dns: None,
        }
    }

    fn hit(source: &str, received_ns: i64) -> InteractionRow {
        InteractionRow {
            id: "01".to_owned(),
            label: "a".repeat(26),
            received_at: String::new(),
            received_ns,
            protocol: "http".to_owned(),
            source: source.to_owned(),
            local: String::new(),
            method: "GET".to_owned(),
            target: "/".to_owned(),
            host: None,
            head: Vec::new(),
            head_truncated: false,
            body: Vec::new(),
            body_truncated: false,
            raw: Vec::new(),
            raw_len: 0,
            raw_sha256: String::new(),
            polled_at: 0,
            sni: None,
            dns: None,
            note: None,
            no_request: false,
            request_unmatched: false,
            source_verified: Some(true),
            cut: Vec::new(),
        }
    }

    /// The recorder's redactor, whole (`Recorder::scrub_text`).
    fn scrub(text: &str) -> String {
        crate::findings::clean::Cleaner::standard().scrub(text)
    }

    const SECOND: i64 = 1_000_000_000;
    const WINDOW: Option<i64> = Some(60 * SECOND);

    const MS: i64 = 1_000_000;
    const US: i64 = 1_000;

    /// The server's clock runs 5 s ahead and the mint's round trip is 2 ms:
    /// asked at engine 100 s, minted at server 105.001 s, answered at
    /// engine 100.002 s. The server runs ahead by at least 4.999 s and at
    /// most 5.001001 s.
    fn mint5() -> LabelRow {
        label(
            "10.0.0.1",
            100 * SECOND,
            105 * SECOND + MS,
            100 * SECOND + 2 * MS,
        )
    }

    /// The order of the rules, and each one alone deciding.
    #[test]
    fn an_interaction_is_a_finding_only_from_another_address_after_the_first_send() {
        let quiet = ControlState::Quiet;
        let l = mint5();
        let sends = [
            SendRow {
                flow: 7,
                began_ns: Some(200 * SECOND),
                written_ns: Some(200 * SECOND),
            },
            SendRow {
                flow: 8,
                began_ns: Some(300 * SECOND),
                written_ns: Some(300 * SECOND),
            },
        ];
        let v = |control, window, source: &str, at| {
            verdict(&l, &sends, control, window, &[], &hit(source, at))
        };
        // After the first send (200 s engine = about 205 s server).
        assert_eq!(
            v(quiet, WINDOW, "10.0.0.9:4000", 206 * SECOND),
            Verdict::Finding
        );
        // The same moment from teapot's own address, with any port: an
        // excluded source, shown, never a finding.
        assert_eq!(
            v(quiet, WINDOW, "10.0.0.1:4000", 206 * SECOND),
            Verdict::SourceExcluded(Excluded::Egress)
        );
        assert_eq!(
            v(quiet, WINDOW, "[::ffff:10.0.0.1]:53", 206 * SECOND),
            Verdict::SourceExcluded(Excluded::Egress)
        );
        assert!(Verdict::SourceExcluded(Excluded::Egress).inconclusive());
        // Before the send even with the least the server can run ahead
        // (200 s + 4.999 s): certainly before. The server's time is rounded
        // down to the microsecond, so its last microsecond is not certain.
        assert_eq!(
            v(quiet, WINDOW, "10.0.0.9:4000", 204 * SECOND),
            Verdict::BeforeSend
        );
        assert_eq!(
            v(quiet, WINDOW, "10.0.0.9:4000", 204 * SECOND + 999 * MS - US),
            Verdict::BeforeSend
        );
        assert_eq!(
            v(quiet, WINDOW, "10.0.0.9:4000", 204 * SECOND + 999 * MS),
            Verdict::Finding
        );
        // bn-76hd (the cmdi flake): a callback 0.5 ms after the send is
        // within the mint's round trip. bn-283t's rule (the most the server
        // can run ahead) judged it before the send and lost it.
        assert_eq!(
            v(quiet, WINDOW, "10.0.0.9:4000", 205 * SECOND + MS / 2),
            Verdict::Finding
        );
        // The window runs from the first send, read with the most the
        // server can run ahead (205.001001 s): its last nanosecond counts,
        // the next does not, whatever later sends there were.
        assert_eq!(
            v(quiet, WINDOW, "10.0.0.9:4000", 265 * SECOND + MS + US),
            Verdict::Finding
        );
        assert_eq!(
            v(quiet, WINDOW, "10.0.0.9:4000", 265 * SECOND + MS + US + 1),
            Verdict::AfterWindow
        );
        // A label with no window counts nothing.
        assert_eq!(
            v(quiet, None, "10.0.0.9:4000", 206 * SECOND),
            Verdict::AfterWindow
        );
        // A source that does not read.
        assert_eq!(
            v(quiet, WINDOW, "somewhere", 206 * SECOND),
            Verdict::UnknownSource
        );
    }

    /// A rule that lacks the data it reads never makes a finding.
    #[test]
    fn missing_sends_mint_times_or_egress_never_make_a_finding() {
        let quiet = ControlState::Quiet;
        let l = mint5();
        let sends = [SendRow {
            flow: 7,
            began_ns: Some(200 * SECOND),
            written_ns: Some(200 * SECOND),
        }];
        // No send recorded: nothing the scan did can have caused it.
        assert_eq!(
            verdict(
                &l,
                &[],
                quiet,
                WINDOW,
                &[],
                &hit("10.0.0.9:4000", 206 * SECOND)
            ),
            Verdict::NoSend
        );
        // A label without its mint times cannot place anything after a send.
        for drop in [0, 1, 2, 3] {
            let mut no_clock = l.clone();
            match drop {
                0 => no_clock.asked_ns = None,
                1 => no_clock.arrived_ns = None,
                2 => no_clock.replied_ns = None,
                _ => no_clock.answered_ns = None,
            }
            assert_eq!(
                verdict(
                    &no_clock,
                    &sends,
                    quiet,
                    WINDOW,
                    &[],
                    &hit("10.0.0.9:4000", 206 * SECOND)
                ),
                Verdict::BeforeSend,
                "{drop}"
            );
        }
        // Nor one without an egress tell a source from teapot's own.
        let mut no_egress = l;
        no_egress.egress = None;
        assert_eq!(
            verdict(
                &no_egress,
                &sends,
                quiet,
                WINDOW,
                &[],
                &hit("10.0.0.9:4000", 206 * SECOND)
            ),
            Verdict::UnknownSource
        );
    }

    /// bn-76hd: a server clock that runs behind the engine's bounds the same
    /// way: the least ahead is negative.
    #[test]
    fn a_server_clock_behind_the_engines_is_read_the_same_way() {
        // 3 s behind, a 2 ms round trip: minted at server 97.001 s.
        let l = label(
            "10.0.0.1",
            100 * SECOND,
            97 * SECOND + MS,
            100 * SECOND + 2 * MS,
        );
        let sends = [SendRow {
            flow: 7,
            began_ns: Some(200 * SECOND),
            written_ns: Some(200 * SECOND),
        }];
        let v = |at| {
            verdict(
                &l,
                &sends,
                ControlState::Quiet,
                WINDOW,
                &[],
                &hit("10.0.0.9:1", at),
            )
        };
        assert_eq!(v(196 * SECOND + 990 * MS), Verdict::BeforeSend);
        assert_eq!(v(197 * SECOND), Verdict::Finding);
    }

    /// bn-9ys7f (scourge ADR SSRF-04): a verified callback from a network of
    /// `oob.excluded-sources` is `source-excluded` by the same rule as
    /// teapot's egress, said apart (`Listed`); one from outside every
    /// network is the finding.
    #[test]
    fn a_listed_network_is_excluded_like_the_egress() {
        let l = mint5();
        let sends = [SendRow {
            flow: 7,
            began_ns: Some(200 * SECOND),
            written_ns: Some(200 * SECOND),
        }];
        let listed: Vec<SourceNet> = ["10.9.0.0/16", "2001:db8::/32"]
            .iter()
            .map(|t| t.parse().expect("net"))
            .collect();
        let v = |source: &str| {
            verdict(
                &l,
                &sends,
                ControlState::Quiet,
                WINDOW,
                &listed,
                &hit(source, 206 * SECOND),
            )
        };
        let listed_v = Verdict::SourceExcluded(Excluded::Listed);
        assert_eq!(v("10.9.3.4:80"), listed_v);
        assert_eq!(v("[::ffff:10.9.3.4]:80"), listed_v);
        assert_eq!(v("[2001:db8::7]:80"), listed_v);
        assert_eq!(v("10.0.0.1:80"), Verdict::SourceExcluded(Excluded::Egress));
        assert_eq!(v("10.8.3.4:80"), Verdict::Finding);
        assert_eq!(v("[2001:db9::7]:80"), Verdict::Finding);
        assert_eq!(listed_v.as_str(), "source-excluded");
        assert!(listed_v.inconclusive());
        let mut t = Tally::default();
        t.verdict(listed_v);
        assert_eq!((t.out.source_excluded, t.out.excluded_listed), (1, 1));
        assert!(
            !t.out.same_egress,
            "a listed network is not teapot's egress"
        );
        assert!(advice(&t.out).iter().any(|a| a.kind == EXCLUDED_SOURCE));
    }

    /// Review th-lhkt6i: one callback from teapot's egress and one from a
    /// listed network are counted apart, and each warning names its own
    /// count: the same-egress one says one callback, not two.
    #[test]
    fn egress_and_listed_exclusions_are_counted_apart() {
        let mut t = Tally::default();
        t.verdict(Verdict::SourceExcluded(Excluded::Egress));
        t.verdict(Verdict::SourceExcluded(Excluded::Listed));
        assert_eq!(
            (
                t.out.source_excluded,
                t.out.excluded_egress,
                t.out.excluded_listed
            ),
            (2, 1, 1)
        );
        assert!(t.out.same_egress);
        let advice = advice(&t.out);
        let said = |kind: &str| {
            advice
                .iter()
                .find(|a| a.kind == kind)
                .map(|a| a.message.clone())
                .expect(kind)
        };
        assert!(
            said(SAME_EGRESS).starts_with("1 callback(s) "),
            "{advice:?}"
        );
        assert!(
            said(EXCLUDED_SOURCE).starts_with("1 callback(s) "),
            "{advice:?}"
        );
    }

    /// bn-9ys7f: only a verified source is excluded. A DNS query over UDP
    /// that claims teapot's egress, or a listed network, is judged as from
    /// elsewhere, and so is one whose verification the server did not
    /// report: a forged source cannot hide a callback.
    #[test]
    fn an_unverified_source_never_excludes() {
        let l = mint5();
        let sends = [SendRow {
            flow: 7,
            began_ns: Some(200 * SECOND),
            written_ns: Some(200 * SECOND),
        }];
        let listed: Vec<SourceNet> = vec!["10.9.0.0/16".parse().expect("net")];
        for verified in [Some(false), None] {
            for (source, by) in [
                ("10.0.0.1:53", Excluded::Egress),
                ("10.9.3.4:53", Excluded::Listed),
            ] {
                let mut i = hit(source, 206 * SECOND);
                i.protocol = "dns".to_owned();
                i.source_verified = verified;
                assert_eq!(exclusion(&l, &listed, &i), Exclusion::Claimed(by));
                assert_eq!(
                    verdict(&l, &sends, ControlState::Quiet, WINDOW, &listed, &i),
                    Verdict::Finding,
                    "{source} {verified:?}"
                );
                // The window and the clock still apply to it.
                i.received_ns = 204 * SECOND;
                assert_eq!(
                    verdict(&l, &sends, ControlState::Quiet, WINDOW, &listed, &i),
                    Verdict::BeforeSend
                );
            }
            let mut outside = hit("10.8.0.1:53", 206 * SECOND);
            outside.source_verified = verified;
            assert_eq!(exclusion(&l, &listed, &outside), Exclusion::Outside);
        }
        let mut unread = hit("nowhere", 206 * SECOND);
        unread.source_verified = Some(false);
        assert_eq!(exclusion(&l, &listed, &unread), Exclusion::Unread);
    }

    /// bn-9ys7f: the server's arrival and answer times narrow the clock
    /// bounds by the server's own work on the mint. With one time (both
    /// equal) the spread is the whole round trip; here the mint's round
    /// trip is 2 ms and the server worked 1.5 ms of it, so the spread is
    /// 0.5 ms (and the 1 µs of rounding), and the decide time comes that
    /// much sooner. `before-send` and the window move with it.
    #[test]
    fn the_servers_arrival_and_answer_times_narrow_the_bounds() {
        let one = mint5();
        let mut two = mint5();
        // Arrived 0.25 ms into the round trip, answered 1.5 ms later.
        two.arrived_ns = Some(105 * SECOND + MS / 4);
        two.replied_ns = Some(105 * SECOND + MS / 4 + 3 * MS / 2);
        let sends = [SendRow {
            flow: 7,
            began_ns: Some(200 * SECOND),
            written_ns: Some(200 * SECOND),
        }];
        let spread = |l: &LabelRow| most_ahead(l).expect("most") - least_ahead(l).expect("least");
        assert_eq!(spread(&one), 2 * MS + US);
        assert_eq!(spread(&two), MS / 2 + US);
        let at = |l: &LabelRow| decide_after(l, &sends, WINDOW, 3 * SECOND).expect("at");
        assert_eq!(at(&one) - at(&two), 3 * MS / 2);
        // The least ahead is now 105.00175 - 100.002 = 4.99975 s, so a
        // callback at 204.9997 s (server) is certainly before the send; with
        // one time (4.999 s) it was not.
        let early = hit("10.0.0.9:4000", 204 * SECOND + 9997 * MS / 10);
        let v = |l: &LabelRow| verdict(l, &sends, ControlState::Quiet, WINDOW, &[], &early);
        assert_eq!(v(&one), Verdict::Finding);
        assert_eq!(v(&two), Verdict::BeforeSend);
        // The window's end comes sooner too: most ahead 5.00025 s + 1 µs.
        let late = hit("10.0.0.9:4000", 265 * SECOND + MS / 2);
        let v = |l: &LabelRow| verdict(l, &sends, ControlState::Quiet, WINDOW, &[], &late);
        assert_eq!(v(&one), Verdict::Finding);
        assert_eq!(v(&two), Verdict::AfterWindow);
    }

    /// bn-9ys7f: a mint answer whose server times do not fit the mint is
    /// refused: arrival after the mint or the answer, or more server time
    /// than round trip (beyond the server's microsecond rounding).
    #[test]
    fn mint_times_must_fit_the_round_trip() {
        let (asked, answered) = (100 * SECOND, 100 * SECOND + 2 * MS);
        assert!(mint_times_fit(
            asked,
            5 * SECOND,
            5 * SECOND,
            5 * SECOND,
            answered
        ));
        assert!(mint_times_fit(
            asked,
            5 * SECOND,
            5 * SECOND + MS,
            5 * SECOND + 2 * MS,
            answered
        ));
        assert!(mint_times_fit(
            asked,
            5 * SECOND,
            5 * SECOND,
            5 * SECOND + 2 * MS + US,
            answered
        ));
        assert!(!mint_times_fit(
            asked,
            5 * SECOND,
            5 * SECOND,
            5 * SECOND + 2 * MS + US + 1,
            answered
        ));
        assert!(!mint_times_fit(
            asked,
            5 * SECOND + 1,
            5 * SECOND,
            5 * SECOND + 1,
            answered
        ));
        assert!(!mint_times_fit(
            asked,
            5 * SECOND,
            5 * SECOND + 1,
            5 * SECOND,
            answered
        ));
        assert!(!mint_times_fit(
            answered,
            5 * SECOND,
            5 * SECOND,
            5 * SECOND,
            asked
        ));
    }

    /// bn-76hd: the control decides before the source and the clock: a
    /// called control makes even a perfect callback undecided, a missing
    /// one too, and a control's own interaction is only that.
    #[test]
    fn the_control_decides_first() {
        let l = mint5();
        let sends = [SendRow {
            flow: 7,
            began_ns: Some(200 * SECOND),
            written_ns: Some(200 * SECOND),
        }];
        let good = hit("10.0.0.9:4000", 206 * SECOND);
        let v = |control| verdict(&l, &sends, control, WINDOW, &[], &good);
        assert_eq!(v(ControlState::Quiet), Verdict::Finding);
        assert_eq!(v(ControlState::Called), Verdict::PathFetch);
        assert_eq!(v(ControlState::Missing), Verdict::NoControl);
        assert_eq!(v(ControlState::IsControl), Verdict::Control);
        // Before the send or from teapot's own address, a control still
        // counts as one.
        assert_eq!(
            verdict(
                &l,
                &[],
                ControlState::IsControl,
                WINDOW,
                &[],
                &hit("10.0.0.1:1", 1)
            ),
            Verdict::Control
        );
        // A path that fetches everything is said before the source.
        assert_eq!(
            verdict(
                &l,
                &sends,
                ControlState::Called,
                WINDOW,
                &[],
                &hit("10.0.0.1:1", 206 * SECOND)
            ),
            Verdict::PathFetch
        );
        for undecided in [Verdict::PathFetch, Verdict::NoControl] {
            assert!(undecided.inconclusive());
        }
        for decided in [Verdict::Finding, Verdict::Control, Verdict::BeforeSend] {
            assert!(!decided.inconclusive());
        }
    }

    fn blind() -> Blind {
        Blind {
            check: "ssrf.oob".to_owned(),
            title: String::new(),
            description: String::new(),
            remediation: String::new(),
            severity: "high".to_owned(),
            confidence: "firm".to_owned(),
            endpoint: Endpoint {
                shape_key: String::new(),
                scheme: "http".to_owned(),
                host: "app.test".to_owned(),
                port: 80,
                method: "GET".to_owned(),
                template: "/fetch".to_owned(),
            },
            point: PointRef {
                id: "q:url".to_owned(),
                point: serde_json::Value::Null,
            },
            session: None,
            control: None,
            is_control: false,
            window_ns: None,
            excluded: Vec::new(),
        }
    }

    /// Review th-1y5eqv: 51 distinct findings, then a second interaction
    /// merged into the 51st: 51 counted, 50 listed. The list's cap does not
    /// decide what is counted.
    /// bn-gg3q: a finding from a DNS query over UDP says its source is a
    /// claim; one over TCP (or HTTP) does not, and both keep every field
    /// the server gave.
    #[test]
    fn a_finding_from_a_udp_callback_says_its_source_is_a_claim() {
        let mut udp = hit("192.0.2.9:5353", 0);
        udp.protocol = "dns".to_owned();
        udp.source_verified = Some(false);
        udp.dns = Some(teapot_store::oob::DnsRow {
            name: format!("{}.oob.test", "a".repeat(26)),
            qtype: 1,
            type_name: "A".to_owned(),
            qclass: 1,
            transport: "udp".to_owned(),
        });
        let detail = interaction_detail(&udp, &scrub);
        assert_eq!(detail["source_verified"], false);
        assert_eq!(detail["source_claim"], SOURCE_CLAIM);
        assert_eq!(detail["dns"]["transport"], "udp");
        assert_eq!(detail["dns"]["type_name"], "A");
        let mut tcp = udp;
        tcp.source_verified = Some(true);
        if let Some(d) = tcp.dns.as_mut() {
            d.transport = "tcp".to_owned();
        }
        let detail = interaction_detail(&tcp, &scrub);
        assert_eq!(detail["source_verified"], true);
        assert!(detail["source_claim"].is_null(), "{detail:#}");
        // Review th-1nz0xr: a server that did not say is unknown, not a
        // claim.
        let mut unreported = hit("192.0.2.9:80", 0);
        unreported.source_verified = None;
        let detail = interaction_detail(&unreported, &scrub);
        assert!(detail["source_verified"].is_null(), "{detail:#}");
        assert_eq!(detail["source_claim"], SOURCE_UNREPORTED);
        assert!(SOURCE_UNREPORTED.starts_with("source not reported by the server"));
        let mut https = hit("192.0.2.9:443", 0);
        https.protocol = "https".to_owned();
        https.sni = Some("x.oob.test".to_owned());
        https.request_unmatched = true;
        https.note = Some("n".to_owned());
        let detail = interaction_detail(&https, &scrub);
        assert_eq!(
            (
                &detail["sni"],
                &detail["request_unmatched"],
                &detail["note"],
                &detail["no_request"]
            ),
            (
                &json!("x.oob.test"),
                &json!(true),
                &json!("n"),
                &json!(false)
            )
        );
    }

    #[test]
    fn findings_are_counted_once_each_past_the_listed_ids() {
        let mut t = Tally::default();
        for id in 1..=51 {
            t.verdict(Verdict::Finding);
            t.finding(id, id % 2 == 0);
        }
        t.verdict(Verdict::Finding);
        t.finding(51, false);
        t.verdict(Verdict::Finding);
        t.finding(3, false);
        assert_eq!(t.out.judged, 53);
        assert_eq!(t.out.findings, 51);
        assert_eq!(t.out.late, 25);
        assert_eq!(t.out.finding_ids.len(), BLIND_LISTED);
        assert_eq!(t.out.finding_ids, (1..=50).collect::<Vec<i64>>());
    }

    /// The undecided points: once per label and verdict, the first 50, an
    /// excluded source setting `same_egress`; a pending one counted each
    /// time and shown once, with when it can be decided.
    #[test]
    fn undecided_points_are_shown_once_each() {
        let mut t = Tally::default();
        let b = blind();
        t.verdict(Verdict::SourceExcluded(Excluded::Egress));
        t.inconclusive("l1", &b, Verdict::SourceExcluded(Excluded::Egress));
        t.inconclusive("l1", &b, Verdict::SourceExcluded(Excluded::Listed));
        t.inconclusive("l1", &b, Verdict::PathFetch);
        t.pending("l2", &b, Some(1_797_000_000 * SECOND));
        t.pending("l2", &b, Some(1_797_000_000 * SECOND));
        t.pending("l3", &b, None);
        assert!(t.out.same_egress);
        assert_eq!(t.out.source_excluded, 1);
        assert_eq!(t.out.pending, 3);
        assert_eq!(t.out.judged, 1, "a pending interaction is not judged");
        assert_eq!(t.out.inconclusive.len(), 4);
        assert_eq!(
            t.out.inconclusive[0].endpoint,
            "GET http://app.test:80/fetch"
        );
        assert_eq!(t.out.inconclusive[0].point, "q:url");
        assert_eq!(t.out.inconclusive[2].verdict, "pending");
        assert_eq!(
            t.out.inconclusive[2].decide_after.as_deref(),
            Some("2026-12-11T14:40:00Z")
        );
        assert_eq!(t.out.inconclusive[3].decide_after, None);
        let advice = advice(&t.out);
        let pending = advice.iter().find(|a| a.kind == PENDING).expect("pending");
        assert!(
            pending.message.contains("after 2026-12-11T14:40:00Z"),
            "{}",
            pending.message
        );
        for n in 0..60 {
            t.inconclusive(&format!("m{n}"), &b, Verdict::NoControl);
        }
        assert_eq!(t.out.inconclusive.len(), BLIND_LISTED);
        assert_eq!(t.out.inconclusive_omitted, 14);
    }

    /// bn-76hd (review th-3jbqc1): a point is decided after its first send,
    /// the spread of the clock bounds, its window and the server's storage
    /// delay; a label without one of them never.
    #[test]
    fn a_point_is_decided_once_its_window_and_the_storage_delay_have_passed() {
        let l = mint5();
        let sends = [
            SendRow {
                flow: 8,
                began_ns: Some(300 * SECOND),
                written_ns: Some(300 * SECOND),
            },
            SendRow {
                flow: 7,
                began_ns: Some(200 * SECOND),
                written_ns: Some(200 * SECOND),
            },
        ];
        // most - least = 5.001001 s - 4.999 s.
        assert_eq!(
            decide_after(&l, &sends, WINDOW, 3 * SECOND),
            Some(200 * SECOND + 2 * MS + US + 60 * SECOND + 3 * SECOND)
        );
        assert_eq!(decide_after(&l, &sends, None, 3 * SECOND), None);
        assert_eq!(decide_after(&l, &[], WINDOW, 3 * SECOND), None);
        let mut no_clock = l;
        no_clock.answered_ns = None;
        assert_eq!(decide_after(&no_clock, &sends, WINDOW, 3 * SECOND), None);
    }

    /// bn-76hd: the storage delay is the worse of a request's read and an
    /// HTTPS connection's handshake and idle time, plus the slack; without
    /// the read or idle timeout there is none.
    #[test]
    fn the_storage_delay_is_read_from_the_servers_limits() {
        let limit = |name: &str, value: u64| teapot_oob::wire::Limit {
            name: name.to_owned(),
            value,
            reached: 0,
        };
        let plain = [
            limit("read-timeout-ms", 10_000),
            limit("idle-timeout-ms", 30_000),
        ];
        assert_eq!(delay_of(&plain), Some(12 * SECOND));
        let tls = [
            limit("read-timeout-ms", 10_000),
            limit("idle-timeout-ms", 30_000),
            limit("https-handshake-ms", 10_000),
        ];
        assert_eq!(delay_of(&tls), Some(42 * SECOND));
        assert_eq!(delay_of(&plain[..1]), None);
        assert_eq!(delay_of(&plain[1..]), None);
    }

    /// bn-76hd: a label's sends are controlled when each was also a send of
    /// its control and the control had its own request too.
    #[test]
    fn every_send_of_a_label_carries_its_control() {
        let send = |flow| SendRow {
            flow,
            began_ns: Some(1),
            written_ns: Some(1),
        };
        assert!(controlled(
            &[send(2), send(3)],
            &[send(1), send(2), send(3)]
        ));
        assert!(
            !controlled(&[send(2), send(3)], &[send(1), send(2)]),
            "flow 3 went without it"
        );
        assert!(!controlled(&[send(2)], &[send(2)]), "no request of its own");
        assert!(!controlled(&[send(2)], &[]));
        assert_eq!(control_header("teapot_oob_http"), "teapot-oob-http");
    }

    /// bn-76hd: a control's parameters hold each callback name the server
    /// has, under its own name.
    #[test]
    fn a_control_carries_each_callback_name_in_its_own_parameter() {
        let control = OobResult {
            label: "c".repeat(26),
            http: Some("http://oob.test/cc/".to_owned()),
            host: None,
            https: Some("https://cc.oob.test/".to_owned()),
            dns: Some("cc.oob.test".to_owned()),
            refused: None,
            message: None,
        };
        assert_eq!(
            control_params(&control),
            [
                (
                    "teapot_oob_http".to_owned(),
                    "http://oob.test/cc/".to_owned()
                ),
                (
                    "teapot_oob_https".to_owned(),
                    "https://cc.oob.test/".to_owned()
                ),
                ("teapot_oob_dns".to_owned(), "cc.oob.test".to_owned()),
            ]
        );
    }

    #[test]
    fn a_payload_carries_the_label_in_any_case() {
        let label = "abcdefghijklmnopqrstuvwxyz";
        assert!(carries(
            b"x=http://ABCDEFGHIJKLMNOPQRSTUVWXYZ.oob.test/",
            label
        ));
        assert!(carries(label.as_bytes(), label));
        assert!(!carries(b"abcdefghijklmnopqrstuvwxy", label));
        assert!(!carries(b"anything", ""));
    }

    /// bn-76hd (review th-1oib1o): a point is open until a whole collection
    /// starts after its decide time, whether or not a callback came; one
    /// with no decide time can never give a finding, so it is decided.
    #[test]
    fn a_point_is_open_until_a_collection_starts_after_its_decide_time() {
        let times = [None, Some(10), Some(20)];
        let open = |listed| open_of(times, listed);
        assert_eq!(
            open(10),
            Open {
                count: 2,
                latest: Some(20)
            }
        );
        assert_eq!(
            open(15),
            Open {
                count: 1,
                latest: Some(20)
            }
        );
        assert_eq!(open(20).count, 1);
        assert_eq!(open(21), Open::default());
        assert_eq!(open_of([None, None], i64::MIN), Open::default());
    }

    /// bn-76hd: with no `--oob-wait`, the end waits at most the window, the
    /// storage delay and the margin, within the flag's maximum.
    #[test]
    fn the_default_wait_is_the_window_and_the_delay_within_the_maximum() {
        let s = Duration::from_secs;
        assert_eq!(
            default_wait(s(60), 12 * SECOND),
            s(60 + 12 + OOB_WAIT_MARGIN)
        );
        assert_eq!(default_wait(s(1), 3 * SECOND), s(1 + 3 + OOB_WAIT_MARGIN));
        assert_eq!(default_wait(s(600), 12 * SECOND), s(OOB_WAIT_MAX));
    }
    // ---- bn-bpe4 ----------------------------------------------------------------

    /// bn-bpe4 (item 1): a send with no write time leaves the window with
    /// no lower bound: `write-unknown`, never a finding, and no decide time,
    /// whatever its other sends say. Every write time known: the earliest
    /// is the bound.
    #[test]
    fn a_send_with_no_write_time_makes_no_finding() {
        let l = mint5();
        let known = SendRow {
            flow: 3,
            began_ns: Some(200 * SECOND),
            written_ns: Some(200 * SECOND),
        };
        let unknown = SendRow {
            flow: 4,
            began_ns: None,
            written_ns: None,
        };
        let after = hit("10.0.0.9:4000", 205 * SECOND + 500 * MS);
        let quiet = ControlState::Quiet;
        assert_eq!(
            verdict(&l, &[known], quiet, WINDOW, &[], &after),
            Verdict::Finding
        );
        for sends in [vec![unknown], vec![known, unknown], vec![unknown, known]] {
            assert_eq!(first_write(&sends), FirstWrite::Unknown);
            assert_eq!(
                verdict(&l, &sends, quiet, WINDOW, &[], &after),
                Verdict::WriteUnknown,
                "{sends:?}"
            );
            assert_eq!(decide_after(&l, &sends, WINDOW, SECOND), None);
        }
        assert!(Verdict::WriteUnknown.inconclusive());
        assert_eq!(Verdict::WriteUnknown.as_str(), "write-unknown");
        assert_eq!(first_write(&[]), FirstWrite::NoSend);
        let later = SendRow {
            flow: 5,
            began_ns: Some(150 * SECOND),
            written_ns: Some(150 * SECOND),
        };
        assert_eq!(
            first_write(&[known, later]),
            FirstWrite::At(WriteSpan {
                began: 150 * SECOND,
                finished: 150 * SECOND
            })
        );
        let mut t = Tally::default();
        t.verdict(Verdict::WriteUnknown);
        assert_eq!(t.out.write_unknown, 1);
    }

    /// bn-bpe4 (item 1): the write time, not the admission, is the bound. A
    /// callback between the admission and the write (here: a login of
    /// 300 ms ran between them) is before the send.
    #[test]
    fn the_write_time_is_the_lower_bound_of_the_window() {
        let l = mint5();
        let admitted = 200 * SECOND;
        let written = admitted + 300 * MS;
        let between = hit("10.0.0.9:4000", 205 * SECOND + 100 * MS);
        let sends = [SendRow {
            flow: 3,
            began_ns: Some(written),
            written_ns: Some(written),
        }];
        assert_eq!(
            verdict(&l, &sends, ControlState::Quiet, WINDOW, &[], &between),
            Verdict::BeforeSend
        );
    }

    /// bn-2xo4j (review th-fgv1yb): a send's write runs from 200 s to
    /// 202 s (a slow peer took its body for 2 s), with a 1 s window. Before
    /// the send means before the write began: a callback during the write is
    /// after it. The window opens when the write finished: a callback right
    /// after the whole body is a finding, where one time for both (the
    /// write's start) judged it `after-window` and closed the point early.
    #[test]
    fn the_write_began_bounds_before_send_and_the_window_runs_from_its_end() {
        let l = mint5();
        let window = Some(SECOND);
        let sends = [SendRow {
            flow: 3,
            began_ns: Some(200 * SECOND),
            written_ns: Some(202 * SECOND),
        }];
        let v = |at| {
            verdict(
                &l,
                &sends,
                ControlState::Quiet,
                window,
                &[],
                &hit("10.0.0.9:4000", at),
            )
        };
        // Server times: the engine's plus 4.999 s at least, 5.001001 s at
        // most. Right after the whole body (202 s + 50 ms on the engine).
        assert_eq!(v(207 * SECOND + 50 * MS), Verdict::Finding);
        // During the write, after its first byte.
        assert_eq!(v(206 * SECOND), Verdict::Finding);
        // Certainly before the write began.
        assert_eq!(v(204 * SECOND + 999 * MS - US), Verdict::BeforeSend);
        // The window's last counted nanosecond, from the write's end: 202 s
        // + 5.001001 s + 1 s.
        let last = 208 * SECOND + MS + US;
        assert_eq!(v(last), Verdict::Finding);
        assert_eq!(v(last + 1), Verdict::AfterWindow);
        // The point is decided after the end, the spread, the window and the
        // delay.
        let spread = 5 * SECOND + MS + US - (5 * SECOND - MS);
        assert_eq!(
            decide_after(&l, &sends, window, 3 * SECOND),
            Some(202 * SECOND + spread + SECOND + 3 * SECOND)
        );
        // One time for both, the write's start: the same callback was lost.
        let one = [SendRow {
            flow: 3,
            began_ns: Some(200 * SECOND),
            written_ns: Some(200 * SECOND),
        }];
        assert_eq!(
            verdict(
                &l,
                &one,
                ControlState::Quiet,
                window,
                &[],
                &hit("10.0.0.9:4000", 207 * SECOND + 50 * MS)
            ),
            Verdict::AfterWindow
        );
    }

    /// bn-2xo4j (review cr-2z6m5q th-2armh4): a label pending in a v22
    /// project is judged after the v23 upgrade as v22 judged it. Its send
    /// was written at 200 s (engine; v22 kept only the finish), the server
    /// runs about 5 s ahead (`mint5`), and a verified callback from another
    /// address came at 206 s (server) inside the 60 s window. The upgrade
    /// takes the finish as the send's begin time too, so the first poll
    /// after the decide time records the finding, as on main. With no begin
    /// time the label was `write-unknown` and the finding was lost.
    #[test]
    fn a_v22_send_pending_at_the_upgrade_is_judged_as_before_it() {
        use teapot_store::annotate::Connection;
        use teapot_store::schema::{self, MIGRATIONS};
        const POINT: &str = "pppdefghijklmnopqrstuvwxyz";
        const CONTROL: &str = "cccdefghijklmnopqrstuvwxyz";
        const HIT: &str = "01JFZ0000000000000000000P1";
        let mut conn = Connection::open_in_memory().expect("open");
        conn.pragma_update(None, "foreign_keys", true).expect("fk");
        schema::apply(&mut conn, &MIGRATIONS[..22]).expect("v22");
        let pin = format!("sha256:{}", "0".repeat(64));
        let blind = format!(r#"{{"control":"{CONTROL}"}}"#);
        let (asked, server, answered) = (100 * SECOND, 105 * SECOND + MS, 100 * SECOND + 2 * MS);
        conn.execute_batch(&format!(
            "INSERT INTO oob_labels (label, server, pin, callback_http, minted_at, created_at, \
             blind, egress, asked_ns, server_ns, arrived_ns, replied_ns, answered_ns) VALUES \
             ('{POINT}', 'https://h:1', '{pin}', 'http://h/p/', 't', 1, '{blind}', '10.0.0.1', \
              {asked}, {server}, {server}, {server}, {answered}), \
             ('{CONTROL}', 'https://h:1', '{pin}', 'http://h/c/', 't', 1, \
              '{{\"is_control\":true}}', '10.0.0.1', \
              {asked}, {server}, {server}, {server}, {answered});
             INSERT INTO oob_sends (label, flow, sent_ns, written_ns) VALUES \
             ('{POINT}', 7, {w}, {w}), ('{CONTROL}', 6, {c}, {c}), ('{CONTROL}', 7, {w}, {w});
             INSERT INTO oob_interactions (id, label, received_at, received_ns, protocol, \
             source, local, method, target, head, head_truncated, body, body_truncated, raw, \
             raw_sha256, polled_at, source_verified) VALUES ('{HIT}', '{POINT}', 't', {hit}, \
             'http', '10.0.0.9:4000', '127.0.0.1:2', 'GET', '/', x'', 0, x'', 0, x'', '{sha}', \
             1, 1);",
            w = 200 * SECOND,
            c = 199 * SECOND,
            hit = 206 * SECOND,
            sha = "0".repeat(64),
        ))
        .expect("a v22 project with a pending point");
        schema::migrate(&mut conn).expect("v23");

        let label = store::label(&conn, POINT)
            .expect("read")
            .expect("the label");
        let sends = store::sends(&conn, POINT).expect("sends");
        let control = store::sends(&conn, CONTROL).expect("control sends");
        assert!(controlled(&sends, &control), "{sends:?} {control:?}");
        assert_eq!(
            first_write(&sends),
            FirstWrite::At(WriteSpan {
                began: 200 * SECOND,
                finished: 200 * SECOND
            })
        );
        let window = Some(60 * SECOND);
        let hit = store::interaction(&conn, HIT)
            .expect("read")
            .expect("the callback");
        assert_eq!(
            verdict(&label, &sends, ControlState::Quiet, window, &[], &hit),
            Verdict::Finding
        );
        assert!(decide_after(&label, &sends, window, 3 * SECOND).is_some());
    }

    /// bn-2xo4j: a send with only one of its two write times is
    /// `write-unknown`, with no decide time: the verdict never takes one for
    /// the other. The store holds no such row (v23's CHECK); this is the
    /// rule if one were read.
    #[test]
    fn a_send_with_half_a_write_interval_makes_no_finding() {
        let l = mint5();
        let after = hit("10.0.0.9:4000", 205 * SECOND + 500 * MS);
        for (began_ns, written_ns) in [(None, Some(200 * SECOND)), (Some(200 * SECOND), None)] {
            let sends = [SendRow {
                flow: 3,
                began_ns,
                written_ns,
            }];
            assert_eq!(first_write(&sends), FirstWrite::Unknown);
            assert_eq!(
                verdict(&l, &sends, ControlState::Quiet, WINDOW, &[], &after),
                Verdict::WriteUnknown
            );
            assert_eq!(decide_after(&l, &sends, WINDOW, SECOND), None);
        }
    }

    const JOB_DONE: u64 = u64::MAX - 1;
    const JOB_FAILED: u64 = u64::MAX - 2;
    const JOB_CANCELLED: u64 = u64::MAX - 3;
    const JOB_PANICKED: u64 = u64::MAX - 4;
    const JOB_NONE: u64 = u64::MAX - 5;

    /// A scan job's run as far as the cache goes: it holds the guard, as
    /// `scan::run::run_in_job` does, and counts one uncontrolled point.
    async fn scan_run(job: u64, end: &str) -> Result<(), ()> {
        let labels = begin(job, Duration::from_secs(60));
        uncontrolled(job);
        assert_eq!(labels.tally().uncontrolled, 1);
        assert!(has_cache(job));
        match end {
            "failed" => Err(()),
            "cancelled" => std::future::pending::<Result<(), ()>>().await,
            "panicked" => panic!("a scan run panicked"),
            _ => Ok(()),
        }
    }

    fn poll_once<F: std::future::Future>(f: F) -> std::task::Poll<F::Output> {
        let mut f = std::pin::pin!(f);
        f.as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
    }

    /// bn-bpe4 (item 3): a scan job's label cache goes on every exit path:
    /// done, failed, cancelled (its future dropped mid-run) and panicked.
    #[test]
    fn a_scan_jobs_label_cache_goes_however_the_run_ends() {
        assert_eq!(
            poll_once(scan_run(JOB_DONE, "done")),
            std::task::Poll::Ready(Ok(()))
        );
        assert!(!has_cache(JOB_DONE), "done");
        assert_eq!(
            poll_once(scan_run(JOB_FAILED, "failed")),
            std::task::Poll::Ready(Err(()))
        );
        assert!(!has_cache(JOB_FAILED), "failed");
        let run = Box::pin(scan_run(JOB_CANCELLED, "cancelled"));
        let mut run = run;
        assert!(poll_once(&mut run).is_pending());
        assert!(has_cache(JOB_CANCELLED), "held while the run is live");
        drop(run);
        assert!(!has_cache(JOB_CANCELLED), "cancelled");
        let panicked = std::panic::catch_unwind(|| poll_once(scan_run(JOB_PANICKED, "panicked")));
        assert!(panicked.is_err());
        assert!(!has_cache(JOB_PANICKED), "panicked");
    }

    /// bn-bpe4 (item 3): only the guard makes an entry. A count for a job
    /// with no cache (its run ended, a straggler task reports) makes none,
    /// so the map holds no more entries than live scan jobs.
    #[test]
    fn a_job_with_no_cache_gets_none_made() {
        uncontrolled(JOB_NONE);
        assert!(!has_cache(JOB_NONE));
        assert_eq!(with_job(JOB_NONE, |s| s.minted), None);
    }

    /// bn-bpe4 (item 5): one kept interaction is at most `MAX_KEPT_BYTES`
    /// written, whatever the server sent: every text field at its stored
    /// bound and made of the characters JSON writes longest.
    #[test]
    fn a_kept_interaction_is_bounded_whatever_the_server_sent() {
        let worst = |n: usize| "\u{1}".repeat(n);
        let mut i = hit(&worst(64), 0);
        i.id = worst(26);
        i.protocol = worst(16);
        i.received_at = worst(64);
        i.method = worst(teapot_oob::wire::MAX_METHOD_TEXT);
        i.target = worst(teapot_oob::wire::MAX_TARGET_TEXT);
        i.host = Some(worst(teapot_oob::wire::MAX_HOST_TEXT));
        i.raw_sha256 = worst(64);
        i.raw_len = u64::MAX;
        i.sni = Some(worst(teapot_oob::wire::MAX_SNI_TEXT));
        i.note = Some(worst(teapot_oob::wire::MAX_NOTE_TEXT));
        i.source_verified = None;
        i.dns = Some(teapot_store::oob::DnsRow {
            name: worst(teapot_oob::wire::MAX_DNS_NAME_TEXT),
            qtype: u16::MAX,
            type_name: worst(16),
            qclass: u16::MAX,
            transport: worst(16),
        });
        i.no_request = true;
        i.request_unmatched = true;
        i.cut = vec![worst(64); 64];
        let detail = interaction_detail(&i, &scrub);
        let bytes = serde_json::to_string(&detail).expect("json").len();
        assert!(bytes <= MAX_KEPT_BYTES, "{bytes} bytes");
        assert!(
            detail["shortened"]
                .as_array()
                .is_some_and(|s| s.contains(&json!("target")))
        );
        // A field under its bound is kept whole, and `shortened` is empty.
        let plain = interaction_detail(&hit("10.0.0.9:4000", 0), &scrub);
        assert_eq!(plain["target"], "/");
        assert_eq!(plain["shortened"], json!([]));
    }

    #[test]
    fn a_json_cut_counts_written_bytes() {
        assert_eq!(json_cut("abc", 3), ("abc".to_owned(), false));
        assert_eq!(json_cut("abcd", 3), ("abc".to_owned(), true));
        // A quote takes 2, a control character 6, a multi-byte one its
        // length; the cut is on a character boundary.
        assert_eq!(json_cut("a\"b", 3), ("a\"".to_owned(), true));
        assert_eq!(json_cut("\u{1}x", 6), ("\u{1}".to_owned(), true));
        assert_eq!(json_cut("é", 1), (String::new(), true));
    }

    /// Review th-zpzef8: a callback text, its secret and the part of it
    /// that must never be shown.
    const SECRETS: &[(&str, &str)] = &[
        ("/https://alice:TopSecret123@host/", "TopSecret123"),
        ("/https://alice:TopSecret123%40host/", "TopSecret123"),
        (" AKIAIOSFODNN7EXAMPLE ", "AKIAIOSFODNN7EXAMPLE"),
    ];

    /// Every 4-byte piece of `secret` that `shown` holds.
    fn pieces_of(secret: &str, shown: &str) -> Vec<String> {
        secret
            .as_bytes()
            .windows(4)
            .filter_map(|w| std::str::from_utf8(w).ok())
            .filter(|w| shown.contains(w))
            .map(str::to_owned)
            .collect()
    }

    /// Review th-zpzef8, the reviewer's reproducer: a callback target whose
    /// first 256 written bytes end just after a URL's password. Cut first,
    /// the `@` the redactor needs is gone and the password stays; scrubbed
    /// whole first, it is masked, and only then cut.
    #[test]
    fn a_credential_at_the_cut_bound_is_scrubbed_before_the_cut() {
        for (tail, secret) in &SECRETS[..2] {
            let mut i = hit("10.0.0.9:4000", 0);
            i.target = format!("/{}/?q={}{tail}", "a".repeat(26), "x".repeat(198));
            // The password ends at the 256th byte: the round-1 cut kept it
            // and dropped its `@`.
            let end = i.target.find(secret).expect("secret") + secret.len();
            assert!(end <= KEPT_TEXT && end + 4 > KEPT_TEXT, "{end}");
            assert!(
                !scrub(&i.target).contains(secret),
                "the rules mask it whole"
            );
            let detail = interaction_detail(&i, &scrub);
            let target = detail["target"].as_str().expect("target");
            assert!(pieces_of(secret, target).is_empty(), "{target}");
            assert!(target.len() <= KEPT_TEXT, "{target}");
            assert!(target.contains("[REDACTED]"), "{target}");
            // The entry is final: cleaning it again changes nothing.
            let cleaned = crate::findings::clean::Cleaner::standard()
                .object(&detail, teapot_store::findings::MAX_JSON)
                .0;
            assert_eq!(cleaned, detail);
        }
    }

    /// Review th-zpzef8: a field too long to scrub whole is withheld whole,
    /// never cut and then scrubbed.
    #[test]
    fn a_field_too_long_to_scrub_whole_is_withheld() {
        let mut i = hit("10.0.0.9:4000", 0);
        i.target = format!(
            "/?q={}/https://alice:TopSecret123@host/",
            "x".repeat(SCRUB_WHOLE)
        );
        let detail = interaction_detail(&i, &scrub);
        assert_eq!(detail["target"], WITHHELD, "{detail:#}");
        assert_eq!(detail["shortened"], json!(["target"]), "{detail:#}");
        // A field whose bound is shorter than the mark gets the mark cut.
        assert_eq!(
            kept_text(&scrub, &"x".repeat(SCRUB_WHOLE + 1), 8).0,
            "[withhel"
        );
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(512))]

        /// Review th-zpzef8: whatever comes before it (any length, letters
        /// JSON writes long or short, multi-byte ones) and so wherever the
        /// cut falls, before, inside or after it, no piece of a secret the
        /// rules mask whole is in any kept text field.
        #[test]
        fn no_piece_of_a_secret_survives_the_cut_at_any_offset(
            pad in 0_usize..400,
            filler in proptest::sample::select(vec!['x', '"', '\u{1}', 'é', ' ']),
            which in 0_usize..SECRETS.len(),
            field in 0_usize..6,
        ) {
            let (tail, secret) = SECRETS[which];
            let text = format!("{}{tail}", filler.to_string().repeat(pad));
            proptest::prop_assume!(!scrub(&text).contains(secret));
            let mut i = hit("10.0.0.9:4000", 0);
            let name = match field {
                0 => { i.target.clone_from(&text); "target" }
                1 => { i.host = Some(text.clone()); "host" }
                2 => { i.note = Some(text.clone()); "note" }
                3 => { i.sni = Some(text.clone()); "sni" }
                4 => { i.method.clone_from(&text); "method" }
                _ => {
                    i.dns = Some(teapot_store::oob::DnsRow {
                        name: text.clone(),
                        qtype: 1,
                        type_name: "A".to_owned(),
                        qclass: 1,
                        transport: "udp".to_owned(),
                    });
                    "dns"
                }
            };
            let detail = interaction_detail(&i, &scrub);
            let shown = if name == "dns" {
                detail["dns"]["name"].clone()
            } else {
                detail[name].clone()
            };
            let shown = shown.as_str().expect("a text");
            proptest::prop_assert!(pieces_of(secret, shown).is_empty(), "{name}: {shown}");
            let written = serde_json::to_string(shown).expect("json").len() - 2;
            proptest::prop_assert!(written <= KEPT_TEXT, "{written}");
        }
    }
}
