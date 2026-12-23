//! The per-job proxy listener.
//!
//! Plan 6.3, 6.5, 9.1: every browser the engine starts for a job (the
//! crawl's, bn-11yf) gets a loopback listener of its own, on a free port,
//! owned by the job. Whatever arrives there is that job's traffic, whatever
//! page script caused it: **originated** (role `ListenerRole::Job(origin)`,
//! origin `crawl` for the crawl), never relayed, so `pass.relay = allow`
//! lets nothing off the pass through. `teapot browser` keeps its relayed
//! listener (`crate::browser::listener`) unchanged.
//!
//! # Opening one (bn-11yf)
//!
//! `JobListener::open(&engine, &job)` ([`JobListener::open`]) binds `127.0.0.1:0` (the main
//! listener's loopback address when it has one), starts the accept loop in
//! the job's region and returns the listener; [`JobListener::addr`] is what
//! Chromium gets as `--proxy-server`. Nothing else is needed: the listener
//! lives exactly as long as the job's region.
//!
//! # Lifetime
//!
//! The accept loop is a task of the job's region (`JobRef::spawn`). The
//! job's end, however it comes (`finish`, `fail`, a dropped handle, `jobs
//! stop`, `teapot stop`, a budget, the refusal cap, engine teardown through
//! `Jobs::shutdown`), cancels that region: the loop stops accepting, cancels
//! its connections (a slow or stuck client included: its reads and writes
//! end with the cancel) and drops the socket, so the port is free and the
//! address leaves teapot's own-listener set. While it runs, the address is
//! in that set (`relay::loop_guard::OwnListeners`): a request on any
//! listener to it, the replay client's included (bn-3uzz), is refused as a
//! loop. Connections are capped at [`MAX_CONNECTIONS`] (or the main
//! listener's cap if lower); one more is answered `503` and closed, never
//! queued (`listener::serve`).
//!
//! # Each request (`decide_request`, from `relay::http1`)
//!
//! In order, before anything is dialled:
//!
//! 1. **The browser's own traffic** ([`own_entry`]: any host of the
//!    own-traffic table, `crate::browser::own_traffic::TABLE`, whole host,
//!    any path) is refused even when the pass lists the host: it is not the
//!    job's work. Counted in the job's `own_traffic_refused` only: no
//!    `admit()`, no unit, no request budget, not in the refused list or the
//!    refusal cap (a browser that phones home 500 times does not end the
//!    crawl). The flow is tagged `browser-own`, which the site map's
//!    follower skips (`teapot_store::sitemap`: never folded, so never in
//!    `sitemap show` or `params list`).
//! 2. **The job's end**: once the job ended, `403` with [`JOB_BUDGET`] (a
//!    budget ended it) or [`JOB_ENDED`].
//! 3. **The contained solve budget**, on a clearance-solve listener only:
//!    every attempted HTTP request or HTTPS `CONNECT`, including one later
//!    refused by scope or pass, spends one of 64 attempts and the 90 s clock.
//! 4. **Scope and pass on the final request** (`Gate::permit_checked`:
//!    names, spelling, scope as originated, and with a pass the destination
//!    rule), then teapot's own listeners for an
//!    address literal (a loop), then, with a pass attached, every address
//!    the destination resolves to (`Gate::check_address` with the permit:
//!    one allowed is enough, as the connector decides). A refusal is listed
//!    in the job's result (`JobRef::refuse`, bn-32mb: no admission, so no
//!    unit, no request budget, no rate token and no in-flight slot;
//!    counted toward `[jobs] max-refused`). A redirect off scope is the
//!    browser's next request, refused here like any other.
//! 5. **`admit()`**: the request budget, the time budget, the stop, the
//!    window and (bn-32mb) the per-host limiter. The request after the
//!    budget's last gets `403` [`JOB_BUDGET`].
//! 6. **The unit**: `Draw::in_job` on the listener's allocator (the
//!    engine's), and a stop ticket in the job, so `jobs stop` and `teapot
//!    stop` cut the request in flight. The unit is reserved here and used
//!    when the connector has a connection (`JobSend::connected`), as the
//!    replay client does: the connector checks every address it dials
//!    again, and a refusal there (a DNS answer that moved off the pass
//!    after step 3) is the job's refusal, listed with its code, its unit
//!    given back (`JobSend::refused`, bn-1u4m).
//!
//! # The session (bn-y140)
//!
//! A listener bound to session NAME ([`SessionBound`], learn-only for the
//! browser crawl) records every request of the job that was admitted and
//! had its connection with session NAME (`flows.session`, `connect_job`,
//! next to the unit): the session the job ran as, from the binding, never
//! from the request's cookies, another in-scope origin included (no
//! credential is applied there). A refused request (own traffic, scope,
//! pass, the dial) keeps none. `authz compare` then takes NAME as the
//! reference with no `--reference`.
//!
//! # The session's headers (bn-3pp4)
//!
//! A session with extra headers (a bearer token in `Authorization`) and
//! origins is bound [`ListenerUse::Headers`] ([`listener_use`]): the session
//! stage, which runs on every request of this listener before the job's
//! checks above, puts the headers on each request whose own destination
//! matches one of the session's origins (`Session::sends_credentials_to`:
//! scheme, host and port, so neither a third-party host the page loads
//! from nor the same host over another scheme or port gets them), and only
//! there. The browser is never told: the value is in no flag, no profile
//! and no page, and a page script cannot read it. Its cookies stay the
//! browser's own (CDP, bn-11yf). A header the page set under one of the
//! names is replaced and reported (`session-header-replaced` on the flow,
//! counted in the crawl's result); a `401` to a request that carried them
//! means the origin rejected them: every later request to the origins on
//! this listener is refused (`session-header-rejected`) and the crawl ends.
//! A request to a destination outside the origins is sent as the page made
//! it, tagged `session-origin`. The counts are
//! `Sessions::listener_headers(addr)`.
//!
//! # Challenges (bn-2iph)
//!
//! The classify stage (`crate::challenge::ChallengeStage`, first on the
//! response side) leaves its verdict on the exchange
//! (`ResponseEdit::classified`, `Exchange::challenge`); once the answer is
//! read, the relay hands it to [`JobSend::answered`], which reports it to
//! the job's one blocked-host count (`JobRef::record_block`, bn-175c: the
//! counter the HTTP crawl and the session sender use). No second
//! classifier, no second counter. The report is made here, on the
//! listener's response path, and not by the stage: the stage runs on every
//! listener and knows no job, while the relay holds the job's admission
//! for this very request.
//!
//! bn-175c's rule is "`host-limit` blocked responses in a row". On the
//! browser path one page load is many requests, so what counts is the
//! request the browser made for its own sake ([`Fetched::of`]):
//!
//! - a **document** (a navigation, a frame) classified a challenge counts
//!   one; an answered document starts the host's count again;
//! - a **fetch** (`Sec-Fetch-Dest: empty`) classified a challenge counts
//!   one; an answered fetch is not reported (a challenge page's own
//!   `fetch` of its platform is answered `200` and must not reset it);
//! - a **sub-resource** (script, image, style, font) is never reported:
//!   a challenge page with five sub-resources counts one, whether they are
//!   answered (they would reset the count) or challenged too (they would
//!   burn the limit in one page load).
//!
//! A failed dial (refused, unreachable, timed out; the first connection or
//! the fresh one a retry opens) counts toward `[jobs]
//! max-connect-failures` as every job send does ([`JobSend::dial_failed`],
//! bn-3rvui): after the limit `admit()` skips the target's requests as
//! `host-unreachable`.
//!
//! After the limit the job stops work on the host: `admit()` skips its
//! later requests (`host-blocked`, the code the HTTP crawl reports), before
//! any unit is reserved; they are counted in the result as the crawl's are
//! (`skipped_host_blocked`, with the host in `hosts_stopped`), not in
//! `refused`, which counts toward `[jobs] max-refused` and would end the
//! job. Other hosts go on. The one exception (bn-14ag): on a solve
//! listener the job reference carries the identity of the job's running
//! solve (`JobRef::in_clearance_solve`), so a stop that only the count made
//! does not skip the browser's requests to the host it solves while that
//! solve runs. Its own budget (step 3) bounds them.
//!
//! # Why deferring the pipeline's gate is safe
//!
//! On a job's listener the pipeline's gate ([`deferring_gate`]) lets a
//! request the gate would refuse go on to the dial, so that the job, not the
//! pipeline, answers it with its fixed `403` and lists it. Nothing is lost
//! by that: the pipeline's gate (`RequestGate::check` for `Gate`) and step 3
//! above call the one function `Gate::permit_checked` on the same final
//! request, so every check the gate makes (names, scope, the destination
//! rule) is made again before anything is dialled or written, and a gate
//! check added later is made on both paths. `gate::pipeline`'s unit test
//! holds the two to the same verdict and code.
//!
//! The request is counted `sent` once it had an upstream connection; an
//! upstream failure counts an error. A refusal is a small fixed `403`: the
//! code in an `X-Teapot-Refused` header and in the body, and no text taken
//! from the request (the flow's error has the gate's full line).
//!
//! # `CONNECT` (`decide_connect`, from `crate::connect`)
//!
//! Decided on the target before the `200`, any dial or the client's TLS
//! handshake: own traffic (as above, so `accounts.google.com` and
//! `android.clients.google.com` are refused at the `CONNECT`), the job's
//! end, a loop, scope (as `https`, or `http` when that is covered), then the
//! pass (`connect::admit`: names, then every address). On a solve listener
//! the solve budget is admitted before loop/scope/pass, so refused attempts
//! count too. A refused `CONNECT` gets the fixed `403` and is recorded with
//! the job's origin, challenged-flow parent and solve tags; nothing is
//! resolved past the pass check and nothing is dialled. An accepted
//! `CONNECT` spends no ordinary job request budget. The destination rule has nothing to judge at a
//! `CONNECT` (its destination is its own authority); `connect::admit` is
//! the main listener's check. Each request inside the tunnel is decided as
//! above, and the `Host` and the client's server name must agree with the
//! `CONNECT` target exactly as on the main listener (`connect`'s check
//! again with the server name; the gate's `destination-disagrees`). A
//! tunnel that is not intercepted (raw, pass-through, no CA) is refused
//! ([`JOB_RAW_TUNNEL`]): the job judges every request, and a raw tunnel
//! has none to judge.
//!
//! # Sessions and the job id (bn-wef0)
//!
//! A job that names a session has its listener bound to it
//! (`Sessions::bind_listener(addr, session, use)`, [`SessionBound`]; the
//! use is `LearnOnly`, or `Headers` for a session with headers) while the
//! accept loop runs, and unbound when it ends.
//! Every flow of the listener carries the job id (`flows.job`):
//! `CaptureEvent::Job` in `relay::http1::connect_job`, and
//! `AnnotationChange::Job` on the `CONNECT` flows recorded here.
//!
//! # Status
//!
//! While open, a job's listener is in `proxy status` under its job
//! (`health.jobs.active[].listeners`: address, connections open); the
//! browser's own requests it refused are the job's
//! `counters.own_traffic_refused`.
//!
//! Owner: bn-241n (M4, notes/m4-layout.md).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use teapot_core::session::SessionRef;

use crate::sessions::{ListenerUse, Sessions};

use asupersync::Cx;
use asupersync::net::tcp::TcpListenerApi;
use asupersync::runtime::TaskHandle;
use asupersync::signal::ShutdownController;
use teapot_core::flow::{Destination, FlowState, Origin, Provenance, Scheme};
use teapot_core::names::canonical::{CanonicalName, WireHost, canonicalize_server_name};
use teapot_store::record::{
    Annotation, AnnotationChange, FlowEnd, FlowStart, MessageHead, MessageKind, Record,
};

use super::{Admission, AdmitError, JobEnded, JobRef, JobState, RegionError, RequestTarget};
use crate::browser::own_traffic::{self, BROWSER_OWN_TAG, BROWSER_OWN_TRAFFIC, Entry};
use crate::browser::sandbox::SandboxGate;
use crate::connect::{self, ConnectOutcome, ConnectRequest, ConnectTarget, Denied, Route};
use crate::dispatch::{ConnContext, Dispatcher, Ended};
use crate::gate::{Gate, Permit};
use crate::listener::{self, ListenError, ListenerStats, ServeConfig, StatsSnapshot};
use crate::pipeline::gate::{GateQuery, GateVerdict, RequestGate};
use crate::pipeline::provenance::{FlowProvenance, ListenerRole};
use crate::pipeline::stage::LocalReply;
use crate::relay::local_reply;
use crate::relay::loop_guard::LOOP_DETECTED;
use crate::stop::Ticket;
use crate::stream::{ConnStream, write_all};
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

/// Connections one job listener serves at once (the main listener's cap
/// if lower). A browser keeps at most a few per host and 32 to one proxy;
/// one more is answered `503` and closed, never queued.
pub const MAX_CONNECTIONS: usize = 32;

/// The header of a job listener's refusal, with its code.
pub const REFUSED_HEADER: &str = "X-Teapot-Refused";

/// The code once a budget (requests, time) ended the job.
pub const JOB_BUDGET: &str = "job-budget";

/// The code once anything else ended the job (a stop, the refusal cap).
pub const JOB_ENDED: &str = "job-ended";

/// The code of a `CONNECT` tunnel that would not be intercepted.
pub const JOB_RAW_TUNNEL: &str = "job-raw-tunnel";

/// How long a refused `CONNECT`'s record may wait for the store.
const RECORD_GIVE_UP: Duration = Duration::from_secs(30);

/// The own-traffic table's entry for `host`, compared in canonical form.
///
/// Any entry counts as the whole host, any path: on a job's listener every
/// request to such a host is refused (module docs). `None` for an address
/// literal.
#[must_use]
pub fn own_entry(host: &str) -> Option<&'static Entry> {
    let name = own_traffic::name_of(host)?;
    own_traffic::TABLE
        .iter()
        .find(|entry| entry.host == name.as_str())
}

/// The origin a job's listener gives its flows, from the job's kind:
/// `scan` and `fuzz` their own, everything else (the crawl, M4) `crawl`.
#[must_use]
pub fn origin_of(kind: &str) -> Origin {
    match kind {
        "scan" => Origin::Scan,
        "fuzz" => Origin::Fuzz,
        _ => Origin::Crawl,
    }
}

/// The pipeline's gate on a job's listener: the gate's verdict, except that
/// a refusal lets the exchange go on to the dial, where the job decides
/// again (`decide_request`), refuses with its fixed `403` and lists it.
/// Nothing is written upstream before that decision either way.
struct DeferringGate(Arc<Gate>);

impl RequestGate for DeferringGate {
    fn check(&self, query: &GateQuery<'_>) -> GateVerdict {
        match self.0.check(query) {
            GateVerdict::Refuse(_) => GateVerdict::Allow { tags: Vec::new() },
            allowed @ GateVerdict::Allow { .. } => allowed,
        }
    }
}

/// The pipeline gate for a job listener's exchanges ([`DeferringGate`]).
#[must_use]
pub fn deferring_gate(gate: &Arc<Gate>) -> Arc<dyn RequestGate> {
    Arc::new(DeferringGate(Arc::clone(gate)))
}

// ---- refusals -------------------------------------------------------------------

/// The code of a request the crawl's state boundary refused (bn-2ixs).
pub const STATE_CHANGE_AVOIDED: &str = "state-change-avoided";

/// A request (or `CONNECT`) a job's listener refused (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRefusal {
    code: &'static str,
    /// The fixed words of the reply: never text from the request.
    words: &'static str,
    /// The flow's error: the full reason.
    line: String,
    tag: Option<&'static str>,
}

impl JobRefusal {
    const fn new(code: &'static str, words: &'static str, line: String) -> Self {
        Self {
            code,
            words,
            line,
            tag: None,
        }
    }

    fn own(host: &CanonicalName, entry: &Entry) -> Self {
        Self {
            tag: Some(BROWSER_OWN_TAG),
            ..Self::new(
                BROWSER_OWN_TRAFFIC,
                "the browser's own service call; a job's listener never sends it",
                format!(
                    "refused ({BROWSER_OWN_TRAFFIC}); {} is the browser's own service call ({}), not the job's work; nothing was sent",
                    host.as_str(),
                    entry.feature
                ),
            )
        }
    }

    const fn listed(code: &'static str, line: String) -> Self {
        Self::new(
            code,
            "this job's listener refused the request; it is listed in the job's result",
            line,
        )
    }

    fn ended(ended: &JobEnded) -> Self {
        let (code, words) = if ended.state == JobState::Budget {
            (JOB_BUDGET, "the job's budget is spent; the job has ended")
        } else {
            (JOB_ENDED, "the job has ended")
        };
        Self::new(
            code,
            words,
            format!(
                "refused ({code}); job {} has ended ({}, {})",
                ended.id, ended.state, ended.reason
            ),
        )
    }

    /// `admit()` did not admit it: the job's end, or its host stopped
    /// (bn-32mb's `host-blocked`: skipped, not a refusal, so not listed).
    fn not_admitted(error: &AdmitError) -> Self {
        match error {
            AdmitError::Ended(ended) => Self::ended(ended),
            AdmitError::Skipped(skipped) => Self::new(
                skipped.reason,
                "this job stopped work on the request's host",
                format!("refused ({}); {}", skipped.reason, skipped.message),
            ),
        }
    }

    /// The stable code (`out-of-scope`, `browser-own-traffic`,
    /// `job-budget`, ...).
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// The flow's error text.
    #[must_use]
    pub fn line(&self) -> String {
        self.line.clone()
    }

    /// The tag the refused flow gets (`browser-own`), if any.
    #[must_use]
    pub const fn tag(&self) -> Option<&'static str> {
        self.tag
    }

    /// The fixed `403`: the code in [`REFUSED_HEADER`] and the body, fixed
    /// words, no request text.
    #[must_use]
    pub fn reply(&self) -> LocalReply {
        fixed_refusal(self.code, self.words)
    }
}

/// The fixed `403` of a request refused at the dial on a job's listener.
///
/// `code` is the gate's address check's. It is the same reply as every
/// other refusal of the listener ([`JobRefusal::reply`]): the code in
/// [`REFUSED_HEADER`] and the body, no request text.
#[must_use]
pub fn dial_refusal_reply(code: &str) -> LocalReply {
    fixed_refusal(
        code,
        "this job's listener refused the request; it is listed in the job's result",
    )
}

/// bn-16w2u: the `403` of a request the upstream backend refused, on a
/// job's listener.
///
/// It says why. `reason` is
/// [`BackendRefusal::client`](crate::replay::outcome::BackendRefusal): what
/// a page may read, never the operator's message.
#[must_use]
pub fn backend_refusal_reply(code: &str, reason: &'static str) -> LocalReply {
    fixed_refusal(
        code,
        &format!(
            "the upstream backend refused the request: {reason}; nothing was sent; it is listed in the job's result"
        ),
    )
}

fn fixed_refusal(code: &str, words: &str) -> LocalReply {
    let mut reply = local_reply::reply(
        403,
        "Forbidden",
        &local_reply::Problem {
            code,
            message: words,
            fix: None,
        },
    );
    reply.headers.push(REFUSED_HEADER, code);
    reply
}

// ---- one job's traffic ------------------------------------------------------------

/// What a job's listener's connections carry (`ConnContext::job`): the job
/// and the origin of its flows.
#[derive(Debug)]
pub struct JobTraffic {
    job: JobRef,
    origin: Origin,
    /// The session the listener is bound to (bn-y140), when one is.
    session: Option<String>,
    /// Present only on a contained clearance-solve listener.
    solve: Option<Arc<crate::clearance::jobs::JobCapture>>,
    /// bn-32o40: a browser visit's listener: its client never gets a
    /// response cookie (`crate::pipeline::client_cookies`).
    client_cookies: Option<Arc<ClientCookies>>,
}

/// An accepted request of a job: its permit, its stop ticket and its
/// admission (module docs, "Each request").
#[derive(Debug)]
pub struct JobGo {
    permit: Permit,
    ticket: Option<Ticket>,
    send: JobSend,
}

impl JobGo {
    /// The permit for the connector, the stop ticket (`None` without a stop
    /// path: tests), and the admission to settle.
    #[must_use]
    pub fn into_parts(self) -> (Permit, Option<Ticket>, JobSend) {
        (self.permit, self.ticket, self.send)
    }
}

/// An admitted request of a job, settled when its exchange is over.
#[derive(Debug)]
pub struct JobSend {
    admission: Admission,
    job: JobRef,
    /// The request's pass unit, reserved and not used yet: used when a
    /// connection is made ([`JobSend::connected`]), given back when it is
    /// dropped unused.
    units: Option<crate::allocator::Units>,
    /// What a refusal at the dial is listed as.
    what: String,
    /// The request's target host, for the job's blocked-host count.
    host: String,
    /// Ordinary job traffic contributes to the blocked-host streak. A solve
    /// browser's challenge page is the mechanism being solved, not another
    /// caller request, so only the original and bounded retry own that
    /// accounting.
    count_blocks: bool,
    /// bn-3rvui: a dial for the request failed ([`JobSend::dial_failed`]):
    /// the first connection, or the fresh one a retry opened.
    dial_failed: bool,
    /// Per-solve destination serialization; released with this exchange.
    _solve_flight: Option<crate::clearance::jobs::SolveFlight>,
}

/// What a request on a job's listener is, for the blocked-host count
/// (bn-2iph, module docs "Challenges").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fetched {
    /// A page the browser navigated to (or a frame).
    Document,
    /// A `fetch()` or XHR of the page.
    Fetch,
    /// A script, an image, a style sheet, a font: a part of a page.
    SubResource,
}

impl Fetched {
    /// What `request` is, from what Chromium sends: `Sec-Fetch-Dest` when it
    /// is there (`document`, `iframe`, `frame`; `empty` for a fetch), and
    /// over plain HTTP, where Chromium sends no `Sec-Fetch-*`, the `Accept`
    /// of a navigation (it names `text/html`; a script asks `*/*`, an image
    /// `image/...`).
    #[must_use]
    pub fn of(request: &teapot_core::flow::Request) -> Self {
        let header = |name: &[u8]| {
            request
                .headers
                .get(name)
                .map(|v| String::from_utf8_lossy(v).trim().to_ascii_lowercase())
        };
        match header(b"sec-fetch-dest").as_deref() {
            Some("document" | "iframe" | "frame") => Self::Document,
            Some("empty") => Self::Fetch,
            None if header(b"accept").is_some_and(|a| a.contains("text/html")) => Self::Document,
            Some(_) | None => Self::SubResource,
        }
    }
}

impl JobSend {
    /// bn-2iph: the answer to the request was read, and the classify stage
    /// gave `challenge` (its verdict, `None` for an answer). It goes to the
    /// job's one blocked-host count, `JobRef::record_block`, as the HTTP
    /// crawl's and the session sender's answers do, by this rule (module
    /// docs, "Challenges"): a challenge on a document or a fetch counts
    /// one; an answered document starts the host's count again; a
    /// sub-resource is not reported at all, challenged or not, so the
    /// challenge page's own script and image neither burn the limit in one
    /// page load nor reset it. Returns the host's verdict when reported.
    pub fn answered(
        &self,
        request: &teapot_core::flow::Request,
        challenge: Option<&teapot_core::challenge::Challenge>,
    ) -> Option<crate::challenge::HostVerdict> {
        if !self.count_blocks {
            return None;
        }
        let blocked = challenge.cloned().map(crate::challenge::Blocked::from);
        match (Fetched::of(request), blocked) {
            (Fetched::SubResource, _) | (Fetched::Fetch, None) => None,
            (_, blocked) => Some(self.job.record_block(&self.host, blocked.as_ref())),
        }
    }

    pub(crate) const fn take_stream_unit(&mut self) -> Option<crate::allocator::Units> {
        self.units.take()
    }

    /// The request starts on its connection: its unit is used and it
    /// counts as sent in the job now (bn-2avz: a request in flight when the
    /// job ends is in its `sent` and `units`, as at the peer and in the
    /// ledger). Nothing is written upstream before this (bn-1u4m).
    pub fn connected(&mut self) {
        if let Some(mut units) = self.units.take() {
            // One unit was reserved for this request (`decide_request`
            // refuses a reservation with none left).
            let _ = units.use_one();
        }
        self.admission.connected();
    }

    /// The connector refused the request at the dial (`code`: the gate's
    /// address check, for a DNS answer that moved off the pass after the
    /// job's check): nothing was dialled or written, so no unit (it is
    /// given back) and no request budget; counted and listed in the
    /// job's result like every other refusal (bn-1u4m).
    pub fn refused(self, code: &str) {
        drop(self.units);
        self.admission.refused(code, &self.what);
    }

    /// bn-16w2u: keeps the request in the job's list of backend refusals,
    /// as `SessionSend` does. The refusal is still settled
    /// ([`JobSend::refused`]).
    pub(crate) fn record_backend_refusal(
        &self,
        method: &[u8],
        refusal: &crate::replay::outcome::BackendRefusal,
    ) {
        use super::backend_refusals::{BACKEND_REFUSAL_URL_MAX, RefusedExample};
        self.job.record_backend_refusal(
            &self.host,
            refusal.code,
            RefusedExample {
                method: String::from_utf8_lossy(method).into_owned(),
                url: teapot_core::redact::RecordedText::record_cut(
                    &self.what,
                    BACKEND_REFUSAL_URL_MAX,
                ),
            },
            &refusal.message,
            refusal.fix.as_ref(),
        );
    }

    /// bn-3rvui: a dial for the request failed (refused, unreachable,
    /// timed out: no connection was made; not a refusal of the gate's,
    /// which is [`JobSend::refused`]). [`JobSend::settle`] counts it toward
    /// the target's stop, as every job send does.
    pub const fn dial_failed(&mut self) {
        self.dial_failed = true;
    }

    /// The exchange is over: `sent` when it had an upstream connection (it
    /// counts against the request budget, with its unit); otherwise its
    /// slot is freed, and `failed` (the upstream could not be reached)
    /// counts an error. A failed dial counts toward the target's stop
    /// (`connect-failed`), also after a first connection whose fresh retry
    /// connect failed; only a request with no failed dial says the target
    /// answered (bn-3rvui). Never a silent drop.
    pub fn settle(self, sent: bool, failed: bool) {
        let reason = if self.dial_failed {
            super::CONNECT_FAILED
        } else {
            NOT_CONNECTED
        };
        match (sent, self.dial_failed) {
            (true, false) => self.admission.sent(),
            (true, true) => self.admission.sent_unanswered(reason),
            (false, _) => {
                self.admission.failed(reason);
                if failed {
                    self.job.error();
                }
            }
        }
    }
}

/// bn-3rvui: the settle reason of a listener request that ended with no
/// connection and no failed dial (a stop, the client gone, a cut before
/// the dial): nothing toward the target's stop.
const NOT_CONNECTED: &str = "not-connected";

/// Why a `CONNECT` was not admitted.
enum ConnectDenied {
    Refused(JobRefusal),
    Unresolved(String),
    /// bn-23vf: the browser's sandbox gate cut the resolve.
    SandboxGate,
}

impl JobTraffic {
    /// The traffic of `job`, with flows of `origin`.
    #[must_use]
    pub const fn new(job: JobRef, origin: Origin) -> Self {
        Self {
            job,
            origin,
            session: None,
            solve: None,
            client_cookies: None,
        }
    }

    /// A contained solve listener: no session, nested parent-job admission,
    /// exact capture and linked flows.
    #[must_use]
    pub fn clearance_solve(job: &JobRef, capture: Arc<crate::clearance::jobs::JobCapture>) -> Self {
        let job = job.nested_for_host(&capture.challenged_key());
        Self {
            job,
            origin: Origin::ClearanceSolve,
            session: None,
            solve: Some(capture),
            client_cookies: None,
        }
    }

    /// The same, for a listener bound to the session `name` (bn-y140).
    #[must_use]
    pub fn with_session(mut self, name: Option<&str>) -> Self {
        self.session = name.map(str::to_owned);
        self
    }

    /// bn-32o40: the same, for a client that must never hold a cookie.
    #[must_use]
    pub fn with_client_cookies(mut self, filter: Option<Arc<ClientCookies>>) -> Self {
        self.client_cookies = filter;
        self
    }

    /// The cookie filter of this listener's client, when it has one.
    #[must_use]
    pub fn client_cookies(&self) -> Option<Arc<ClientCookies>> {
        self.client_cookies.clone()
    }

    /// The session the job runs as on this listener: every request of the
    /// job that was sent is recorded with it (bn-y140), learn-only or not,
    /// whatever cookies the browser sent. A refused request has none.
    #[must_use]
    pub fn session(&self) -> Option<&str> {
        self.session.as_deref()
    }

    /// The job.
    #[must_use]
    pub const fn job(&self) -> &JobRef {
        &self.job
    }

    /// The origin of its flows.
    #[must_use]
    pub const fn origin(&self) -> Origin {
        self.origin
    }

    /// The role of its listener: `Job(origin)`.
    #[must_use]
    pub const fn role(&self) -> ListenerRole {
        ListenerRole::Job(self.origin)
    }

    /// Flow provenance for this listener, including the challenged flow link
    /// for a solve.
    #[must_use]
    pub fn provenance(&self) -> FlowProvenance {
        self.solve
            .as_ref()
            .and_then(|solve| solve.parent())
            .map_or_else(
                || FlowProvenance::from_listener(self.role()),
                |parent| FlowProvenance::originated(self.origin, Some(parent)),
            )
    }

    /// True on a contained clearance-solve listener: its requests earn the
    /// clearance that the paused job's own sends then present (bn-2w8r).
    /// The record keeps the HTTP/1.1-only offer they are made with (bn-inr9).
    #[must_use]
    pub const fn earns_clearance(&self) -> bool {
        self.solve.is_some()
    }

    /// Tags put on every solve flow.
    #[must_use]
    pub fn solve_tags(&self) -> Vec<String> {
        self.solve
            .as_ref()
            .map_or_else(Vec::new, |solve| solve.tags().into())
    }

    /// Mark a challenge response seen on the contained solve listener.
    pub(crate) fn note_solve_challenge(
        &self,
        destination: &Destination,
        challenge: &teapot_core::challenge::Challenge,
        request: Option<&crate::clearance::jobs::AuthenticBrowserRequest>,
    ) {
        if let Some(solve) = &self.solve {
            solve.note_challenge(destination, challenge, request);
        }
    }

    /// Consume and authenticate the private solve-browser capability before
    /// the request enters capture or the flow model.
    pub(crate) fn authorize_solve_event(
        &self,
        facts: &teapot_core::flow::ConnectionFacts,
        event: &mut teapot_core::codec::event::Event,
    ) -> Option<crate::clearance::jobs::AuthenticBrowserRequest> {
        self.solve
            .as_ref()
            .and_then(|solve| solve.authorize_event(facts, event))
    }

    /// Observe a browser request after it reached the socket. `alpn` is
    /// the TLS ALPN offer of the upstream connection that carried it.
    ///
    /// # Errors
    ///
    /// [`crate::clearance::capture::ObserveError`] when a candidate request
    /// has malformed or missing browser identity headers.
    pub(crate) fn observe_solve_request(
        &self,
        destination: &Destination,
        request: Option<&crate::clearance::jobs::AuthenticBrowserRequest>,
        earned_at: time::OffsetDateTime,
        alpn: crate::clearance::AlpnOffer,
    ) -> Result<Option<crate::clearance::jobs::Solved>, crate::clearance::capture::ObserveError>
    {
        self.solve.as_ref().map_or(Ok(None), |solve| {
            solve.observe_request(destination, request, earned_at, alpn)
        })
    }

    /// Step 1: the browser's own traffic, counted apart.
    fn own_call(&self, host: &str) -> Option<JobRefusal> {
        let name = own_traffic::name_of(host)?;
        let entry = own_entry(host)?;
        self.job.own_traffic_refused();
        tracing::info!(
            job = self.job.id().0,
            host = name.as_str(),
            "browser's own call refused on a job listener"
        );
        Some(JobRefusal::own(&name, entry))
    }

    /// The crawl's wire boundary (bn-2ixs, `jobs::boundary`): a request that
    /// trips the avoid rules, or a non-safe one the crawler did not
    /// approve, is refused here, whoever made it and after every DOM event.
    /// `body` is the request body as the dial decision sees it: `None` when
    /// it was streamed on and cannot be read.
    fn state_change(&self, query: &GateQuery<'_>, body: Option<&[u8]>) -> Option<JobRefusal> {
        let boundary = self.job.state_boundary()?;
        let line = query.request.line.as_ref()?;
        let what = what_of(query);
        let url = teapot_core::discover::Url::parse(&what).ok()?;
        let headers = &query.request.headers;
        let declared = headers.get(b"transfer-encoding").is_some()
            || headers
                .get(b"content-length")
                .is_some_and(|v| v.trim_ascii() != b"0");
        let body = match body {
            Some(bytes) if bytes.is_empty() && !declared => super::boundary::WireBody::Absent,
            Some(bytes) => super::boundary::WireBody::Held(bytes),
            None if !declared => super::boundary::WireBody::Absent,
            None => super::boundary::WireBody::Streamed,
        };
        let content_types: Vec<&[u8]> = headers.get_all(b"content-type").collect();
        let request = super::boundary::WireRequest {
            method: line.method.0.as_slice(),
            dest: headers.get(b"sec-fetch-dest"),
            mode: headers.get(b"sec-fetch-mode"),
            content_types: &content_types,
            body,
        };
        let rule = boundary.judge(&url, &request)?;
        Some(self.refuse(
            STATE_CHANGE_AVOIDED,
            format!("refused ({STATE_CHANGE_AVOIDED}); the request trips the avoid rule {rule}; nothing was sent"),
            &what,
        ))
    }

    /// bn-32o40: a browser visit's origin limit (`JobRef::origin_limit`):
    /// a request (or `CONNECT`) to any other scheme, host or port is
    /// refused, listed in the job's result and its flow tagged
    /// `visit-off-origin`, whatever in the page made it. Nothing is
    /// resolved or dialled.
    fn off_origin(&self, destination: &Destination, what: &str) -> Option<JobRefusal> {
        let limit = self.job.origin_limit()?;
        if destination == limit {
            return None;
        }
        let code = teapot_api::commands::browser_visit::OFF_ORIGIN;
        let refusal = self.refuse(
            code,
            format!(
                "refused ({code}); {what} is outside the visit's origin {}://{}:{}; nothing was sent",
                limit.scheme.as_str(),
                limit.host,
                limit.port
            ),
            what,
        );
        Some(if refusal.code() == code {
            JobRefusal {
                tag: Some(teapot_api::commands::browser_visit::OFF_ORIGIN_TAG),
                words: "outside the visit's origin; this job's listener never sends it",
                ..refusal
            }
        } else {
            refusal
        })
    }

    /// Step 2: the job's end, if it ended.
    fn ended(&self) -> Option<JobRefusal> {
        self.job
            .shared
            .ended_error()
            .map(|ended| JobRefusal::ended(&ended))
    }

    /// Lists a refusal in the job's result (no unit, no request budget),
    /// counted toward `[jobs] max-refused`. When the job has ended, the
    /// job's end is the answer instead.
    fn refuse(&self, code: &'static str, line: String, what: &str) -> JobRefusal {
        // `JobRef::refuse` (bn-32mb): no admission, so no rate token, no
        // in-flight slot, no unit and no request budget.
        match self.job.refuse(code, what) {
            Ok(()) => {
                tracing::debug!(
                    job = self.job.id().0,
                    code,
                    "job listener refused a request"
                );
                JobRefusal::listed(code, line)
            }
            Err(ended) => JobRefusal::ended(&ended),
        }
    }

    /// bn-inr9: refuses a request the relay cannot send as it must (its
    /// clearance's ALPN offer cannot be made), on the job's refusal path:
    /// the browser's own call and the job's end answer first, as in
    /// [`Self::decide_request`]; otherwise it is listed in the job's result
    /// and counted toward `[jobs] max-refused`. Nothing is dialled.
    pub(crate) fn refuse_unsendable(
        &self,
        query: &GateQuery<'_>,
        code: &'static str,
        line: String,
    ) -> JobRefusal {
        if let Some(refusal) = self.own_call(&query.destination.host) {
            return refusal;
        }
        if let Some(refusal) = self.ended() {
            return refusal;
        }
        self.refuse(code, line, &what_of(query))
    }

    /// Decides one request on the job's listener (module docs, "Each
    /// request"). Called by the proxy loop instead of its own gate check.
    ///
    /// # Errors
    ///
    /// The refusal to answer with; nothing is dialled.
    pub async fn decide_request<R, D>(
        &self,
        cx: &Cx,
        ctx: &ConnContext<R, D>,
        query: &GateQuery<'_>,
    ) -> Result<JobGo, JobRefusal>
    where
        R: Resolve + 'static,
        D: Dial,
    {
        self.decide_request_for_wire(cx, ctx, query, None, None)
            .await
    }

    pub(crate) async fn decide_request_for_wire<R, D>(
        &self,
        cx: &Cx,
        ctx: &ConnContext<R, D>,
        query: &GateQuery<'_>,
        h2_authority: Option<&[u8]>,
        body: Option<&[u8]>,
    ) -> Result<JobGo, JobRefusal>
    where
        R: Resolve + 'static,
        D: Dial,
    {
        let destination = query.destination;
        if let Some(refusal) = self.own_call(&destination.host) {
            return Err(refusal);
        }
        if let Some(refusal) = self.ended() {
            return Err(refusal);
        }
        if let Some(refusal) = self.off_origin(destination, &what_of(query)) {
            return Err(refusal);
        }
        if let Some(refusal) = self.state_change(query, body) {
            return Err(refusal);
        }
        if let Some(solve) = &self.solve
            && let Err(code) = solve.admit(ctx.clock.monotonic())
        {
            return Err(self.refuse(
                code,
                format!("refused ({code}); the contained clearance solve exhausted its budget"),
                &format!("clearance solve for {}", destination.host),
            ));
        }
        let solve_flight = match &self.solve {
            Some(solve) => Some(solve.enter(destination).ok_or_else(|| {
                self.refuse(
                    "clearance-solve-concurrency",
                    "refused (clearance-solve-concurrency): another solve-browser request to this destination is in flight".to_owned(),
                    &format!("clearance solve for {}", destination.host),
                )
            })?),
            None => None,
        };
        let target = request_target(destination);
        let what = what_of(query);
        // The same function the pipeline's gate calls (module docs,
        // "Why deferring the pipeline's gate is safe").
        let permit = match ctx.gate.permit_checked_for_wire(query, h2_authority) {
            Ok(permit) => permit,
            Err(refusal) => return Err(self.refuse(refusal.code(), refusal.line(), &what)),
        };
        if let Some(line) = loops(ctx, &destination.host, destination.port) {
            return Err(self.refuse(LOOP_DETECTED, line, &what));
        }
        if let Some(refusal) = addresses(cx, ctx, &permit, destination).await {
            return Err(self.refuse(refusal.code(), refusal.line(), &what));
        }
        let label = format!("job {} listener request", self.job.id().0);
        let admission = self
            .job
            .admit(cx, label.clone(), &target)
            .await
            .map_err(|e| JobRefusal::not_admitted(&e))?;
        // bn-1u4m: the unit is reserved here and used only once a
        // connection is made (`JobSend::connected`), as the replay client
        // does: a refusal at the dial (a DNS answer that moved off the pass
        // between this check and the connector's) gives it back.
        let reserved = match self.job.unit(cx, destination).await {
            Ok(units) if units.left() > 0 => Ok(units),
            Ok(_) => Err(crate::allocator::AllocError::Exhausted),
            Err(e) => Err(e),
        };
        let units = match reserved {
            Ok(units) => units,
            Err(e) => {
                use teapot_api::registry::Failure as _;
                // The ceiling stops the job (`Draw::in_job`); nothing was sent.
                drop(admission);
                return Err(JobRefusal::new(
                    e.reason(),
                    "the pass's request ceiling refused the request",
                    format!("refused ({}); {e}", e.reason()),
                ));
            }
        };
        let ticket = match &ctx.stop {
            Some(stop) => match stop.admit(self.job.work(label)) {
                Ok(ticket) => Some(ticket),
                Err(refused) => {
                    drop(admission);
                    return Err(JobRefusal::new(
                        refused.reason.as_str(),
                        "teapot is stopped; nothing is sent",
                        format!("refused ({}); {refused}", refused.reason.as_str()),
                    ));
                }
            },
            None => None,
        };
        Ok(JobGo {
            permit,
            ticket,
            send: JobSend {
                admission,
                job: self.job.clone(),
                units: Some(units),
                what,
                host: target.host,
                count_blocks: self.solve.is_none(),
                dial_failed: false,
                _solve_flight: solve_flight,
            },
        })
    }

    /// Decides a `CONNECT` on the job's listener before the `200` (module
    /// docs, "`CONNECT`"): `Ok` goes on as on the main listener; `Err` is
    /// the connection's outcome after the reply, recorded.
    pub(crate) async fn decide_connect<S, R, D>(
        &self,
        cx: &Cx,
        ctx: &ConnContext<R, D>,
        gate: &Gate,
        stream: &mut S,
        req: &ConnectRequest,
        target: ConnectTarget,
    ) -> Result<(ConnectTarget, connect::Admitted), ConnectOutcome>
    where
        S: ConnStream,
        R: Resolve + 'static,
        D: Dial,
    {
        let denied = match self.judge_connect(cx, ctx, gate, req, &target).await {
            Ok(admitted) => return Ok((target, admitted)),
            Err(denied) => denied,
        };
        let destination = target.destination(Scheme::Https);
        if matches!(denied, ConnectDenied::SandboxGate) {
            // bn-23vf: the gate's cut, recorded within the cut's budget; no
            // reply: the client's connection's writes are the gate's too.
            let error = connect::cut_before_tunnel(&target);
            crate::browser::gate::finalizing();
            let tag = Some(crate::browser::gate::SANDBOX_UNVERIFIED);
            self.record_connect(cx, ctx, req, Some(destination), tag, error)
                .await;
            return Err(connect::cut_outcome());
        }
        let (reply, route, tag, error) = match denied {
            ConnectDenied::Refused(refusal) => (
                local_reply::to_bytes(&refusal.reply()),
                Route::Refused(refusal.code()),
                refusal.tag(),
                refusal.line(),
            ),
            ConnectDenied::Unresolved(message) => (
                local_reply::to_bytes(&local_reply::upstream_failed(&message)),
                Route::Unresolved,
                None,
                message,
            ),
            ConnectDenied::SandboxGate => unreachable!("recorded above"),
        };
        let ended = match write_all(stream, &reply).await {
            Ok(()) => Ended::Clean,
            Err(e) if crate::stream::is_cancelled(&e) => Ended::Cancelled,
            Err(_) => Ended::ClientGone,
        };
        if self
            .record_connect(cx, ctx, req, Some(destination), tag, error)
            .await
        {
            return Err(connect::cut_outcome());
        }
        Err(ConnectOutcome { route, ended })
    }

    async fn judge_connect<R, D>(
        &self,
        cx: &Cx,
        ctx: &ConnContext<R, D>,
        gate: &Gate,
        req: &ConnectRequest,
        target: &ConnectTarget,
    ) -> Result<connect::Admitted, ConnectDenied>
    where
        R: Resolve + 'static,
        D: Dial,
    {
        let https = target.destination(Scheme::Https);
        if let Some(refusal) = self.own_call(&https.host) {
            return Err(ConnectDenied::Refused(refusal));
        }
        if let Some(refusal) = self.ended() {
            return Err(ConnectDenied::Refused(refusal));
        }
        // bn-32o40: a tunnel names a host and port only; what is inside it
        // (TLS, or a plaintext `ws://` that Chromium tunnels) is judged
        // again, request by request, with its own scheme. So a tunnel to
        // the origin's host and port is let through whatever the scheme.
        let tunnel = self.job.origin_limit().map_or_else(
            || https.clone(),
            |limit| Destination {
                scheme: limit.scheme,
                ..https.clone()
            },
        );
        if let Some(refusal) = self.off_origin(&tunnel, &format!("https://{target}")) {
            return Err(ConnectDenied::Refused(refusal));
        }
        if let Some(solve) = &self.solve
            && let Err(code) = solve.admit(ctx.clock.monotonic())
        {
            return Err(ConnectDenied::Refused(self.refuse(
                code,
                format!("refused ({code}); the contained clearance solve exhausted its budget"),
                &format!("clearance solve for {}", https.host),
            )));
        }
        let what = format!("https://{target}");
        if let Some(line) = loops(ctx, &https.host, https.port) {
            return Err(ConnectDenied::Refused(self.refuse(
                LOOP_DETECTED,
                line,
                &what,
            )));
        }
        let scope = gate.scope().current();
        let in_scope = |scheme| {
            crate::gate::scope::check_originated(
                &scope,
                &req.request,
                &req.facts,
                &target.destination(scheme),
            )
        };
        if let Err(refusal) = in_scope(Scheme::Https)
            && in_scope(Scheme::Http).is_err()
        {
            let refusal = self.refuse(refusal.code(), refusal.line(), &what);
            return Err(ConnectDenied::Refused(refusal));
        }
        match connect::admit(
            cx,
            ctx,
            gate,
            &req.request,
            &req.facts,
            target,
            Provenance::Originated,
        )
        .await
        {
            Ok(admitted) => Ok(admitted),
            Err(Denied::Refused(refusal)) => Err(ConnectDenied::Refused(self.refuse(
                refusal.code(),
                refusal.line(),
                &what,
            ))),
            Err(Denied::Unresolved(message)) => Err(ConnectDenied::Unresolved(message)),
            Err(Denied::SandboxGate) => Err(ConnectDenied::SandboxGate),
        }
    }

    /// A tunnel on the job's listener that would not be intercepted: closed
    /// after the `200`, listed, recorded (module docs).
    pub(crate) async fn refuse_raw_tunnel<R, D>(
        &self,
        cx: &Cx,
        ctx: &ConnContext<R, D>,
        req: &ConnectRequest,
        target: &ConnectTarget,
    ) -> ConnectOutcome
    where
        R: Resolve + 'static,
        D: Dial,
    {
        let https = target.destination(Scheme::Https);
        let line = format!(
            "refused ({JOB_RAW_TUNNEL}); the tunnel to {target} would not be intercepted, and a job's listener judges every request; closed"
        );
        let refusal = self.refuse(JOB_RAW_TUNNEL, line, &format!("https://{target}"));
        if self
            .record_connect(cx, ctx, req, Some(https), None, refusal.line())
            .await
        {
            return connect::cut_outcome();
        }
        ConnectOutcome {
            route: Route::Refused(JOB_RAW_TUNNEL),
            ended: Ended::Clean,
        }
    }

    /// Records a refused `CONNECT` with the job's origin: start, head, tag,
    /// end (state `error`). Gives up (unrecorded) when the store does not
    /// take it within [`RECORD_GIVE_UP`].
    ///
    /// bn-23vf: all of them go in one batch, or none: a flow is never left
    /// started alone (a close of the browser's sandbox gate near the
    /// deadline included). When the gate cut the task before a refusal is
    /// recorded, its cut is recorded instead (tagged, the refusal named in
    /// the reason), and `true` comes back.
    async fn record_connect<R, D>(
        &self,
        cx: &Cx,
        ctx: &ConnContext<R, D>,
        req: &ConnectRequest,
        destination: Option<Destination>,
        tag: Option<&'static str>,
        error: String,
    ) -> bool
    where
        R: Resolve + 'static,
        D: Dial,
    {
        use crate::pipeline::capture::{GiveUp, RecordSink as _, race, race_cut_first};
        let cut = tag != Some(crate::browser::gate::SANDBOX_UNVERIFIED) && connect::gate_cut_seen();
        let (tag, error) = if cut {
            crate::browser::gate::finalizing();
            (
                Some(crate::browser::gate::SANDBOX_UNVERIFIED),
                connect::cut_while_ending(&error),
            )
        } else {
            (tag, error)
        };
        let Some(sink) = ctx.capture_sender() else {
            return cut;
        };
        let provenance = self.provenance();
        let start = FlowStart {
            http_version: None,
            h2_stream: None,
            origin: provenance.origin(),
            provenance: provenance.policy(),
            parent: provenance.parent(),
            started_at: req.request.timing.start,
            destination,
            connection: Box::new(req.facts.clone()),
        };
        let solve_tags = self.solve_tags();
        let job = self.job.id().0;
        let ended_at = ctx.clock.now_utc();
        // bn-23vf: a revocation seen while the group waits for room makes
        // it the gate's cut (its reason, read at the revocation): built
        // anew at each try, so a stale refusal is never admitted.
        let already_cut = tag == Some(crate::browser::gate::SANDBOX_UNVERIFIED);
        let cut_error: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
        let current = || {
            let converted = cut_error
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            converted.map_or_else(
                || (tag, error.clone()),
                |cut| (Some(crate::browser::gate::SANDBOX_UNVERIFIED), cut),
            )
        };
        // `with_head` false: the request head left out, for a store bound
        // it could never fit within.
        let whole = |flow, with_head: bool| {
            let mut records = Vec::new();
            if with_head {
                let head = MessageHead::from_request(flow, MessageKind::Request, &req.request);
                records.push(Record::Head(Box::new(head)));
            }
            let (tag, error) = current();
            let tags = solve_tags.iter().cloned().chain(tag.map(str::to_owned));
            let changes = std::iter::once(AnnotationChange::Job(job))
                .chain(tags.map(AnnotationChange::AddTag));
            records.extend(changes.map(|change| Record::Annotate(Annotation { flow, change })));
            records.push(Record::FlowEnd(FlowEnd {
                flow,
                state: FlowState::Error,
                ended_at,
                error: Some(error),
                tunnel: None,
            }));
            records
        };
        let record =
            std::future::poll_fn(|task| match sink.poll_start_with(&start, &whole, task) {
                std::task::Poll::Ready(Some(Ok(_))) => std::task::Poll::Ready(Some(())),
                std::task::Poll::Ready(_) => std::task::Poll::Ready(None),
                std::task::Poll::Pending => std::task::Poll::Pending,
            });
        // bn-23vf: the one revocation-aware capture wait
        // (`pipeline::capture::race_cut_first`, `relay::streaming::cut_give_up`). A
        // close of the browser's sandbox gate while the group waits makes
        // it the cut's (built anew at each try) and gives it the cut's own
        // budget (`browser::gate::finalizing`), so the gated task's drain
        // does not end the wait for room early; the wait's own bound is
        // within that budget.
        let mut record = std::pin::pin!(record);
        let mut deadline = std::pin::pin!(asupersync::time::sleep(cx.now(), RECORD_GIVE_UP));
        let gate = crate::relay::streaming::cut_give_up(cx, RECORD_GIVE_UP);
        let recorded = match race_cut_first(record.as_mut(), gate).await {
            Ok(recorded) => recorded,
            Err(GiveUp::Cut) => {
                crate::browser::gate::finalizing();
                if !already_cut {
                    *cut_error
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                        Some(connect::cut_while_ending(&error));
                }
                // The rest of the same bound: the group is the cut's now.
                let rest = crate::relay::streaming::deadline_give_up(deadline.as_mut());
                race(record.as_mut(), rest).await.ok().flatten()
            }
            Err(GiveUp::Lose | GiveUp::Skip) => None,
        };
        if recorded.is_none() {
            tracing::debug!(job = self.job.id().0, "a refused CONNECT was not recorded");
        }
        cut || cut_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }
}

/// The job's per-host target for `destination`.
fn request_target(destination: &Destination) -> RequestTarget {
    RequestTarget::new(
        destination.scheme.to_string(),
        destination.host.clone(),
        destination.port,
    )
}

/// What a refused request is listed as: `scheme://host:port` and the path
/// of the request target (cut by the job's account).
fn what_of(query: &GateQuery<'_>) -> String {
    listed(query.request, query.destination)
}

/// [`what_of`], for an injection into the WebSocket `request` opened.
pub(crate) fn listed(request: &teapot_core::flow::Request, d: &Destination) -> String {
    let path = request
        .line
        .as_ref()
        .map(|line| String::from_utf8_lossy(line.target.as_bytes()).into_owned())
        .and_then(|target| {
            if target.starts_with('/') {
                return Some(target);
            }
            // Absolute form: what follows the authority.
            let rest = target.split_once("://")?.1;
            rest.find(['/', '?']).map(|at| rest[at..].to_owned())
        })
        .unwrap_or_default();
    let host = if d.host.contains(':') {
        format!("[{}]", d.host)
    } else {
        d.host.clone()
    };
    format!("{}://{host}:{}{path}", d.scheme, d.port)
}

/// The loop refusal's line when `host` is an address literal of one of
/// teapot's own listeners (`relay::loop_guard`). A name that resolves to
/// one is refused by the connector's guard when dialled.
fn loops<R, D>(ctx: &ConnContext<R, D>, host: &str, port: u16) -> Option<String>
where
    R: Resolve + 'static,
    D: Dial,
{
    let Ok(WireHost::Address(ip)) = canonicalize_server_name(host.as_bytes()) else {
        return None;
    };
    let addr = SocketAddr::new(ip, port);
    ctx.listeners.contains(addr).then(|| {
        format!(
            "{addr} refused ({LOOP_DETECTED}); {addr} is teapot's own listener; a request to it would loop; fix: {}",
            crate::relay::loop_guard::LOOP_FIX
        )
    })
}

/// With a pass attached, the pass's answer for every address `destination`
/// resolves to (one allowed is enough): the refusal when none is. A name
/// that does not resolve is not refused here (the connector says so).
async fn addresses<R, D>(
    cx: &Cx,
    ctx: &ConnContext<R, D>,
    permit: &Permit,
    destination: &Destination,
) -> Option<crate::gate::Refusal>
where
    R: Resolve + 'static,
    D: Dial,
{
    let gate = &ctx.gate;
    if !gate.is_bound() {
        return None;
    }
    let (ips, name): (Vec<IpAddr>, Option<CanonicalName>) =
        match canonicalize_server_name(destination.host.as_bytes()) {
            Ok(WireHost::Address(ip)) => (vec![ip], None),
            Ok(WireHost::Name(name)) => {
                let lookup = ctx.resolver.resolve(cx, name.as_str());
                match asupersync::time::timeout(cx.now(), ctx.settings.upstream_timeout, lookup)
                    .await
                {
                    Ok(Ok(resolved)) => (resolved.addrs, Some(name)),
                    Ok(Err(_)) | Err(_) => return None,
                }
            }
            Ok(_) | Err(_) => return None,
        };
    let mut first = None;
    for ip in ips {
        match gate.check_address(
            SocketAddr::new(ip, destination.port),
            Some(permit),
            name.as_ref(),
        ) {
            Ok(_) => return None,
            Err(refusal) => {
                first.get_or_insert(refusal);
            }
        }
    }
    first
}

// ---- the listener ---------------------------------------------------------------------

/// Why no job listener could be opened.
#[derive(Debug, thiserror::Error)]
pub enum JobListenerError {
    /// The engine has no listener starter yet (a bug: it is installed at
    /// start-up, `BrowserListeners::install`).
    #[error("the engine cannot open a listener for the job yet")]
    NotReady,
    /// Binding failed.
    #[error(transparent)]
    Listen(#[from] ListenError),
    /// The listener's address could not be read.
    #[error("the job's listener has no address: {0}")]
    Address(std::io::Error),
    /// The job ended (or its region refused the task): nothing was opened.
    #[error(transparent)]
    Job(#[from] RegionError),
}

/// How a job listener uses `session` (module docs, "The session's
/// headers"): [`ListenerUse::Headers`] for a named session with extra
/// headers and origins, else [`ListenerUse::LearnOnly`].
#[must_use]
pub fn listener_use(sessions: &Sessions, session: &SessionRef) -> ListenerUse {
    match session {
        SessionRef::Named(name) if sessions.sends_headers(name) => ListenerUse::Headers,
        _ => ListenerUse::LearnOnly,
    }
}

/// A job listener bound to its job's session for as long as this lives.
///
/// bn-wef0's `Sessions::bind_listener` with [`ListenerUse::LearnOnly`]: the
/// crawl's browser keeps its own cookies (given through CDP by bn-11yf),
/// and the session learns from the responses. A session with extra headers
/// is bound [`ListenerUse::Headers`] (bn-3pp4): the listener adds them to
/// the requests for the session's origins.
#[derive(Debug)]
pub struct SessionBound {
    sessions: Sessions,
    addr: SocketAddr,
    session: SessionRef,
}

impl SessionBound {
    /// Binds `addr` to the session `name`; `None` (and a warning) when the
    /// name is not a session name.
    #[must_use]
    pub fn bind(sessions: &Sessions, addr: SocketAddr, name: &str) -> Option<Self> {
        Self::bind_as(sessions, addr, name, None)
    }

    /// [`Self::bind`] with the use given (`None`: [`listener_use`]).
    /// bn-32o40: a browser visit's listener is bound [`ListenerUse::Apply`]:
    /// it applies the session's cookies and headers to each request, so the
    /// visit's browser is given no credential.
    #[must_use]
    pub fn bind_as(
        sessions: &Sessions,
        addr: SocketAddr,
        name: &str,
        use_: Option<ListenerUse>,
    ) -> Option<Self> {
        let session = match SessionRef::parse(name) {
            Ok(session) => session,
            Err(e) => {
                tracing::warn!(listener = %addr, %e, "job listener: no session bound");
                return None;
            }
        };
        let use_ = use_.unwrap_or_else(|| listener_use(sessions, &session));
        sessions.bind_listener(addr, session.clone(), use_);
        Some(Self {
            sessions: sessions.clone(),
            addr,
            session,
        })
    }

    /// The named session bound (`None` for `anon`, which has no row): what
    /// the listener's sent flows are recorded with (bn-y140).
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        match &self.session {
            SessionRef::Named(name) => Some(name.as_str()),
            SessionRef::Anon => None,
        }
    }
}

impl Drop for SessionBound {
    fn drop(&mut self) {
        self.sessions.unbind_listener(self.addr);
    }
}

/// A job listener listed in its job's status (`ActiveJob::listeners`, in
/// `proxy status`) for as long as this lives.
struct Listed {
    shared: Arc<super::Shared>,
    addr: SocketAddr,
}

impl Listed {
    fn new(job: &JobRef, addr: SocketAddr, stats: Arc<ListenerStats>) -> Self {
        job.shared.listener_opened(addr, stats);
        Self {
            shared: Arc::clone(&job.shared),
            addr,
        }
    }
}

impl Drop for Listed {
    fn drop(&mut self) {
        self.shared.listener_closed(self.addr);
    }
}

/// Asks for the request body of a non-safe request, so the wire boundary can
/// read the form it judges (`jobs::boundary`); it edits nothing.
struct BoundaryBody {
    job: JobRef,
}

impl crate::pipeline::stage::Stage for BoundaryBody {
    fn name(&self) -> &'static str {
        "state-boundary"
    }

    fn wants_request_body_for(
        &self,
        request: &teapot_core::flow::Request,
        _destination: &teapot_core::flow::Destination,
    ) -> bool {
        self.job.state_boundary().is_some_and(|boundary| {
            request
                .line
                .as_ref()
                .is_some_and(|line| boundary.wants_body(line.method.0.as_slice()))
        })
    }
}

/// The tag of a visit's flow whose response cookies the browser never got.
pub use crate::pipeline::client_cookies::COOKIES_WITHHELD;
use crate::pipeline::client_cookies::ClientCookies;

/// A job's listener (module docs). Dropping it changes nothing: the
/// listener lives as long as the job's region.
#[derive(Debug)]
pub struct JobListener {
    addr: SocketAddr,
    stats: Arc<ListenerStats>,
    traffic: Arc<JobTraffic>,
    task: TaskHandle<()>,
    stop: Arc<ShutdownController>,
    gate: Option<SandboxGate>,
    /// bn-32o40: a visit's filter of response cookies, with its count.
    cookies_withheld: Option<Arc<ClientCookies>>,
}

/// Who may open a job listener's connections besides the job: a browser's
/// gate, and the solve's capture.
struct Serve<'a> {
    sessions: Option<&'a Sessions>,
    solve: Option<Arc<crate::clearance::jobs::JobCapture>>,
    gate: Option<SandboxGate>,
}

impl JobListener {
    /// Opens `job`'s listener on the engine (module docs, "Opening one"):
    /// its flows get the origin of the job's kind ([`origin_of`]). For
    /// bn-11yf: `JobListener::open(&engine, &job)?.addr()` is the browser's
    /// `--proxy-server`.
    ///
    /// # Errors
    ///
    /// [`JobListenerError`]: nothing was bound, or it is closed again.
    pub fn open(engine: &crate::engine::EngineCtx, job: &JobRef) -> Result<Self, JobListenerError> {
        engine
            .browser
            .open_job(job, origin_of(job.kind()), Some(engine.sessions.sessions()))
    }

    /// Open a short-lived listener for one contained clearance solve. It is
    /// nested under `job`, has no session binding and attributes its flows to
    /// `clearance-solve`.
    ///
    /// # Errors
    ///
    /// [`JobListenerError`] when binding fails or the job has ended.
    pub fn open_clearance_solve(
        engine: &crate::engine::EngineCtx,
        job: &JobRef,
        capture: Arc<crate::clearance::jobs::JobCapture>,
    ) -> Result<Self, JobListenerError> {
        engine.browser.open_clearance_solve(job, capture)
    }

    /// Serves `job`'s listener on `listener`, with a sibling of `main`'s
    /// connection context (its gate, connector, pool, capture, stages,
    /// allocator, stop path and own-listener set), in the job's region.
    /// [`JobListener::open`] binds a loopback socket and calls this; lab
    /// tests call it with a virtual listener. With `sessions`, a job that
    /// names a session has the listener bound to it while the loop runs
    /// ([`SessionBound`]). With `gate` (a browser's listener, bn-3a3c),
    /// every connection is closed unread while the gate is closed.
    ///
    /// # Errors
    ///
    /// [`JobListenerError::Address`], or [`JobListenerError::Job`] when the
    /// job has ended (nothing serves; the listener is dropped).
    pub fn serve_on<L, R, D>(
        job: &JobRef,
        origin: Origin,
        main: &ConnContext<R, D>,
        listener: L,
        config: ServeConfig,
        sessions: Option<&Sessions>,
        gate: Option<SandboxGate>,
    ) -> Result<Self, JobListenerError>
    where
        L: TcpListenerApi + Sync + 'static,
        L::Stream: ConnStream,
        R: Resolve + 'static,
        D: Dial,
    {
        let serve = Serve {
            sessions,
            solve: None,
            gate,
        };
        Self::serve_on_with(job, origin, main, listener, config, serve)
    }

    /// [`Self::serve_on`] for a contained solve. Lab tests use this to keep
    /// the fake browser on the same scope/pass/session-free boundary.
    ///
    /// # Errors
    ///
    /// [`JobListenerError`] when the listener has no address or the job has
    /// ended.
    pub fn serve_clearance_solve_on<L, R, D>(
        job: &JobRef,
        main: &ConnContext<R, D>,
        listener: L,
        config: ServeConfig,
        capture: Arc<crate::clearance::jobs::JobCapture>,
        gate: Option<SandboxGate>,
    ) -> Result<Self, JobListenerError>
    where
        L: TcpListenerApi + Sync + 'static,
        L::Stream: ConnStream,
        R: Resolve + 'static,
        D: Dial,
    {
        let serve = Serve {
            sessions: None,
            solve: Some(capture),
            gate,
        };
        Self::serve_on_with(job, Origin::ClearanceSolve, main, listener, config, serve)
    }

    fn serve_on_with<L, R, D>(
        job: &JobRef,
        origin: Origin,
        main: &ConnContext<R, D>,
        listener: L,
        config: ServeConfig,
        serve: Serve<'_>,
    ) -> Result<Self, JobListenerError>
    where
        L: TcpListenerApi + Sync + 'static,
        L::Stream: ConnStream,
        R: Resolve + 'static,
        D: Dial,
    {
        let Serve {
            sessions,
            solve,
            gate,
        } = serve;
        let addr = listener.local_addr().map_err(JobListenerError::Address)?;
        let bound = if solve.is_none() {
            // bn-32o40: a browser visit's listener applies its session.
            let use_ = (job.kind() == teapot_api::commands::browser_visit::JOB_KIND)
                .then_some(ListenerUse::Apply);
            sessions.and_then(|s| SessionBound::bind_as(s, addr, job.session()?, use_))
        } else {
            None
        };
        // bn-32o40 (review th-1nowxa): a visit's browser never gets a
        // response cookie, on any path the driver writes a head to it.
        let cookies_withheld = (job.kind() == teapot_api::commands::browser_visit::JOB_KIND)
            .then(|| Arc::new(ClientCookies::new()));
        let traffic = Arc::new(solve.map_or_else(
            || {
                JobTraffic::new(job.clone(), origin)
                    .with_session(bound.as_ref().and_then(SessionBound::name))
                    .with_client_cookies(cookies_withheld.clone())
            },
            |capture| JobTraffic::clearance_solve(job, capture),
        ));
        let mut streaming = main.streaming.clone();
        streaming.stages = streaming.stages.with(
            crate::pipeline::stage::StageSlot::Rules,
            Arc::new(BoundaryBody { job: job.clone() }),
        );
        let ctx = Arc::new(ConnContext {
            job: Some(Arc::clone(&traffic)),
            streaming,
            sandbox_gate: gate.clone(),
            ..main.sibling(None)
        });
        let config = ServeConfig {
            max_connections: config.max_connections.min(MAX_CONNECTIONS),
            ..config
        };
        let stats = Arc::new(ListenerStats::default());
        let serve_stats = Arc::clone(&stats);
        let joined = ctx.listeners.join(addr);
        let listed = Listed::new(job, addr, Arc::clone(&stats));
        let id = job.id().0;
        let stop = Arc::new(ShutdownController::new());
        let mut stop_wait = stop.subscribe();
        let task = job.spawn(move |cx: Cx| async move {
            // In the set, in `proxy status` and bound to the job's session
            // while the loop runs; out of all three when the loop ends.
            let _joined = joined;
            let _listed = listed;
            let _bound = bound;
            let report = listener::serve(
                &cx,
                listener,
                Arc::new(Dispatcher),
                ctx,
                config,
                serve_stats,
                async move { stop_wait.wait().await },
            )
            .await;
            tracing::debug!(job = id, listener = %addr, ?report, "job listener closed");
        })?;
        tracing::info!(job = id, listener = %addr, "job listener open");
        Ok(Self {
            addr,
            stats,
            traffic,
            task,
            stop,
            gate,
            cookies_withheld,
        })
    }

    /// bn-32o40: how many responses had their cookies removed before they
    /// reached a visit's browser.
    #[must_use]
    pub fn cookies_withheld(&self) -> u64 {
        self.cookies_withheld
            .as_ref()
            .map_or(0, |filter| filter.withheld())
    }

    /// Its sandbox gate (bn-3a3c), when it serves a browser: give it to the
    /// browser's driver, which opens it once the sandbox is verified.
    #[must_use]
    pub const fn sandbox_gate(&self) -> Option<&SandboxGate> {
        self.gate.as_ref()
    }

    /// Its address: the browser's `--proxy-server`.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Its connection counters.
    #[must_use]
    pub fn connections(&self) -> StatsSnapshot {
        self.stats.snapshot()
    }

    /// The job it serves.
    #[must_use]
    pub fn job(&self) -> &JobRef {
        self.traffic.job()
    }

    /// Waits until the accept loop has ended (the job's region was
    /// cancelled: the job ended or was stopped) and the socket is closed.
    pub async fn closed(self, cx: &Cx) {
        let mut task = self.task;
        let _ = task.join(cx).await;
    }

    /// Stop this private listener and wait for all of its connections. The
    /// ordinary job listener remains region-owned unless this is called.
    pub async fn close(self, cx: &Cx) {
        self.shutdown();
        self.closed(cx).await;
    }

    /// Stop accepting immediately. The region-owned task closes all active
    /// connections; use [`Self::closed`] when the caller also needs to wait.
    pub fn shutdown(&self) {
        self.stop.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Epoch;

    impl crate::clock::Clock for Epoch {
        fn now_utc(&self) -> time::OffsetDateTime {
            time::macros::datetime!(2030-01-01 00:00 UTC)
        }

        fn monotonic(&self) -> Duration {
            Duration::ZERO
        }
    }

    #[test]
    fn a_session_is_bound_learn_only_while_the_guard_lives() {
        let sessions = Sessions::new(Arc::new(Epoch));
        let addr: SocketAddr = "127.0.0.1:8090".parse().expect("addr");
        assert!(sessions.binding(Some(addr)).is_none());
        let bound = SessionBound::bind(&sessions, addr, "alice").expect("a session name");
        let binding = sessions.binding(Some(addr)).expect("bound");
        assert_eq!(binding.session, SessionRef::parse("alice").expect("name"));
        assert_eq!(binding.use_, ListenerUse::LearnOnly);
        drop(bound);
        assert!(
            sessions.binding(Some(addr)).is_none(),
            "unbound with the loop"
        );
        assert!(SessionBound::bind(&sessions, addr, "default").is_none());
        assert!(sessions.binding(Some(addr)).is_none());
    }
}
