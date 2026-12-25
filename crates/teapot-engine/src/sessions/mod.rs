//! Sessions in the engine (plan 6.5, 9.3).
//!
//! The contract every sender uses is [`SessionSend`] (bn-wef0): a send that
//! names a session gets its cookies (the jar for each request's own URL,
//! replacing the request's own `Cookie` header), its extra headers (only
//! where the session's origins allow), and on every response its
//! `Set-Cookie`s are learned into the jar; each flow's `session` column is
//! set. `anon` strips `Cookie`, `Authorization` and every session's extra
//! header names. A paused session refuses with `session-paused` and the
//! evidence. Replay, `requests send`, the crawl, `authz compare`, macro
//! steps and script sends all go through it, and so get the retry rules
//! (bn-k64x, `sender.rs`, `login.rs`): on a logged-out answer one login of
//! the session and one retry of a `GET` or `HEAD`, then a pause; reported
//! in [`SessionSent::relogin`].
//!
//! A session applies only to traffic teapot originates and to job-listener
//! traffic; relayed traffic is never edited by a session (lead decision,
//! plan 6.5). The session stage (`stage.rs`) touches only the flows of a
//! job listener bound with [`Sessions::bind_listener`]; the main listener
//! is never bound. Session cookies reach the crawl browser through CDP
//! `Network.setCookie` (bn-11yf), not by editing its requests: its job
//! listener is bound [`ListenerUse::LearnOnly`], or, for a session with
//! extra headers, [`ListenerUse::Headers`] (bn-3pp4): the listener puts the
//! headers on each request to the session's origins, so the value never
//! reaches the browser.
//!
//! # What a send gets
//!
//! For each request a send writes, the first and every redirect hop, each
//! asked again for that hop's own destination (the replay client calls
//! the session through `replay::HopSession` immediately before it builds
//! the request's bytes, so the scope and pass checks, the window and the
//! unit all come after the edit and judge the request as written):
//!
//! - **Cookies** by cookie matching alone (`teapot_core::cookie`, RFC
//!   6265bis): the request's own `Cookie` headers are removed and the jar's
//!   `Cookie` for this URL put in their place (none when nothing matches).
//!   A redirect to another origin gets the jar's cookies for that origin,
//!   if any, and nothing else of the session.
//! - **Extra headers** only when `Session::sends_credentials_to(scheme,
//!   host, port)` is true for this request's destination (the SESSION
//!   ORIGIN RULE, `teapot_core::session`). Each of the session's header
//!   names is removed from the request first, so a header the parent flow
//!   carried under that name never goes to a destination the session's
//!   origins leave out either. What was left out is reported once per send
//!   as names only: [`Withheld`] `{ names, reason: "session-origin" }`.
//! - **CSRF tokens** (bn-1143, `csrf.rs`) under the same origin rule: a
//!   token the request already carries gets the session's latest value,
//!   each replacement tagged `csrf:<location>:<name>` on the hop's flow; a
//!   send that carries a token takes the session's turn and may fetch the
//!   source page once first ([`SessionSent::csrf`]).
//!
//! On every response head that arrives (any hop, whatever happened to the
//! body) the `Set-Cookie`s are learned into the jar with the cookie
//! module's rules. `anon` learns nothing.
//!
//! # Secret values
//!
//! A cookie or extra header value is a `Secret` and is exposed in one
//! place: `registry.rs` (`Sessions::apply`), where it is put into the header
//! list the request's bytes are built from immediately after. Nothing built
//! from it reaches a `Debug`, a log, an error, an audit row or a flow tag:
//! the results here carry names and counts only, the replay client's
//! `Prepared` and `Answered` print sizes only, and [`Withheld`] holds names.
//! The one place the value legitimately is, is the captured request in the
//! store (the flow's request as given and as written, plan 6.6: the store
//! is complete) and its in-memory copy `replay::Answered` for `t.http.send`.
//!
//! # Concurrency and persistence
//!
//! One [`Sessions`] per engine holds every session in memory behind one
//! lock. The lock is held only for pure, bounded operations (the jar's
//! lookup for one request, learning one response's `Set-Cookie`s, copying
//! a header list, an edit by a command), never across an await, a write or
//! any I/O, so concurrent sends on one session are serialized only for
//! those steps and none of them can lose another's update: every learned
//! cookie is applied to the one jar in memory, in the order the responses
//! were read. Learning also notes each cookie it set or removed (a
//! [`JarChange`], by name, domain and path) and bumps the session's
//! version. A flusher thread (`sessions`) wakes on each change, takes the
//! waiting changes, releases the lock, and merges them into the stored row
//! through the store writer (`CaptureHandle::run_on_writer`,
//! [`WriterPersist`], as `t.store` does) in one transaction
//! (`teapot_store::sessions::update`): only the cookies learned are
//! written, so a command's write to the same row (its headers, origins,
//! state, or other cookies) is never overwritten. Only the version it took
//! is marked written; a change made during the write is written next. A
//! row found gone is never written again (`update` adds no row), and the
//! session leaves memory. The send path never waits on the database.
//!
//! Commands write the row themselves (bn-4rt6) and then call
//! [`Sessions::invalidate`] (`SessionHost::changed`): the session is read
//! back, and the cookies learned and not written yet are put back on top,
//! so the next send uses what the command wrote and loses nothing that
//! was learned. A second lock, the I/O gate, keeps a round of writes and an
//! invalidation's read-and-swap from interleaving. [`Sessions::insert`]
//! and [`Sessions::update`] are for changes the engine makes itself.
//!
//! What a stop or a crash keeps. [`Sessions::stop`] (engine teardown,
//! after the connections close and before capture drains) waits for the
//! write in flight, then writes everything left, `last_used_at` included:
//! every cookie learned before it is in `project.db` when it returns. Each
//! write waits at most about 30 s for the store writer; the first that
//! fails ends the round, is logged and counted in
//! [`SessionsStatus::failures`], and what it carried stays in memory. A
//! failed write is tried again with the next change. A crash loses only
//! what had not been written: the flusher writes on every change with no
//! interval, so that is the cookies learned while one write was in flight
//! (about one store-writer round trip, a few milliseconds), or, after a
//! failed write, everything learned since that failure until a write
//! succeeds. `last_used_at` alone is written with the next change or at
//! stop, so a crash can lose it.
//!
//! # Two steps
//!
//! [`SessionSend::prepare`] applies the session to the first request and
//! admits it (stop, window, scope and pass, one unit reserved): nothing is
//! dialled or written. [`SessionSend::send_prepared`] writes it and
//! follows its redirects. [`SessionSend::send`] is both in one call, for
//! ordinary callers. A refusal at any step spends no unit. The retry rules
//! (`sender.rs`) run inside `send_prepared`, after the send, with what
//! `prepare` noted (the request and the session's login generation): a
//! logged-out answer, and a job's one retry of an unknown-outcome `GET` or
//! `HEAD` ([`SendOptions::retry_unknown_once`]). Nothing else with an
//! unknown outcome is ever sent again. A `sessions check` probe
//! ([`SendOptions::probe`]), a CSRF source fetch (a probe too; its
//! logged-out answer is handled by the CSRF step, `csrf.rs`) and a login's
//! own steps get no rules.
//!
//! # A send for a job
//!
//! ```no_run
//! use teapot_core::flow::{Destination, Origin, Scheme};
//! use teapot_core::session::SessionRef;
//! use teapot_engine::replay::{Message, Send};
//! use teapot_engine::sessions::{EngineSessionSend, SessionRequest};
//! use teapot_engine::stop::{JobId, WorkKind};
//! # async fn example(
//! #     cx: &asupersync::Cx,
//! #     sender: &EngineSessionSend,
//! #     request: teapot_core::flow::Request,
//! #     job: JobId,
//! # ) -> Result<(), teapot_engine::sessions::SessionSendError> {
//! let destination = Destination {
//!     scheme: Scheme::Https,
//!     host: "app.example.test".to_owned(),
//!     port: 443,
//! };
//! let mut send = Send::replay(
//!     Message::Request { request: Box::new(request), body: None },
//!     destination,
//!     None,
//! );
//! send.origin = Origin::Crawl;
//! send.kind = WorkKind::Job;
//! send.label = "crawl https://app.example.test/".to_owned();
//! // The job's id: its stop path, its units, and `flows.job` on each flow.
//! send.job = Some(job);
//! let alice = SessionRef::parse("alice").expect("a session name");
//! let sent = sender.send(cx, SessionRequest::new(send, Some(alice))).await?;
//! for hop in &sent.replayed.hops {
//!     println!("{:?} {:?}", hop.flow, hop.status);
//! }
//! if let Some(withheld) = &sent.withheld {
//!     println!("left off: {} ({})", withheld.names.join(", "), withheld.reason);
//! }
//! # Ok(()) }
//! ```
//!
//! Owner: bn-wef0 (this file, `registry.rs` and `stage.rs`). The files
//! beside it:
//!
//! | File | What | Bone |
//! |---|---|---|
//! | `registry.rs` | the sessions in memory, their write-behind, the listener bindings | bn-wef0 |
//! | `stage.rs` | the `StageSlot::Session` stage: apply on requests, learn on responses, job listeners only | bn-wef0 |
//! | `logged_out.rs` | evaluate the rule on every response sent with a session; the logged-out event; the `sessions check` probe | bn-2pcb |
//! | `sender.rs` | one login and one retry on a clear logged-out response; pause on repeat; a job's GET/HEAD with an unknown outcome retried once | bn-k64x |
//! | `login.rs` | one login at a time per session (generation counter) through the macro runner | bn-k64x |
//! | `csrf.rs` | track tokens per session; substitute the latest; fetch the source page once | bn-1143 |
//! | `capture.rs` | `sessions capture`: wait for the next login on the main listener | bn-17hn |
//! | `expiry.rs` | the probe page and logged-out rule `sessions capture` proposes | bn-oy72 |
//! | `offer.rs` | a login or bearer token no session holds, offered as a session | bn-oy72 |
//!
//! M4, notes/m4-layout.md.

pub mod capture;
pub mod csrf;
pub mod expiry;
pub mod history_refresh;
pub mod logged_out;
pub mod login;
pub mod offer;
mod registry;
pub mod sender;
pub mod stage;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;
use teapot_api::registry::{ArgClass, CommandLine};

use asupersync::Cx;
use serde::Serialize;
use teapot_api::registry::{Advice, AdviceLevel, CommandError, REQUESTS_SENT};
use teapot_core::flow::{Destination, FlowId, Request, Response};
use teapot_core::session::{ANON, ORIGIN_REFUSAL, SessionName, SessionRef};

pub use csrf::{CsrfEdit, CsrfReport};
pub use registry::{
    HEADER_REPLACED_TAG, HeaderEdit, HeaderRejected, JarChange, ListenerHeaders, ListenerLoggedOut,
    ListenerUse, MAX_TOKEN_HISTORY, Persist, Sessions, SessionsStatus, Stamp, TokensSince,
    WriterPersist, merge_jar,
};

use crate::replay::{
    Batch, HookRefusal, HopEdits, HopSession, Message, Ready, ReplayClient, Replayed, Send,
    SendError, SessionHook,
};
use crate::stop::JobId;
use crate::upstream::dial::{Dial, TcpDialer};
use crate::upstream::resolve::Resolve;
use crate::upstream::system_resolver::ProductionResolver;

/// The engine's [`SessionSend`]: the production resolver and TCP.
pub type EngineSessionSend = SessionSend<ProductionResolver, TcpDialer>;

/// Options of one send. bn-k64x added the job's one retry of an
/// unknown-outcome GET or HEAD and the probe here, so no signature changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SendOptions {
    /// bn-k64x: a job's one retry of a `GET` or `HEAD` whose outcome is
    /// unknown ([`Self::retry_unknown_once`], `sender.rs`). Off by default.
    pub retry_unknown_once: bool,
    /// bn-k64x: a probe ([`Self::probe`]): a logged-out answer is reported
    /// in [`SessionSent::logged_out`] and nothing is done about it (no
    /// login, no retry, no pause).
    pub probe: bool,
    /// The caller budgeted exactly one request: do not fetch a CSRF source,
    /// run a login macro, or retry this send. Session cookies and already
    /// fresh CSRF values are still applied. Used by a macro race whose
    /// up-front reservation is exactly one unit per prep step.
    pub single_request: bool,
    /// bn-1143: names (form fields, headers, JSON keys, query parameters,
    /// matched without case) whose value the caller set itself in this
    /// send: CSRF tracking neither replaces them nor fetches a source page
    /// for them. The macro runner (bn-3v8u) puts here every name a step
    /// set from a macro variable, so its own extraction wins. bn-2maao: a
    /// numbered edit or substitution (`form#2:csrf`) covers that one field,
    /// so the other fields of the name are still refreshed.
    pub set_by_caller: teapot_core::session::csrf::CallerSet,
    /// bn-3bkdc: cookie names (exact) whose value in the request's `Cookie`
    /// field the caller means to send as it set them. A live clearance
    /// record replaces a cookie of its own name (`Clearances::apply`); when
    /// it would change one of these, the send is refused before a byte is
    /// written (`clearance-owns-cookies`), so the answer is never judged as
    /// the caller's value's. `params discover --class cookie` sets it.
    pub keep_cookies: BTreeSet<String>,
    /// bn-1143: the job the send belongs to, for the requests the send
    /// makes on its own (the CSRF source fetch): each is admitted through
    /// `JobRef::admit` first and settled as sent or refused. The caller must
    /// hold its own admission in this job, on the send's destination, for
    /// the whole send: a request the send makes to that same host borrows
    /// the caller's slot (`JobRef::nested_for_host`, no second turn of the
    /// per-host limiter; bn-29t8); one to another host takes its ordinary
    /// turn there. `None` outside a job (and for a job that admits only its
    /// own requests).
    pub job: Option<JobAdmit>,
    /// Exact clearance record a contained solve emitted. Only its bounded
    /// retry may set this; replacement makes that retry refuse instead of
    /// silently sending another credential.
    pub(crate) clearance_record: Option<teapot_core::session::ClearanceRecordId>,
    /// bn-20g8: the stamp (life of the session and login generation) a
    /// retry learns CSRF tokens as: the first send's, whole, never a fresh
    /// one. `None`: the stamp when the send is prepared.
    pub(crate) learn_stamp: Option<registry::Stamp>,
}

impl SendOptions {
    /// With [`Self::set_by_caller`] as `names`.
    #[must_use]
    pub fn set_by_caller<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.set_by_caller = names.into_iter().collect();
        self
    }

    /// bn-2maao: with [`Self::set_by_caller`] as `fields`: names and single
    /// occurrences.
    #[must_use]
    pub fn caller_set(mut self, fields: teapot_core::session::csrf::CallerSet) -> Self {
        self.set_by_caller = fields;
        self
    }

    /// With [`Self::keep_cookies`] as `names`.
    #[must_use]
    pub fn keep_cookies<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.keep_cookies = names.into_iter().map(Into::into).collect();
        self
    }

    /// With [`Self::job`] as `job`.
    #[must_use]
    pub fn in_job(mut self, job: crate::jobs::JobRef) -> Self {
        self.job = Some(JobAdmit(job));
        self
    }

    /// bn-20g8: the send learns CSRF tokens as `stamp` (see
    /// [`Sessions::stamp_now`]), not as the session is when it is
    /// prepared. The sender sets it, whole, on every retry; a caller sets it
    /// to send as of an earlier generation or life of the session.
    #[must_use]
    pub const fn learn_as(mut self, stamp: Stamp) -> Self {
        self.learn_stamp = Some(stamp);
        self
    }

    /// bn-k64x: when the request is a `GET` or `HEAD` and its outcome is
    /// unknown (written, no complete answer), send it once more, as a new
    /// flow whose parent is the first and tagged
    /// [`sender::RETRY_UNKNOWN_TAG`]; the second outcome is final. Only a
    /// job sets it (the crawl), together with [`Self::in_job`]: the retry
    /// is admitted in that job and spends its own unit. `flows replay`,
    /// `requests send` and macro steps never set it. Set for any other
    /// method it is a bug: a debug build panics, a release build ignores
    /// it (a state-changing request is never sent twice).
    #[must_use]
    pub const fn retry_unknown_once(mut self) -> Self {
        self.retry_unknown_once = true;
        self
    }

    /// bn-k64x: a probe (`sessions check`): a logged-out answer is only
    /// reported.
    #[must_use]
    pub const fn probe(mut self) -> Self {
        self.probe = true;
        self
    }

    /// Forbid every auxiliary request around this one.
    #[must_use]
    pub const fn single_request(mut self) -> Self {
        self.single_request = true;
        self
    }
}

/// A job's [`crate::jobs::JobRef`] in [`SendOptions`]: equal when it is the
/// same job.
#[derive(Debug, Clone)]
pub struct JobAdmit(pub crate::jobs::JobRef);

impl PartialEq for JobAdmit {
    fn eq(&self, other: &Self) -> bool {
        self.0.id() == other.0.id()
    }
}

impl Eq for JobAdmit {}

/// One send through a session.
#[derive(Debug, Clone)]
pub struct SessionRequest {
    /// The send as the caller builds it: its `job` is the job's id (the
    /// stop path, the unit and `flows.job`); its `session` field is set
    /// here and anything the caller put there is replaced.
    pub send: Send,
    /// `None`: the request goes as given. `anon`: no cookies, no
    /// `Authorization`, none of any session's extra headers.
    pub session: Option<SessionRef>,
    /// Per-send options.
    pub options: SendOptions,
}

impl SessionRequest {
    /// Whether a helper may send anything on this request's behalf (a CSRF
    /// source fetch, a login, a retry, a challenge solve): the one rule
    /// every helper asks. Not when the caller budgeted exactly one request
    /// ([`SendOptions::single_request`]) or the send is a read-back
    /// ([`Send::helpers_allowed`]).
    #[must_use]
    pub const fn helpers_allowed(&self) -> bool {
        !self.options.single_request && self.send.helpers_allowed()
    }

    /// `send` as `session`, with the default options.
    #[must_use]
    pub fn new(send: Send, session: Option<SessionRef>) -> Self {
        Self {
            send,
            session,
            options: SendOptions::default(),
        }
    }

    /// With `options`.
    #[must_use]
    pub fn with_options(mut self, options: SendOptions) -> Self {
        if let Some(job) = options.job.as_ref().map(|job| &job.0) {
            self.send.job = Some(job.id());
            self.send.units = job.units();
        }
        self.options = options;
        self
    }
}

/// What the origin rule left off, once per send: header names only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Withheld {
    /// The names left off at least one request of the send, in order.
    pub names: Vec<String>,
    /// Always [`ORIGIN_REFUSAL`] (`session-origin`).
    pub reason: &'static str,
}

/// What the session learned from the send's responses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Learned {
    /// Cookies added or replaced.
    pub stored: usize,
    /// Cookies deleted (an expiry in the past).
    pub deleted: usize,
    /// `Set-Cookie` lines ignored (bad, over a bound, or not allowed for
    /// the origin).
    pub ignored: usize,
}

/// One send's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSent {
    /// Each hop (the request and every redirect followed), its flow,
    /// outcome and status. bn-175c: each hop carries its challenge verdict
    /// (`Hop::blocked`) as the replay client set it; [`Self::blocked`]
    /// gives the first.
    pub replayed: Replayed,
    /// The session it was sent as (`anon` for the pseudo-session).
    pub session: Option<String>,
    /// What the origin rule left off, if anything.
    pub withheld: Option<Withheld>,
    /// The job it was sent for.
    pub job: Option<JobId>,
    /// What the session learned.
    pub learned: Learned,
    /// bn-1143: what CSRF tracking did (tokens replaced, the source fetch,
    /// `unknown-source` or `not-refreshed`); names only.
    pub csrf: CsrfReport,
    /// bn-2pcb: the first hop whose answer matched the session's
    /// logged-out rule (`logged_out.rs`); never a blocked hop. What the
    /// retry rules (bn-k64x) and the crawl's stop read. After a retry it is
    /// the retry's verdict ([`Self::relogin`] has the first one's flow).
    pub logged_out: Option<logged_out::LoggedOut>,
    /// bn-k64x: what was done about a logged-out answer (`sender.rs`): the
    /// login, the retry, the pause. When the request was sent again,
    /// [`Self::replayed`] (and everything above) is the second send's.
    pub relogin: Option<teapot_api::commands::sessions::ReloginUsed>,
    /// bn-k64x: the job's one retry of an unknown-outcome `GET` or `HEAD`
    /// ([`SendOptions::retry_unknown_once`]); [`Self::replayed`] is then
    /// the second send's.
    pub unknown_retry: Option<sender::UnknownRetry>,
    /// A direct challenge already charged to the job before an automatic
    /// follow-up decision. Consumers still see [`Self::blocked`], but must
    /// not charge it to the job a second time.
    pub(crate) job_block_accounted: bool,
    /// Exact non-secret clearance actually serialized into this direct send.
    pub(crate) applied_clearance: Option<(String, teapot_core::session::ClearanceRecordId)>,
}

/// bn-zpj2: the host, method and URL of a request a job sends, for the
/// job's record of what its backend refused. The URL is recorded and cut
/// like every refused request the job lists. A target captured in absolute
/// form names the host itself, so only its path is taken (bn-228o).
pub(crate) fn refused_example(send: &Send) -> Refusable {
    use crate::jobs::backend_refusals::{BACKEND_REFUSAL_URL_MAX, RefusedExample};
    let destination = &send.destination;
    let (method, target) = match &send.message {
        Message::Request { request, .. } => request.line.as_ref().map_or_else(
            || (String::new(), String::new()),
            |line| {
                (
                    String::from_utf8_lossy(line.method.as_bytes()).into_owned(),
                    crate::scan::readback::origin_form(line.target.as_bytes())
                        .map_or_default(|path| String::from_utf8_lossy(&path).into_owned()),
                )
            },
        ),
        Message::Raw(_) => (String::new(), String::new()),
    };
    let url = format!("{}{target}", crate::scan::readback::base(destination));
    (
        destination.host.clone(),
        RefusedExample {
            method,
            url: teapot_core::redact::RecordedText::record_cut(&url, BACKEND_REFUSAL_URL_MAX),
        },
    )
}

/// The host and the example [`refused_example`] gives.
pub(crate) type Refusable = (String, crate::jobs::backend_refusals::RefusedExample);

/// Keeps `error` in the job's record when the selected backend refused the
/// request that `refusable` describes.
pub(crate) fn note_refusal(
    job: &crate::jobs::JobRef,
    (host, example): Refusable,
    error: &SendError,
) {
    if let SendError::BackendRefused {
        code, message, fix, ..
    } = error
    {
        job.record_backend_refusal(&host, code, example, message, fix.as_ref());
    }
}

/// `--times N` through a session: each send gets the jar as it is then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionBatch {
    /// The sends, as the replay client's [`Batch`].
    pub batch: Batch,
    /// As [`SessionSent::session`].
    pub session: Option<String>,
    /// As [`SessionSent::withheld`], over every send.
    pub withheld: Option<Withheld>,
    /// As [`SessionSent::job`].
    pub job: Option<JobId>,
    /// As [`SessionSent::learned`], over every send.
    pub learned: Learned,
    /// As [`SessionSent::csrf`], over every send (at most one source fetch,
    /// before the first).
    pub csrf: CsrfReport,
    /// bn-2pcb: as [`SessionSent::logged_out`], the first over every send
    /// (its `hop` counts the answers of the whole batch).
    pub logged_out: Option<logged_out::LoggedOut>,
    /// bn-k64x: what was done about a logged-out answer: the session is
    /// logged in again (or paused) after the batch; nothing of it is sent
    /// again (`not_retried: times`).
    pub relogin: Option<teapot_api::commands::sessions::ReloginUsed>,
}

/// bn-e3up: where [`SessionSend::prepare`] refused a send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalStage {
    /// By the checks that come first: nothing at all was sent.
    PreHelper,
    /// After a helper request (a CSRF source fetch) was written: the live
    /// checks of the main request refused later, say because the scope
    /// changed meanwhile. `sent` counts what the helper wrote (at least).
    PostHelper {
        /// Requests the helper wrote.
        sent: u32,
    },
}

/// The refusal of [`SessionSend::prepare`]: the error and how much was
/// written before it (bn-e3up). Converts to the bare [`SessionSendError`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrepareRefused {
    /// What refused.
    pub error: SessionSendError,
    /// Requests the helper wrote before it.
    pub helper_writes: u32,
}

impl PrepareRefused {
    const fn before_helpers(error: SessionSendError) -> Self {
        Self {
            error,
            helper_writes: 0,
        }
    }

    /// Where it refused.
    #[must_use]
    pub const fn stage(&self) -> RefusalStage {
        if self.helper_writes == 0 {
            RefusalStage::PreHelper
        } else {
            RefusalStage::PostHelper {
                sent: self.helper_writes,
            }
        }
    }

    /// The command error, with the `requests-sent` advice: the count the
    /// refusal proves (0 only before any helper request).
    #[must_use]
    pub fn command(&self) -> CommandError {
        CommandError::from(&self.error).with_advice(Advice::new(
            AdviceLevel::Info,
            REQUESTS_SENT,
            self.helper_writes.to_string(),
        ))
    }
}

impl From<PrepareRefused> for SessionSendError {
    fn from(refused: PrepareRefused) -> Self {
        refused.error
    }
}

/// A send that cannot go: nothing was written and no unit was spent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SessionSendError {
    /// A check of the replay client refused, or the connection failed.
    /// bn-175c: [`SessionSendError::blocked`] gives the verdict of an
    /// `egress-blocked` connect.
    #[error(transparent)]
    Send(#[from] SendError),
    /// The session is paused (logged out again straight after a login).
    #[error(
        "session {name} is paused ({reason}){}; nothing was sent; `teapot sessions show {}` has the evidence",
        evidence_text(.evidence),
        teapot_api::shell::word(.name)
    )]
    Paused {
        /// The session.
        name: String,
        /// Why it was paused.
        reason: String,
        /// The flows that showed it.
        evidence: Vec<FlowId>,
    },
    /// No session has this name.
    #[error("there is no session named {0}; nothing was sent")]
    Unknown(String),
    /// Raw bytes are written exactly, so no session can be applied.
    #[error(
        "a raw request is written byte for byte, so a session cannot be applied to it; nothing was sent"
    )]
    Raw,
}

impl SessionSent {
    /// bn-175c: the first blocked verdict among the hops (a challenge on
    /// any hop means the send did not reach the page). Each hop's own
    /// verdict is `replayed.hops[i].blocked`.
    #[must_use]
    pub fn blocked(&self) -> Option<&crate::challenge::Blocked> {
        self.replayed.hops.iter().find_map(|h| h.blocked.as_ref())
    }

    /// Whether challenge follow-up already reported this send's terminal
    /// blocked answer to its job.
    ///
    /// Callers must still use [`Self::blocked`] for outward classification.
    /// When this is false they report that value (including `None`, which
    /// clears a host's consecutive-challenge streak) exactly once.
    #[must_use]
    pub const fn job_block_accounted(&self) -> bool {
        self.job_block_accounted
    }

    /// bn-2pcb: true when a hop's answer matched the session's logged-out
    /// rule ([`Self::logged_out`] has which).
    #[must_use]
    pub const fn is_logged_out(&self) -> bool {
        self.logged_out.is_some()
    }
}

impl SessionSendError {
    /// bn-175c: the blocked verdict of a send that wrote nothing
    /// ([`SendError::blocked`]); `None` for a session refusal.
    #[must_use]
    pub fn blocked(&self) -> Option<crate::challenge::Blocked> {
        match self {
            Self::Send(error) => error.blocked(),
            Self::Paused { .. } | Self::Unknown(_) | Self::Raw => None,
        }
    }

    /// bn-2dm1e: why the selected upstream backend refused the send, when that
    /// is what stopped it.
    #[must_use]
    pub fn backend_refusal(&self) -> Option<&crate::upstream::connector::RefusedFor> {
        match self {
            Self::Send(SendError::BackendRefused { why, .. }) => Some(why),
            _ => None,
        }
    }
}

fn evidence_text(evidence: &[FlowId]) -> String {
    if evidence.is_empty() {
        return String::new();
    }
    let ids: Vec<String> = evidence.iter().map(|id| id.0.to_string()).collect();
    format!(", evidence: flows {}", ids.join(", "))
}

impl From<&SessionSendError> for CommandError {
    /// Exit 4 for a refusal and a paused session (`session-paused`, the fix
    /// names how to look at it); exit 1 for an unknown session (the fix
    /// creates it) and a raw request.
    fn from(error: &SessionSendError) -> Self {
        match error {
            SessionSendError::Send(e) => Self::from(e),
            // bn-k64x: `sessions resume` once the reason is dealt with;
            // `sessions capture` logs in again (and resumes it too);
            // `sessions show` has the evidence.
            SessionSendError::Paused { name, .. } => {
                Self::refused("session-paused", error.to_string())
                    .with_fix(CommandLine::with_classed(
                        "teapot sessions resume {}",
                        &[(ArgClass::Filter, &name)],
                    ))
                    .with_advice(Advice::next(CommandLine::with_classed(
                        "teapot sessions capture {} --wait --replace",
                        &[(ArgClass::Filter, &name)],
                    )))
            }
            SessionSendError::Unknown(name) => Self::usage("session-unknown", error.to_string())
                .with_fix(CommandLine::with_classed(
                    "teapot sessions create {}",
                    &[(ArgClass::Filter, &name)],
                ))
                .with_advice(Advice::next("teapot sessions list")),
            SessionSendError::Raw => Self::usage("session-raw", error.to_string())
                .with_advice(Advice::next("send the parsed request (without --raw)")),
        }
    }
}

impl From<SessionSendError> for CommandError {
    fn from(error: SessionSendError) -> Self {
        Self::from(&error)
    }
}

#[cfg(test)]
mod keep_cookies_tests;

/// The `(name, value)` of every cookie in `headers`' `Cookie` fields whose
/// name is in `names`, sorted.
fn kept_cookies(
    headers: &teapot_core::flow::Headers,
    names: &BTreeSet<String>,
) -> Vec<(String, Vec<u8>)> {
    if names.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for field in headers.get_all(b"cookie") {
        for part in field.split(|b| *b == b';') {
            let part = part.trim_ascii_start();
            let mut halves = part.splitn(2, |b| *b == b'=');
            let (Some(name), Some(value)) = (halves.next(), halves.next()) else {
                continue;
            };
            let Ok(name) = std::str::from_utf8(name) else {
                continue;
            };
            if names.contains(name) {
                out.push((name.to_owned(), value.to_vec()));
            }
        }
    }
    out.sort();
    out
}

/// The session of one send, as the replay client calls it for each hop.
struct Applied {
    sessions: Sessions,
    who: Who,
    name: Option<String>,
    clearances: Option<crate::clearance::Clearances>,
    clearance_record: Option<teapot_core::session::ClearanceRecordId>,
    /// [`SendOptions::keep_cookies`].
    keep_cookies: BTreeSet<String>,
    clearance_used: Mutex<Option<crate::clearance::Applied>>,
    /// Names left off by the origin rule, over every hop.
    withheld: Mutex<BTreeSet<String>>,
    learned: Mutex<Learned>,
    /// bn-1143: CSRF tokens of this send.
    csrf: csrf::PerSend,
    /// bn-20g8: the life of the session and the login generation this send
    /// went with. Tokens are learned from its answers only while the
    /// session is still at both. `None`: not a named session, or gone.
    stamp: Option<registry::Stamp>,
    /// bn-2pcb: answers judged so far (the next one's hop number) and the
    /// first logged-out one.
    judged: Mutex<(usize, Option<logged_out::LoggedOut>)>,
}

enum Who {
    None,
    Anon { strip: Vec<String> },
    Named(SessionName),
}

impl Applied {
    fn apply_session(&self, request: &mut Request, destination: &Destination) {
        match &self.who {
            Who::None => {}
            Who::Anon { strip } => {
                for name in strip {
                    request.headers.remove_all(name.as_bytes());
                }
            }
            Who::Named(name) => {
                let target = registry::target_of(request).to_vec();
                let withheld =
                    self.sessions
                        .apply(name, &mut request.headers, &target, destination);
                match withheld {
                    Some(names) if !names.is_empty() => self
                        .withheld
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .extend(names),
                    Some(_) => {}
                    // Removed while the send ran: nothing of it goes.
                    None => {
                        request.headers.remove_all(b"cookie");
                    }
                }
            }
        }
    }

    fn apply_clearance(
        &self,
        request: &mut Request,
        destination: &Destination,
    ) -> Result<Option<crate::clearance::Applied>, HookRefusal> {
        let kept = kept_cookies(&request.headers, &self.keep_cookies);
        let applied = self
            .clearances
            .as_ref()
            .map(|clearances| match self.clearance_record {
                Some(record) => clearances.apply_record(destination, record, &mut request.headers),
                None => clearances.apply(destination, &mut request.headers),
            })
            .transpose()
            .map(Option::flatten)
            .map_err(|error| HookRefusal::new(error.code(), error.to_string()))?;
        // bn-3bkdc: a record installed after the caller planned replaced a
        // cookie the caller set; nothing is sent with the record's value.
        if applied.is_some()
            && !kept.is_empty()
            && kept != kept_cookies(&request.headers, &self.keep_cookies)
        {
            return Err(HookRefusal::new(
                crate::params_discover::probe::refusals::CLEARANCE_OWNS_COOKIES,
                "a clearance record for the host replaced a cookie the request set itself; nothing was sent",
            ));
        }
        if let Some(applied) = &applied {
            *self
                .clearance_used
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(applied.clone());
        }
        Ok(applied)
    }

    fn withheld(&self) -> Option<Withheld> {
        let names = self.withheld.lock().unwrap_or_else(PoisonError::into_inner);
        (!names.is_empty()).then(|| Withheld {
            names: names.iter().cloned().collect(),
            reason: ORIGIN_REFUSAL,
        })
    }

    fn learned(&self) -> Learned {
        *self.learned.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn logged_out(&self) -> Option<logged_out::LoggedOut> {
        self.judged
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .1
            .clone()
    }
}

impl HopSession for Applied {
    fn credential_fields(&self) -> Vec<String> {
        match self.who {
            Who::None => Vec::new(),
            Who::Anon { .. } | Who::Named(_) => self.sessions.anon_strips(),
        }
    }

    fn apply(&self, request: &mut Request, destination: &Destination) -> Result<(), HookRefusal> {
        self.apply_session(request, destination);
        self.apply_clearance(request, destination)?;
        Ok(())
    }

    fn apply_hop(
        &self,
        request: &mut Request,
        body: &mut Option<Vec<u8>>,
        destination: &Destination,
    ) -> Result<HopEdits, HookRefusal> {
        self.apply_session(request, destination);
        let tags = if let Who::Named(name) = &self.who {
            // bn-1143: CSRF tokens, under the same origin rule, on this hop.
            let mut withheld = Vec::new();
            let tags = csrf::apply(
                &self.sessions,
                name,
                &self.csrf,
                request,
                body,
                destination,
                &mut withheld,
            );
            if !withheld.is_empty() {
                self.withheld
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .extend(withheld);
            }
            tags
        } else {
            Vec::new()
        };
        let clearance = self.apply_clearance(request, destination)?;
        let emission = clearance.as_ref().and_then(|applied| {
            self.clearances.as_ref().map(|manager| {
                crate::clearance::EmissionAuthorization::new(
                    manager.clone(),
                    destination.clone(),
                    applied.clone(),
                )
            })
        });
        Ok(HopEdits {
            tags,
            clearance,
            emission,
        })
    }

    fn validate_hop(
        &self,
        destination: &Destination,
        expected: &crate::clearance::Applied,
    ) -> Result<Option<teapot_core::session::EgressIdentity>, HookRefusal> {
        self.clearances
            .as_ref()
            .map(|clearances| clearances.validate_applied(destination, expected))
            .transpose()
            .map(|applied| applied.map(|applied| applied.egress().clone()))
            .map_err(|error| HookRefusal::new(error.code(), error.to_string()))
    }

    fn learn(&self, request: &Request, response: &Response, destination: &Destination) {
        let Who::Named(name) = &self.who else {
            return;
        };
        let report = self
            .sessions
            .learn(name, registry::target_of(request), response, destination);
        let mut learned = self.learned.lock().unwrap_or_else(PoisonError::into_inner);
        learned.stored += report.stored;
        learned.deleted += report.deleted;
        learned.ignored += report.ignored.len() + report.skipped;
    }

    fn learn_body(
        &self,
        request: &Request,
        response: &Response,
        body: &[u8],
        destination: &Destination,
    ) {
        let Who::Named(name) = &self.who else {
            return;
        };
        // bn-20g8: a send of an older login generation, or of a session
        // removed since, teaches no token (decided under the registry lock).
        let Some(at) = self.stamp else {
            return;
        };
        let stored = csrf::learn(
            &self.sessions,
            name,
            request,
            response,
            body,
            destination,
            at,
        );
        self.csrf.learned(stored);
    }

    fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    fn judge(&self, answer: &crate::replay::HopAnswer<'_>) -> bool {
        // bn-2pcb: the logged-out rule, per hop (`logged_out.rs`).
        let Who::Named(name) = &self.who else {
            return false;
        };
        let matched = logged_out::judge(&self.sessions, name, answer);
        let is_out = matched.is_some();
        let mut judged = self.judged.lock().unwrap_or_else(PoisonError::into_inner);
        let hop = judged.0;
        judged.0 += 1;
        if let Some(rule) = matched
            && judged.1.is_none()
        {
            judged.1 = Some(logged_out::LoggedOut {
                logged_out: true,
                rule,
                hop,
                flow: answer.flow,
                status: answer.response.status(),
            });
        }
        is_out
    }
}

/// A send admitted through its session ([`SessionSend::prepare`]), ready
/// to write with [`SessionSend::send_prepared`]. Dropping it sends nothing
/// and gives its unit back.
#[derive(Debug)]
pub struct PreparedSend {
    ready: Ready,
    applied: Option<Arc<Applied>>,
    session: Option<String>,
    options: SendOptions,
    /// bn-1143: the session's turn (held until the send is read) and the
    /// source fetch made before it.
    csrf: csrf::Before,
    /// bn-k64x: what the retry rules need after the send (`sender.rs`);
    /// `None` when they have nothing to do with it.
    again: Option<sender::Again>,
}

impl std::fmt::Debug for Applied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Applied")
            .field("session", &self.name)
            .finish_non_exhaustive()
    }
}

impl PreparedSend {
    /// The session it goes as.
    #[must_use]
    pub fn session(&self) -> Option<&str> {
        self.session.as_deref()
    }

    /// The options it was prepared with.
    #[must_use]
    pub const fn options(&self) -> &SendOptions {
        &self.options
    }
}

/// bn-ubh3: a send that passed every check of [`SessionSend::prepare`]
/// except the unit.
///
/// Made by [`SessionSend::check_held`]: the race checks all its requests,
/// reserves all their units at once, then gives each its one
/// ([`CheckedSend::into_prepared`]).
#[derive(Debug)]
pub struct CheckedSend {
    checked: crate::replay::Checked,
    applied: Option<Arc<Applied>>,
    session: Option<String>,
    options: SendOptions,
}

impl CheckedSend {
    /// The session it goes as.
    #[must_use]
    pub fn session(&self) -> Option<&str> {
        self.session.as_deref()
    }

    /// The send it was checked for.
    #[must_use]
    pub const fn send(&self) -> &Send {
        self.checked.send()
    }

    /// Whether the live clearance manager supplied the checked replay's
    /// outgoing identity.
    #[must_use]
    pub const fn clearance_applied(&self) -> bool {
        self.checked.clearance_applied()
    }

    /// With its unit and its place in a race's rendezvous, ready for
    /// [`SessionSend::send_prepared`]. No retry rule applies to it: a race
    /// request is never sent again (plan 9.3), whatever happens to it.
    #[must_use]
    pub fn into_prepared(
        self,
        units: crate::allocator::Units,
        slot: crate::replay::hold::HoldSlot,
    ) -> PreparedSend {
        PreparedSend {
            ready: self.checked.ready(units, Some(slot)),
            applied: self.applied,
            session: self.session,
            options: self.options,
            csrf: csrf::Before::default(),
            again: None,
        }
    }

    /// With its unit and one slot on the race's exclusive HTTP/2
    /// connection. The ordinary session/capture path is otherwise unchanged.
    #[must_use]
    pub(crate) fn into_h2_prepared(
        self,
        units: crate::allocator::Units,
        slot: crate::replay::send::H2RaceSlot,
    ) -> PreparedSend {
        PreparedSend {
            ready: self.checked.ready_h2(units, slot),
            applied: self.applied,
            session: self.session,
            options: self.options,
            csrf: csrf::Before::default(),
            again: None,
        }
    }
}

/// A request with its session hook ([`SessionSend::attach`]).
struct Attached {
    send: Send,
    applied: Option<Arc<Applied>>,
    session: Option<String>,
    options: SendOptions,
}

/// The one send path for a sender that can name a session (module docs).
pub struct SessionSend<R, D: Dial> {
    replay: ReplayClient<R, D>,
    sessions: Sessions,
    clearances: Option<crate::clearance::Clearances>,
    challenge_switch: Option<crate::challenge::ChallengeSwitcher>,
    /// The solver always sits inside the coalescing wrapper: its active
    /// solves are what a challenged send attaches to (bn-cke4).
    clearance_solver: Arc<OnceLock<Arc<crate::clearance::jobs::CoalescingSolver>>>,
    /// bn-k64x: the login hook and the login generations, shared by every
    /// clone (`login.rs`).
    logins: Arc<login::Logins<R, D>>,
    /// bn-k64x: the copy a login's own steps go through: their answers are
    /// never acted on (no login inside a login).
    in_login: bool,
}

impl<R, D: Dial> Clone for SessionSend<R, D> {
    fn clone(&self) -> Self {
        Self {
            replay: self.replay.clone(),
            sessions: self.sessions.clone(),
            clearances: self.clearances.clone(),
            challenge_switch: self.challenge_switch.clone(),
            clearance_solver: Arc::clone(&self.clearance_solver),
            logins: Arc::clone(&self.logins),
            in_login: self.in_login,
        }
    }
}

impl<R, D: Dial> std::fmt::Debug for SessionSend<R, D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionSend")
            .field("sessions", &self.sessions)
            .finish_non_exhaustive()
    }
}

impl<R: Resolve + 'static, D: Dial> SessionSend<R, D> {
    /// Sends through `replay` with the sessions of `sessions`. No session
    /// logs in again until [`Self::attach_login`] (bn-k64x).
    #[must_use]
    pub fn new(replay: ReplayClient<R, D>, sessions: Sessions) -> Self {
        Self {
            replay,
            sessions,
            clearances: None,
            challenge_switch: None,
            clearance_solver: Arc::new(OnceLock::new()),
            logins: Arc::new(login::Logins::default()),
            in_login: false,
        }
    }

    /// bn-k64x: what runs a session's login macro (`login.rs`); the engine
    /// attaches [`login::EngineLogin`] once its context is built. A second
    /// call is ignored.
    pub fn attach_login(&self, login: Arc<dyn login::Login<R, D>>) {
        self.logins.attach(login);
    }

    /// Attach the engine-owned contained challenge solver. The first call
    /// wins, matching the login attachment lifecycle.
    pub fn attach_clearance_solver(&self, solver: Arc<dyn crate::clearance::jobs::Solver>) {
        let _ = self
            .clearance_solver
            .set(Arc::new(crate::clearance::jobs::CoalescingSolver::new(
                solver,
            )));
    }

    /// Applies project-wide clearances to every parsed originated request,
    /// whether or not it names a session. The session edit runs first.
    #[must_use]
    pub fn with_clearances(mut self, clearances: crate::clearance::Clearances) -> Self {
        self.clearances = Some(clearances);
        self
    }

    /// Enables the audited first-challenge backend action for ordinary
    /// originated sends. Tests and embedders that omit it retain detection
    /// and tagging only.
    #[must_use]
    pub fn with_challenge_switch(mut self, switcher: crate::challenge::ChallengeSwitcher) -> Self {
        self.challenge_switch = Some(switcher);
        self
    }

    /// The sessions.
    #[must_use]
    pub const fn sessions(&self) -> &Sessions {
        &self.sessions
    }

    /// The replay client it sends through.
    #[must_use]
    pub const fn replay(&self) -> &ReplayClient<R, D> {
        &self.replay
    }

    /// A copy that waits `wait` for a response head and between body reads
    /// (`requests send --timeout`).
    #[must_use]
    pub fn with_response_timeout(&self, wait: Duration) -> Self {
        Self {
            replay: self.replay.with_response_timeout(wait),
            sessions: self.sessions.clone(),
            clearances: self.clearances.clone(),
            challenge_switch: self.challenge_switch.clone(),
            clearance_solver: Arc::clone(&self.clearance_solver),
            logins: Arc::clone(&self.logins),
            in_login: self.in_login,
        }
    }

    /// A copy whose every send is cut at the absolute runtime time
    /// `deadline` (bn-tte3: a check's timing probe). Every phase is bounded:
    ///
    /// - The waits before the request (the session's CSRF turn, a source
    ///   fetch's admission in the job) end at it with nothing sent, and the
    ///   send is then refused before a dial: `SendError::Stopped` with the
    ///   reason `deadline`. A source fetch already going is cut in band.
    /// - The request itself is cut in band (`ReplayClient::with_deadline`):
    ///   once written, its flow ends `interrupted`, tagged `deadline` and
    ///   `outcome-unknown`.
    /// - After the answer, no follow-up runs (`sender.rs`): no login, no
    ///   retry, no challenge action. A logged-out answer is recorded as
    ///   always ([`SessionSent::logged_out`], the session's event), and the
    ///   next ordinary send logs in.
    #[must_use]
    pub fn with_deadline(&self, deadline: asupersync::types::Time, message: &str) -> Self {
        Self {
            replay: self.replay.with_deadline(deadline, message),
            ..self.clone()
        }
    }

    /// bn-tte3: `wait`, ended at this sender's deadline when it has one
    /// (`None`: the deadline came first). Only for a wait that sends nothing
    /// (a turn, an admission), so dropping it there is safe.
    pub(crate) async fn by_deadline<F: std::future::Future>(&self, wait: F) -> Option<F::Output> {
        match self.replay.deadline() {
            None => Some(wait.await),
            Some(at) => asupersync::time::timeout_at(at, Box::pin(wait)).await.ok(),
        }
    }

    /// bn-tte3: whether this sender has a deadline ([`Self::with_deadline`]).
    pub(crate) fn has_deadline(&self) -> bool {
        self.replay.deadline().is_some()
    }

    /// Waits until the store has committed every flow recorded so far
    /// (`ReplayClient::committed`).
    pub async fn committed(&self) {
        self.replay.committed().await;
    }

    /// The send with its session hook, refused when the session cannot
    /// send.
    fn attach(&self, request: SessionRequest) -> Result<Attached, SessionSendError> {
        let SessionRequest {
            mut send,
            session,
            options,
        } = request;
        send.session = None;
        if session.is_none()
            && (self.clearances.is_none() || matches!(send.message, Message::Raw(_)))
        {
            return Ok(Attached {
                send,
                applied: None,
                session: None,
                options,
            });
        }
        if session.is_some() && matches!(send.message, Message::Raw(_)) {
            return Err(SessionSendError::Raw);
        }
        let who = match session.as_ref() {
            None => Who::None,
            Some(session) => match self.sessions.check(session) {
                Ok(None) => Who::Anon {
                    strip: self.sessions.anon_strips(),
                },
                Ok(Some(name)) => Who::Named(name),
                Err(registry::Refusal::Unknown) => {
                    return Err(SessionSendError::Unknown(session.as_str().to_owned()));
                }
                Err(registry::Refusal::Paused { reason, evidence }) => {
                    return Err(SessionSendError::Paused {
                        name: session.as_str().to_owned(),
                        reason,
                        evidence,
                    });
                }
            },
        };
        let name = match &who {
            Who::None => None,
            Who::Anon { .. } => Some(ANON.to_owned()),
            Who::Named(name) => Some(name.as_str().to_owned()),
        };
        let stamp = match &who {
            Who::Named(name) => options.learn_stamp.or_else(|| {
                let generation = self.logins.generation(&self.sessions, name);
                self.sessions.stamp(name, generation)
            }),
            _ => None,
        };
        let applied = Arc::new(Applied {
            sessions: self.sessions.clone(),
            who,
            name: name.clone(),
            clearances: self.clearances.clone(),
            clearance_record: options.clearance_record,
            keep_cookies: options.keep_cookies.clone(),
            clearance_used: Mutex::new(None),
            withheld: Mutex::default(),
            learned: Mutex::default(),
            csrf: csrf::PerSend::new(&options.set_by_caller),
            stamp,
            judged: Mutex::default(),
        });
        send.session = Some(SessionHook(Arc::clone(&applied) as Arc<dyn HopSession>));
        Ok(Attached {
            send,
            applied: Some(applied),
            session: name,
            options,
        })
    }

    /// Step one (module docs, "Two steps"): the session applied to the
    /// first request, then the stop, the window, the scope and the pass,
    /// and one unit reserved. Nothing is dialled or written.
    ///
    /// # Errors
    ///
    /// [`SessionSendError`]: an unknown or paused session, a raw request
    /// with a session, or a refused check. Nothing is spent.
    pub async fn prepare(
        &self,
        cx: &Cx,
        request: SessionRequest,
    ) -> Result<PreparedSend, PrepareRefused> {
        // bn-1143: the session's turn and the CSRF source fetch, when the
        // request carries a token (`csrf.rs`). A refusal below drops the
        // turn with the error.
        // bn-k64x: what the retry rules need after it, taken first (the
        // request as given, and the session's login generation now).
        let again = self.again_for(&request);
        // bn-jo96: its stored error then does not say it was not sent again.
        let mut request = request;
        request.send.resend_if_unknown = again.as_ref().is_some_and(sender::Again::resends_unknown);
        // bn-e3up: the checks on the main request first, so a refused
        // request sends nothing, not even a CSRF source fetch.
        self.precheck(&request)
            .map_err(PrepareRefused::before_helpers)?;
        // bn-3bhm: a send no helper may act for (a read-back) whose CSRF
        // token would need a source fetch is not sent stale: refused here,
        // before any helper, with nothing written.
        if !request.send.helpers_allowed() && csrf::needs_refresh(&self.sessions, &request) {
            return Err(PrepareRefused::before_helpers(SessionSendError::Send(
                SendError::Hook(HookRefusal::new(
                    crate::scan::readback::NEEDS_CSRF_REFRESH,
                    "the read-back carries a CSRF token its session would refresh with a source-page fetch; a read-back sends no request but its own, so it was not sent and the page is unread",
                )),
            )));
        }
        // Boxed: clippy large_futures (callers embed this future in theirs).
        let before = Box::pin(csrf::before(self, cx, &request)).await;
        let helper_writes = before.helper_writes;
        let mut prepared = Box::pin(self.prepare_plain(cx, request))
            .await
            .map_err(|error| PrepareRefused {
                error,
                helper_writes,
            })?;
        prepared.csrf = before;
        prepared.again = again;
        Ok(prepared)
    }

    /// bn-e3up: the checks that refuse a send before anything is written,
    /// run before the CSRF step so a refused main request sends no helper
    /// request first: the session (unknown, paused, raw), then the stop,
    /// the window, the scope and the pass. The session is not applied (that
    /// would take a CSRF token, `csrf::apply`) and nothing is dialled,
    /// written or spent: [`Self::prepare`] does the same checks again with
    /// the session applied, and a send that passes is prepared as before.
    fn precheck(&self, request: &SessionRequest) -> Result<(), SessionSendError> {
        if let Some(session) = &request.session {
            if matches!(request.send.message, Message::Raw(_)) {
                return Err(SessionSendError::Raw);
            }
            match self.sessions.check(session) {
                Ok(_) => {}
                Err(registry::Refusal::Unknown) => {
                    return Err(SessionSendError::Unknown(session.as_str().to_owned()));
                }
                Err(registry::Refusal::Paused { reason, evidence }) => {
                    return Err(SessionSendError::Paused {
                        name: session.as_str().to_owned(),
                        reason,
                        evidence,
                    });
                }
            }
        }
        let mut send = request.send.clone();
        send.session = None;
        self.replay.checked(send)?;
        Ok(())
    }

    /// bn-e3up: the stop, window, scope and pass checks of `send` as
    /// [`Self::prepare`] makes them, with nothing dialled, written or spent:
    /// a command that sends later, in a job, asks first so a refusal ends it
    /// before the job starts. The refusal proves nothing was written.
    ///
    /// # Errors
    ///
    /// [`PrepareRefused`] with no helper writes.
    pub fn preflight_send(&self, send: &Send) -> Result<(), PrepareRefused> {
        let mut send = send.clone();
        send.session = None;
        match self.replay.checked(send) {
            Ok(_) => Ok(()),
            Err(e) => Err(PrepareRefused::before_helpers(e.into())),
        }
    }

    /// bn-ubh3: the checks of [`Self::prepare`] without the unit and
    /// without the CSRF step (a source fetch would be a request outside the
    /// race's reserved units): the session applied, the stop, the window,
    /// the scope and the pass. Nothing is dialled or written and nothing is
    /// spent.
    ///
    /// # Errors
    ///
    /// As [`Self::prepare`].
    pub fn check_held(&self, request: SessionRequest) -> Result<CheckedSend, SessionSendError> {
        let Attached {
            send,
            applied,
            session,
            options,
        } = self.attach(request)?;
        let checked = self.replay.checked(send)?;
        Ok(CheckedSend {
            checked,
            applied,
            session,
            options,
        })
    }

    /// [`Self::prepare`] without the CSRF step.
    async fn prepare_plain(
        &self,
        cx: &Cx,
        request: SessionRequest,
    ) -> Result<PreparedSend, SessionSendError> {
        // `plain` means no recursive CSRF preparation. The source-page GET
        // is sent as a probe (bn-30ze, `csrf.rs` "Lock order"): its
        // logged-out answer is reported, and the CSRF step runs the relogin
        // with the session's turn let go.
        let again = self.again_for(&request);
        let Attached {
            send,
            applied,
            session,
            options,
        } = self.attach(request)?;
        let ready = self.replay.ready(cx, send).await?;
        Ok(PreparedSend {
            ready,
            applied,
            session,
            options,
            csrf: csrf::Before::default(),
            again,
        })
    }

    /// bn-1143: one send with no CSRF step before it (the source fetch, so
    /// it never fetches again). The retry rules follow the request's
    /// options: the source fetch is a probe (bn-30ze), so none runs.
    pub(crate) async fn send_plain(
        &self,
        cx: &Cx,
        request: SessionRequest,
    ) -> Result<SessionSent, SessionSendError> {
        // Boxed: clippy large_futures (callers embed this future in theirs).
        let prepared = Box::pin(self.prepare_plain(cx, request)).await?;
        Box::pin(self.send_prepared(cx, prepared)).await
    }

    /// Step two: writes a prepared send and follows its redirects (each hop
    /// asked again: the session for its destination, then every check).
    /// bn-k64x: then the retry rules (`sender.rs`): a logged-out answer
    /// logs the session in again (one login at a time, `login.rs`) and a
    /// `GET` or `HEAD` is sent once more, or the session is paused; a job's
    /// unknown-outcome `GET` or `HEAD` is sent once more when it asked
    /// ([`SendOptions::retry_unknown_once`]).
    ///
    /// # Errors
    ///
    /// [`SessionSendError::Send`] when nothing was written (a stop came, or
    /// the connection failed). Once a byte is written the result is a
    /// [`SessionSent`] whatever happened.
    pub async fn send_prepared(
        &self,
        cx: &Cx,
        mut prepared: PreparedSend,
    ) -> Result<SessionSent, SessionSendError> {
        let again = prepared.again.take();
        let mut sent = Box::pin(self.send_once(cx, prepared)).await?;
        if self.in_login {
            // A login's own step (a sign-in page can match the rule): its
            // answer is the login's, never a verdict on the session.
            sent.logged_out = None;
        }
        match again {
            Some(again) => Ok(Box::pin(self.after(cx, sent, again)).await),
            None => Ok(sent),
        }
    }

    /// bn-k64x: the request of `request` written once, with every check and
    /// the CSRF step, and no retry rule (a retry, a login's step).
    pub(crate) async fn send_direct(
        &self,
        cx: &Cx,
        request: SessionRequest,
    ) -> Result<SessionSent, SessionSendError> {
        let before = Box::pin(csrf::before(self, cx, &request)).await;
        let mut prepared = Box::pin(self.prepare_plain(cx, request)).await?;
        prepared.csrf = before;
        Box::pin(self.send_once(cx, prepared)).await
    }

    /// [`Self::send_prepared`] without the retry rules.
    async fn send_once(
        &self,
        cx: &Cx,
        prepared: PreparedSend,
    ) -> Result<SessionSent, SessionSendError> {
        let PreparedSend {
            ready,
            applied,
            session,
            options,
            csrf,
            again: _,
        } = prepared;
        let job = ready.send().job;
        // bn-zpj2: what a job's request was, in case its backend refuses it.
        let refusable = options
            .job
            .as_ref()
            .map(|admit| (admit.0.clone(), refused_example(ready.send())));
        // Boxed: clippy large_futures (callers embed this future in theirs).
        let replayed = match Box::pin(self.replay.send_ready(cx, ready)).await {
            Ok(replayed) => replayed,
            Err(error) => {
                if let Some((job, refusable)) = refusable {
                    note_refusal(&job, refusable, &error);
                }
                return Err(error.into());
            }
        };
        let report = csrf.report(applied.as_ref().map(|a| &a.csrf));
        // bn-1143: the turn ends once every hop was read.
        drop(csrf);
        let applied_clearance = applied.as_ref().and_then(|applied| {
            applied
                .clearance_used
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .map(|clearance| (clearance.host().to_owned(), clearance.record_id()))
        });
        Ok(SessionSent {
            replayed,
            session,
            withheld: applied.as_ref().and_then(|a| a.withheld()),
            job,
            learned: applied.as_ref().map_or_default(|a| a.learned()),
            csrf: report,
            logged_out: applied.as_ref().and_then(|a| a.logged_out()),
            relogin: None,
            unknown_retry: None,
            job_block_accounted: false,
            applied_clearance,
        })
    }

    /// Both steps in one call: what an ordinary sender uses.
    ///
    /// # Errors
    ///
    /// As [`Self::prepare`] and [`Self::send_prepared`].
    pub async fn send(
        &self,
        cx: &Cx,
        request: SessionRequest,
    ) -> Result<SessionSent, SessionSendError> {
        // Boxed: clippy large_futures; callers embed this future in theirs,
        // and one allocation per send is nothing next to a network request.
        let prepared = Box::pin(self.prepare(cx, request)).await?;
        Box::pin(self.send_prepared(cx, prepared)).await
    }

    /// `--times N` (`ReplayClient::send_times`): the window checked once for
    /// all, all units reserved first, each send with the session applied
    /// again (so a cookie learned from one is sent with the next).
    ///
    /// # Errors
    ///
    /// As [`Self::send`] for the first send.
    pub async fn send_times(
        &self,
        cx: &Cx,
        request: SessionRequest,
        times: u32,
    ) -> Result<SessionBatch, SessionSendError> {
        // bn-k64x: the retry rules after the batch (no request is sent
        // again; the session is logged in again or paused).
        let again = self.again_for(&request);
        // bn-e3up: refused checks first, before any source fetch.
        self.precheck(&request)?;
        // bn-1143: one turn and at most one source fetch for the batch.
        // Boxed: clippy large_futures (callers embed this future in theirs).
        let before = Box::pin(csrf::before(self, cx, &request)).await;
        let Attached {
            send,
            applied,
            session,
            ..
        } = self.attach(request)?;
        let batch = Box::pin(self.replay.send_times(cx, &send, times)).await?;
        let report = before.report(applied.as_ref().map(|a| &a.csrf));
        drop(before);
        let mut out = SessionBatch {
            batch,
            session,
            withheld: applied.as_ref().and_then(|a| a.withheld()),
            job: send.job,
            learned: applied.as_ref().map_or_default(|a| a.learned()),
            csrf: report,
            logged_out: applied.as_ref().and_then(|a| a.logged_out()),
            relogin: None,
        };
        if let Some(again) = again {
            out.relogin = Box::pin(self.after_batch(cx, &out, again)).await;
        }
        Ok(out)
    }
}

/// The engine's start-up step for sessions (`engine.rs`).
///
/// Reads every session row and the `[sessions]` declarations into
/// `sessions`, writes changes through
/// the store writer from now on, and starts the flusher thread. A row that
/// cannot be read is left out, and the log says which.
pub fn start(
    sessions: &Sessions,
    project: &teapot_store::project::ProjectDir,
    declared: &teapot_store::config::sessions::Sessions,
    capture: &teapot_store::budget::CaptureHandle,
) {
    let read = teapot_store::open::open_read(project)
        .map_err(|e| e.to_string())
        .and_then(|conn| {
            let names = teapot_store::sessions::list(&conn).map_err(|e| e.to_string())?;
            let mut loaded = Vec::with_capacity(names.len());
            for summary in names {
                match teapot_store::sessions::load(&conn, &summary.name) {
                    Ok(Some(session)) => loaded.push(session),
                    Ok(None) => {}
                    Err(e) => {
                        tracing::error!(session = %summary.name, error = %e, "sessions: a stored session could not be read and is left out");
                    }
                }
            }
            Ok(loaded)
        });
    match read {
        Ok(loaded) => sessions.load(loaded),
        Err(error) => {
            tracing::error!(%error, "sessions: the stored sessions could not be read; the engine starts with none");
        }
    }
    sessions.declare(declared);
    // bn-17hn: `[sessions] default` goes to `Sessions::set_default` here.
    sessions.set_default(registry::declared_default(declared));
    sessions.persist_with(Arc::new(WriterPersist::new(
        capture.clone(),
        project.config_path(),
    )));
    sessions.start_flusher();
}
