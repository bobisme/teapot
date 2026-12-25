//! Challenge tagging.
//!
//! Plan 9.4, 9.5: the `StageSlot::Classify` response
//! stage, first on the response side so rules, Lua hooks and session
//! learning see the tag. It classifies every flow, relayed or originated,
//! with `teapot_core::challenge` and tags `challenge` and
//! `challenge:<vendor>`; a replay result gets a `Blocked` verdict for a
//! challenge and for `egress-blocked`; jobs count blocked per host and stop
//! work on a host after `[challenge] host-limit` consecutive blocked
//! responses. For originated job traffic, the first challenge actually seen
//! on the native backend may install an audited, exact-host runtime
//! `impersonate` override and retry that request once.
//!
//! # The body prefix (the design call of notes/m4-layout.md, "Open seams")
//!
//! Lead decision 2026-11-21: classify in the pipeline, so the tag is on the
//! flow before the Lua response hooks run and a WAF that switches on
//! mid-scan never becomes a finding. The pipeline has a bounded prefix
//! phase for it (`Stage::response_prefix`, `pipeline::driver`), between the
//! response head and the headers stages:
//!
//! - A response whose status no loaded signature could match
//!   ([`Matcher::may_match_status`]: an ordinary `200`, `404`, `500`) is not
//!   held and its body is never looked at. [`Challenges::held`] counts the
//!   responses held, so a test pins that an ordinary response costs nothing.
//! - When status and headers alone decide ([`Matcher::body_prefix_wanted`]
//!   is 0, or a header-only signature such as `cf-mitigated: challenge`
//!   already matches), nothing is held either: the headers stage classifies
//!   on the head.
//! - Otherwise the pipeline holds the first body pieces until it has the
//!   bytes the signatures read (at most 16 KiB of decoded body, plus
//!   [`CODED_SLACK`] when the body is content-coded), the body ends, or
//!   `[challenge] prefix-wait-ms` (default 200 ms) passed on the engine's
//!   clock, whichever is first. The held pieces then go on to the client in
//!   order, unchanged, exactly as if never held: the response is never
//!   buffered whole for this.
//! - The prefix is decoded ([`decode_prefix`]) with the inspector's
//!   decoders (`teapot_core::decode`) under limits cut to the prefix: at most
//!   [`MAX_BODY_PREFIX`] bytes of output from at most the bytes held, so a
//!   compression bomb is never inflated past 16 KiB.
//!
//! A buffered response (a stage wants the whole body) goes through the same
//! prefix phase, so the tag is the same whichever way the body travels.
//! An originated send through the replay client (replay, `requests send`,
//! `t.http.send`) reads the whole response itself; it is classified on the
//! same decoded prefix ([`Challenges::classify`]) and its result carries
//! the verdict ([`Blocked`] on `replay::Hop::blocked`).
//!
//! # Runtime reaction and extension seams
//!
//! - A sender reads the verdict of a send from `Hop::blocked` (a challenge)
//!   or, when nothing was written, `SendError::blocked` (`egress-blocked`).
//!   `SessionSend` hands the same `Hop` on and, only for job traffic, gives
//!   [`ChallengeSwitcher`] the actual transport backend witness. A successful
//!   switch retries once through ordinary admission; an audit failure refuses
//!   the mutation.
//! - bn-2zg9: the switch's undo is `teapot upstream override clear HOST`
//!   ([`override_clear_command`]), which `BackendChoice::clear_override`
//!   applies to every port of the host and which turns automatic switching
//!   off for that host until the engine stops. A later challenge from a
//!   cleared host is reported once ([`SwitchOutcome::Cleared`]) and switches
//!   and retries nothing; the opt back in is `teapot upstream backend set
//!   HOST impersonate` and a restart.
//! - bn-zpj2: a host that is an IP address is never switched
//!   ([`SwitchOutcome::AddressHost`]): the impersonate backend carries a DNS
//!   name only, so a switch would refuse every later request to it (it
//!   showed as `backend-refused 2` in a crawl of the testbed's address). What
//!   a job's backend refuses is kept per host by `SessionSend`
//!   ([`crate::jobs::backend_refusals`]) and shown by
//!   [`backend_refusal_advice`].
//! - bn-z11rw, th-35wfhd: a host is switched only when the impersonate
//!   backend's own check of the challenged request's final headers accepts
//!   them ([`BrowserFit`]); else it stays native and open to the next client.
//! - bn-f05w8: while teapot sends through an upstream proxy no host is
//!   switched ([`SwitchOutcome::UpstreamProxy`]), and no advice offers the
//!   switch: the impersonate backend cannot send through a proxy.
//! - A job keeps one [`HostBlocks`] and records every verdict with
//!   [`HostBlocks::record`]; [`HostVerdict::Stopped`] says the job stops
//!   work on that host, with the reason for its result.
//! - bn-1jao compiles the config and Lua signatures with
//!   `Matcher::bundled_with` and swaps them in with
//!   [`Challenges::replace`]; every stage and sender sees the new matcher on
//!   its next response.
//!
//! Owner: bn-175c and bn-1mm4; the override recovery is bn-2zg9's. `signatures.rs` (signatures from config and Lua
//! merged into the matcher) is bn-1jao's. M4/M6, notes/m4-layout.md.

pub mod signatures;

use std::borrow::Cow;
use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use teapot_api::registry::{ArgClass, CommandLine};

use serde::{Deserialize, Serialize};
use serde_json::json;
use teapot_api::registry::{
    Advice, AdviceLevel, AuditError, AuditRecord, Client, ClientKind, Confirmation, Destructive,
    Exit, PassInForce,
};
use teapot_core::challenge::{CHALLENGE_TAG, Challenge, MAX_BODY_PREFIX, Matcher, vendor_tag};
use teapot_core::decode::{Limits as DecodeLimits, decode_body};
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::flow::{FlowId, Headers, Response};
use teapot_core::names::canonical::canonicalize_server_name;
use teapot_store::config::challenge::{BadChallengeConfig, ChallengeConfig};

use crate::clock::SharedClock;
use crate::gate::scope::ScopeSnapshot;
use crate::jobs::streaks::Streaks;
use crate::pipeline::stage::{PrefixWant, ResponseEdit, Stage, StageOutcome};
use crate::upstream::backend::{BackendChoice, Install};
use crate::upstream::egress::EGRESS_BLOCKED;

/// Extra content-coded bytes held beyond the decoded bytes the signatures
/// read: room for a gzip header and deflate block framing, so the first
/// 16 KiB of a compressed body decode from what is held.
pub const CODED_SLACK: usize = 1024;

/// Most hosts one [`HostBlocks`] holds, counts and stops together.
///
/// None is ever dropped: when the table is full a host it does not hold is
/// skipped (`crate::jobs::streaks`, bn-3rvui).
pub const MAX_TRACKED_HOSTS: usize = 16_384;

/// Why a host is skipped when the blocked-host count cannot record it: it
/// cannot be counted, so it is not sent to (bn-3rvui).
pub const BLOCKS_FULL: &str = "not sent: the job's count of blocked responses is full (or the host's name is longer than a host name), so this host could not be tracked";

/// Most hosts the first-challenge advice remembers.
const MAX_ADVISED_HOSTS: usize = 4096;

/// Persistent control that disables automatic fingerprint changes.
///
/// Config applies at engine start, so a notice always says that a restart
/// completes the undo instead of implying the live override disappeared.
pub const AUTO_IMPERSONATE_OFF: &str = "teapot config set challenge.auto-impersonate false";

/// What the impersonate backend can and cannot do, for the first-challenge
/// advice on a host that stayed native.
pub const IMPERSONATE_LIMITS: &str = "The impersonate backend is a reachability aid: GET, HEAD, POST, PUT, PATCH, DELETE and OPTIONS, request bodies up to the proxy buffer limit (`buffer-limit-bytes`), up to `[jobs] concurrency` requests at once to one host and the rest queued; no `<`, `>` or `\"` in a URL, which a scan's checks need";

/// The command that returns one host from its runtime override to native.
///
/// It applies to every port, for the rest of the engine's life. The refusal
/// of a request the override cannot carry prints the same command
/// ([`crate::upstream::backend::Route::recovery`]; bn-2zg9).
#[must_use]
pub fn override_clear_command(host: &str) -> CommandLine {
    CommandLine::with_classed(
        "teapot upstream override clear {}",
        &[(ArgClass::Filter, &host)],
    )
}

/// The exact command that switches one host to the impersonate backend. It
/// sets that host's entry only and keeps the other `upstream.backend`
/// entries; the engine reads the map at start.
#[must_use]
pub fn impersonate_command(host: &str) -> CommandLine {
    CommandLine::with_classed(
        "teapot upstream backend set {} impersonate",
        &[(ArgClass::Filter, &host)],
    )
}

/// What the first challenged native response did about its host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SwitchOutcome {
    /// The audited runtime override was installed.
    Switched,
    /// The engagement config disabled automatic switching.
    Disabled,
    /// This binary has no impersonate backend.
    Unavailable,
    /// Scope no longer covered the host when the response arrived.
    OutOfScope,
    /// The audit row could not be accepted, so the mutation was refused.
    AuditUnavailable,
    /// bn-zpj2: the host is an IP address, which the impersonate backend
    /// cannot carry (its TLS server name must be a DNS name), so a switch
    /// would only make every later request to the host fail.
    AddressHost,
    /// bn-f05w8: teapot sends through an upstream proxy, which the
    /// impersonate backend cannot, so a switch would only make every later
    /// request to the host fail.
    UpstreamProxy,
    /// bn-z11rw: the challenged request names a browser version that has no
    /// impersonation profile, so a switch would only make that browser's
    /// every later request to the host fail.
    NoProfile,
    /// th-35wfhd: the challenged request's headers do not fit together as one
    /// browser's or cannot be read, so the impersonate backend would refuse
    /// it and every request like it.
    UnusableHeaders,
    /// bn-2zg9: an operator cleared this host's override with `upstream
    /// override clear`, so automatic switching stays off for it until the
    /// engine stops. Reported once, on the first challenge after the clear.
    Cleared,
    /// bn-34b72: a scan's ordinary requests to the host were answered, and only
    /// its test requests were challenged. Another fingerprint does not help.
    OnlyTests,
}

/// bn-z11rw: a browser version that a request names and that has no
/// impersonation profile.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct MissingProfile {
    /// The browser the request names: `Chrome 160`.
    pub browser: String,
    /// The newest version of it that has a profile: `Chrome 149`.
    pub newest: String,
}

impl MissingProfile {
    /// Why that browser cannot use the backend, as a clause after its name.
    #[must_use]
    pub fn why(&self) -> String {
        format!(
            "which has no impersonation profile (the newest is {})",
            self.newest
        )
    }
}

/// th-35wfhd: whether the impersonate backend sends requests with a given set
/// of headers.
///
/// Only [`Self::Usable`] may switch a host: the backend would refuse every
/// later request of any other client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowserFit {
    /// It does. Always the answer of a build without the backend, where no
    /// host is ever switched.
    Usable,
    /// Their browser version has no profile.
    NoProfile(MissingProfile),
    /// Their browser fields contradict each other, or a field cannot be read
    /// or sent.
    Unusable,
}

impl BrowserFit {
    /// Of a request's final headers, by the check the backend itself makes
    /// before it dials (`upstream::impersonate::browser_headers`).
    #[must_use]
    #[cfg_attr(
        not(feature = "impersonate"),
        allow(
            clippy::missing_const_for_fn,
            reason = "const only without the feature"
        )
    )]
    pub fn of_headers(headers: &Headers) -> Self {
        #[cfg(feature = "impersonate")]
        {
            use crate::upstream::impersonate::{Unfit, browser_headers};
            match browser_headers(headers) {
                Ok(_) => Self::Usable,
                Err(Unfit::NoProfile(missing)) => Self::NoProfile(missing),
                Err(Unfit::Other(_)) => Self::Unusable,
            }
        }
        #[cfg(not(feature = "impersonate"))]
        {
            let _ = headers;
            Self::Usable
        }
    }
}

/// Operator-visible result of the first challenged native response.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct SwitchNotice {
    /// Canonical challenged host.
    pub host: String,
    /// Matched challenge vendor.
    pub vendor: String,
    /// The action (or fail-closed reason).
    pub outcome: SwitchOutcome,
    /// The exact undo command when a switch occurred: `teapot upstream
    /// override clear HOST` (bn-2zg9).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub undo: Option<CommandLine>,
    /// bn-2zg9: the challenged flow, kept as evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<u64>,
    /// bn-z11rw: the browser without a profile, for
    /// [`SwitchOutcome::NoProfile`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missing: Option<MissingProfile>,
}

impl SwitchNotice {
    /// Whether a retry may use the newly selected backend.
    #[must_use]
    pub const fn switched(&self) -> bool {
        matches!(self.outcome, SwitchOutcome::Switched)
    }

    /// Whether the host is still open to the next client's challenge: this
    /// one's requests could not use the backend.
    #[must_use]
    pub const fn leaves_open(&self) -> bool {
        matches!(
            self.outcome,
            SwitchOutcome::NoProfile | SwitchOutcome::UnusableHeaders
        )
    }

    /// Whether the advice offers the command that switches the host to the
    /// impersonate backend.
    #[must_use]
    pub const fn offers_switch(&self) -> bool {
        matches!(
            self.outcome,
            SwitchOutcome::Disabled | SwitchOutcome::Cleared
        )
    }

    /// One truthful line for CLI and TUI envelopes.
    #[must_use]
    pub fn message(&self) -> String {
        match self.outcome {
            SwitchOutcome::Switched => format!(
                "{} is behind {} bot protection; teapot now presents a browser fingerprint with the impersonate backend for this host on every port until the engine stops. {IMPERSONATE_LIMITS}, so a request it cannot send unchanged is refused. To send it with native again, run `{}`; to stop automatic switching for every host, run `{AUTO_IMPERSONATE_OFF}` and restart the engine",
                self.host,
                self.vendor,
                override_clear_command(&self.host),
            ),
            SwitchOutcome::Cleared => format!(
                "{} is behind {} bot protection; the host stays on native because `{}` turned automatic switching off for it until the engine stops. The challenge is recorded{}. To present a browser fingerprint for this host again, run `{}` and restart the engine",
                self.host,
                self.vendor,
                override_clear_command(&self.host),
                self.flow
                    .map_or_else(String::new, |id| format!(" (flow {id}, tag `challenge`)")),
                impersonate_command(&self.host),
            ),
            SwitchOutcome::Disabled => format!(
                "{} is behind {} bot protection; the host stayed on native because `challenge.auto-impersonate` is off (the default). To present a browser fingerprint for this host, run `{}` (other hosts' backends are kept) and restart the engine. {}. Or earn a clearance: a scan, a fuzz run or a crawl of an https host tries it in a browser, and `--headed` shows that browser so that you can help",
                self.host,
                self.vendor,
                impersonate_command(&self.host),
                IMPERSONATE_LIMITS
            ),
            SwitchOutcome::Unavailable => format!(
                "{} is behind {} bot protection; the host stayed on native because this build lacks the impersonate backend",
                self.host, self.vendor
            ),
            SwitchOutcome::AddressHost => format!(
                "{} is behind {} bot protection; the host stayed on native because it is an IP address and the impersonate backend carries only a DNS name (the name is its TLS server name), so a switch would refuse every request to it. The challenge is recorded{}. Reach the host by a name to use the impersonate backend",
                self.host,
                self.vendor,
                self.flow
                    .map_or_else(String::new, |id| format!(" (flow {id}, tag `challenge`)")),
            ),
            SwitchOutcome::UpstreamProxy => format!(
                "{} is behind {} bot protection; the host stayed on native because teapot sends through an upstream proxy and the impersonate backend cannot, so a switch would refuse every request to it. The challenge is recorded{}",
                self.host,
                self.vendor,
                self.flow
                    .map_or_else(String::new, |id| format!(" (flow {id}, tag `challenge`)")),
            ),
            SwitchOutcome::NoProfile => format!(
                "{} is behind {} bot protection; the host stayed on native because the request names {}, so the impersonate backend would refuse every request of that browser. The challenge is recorded{}. To present a browser fingerprint, use a browser version that has a profile",
                self.host,
                self.vendor,
                self.missing.as_ref().map_or_else(
                    || "a browser version that has no impersonation profile".to_owned(),
                    |missing| format!("{}, {}", missing.browser, missing.why()),
                ),
                self.flow
                    .map_or_else(String::new, |id| format!(" (flow {id}, tag `challenge`)")),
            ),
            SwitchOutcome::UnusableHeaders => format!(
                "{} is behind {} bot protection; the host stayed on native because the request's browser headers (User-Agent and client hints) do not fit together, or one of its headers cannot be read or sent, so the impersonate backend would refuse every request that carries them. The challenge is recorded{}. To present a browser fingerprint, send the headers of one browser unchanged",
                self.host,
                self.vendor,
                self.flow
                    .map_or_else(String::new, |id| format!(" (flow {id}, tag `challenge`)")),
            ),
            SwitchOutcome::OnlyTests => format!(
                "{} answered this scan's ordinary requests, and {} challenged only test requests. If it acts on what they contain, a test behind a WAF tests the WAF: to test the site itself, have its owner let your address through, then scan again. The impersonate backend does not change that",
                self.host, self.vendor
            ),
            SwitchOutcome::OutOfScope => format!(
                "{} is behind {} bot protection; the host stayed on native because it is no longer in scope",
                self.host, self.vendor
            ),
            SwitchOutcome::AuditUnavailable => format!(
                "{} is behind {} bot protection; the host stayed on native because the backend change could not be recorded in the audit log",
                self.host, self.vendor
            ),
        }
    }
}

/// The command-envelope advice shared by direct sends and every job command.
#[must_use]
pub fn switch_advice(notice: &SwitchNotice) -> Advice {
    let mut advice = Advice::new(AdviceLevel::Warn, "challenge-backend", notice.message());
    if let Some(undo) = &notice.undo {
        advice = advice.with_command(undo.clone());
    } else if notice.offers_switch() {
        advice = advice.with_command(impersonate_command(&notice.host));
    }
    advice
}

/// bn-1bws5: why a job's switch has no runtime override to clear now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverrideNow {
    /// No engine is running: every runtime override ended with its engine.
    NoEngine,
    /// The running engine has no override for the host: it was cleared, or
    /// the engine that set it stopped.
    Ended,
}

impl OverrideNow {
    /// Why the override is not in effect, as a clause.
    #[must_use]
    pub const fn why(self) -> &'static str {
        match self {
            Self::NoEngine => {
                "that runtime override ended when the engine that set it stopped, and no engine is running"
            }
            Self::Ended => {
                "the running engine has no runtime override for it now (it was cleared, or the engine that set it stopped)"
            }
        }
    }

    /// Of `backends`, the running engine's (`None`: no engine), for the
    /// canonical `host`: `None` while it has a runtime override for it.
    #[must_use]
    pub fn of(
        backends: Option<&crate::upstream::backend::BackendChoice>,
        host: &str,
    ) -> Option<Self> {
        let Some(backends) = backends else {
            return Some(Self::NoEngine);
        };
        let active = teapot_core::names::canonical::canonicalize_server_name(host.as_bytes())
            .is_ok_and(|host| backends.has_runtime_override(&host));
        (!active).then_some(Self::Ended)
    }
}

/// bn-1bws5: the advice for a job's automatic switch whose runtime override
/// is no longer in effect.
///
/// It is evidence of what the job did, not a live
/// state, so it offers no `upstream override clear` (that would fail); the
/// command is the persistent way to present the fingerprint again. Behind an
/// upstream proxy (`proxied`) that way does not work, so it is not offered
/// (bn-f05w8).
#[must_use]
pub fn ended_switch_advice(notice: &SwitchNotice, now: OverrideNow, proxied: bool) -> Advice {
    let why = now.why();
    let message = format!(
        "{} is behind {} bot protection; this job switched it to the impersonate backend{}, but {why}, so the host uses its configured backend",
        notice.host,
        notice.vendor,
        notice
            .flow
            .map_or_else(String::new, |id| format!(" (flow {id}, tag `challenge`)")),
    );
    if proxied {
        return Advice::new(
            AdviceLevel::Warn,
            "challenge-backend",
            format!(
                "{message}. Teapot sends through an upstream proxy now, which the impersonate backend cannot"
            ),
        );
    }
    let again = impersonate_command(&notice.host);
    Advice::new(
        AdviceLevel::Warn,
        "challenge-backend",
        format!(
            "{message}. To present a browser fingerprint for this host again, run `{again}` and restart the engine"
        ),
    )
    .with_command(again)
}

/// bn-zpj2: the advice for the requests of one host that the selected
/// upstream backend refused before sending.
///
/// It says how many, which (the examples the job kept, already recorded and
/// bounded), and the refusal's own message and command back to native. The
/// message and the command are the ones the send path gives for the same
/// refusal ([`crate::upstream::backend::Route::hint`] and
/// [`crate::upstream::backend::Route::recovery_line`]); nothing is rebuilt
/// here, so a crawl's summary and `requests send` never differ.
#[must_use]
pub fn backend_refusal_advice(refused: &teapot_api::commands::crawl::BackendRefused) -> Advice {
    // A control character never reaches a terminal.
    let plain = |text: &str| -> String {
        text.chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .collect()
    };
    let mut which: Vec<String> = refused
        .requests
        .iter()
        .map(|r| {
            let url = plain(r.url.as_str());
            if r.method.is_empty() {
                url
            } else {
                format!("{} {url}", plain(&r.method))
            }
        })
        .collect();
    let more = refused.count.saturating_sub(refused.requests.len() as u64);
    if more > 0 {
        which.push(format!("and {more} more"));
    }
    let mut advice = Advice::new(
        AdviceLevel::Warn,
        "backend-refused",
        format!(
            "{} request(s) to {} were refused by the selected upstream backend and not sent; the requests: {}; {}",
            refused.count,
            plain(&refused.host),
            which.join(", "),
            plain(&refused.message),
        ),
    );
    if let Some(fix) = &refused.fix {
        advice = advice.with_command(fix.clone());
    }
    advice
}

type PassNow = dyn Fn() -> Option<PassInForce> + Send + Sync;

/// Persists the automatic switch authorization before the live backend can
/// change. Implementations must resolve `Ok` only after the row is committed,
/// not merely accepted by an in-memory queue.
pub trait SwitchAudit: Send + Sync {
    /// Writes and durably acknowledges `record`.
    fn write_committed<'a>(
        &'a self,
        record: &'a AuditRecord,
    ) -> Pin<Box<dyn Future<Output = Result<(), AuditError>> + Send + 'a>>;
}

/// Authorizes, audits and installs the first challenge-triggered runtime
/// backend override. Clones share the once-per-host table.
#[derive(Clone)]
pub struct ChallengeSwitcher {
    config: ChallengeConfig,
    backends: Arc<BackendChoice>,
    scope: ScopeSnapshot,
    audit: Arc<dyn SwitchAudit>,
    pass: Arc<PassNow>,
    clock: SharedClock,
    /// bn-f05w8: the engine sends through an upstream proxy.
    proxied: bool,
    attempted: Arc<Mutex<HashSet<String>>>,
    /// bn-2zg9: cleared hosts already told that they stay native.
    told_cleared: Arc<Mutex<HashSet<String>>>,
    /// bn-z11rw: hosts reported as [`SwitchOutcome::NoProfile`].
    told_no_profile: Arc<Mutex<HashSet<String>>>,
    /// th-35wfhd: hosts reported as [`SwitchOutcome::UnusableHeaders`].
    told_unusable: Arc<Mutex<HashSet<String>>>,
}

impl std::fmt::Debug for ChallengeSwitcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChallengeSwitcher")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl ChallengeSwitcher {
    /// Builds one engine-lifetime switcher. `pass` is read immediately before
    /// its internal audit row is committed.
    #[must_use]
    pub fn new(
        config: ChallengeConfig,
        backends: Arc<BackendChoice>,
        scope: ScopeSnapshot,
        audit: Arc<dyn SwitchAudit>,
        pass: Arc<PassNow>,
        clock: SharedClock,
    ) -> Self {
        Self {
            config,
            backends,
            scope,
            audit,
            pass,
            clock,
            proxied: false,
            attempted: Arc::default(),
            told_cleared: Arc::default(),
            told_no_profile: Arc::default(),
            told_unusable: Arc::default(),
        }
    }

    /// bn-f05w8: whether the engine sends through an upstream proxy, where no
    /// host is switched ([`SwitchOutcome::UpstreamProxy`]).
    #[must_use]
    pub const fn behind_upstream_proxy(mut self, proxied: bool) -> Self {
        self.proxied = proxied;
        self
    }

    /// Acts only on the first challenged response observed from `host` on
    /// the native backend. The audit row must be committed before the
    /// in-memory override is mutated, and live scope is then revalidated and
    /// held fixed through that mutation.
    ///
    /// `browser` is the backend's own answer for the challenged request's
    /// final headers. Unless it is [`BrowserFit::Usable`] the host is not
    /// switched, and stays open to the first challenge of a client whose
    /// requests the backend sends (bn-z11rw, th-35wfhd).
    #[allow(
        clippy::too_many_lines,
        reason = "the ordered checks before one audited switch"
    )]
    #[must_use]
    pub async fn consider(
        &self,
        host: &str,
        vendor: &str,
        backend: Option<UpstreamBackend>,
        flow: Option<FlowId>,
        browser: BrowserFit,
    ) -> Option<SwitchNotice> {
        if backend != Some(UpstreamBackend::Native) {
            return None;
        }
        let canonical = canonicalize_server_name(host.as_bytes()).ok()?;
        let key = host_key(&canonical)?;
        let notice = |outcome| SwitchNotice {
            host: key.clone(),
            vendor: vendor.to_owned(),
            outcome,
            undo: matches!(outcome, SwitchOutcome::Switched).then(|| override_clear_command(&key)),
            flow: flow.map(|id| id.0),
            missing: None,
        };
        // bn-2zg9: an operator cleared this host's override. Automatic
        // switching stays off for it; the first challenge after the clear
        // says so, once, and later ones are only recorded.
        if self.backends.auto_switch_off(&canonical) {
            return tell_once(&self.told_cleared, &key).then(|| notice(SwitchOutcome::Cleared));
        }
        {
            let mut attempted = self
                .attempted
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if attempted.contains(&key) || attempted.len() >= MAX_ADVISED_HOSTS {
                return None;
            }
            attempted.insert(key.clone());
        }

        if !self.scope.current().covers_host(&canonical) {
            return Some(notice(SwitchOutcome::OutOfScope));
        }
        // bn-f05w8: before the address and config checks, whose advice names
        // the impersonate backend: nothing reaches it from behind a proxy.
        if self.proxied {
            return Some(notice(SwitchOutcome::UpstreamProxy));
        }
        // bn-zpj2: before the config check: neither the switch nor the
        // `upstream backend set` it would advise can work for an address.
        if matches!(
            canonical,
            teapot_core::names::canonical::WireHost::Address(_)
        ) {
            return Some(notice(SwitchOutcome::AddressHost));
        }
        // bn-z11rw: before the config check too, for the same reason.
        match browser {
            BrowserFit::Usable => {}
            BrowserFit::NoProfile(missing) => {
                return self
                    .stay_open(&self.told_no_profile, &key)
                    .then(|| SwitchNotice {
                        missing: Some(missing),
                        ..notice(SwitchOutcome::NoProfile)
                    });
            }
            BrowserFit::Unusable => {
                return self
                    .stay_open(&self.told_unusable, &key)
                    .then(|| notice(SwitchOutcome::UnusableHeaders));
            }
        }
        if !self.config.auto_impersonate {
            return Some(notice(SwitchOutcome::Disabled));
        }
        if teapot_impersonate::availability().is_err() {
            return Some(notice(SwitchOutcome::Unavailable));
        }

        let record = teapot_api::registry::AuditRecord {
            at: self.clock.now_utc(),
            command: "challenge.auto-impersonate".to_owned(),
            client: Client::new(ClientKind::Engine),
            args: json!({
                "host": key,
                "vendor": vendor,
                "from": "native",
                "to": "impersonate",
                "phase": "durable-switch-request",
                "requires": "live-scope-and-native-revalidation",
                "flow": flow.map(|id| id.0),
                "undo": override_clear_command(&key).as_str(),
            }),
            destructive: Destructive::Reversible,
            confirmation: Confirmation::None,
            pass: (self.pass)(),
            exit: Exit::Success,
            reason: None,
        };
        if let Err(error) = self.audit.write_committed(&record).await {
            tracing::warn!(host = %host, error = %error, "automatic backend switch refused because its audit row was not committed");
            return Some(notice(SwitchOutcome::AuditUnavailable));
        }

        // The durable wait above holds no backend, scope, or credential-
        // emission lock. Under the backend/emission locks, take a live scope
        // guard and return it as the authorization proof. BackendChoice holds
        // that guard through insertion, so a concurrent scope removal must be
        // wholly before the check (and refuse) or after the override exists.
        let scope_host = canonical.clone();
        let cause = crate::upstream::backend::OverrideCause {
            vendor: vendor.to_owned(),
            flow,
            at: self.clock.now_utc(),
        };
        match self.backends.impersonate_if_native(canonical, cause, || {
            let scope = self.scope.lock_current();
            if scope.covers_host(&scope_host) {
                Ok(scope)
            } else {
                Err(())
            }
        }) {
            Ok(Install::Installed) => Some(notice(SwitchOutcome::Switched)),
            Ok(Install::NotNative) => None,
            // bn-2zg9: cleared while the audit row was written.
            Ok(Install::AutoOff) => {
                tell_once(&self.told_cleared, &key).then(|| notice(SwitchOutcome::Cleared))
            }
            Err(()) => Some(notice(SwitchOutcome::OutOfScope)),
        }
    }

    /// bn-z11rw: gives `key`'s one action back, since the client cannot use
    /// it. True the first time for `told`.
    fn stay_open(&self, told: &Mutex<HashSet<String>>, key: &str) -> bool {
        self.attempted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key);
        tell_once(told, key)
    }
}

/// The name a host is kept under here; `None` for what is neither a name nor
/// an address.
fn host_key(host: &teapot_core::names::canonical::WireHost) -> Option<String> {
    match host {
        teapot_core::names::canonical::WireHost::Name(name) => Some(name.as_str().to_owned()),
        teapot_core::names::canonical::WireHost::Address(address) => {
            Some(address.to_canonical().to_string())
        }
        _ => None,
    }
}

/// Whether `key` is not in `told` yet, which it then is.
fn tell_once(told: &Mutex<HashSet<String>>, key: &str) -> bool {
    let mut told = told.lock().unwrap_or_else(PoisonError::into_inner);
    told.len() < MAX_ADVISED_HOSTS && told.insert(key.to_owned())
}

/// Why a response is blocked rather than an answer to compare (plan 9.4,
/// 9.5): the one blocked class every job and sender uses.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "reason", rename_all = "kebab-case")]
pub enum Blocked {
    /// A bot-protection challenge, not the page.
    Challenge {
        /// The vendor slug (`cloudflare`, `akamai`, ...).
        vendor: String,
        /// The id of the signature that matched.
        signature: String,
    },
    /// The sandbox refused a connect the gate had allowed (`egress-blocked`):
    /// it was started narrower than the pass.
    EgressBlocked,
}

impl Blocked {
    /// The reason code: `challenge` or `egress-blocked`.
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::Challenge { .. } => CHALLENGE_TAG,
            Self::EgressBlocked => EGRESS_BLOCKED,
        }
    }

    /// One line for a job's result or a command's output.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::Challenge { vendor, signature } => {
                format!("a {vendor} challenge (signature {signature})")
            }
            Self::EgressBlocked => {
                "egress-blocked: the sandbox refused a connect the pass allowed".to_owned()
            }
        }
    }
}

impl From<Challenge> for Blocked {
    fn from(c: Challenge) -> Self {
        Self::Challenge {
            vendor: c.vendor,
            signature: c.signature_id,
        }
    }
}

struct Inner {
    matcher: RwLock<Arc<Matcher>>,
    config: ChallengeConfig,
    /// Responses the prefix phase held.
    held: AtomicU64,
    /// Responses classed as challenges.
    challenged: AtomicU64,
    /// Hosts already given the first-challenge advice.
    advised: Mutex<HashSet<String>>,
}

/// The challenge matcher in force and the `[challenge]` settings, shared by
/// the classify stage of every listener and the replay client. Clones share
/// one matcher: [`Challenges::replace`] reaches all of them.
#[derive(Clone)]
pub struct Challenges {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Challenges {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Challenges")
            .field("signatures", &self.matcher().len())
            .field("config", &self.inner.config)
            .finish_non_exhaustive()
    }
}

impl Challenges {
    /// `matcher` under `config`.
    #[must_use]
    pub fn new(matcher: Matcher, config: ChallengeConfig) -> Self {
        Self {
            inner: Arc::new(Inner {
                matcher: RwLock::new(Arc::new(matcher)),
                config,
                held: AtomicU64::new(0),
                challenged: AtomicU64::new(0),
                advised: Mutex::new(HashSet::new()),
            }),
        }
    }

    /// The bundled signatures under `config`.
    #[must_use]
    pub fn bundled(config: ChallengeConfig) -> Self {
        Self::new(Matcher::bundled().clone(), config)
    }

    /// No signatures: nothing is ever a challenge and nothing is held (for
    /// tests of other stages, and a listener that must not classify).
    #[must_use]
    pub fn off() -> Self {
        Self::new(Matcher::default(), ChallengeConfig::default())
    }

    /// The engine's start-up step: the bundled signatures under the
    /// `[challenge]` section (bn-1jao adds the section's `signatures`).
    ///
    /// # Errors
    ///
    /// [`BadChallengeConfig`] for a value out of its range.
    pub fn load(
        section: &teapot_store::config::challenge::Challenge,
    ) -> Result<Self, BadChallengeConfig> {
        Ok(Self::bundled(section.resolve()?))
    }

    /// The matcher in force.
    #[must_use]
    pub fn matcher(&self) -> Arc<Matcher> {
        Arc::clone(
            &self
                .inner
                .matcher
                .read()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// Puts `matcher` in force (bn-1jao, when the signatures change). A
    /// response already being classified finishes with the old one.
    pub fn replace(&self, matcher: Matcher) {
        *self
            .inner
            .matcher
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(matcher);
    }

    /// The `[challenge]` settings.
    #[must_use]
    pub fn config(&self) -> ChallengeConfig {
        self.inner.config
    }

    /// Responses held by the prefix phase so far.
    #[must_use]
    pub fn held(&self) -> u64 {
        self.inner.held.load(Ordering::Relaxed)
    }

    /// Responses classed as challenges so far.
    #[must_use]
    pub fn challenged(&self) -> u64 {
        self.inner.challenged.load(Ordering::Relaxed)
    }

    /// What the classify stage asks of `response`'s body (module docs):
    /// `None` when its status cannot be a challenge or status and headers
    /// decide. Counts the responses it asks to hold.
    #[must_use]
    pub fn prefix_want(&self, response: &Response) -> Option<PrefixWant> {
        let status = response.status()?;
        let matcher = self.matcher();
        if !matcher.may_match_status(status) {
            return None;
        }
        let wanted = matcher.body_prefix_wanted(status, &response.headers);
        if wanted == 0 || matcher.classify(status, &response.headers, b"").is_some() {
            return None;
        }
        let coded = response.headers.get(b"content-encoding").is_some();
        self.inner.held.fetch_add(1, Ordering::Relaxed);
        Some(PrefixWant {
            bytes: if coded { wanted + CODED_SLACK } else { wanted },
            wait: self.inner.config.prefix_wait,
        })
    }

    /// Classifies `response` on `body`, the start of its body as it came
    /// (content-coding kept): status first, then the decoded prefix. Only
    /// the prefix is decoded and read, whatever the length of `body`.
    #[must_use]
    pub fn classify(&self, response: &Response, body: &[u8]) -> Option<Challenge> {
        let status = response.status()?;
        let matcher = self.matcher();
        if !matcher.may_match_status(status) {
            return None;
        }
        let wanted = matcher.body_prefix_wanted(status, &response.headers);
        let decoded = if wanted == 0 {
            Cow::Borrowed(&[][..])
        } else {
            decode_prefix(&response.headers, body)
        };
        let found = matcher.classify(status, &response.headers, &decoded);
        if found.is_some() {
            self.inner.challenged.fetch_add(1, Ordering::Relaxed);
        }
        found
    }

    /// True the first time `host` is seen behind a challenge: the caller
    /// gives the advice line then ([`first_challenge_advice`]) and never
    /// again for that host in this engine.
    #[must_use]
    pub fn first_from(&self, host: &str) -> bool {
        let mut advised = self
            .inner
            .advised
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let key = host.to_ascii_lowercase();
        if advised.contains(&key) || advised.len() >= MAX_ADVISED_HOSTS {
            return false;
        }
        advised.insert(key)
    }
}

/// Detection-only advice for a challenged send that has no job authority to
/// change the backend.
#[must_use]
pub fn first_challenge_advice(host: &str, vendor: &str) -> String {
    format!(
        "{host} is behind {vendor} bot protection and answered with a challenge, not the page; \
         the flow is tagged `challenge`. This ordinary replay stays on the native backend; \
         automatic browser-fingerprint switching is limited to authorized job requests"
    )
}

/// The tags of a challenge: `challenge` and `challenge:<vendor>`.
#[must_use]
pub fn tags_of(challenge: &Challenge) -> [String; 2] {
    [CHALLENGE_TAG.to_owned(), vendor_tag(&challenge.vendor)]
}

/// The first [`MAX_BODY_PREFIX`] bytes of `body`, decoded.
///
/// The coding is `headers`' `Content-Encoding`; the decode reads at most
/// `body` (the bytes held) and writes at most [`MAX_BODY_PREFIX`]: a bomb is
/// cut at 16 KiB of output. A body
/// with no coding is borrowed, not copied; a decode that fails part-way
/// gives what decoded before the fault, and an unknown coding gives the
/// bytes as they came (they match nothing a signature looks for).
#[must_use]
pub fn decode_prefix<'a>(headers: &Headers, body: &'a [u8]) -> Cow<'a, [u8]> {
    if headers.get(b"content-encoding").is_none() {
        return Cow::Borrowed(body.get(..MAX_BODY_PREFIX).unwrap_or(body));
    }
    let limits = DecodeLimits {
        max_output: MAX_BODY_PREFIX,
        max_input: body.len().min(MAX_BODY_PREFIX + CODED_SLACK),
        ..DecodeLimits::default()
    };
    match decode_body(headers, body, &limits) {
        Ok(decoded) => Cow::Owned(decoded.data),
        Err(_) => Cow::Borrowed(body.get(..MAX_BODY_PREFIX).unwrap_or(body)),
    }
}

/// The classify stage (`StageSlot::Classify`): tags a challenge on the
/// response as it came, before any other response stage runs.
#[derive(Debug, Clone)]
pub struct ChallengeStage {
    challenges: Challenges,
}

impl ChallengeStage {
    /// A stage over `challenges`.
    #[must_use]
    pub const fn new(challenges: Challenges) -> Self {
        Self { challenges }
    }

    /// A stage that classifies nothing ([`Challenges::off`]).
    #[must_use]
    pub fn off() -> Self {
        Self::new(Challenges::off())
    }

    /// The shared matcher and counters.
    #[must_use]
    pub const fn challenges(&self) -> &Challenges {
        &self.challenges
    }
}

impl Stage for ChallengeStage {
    fn name(&self) -> &'static str {
        "challenge"
    }

    fn response_prefix(&self, response: &Response) -> Option<PrefixWant> {
        self.challenges.prefix_want(response)
    }

    fn response_headers(&self, edit: &mut ResponseEdit<'_>) -> StageOutcome {
        let found = self
            .challenges
            .classify(edit.response(), edit.body_prefix().unwrap_or_default());
        if let Some(challenge) = found {
            for tag in tags_of(&challenge) {
                edit.tag(&tag);
            }
            // bn-2iph: the verdict itself, for a job's listener to report
            // to its job (`JobRef::record_block`).
            edit.classified(challenge);
        }
        StageOutcome::Continue
    }
}

/// What [`HostBlocks::record`] makes of one response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostVerdict {
    /// Not blocked: the host's count starts again.
    Answered,
    /// Blocked, `consecutive` in a row, still under the limit.
    Blocked {
        /// Blocked responses from the host in a row.
        consecutive: u32,
    },
    /// The limit was reached now: the job stops work on this host.
    Stopped(HostStop),
    /// The host was already stopped: the request should not have been sent.
    AlreadyStopped,
    /// Not counted: the table cannot record the host. Admission skips it
    /// from now on ([`HostBlocks::untrackable`]).
    Untracked,
}

/// A host a job stopped work on, for its result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostStop {
    /// The host.
    pub host: String,
    /// Blocked responses in a row that stopped it.
    pub consecutive: u32,
    /// The last of them.
    pub blocked: Blocked,
    /// bn-cke4: the `host-limit` count stopped it, not the terminal stop
    /// after a clearance retry ([`HostBlocks::stop_after_clearance_retry`]).
    #[serde(skip)]
    by_count: bool,
}

impl HostStop {
    /// bn-cke4: whether the blocked-answer count (`host-limit`) stopped the
    /// host. Only such a stop lets the one retry of a recorded clearance
    /// through (`JobRef::admit_cleared_retry`).
    #[must_use]
    pub const fn by_count(&self) -> bool {
        self.by_count
    }

    /// The line for the job's result.
    #[must_use]
    pub fn describe(&self) -> String {
        format!(
            "stopped work on {} after {} blocked responses in a row; the last was {}",
            self.host,
            self.consecutive,
            self.blocked.describe()
        )
    }
}

/// One job's count of blocked responses per host (plan 9.4, M4).
///
/// After `[challenge] host-limit` blocked responses in a row from one host the job
/// stops work on that host and keeps the others. A response that is not
/// blocked starts the count again. Only hosts with a count or a stop are
/// kept, at most [`MAX_TRACKED_HOSTS`], keyed by the host in lower case.
#[derive(Debug, Clone)]
pub struct HostBlocks {
    limit: u32,
    table: Streaks<u32, HostStop>,
    /// Blocked responses, and admissions skipped, for hosts the table could
    /// not record.
    untracked: u64,
}

impl HostBlocks {
    /// A count that stops a host after `limit` (at least 1) blocked responses
    /// in a row.
    #[must_use]
    pub fn new(limit: u32) -> Self {
        Self::with_cap(limit, MAX_TRACKED_HOSTS)
    }

    /// As [`Self::new`], holding at most `cap` hosts: tests reach the cap
    /// with a small one.
    #[must_use]
    pub(crate) fn with_cap(limit: u32, cap: usize) -> Self {
        Self {
            limit: limit.max(1),
            table: Streaks::new(cap),
            untracked: 0,
        }
    }

    /// Whether admission must skip `host`: the table holds no count or stop
    /// for it and cannot record one (bn-3rvui).
    #[must_use]
    pub fn untrackable(&self, host: &str) -> bool {
        self.table.untrackable(&host.to_ascii_lowercase())
    }

    /// A host was skipped because the table cannot record it
    /// ([`Self::untrackable`]).
    pub const fn note_untracked(&mut self) {
        self.untracked = self.untracked.saturating_add(1);
    }

    /// Hosts held, counts and stops: at most [`MAX_TRACKED_HOSTS`].
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.table.len()
    }

    /// True when the job stopped work on `host`: send it nothing more.
    #[must_use]
    pub fn is_stopped(&self, host: &str) -> bool {
        self.stop_of(host).is_some()
    }

    /// The stop of `host`, when the job stopped work on it.
    #[must_use]
    pub fn stop_of(&self, host: &str) -> Option<&HostStop> {
        self.table.stop(&host.to_ascii_lowercase())
    }

    /// Records one response (or connect) to `host`: `blocked` is its
    /// verdict, `None` for an answer.
    pub fn record(&mut self, host: &str, blocked: Option<&Blocked>) -> HostVerdict {
        let key = host.to_ascii_lowercase();
        if self.table.stop(&key).is_some() {
            return HostVerdict::AlreadyStopped;
        }
        let Some(blocked) = blocked else {
            self.table.end_run(&key);
            return HostVerdict::Answered;
        };
        let Some(count) = self.table.touch(&key, || 0) else {
            // The table cannot record it: not counted. Fail closed:
            // admission skips the host from now on, and the result says so.
            self.untracked = self.untracked.saturating_add(1);
            return HostVerdict::Untracked;
        };
        *count = count.saturating_add(1);
        let consecutive = *count;
        if consecutive < self.limit {
            return HostVerdict::Blocked { consecutive };
        }
        let stop = HostStop {
            host: key.clone(),
            consecutive,
            blocked: blocked.clone(),
            by_count: true,
        };
        // The stop takes its count's place, so it always fits.
        let stopped = self.table.add_stop(&key, stop.clone());
        debug_assert!(stopped, "a count becomes its stop");
        HostVerdict::Stopped(stop)
    }

    /// Stop one host immediately after the single clearance retry was also
    /// challenged. This is intentionally separate from the configurable
    /// three-strikes counter: a solve is allowed exactly one retry. A host
    /// the count already stopped keeps its stop, now terminal (bn-cke4): no
    /// cleared retry passes it afterwards.
    pub fn stop_after_clearance_retry(&mut self, host: &str, blocked: &Blocked) -> HostVerdict {
        let key = host.to_ascii_lowercase();
        if let Some(stop) = self.table.stop_mut(&key) {
            stop.by_count = false;
            return HostVerdict::AlreadyStopped;
        }
        let stop = HostStop {
            host: key.clone(),
            consecutive: self.table.run(&key).map_or(0, |n| *n).saturating_add(1),
            blocked: blocked.clone(),
            by_count: false,
        };
        // bn-3rvui: the same rule as a count. A host with a count stops in
        // its place; a host the full table does not hold is not recorded,
        // and admission skips it from now on.
        if !self.table.add_stop(&key, stop.clone()) {
            self.untracked = self.untracked.saturating_add(1);
            return HostVerdict::Untracked;
        }
        HostVerdict::Stopped(stop)
    }

    /// The hosts stopped so far, in order.
    #[must_use]
    pub fn stopped(&self) -> &[HostStop] {
        self.table.stops()
    }

    /// Blocked responses, and admissions skipped, for hosts the table could
    /// not record.
    #[must_use]
    pub const fn untracked(&self) -> u64 {
        self.untracked
    }
}

#[cfg(test)]
mod tests;
