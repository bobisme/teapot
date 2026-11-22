//! Challenge tagging.
//!
//! Plan 9.4, 9.5: the `StageSlot::Classify` response
//! stage, first on the response side so rules, Lua hooks and session
//! learning see the tag. It classifies every flow, relayed or originated,
//! with `teapot_core::challenge` and tags `challenge` and
//! `challenge:<vendor>`; a replay result gets a `Blocked` verdict for a
//! challenge and for `egress-blocked`; jobs count blocked per host and stop
//! work on a host after `[challenge] host-limit` consecutive blocked
//! responses. Switching to `impersonate` and clearance capture are M6.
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
//! # For the bones that build on this
//!
//! - A sender reads the verdict of a send from `Hop::blocked` (a challenge)
//!   or, when nothing was written, `SendError::blocked` (`egress-blocked`).
//!   `SessionSend` (bn-wef0) hands the same `Hop` on.
//! - A job keeps one [`HostBlocks`] and records every verdict with
//!   [`HostBlocks::record`]; [`HostVerdict::Stopped`] says the job stops
//!   work on that host, with the reason for its result.
//! - bn-1jao compiles the config and Lua signatures with
//!   `Matcher::bundled_with` and swaps them in with
//!   [`Challenges::replace`]; every stage and sender sees the new matcher on
//!   its next response.
//!
//! Owner: bn-175c. `signatures.rs` (signatures from config and Lua merged
//! into the matcher) is bn-1jao's. M4, notes/m4-layout.md.

pub mod signatures;

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use serde::Serialize;
use teapot_core::challenge::{CHALLENGE_TAG, Challenge, MAX_BODY_PREFIX, Matcher, vendor_tag};
use teapot_core::decode::{Limits as DecodeLimits, decode_body};
use teapot_core::flow::{Headers, Response};
use teapot_store::config::challenge::{BadChallengeConfig, ChallengeConfig};

use crate::pipeline::stage::{PrefixWant, ResponseEdit, Stage, StageOutcome};
use crate::upstream::egress::EGRESS_BLOCKED;

/// Extra content-coded bytes held beyond the decoded bytes the signatures
/// read: room for a gzip header and deflate block framing, so the first
/// 16 KiB of a compressed body decode from what is held.
pub const CODED_SLACK: usize = 1024;

/// Most hosts one [`HostBlocks`] tracks at a time; a job that meets more
/// blocked hosts than this stops counting new ones (its result says so).
pub const MAX_TRACKED_HOSTS: usize = 4096;

/// Most hosts the first-challenge advice remembers.
const MAX_ADVISED_HOSTS: usize = 4096;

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

/// The advice on the first challenge from a host (bn-175c): what it is and
/// what teapot does about it in this version.
#[must_use]
pub fn first_challenge_advice(host: &str, vendor: &str) -> String {
    format!(
        "{host} is behind {vendor} bot protection and answered with a challenge, not the page; \
         the flow is tagged `challenge` and jobs count it as blocked. Presenting a browser \
         fingerprint (impersonate) and capturing a clearance arrive in a later version"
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
}

impl HostStop {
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
/// kept, at most [`MAX_TRACKED_HOSTS`].
#[derive(Debug, Clone)]
pub struct HostBlocks {
    limit: u32,
    counts: HashMap<String, u32>,
    stopped: Vec<HostStop>,
    /// Blocked hosts not counted because the table was full.
    untracked: u64,
}

impl HostBlocks {
    /// A count that stops a host after `limit` (at least 1) blocked responses
    /// in a row.
    #[must_use]
    pub fn new(limit: u32) -> Self {
        Self {
            limit: limit.max(1),
            counts: HashMap::new(),
            stopped: Vec::new(),
            untracked: 0,
        }
    }

    /// True when the job stopped work on `host`: send it nothing more.
    #[must_use]
    pub fn is_stopped(&self, host: &str) -> bool {
        self.stopped
            .iter()
            .any(|s| s.host.eq_ignore_ascii_case(host))
    }

    /// Records one response (or connect) to `host`: `blocked` is its
    /// verdict, `None` for an answer.
    pub fn record(&mut self, host: &str, blocked: Option<&Blocked>) -> HostVerdict {
        if self.is_stopped(host) {
            return HostVerdict::AlreadyStopped;
        }
        let key = host.to_ascii_lowercase();
        let Some(blocked) = blocked else {
            self.counts.remove(&key);
            return HostVerdict::Answered;
        };
        if !self.counts.contains_key(&key)
            && self.counts.len() + self.stopped.len() >= MAX_TRACKED_HOSTS
        {
            self.untracked = self.untracked.saturating_add(1);
            return HostVerdict::Blocked { consecutive: 1 };
        }
        let count = self.counts.entry(key.clone()).or_insert(0);
        *count = count.saturating_add(1);
        let consecutive = *count;
        if consecutive < self.limit {
            return HostVerdict::Blocked { consecutive };
        }
        self.counts.remove(&key);
        let stop = HostStop {
            host: key,
            consecutive,
            blocked: blocked.clone(),
        };
        self.stopped.push(stop.clone());
        HostVerdict::Stopped(stop)
    }

    /// The hosts stopped so far, in order.
    #[must_use]
    pub fn stopped(&self) -> &[HostStop] {
        &self.stopped
    }

    /// Blocked responses from hosts not counted because the table was full.
    #[must_use]
    pub const fn untracked(&self) -> u64 {
        self.untracked
    }
}

#[cfg(test)]
mod tests;
