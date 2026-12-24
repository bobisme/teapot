//! Macro recording.
//!
//! `macros record` marks the engine as recording (status and the TUI show
//! it); `macros stop` takes the main-listener flows since the mark, drops
//! noise classes (bn-272e) and non-document assets, correlates
//! (`teapot_core::correlate`) and writes the file (`teapot_store::macros`).
//! `macros create --from` builds the same way from flows it is given. This
//! file holds the parts with no I/O: the mark ([`Recorder`]), which flows
//! become steps ([`drop_reason`], [`asset_reason`]) and the macro built from
//! them ([`build`]). The handlers (`crate::commands::macros_record`) read the
//! store, store secrets and write the file.
//!
//! # The mark
//!
//! One recording at a time, in memory: its name, the last flow ID in the
//! store at the mark, when it started (engine clock), and the options given
//! to `record`. It is lost when the engine stops; `stop` after a restart says
//! there is no recording. Only flows of origin `proxy` with no job are taken
//! (the person's browser through a proxy listener: never a replay, script,
//! crawl or job flow), at most `MAX_RECORD_FLOWS` of them, and only those
//! that started within `RECORD_TIME_LIMIT_SECS` of the mark.
//!
//! # Steps
//!
//! A flow is left out, and counted by reason, when it is noise by the class
//! stored at capture (`static`, `telemetry`, `browser`), a non-document asset
//! (its `Sec-Fetch-Dest` is a font, image, style, script, media, worker or
//! similar; or, for a `GET`/`HEAD`, its path's extension or its response's
//! type says so), refused by the gate, still in flight, a tunnel, a
//! WebSocket, malformed, or without a response. What is left, in flow ID
//! order, are the steps.
//!
//! # Credentials
//!
//! Nothing credential-like reaches the file ([`build`]):
//!
//! 1. Every value correlation explains becomes a variable: the extract rule
//!    on the earlier step, the substitution on the later one, and the
//!    reference written in place of the value in the request itself. That
//!    includes a value in any request header correlation reads
//!    (`teapot_core::correlate::headers`: `X-Checkout-Token` as well as
//!    `X-CSRF-Token`): the reference goes into that header, and such a value
//!    is never made a session secret, whatever the header's name (bn-25pv).
//! 2. With a session, every cookie is written `<name>={{session.cookie.<name>}}`
//!    (plan 9.8): a cookie an earlier step sets by `Set-Cookie` (its rule and
//!    substitution are dropped: the runner's jar learns it), one the jar
//!    already sends to the step's URL (its value there is used, not the
//!    recorded one), and any other, which is put into the jar as a host-only
//!    cookie of the step's origin with path `/` (said in `cookies`). A value
//!    equal to a cookie or an extra header of the session, outside a `Cookie`
//!    header, becomes `{{session.cookie.<name>}}` or
//!    `{{session.header.<name>}}`.
//! 3. Every other possible credential (each value correlation reports as
//!    unexplained, a cookie the jar does not take, each parameter or header whose name the
//!    export redaction calls sensitive, each header value it would mask) is
//!    stored as a session secret named from its parameter (`password`,
//!    `authorization`; `-2`, `-3` for a second value under one name; an
//!    existing secret of the same name and value is reused) and written as
//!    `{{secret:<session>.<name>}}`, with a substitution where the location
//!    has one so the value is encoded right at run time.
//! 4. Without a session, step 3 refuses the macro and names each location;
//!    with `--keep-literals` a value is written as it is when correlation
//!    gives it no credential name, it is not random enough to be a token
//!    (the `text` tier of `teapot_core::correlate::value`), and the redaction
//!    does not call its name sensitive. A cookie is never such a value.
//! 5. The result is checked as `MacroDir::write` will check it
//!    (`sanitize`, then `find_literal`) before any secret is stored.
//!
//! Request headers that frame the message or belong to the proxy hop
//! (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`,
//! `Keep-Alive`, `Proxy-*`, `TE`, `Trailer`, `Upgrade`, `Expect`) are not
//! copied: the sender writes its own. `Cookie` is written again from the
//! decisions above.
//!
//! Owner: bn-1752 (M4, notes/m4-layout.md).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Mutex, PoisonError};

use base64::Engine as _;
use serde::Serialize;
use teapot_api::commands::macros_record::{DROPPED_LISTED, Dropped, ValueNote};
use teapot_core::codec::head::TargetForm;
use teapot_core::cookie::{CookieRequest, Ignored, Jar};
use teapot_core::correlate::value::{Strength, strength};
use teapot_core::correlate::{self, Encoding, Exchange, Why};
use teapot_core::edit::json_path;
use teapot_core::flow::{Destination, FlowHttpVersion, Request, Response, Scheme};
use teapot_core::macros::{
    Body, Extract, HeaderLine, MAX_BODY_BYTES, MAX_STEPS, MAX_SUBSTITUTES, Macro, Piece, Problem,
    Reference, Site, Step, StepRequest, Sub, SubAt, Template,
};
use teapot_core::noise::NoiseClass;
use teapot_core::session::Secret;
use teapot_core::shape::{self, Input, Location, Param, Part};
use teapot_store::export::redact::Redactor;
use teapot_store::macros::{SecretValue, find_literal, sanitize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

// ---- The mark ------------------------------------------------------------------

/// A recording in progress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recording {
    /// The macro it will write.
    pub name: String,
    /// The session given to `record`.
    pub session: Option<String>,
    /// `--keep-literals` given to `record`.
    pub keep_literals: bool,
    /// The last flow ID in the store at the mark.
    pub after_flow: u64,
    /// When it started (engine clock).
    pub started_at: OffsetDateTime,
}

/// What `proxy status` shows of a recording (`health.macro_recording`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecordingStatus {
    /// The macro it will write.
    pub name: String,
    /// When it started, as RFC 3339.
    pub started_at: String,
    /// The last flow ID before the mark.
    pub after_flow: u64,
    /// The session given to `record`.
    pub session: Option<String>,
}

/// The engine's one recording slot.
#[derive(Debug, Default)]
pub struct Recorder {
    current: Mutex<Option<Recording>>,
}

impl Recorder {
    /// Starts `recording`, or returns the one already running.
    ///
    /// # Errors
    ///
    /// The recording that runs.
    pub fn start(&self, recording: Recording) -> Result<(), Recording> {
        let mut slot = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(running) = slot.as_ref() {
            return Err(running.clone());
        }
        *slot = Some(recording);
        drop(slot);
        Ok(())
    }

    /// The recording that runs, if any.
    #[must_use]
    pub fn current(&self) -> Option<Recording> {
        self.current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Ends the recording `recording` (the one a `stop` read); true when it
    /// was still the one running.
    pub fn end(&self, recording: &Recording) -> bool {
        let mut slot = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        let same = slot.as_ref() == Some(recording);
        if same {
            *slot = None;
        }
        drop(slot);
        same
    }

    /// The `proxy status` view, `None` when nothing records.
    #[must_use]
    pub fn status(&self) -> Option<RecordingStatus> {
        self.current().map(|r| RecordingStatus {
            started_at: r.started_at.format(&Rfc3339).unwrap_or_default(),
            name: r.name,
            after_flow: r.after_flow,
            session: r.session,
        })
    }
}

/// Why a recording was cut short.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CutReason {
    /// More than `MAX_RECORD_FLOWS` flows of the browser came after the mark.
    MaxFlows,
    /// A flow of the browser started `RECORD_TIME_LIMIT_SECS` or more after
    /// the mark.
    TimeLimit,
}

impl CutReason {
    /// The word the result gives (`cut`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MaxFlows => "max-flows",
            Self::TimeLimit => "time-limit",
        }
    }
}

/// A recording's cut: why, and how many flows of the browser it left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cut {
    /// Why.
    pub reason: CutReason,
    /// The flow at the bound and every one after it.
    pub left_out: u64,
}

/// The flows of the browser a recording takes.
///
/// `rows` are the first flows of the browser after the mark, in flow ID
/// order, with when each started (at least `MAX_RECORD_FLOWS + 1` of them
/// when there are that many); `total` is how many there are in all. The
/// recording ends at the first flow that is the `MAX_RECORD_FLOWS + 1`th or
/// that started `RECORD_TIME_LIMIT_SECS` or more after the mark: that flow and
/// every later one are left out, and counted.
#[must_use]
pub fn cut<T>(
    rows: Vec<(T, OffsetDateTime)>,
    total: u64,
    recording: &Recording,
) -> (Vec<T>, Option<Cut>) {
    let until = recording.started_at
        + time::Duration::seconds(i64::from(
            teapot_api::commands::macros_record::RECORD_TIME_LIMIT_SECS,
        ));
    let max = teapot_api::commands::macros_record::MAX_RECORD_FLOWS;
    let mut kept = Vec::new();
    let mut reason = None;
    for (row, started_at) in rows {
        if kept.len() >= max {
            reason = Some(CutReason::MaxFlows);
            break;
        }
        if started_at >= until {
            reason = Some(CutReason::TimeLimit);
            break;
        }
        kept.push(row);
    }
    let taken = u64::try_from(kept.len()).unwrap_or(u64::MAX);
    let cut = reason.map(|reason| Cut {
        reason,
        left_out: total.saturating_sub(taken),
    });
    (kept, cut)
}

// ---- Which flows become steps ------------------------------------------------------

/// Why a flow is not a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DropReason {
    /// Noise class `static`.
    Static,
    /// Noise class `telemetry`.
    Telemetry,
    /// Noise class `browser`.
    Browser,
    /// A font, image, style, script or media request.
    Asset,
    /// Refused by the gate.
    Refused,
    /// No response.
    NoResponse,
    /// Still being relayed.
    InFlight,
    /// A WebSocket flow.
    WebSocket,
    /// A tunnel relayed without interception.
    Tunnel,
    /// A message without one framing.
    Malformed,
    /// Not the browser's own traffic: a replay, a script, a crawl, a job.
    NotBrowser,
}

impl DropReason {
    /// The word in `dropped[].reason`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Telemetry => "telemetry",
            Self::Browser => "browser",
            Self::Asset => "asset",
            Self::Refused => "refused",
            Self::NoResponse => "no-response",
            Self::InFlight => "in-flight",
            Self::WebSocket => "websocket",
            Self::Tunnel => "tunnel",
            Self::Malformed => "malformed",
            Self::NotBrowser => "not-browser",
        }
    }
}

/// The columns of a flow the first decision reads (no messages).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// The flow.
    pub id: u64,
    /// `flows.origin`.
    pub origin: String,
    /// `flows.job` is set.
    pub job: bool,
    /// `flows.state`.
    pub state: String,
    /// `flows.error`.
    pub error: Option<String>,
    /// `flows.noise`.
    pub noise: NoiseClass,
    /// `flows.websocket`.
    pub websocket: bool,
}

/// Why `c` is not a step, from its columns alone.
///
/// `None` when its messages must be read to say ([`asset_reason`]).
/// `recording` is true for `macros stop` (only the browser's own flows),
/// false for `create --from` (the person named the flows).
#[must_use]
pub fn drop_reason(c: &Candidate, recording: bool) -> Option<DropReason> {
    if recording && (c.origin != "proxy" || c.job) {
        return Some(DropReason::NotBrowser);
    }
    match c.state.as_str() {
        "live" | "intercepted" => return Some(DropReason::InFlight),
        "passthrough" => return Some(DropReason::Tunnel),
        "malformed" => return Some(DropReason::Malformed),
        _ => {}
    }
    if c.websocket {
        return Some(DropReason::WebSocket);
    }
    if c.error.as_deref().is_some_and(|e| e.starts_with("refused")) {
        return Some(DropReason::Refused);
    }
    match c.noise {
        NoiseClass::Static => Some(DropReason::Static),
        NoiseClass::Telemetry => Some(DropReason::Telemetry),
        NoiseClass::Browser => Some(DropReason::Browser),
        NoiseClass::None => None,
    }
}

/// `Sec-Fetch-Dest` values of requests that are not documents or API calls.
const ASSET_DESTS: &[&str] = &[
    "audio",
    "audioworklet",
    "font",
    "image",
    "manifest",
    "object",
    "embed",
    "paintworklet",
    "script",
    "serviceworker",
    "sharedworker",
    "style",
    "track",
    "video",
    "worker",
    "xslt",
];

/// Path extensions of assets (for a `GET` or `HEAD`).
const ASSET_EXTENSIONS: &[&str] = &[
    "js", "mjs", "css", "map", "wasm", "png", "jpg", "jpeg", "gif", "svg", "webp", "avif", "ico",
    "bmp", "woff", "woff2", "ttf", "otf", "eot", "mp4", "webm", "mp3", "ogg", "wav", "m4a",
];

/// Response media types (prefixes) of assets (for a `GET` or `HEAD`).
const ASSET_TYPES: &[&str] = &[
    "image/",
    "font/",
    "audio/",
    "video/",
    "text/css",
    "text/javascript",
    "application/javascript",
    "application/x-javascript",
    "application/font-",
    "application/x-font-",
    "application/vnd.ms-fontobject",
    "application/wasm",
];

/// Why a loaded flow is not a step: an asset by its fetch destination,
/// extension or response type; telemetry by its fetch destination
/// (`report`) or a ping body; no response.
#[must_use]
pub fn asset_reason(req: &Request, response: Option<&Response>) -> Option<DropReason> {
    let dest = req
        .headers
        .get(b"sec-fetch-dest")
        .map(|d| String::from_utf8_lossy(d).trim().to_ascii_lowercase());
    if let Some(dest) = dest.as_deref() {
        if ASSET_DESTS.contains(&dest) {
            return Some(DropReason::Asset);
        }
        if dest == "report" {
            return Some(DropReason::Telemetry);
        }
    }
    let content_type = |headers: &teapot_core::flow::Headers| {
        headers
            .get(b"content-type")
            .map(|v| String::from_utf8_lossy(v).trim().to_ascii_lowercase())
    };
    if content_type(&req.headers)
        .is_some_and(|t| t.starts_with("text/ping") || t.starts_with("application/csp-report"))
    {
        return Some(DropReason::Telemetry);
    }
    let line = req.line.as_ref()?;
    let safe = matches!(line.method.as_bytes(), b"GET" | b"HEAD");
    if safe && dest.as_deref() != Some("document") && dest.as_deref() != Some("iframe") {
        let target = String::from_utf8_lossy(line.target.as_bytes());
        let path = TargetForm::path_and_query(line.method.as_bytes(), &target)
            .0
            .unwrap_or("");
        let file = path.rsplit('/').next().unwrap_or("");
        if let Some((_, ext)) = file.rsplit_once('.')
            && ASSET_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
        {
            return Some(DropReason::Asset);
        }
        if let Some(response) = response
            && content_type(&response.headers).is_some_and(|t| {
                let t = t.split(';').next().unwrap_or("").trim();
                ASSET_TYPES.iter().any(|a| t.starts_with(a))
            })
        {
            return Some(DropReason::Asset);
        }
    }
    if response.is_none() {
        return Some(DropReason::NoResponse);
    }
    None
}

/// The flows left out, by reason, in reason order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tally {
    by_reason: BTreeMap<DropReason, (u32, Vec<u64>)>,
}

impl Tally {
    /// Counts flow `id` as left out for `reason`.
    pub fn add(&mut self, reason: DropReason, id: u64) {
        let entry = self.by_reason.entry(reason).or_default();
        entry.0 = entry.0.saturating_add(1);
        if entry.1.len() < DROPPED_LISTED {
            entry.1.push(id);
        }
    }

    /// Counts `count` flows as left out for `reason`, the first of them
    /// being `first`.
    pub fn add_counted(&mut self, reason: DropReason, count: u32, first: &[u64]) {
        if count == 0 {
            return;
        }
        let entry = self.by_reason.entry(reason).or_default();
        entry.0 = entry.0.saturating_add(count);
        for id in first {
            if entry.1.len() < DROPPED_LISTED {
                entry.1.push(*id);
            }
        }
    }

    /// The `dropped` list of the result.
    #[must_use]
    pub fn dropped(&self) -> Vec<Dropped> {
        self.by_reason
            .iter()
            .map(|(reason, (count, flows))| Dropped {
                reason: reason.as_str().to_owned(),
                count: *count,
                flows: flows.clone(),
            })
            .collect()
    }
}

// ---- Building the macro --------------------------------------------------------------

/// One flow that becomes a step, read from the store: bodies content-decoded,
/// the request's at most `MAX_BODY_BYTES + 1` bytes, the response's at most
/// `correlate::MAX_BODY`.
#[derive(Debug, Clone)]
pub struct StepFlow {
    /// The flow.
    pub id: u64,
    /// Where it went.
    pub destination: Destination,
    /// The protocol used on the recorded request leg.
    pub http_version: Option<FlowHttpVersion>,
    /// The request as the browser sent it.
    pub request: Request,
    /// Its body.
    pub request_body: Vec<u8>,
    /// The request body was captured whole.
    pub request_body_whole: bool,
    /// The request body was content-decoded: the step drops its
    /// `Content-Encoding` header and sends it as it is.
    pub request_body_decoded: bool,
    /// The captured upstream response. It can be parsed/rebuilt rather than
    /// physical origin evidence; macro construction uses its HTTP semantics.
    pub response: Response,
    /// Its body (a prefix of it when long).
    pub response_body: Vec<u8>,
}

/// The session a build writes references to.
#[derive(Debug, Clone)]
pub struct SessionView {
    /// The session's name.
    pub name: String,
    /// Its cookie jar.
    pub jar: Jar,
    /// Its extra headers: name and value.
    pub headers: Vec<(String, Secret)>,
    /// Its secrets now: name and value.
    pub secrets: Vec<(String, Secret)>,
    /// The engine's time, for the jar's expiry.
    pub now: OffsetDateTime,
}

/// How to build.
#[derive(Debug, Clone, Copy)]
pub struct BuildOptions<'a> {
    /// The session, if one was named.
    pub session: Option<&'a SessionView>,
    /// `--keep-literals`.
    pub keep_literals: bool,
    /// The sensitive-name and secret-format rules.
    pub rules: &'a Redactor,
}

/// A secret the build needs stored.
#[derive(Clone)]
pub struct NewSecret {
    /// Its name in the session.
    pub name: String,
    /// The value.
    pub value: Secret,
}

impl fmt::Debug for NewSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewSecret")
            .field("name", &self.name)
            .field("bytes", &self.value.len())
            .finish_non_exhaustive()
    }
}

/// A cookie the build puts into the session's jar: a host-only cookie of
/// the step's origin, path `/`.
#[derive(Clone)]
pub struct NewCookie {
    /// Its name.
    pub name: String,
    /// The value.
    pub value: Secret,
    /// The scheme of the step it was sent with.
    pub scheme: Scheme,
    /// The authority (`host[:port]`) of that step.
    pub authority: String,
}

impl NewCookie {
    /// Puts the cookie into `jar` as the build did.
    ///
    /// # Errors
    ///
    /// The jar's reason when it does not store it.
    pub fn store_in(&self, jar: &mut Jar, now: OffsetDateTime) -> Result<(), &'static str> {
        let request = CookieRequest::new(self.scheme.as_str(), self.authority.as_bytes(), b"/")
            .map_err(Ignored::as_str)?;
        let line = format!("{}={}; Path=/", self.name, self.value.expose_secret());
        jar.set_cookie(line.as_bytes(), &request, now)
            .map(|_| ())
            .map_err(Ignored::as_str)
    }
}

impl fmt::Debug for NewCookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewCookie")
            .field("name", &self.name)
            .field("bytes", &self.value.len())
            .field("authority", &self.authority)
            .finish_non_exhaustive()
    }
}

/// What [`build`] made.
#[derive(Debug, Clone)]
pub struct Built {
    /// The macro.
    pub mac: Macro,
    /// The flow of each step.
    pub flows: Vec<u64>,
    /// Secrets to store before the file is written (new names, or new
    /// values the session does not hold yet).
    pub new_secrets: Vec<NewSecret>,
    /// Cookies to put into the session's jar before the file is written.
    pub new_cookies: Vec<NewCookie>,
    /// Every secret the macro refers to, for `MacroDir::write`.
    pub secret_values: Vec<SecretValue>,
    /// `<session>.<name>` of each secret referred to, each once.
    pub secret_names: Vec<String>,
    /// Each value that no rule reproduces, and what became of it.
    pub notes: Vec<ValueNote>,
    /// How each explained value is reproduced.
    pub rules: Vec<String>,
    /// Values that need a `compute` step.
    pub compute_needed: Vec<String>,
    /// The origins (`scheme`, host, port) of steps that send a session
    /// secret or header: the session must be allowed to send there.
    pub origins: Vec<(Scheme, String, u16)>,
}

/// Why no macro was built. Never holds a value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BuildError {
    /// No flow is left to be a step.
    #[error("no flow is left to be a step: every one was left out (see `dropped`)")]
    NoSteps,
    /// More steps than a macro holds.
    #[error("{0} flows would be steps; a macro holds at most {MAX_STEPS}")]
    TooManySteps(usize),
    /// A request body over the model's bound.
    #[error(
        "step {step} (flow {flow}) has a request body of {bytes} bytes or more; a macro step holds at most {MAX_BODY_BYTES}"
    )]
    BodyTooLarge {
        /// The step, from 1.
        step: usize,
        /// The flow.
        flow: u64,
        /// The bytes read (at least).
        bytes: usize,
    },
    /// A request body that was not captured whole.
    #[error(
        "step {step} (flow {flow}); the request body was not captured whole, so it cannot be sent again"
    )]
    BodyCut {
        /// The step, from 1.
        step: usize,
        /// The flow.
        flow: u64,
    },
    /// A JSON request body with an object that names one key twice
    /// (bn-3pn5): only the last value is read, so an earlier one would
    /// reach the file unchecked.
    #[error(
        "step {step} (flow {flow}); the JSON request body names one key twice in one object; servers differ on which value they read and teapot reads only the last, so the other could not be checked; record the request with each key once"
    )]
    DuplicateJsonKey {
        /// The step, from 1.
        step: usize,
        /// The flow.
        flow: u64,
    },
    /// A part of the request that is not text where the file needs text.
    #[error("step {step} (flow {flow}); the {part} is not UTF-8 text, which a macro file needs")]
    NotText {
        /// The step, from 1.
        step: usize,
        /// The flow.
        flow: u64,
        /// `request line`, `header <name>`.
        part: String,
    },
    /// A binary body that holds a value that must be a reference.
    #[error(
        "step {step} (flow {flow}); the request body is binary and holds a value that must be a reference; a binary body cannot hold one"
    )]
    BinaryWithReference {
        /// The step, from 1.
        step: usize,
        /// The flow.
        flow: u64,
    },
    /// Values that may be credentials, with no session to keep them.
    #[error(
        "{} value(s) may be credentials, and a macro file never holds one: {}",
        .0.len(),
        .0.join("; ")
    )]
    NeedsSession(Vec<String>),
    /// Values that must be references whose place in the request was not
    /// found, so the value would stay in the file.
    #[error(
        "{} value(s) could not be replaced by a reference where the request holds them, so the macro is not written: {}",
        .0.len(),
        .0.join("; ")
    )]
    Unplaced(Vec<String>),
    /// More substitutions than a step holds.
    #[error("step {step} (flow {flow}) needs more than {MAX_SUBSTITUTES} substitutions")]
    TooManySubstitutes {
        /// The step, from 1.
        step: usize,
        /// The flow.
        flow: u64,
    },
    /// The session holds too many secrets of one name.
    #[error("the session has no free secret name for {0}")]
    NoSecretName(String),
    /// A literal credential is left where no reference was put (a secret
    /// format in free text, a path parameter).
    #[error("{0} holds a credential value that no reference replaces (the value is not shown)")]
    Literal(Site),
    /// A rule of the model is broken.
    #[error("the macro breaks a rule of the model: {0}")]
    Invalid(Problem),
}

/// Request headers not copied into a step.
const NOT_COPIED: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "upgrade",
    "expect",
    "cookie",
];

/// Longest name a note or message quotes.
const NAME_CLIP: usize = 128;

fn clip(text: &str) -> String {
    // bn-13yf: recorded before it is cut, so a cut never hides a credential
    // from the rules (user information past the cut, half an AWS key).
    let recorded = teapot_api::registry::message_for_record(text);
    let text = recorded.as_str();
    let mut out: String = text.chars().take(NAME_CLIP).collect();
    if text.chars().count() > NAME_CLIP {
        out.push_str("...");
    }
    out
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn bytes(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// The step changes state: its method is not `GET`, `HEAD` or `OPTIONS`.
#[must_use]
pub fn changes_state(method: &str) -> bool {
    !matches!(
        method.to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "OPTIONS"
    )
}

/// `scheme://host[:port]`, the port left out when it is the scheme's.
#[must_use]
pub fn origin_text(destination: &Destination) -> String {
    let host = if destination.host.contains(':') {
        format!("[{}]", destination.host)
    } else {
        destination.host.clone()
    };
    let default = if destination.scheme == Scheme::Https {
        443
    } else {
        80
    };
    if destination.port == default {
        format!("{}://{host}", destination.scheme.as_str())
    } else {
        format!(
            "{}://{host}:{}",
            destination.scheme.as_str(),
            destination.port
        )
    }
}

/// Which part of a draft request a mark is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PartId {
    Path,
    Query,
    Body,
    Header(usize),
}

/// A value of the request to be written as a reference.
#[derive(Debug, Clone)]
struct Mark {
    part: PartId,
    start: usize,
    end: usize,
    reference: Reference,
}

/// What becomes of a request cookie.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Fate {
    Undecided,
    /// Written as a reference.
    Ref(Reference),
}

#[derive(Debug, Clone)]
struct CookieDraft {
    name: String,
    value: String,
    fate: Fate,
}

/// One step on its way to the file.
#[derive(Debug, Clone)]
struct Draft {
    flow: u64,
    http_version: Option<FlowHttpVersion>,
    method: String,
    scheme: Scheme,
    host: String,
    port: u16,
    origin: String,
    path: Vec<u8>,
    query: Option<Vec<u8>>,
    /// The headers copied, in order.
    headers: Vec<(String, Vec<u8>)>,
    /// How many copied headers come before the first `Cookie` header.
    cookie_at: Option<usize>,
    cookies: Vec<CookieDraft>,
    body: Vec<u8>,
    marks: Vec<Mark>,
    subs: Vec<Sub>,
}

/// A value's place in a request: what correlation and `core::shape` call it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    step: usize,
    location: &'static str,
    name: String,
    occurrence: usize,
}

impl Key {
    fn new(step: usize, location: Location, name: &str, occurrence: usize) -> Self {
        Self {
            step,
            location: location.as_str(),
            name: name.to_owned(),
            occurrence,
        }
    }
}

impl Draft {
    fn new(index: usize, flow: &StepFlow) -> Result<Self, BuildError> {
        let not_text = |part: &str| BuildError::NotText {
            step: index + 1,
            flow: flow.id,
            part: part.to_owned(),
        };
        let line = flow
            .request
            .line
            .as_ref()
            .ok_or_else(|| not_text("request line"))?;
        let method =
            String::from_utf8(line.method.as_bytes().to_vec()).map_err(|_| not_text("method"))?;
        let input = Input::from_request(&flow.destination, &flow.request, &flow.request_body)
            .ok_or_else(|| not_text("request line"))?;
        let mut headers = Vec::new();
        let mut cookie_at = None;
        let mut cookies = Vec::new();
        for header in &flow.request.headers {
            let name = std::str::from_utf8(header.name())
                .map_err(|_| not_text("header name"))?
                .to_owned();
            let lower = name.to_ascii_lowercase();
            if lower == "cookie" {
                cookie_at.get_or_insert(headers.len());
                let value =
                    std::str::from_utf8(header.value()).map_err(|_| not_text("header Cookie"))?;
                for pair in value.split(';') {
                    let pair = pair.trim();
                    let (n, v) = pair.split_once('=').unwrap_or((pair, ""));
                    let (n, v) = (n.trim(), v.trim());
                    if n.is_empty() {
                        continue;
                    }
                    cookies.push(CookieDraft {
                        name: n.to_owned(),
                        value: v.to_owned(),
                        fate: Fate::Undecided,
                    });
                }
                continue;
            }
            if NOT_COPIED.contains(&lower.as_str())
                || (flow.request_body_decoded && lower == "content-encoding")
            {
                continue;
            }
            headers.push((name, header.value().to_vec()));
        }
        Ok(Self {
            flow: flow.id,
            http_version: flow.http_version,
            method,
            scheme: flow.destination.scheme,
            host: flow.destination.host.clone(),
            port: flow.destination.port,
            origin: origin_text(&flow.destination),
            path: input.path.to_vec(),
            query: input.query.map(<[u8]>::to_vec),
            headers,
            cookie_at,
            cookies,
            body: flow.request_body.clone(),
            marks: Vec::new(),
            subs: Vec::new(),
        })
    }

    fn mark(&mut self, part: PartId, start: usize, end: usize, reference: Reference) -> bool {
        let len = match part {
            PartId::Path => self.path.len(),
            PartId::Query => self.query.as_ref().map_or(0, Vec::len),
            PartId::Body => self.body.len(),
            PartId::Header(h) => self.headers.get(h).map_or(0, |(_, v)| v.len()),
        };
        if start > end || end > len {
            return false;
        }
        let overlaps = self
            .marks
            .iter()
            .any(|m| m.part == part && m.start < end && start < m.end);
        if overlaps {
            return false;
        }
        self.marks.push(Mark {
            part,
            start,
            end,
            reference,
        });
        true
    }

    /// Writes `reference` where the value of `key` is in the request.
    /// `value` is the value when known (it locates a token in a header).
    fn place(
        &mut self,
        params: &[Param],
        key: &Key,
        value: Option<&str>,
        len: usize,
        reference: Reference,
    ) -> bool {
        match key.location {
            "cookie" => {
                let Some(c) = self
                    .cookies
                    .iter_mut()
                    .filter(|c| c.name == key.name)
                    .nth(key.occurrence)
                else {
                    return false;
                };
                c.fate = Fate::Ref(reference);
                true
            }
            "header" => {
                let Some((index, (_, raw))) = self
                    .headers
                    .iter()
                    .enumerate()
                    .filter(|(_, (n, _))| n.eq_ignore_ascii_case(&key.name))
                    .nth(key.occurrence)
                else {
                    return false;
                };
                let text = String::from_utf8_lossy(raw).into_owned();
                let (start, end) = token_range(&text, value, len);
                self.mark(PartId::Header(index), start, end, reference)
            }
            location => {
                let Some(p) = params.iter().find(|p| {
                    p.location.as_str() == location
                        && p.name == key.name
                        && p.occurrence == key.occurrence
                }) else {
                    return false;
                };
                if p.location == Location::Json {
                    let Some(path) = &p.json_path else {
                        return false;
                    };
                    let Ok(span) = json_path::locate(&self.body, path) else {
                        return false;
                    };
                    let (mut start, mut end) = (span.start, span.end);
                    if end >= start + 2 && self.body.get(start) == Some(&b'"') {
                        start += 1;
                        end -= 1;
                    }
                    return self.mark(PartId::Body, start, end, reference);
                }
                let Some(range) = p.value_range else {
                    return false;
                };
                let part = match range.part {
                    Part::Path => PartId::Path,
                    Part::Query => PartId::Query,
                    _ => PartId::Body,
                };
                self.mark(part, range.start, range.end, reference)
            }
        }
    }

    fn has_mark_in(&self, part: PartId) -> bool {
        self.marks.iter().any(|m| m.part == part)
    }

    /// The pieces of `bytes` (a part of this request) with its marks.
    fn pieces(&self, part: PartId, bytes: &[u8]) -> Option<Vec<Piece>> {
        let text = std::str::from_utf8(bytes).ok()?;
        let mut marks: Vec<&Mark> = self.marks.iter().filter(|m| m.part == part).collect();
        marks.sort_by_key(|m| m.start);
        let mut out = Vec::new();
        let mut at = 0;
        for m in marks {
            let (Some(literal), Some(_)) = (text.get(at..m.start), text.get(m.start..m.end)) else {
                continue;
            };
            out.push(Piece::Literal(literal.to_owned()));
            out.push(Piece::Ref(m.reference.clone()));
            at = m.end;
        }
        out.push(Piece::Literal(
            text.get(at..).unwrap_or_default().to_owned(),
        ));
        Some(out)
    }

    fn into_step(self, index: usize, extract: Vec<Extract>) -> Result<Step, BuildError> {
        let not_text = |part: String| BuildError::NotText {
            step: index + 1,
            flow: self.flow,
            part,
        };
        let mut url = vec![Piece::Literal(self.origin.clone())];
        url.extend(
            self.pieces(PartId::Path, &self.path)
                .ok_or_else(|| not_text("path".to_owned()))?,
        );
        if let Some(query) = &self.query {
            url.push(Piece::Literal("?".to_owned()));
            url.extend(
                self.pieces(PartId::Query, query)
                    .ok_or_else(|| not_text("query".to_owned()))?,
            );
        }
        let mut headers = Vec::with_capacity(self.headers.len() + 1);
        for (index, (name, value)) in self.headers.iter().enumerate() {
            let pieces = self
                .pieces(PartId::Header(index), value)
                .ok_or_else(|| not_text(format!("header {}", clip(name))))?;
            headers.push(HeaderLine(name.clone(), Template::from_pieces(pieces)));
        }
        let mut cookie = Vec::new();
        for c in &self.cookies {
            if let Fate::Ref(reference) = &c.fate {
                if !cookie.is_empty() {
                    cookie.push(Piece::Literal("; ".to_owned()));
                }
                cookie.push(Piece::Literal(format!("{}=", c.name)));
                cookie.push(Piece::Ref(reference.clone()));
            }
        }
        if !cookie.is_empty() {
            let at = self.cookie_at.unwrap_or(headers.len()).min(headers.len());
            headers.insert(
                at,
                HeaderLine("Cookie".to_owned(), Template::from_pieces(cookie)),
            );
        }
        let body = if self.body.is_empty() {
            None
        } else if let Some(pieces) = self.pieces(PartId::Body, &self.body) {
            Some(Body::Text(Template::from_pieces(pieces)))
        } else if self.has_mark_in(PartId::Body) {
            return Err(BuildError::BinaryWithReference {
                step: index + 1,
                flow: self.flow,
            });
        } else {
            Some(Body::Base64(
                base64::engine::general_purpose::STANDARD.encode(&self.body),
            ))
        };
        Ok(Step {
            state_changing: changes_state(&self.method),
            compute: None,
            request: StepRequest {
                http_version: self.http_version,
                method: self.method,
                url: Template::from_pieces(url),
                headers,
                body,
            },
            extract,
            substitute: self.subs,
        })
    }
}

/// Where the value of length `len` is in a header value: the token of a
/// `<scheme> <token>` value, the known `value`, or the whole value.
fn token_range(text: &str, value: Option<&str>, len: usize) -> (usize, usize) {
    if let Some(v) = value.filter(|v| !v.is_empty())
        && let Some(at) = text.find(v)
    {
        return (at, at + v.len());
    }
    let trimmed_end = text.trim_end().len();
    if let Some(space) = text[..trimmed_end].rfind(' ')
        && trimmed_end - (space + 1) == len
        && len > 0
    {
        return (space + 1, trimmed_end);
    }
    (0, text.len())
}

/// The secret name a parameter name gives: its last segment, with every
/// byte a secret name may not hold made `_`.
fn secret_base(name: &str) -> String {
    let last = name
        .rsplit(['.', '[', ']', '$', '@', '/'])
        .find(|s| !s.is_empty())
        .unwrap_or(name);
    let mapped: String = last
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = mapped.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
    let cut: String = trimmed.chars().take(48).collect();
    if cut.is_empty() {
        "value".to_owned()
    } else {
        cut
    }
}

/// The substitution that writes a secret back encoded, where the location
/// has one: `query:`, `form:`, `json:`. bn-3pn5: every occurrence of a
/// repeated query or form name gets its own (`form#2:name`,
/// [`SubAt::for_param`]); `form:name` would set the first and drop the
/// rest, and a later occurrence would be sent as written in place.
fn secret_sub(params: &[Param], key: &Key, reference: &Reference) -> Option<Sub> {
    if !matches!(key.location, "query" | "form" | "json") {
        return None;
    }
    let p = params.iter().find(|p| {
        p.location.as_str() == key.location && p.name == key.name && p.occurrence == key.occurrence
    })?;
    Some(Sub {
        at: SubAt::for_param(params, p)?,
        value: Template::from_pieces(vec![Piece::Ref(reference.clone())]),
    })
}

const fn why_word(why: Why) -> &'static str {
    match why {
        Why::NotFound => "not-found",
        Why::Encoded { .. } => "encoded",
        Why::NoRule { .. } => "no-rule",
        Why::NoSubstitution => "no-substitution",
        _ => "limit",
    }
}

const fn encoding_word(encoding: Encoding) -> &'static str {
    match encoding {
        Encoding::UrlEncoded => "url-encoded",
        Encoding::Base64 => "base64-encoded",
        Encoding::JsonEscaped => "JSON-escaped",
    }
}

/// The state of one build.
struct Builder<'a> {
    opts: BuildOptions<'a>,
    drafts: Vec<Draft>,
    params: Vec<Vec<Param>>,
    handled: BTreeSet<Key>,
    notes: Vec<ValueNote>,
    blockers: Vec<String>,
    /// Secret names given in this build, by value.
    by_value: BTreeMap<String, String>,
    /// Secret names given in this build.
    used: BTreeSet<String>,
    new_secrets: Vec<NewSecret>,
    secret_values: Vec<SecretValue>,
    secret_names: Vec<String>,
    /// The session's jar, with the cookies this build puts there.
    jar: Jar,
    new_cookies: Vec<NewCookie>,
    /// Values whose place in the request was not found.
    unplaced: Vec<String>,
}

impl Builder<'_> {
    fn where_text(&self, key: &Key, len: usize) -> String {
        let flow = self.drafts.get(key.step).map_or(0, |d| d.flow);
        format!(
            "step {} (flow {flow}) {} {} ({len} bytes)",
            key.step + 1,
            key.location,
            clip(&key.name)
        )
    }

    fn note(
        &mut self,
        key: &Key,
        len: usize,
        why: &str,
        kept: &str,
        reference: Option<&Reference>,
    ) {
        let flow = self.drafts.get(key.step).map_or(0, |d| d.flow);
        self.notes.push(ValueNote {
            step: count(key.step + 1),
            flow,
            location: key.location.to_owned(),
            name: clip(&key.name),
            bytes: bytes(len),
            why: why.to_owned(),
            kept: kept.to_owned(),
            reference: reference.map(ToString::to_string),
        });
    }

    /// The secret name for `value` of parameter `name`, and whether it must
    /// be stored.
    fn secret_for(&mut self, name: &str, value: &str) -> Result<(String, bool), BuildError> {
        if let Some(n) = self.by_value.get(value) {
            return Ok((n.clone(), false));
        }
        let session = self.opts.session.map_or(&[][..], |s| s.secrets.as_slice());
        let base = secret_base(name);
        for k in 1..=teapot_core::session::MAX_SECRETS + 1 {
            let candidate = if k == 1 {
                base.clone()
            } else {
                format!("{base}-{k}")
            };
            if self.used.contains(&candidate) {
                continue;
            }
            let held = session.iter().find(|(n, _)| *n == candidate);
            let store = match held {
                Some((_, v)) if v.expose_secret() == value => false,
                Some(_) => continue,
                None => true,
            };
            self.used.insert(candidate.clone());
            self.by_value.insert(value.to_owned(), candidate.clone());
            return Ok((candidate, store));
        }
        Err(BuildError::NoSecretName(clip(name)))
    }

    /// A cookie of a request: the session's jar holds it (one of that name
    /// for this URL already, or this one is put there) and the request
    /// names it as `{{session.cookie.<name>}}`. False when the jar does not
    /// take it (it is then a secret).
    fn jar_cookie(&mut self, key: &Key, value: &str, why: &str, now: OffsetDateTime) -> bool {
        let Some(draft) = self.drafts.get(key.step) else {
            return false;
        };
        let authority = draft
            .origin
            .split_once("://")
            .map_or("", |(_, a)| a)
            .to_owned();
        let scheme = draft.scheme;
        let Ok(request) = CookieRequest::new(scheme.as_str(), authority.as_bytes(), &draft.path)
        else {
            return false;
        };
        let sends = self
            .jar
            .matching(&request, now)
            .iter()
            .any(|c| c.name == key.name);
        let cookie_text = !value.bytes().any(|b| b == b';' || b.is_ascii_control());
        let added = !sends
            && cookie_text
            && self
                .jar
                .set_cookie(
                    format!("{}={value}; Path=/", key.name).as_bytes(),
                    &request,
                    now,
                )
                .is_ok();
        if !sends && !added {
            return false;
        }
        if added {
            self.new_cookies.push(NewCookie {
                name: key.name.clone(),
                value: Secret::new(value),
                scheme,
                authority,
            });
        }
        let reference = Reference::SessionCookie(key.name.clone());
        if let Some(c) = self.drafts[key.step]
            .cookies
            .iter_mut()
            .filter(|c| c.name == key.name)
            .nth(key.occurrence)
        {
            c.fate = Fate::Ref(reference.clone());
        }
        self.note(key, value.len(), why, "session-cookie", Some(&reference));
        true
    }

    /// Decides what becomes of a value no rule reproduces.
    fn handle(
        &mut self,
        key: &Key,
        value: &str,
        why: &'static str,
        harmless: bool,
    ) -> Result<(), BuildError> {
        if !self.handled.insert(key.clone()) {
            return Ok(());
        }
        let len = value.len();
        let Some(session) = self.opts.session else {
            if self.opts.keep_literals && harmless {
                self.note(key, len, why, "literal", None);
            } else {
                let text = self.where_text(key, len);
                self.blockers.push(text);
                self.note(key, len, why, "blocked", None);
            }
            return Ok(());
        };
        if self.drafts.get(key.step).is_none() {
            return Ok(());
        }
        if key.location == "cookie" && self.jar_cookie(key, value, why, session.now) {
            return Ok(());
        }
        // The session's own cookie or header, elsewhere in the request.
        let own = if value.len() >= teapot_store::macros::MIN_SECRET_LEN {
            self.jar
                .iter()
                .find(|c| c.value.expose_secret() == value)
                .map(|c| (Reference::SessionCookie(c.name.clone()), "session-cookie"))
                .or_else(|| {
                    session
                        .headers
                        .iter()
                        .find(|(_, v)| v.expose_secret() == value)
                        .map(|(n, _)| (Reference::SessionHeader(n.clone()), "session-header"))
                })
        } else {
            None
        };
        let (reference, kept) = if let Some(own) = own.filter(|_| key.location != "cookie") {
            own
        } else {
            let (name, store) = self.secret_for(&key.name, value)?;
            let full = format!("{}.{name}", session.name);
            if !self.secret_names.contains(&full) {
                self.secret_names.push(full);
                self.secret_values.push(SecretValue {
                    session: session.name.clone(),
                    name: name.clone(),
                    value: value.as_bytes().to_vec(),
                });
            }
            if store {
                self.new_secrets.push(NewSecret {
                    name: name.clone(),
                    value: Secret::new(value),
                });
            }
            (
                Reference::Secret {
                    session: session.name.clone(),
                    name,
                },
                "secret",
            )
        };
        let params = &self.params[key.step];
        let placed = self.drafts[key.step].place(params, key, Some(value), len, reference.clone());
        if !placed {
            let text = self.where_text(key, len);
            self.unplaced.push(text);
        } else if let Some(sub) = secret_sub(params, key, &reference) {
            let subs = &mut self.drafts[key.step].subs;
            if !subs.iter().any(|s| s.at.as_str() == sub.at.as_str()) {
                subs.push(sub);
            }
        }
        self.note(key, len, why, kept, Some(&reference));
        Ok(())
    }

    /// True when `value` of `key` could be kept as it is under
    /// `--keep-literals`.
    fn harmless(&self, key: &Key, value: &str, credential_name: bool) -> bool {
        key.location != "cookie"
            && !credential_name
            && strength(value) != Strength::Text
            && !self
                .opts
                .rules
                .is_sensitive_name(secret_base(&key.name).as_bytes())
            && !self.opts.rules.is_sensitive_name(key.name.as_bytes())
    }
}

/// Builds the macro `name` from `flows`, in order (module doc, "Credentials").
///
/// # Errors
///
/// [`BuildError`]; none holds a value.
#[allow(
    clippy::too_many_lines,
    reason = "one pass per kind of value, in the order the module doc gives"
)]
pub fn build(name: &str, flows: &[StepFlow], opts: BuildOptions<'_>) -> Result<Built, BuildError> {
    if flows.is_empty() {
        return Err(BuildError::NoSteps);
    }
    if flows.len() > MAX_STEPS {
        return Err(BuildError::TooManySteps(flows.len()));
    }
    for (i, f) in flows.iter().enumerate() {
        if f.request_body.len() > MAX_BODY_BYTES {
            return Err(BuildError::BodyTooLarge {
                step: i + 1,
                flow: f.id,
                bytes: f.request_body.len(),
            });
        }
        if !f.request_body_whole {
            return Err(BuildError::BodyCut {
                step: i + 1,
                flow: f.id,
            });
        }
    }
    let mut drafts = Vec::with_capacity(flows.len());
    let mut params = Vec::with_capacity(flows.len());
    for (i, f) in flows.iter().enumerate() {
        drafts.push(Draft::new(i, f)?);
        let input = Input::from_request(&f.destination, &f.request, &f.request_body);
        // bn-3pn5 (review cr-21i0w9): a body read as JSON that names a key
        // twice is refused; the body gate decides, as for the parameters.
        if input
            .as_ref()
            .is_some_and(shape::json_body_with_duplicate_key)
        {
            return Err(BuildError::DuplicateJsonKey {
                step: i + 1,
                flow: f.id,
            });
        }
        params.push(input.map_or_else(Vec::new, |i| shape::params(&i)));
    }
    let exchanges: Vec<Exchange<'_>> = flows
        .iter()
        .filter_map(|f| {
            Exchange::from_flow(
                &f.destination,
                &f.request,
                &f.request_body,
                Some((&f.response, &f.response_body)),
            )
        })
        .collect();
    let corr = correlate::correlate(&exchanges);
    let mut b = Builder {
        opts,
        drafts,
        params,
        handled: BTreeSet::new(),
        notes: Vec::new(),
        blockers: Vec::new(),
        by_value: BTreeMap::new(),
        used: BTreeSet::new(),
        new_secrets: Vec::new(),
        secret_values: Vec::new(),
        secret_names: Vec::new(),
        jar: opts.session.map_or_else(Jar::new, |s| s.jar.clone()),
        new_cookies: Vec::new(),
        unplaced: Vec::new(),
    };
    let with_session = opts.session.is_some();

    // 1 and 2: explained values become variables; with a session, a cookie
    // the jar learns is left to the jar.
    let mut rules = Vec::new();
    let mut kept_rules: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut jar_rules: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut jar_subs: BTreeSet<(usize, usize)> = BTreeSet::new();
    for e in &corr.explained {
        let key = Key::new(e.step, e.location, &e.name, e.occurrence);
        b.handled.insert(key.clone());
        if e.cookie_jar && with_session {
            jar_rules.insert((e.source_step, e.rule));
            jar_subs.insert((e.step, e.substitute));
            if let Some(c) = b.drafts[e.step]
                .cookies
                .iter_mut()
                .filter(|c| c.name == e.name)
                .nth(e.occurrence)
            {
                c.fate = Fate::Ref(Reference::SessionCookie(e.name.clone()));
            }
            rules.push(format!(
                "session.cookie.{} is set by step {} (Set-Cookie) into the session's jar, and sent by step {}",
                clip(&e.name),
                e.source_step + 1,
                e.step + 1
            ));
            continue;
        }
        kept_rules.insert((e.source_step, e.rule));
        let params = &b.params[e.step];
        let placed = b.drafts[e.step].place(
            params,
            &key,
            None,
            e.len,
            Reference::Var(e.variable.clone()),
        );
        if !placed {
            let text = b.where_text(&key, e.len);
            b.unplaced.push(text);
        }
        rules.push(format!(
            "{}: step {} {} -> step {} {} {}",
            e.variable,
            e.source_step + 1,
            e.from.name(),
            e.step + 1,
            e.location.as_str(),
            clip(&e.name)
        ));
    }

    // 3 and 4: values correlation could not explain.
    let mut compute_needed = Vec::new();
    for u in &corr.unexplained {
        let key = Key::new(u.step, u.location, &u.name, u.occurrence);
        if b.handled.contains(&key) {
            continue;
        }
        if let Why::Encoded { step, encoding } = u.why {
            compute_needed.push(format!(
                "step {} {} {}: appears only {} in the response of step {}; no extract rule decodes it, so the step needs `compute` (a Lua command)",
                u.step + 1,
                u.location.as_str(),
                clip(&u.name),
                encoding_word(encoding),
                step + 1
            ));
        }
        let value = u.value().expose_secret().to_owned();
        let harmless = b.harmless(&key, &value, u.credential_name);
        b.handle(&key, &value, why_word(u.why), harmless)?;
    }

    // 3 and 4 again, for what correlation does not list: cookies, and
    // parameters and headers that are sensitive by name or value.
    let rules_ref = opts.rules;
    for step in 0..b.drafts.len() {
        let params = b.params[step].clone();
        for p in &params {
            let key = Key::new(step, p.location, &p.name, p.occurrence);
            if b.handled.contains(&key) || p.value.is_empty() {
                continue;
            }
            let sensitive = p.location == Location::Cookie
                || rules_ref.is_sensitive_name(secret_base(&p.name).as_bytes())
                || rules_ref.is_sensitive_name(p.name.as_bytes());
            if sensitive {
                b.handle(&key, &p.value, "sensitive", false)?;
            }
        }
        let cookies: Vec<(String, String, usize)> = {
            let mut seen: BTreeMap<String, usize> = BTreeMap::new();
            b.drafts[step]
                .cookies
                .iter()
                .map(|c| {
                    let n = seen.entry(c.name.clone()).or_default();
                    let occurrence = *n;
                    *n += 1;
                    (c.name.clone(), c.value.clone(), occurrence)
                })
                .collect()
        };
        for (name, value, occurrence) in cookies {
            let key = Key::new(step, Location::Cookie, &name, occurrence);
            if b.handled.contains(&key) {
                continue;
            }
            b.handle(&key, &value, "sensitive", false)?;
        }
        let headers: Vec<(String, String, usize)> = {
            let mut seen: BTreeMap<String, usize> = BTreeMap::new();
            b.drafts[step]
                .headers
                .iter()
                .map(|(n, v)| {
                    let lower = n.to_ascii_lowercase();
                    let c = seen.entry(lower.clone()).or_default();
                    let occurrence = *c;
                    *c += 1;
                    (lower, String::from_utf8_lossy(v).into_owned(), occurrence)
                })
                .collect()
        };
        for (index, (name, value, occurrence)) in headers.into_iter().enumerate() {
            let key = Key::new(step, Location::Header, &name, occurrence);
            if b.handled.contains(&key)
                || value.trim().is_empty()
                || b.drafts[step].has_mark_in(PartId::Header(index))
            {
                continue;
            }
            let masked = rules_ref
                .header_value(name.as_bytes(), value.as_bytes())
                .is_some_and(|m| m != value.as_bytes());
            if rules_ref.is_sensitive_name(name.as_bytes()) || masked {
                // The whole value: correlation explained nothing in it (an
                // explained header is handled and marked above).
                b.handle(&key, &value, "sensitive", false)?;
            }
        }
    }
    if !b.blockers.is_empty() {
        return Err(BuildError::NeedsSession(b.blockers));
    }
    if !b.unplaced.is_empty() {
        return Err(BuildError::Unplaced(b.unplaced));
    }

    // The steps.
    let mut steps = Vec::with_capacity(b.drafts.len());
    let mut origins: Vec<(Scheme, String, u16)> = Vec::new();
    let step_rules = corr.steps;
    for (i, mut draft) in std::mem::take(&mut b.drafts).into_iter().enumerate() {
        let rules_of = step_rules.get(i).cloned().unwrap_or_default();
        let extract: Vec<Extract> = rules_of
            .extract
            .into_iter()
            .enumerate()
            .filter(|(r, _)| kept_rules.contains(&(i, *r)) || !jar_rules.contains(&(i, *r)))
            .map(|(_, e)| e)
            .collect();
        let mut subs: Vec<Sub> = rules_of
            .substitute
            .into_iter()
            .enumerate()
            .filter(|(s, _)| !jar_subs.contains(&(i, *s)))
            .map(|(_, s)| s)
            .collect();
        for sub in std::mem::take(&mut draft.subs) {
            if !subs.iter().any(|s| s.at.as_str() == sub.at.as_str()) {
                subs.push(sub);
            }
        }
        if subs.len() > MAX_SUBSTITUTES {
            return Err(BuildError::TooManySubstitutes {
                step: i + 1,
                flow: draft.flow,
            });
        }
        draft.subs = subs;
        let origin = (draft.scheme, draft.host.clone(), draft.port);
        let step = draft.into_step(i, extract)?;
        let needs_origin = step.templates(i).iter().any(|(_, t)| {
            t.references()
                .any(|r| matches!(r, Reference::Secret { .. } | Reference::SessionHeader(_)))
        });
        if needs_origin && !origins.contains(&origin) {
            origins.push(origin);
        }
        steps.push(step);
    }
    let mac = Macro::new(name, steps);
    mac.validate().map_err(BuildError::Invalid)?;
    if let Some(site) = find_literal(&sanitize(&mac, opts.rules, &b.secret_values), opts.rules) {
        return Err(BuildError::Literal(site));
    }
    Ok(Built {
        mac,
        flows: flows.iter().map(|f| f.id).collect(),
        new_secrets: b.new_secrets,
        new_cookies: b.new_cookies,
        secret_values: b.secret_values,
        secret_names: b.secret_names,
        notes: b.notes,
        rules,
        compute_needed,
        origins,
    })
}

#[cfg(test)]
mod tests;
