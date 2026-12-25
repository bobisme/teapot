//! `flows replay` arguments and results (plan 6.2, 7.1, 7.3).
//!
//! Edits, `--times`, `--as-sent`, `--raw-file`, `--request`, `--follow`, `--dry-run`; the 7.3
//! output shape with the diff summary.
//!
//! Owner: bn-21q.
//!
//! The Repeater on the command line: send a captured request again, as it
//! was or edited, and see at once how the answer differs from the
//! original's. The handler (`teapot-engine::commands::flows_replay`) hands
//! the request to the replay client (bn-2gv), so every send goes through the
//! stop path, the window, scope, the pass and the request allocator, and is
//! recorded as a new flow whose `parent` is the replayed one.
//!
//! # `--as-sent` and `--raw-file`, not `--raw`
//!
//! `--raw` is the global flag that turns terminal escaping off (plan 7.2;
//! lead decision 2026-11-20). Raw sends are `--raw-file FILE` (a file's
//! bytes, as on `requests send`) and `--as-sent` (the flow's stored upstream
//! bytes, or received bytes if no upstream form was stored).
//!
//! # Exit codes (lead decision 2026-11-20)
//!
//! A refusal before anything is written exits 4 with its reason and fix. Once
//! bytes are written, the first hop that did not complete decides: an
//! unknown outcome exits 2 (`outcome-unknown`), a send cut by a stop exits 4
//! with the stop's reason; both errors carry the new flows in their advice.
//! A batch or redirect chain ended by a stop exits 4 with the stop's reason
//! whether the stop cut a request or fell between two (bn-11ry); the message
//! says how many were sent and the advice names the flows. A redirect hop or
//! a later `--times` copy refused for another reason (ceiling, scope) after a
//! completed send stays exit 0 with a warning. The command returns only once the new flows
//! are committed, so `teapot flows show N` works at once.
//!
//! # Files and standard input
//!
//! The handler runs in the engine, which has neither the caller's working
//! directory nor its standard input. The CLI resolves them first
//! ([`resolve_input`]): `--request FILE|-` becomes the request's text,
//! `--body -` the text read from standard input, and a relative
//! `--raw-file` an absolute path. `@FILE` values of `--body` and `--set` are
//! read by the engine, so the CLI and the TUI make a relative one absolute
//! (their `PathForm`, bn-1n7m); the engine refuses a relative one. A client of the control socket
//! (the TUI's request editor) puts the request text in `request` itself.
//!
//! # Captured data is hostile
//!
//! The result's `text` holds, with `--dry-run`, the request that would be
//! sent (captured bytes, lossy UTF-8) and a redirect's `Location`. JSON
//! escaping makes them safe in `--json`; the CLI escapes terminal control
//! sequences in text output unless `--raw` is given.

use std::io::Read;
use std::path::Path;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::registry::{
    ArgHint, Command, CommandError, CommandSpec, Destructive, Example, PathForm, Redaction,
    ValueHint,
};

/// The dotted name of `flows replay`.
pub const NAME: &str = "flows.replay";

/// Most copies one `--times` sends.
pub const MAX_TIMES: u32 = 100;

/// Most redirects `--follow` follows (the replay client's bound).
pub const MAX_FOLLOW: u8 = 20;

/// Most bytes of a `--request` text, of a `--body -` read from standard
/// input, and of a `--raw-file` or `@FILE` value: the edit language's own
/// bound (`teapot_core::edit::MAX_VALUE_BYTES`).
pub const MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;

const fn one() -> u32 {
    1
}

/// Arguments of `teapot flows replay`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "the replay wire schema exposes independent CLI switches, including macro-only solve controls"
)]
pub struct FlowsReplayArgs {
    /// The flow to replay: an ID, `@last`, `@-n` or `@sel`. Not with
    /// `--macro` (the request is step N of the macro).
    #[serde(default)]
    pub flow: Option<String>,
    /// Replay a step of this macro (its file name without `.toml`): the
    /// steps before `--step` run fresh in the same job, their variables go
    /// into the step, then the edits apply and it is sent. Needs `--step`.
    #[serde(default, rename = "macro")]
    pub macro_name: Option<String>,
    /// With `--macro`: the step to replay, from 1.
    #[serde(default)]
    pub step: Option<u32>,
    /// An edit of the request, `LOCATION:PATH=VALUE` (`json:items[0].qty=-1`).
    /// Repeatable; the locations are listed in the description below.
    #[serde(default)]
    pub set: Vec<String>,
    /// A header, `'Name: value'`; replaces every header of that name,
    /// `'Name:'` removes it. Repeatable.
    #[serde(default)]
    pub header: Vec<String>,
    /// A new body: text, `@FILE` (a file) or `-` (standard input).
    #[serde(default)]
    pub body: Option<String>,
    /// The whole edited request, start line, headers and body: a file or
    /// `-` for standard input (the CLI reads it; over the control socket
    /// this is the request text). Re-serialised with `Content-Length`
    /// corrected; `--set`, `--header` and `--body` apply after it.
    #[serde(default)]
    pub request: Option<String>,
    /// Send the stored upstream bytes, or the received bytes if unavailable.
    /// Requires an exact stored request and takes no edits.
    #[serde(default)]
    pub as_sent: bool,
    /// Send the bytes of this file exactly, uncorrected, to the flow's
    /// destination. Not with edits, `--request` or `--as-sent`.
    #[serde(default)]
    pub raw_file: Option<String>,
    /// Force HTTP/1.1 instead of using the recorded flow protocol.
    #[serde(default)]
    pub http1: bool,
    /// Offer HTTP/2 over TLS instead of using the recorded flow protocol.
    #[serde(default)]
    pub http2: bool,
    /// Send it this many times, one after another (1 to 100). Every unit is
    /// reserved before the first is sent; each copy is a flow with the same
    /// parent.
    #[serde(default = "one")]
    pub times: u32,
    /// Follow up to this many redirects (0: none, at most 20). Each hop is
    /// checked like the first request and spends a unit.
    #[serde(default)]
    pub follow: u8,
    /// Print the request that would be sent, the scope verdict and the units
    /// needed against units left; send nothing.
    #[serde(default)]
    pub dry_run: bool,
    /// With `--macro`: opt in to one contained browser clearance solve when
    /// the replay job encounters a supported JavaScript challenge.
    #[serde(default)]
    pub solve: bool,
    /// With `--macro --solve`: show the solve browser for operator action.
    #[serde(default)]
    pub headed: bool,
    /// `NAME`: send as that session. `anon`: send with no credentials
    /// (Cookie, Authorization and every session's extra header names are
    /// removed). `none`: no session, the flow as recorded, overriding the
    /// project default. Without it the project default (`sessions use`) is
    /// used, else none. Not with `--as-sent` or `--raw-file` (raw bytes go
    /// as written).
    #[serde(default)]
    pub session: Option<String>,
    /// Do not refresh CSRF tokens from the project's history when no named
    /// session is used: send the tokens the flow carries as they are.
    #[serde(default)]
    pub no_refresh: bool,
}

/// The diff summary of a replay against its parent (plan 7.3): the
/// `summary` of `flows diff`, cut to what decides whether to look closer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ReplayDiff {
    /// `same` or `changed`: the response status against the parent's.
    pub status: String,
    /// Similarity of the response bodies, 0 to 1; 1 only for identical
    /// decoded content; null when a body is not there to compare.
    pub body_similarity: Option<f64>,
    /// Everything compared equal and nothing was undetermined.
    pub identical: bool,
}

/// One flow a replay created: the replay itself, a further copy of
/// `--times`, or a redirect hop of `--follow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReplayedFlow {
    /// The new flow's ID; null when capture is off (it was still sent).
    pub id: Option<u64>,
    /// The flow it derives from: the replayed flow, or for a redirect hop
    /// the hop before it.
    pub parent: Option<u64>,
    /// `replay` (the first), `repeat` (a further copy of `--times`) or
    /// `redirect` (a hop `--follow` took).
    pub kind: String,
    /// Where it went: `scheme://host:port`.
    pub destination: String,
    /// `complete` (the whole response was read), `unknown` (bytes were
    /// written or an alternate transport may have emitted the request, but
    /// no complete response came: the server may have acted, and it was not
    /// sent again) or `stopped` (a stop cut it).
    pub outcome: String,
    /// The flow's final state: `complete`, `interrupted`, ...
    pub state: String,
    /// The response status; null without a response.
    pub status: Option<u16>,
    /// Response body bytes; null without a response.
    pub length: Option<u64>,
    /// Milliseconds from the connection's start to the end of the exchange.
    pub time_ms: u64,
    /// Physical request bytes known to have been written. When tags contains
    /// `request-sent-wire-unknown`, zero means the rebuilt request's physical
    /// byte count is unavailable, not that nothing was sent.
    pub sent_bytes: u64,
    /// Whether `sent_bytes` is an exact known physical count. False when an
    /// alternate upstream rebuilt the request without exposing its emitted
    /// representation. Missing in an older mixed-version response decodes
    /// conservatively as false because its backend is not known.
    #[serde(default)]
    pub sent_bytes_known: bool,
    /// Tags put on the flow (`outcome-unknown`, `host-noncanonical`,
    /// `request-sent-wire-unknown`).
    pub tags: Vec<String>,
    /// A redirect's `Location`, as the server sent it. Server data.
    pub location: Option<String>,
    /// The upstream backend that carried it (`native` or `impersonate`);
    /// null when nothing was connected or an older engine answered.
    // bn-2zg9.
    #[serde(default)]
    pub backend: Option<String>,
}

/// Why scope would refuse a send, as `--dry-run` reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WouldRefuse {
    /// The stable code (`out-of-scope`, `name-not-canonical`).
    pub reason: String,
    /// The refusal in words.
    pub message: String,
    /// The command that fixes it (`teapot scope add HOST`).
    pub fix: Option<crate::registry::CommandLine>,
}

/// What `--dry-run` found: the request and the scope verdict; nothing sent,
/// nothing counted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReplayPlan {
    /// The request preview (head and body), as lossy text. For an HTTP/2
    /// offer this shows the HTTP/1.1 fallback representation.
    pub request: String,
    /// Bytes in that request.
    pub request_bytes: u64,
    /// True for `--as-sent` and `--raw-file`: the bytes go uncorrected.
    pub raw: bool,
    /// The requested protocol, including any fallback. Empty when an older
    /// mixed-version response omits it.
    #[serde(default)]
    pub version: String,
    /// Scope's refusal (every name the request carries, the destination and
    /// the path); null when scope allows it.
    pub would_refuse: Option<WouldRefuse>,
    /// What the dry run did not check: the pass (names and addresses), the
    /// window and the stop, which a send checks before it dials.
    pub not_checked: String,
    /// Units of the pass's `requests` ceiling the send needs: one per
    /// request, `--times` copies (a followed redirect needs one more each).
    pub units_needed: u64,
    /// Units left of the ceiling as last read (nothing is reserved); null
    /// when nothing is metered (no pass, or no `requests` ceiling).
    pub units_left: Option<u64>,
}

/// What `--macro NAME --step N` ran: the preparatory steps and the step
/// itself. Names, statuses and lengths; never a value of a
/// variable, a cookie, a token or a secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MacroReplay {
    /// The macro.
    pub name: String,
    /// The step replayed, from 1.
    pub step: u32,
    /// Steps in the macro.
    pub steps_in_macro: u32,
    /// The job: kind `replay-macro`, settings `{macro, step, session}`; null
    /// with `--dry-run`.
    pub job: Option<u64>,
    /// The steps among `1..=step` that change state on the target.
    pub state_changing: Vec<u32>,
    /// Units the call spent (with `--dry-run`: needs): one per step sent, so
    /// `step`.
    pub units: u64,
    /// Units of the pass's `requests` ceiling left; null when not metered.
    pub units_left: Option<u64>,
    /// The preparatory steps `1..step`, in order: each ran fresh (with
    /// `--dry-run`: would run, outcome `planned`).
    pub preparatory: Vec<crate::commands::macros_run::StepRun>,
    /// The step itself after the edits (with `--dry-run`: outcome
    /// `planned`).
    pub replayed: crate::commands::macros_run::StepRun,
    /// The substitutions of the step (their locations) that an edit of this
    /// call replaced: the edit wins for the location it names.
    pub replaced: Vec<String>,
    /// The variables the preparatory steps bound, names and lengths.
    pub variables: Vec<crate::commands::macros_run::VariableSet>,
}

/// `flows replay`: the replay of a flow (plan 7.3), or with `--dry-run` what
/// it would send.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FlowReplayed {
    /// The new flow's ID; null with `--dry-run` or when capture is off.
    pub id: Option<u64>,
    /// The replayed flow (what `flow` resolved to); 0 with `--macro`, which
    /// replays a macro step and no flow.
    pub parent: u64,
    /// The response status of the new flow; null without one.
    pub status: Option<u16>,
    /// Its response body bytes; null without a response.
    pub length: Option<u64>,
    /// Its time in milliseconds; null with `--dry-run`.
    pub time_ms: Option<u64>,
    /// The new flow against its parent; null when it could not be read back
    /// (capture off, or not yet committed).
    pub diff: Option<ReplayDiff>,
    /// True when nothing was sent.
    pub dry_run: bool,
    /// Where it goes: `scheme://host:port`.
    pub destination: String,
    /// What the edits did that the flow should say (a body decoded to be
    /// edited and sent uncompressed, a field added).
    pub notes: Vec<String>,
    /// Every flow the replay sent, in order: the replay, its redirect hops,
    /// then each further copy. One record per request sent, including one
    /// whose flow was not recorded (its `id` is null, and it has no entry in
    /// `flow_ids`). Empty with `--dry-run` and with `--macro` (the steps are
    /// in `macro_replay`).
    pub flows: Vec<ReplayedFlow>,
    /// The recorded flow of each entry of `flows`, in the order sent: the
    /// replay, its redirect hops, then each further copy. With `--macro`,
    /// each preparatory step's flow, then the replayed step's (the records
    /// are in `macro_replay`). Empty with `--dry-run` or when nothing was
    /// recorded. `requests send` has a field of the same name and meaning;
    /// the per-request records are `flows` here and `hops` there. Flows the
    /// session added are reported where they happened (`csrf.fetched`,
    /// `relogin`), not here.
    #[serde(default)]
    pub flow_ids: Vec<u64>,
    /// The refusal that ended `--times` before the last copy, or the next
    /// redirect hop before it was sent; null when nothing was refused.
    pub ended_by: Option<String>,
    /// With `--dry-run`, everything the send would check.
    pub plan: Option<ReplayPlan>,
    /// The session it was sent as and where that choice came from
    /// (`--session`, the project default, or none).
    pub session: super::sessions::SessionUsed,
    /// Header names the session's origin rule kept off the request (never
    /// values); null when nothing was held back.
    pub withheld: Option<super::sessions::WithheldHeaders>,
    /// What CSRF tracking did; null when it did nothing.
    pub csrf: Option<super::sessions::CsrfUsed>,
    /// With `--macro`: the steps that ran before and the step replayed
    /// (`flows` is then empty: the step's flow is in `macro_replay`); null
    /// otherwise.
    #[serde(default)]
    pub macro_replay: Option<MacroReplay>,
    /// What was done about a logged-out answer (a login, a retry,
    /// a pause); null when no answer was logged-out.
    pub relogin: Option<super::sessions::ReloginUsed>,
    /// The result as text for people: one `ID  status  length  time` line
    /// per flow, or the dry run. May hold captured bytes; the CLI escapes it.
    pub text: String,
}

/// bn-z8rh: the recorded flows of `flows`, in order, for `flow_ids`.
#[must_use]
pub fn replayed_flow_ids(flows: &[ReplayedFlow]) -> Vec<u64> {
    flows.iter().filter_map(|f| f.id).collect()
}

/// The fields text shows (the rest is in `--json`).
pub const REPLAY_COLUMNS: &[&str] = &["text"];

/// `teapot flows replay <flow>`.
///
/// Mutating and engine-only: it sends traffic, so it never runs offline.
#[derive(Debug)]
pub struct FlowsReplay;

impl Command for FlowsReplay {
    type Args = FlowsReplayArgs;
    type Output = FlowReplayed;
    const SPEC: CommandSpec = CommandSpec::new(NAME, "Send a captured request again", "flow")
    .needs_engine("sends through a running engine, which applies the scope, the pass and the request ceiling")
        .about(
            "Sends a flow's request again, as it was or edited, and records the \
             answer as a new flow whose parent is the original; the result ends \
             with the diff summary against it and `Next: teapot flows diff`. Edits: \
             --set LOCATION:PATH=VALUE (json:, json+:, json-:, form:, query:, \
             cookie:, path:, method:, header:, and form-:, query-:, cookie-: to \
             remove), --header 'Name: value' ('Name:' removes), --body TEXT|@FILE|-, \
             applied --body first, then each --set, then each --header; a coded body \
             is decoded to be edited and sent uncompressed, and Content-Length is \
             corrected. --request FILE|- sends a whole edited request. Parsed replay \
             serializes the head and trims spaces and tabs from the edges of field values. \
             --as-sent sends the stored upstream bytes (or the received bytes if unavailable) \
             when they can be reconstructed exactly. It refuses clearance-bound flows. \
             --raw-file FILE sends a file's bytes directly. Parsed replay uses \
             the recorded flow protocol. A whole-request edit uses its request line's version. \
             `--http1` and `--http2` override either choice. \
             Raw bytes are HTTP/1 and cannot be combined with `--http2`. --times \
             N sends N copies one after another, with every unit reserved first. \
             --follow N follows redirects, each hop checked. Every request goes \
             through the stop, the window, scope, the pass and the requests ceiling \
             before anything is dialled: a refusal exits 4 with its reason and the \
             command that fixes it (`teapot scope add HOST` for an empty or \
             narrower scope). A refused request costs no units. The engine draws \
             request units from hallpass in blocks, so a ledger debit can cover \
             later requests too. A clean stop records units still in hand for the \
             next engine of this project on the same pass. A crash or kill -9 can \
             lose unrecorded units, which then count as spent. See `teapot pass show` \
             for the ledger debit and the units left. Once bytes are written, an answer that never came \
             completely exits 2 (outcome-unknown) and a send a stop cut exits 4, \
             both naming the new flows. A --times batch or a --follow chain a stop \
             ended exits 4 with the stop's reason, also when the stop fell between two \
             requests; the message says how many were sent and names the flows. A later \
             copy or hop refused for another reason (ceiling, scope) stays exit 0 \
             with a warning. It returns once the new flows are \
             committed. A flow whose request body was only partly captured \
             (truncated, interrupted, or an incomplete import), whose request had not \
             ended, or whose body was lost is refused (body-incomplete) rather \
             than sent as another request; with the whole body in --body it is sent. Once a byte is written a lost answer is \
             never resent: the flow is tagged outcome-unknown. --dry-run prints the \
             request, the scope verdict (`would_refuse`, with the `scope add` fix) \
             and the units needed against units left, \
             and sends and counts nothing (the pass is checked when it is sent: \
             teapot pass check). The global --raw prints the output unescaped. \
             --session NAME sends it as that session: its cookies, and its headers \
             only to the origins it names. `--session anon` sends it with NO \
             credentials: Cookie, Authorization and every extra header name any \
             session declares are removed (use it to test unauthenticated access). \
             `--session none` sends the flow as recorded, with no session. Without --session the project default \
             (`teapot sessions use`) applies, and a default replaces the flow's own \
             Cookie header; PASS --session EXPLICITLY, so the result does not depend \
             on what the project default is. The result names the session used and \
             where the choice came from (`session.source`: flag, default, none), and \
             the names of headers the session's origin rule kept off (`withheld`; \
             never a value). A paused session exits 4 (session-paused), an unknown \
             one exits 1 (no-such-session). Without a named session, a request \
             that carries a CSRF token (a field named like one, or any form field, \
             query parameter, JSON string or token header whose value an earlier \
             captured page held) is refreshed: the page is fetched again (one more \
             request, same scope and pass checks, a flow tagged csrf-source whose \
             parent is the flow), and a field whose value changed there takes the new \
             value. A field that did not change is left alone. The cookies the page \
             set or deleted for the request's own origin (scheme, host and port), \
             go into one cookie jar with the request's own cookies, kept across the \
             copies. A recorded pair has no provenance, so it is taken as host-only \
             with Path=/ and is never dropped; a page cookie keeps its real Domain \
             and Path, so the same name on another path is another cookie and both \
             are sent, the longer path first, and a set or deletion changes only the \
             cookie of the same identity. Names you wrote are never touched; a numbered \
             edit (form#2:, query#2:) writes that one field, so the others of the \
             name are still refreshed. A name \
             the request carries twice stays as written, and a page cookie of that \
             name that would be sent to the request's URL, or a header over the \
             cap, fails closed (one on another path is kept apart and sent \
             nowhere here). A named session gives \
             exact cookie identity. With --times N the page \
             is fetched again before each copy after one that used a token up, at \
             most N times, from the same units. The result's `csrf` says what was \
             replaced and which cookies were taken (names, never values) and from \
             which page; a page that gives no usable token fails closed (it cannot \
             be fetched, is not a whole 2xx HTML or JSON page, or lacks a token it \
             held): that copy and the ones after it are not sent (exit 4, the \
             refusal's reason or csrf-not-refreshed). --dry-run lists the GET it would send and the \
             fields it would look at. --no-refresh turns it off; edits with --body \
             or --request are never refreshed. A macro step without a named session \
             (--macro) is refreshed the same way, in its job. With --macro, the session is the one \
             that sends the steps; a macro may name only that session's secrets. \
             --macro NAME --step N replays step N of a macro instead of a flow \
             (no FLOW): steps 1 to N-1 run fresh in one job of kind replay-macro \
             through the session sender, their variables go into step N, then \
             --set, --header and --body apply to that request (an edit wins over \
             the macro's substitution for the location it names, and the result \
             lists the substitutions an edit replaced), and it is sent as the \
             same session. One unit per step sent, N for the call; --dry-run \
             lists the steps, which change state and the units, and sends \
             nothing. An earlier step that fails (extract-missing, outcome-unknown, \
             blocked, a refusal) stops the call before step N is sent. A \
             {{secret:...}} or {{session.header...}} of step N goes only to the \
             session's origins (session-origin otherwise), an edit cannot move \
             the step to another scheme, host or port, and a macro may name only \
             the session it runs as. The steps are real actions: with --macro \
             the call is level 2 (off a terminal it needs --yes), --dry-run level \
             1. --as-sent, --raw-file, --request, --times and --follow do not \
             apply to a macro step. The result names the steps and the variables \
             set (names and lengths), never a value. Needs a running engine.",
        )
        .mutating()
        .sends()
        .destructive(Destructive::Confirm)
        .args(&[
            ArgHint::positional("flow").flow().value_name("FLOW"),
            ArgHint::flag("session").value_name("NAME|anon|none").words(&["anon", "none"]),
            ArgHint::flag("macro").value_name("NAME"),
            ArgHint::flag("step").value_name("N"),
            ArgHint::flag("set")
                .redact(Redaction::Set).value_name("LOCATION:PATH=VALUE")
                .path(PathForm::SetAtFile),
            ArgHint::flag("header")
                .redact(Redaction::Header).value_name("'NAME: VALUE'"),
            ArgHint::flag("body")
                .redact(Redaction::Body).value_name("TEXT|@FILE|-")
                .path(PathForm::AtFile),
            ArgHint::flag("request")
                .redact(Redaction::Body)
                .value_name("FILE|-")
                .hint(ValueHint::FilePath)
                .path(PathForm::FileOrStdin),
            ArgHint::flag("raw_file")
                .value_name("FILE")
                .hint(ValueHint::FilePath)
                .path(PathForm::File),
            ArgHint::flag("http1"),
            ArgHint::flag("http2"),
            ArgHint::flag("times").value_name("N"),
            ArgHint::flag("follow").value_name("N"),
            ArgHint::flag("no_refresh"),
        ])
        .columns(REPLAY_COLUMNS)
        .examples(&[
            Example::new("Send a flow again", "teapot flows replay 412"),
            Example::new(
                "Change one JSON value",
                "teapot flows replay 412 --set json:items[0].qty=-1",
            ),
            Example::new(
                "Another header and query parameter",
                "teapot flows replay @last --header 'X-Debug: 1' --set query:page=2",
            ),
            Example::new("As another user", "teapot flows replay 412 --session alice"),
            Example::new(
                "As recorded, whatever the project default is",
                "teapot flows replay 412 --session none",
            ),
            Example::new(
                "With no credentials: does it work without login?",
                "teapot flows replay 412 --session anon",
            ),
            Example::new("Three copies, units reserved first", "teapot flows replay 412 --times 3"),
            Example::new("The stored bytes, exactly", "teapot flows replay 412 --as-sent"),
            Example::new(
                "Exact bytes from a file, to the flow's destination",
                "teapot flows replay 412 --raw-file ./smuggle.http",
            ),
            Example::new(
                "A whole edited request from a file (`-` reads standard input)",
                "teapot flows replay 412 --request ./edited.http",
            ),
            Example::new(
                "See what it would send and cost first",
                "teapot flows replay 412 --set json:items[0].qty=-1 --dry-run",
            ),
            Example::new(
                "Step 3 of a macro with a tampered value, steps 1 and 2 run fresh",
                "teapot flows replay --macro checkout --step 3 --session alice --set json:qty=-1 --yes",
            ),
            Example::new(
                "What that would run and cost",
                "teapot flows replay --macro checkout --step 3 --session alice --set json:qty=-1 --dry-run",
            ),
        ])
        .workflow(&[
            Example::new(
                "Find a flow worth trying",
                "teapot flows list host:api.example.com status:5xx --limit 2",
            ),
            Example::new(
                "Check what it would send and cost",
                "teapot flows replay 412 --set json:items[0].qty=-1 --dry-run --json",
            ),
            Example::new(
                "Replay it with one value changed",
                "teapot flows replay 412 --set json:items[0].qty=-1 --json",
            )
            .output(
                r#"{"flow":{"id":431,"parent":412,"status":500,"length":1310,"time_ms":91,"diff":{"status":"same","body_similarity":0.97,"identical":false},"flow_ids":[431],...},"advice":[{"level":"info","type":"next","message":"teapot flows diff 412 431",...}]}"#,
            ),
            Example::new("See what changed", "teapot flows diff 412 431"),
        ]);

    /// A macro step is a real action and the steps before it run again: level
    /// 2 (as `macros run`), unless it is a dry run. A flow replay keeps its
    /// level.
    fn destructive(args: &FlowsReplayArgs) -> Destructive {
        if args.macro_name.is_some() && !args.dry_run {
            Destructive::Confirm
        } else {
            Destructive::Reversible
        }
    }
}

/// Reads the caller's files and standard input for an engine (module docs).
///
/// The CLI calls it before it sends the command: `request` (`-` or a file)
/// becomes the request text, `body` `-` becomes the text read from `stdin`,
/// and a relative `raw_file` is made absolute against `cwd`.
///
/// # Errors
///
/// Exit 1 when the input cannot be read, is not UTF-8 text or is over
/// [`MAX_INPUT_BYTES`].
pub fn resolve_input(
    args: &mut Value,
    stdin: &mut dyn Read,
    cwd: &Path,
) -> Result<(), CommandError> {
    let Some(map) = args.as_object_mut() else {
        return Ok(());
    };
    if let Some(Value::String(given)) = map.get("request") {
        let text = if given == "-" {
            read_text(stdin, "standard input")?
        } else {
            let path = cwd.join(given);
            let mut file = std::fs::File::open(&path).map_err(|e| {
                CommandError::usage("input-unreadable", format!("cannot open {given}: {e}"))
            })?;
            read_text(&mut file, given)?
        };
        map.insert("request".to_owned(), Value::String(text));
    }
    if let Some(Value::String(given)) = map.get("body")
        && given == "-"
    {
        let text = read_text(stdin, "standard input")?;
        // The body is read by the edit language again: `@...` would name a
        // file, so a body that starts with `@` is written `@@...`.
        let text = if text.starts_with('@') {
            format!("@{text}")
        } else {
            text
        };
        map.insert("body".to_owned(), Value::String(text));
    }
    if let Some(Value::String(given)) = map.get("raw_file")
        && !Path::new(given).is_absolute()
    {
        let path = cwd.join(given).to_string_lossy().into_owned();
        map.insert("raw_file".to_owned(), Value::String(path));
    }
    Ok(())
}

fn read_text(input: &mut dyn Read, what: &str) -> Result<String, CommandError> {
    let mut bytes = Vec::new();
    let cap = MAX_INPUT_BYTES as u64 + 1;
    input
        .take(cap)
        .read_to_end(&mut bytes)
        .map_err(|e| CommandError::usage("input-unreadable", format!("cannot read {what}: {e}")))?;
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(CommandError::usage(
            "input-too-large",
            format!("{what} is longer than {MAX_INPUT_BYTES} bytes"),
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        CommandError::usage(
            "input-not-utf8",
            format!("{what} is not UTF-8 text; send exact bytes with --raw-file"),
        )
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn replayed_flow_json_exposes_unknown_physical_byte_count_explicitly() {
        let mut value = serde_json::to_value(ReplayedFlow {
            id: Some(8),
            parent: Some(7),
            kind: "replay".to_owned(),
            destination: "https://app.example.test:443".to_owned(),
            outcome: "unknown".to_owned(),
            state: "interrupted".to_owned(),
            status: None,
            length: None,
            time_ms: 3,
            sent_bytes: 0,
            sent_bytes_known: false,
            tags: vec!["request-sent-wire-unknown".to_owned()],
            location: None,
            backend: Some("impersonate".to_owned()),
        })
        .expect("serialize replayed flow");
        assert_eq!(value["sent_bytes"], 0);
        assert_eq!(value["sent_bytes_known"], false);
        value
            .as_object_mut()
            .expect("replayed flow object")
            .remove("sent_bytes_known");
        let old: ReplayedFlow = serde_json::from_value(value).expect("old replay JSON");
        assert!(
            !old.sent_bytes_known,
            "mixed-version evidence degrades to unknown"
        );
    }

    /// bn-z8rh: `flow_ids` is the recorded flows in order; a request whose
    /// flow was not recorded keeps its record but has no ID.
    #[test]
    fn flow_ids_list_the_recorded_flows_in_order() {
        let flow = |id| ReplayedFlow {
            id,
            parent: Some(1),
            kind: "repeat".to_owned(),
            destination: "https://app.example.test:443".to_owned(),
            outcome: "complete".to_owned(),
            state: "complete".to_owned(),
            status: Some(200),
            length: Some(2),
            time_ms: 1,
            sent_bytes: 40,
            sent_bytes_known: true,
            tags: Vec::new(),
            location: None,
            backend: None,
        };
        assert_eq!(replayed_flow_ids(&[]), [] as [u64; 0]);
        assert_eq!(
            replayed_flow_ids(&[flow(Some(4)), flow(None), flow(Some(6))]),
            [4, 6]
        );
    }

    #[test]
    fn standard_input_and_files_become_text_and_paths_absolute() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("r.http"), "GET / HTTP/1.1\r\n\r\n").expect("write");
        let mut args = json!({"flow": "1", "request": "r.http", "raw_file": "x.bin"});
        resolve_input(&mut args, &mut &b""[..], dir.path()).expect("ok");
        assert_eq!(args["request"], "GET / HTTP/1.1\r\n\r\n");
        assert_eq!(
            args["raw_file"],
            dir.path().join("x.bin").to_string_lossy().as_ref()
        );
        let mut args = json!({"flow": "1", "body": "-"});
        resolve_input(&mut args, &mut &b"@home"[..], dir.path()).expect("ok");
        assert_eq!(args["body"], "@@home", "a leading @ stays literal");
        let mut args = json!({"flow": "1", "request": "-"});
        let err = resolve_input(&mut args, &mut &b"\xff\xfe"[..], dir.path()).expect_err("utf8");
        assert_eq!(err.reason(), "input-not-utf8");
    }
}
