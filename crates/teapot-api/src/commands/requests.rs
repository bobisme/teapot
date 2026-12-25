//! `requests send` arguments and results (plan 3.2, 6.2, 7.1): a new request,
//! curl-like, or exact bytes with `--raw-file`.
//!
//! Owner: bn-2tc.
//!
//! The Repeater's other half: `flows replay` sends a request that was
//! captured, `requests send` one that never was. It is originated traffic
//! (plan 6.5): scope and pass decide, one unit of the `requests` counter is
//! spent, and the result is a flow with origin `replay` and no parent.
//!
//! # `--raw-file`, not `--raw`
//!
//! Plan 7.1 writes `requests send --raw <file>`, but `--raw` is also the
//! global flag that turns terminal escaping off (plan 7.2) and the CLI
//! refuses a command argument that shares a global's name. The file flag is
//! `--raw-file`; the global `--raw` still works on this command's output.
//!
//! # Hostile data
//!
//! The result holds the operator's own request text and, for a redirect, the
//! `Location` header the server sent. The CLI escapes terminal control
//! sequences in text output unless the global `--raw` is given.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example, PathForm, Redaction, ValueHint};

/// The `User-Agent` sent unless `--header` sets one: `teapot/<version>`.
pub const USER_AGENT_PREFIX: &str = "teapot/";

/// Arguments of `teapot requests send`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "the send wire schema exposes independent CLI switches"
)]
pub struct RequestsSendArgs {
    /// The method (`GET`, `POST`, ...), as written on the wire. With
    /// `--raw-file` there is no method: give only the URL.
    #[serde(default)]
    pub method: Option<String>,
    /// Where to send it: `http://host[:port]/path?query` or `https://...`.
    /// With `--raw-file` only the scheme, host and port are used.
    #[serde(default)]
    pub url: Option<String>,
    /// A header, `'Name: value'`; replaces every header of that name,
    /// `'Name:'` removes it. Repeatable.
    #[serde(default)]
    pub header: Vec<String>,
    /// The body: text, `@FILE` (a file) or `-` (standard input).
    #[serde(default)]
    pub body: Option<String>,
    /// An edit of the request, `LOCATION:PATH=VALUE`. Repeatable; see the
    /// list in `--help`.
    #[serde(default)]
    pub set: Vec<String>,
    /// Send the bytes of this file exactly as they are, with no correction
    /// (plan 6.2). The URL gives the destination. Not with `--body`,
    /// `--header` or `--set`.
    #[serde(default)]
    pub raw_file: Option<String>,
    /// Force HTTP/1.1. This is the default for a new request and is mutually
    /// exclusive with `--http2`.
    #[serde(default)]
    pub http1: bool,
    /// Offer HTTP/2 when connecting over TLS, with HTTP/1.1 fallback.
    #[serde(default)]
    pub http2: bool,
    /// Follow up to this many redirects (0: none, at most 20). Each hop is
    /// checked and spends a unit like the first request.
    #[serde(default)]
    pub follow: u8,
    /// Seconds to wait for the response head and between body reads; the
    /// configured upstream timeouts apply when it is not given.
    #[serde(default)]
    pub timeout: Option<u64>,
    /// Show the request that would be sent and send nothing.
    #[serde(default)]
    pub dry_run: bool,
    /// `NAME`: send as that session. `anon`: send with no credentials
    /// (Cookie, Authorization and every session's extra header names are
    /// removed). `none`: no session, overriding the project default.
    /// Without it the project default (`sessions use`) is used, else none.
    /// Not with `--raw-file` (raw bytes go as written).
    #[serde(default)]
    pub session: Option<String>,
    /// A reference of your own for this send, 1 to 128 bytes of
    /// `A-Z a-z 0-9 . _ : -`, unique in the project. Recorded before
    /// anything is admitted; a second send with it is refused
    /// (`ref-in-use`) and sends nothing. Recover a lost reply with
    /// `teapot requests lookup REF`. Not a secret: the audit log keeps it
    /// as typed. `--dry-run` records nothing and does not use it. Under a
    /// pass with a `requests` ceiling, each request of the send (the
    /// first, each redirect hop, a retry after a login) is charged as its
    /// own ledger debit under a reference derived from REF instead of
    /// coming from the shared block, so the lookup can show what the send
    /// was charged; it counts against the same ceiling. A CSRF source fetch
    /// is charged to this send. Login steps stay shared unless `--run` is
    /// used; then the login-turn winner is a separate job member of the run.
    #[serde(default, rename = "ref")]
    pub reference: Option<String>,
    /// Group this referenced send with other referenced sends and jobs.
    /// The name uses the same 1-to-128-byte grammar as `--ref`. Runs have
    /// no close operation: `teapot runs show RUN` reports the current
    /// durable membership snapshot, and is established only when every
    /// current member is final and individually established. Requires
    /// `--ref` and is not a secret.
    #[serde(default)]
    pub run: Option<String>,
    /// Do not refresh CSRF tokens from the project's history when no named
    /// session is used: send the fields as given.
    #[serde(default)]
    pub no_refresh: bool,
}

/// bn-1gah: the longest reference, in bytes.
pub const MAX_REF: usize = 128;

/// bn-1gah: `REF` is a valid reference (1 to [`MAX_REF`] bytes of
/// `A-Z a-z 0-9 . _ : -`), or the usage error that says what to type.
///
/// # Errors
///
/// Exit 1, reason `invalid-ref`.
pub fn check_ref(reference: &str) -> Result<(), crate::registry::CommandError> {
    let ok = (1..=MAX_REF).contains(&reference.len())
        && reference
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
    if ok {
        return Ok(());
    }
    let why = if reference.is_empty() {
        "it is empty".to_owned()
    } else if reference.len() > MAX_REF {
        format!("it is {} bytes, over {MAX_REF}", reference.len())
    } else {
        "it has a character other than A-Z a-z 0-9 . _ : -".to_owned()
    };
    Err(crate::registry::CommandError::usage(
        "invalid-ref",
        format!(
            "`{}` is not a send reference: {why}",
            crate::registry::clipped_for_record(reference, 40)
                .chars()
                .map(|c| if c.is_control() { '?' } else { c })
                .collect::<String>()
        ),
    )
    .with_fix("teapot requests send GET https://app.example.test/health --ref order-7"))
}

/// `RUN` is a valid caller grouping key, using the reference grammar.
///
/// # Errors
///
/// Exit 1, reason `invalid-run`.
pub fn check_run(run: &str) -> Result<(), crate::registry::CommandError> {
    if (1..=MAX_REF).contains(&run.len())
        && run
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        Ok(())
    } else {
        Err(crate::registry::CommandError::usage(
            "invalid-run",
            "RUN must be 1 to 128 bytes of A-Z a-z 0-9 . _ : -",
        )
        .with_fix("pass a stable grouping key such as --run nightly-2026-11-25"))
    }
}

/// Validates an optional reference, then that a run is well formed and has
/// the required reference.
///
/// # Errors
///
/// Exit 1, reason `invalid-ref`, `invalid-run` or `run-requires-ref`.
pub fn check_run_ref(
    run: Option<&str>,
    reference: Option<&str>,
) -> Result<(), crate::registry::CommandError> {
    if let Some(reference) = reference {
        check_ref(reference)?;
    }
    let Some(run) = run else { return Ok(()) };
    check_run(run)?;
    if reference.is_some() {
        Ok(())
    } else {
        Err(crate::registry::CommandError::usage(
            "run-requires-ref",
            "--run groups durable referenced operations and therefore requires --ref",
        )
        .with_fix("add --ref REF, or remove --run"))
    }
}

/// One request of a send: the first, or a followed redirect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SentHop {
    /// The new flow's ID; null when nothing was recorded.
    pub flow: Option<u64>,
    /// Where it went: `scheme://host:port`.
    pub destination: String,
    /// `complete` (the whole response was read), `unknown` (bytes were
    /// written or an alternate transport may have emitted the request, but
    /// no complete response came; the server may have acted) or `stopped`
    /// (a stop cut it).
    pub outcome: String,
    /// The flow's state: `complete`, `interrupted`, ...
    pub state: String,
    /// The response status; null when there is none.
    pub status: Option<u16>,
    /// The response body length in bytes when known.
    pub length: Option<u64>,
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
    /// Milliseconds from the first write to the end of the response.
    pub elapsed_ms: u64,
    /// The `Location` header of a redirect, when it has one. Server data.
    pub location: Option<String>,
    /// Tags the flow carries (`outcome-unknown`, `host-noncanonical`,
    /// `request-sent-wire-unknown`).
    pub tags: Vec<String>,
    /// The upstream backend that carried it (`native` or `impersonate`);
    /// null when nothing was connected or an older engine answered.
    // bn-2zg9.
    #[serde(default)]
    pub backend: Option<String>,
}

/// What scope would say to a request: the refusal a send would meet first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WouldRefuse {
    /// The stable reason, such as `out-of-scope`.
    pub reason: String,
    /// The refusal's message.
    pub message: String,
    /// The command that fixes it, when there is one.
    pub fix: Option<crate::registry::CommandLine>,
}

/// `requests send`: what was sent, or with `--dry-run` what would be.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RequestSent {
    /// True when nothing was sent (`--dry-run`).
    pub dry_run: bool,
    /// Where it goes: `scheme://host:port`.
    pub destination: String,
    /// The command's request input before session and backend processing,
    /// as lossy text. With `--raw-file` these are the file's bytes. This is
    /// not evidence of the physical upstream representation.
    pub request: String,
    /// Bytes in that command input.
    pub request_bytes: u64,
    /// What the top-level `request` and `request_bytes` describe. Missing in
    /// an older mixed-version response decodes conservatively as `unknown`.
    #[serde(default)]
    pub request_representation: super::flows::RequestRepresentation,
    /// The requested wire protocol (`HTTP/1.1` or `HTTP/2 (HTTP/1.1 fallback)`).
    /// Empty when an older mixed-version response omits it.
    #[serde(default)]
    pub version: String,
    /// The flow of the first request; null for `--dry-run`. Same as the
    /// first entry of `flow_ids` when that request was recorded.
    pub flow: Option<u64>,
    /// The recorded flow of each entry of `hops`, in the order sent: the
    /// request, then each redirect hop. Empty for `--dry-run` or when nothing
    /// was recorded. `flows replay` has a field of the same name and meaning;
    /// the per-request records are `hops` here and `flows` there. Flows the
    /// session added are reported where they happened (`csrf.fetched`,
    /// `relogin`), not here.
    #[serde(default)]
    pub flow_ids: Vec<u64>,
    /// The final response's status; null for `--dry-run` or no response.
    pub status: Option<u16>,
    /// What each request got, first to last: one record per request sent,
    /// including a request whose flow was not recorded (its `flow` is null,
    /// and it has no entry in `flow_ids`). Empty for `--dry-run`.
    pub hops: Vec<SentHop>,
    /// `--dry-run` only: the scope's verdict on the request. Null when scope
    /// would allow it (and for a real send). The pass and the request
    /// ceiling are not consulted by a dry run.
    pub would_refuse: Option<WouldRefuse>,
    /// The session it was sent as and where that choice came from
    /// (`--session`, the project default, or none).
    pub session: super::sessions::SessionUsed,
    /// Header names the session's origin rule kept off the request (never
    /// values); null when nothing was held back.
    pub withheld: Option<super::sessions::WithheldHeaders>,
    /// What CSRF tracking did; null when it did nothing.
    pub csrf: Option<super::sessions::CsrfUsed>,
    /// What was done about a logged-out answer (a login, a retry,
    /// a pause); null when no answer was logged-out.
    pub relogin: Option<super::sessions::ReloginUsed>,
    /// The session line for text output (`session  alice (flag)`).
    pub session_text: String,
}

/// bn-z8rh: the recorded flows of `hops`, in order, for `flow_ids`.
#[must_use]
pub fn hop_flow_ids(hops: &[SentHop]) -> Vec<u64> {
    hops.iter().filter_map(|h| h.flow).collect()
}

/// `teapot requests send`.
#[derive(Debug)]
pub struct RequestsSend;

impl Command for RequestsSend {
    type Args = RequestsSendArgs;
    type Output = RequestSent;
    const SPEC: CommandSpec = CommandSpec::new("requests.send", "Send a new request", "sent")
    .needs_engine("sends through a running engine, which applies the scope, the pass and the request ceiling")
        .about(
            "Sends a request that was never captured: `requests send POST \
             https://app.example.test/api/items --body '{\"qty\":1}'`. It is \
             originated traffic: the destination, and every host the request \
             names, must be in scope (an empty scope refuses everything) and \
             the pass must allow it; one unit of the requests ceiling is spent. \
             The result is a new flow with origin `replay` and no parent. \
             Default headers, and only these: `Host` (from the URL; the port \
             only when it is not the scheme's default), `User-Agent: \
             teapot/<version>` unless you set one, `Content-Length` when there \
             is a body. Nothing else is added: no Accept, no Connection, no \
             Accept-Encoding. `--header`, `--body` and `--set` edit that \
             request; --body is text, @FILE or - for standard input. \
             `--raw-file FILE` writes the file's bytes exactly, with no \
             correction, to the scheme, host and port of the URL; a Host \
             header inside the bytes is checked against scope like any other \
             name, and the global `--raw` (unescaped output) is a different \
             flag. `--http1` forces HTTP/1.1; `--http2` offers HTTP/2 over TLS \
             with HTTP/1.1 fallback, and the two flags are mutually exclusive. \
             Raw bytes are HTTP/1 and cannot be combined with `--http2`. \
             `--follow N` follows up to N redirects, each checked. \
             `--timeout SECS` bounds the wait for the response. `--dry-run` \
             shows the command input and what scope would say (`would_refuse`), and sends \
             nothing and spends nothing; the pass is not consulted. If the connection is lost \
             after the request was written, or an alternate transport may have emitted it, the outcome is unknown (exit 2, reason \
             `outcome-unknown`) and the request is never sent again; a send cut by a \
             stop exits 4 with the stop's reason, also when the stop fell before a \
             redirect hop (the message says how many requests were sent and names the \
             flows); a redirect hop that scope or the \
             pass refuses leaves the first result with a warning, exit 0. Needs a running engine. Recorded in \
             the audit log.\n\n\
             Edits:\n\
             --set LOCATION:PATH=VALUE edits the request (repeatable). Locations:\n  \
             json:items[0].qty=-1    a value in a JSON body; the path must exist\n  \
             form:name=value         a field of a urlencoded body\n  \
             query:page=2            a query parameter\n  \
             cookie:session=abc      a cookie in the Cookie header\n  \
             path:=/v2/items         the path of the target (the query is kept)\n  \
             method:=PUT             the method\n  \
             header:Name=value       same as --header\n\
             (also json+:, json-:, form-:, query-:, cookie-:; a value starting with \
             @ is a file, @@ a literal @). Edits apply in this order: --body, each \
             --set, each --header.\n\n\
             Sessions:\n\
             --session NAME sends the request as that session: its cookies, and \
             its headers only to the origins it names. `--session anon` sends with NO \
             credentials: Cookie, Authorization and every extra header name any \
             session declares are removed. `--session none` sends no session at all. Without --session the project default (`teapot sessions use`) \
             applies, then none: PASS --session EXPLICITLY, so the result does not \
             depend on what the project default is. The result names the session \
             used and where the choice came from (`session.source`: flag, default, \
             none) and the names of headers the origin rule kept off (`withheld`; \
             never a value). A paused session exits 4 (session-paused), an unknown \
             one exits 1 (no-such-session).\n\n\
             CSRF refresh:\n\
             Without a named session, a field of the request whose value a \
             recorded GET page of the same origin held (a token name, or a value \
             shaped like a token) is refreshed first, as `flows replay` does: the \
             page is fetched again (one more request, same checks, tagged \
             csrf-source), a field whose value changed takes the new value and \
             one that did not is left alone, and the cookies the page set or \
             deleted for this origin go into one jar with the request's own \
             cookies. A recorded pair has no provenance, so it is taken as \
             host-only with Path=/; the same name set on another path is another \
             cookie and both are sent, the longer path first. A named session \
             gives exact cookie identity. The result's `csrf` names \
             the fields and the page, never a value. A page that gives no usable \
             token (it cannot be fetched, is not a whole 2xx HTML or JSON page, or \
             lacks a token it held) fails closed: nothing else is sent (exit 4, \
             the refusal's reason or csrf-not-refreshed). `--dry-run` lists the GET it would send. \
             `--no-refresh` sends the fields as given; raw bytes are never \
             refreshed.\n\n\
             References (for a caller that must learn what happened if the reply is lost):\n\
             --ref REF names the send with a reference of your own: 1 to 128 bytes of \
             A-Z a-z 0-9 . _ : -, unique in the project. It is recorded in the project \
             before anything is admitted or dialled, with each step as it happens \
             (refused, dispatching, then completed or failed with every hop's flow). \
             A session with a CSRF source may fetch its token before the send is \
             admitted; a crash there reads uncertain with the dial not started. A second send \
             with the same reference is refused before it is admitted (exit 4, \
             `ref-in-use`) and sends nothing, so a retry under one reference never sends \
             twice. If the reply is lost, `teapot requests lookup REF` says what became \
             of it, also after an engine restart or with the engine stopped: recover \
             with the lookup, never by sending again. Each flow the send records is \
             tagged `send-ref:REF`. The reference is not a secret: the audit log keeps \
             it as typed. `--run RUN` groups this send with other durable referenced \
             work and requires --ref; `runs show RUN --json` returns the current \
             membership and receipt-backed aggregate. Runs have no close operation, so \
             later members change later snapshots. A CSRF source fetch is charged to \
             this send. If this standalone send wins an automatic login turn under \
             --run, the login is a separate deterministic job member of the run; \
             waiters do not share its cost. Without --run, login steps keep their \
             existing shared accounting. `--dry-run` records nothing and does not use \
             the reference.",
        )
        .mutating()
        .sends()
        .args(&[
            ArgHint::positional("method").value_name("METHOD"),
            ArgHint::flag("session").value_name("NAME|anon|none").words(&["anon", "none"]),
            ArgHint::positional("url")
                .redact(Redaction::Url)
                .value_name("URL")
                .hint(ValueHint::Url),
            ArgHint::flag("header")
                .redact(Redaction::Header).short('H').value_name("NAME: VALUE"),
            ArgHint::flag("body")
                .redact(Redaction::Body).value_name("TEXT|@FILE|-")
                .path(PathForm::AtFile),
            ArgHint::flag("set")
                .redact(Redaction::Set).value_name("LOCATION:PATH=VALUE")
                .path(PathForm::SetAtFile),
            ArgHint::flag("http1"),
            ArgHint::flag("http2"),
            ArgHint::flag("raw_file")
                .value_name("FILE")
                .hint(ValueHint::FilePath)
                .path(PathForm::File),
            ArgHint::flag("follow").value_name("N"),
            ArgHint::flag("timeout").value_name("SECS"),
            // bn-1gah: the caller's own opaque key, kept as typed.
            ArgHint::flag("ref").redact(Redaction::Kept).value_name("REF"),
            ArgHint::flag("run")
                .redact(Redaction::Kept)
                .value_name("RUN"),
            ArgHint::flag("no_refresh"),
        ])
        .columns(&[
            "flow",
            "status",
            "destination",
            "request_bytes",
            "request_representation",
            "version",
            "session_text",
        ])
        .examples(&[
            Example::new("A GET", "teapot requests send GET https://app.example.test/health"),
            Example::new(
                "A POST with a JSON body",
                "teapot requests send POST https://app.example.test/api/items \
                 --header 'Content-Type: application/json' --body '{\"qty\":1}'",
            ),
            Example::new(
                "A body from a file, one field changed",
                "teapot requests send POST https://app.example.test/api/items \
                 --body @item.json --set json:qty=2",
            ),
            Example::new(
                "As a session",
                "teapot requests send GET https://app.example.test/account --session alice",
            ),
            Example::new(
                "Exact bytes from a file",
                "teapot requests send --raw-file ./smuggle.http https://app.example.test",
            ),
            Example::new(
                "See the request first",
                "teapot requests send GET https://app.example.test/health --dry-run",
            ),
            Example::new(
                "With a reference of your own, to look it up if the reply is lost",
                "teapot requests send POST https://app.example.test/api/items --body '{\"qty\":1}' --ref order-7",
            ),
            Example::new(
                "Group referenced work for one aggregate lookup",
                "teapot requests send GET https://app.example.test/health --ref health-1 --run nightly-2026-11-25",
            ),
        ])
        .workflow(&[
            Example::new(
                "Put the target in scope (an empty scope refuses it)",
                "teapot scope add app.example.test",
            ),
            Example::new(
                "Preview the request",
                "teapot requests send POST https://app.example.test/api/items --body '{\"qty\":1}' --dry-run --json",
            ),
            Example::new(
                "Send it",
                "teapot requests send POST https://app.example.test/api/items --body '{\"qty\":1}' --json",
            )
            .output(
                r#"{"sent":{"dry_run":false,"destination":"https://app.example.test:443","request":"POST /api/items HTTP/1.1\r\n...","request_bytes":172,"flow":431,"flow_ids":[431],"status":201,"hops":[{"flow":431,"outcome":"complete","status":201,...}]},"advice":[...]}"#,
            ),
            Example::new("Read the flow it made", "teapot flows show 431"),
            Example::new("Compare two sends", "teapot flows diff 430 431"),
            Example::new(
                "A reply that may be lost: send with a reference of your own",
                "teapot requests send POST https://app.example.test/api/items --body '{\"qty\":1}' --ref order-7 --json",
            ),
            Example::new(
                "The reply was lost: look it up, never send again",
                "teapot requests lookup order-7 --json",
            ),
        ]);
}

/// Arguments of `teapot requests lookup`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct RequestsLookupArgs {
    /// The reference a `requests send --ref` was given.
    #[serde(rename = "ref")]
    pub reference: String,
}

/// One flow of a referenced send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LookupFlow {
    /// The flow's ID.
    pub flow: u64,
    /// Its place in the send: 0 for the first request, 1 for the first
    /// redirect hop, ...; null when the completed record does not name it
    /// and it is known only by its tag (a send cut short; or, when the
    /// answer was logged-out and the request was sent once more after a
    /// login, the first try: the record names the retry's hops).
    pub hop: Option<u32>,
    /// What the send recorded for that hop: `complete`, `unknown` (bytes
    /// were written or an alternate transport may have emitted the request,
    /// and no complete response came) or `stopped`; null when the send did
    /// not get as far as recording it.
    pub outcome: Option<String>,
    /// How it is known: `record` (the completed send named it) or `tag`
    /// (the flow carries `send-ref:REF`; what a send cut short left).
    pub source: String,
    /// False when the flow is no longer in the store (deleted).
    pub present: bool,
    /// The flow's state now (`complete`, `interrupted`, `live`); null when
    /// it is not present.
    pub state: Option<String>,
    /// Its response status; null when there is none.
    pub status: Option<u16>,
}

/// What the project holds about a referenced send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LookupEvidence {
    /// The last transition recorded: `recorded` (before admission),
    /// `dispatching` (admitted; the dial may have started), `refused`,
    /// `completed` or `failed`.
    pub last_recorded: String,
    /// When the reference was recorded (RFC 3339).
    pub recorded_at: String,
    /// When it was admitted; null when it never was.
    pub dispatching_at: Option<String>,
    /// When it was refused, completed or failed; null when none was
    /// recorded.
    pub ended_at: Option<String>,
    /// Units of the request ceiling it was admitted for (0 or 1).
    pub units_admitted: u64,
    /// Units its requests used, one per flow (redirect hops and a retry
    /// after a login included; a login's own steps are not counted here);
    /// null until completed or failed.
    pub units_used: Option<u64>,
    /// `not-started` (nothing was dialled), `may-have-started` (admitted,
    /// and no flow shows a connection), `started` (a connection was made or
    /// tried).
    pub dial: String,
    /// The engine instance that held the send.
    pub engine: String,
    /// True when that engine instance is the one running for the project
    /// now; null when teapot cannot tell.
    pub engine_running: Option<bool>,
}

/// The pass a referenced operation's units were debited against (bn-6e58).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LookupPass {
    /// The pass's id.
    pub id: String,
    /// The pass file; its ledger is beside it.
    pub path: String,
    /// The digest the first debit was decided under; null when there was
    /// none.
    pub digest: Option<String>,
}

/// One hallpass debit of a referenced operation, checked against the ledger
/// (bn-6e58).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LookupCharge {
    /// The zero-based request/debit ordinal within the referenced operation.
    /// Request lookups use send-hop order; job lookups use originated-request
    /// order.
    pub hop: u64,
    /// The exact hallpass caller reference for this debit. Its grammar is
    /// specific to the command that created the debit.
    pub reference: String,
    /// The ledger sequence: as recorded, or the receipt's when the operation
    /// record did not get to name it; null when unknown.
    pub sequence: Option<u64>,
    /// The pass digest of the debit; null when unknown.
    pub digest: Option<String>,
    /// Units debited: as recorded, or the receipt's when the operation record
    /// did not get to name it; null when unknown.
    pub amount: Option<u64>,
    /// The `requests` units the receipt shows for this debit, when it is
    /// found once with a single `requests` charge; null otherwise (absent,
    /// ambiguous, unreadable, another counter or several charges).
    /// `units.charged` is the sum of these.
    pub receipt_amount: Option<u64>,
    /// The target stored with the debit (`ADDR:PORT/PROTO`); null when none
    /// was stored (for example, the destination was a host name).
    pub target: Option<String>,
    /// True when the operation record names this debit; false when only the
    /// ledger shows it (the record was cut short after hallpass recorded it).
    pub recorded: bool,
    /// What hallpass's receipts say of the reference: `found` (exactly one
    /// debit), `absent` (none in the ledger's history), `ambiguous` (more
    /// than one) or `error` (the pass, the ledger or the witness could not
    /// be checked).
    pub receipt: String,
    /// The ledger sequences of the matching receipts (at most 64).
    pub matches: Vec<u64>,
}

/// Units of a referenced operation (bn-6e58).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LookupUnits {
    /// Units the ledger charged to the operation: the sum of the receipts'
    /// `receipt_amount` over its debits that hallpass's receipts show
    /// exactly once. Never taken from teapot's own row, the pass's totals or
    /// the project's counters; null when a receipt could not be read or is
    /// ambiguous, or a found receipt has no single `requests` amount.
    pub charged: Option<u64>,
    /// Units its requests used (requests that left, or may have left, one
    /// per flow), from the operation record; null while the record does not
    /// say (in progress, or cut short after admission).
    pub used: Option<u64>,
    /// Charged and not used (a debit whose request was never written);
    /// null when either is unknown.
    pub unused: Option<u64>,
}

/// What a referenced operation was charged, verified against the hallpass ledger
/// at lookup time (bn-6e58).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LookupAccounting {
    /// True only when every debit the operation recorded has exactly one
    /// matching receipt in the ledger with the same sequence, digest and
    /// amount, the ledger holds no debit for the reference that the record lacks,
    /// and the record is final. False means the charge is NOT established:
    /// do not take `units.charged` as the operation's cost; `why` says what is
    /// missing.
    pub established: bool,
    /// The reason when not established: `no-pass` (the project had no pass:
    /// nothing was charged), `not-metered` (the pass sets no `requests`
    /// ceiling: nothing was charged), `not-dedicated` (the operation's units
    /// were not recorded per reference), `receipt-error` (the pass, its
    /// ledger or the witness could not be checked), `receipt-ambiguous`
    /// (a reference occurs more than once), `receipt-absent` (a recorded
    /// debit is not in the ledger), `digest-differs`, `charge-differs` (the
    /// receipt's sequence, counter or amount differs from the record),
    /// `record-invalid` (a stored job debit is outside its deterministic
    /// project/job/ordinal namespace, duplicated, or beyond its
    /// durable high-water),
    /// `record-incomplete` (the operation has no recorded end, or the ledger
    /// holds a debit of it the record lacks). Null when established.
    pub why: Option<String>,
    /// One sentence: what the ledger shows.
    pub message: String,
    /// The pass the debits were made against; null when none.
    pub pass: Option<LookupPass>,
    /// The operation's debits, first first.
    pub charges: Vec<LookupCharge>,
    /// Charged, used and unused units.
    pub units: LookupUnits,
}

/// `requests lookup`: what became of the send with this reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SendLookup {
    /// The reference, as given.
    #[serde(rename = "ref")]
    pub reference: String,
    /// `refused` (no byte of the request was written to the target; see
    /// `reason`), `completed` (every hop answered and is in `flows`),
    /// `failed` (admitted and dialled, and the exchange did not complete:
    /// bytes may have reached the target, so do not assume it was not
    /// processed; see `reason` and `flows`), `in-progress` (the running
    /// engine is sending it now) or `uncertain` (the send ended with no end
    /// recorded: its engine stopped, or its caller went away: read
    /// `evidence` and `flows`; teapot does not guess). A reference never
    /// recorded is the error `unknown-ref`, never a state. Every state
    /// exits 0: read this field, not the exit code.
    pub state: String,
    /// The stable reason of a `refused` send (`out-of-scope`,
    /// `connect-failed`, ...) or a `failed` one (`outcome-unknown`,
    /// `stopped`); null otherwise.
    pub reason: Option<String>,
    /// One sentence: what is known.
    pub message: String,
    /// The flows of the send, first first: the completed send's hops, then
    /// any other flow tagged `send-ref:REF`.
    pub flows: Vec<LookupFlow>,
    /// Times, units, the dial and the engine.
    pub evidence: LookupEvidence,
    /// bn-6e58: what the hallpass ledger charged the send, checked against
    /// its receipts now.
    pub accounting: LookupAccounting,
}

/// `teapot requests lookup` (bn-1gah).
#[derive(Debug)]
pub struct RequestsLookup;

impl Command for RequestsLookup {
    type Args = RequestsLookupArgs;
    type Output = SendLookup;
    const SPEC: CommandSpec = CommandSpec::new(
        "requests.lookup",
        "Look up a send by its reference",
        "lookup",
    )
    .about(
        "Says what became of the `requests send --ref REF` with this reference, from \
         the project's store alone: it never sends, never replays, and works with the \
         engine stopped and after a restart. This, not sending again, is how a caller \
         whose reply was lost recovers. `state` is one of: `refused` (no byte of the \
         request was written to the target; after admission the connection may have \
         reached it; `reason` says why), `completed` (every hop answered; `flows` holds \
         every hop's flow and outcome, first first), `failed` (admitted and dialled, and \
         the exchange did not complete: the peer closed, a timeout, a reset or a stop; \
         bytes of the request may have reached the target, so do not assume it was not \
         processed; `reason` says why and `flows` has the flow), `in-progress` (the \
         running engine is sending it now), `uncertain` (the send ended with no end \
         recorded: its engine stopped, or its caller went away mid-send: `evidence` \
         says what was recorded and when, whether it was admitted, whether the dial \
         started, and `flows` lists every committed flow tagged `send-ref:REF`; bytes \
         may have reached the target, and teapot does not guess). Every state the \
         lookup finds exits 0 with the full result, `uncertain` and `failed` too: read \
         `state`, not the exit code, to learn what happened. A reference that was \
         never recorded exits 1 with reason `unknown-ref`: nothing was sent under it, \
         because the reference is recorded before anything is admitted. A malformed \
         reference exits 1 with reason `invalid-ref`. \
         `accounting` says what the hallpass ledger charged the send, checked against \
         hallpass's receipts at the time of the lookup (read-only, offline too): each \
         request of a referenced send is its own debit under a reference derived from \
         REF, so `charges` lists every debit with its ledger sequence and what the \
         receipts say, and `units` gives `charged` (from the receipts only, never from \
         teapot's own record, the pass's totals or the project's counters), `used` \
         (from the send's record) and `unused`. `established: true` means every debit \
         the send recorded is in the ledger exactly once with the same sequence, \
         digest and amount, the ledger holds no other debit of it, and the send has \
         ended. `established: false` means the charge is NOT established: do not \
         treat `units.charged` as the send's cost; `why` names what is missing \
         (`no-pass`, `not-metered`, `not-dedicated`, `receipt-error`, \
         `receipt-ambiguous`, `receipt-absent`, `digest-differs`, `charge-differs`, \
         `record-invalid`, `record-incomplete`) and `message` says it in words. A CSRF source fetch \
         is in this send's accounting. Login steps are separate: under `--run`, the login-turn \
         winner is its own job member; without `--run`, login keeps shared accounting.",
    )
    .args(&[ArgHint::positional("ref")
        .redact(Redaction::Kept)
        .value_name("REF")])
    .columns(&["flow", "hop", "outcome", "source", "present", "state", "status"])
    .rows_field("flows")
    .facts_as_lines()
    .examples(&[Example::new(
        "What became of the send with reference order-7",
        "teapot requests lookup order-7",
    )])
    .workflow(&[
        Example::new(
            "Send with a reference of your own",
            "teapot requests send POST https://app.example.test/api/items --body '{\"qty\":1}' --ref order-7 --json",
        ),
        Example::new(
            "The reply was lost: look it up (never send again to find out)",
            "teapot requests lookup order-7 --json",
        )
        .output(
            r#"{"lookup":{"ref":"order-7","state":"completed","reason":null,"message":"...","flows":[{"flow":431,"hop":0,"outcome":"complete","source":"record","present":true,"state":"complete","status":201}],"evidence":{"last_recorded":"completed",...},"accounting":{"established":true,"why":null,"charges":[{"hop":0,"reference":"teapot/<project-id>/order-7","sequence":12,"receipt":"found",...}],"units":{"charged":1,"used":1,"unused":0},...}}}"#,
        ),
        Example::new("Read the flow it made", "teapot flows show 431"),
    ]);
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::registry::{CommandInfo, Effect};

    #[test]
    fn sent_hop_json_exposes_unknown_physical_byte_count_explicitly() {
        let mut value = serde_json::to_value(SentHop {
            flow: Some(7),
            destination: "https://app.example.test:443".to_owned(),
            outcome: "unknown".to_owned(),
            state: "interrupted".to_owned(),
            status: None,
            length: None,
            sent_bytes: 0,
            sent_bytes_known: false,
            elapsed_ms: 3,
            location: None,
            tags: vec!["request-sent-wire-unknown".to_owned()],
            backend: Some("impersonate".to_owned()),
        })
        .expect("serialize sent hop");
        assert_eq!(value["sent_bytes"], 0);
        assert_eq!(value["sent_bytes_known"], false);
        value
            .as_object_mut()
            .expect("sent hop object")
            .remove("sent_bytes_known");
        let old: SentHop = serde_json::from_value(value).expect("old sent hop JSON");
        assert!(
            !old.sent_bytes_known,
            "mixed-version evidence degrades to unknown"
        );
    }

    #[test]
    fn old_request_sent_json_degrades_request_representation_to_unknown() {
        let old = json!({
            "dry_run": true,
            "destination": "https://app.example.test:443",
            "request": "GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
            "request_bytes": 46,
            "flow": null,
            "status": null,
            "hops": [],
            "would_refuse": null,
            "session": {"name": null, "source": "none"},
            "withheld": null,
            "csrf": null,
            "relogin": null,
            "session_text": "session  none (none)"
        });
        let decoded: RequestSent = serde_json::from_value(old).expect("old request reply");
        assert_eq!(
            decoded.request_representation,
            super::super::flows::RequestRepresentation::Unknown
        );
        // bn-z8rh: a reply from before `flow_ids` reads as no flows.
        assert_eq!(decoded.flow_ids, [] as [u64; 0]);
        let current = serde_json::to_value(decoded).expect("current request reply");
        assert_eq!(current["request_representation"], "unknown");
        assert_eq!(current["flow_ids"], json!([]));
    }

    /// bn-z8rh: `flow_ids` is the recorded hops in order; a hop with no
    /// recorded flow keeps its record but has no ID.
    #[test]
    fn flow_ids_list_the_recorded_hops_in_order() {
        let hop = |flow| SentHop {
            flow,
            destination: "https://app.example.test:443".to_owned(),
            outcome: "complete".to_owned(),
            state: "complete".to_owned(),
            status: Some(302),
            length: Some(0),
            sent_bytes: 40,
            sent_bytes_known: true,
            elapsed_ms: 1,
            location: None,
            tags: Vec::new(),
            backend: None,
        };
        assert_eq!(hop_flow_ids(&[]), [] as [u64; 0]);
        assert_eq!(
            hop_flow_ids(&[hop(Some(7)), hop(None), hop(Some(9))]),
            [7, 9]
        );
    }

    #[test]
    fn a_reference_is_checked_and_the_error_says_what_to_type() {
        for ok in ["a", "order-7", "scourge:run.1_2", &"x".repeat(MAX_REF)] {
            check_ref(ok).unwrap_or_else(|e| panic!("{ok}: {e:?}"));
        }
        for bad in [
            "",
            "a b",
            "a/b",
            "é",
            "a\u{1b}[2J",
            &"x".repeat(MAX_REF + 1),
        ] {
            let e = check_ref(bad).expect_err(bad);
            assert_eq!(e.reason(), "invalid-ref", "{bad}");
            assert!(e.fix().is_some_and(|f| f.contains("--ref")), "{bad}");
            assert!(!e.message().contains('\u{1b}'), "{bad}");
        }
    }

    #[test]
    fn a_run_uses_the_reference_grammar_and_requires_a_reference() {
        check_run_ref(Some("nightly-7"), Some("scan-7")).expect("valid pair");
        let malformed_ref =
            check_run_ref(Some("nightly-7"), Some("scan/7")).expect_err("ref grammar");
        assert_eq!(malformed_ref.reason(), "invalid-ref");
        let missing = check_run_ref(Some("nightly-7"), None).expect_err("needs ref");
        assert_eq!(missing.reason(), "run-requires-ref");
        assert!(missing.fix().is_some_and(|fix| fix.contains("--ref")));
        let malformed = check_run_ref(Some("nightly/7"), Some("scan-7")).expect_err("grammar");
        assert_eq!(malformed.reason(), "invalid-run");
    }

    /// The lookup reads only and sends nothing, so it is in the passive
    /// checks' read-only set and in no containment case.
    #[test]
    fn the_lookup_is_read_only_and_sends_nothing() {
        assert_eq!(RequestsLookup::SPEC.effect, Effect::ReadOnly);
        const {
            assert!(!RequestsLookup::SPEC.sends);
            assert!(RequestsLookup::SPEC.runs_offline());
            assert!(RequestsSend::SPEC.sends);
        }
    }

    /// The reference is the caller's opaque key, not a secret: the audit
    /// row keeps it as typed, beside the redacted URL.
    #[test]
    fn the_audit_row_keeps_the_reference_as_typed() {
        let send = CommandInfo::of::<RequestsSend>().expect("send");
        let row = send.for_record(&json!({
            "method": "GET",
            "url": "http://127.0.0.1:1/x?token=T1",
            "ref": "order-7",
            "run": "nightly-7",
        }));
        assert_eq!(row["ref"], "order-7", "{row:#}");
        assert_eq!(row["run"], "nightly-7", "{row:#}");
        assert_ne!(row["url"], "http://127.0.0.1:1/x?token=T1", "{row:#}");
        let lookup = CommandInfo::of::<RequestsLookup>().expect("lookup");
        assert_eq!(
            lookup.for_record(&json!({"ref": "order-7"})),
            json!({"ref": "order-7"})
        );
    }
}
