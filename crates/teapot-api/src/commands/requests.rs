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
}

/// One request of a send: the first, or a followed redirect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SentHop {
    /// The new flow's ID; null when nothing was recorded.
    pub flow: Option<u64>,
    /// Where it went: `scheme://host:port`.
    pub destination: String,
    /// `complete` (the whole response was read), `unknown` (bytes were
    /// written but no complete response came; the server may have acted) or
    /// `stopped` (a stop cut it).
    pub outcome: String,
    /// The flow's state: `complete`, `interrupted`, ...
    pub state: String,
    /// The response status; null when there is none.
    pub status: Option<u16>,
    /// The response body length in bytes when known.
    pub length: Option<u64>,
    /// Bytes written to the server.
    pub sent_bytes: u64,
    /// Milliseconds from the first write to the end of the response.
    pub elapsed_ms: u64,
    /// The `Location` header of a redirect, when it has one. Server data.
    pub location: Option<String>,
    /// Tags the flow carries (`outcome-unknown`, `host-noncanonical`).
    pub tags: Vec<String>,
}

/// What scope would say to a request: the refusal a send would meet first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WouldRefuse {
    /// The stable reason, such as `out-of-scope`.
    pub reason: String,
    /// The refusal's message.
    pub message: String,
    /// The command that fixes it, when there is one.
    pub fix: Option<String>,
}

/// `requests send`: what was sent, or with `--dry-run` what would be.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RequestSent {
    /// True when nothing was sent (`--dry-run`).
    pub dry_run: bool,
    /// Where it goes: `scheme://host:port`.
    pub destination: String,
    /// The request as written to the wire (head and body), lossy text.
    /// With `--raw-file` these are the file's bytes.
    pub request: String,
    /// Bytes in that request.
    pub request_bytes: u64,
    /// The flow of the first request; null for `--dry-run`.
    pub flow: Option<u64>,
    /// The final response's status; null for `--dry-run` or no response.
    pub status: Option<u16>,
    /// What each request got, first to last; empty for `--dry-run`.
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
    /// What CSRF tracking did (bn-1143); null when nothing.
    pub csrf: Option<super::sessions::CsrfUsed>,
    /// bn-k64x: what was done about a logged-out answer (a login, a retry,
    /// a pause); null when no answer was logged-out.
    pub relogin: Option<super::sessions::ReloginUsed>,
    /// The session line for text output (`session  alice (flag)`).
    pub session_text: String,
}

/// `teapot requests send`.
#[derive(Debug)]
pub struct RequestsSend;

impl Command for RequestsSend {
    type Args = RequestsSendArgs;
    type Output = RequestSent;
    const SPEC: CommandSpec = CommandSpec::new("requests.send", "Send a new request", "sent")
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
             flag. `--follow N` follows up to N redirects, each checked. \
             `--timeout SECS` bounds the wait for the response. `--dry-run` \
             shows the request and what scope would say (`would_refuse`), and sends \
             nothing and spends nothing; the pass is not consulted. If the connection is lost \
             after the request was written, the outcome is unknown (exit 2, reason \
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
             one exits 1 (no-such-session).",
        )
        .mutating()
        .sends()
        .args(&[
            ArgHint::positional("method").value_name("METHOD"),
            ArgHint::flag("session").value_name("NAME|anon|none"),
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
            ArgHint::flag("raw_file")
                .value_name("FILE")
                .hint(ValueHint::FilePath)
                .path(PathForm::File),
            ArgHint::flag("follow").value_name("N"),
            ArgHint::flag("timeout").value_name("SECS"),
        ])
        .columns(&[
            "flow",
            "status",
            "destination",
            "request_bytes",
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
                r#"{"sent":{"dry_run":false,"destination":"https://app.example.test:443","request":"POST /api/items HTTP/1.1\r\n...","request_bytes":172,"flow":431,"status":201,"hops":[{"flow":431,"outcome":"complete","status":201,...}]},"advice":[...]}"#,
            ),
            Example::new("Read the flow it made", "teapot flows show 431"),
            Example::new("Compare two sends", "teapot flows diff 430 431"),
        ]);
}
