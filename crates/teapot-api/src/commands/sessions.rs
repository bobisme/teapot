//! `sessions create|list|show|set|use|remove`: types (plan 7.1, 9.3, 13).
//!
//! A session is a named identity: a cookie jar, extra headers, credential
//! secrets and the origins its headers and secrets may go to. Values live
//! in `project.db`; `config.toml` holds only names (the login macro, the
//! logged-out rule, the header names, and `[sessions] default`).
//!
//! # Values stay out of argv, output and the audit log
//!
//! `create --cookie NAME=VALUE`, `--header 'NAME: VALUE'` and
//! `--secret NAME=VALUE` take a value that is a credential. A value given
//! on the command line is visible in the process list and the shell
//! history, so each of the three also reads it from a file or from
//! standard input: `--cookie sid=@sid.txt` reads the file, `--cookie sid=-`
//! reads standard input (once per command). The CLI reads the file or the
//! input in the caller's process ([`resolve_input`]), so a running engine
//! gets the text and not the path. The three arguments are secret
//! arguments: the audit log records `{"secret": "cookie"}` and never the
//! value, whichever way it was given. No result, error or advice of any
//! command here carries a value except `show --values`.
//!
//! # Conventions `sessions capture` follows (bn-17hn)
//!
//! - The session is the first word after the verb (`sessions capture
//!   <name>`), a name checked like `create`'s.
//! - A session is made with `--origin` (repeatable) and refused when it
//!   would hold a header or secret that no origin lets it send.
//! - A result is a [`SessionWritten`] (what was stored, never a value) and
//!   `--dry-run` shows it without writing.
//! - A credential value is read with [`resolve_input`] (`@file`, `-`).
//! - A not-yet-existing session is `no-such-session` (exit 1) with the
//!   fix `teapot sessions list`; an existing one is `session-exists`.
//!
//! Handlers: `teapot-engine::commands::sessions`. `sessions capture` is
//! `sessions_capture.rs` (bn-17hn), `sessions check` is `sessions_check.rs`
//! (bn-2pcb).
//!
//! Owner: bn-4rt6 (M4, notes/m4-layout.md).

use std::fmt::Write as _;
use std::io::Read;
use std::path::Path;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::registry::{
    ArgHint, Command, CommandError, CommandSpec, Destructive, Example, Redaction, Secret, ValueHint,
};

/// The name of `sessions create` in the registry.
pub const CREATE: &str = "sessions.create";

/// Most bytes a credential value read from a file or standard input may
/// have (the largest the store keeps is a 64 KiB secret).
pub const MAX_VALUE_BYTES: usize = 64 * 1024;

// ---- What a sending command reports (bn-2ife) ---------------------------------

/// Where a sending command's session came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SessionSource {
    /// `--session` on this command (`anon` included).
    Flag,
    /// The project default (`sessions use`, `[sessions] default`).
    Default,
    /// Neither: the request went without a session.
    None,
}

impl SessionSource {
    /// The word JSON and text show.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Flag => "flag",
            Self::Default => "default",
            Self::None => "none",
        }
    }
}

/// The session a send used and why: in every result of a command that
/// sends (`session: { name, source }`). Never a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionUsed {
    /// The session's name, `anon` for `--session anon`; null when the
    /// request went with no session.
    pub name: Option<String>,
    /// Where the choice came from.
    pub source: SessionSource,
}

impl SessionUsed {
    /// One line for text output: `session  alice (flag)`.
    #[must_use]
    pub fn line(&self) -> String {
        format!(
            "session  {} ({})",
            self.name.as_deref().unwrap_or("none"),
            self.source.as_str()
        )
    }
}

/// What the session's origin rule kept off the request: names, never values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WithheldHeaders {
    /// The header names (and `{{secret}}` carriers) that were left off at
    /// least one request of the send.
    pub names: Vec<String>,
    /// Always `session-origin`: the destination is not one of the session's
    /// origins.
    pub reason: String,
}

/// A CSRF token a send replaced: where, by name, never the value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CsrfEditUsed {
    /// The name as the request wrote it.
    pub name: String,
    /// `form`, `header`, `json` or `query`.
    pub location: String,
    /// `name` when the name is a token name, `changed` when only the value
    /// changing between the recorded page and the page fetched again
    /// recognised it; null for a session's own refresh.
    #[serde(default)]
    pub recognised: Option<String>,
}

/// What CSRF tracking did in a send; null in a result when it did
/// nothing. Never a token value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CsrfUsed {
    /// Tokens replaced, in order.
    pub refreshed: Vec<CsrfEditUsed>,
    /// The source page flow fetched first, if one was.
    pub fetched: Option<u64>,
    /// `unknown-source` or `not-refreshed` when a token could not be
    /// refreshed.
    pub note: Option<String>,
    /// With `not-refreshed`, why, when it is known: `source-logged-out`
    /// (the source page's answer was logged out), `turn-wait-expired` (no
    /// turn on the source page's host in time) or `csrf-turn-held`. Alone,
    /// without `not-refreshed`: `sign-in-source` (the token's source is the
    /// sign-in form and the request had no signed-in `Referer`, so the sign-in
    /// page was fetched). Absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// What the relogin after a logged-out source answer did (the login's
    /// action word, as `relogin.action`). Absent when there was none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relogin: Option<String>,
    /// Tokens learned from the responses.
    pub learned: u64,
    /// A replay without a named session: the origin of the page the
    /// tokens came from (`scheme://host[:port]`, never a path or a query);
    /// null for a session's refresh and for `origin-mismatch`.
    #[serde(default)]
    pub source_origin: Option<String>,
    /// The recorded flow that held the old values: open it in the project's
    /// history for the page's path. Null for a session's refresh.
    #[serde(default)]
    pub source_flow: Option<u64>,
    /// A dry run's history refresh: the method of the request it
    /// would send to the page first (`GET`). Absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_method: Option<String>,
    /// A dry run's history refresh: the request's fields the page
    /// held, which a fetch would compare (names, never values). Empty
    /// otherwise.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<CsrfEditUsed>,
    /// A history refresh: how many times the page was fetched (at
    /// most one before each copy: again only after a copy that used a token
    /// up). 0 for a session's refresh.
    #[serde(default)]
    pub fetches: u64,
    /// A history refresh: the copies it was run for (`--times`), 0
    /// for a session's refresh.
    #[serde(default)]
    pub copies: u64,
    /// A history refresh: the cookies the fetched page set
    /// (`Set-Cookie`, same origin, as the cookie jar keeps and sends them)
    /// that the request took. Names, never values.
    #[serde(default)]
    pub cookies: Vec<String>,
}

/// What the session sender did about a logged-out answer; null in
/// a result when no answer was logged-out. Names, words and flow IDs only,
/// never a cookie or secret value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReloginUsed {
    /// The flow whose answer matched the session's logged-out rule.
    pub logged_out_flow: Option<u64>,
    /// The rule that matched, as written.
    pub rule: String,
    /// What was done: `re-logged-in` (this send ran the login),
    /// `login-shared` (another send's login, or one already done since this
    /// request went, gave the new cookies), `login-failed` (the login ran
    /// and did not finish; the session is paused when its answers showed
    /// it), `login-stopped` (a stop or a refusal cut the login: nothing is
    /// paused), `paused` (logged out again straight after a login, or in a
    /// job with no login macro), `reported` (no login macro, or none that
    /// can run, outside a job: nothing was done).
    pub action: String,
    /// The session's login macro, when it has one.
    pub login: Option<String>,
    /// True when this send ran the login.
    pub ran: bool,
    /// The session's login generation after it (each login adds one).
    pub generation: u64,
    /// The flows of the login's steps, in order, when this send ran it.
    pub login_flows: Vec<u64>,
    /// The job the login ran in (the caller's, or one of kind `relogin`
    /// for a send outside a job).
    pub login_job: Option<u64>,
    /// True when the request was sent again with the new cookies.
    pub retried: bool,
    /// The flow of that second send.
    pub retry_flow: Option<u64>,
    /// Why it was not sent again: `state-changing` (only `GET` and `HEAD`
    /// are), `times` (`--times N`), `retried-once`, `login-failed`,
    /// `login-stopped`, `paused`, `no-login`.
    pub not_retried: Option<String>,
    /// The reason word of a login that did not finish.
    pub reason: Option<String>,
    /// True when the session is paused now.
    pub paused: bool,
}

impl ReloginUsed {
    /// One line for text output, after the session line:
    /// `relogin  logged-out (flow 12), re-logged-in (login-alice: flows 13, 14; generation 2), retried (flow 15)`.
    #[must_use]
    pub fn line(&self) -> String {
        let flows = |ids: &[u64]| {
            ids.iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut out = String::from("relogin  logged-out");
        if let Some(id) = self.logged_out_flow {
            let _ = write!(out, " (flow {id})");
        }
        let _ = write!(out, ", {}", self.action);
        match (&self.login, self.ran) {
            (Some(login), true) => {
                let _ = write!(
                    out,
                    " ({login}: flows {}; generation {})",
                    flows(&self.login_flows),
                    self.generation
                );
            }
            (Some(login), false) => {
                let _ = write!(out, " ({login}; generation {})", self.generation);
            }
            (None, _) => {}
        }
        if let Some(reason) = &self.reason {
            let _ = write!(out, " ({reason})");
        }
        if self.retried {
            out.push_str(", retried");
            if let Some(id) = self.retry_flow {
                let _ = write!(out, " (flow {id})");
            }
        } else if let Some(why) = &self.not_retried {
            let _ = write!(out, ", not retried: {why}");
        }
        if self.paused {
            out.push_str("; the session is paused");
        }
        out
    }
}

// ---- Results ------------------------------------------------------------------

/// One cookie of a session, never its value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CookieInfo {
    /// The cookie name.
    pub name: String,
    /// The domain it is for.
    pub domain: String,
    /// True when it goes to that exact host only.
    pub host_only: bool,
    /// The path it is for.
    pub path: String,
    /// When it expires (RFC 3339), or null for a session cookie.
    pub expires: Option<String>,
    /// True when it goes over HTTPS only.
    pub secure: bool,
    /// True when scripts in a page cannot read it.
    pub http_only: bool,
}

/// A cookie and its value (`show --values` only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CookieValue {
    /// The cookie name.
    pub name: String,
    /// The domain it is for.
    pub domain: String,
    /// The value. Sensitive.
    pub value: String,
}

/// A named value (`show --values` only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NamedValue {
    /// The header or secret name.
    pub name: String,
    /// The value. Sensitive.
    pub value: String,
}

/// The values of a session, shown only by `show --values`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionValues {
    /// Always true: the text below is credentials. Do not paste it into a
    /// report, a ticket or a chat.
    pub sensitive: bool,
    /// Cookie values.
    pub cookies: Vec<CookieValue>,
    /// Extra header values.
    pub headers: Vec<NamedValue>,
    /// Secret values.
    pub secrets: Vec<NamedValue>,
}

/// One session as `show` prints it: names, counts, origins and state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionInfo {
    /// The session name.
    pub name: String,
    /// True for the project's default session (`sessions use`).
    pub default: bool,
    /// `active`, or `paused` after a repeated logout.
    pub state: String,
    /// Why it is paused, when it is.
    pub paused_reason: Option<String>,
    /// bn-1upj: the flows that showed it was logged out (IDs only, as
    /// `sessions resume` lists them); empty when it is active.
    #[serde(default)]
    pub paused_evidence: Vec<u64>,
    /// `cookies-only` (no origins) or `headers-to-origins`.
    pub sends: String,
    /// The origins its headers and secrets may go to.
    pub origins: Vec<String>,
    /// The cookies, with domain and expiry and never a value.
    pub cookies: Vec<CookieInfo>,
    /// The names of its extra headers.
    pub headers: Vec<String>,
    /// The names of its secrets.
    pub secrets: Vec<String>,
    /// Exact hosts with a non-expired project clearance available to later
    /// sends. Host names only: cookie, client-hint and egress values are
    /// never exposed. Absent in responses from older engines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clearances: Option<Vec<String>>,
    /// How many CSRF tokens it tracks.
    pub csrf_tokens: u64,
    /// The macro that logs it in.
    pub login: Option<String>,
    /// The logged-out rule.
    pub logged_out: Option<String>,
    /// Logins run so far.
    pub logins: u64,
    /// When it was created (RFC 3339).
    pub created_at: String,
    /// When it last sent a request (RFC 3339), or null.
    pub last_used_at: Option<String>,
    /// The values, only with `--values`.
    pub values: Option<SessionValues>,
}

/// One row of `sessions list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionRow {
    /// The session name.
    pub name: String,
    /// True for the project's default session (`sessions use`).
    pub default: bool,
    /// `active` or `paused`.
    pub state: String,
    /// How many cookies the jar holds.
    pub cookies: u64,
    /// `cookies-only` (no origins) or `headers-to-origins`.
    pub sends: String,
    /// The origins its headers and secrets may go to.
    pub origins: Vec<String>,
    /// How many extra headers it has.
    pub headers: u64,
    /// How many secrets it has.
    pub secrets: u64,
    /// The macro that logs it in.
    pub login: Option<String>,
    /// The logged-out rule.
    pub rule: Option<String>,
    /// When it last sent a request (RFC 3339), or null.
    pub last_used: Option<String>,
    /// A paused session is logged out: an answer matched its logged-out
    /// rule and no login restored it. When the first flow that showed it
    /// was sent (RFC 3339); null for an active session, or when that flow
    /// is not in the store.
    #[serde(default)]
    pub logged_out_at: Option<String>,
    /// The flows that showed it logged out; empty for an active session.
    #[serde(default)]
    pub evidence: Vec<u64>,
    /// Why it is paused, in words; null for an active session.
    #[serde(default)]
    pub paused_reason: Option<String>,
}

/// What `create` and `set` stored. No values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionWritten {
    /// The session name.
    pub name: String,
    /// False for a dry run.
    pub saved: bool,
    /// `cookies-only` (no origins) or `headers-to-origins`.
    pub sends: String,
    /// The origins its headers and secrets may go to.
    pub origins: Vec<String>,
    /// How many cookies the jar holds.
    pub cookies: u64,
    /// The names of its extra headers.
    pub headers: Vec<String>,
    /// The names of its secrets.
    pub secrets: Vec<String>,
    /// The macro that logs it in.
    pub login: Option<String>,
    /// The logged-out rule.
    pub logged_out: Option<String>,
}

/// What `use` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DefaultChange {
    /// The default session now, or null when there is none.
    pub default: Option<String>,
    /// The default session before, or null.
    pub previous: Option<String>,
    /// Whether `config.toml` was written (false for a dry run or no change).
    pub saved: bool,
    /// The file.
    pub config: String,
}

/// What `remove` deleted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionRemoved {
    /// The session name.
    pub name: String,
    /// True for a dry run: nothing was removed.
    pub dry_run: bool,
    /// Cookies in the jar that go.
    pub cookies: u64,
    /// Extra header values that go.
    pub headers: u64,
    /// Secret values that go.
    pub secrets: u64,
    /// True when the `[sessions.<name>]` table of config.toml went too.
    pub declaration_removed: bool,
    /// True when it was the default session, so there is none now.
    pub default_cleared: bool,
}

// ---- create ---------------------------------------------------------------------

/// Arguments of `teapot sessions create`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct SessionsCreateArgs {
    /// The session name: letters, digits, `_` and `-`, at most 64 bytes
    /// (`anon`, `none` and `default` are reserved).
    pub name: String,
    /// An origin its headers and secrets may go to, such as
    /// `https://app.example.test` or `https://*.example.test`. Repeatable.
    #[serde(default)]
    pub origin: Vec<String>,
    /// A host the cookies of `--cookie` belong to (host-only, path `/`).
    /// Repeatable; needed with `--cookie`.
    #[serde(default)]
    pub domain: Vec<String>,
    /// A cookie, `NAME=VALUE`. A value that starts with `@` is always read as
    /// a file name and a value of `-` is standard input, so a literal value
    /// that starts with `@` or is `-` must come through a file or standard
    /// input. A value typed here is visible to other users of the machine and
    /// stays in shell history: prefer `@FILE` or `-`. Repeatable.
    #[serde(default)]
    pub cookie: Vec<Secret<String>>,
    /// An extra header, `NAME: VALUE`. A value that starts with `@` is always
    /// read as a file name and a value of `-` is standard input, so a literal
    /// value that starts with `@` or is `-` must come through a file or
    /// standard input. A value typed here is visible to other users of the
    /// machine and stays in shell history: prefer `@FILE` or `-`. Sent only
    /// to the session's origins. Repeatable.
    #[serde(default)]
    pub header: Vec<Secret<String>>,
    /// A credential for macros (`{{secret:<session>.<name>}}`), `NAME=VALUE`.
    /// A value that starts with `@` is always read as a file name and a value
    /// of `-` is standard input, so a literal value that starts with `@` or
    /// is `-` must come through a file or standard input. A value typed here
    /// is visible to other users of the machine and stays in shell history:
    /// prefer `@FILE` or `-`. Used only toward the session's origins.
    /// Repeatable.
    #[serde(default)]
    pub secret: Vec<Secret<String>>,
    /// The macro that logs the session in (`.teapot/macros/<name>.toml`).
    #[serde(default)]
    pub login: Option<String>,
    /// A filter expression that means the session is logged out.
    #[serde(default)]
    pub logged_out: Option<String>,
    /// Check and show the session without storing it.
    #[serde(default)]
    pub dry_run: bool,
}

/// `teapot sessions create <name>`.
#[derive(Debug)]
pub struct SessionsCreate;

impl Command for SessionsCreate {
    type Args = SessionsCreateArgs;
    type Output = SessionWritten;
    const SPEC: CommandSpec = CommandSpec::new(
        CREATE,
        "Create a session: a named identity to send requests as",
        "session",
    )
    .about(
        "Creates a session with its cookies, extra headers and secrets, stored in the \
         project database (never in config.toml; the login macro, the logged-out rule and \
         the header names are declared there, with no values). A session's headers and \
         secrets go only to the origins it names (--origin, repeatable: \
         `https://app.example.test`, `https://*.example.test`, `http://127.0.0.1:8080`); \
         with no origin it sends cookies only. A session with a header or secret and no \
         --origin is refused, because those values could never be sent. Cookies need \
         --domain (the host they belong to). A value is a credential: give it as `@FILE` \
         (read the file) or `-` (read standard input) and not on the command line, where \
         the process list and the shell history show it. The audit log records that a \
         value was given, never the value. A session that exists is exit 1.",
    )
    .mutating()
    .offline()
    .args(&[
        ArgHint::positional("name").value_name("NAME"),
        ArgHint::flag("origin")
                .redact(Redaction::Url).value_name("ORIGIN"),
        ArgHint::flag("domain")
            .value_name("HOST")
            .hint(ValueHint::Hostname),
        ArgHint::flag("cookie").value_name("NAME=@FILE"),
        ArgHint::flag("header").value_name("'NAME: @FILE'"),
        ArgHint::flag("secret").value_name("NAME=@FILE"),
        ArgHint::flag("login").value_name("MACRO"),
        ArgHint::flag("logged_out").value_name("FILTER").redact(Redaction::Filter),
    ])
    .examples(&[
        Example::new(
            "A session of cookies only, the value read from a file",
            "teapot sessions create alice --domain app.example.test --cookie sid=@sid.txt",
        ),
        Example::new(
            "A bearer token that goes only to the app, the value from standard input",
            "teapot sessions create bob --origin https://app.example.test --header 'Authorization: -' --dry-run",
        ),
        Example::new(
            "Check a session without storing it",
            "teapot sessions create carol --origin https://app.example.test --login login-carol --dry-run",
        ),
    ])
    .workflow(&[
        Example::new(
            "Create it (the value comes from a file, never the command line)",
            "teapot sessions create alice --origin https://app.example.test --domain app.example.test --cookie sid=@sid.txt",
        ),
        Example::new(
            "Look at it: names, counts and origins, no values",
            "teapot sessions show alice --json",
        ),
        Example::new("Make it the project default", "teapot sessions use alice"),
    ]);
}

// ---- list -----------------------------------------------------------------------

/// `teapot sessions list`.
#[derive(Debug)]
pub struct SessionsList;

impl Command for SessionsList {
    type Args = crate::registry::NoArgs;
    type Output = Vec<SessionRow>;
    const SPEC: CommandSpec = CommandSpec::new("sessions.list", "List the sessions", "sessions")
        .about(
            "One row per session: its state, how many cookies it holds, whether it sends \
             cookies only or headers to origins (and which), its login macro, its \
             logged-out rule and when it last sent a request. The default session \
             (`sessions use`) is marked. A paused session is logged out: an answer matched \
             its logged-out rule (in a crawl, a scan or another job) and no login restored \
             it; its row has the time of the first flow that showed it (logged_out_at), the \
             flows (evidence) and the reason, and the advice names the command that logs it \
             in again. A session with no logged-out rule is never marked: a note names the \
             sessions with none and how to add one. Values are never shown. Read-only; \
             works with no engine running.",
        )
        .columns(&[
            "name",
            "default",
            "state",
            "cookies",
            "sends",
            "origins",
            "login",
            "rule",
            "last_used",
            "logged_out_at",
            "evidence",
        ])
        .bool_words(&[("default", "default", "-")])
        .examples(&[
            Example::new("Every session", "teapot sessions list"),
            Example::new("The same as JSON", "teapot sessions list --json"),
        ])
        .workflow(&[
            Example::new("See what exists", "teapot sessions list --json"),
            Example::new("Make one the project default", "teapot sessions use alice"),
        ]);
}

// ---- show -----------------------------------------------------------------------

/// Arguments of `teapot sessions show`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SessionsShowArgs {
    /// The session name.
    pub name: String,
    /// Also print the cookie, header and secret VALUES. They are
    /// credentials: the output is marked sensitive, so do not paste it
    /// into a report.
    #[serde(default)]
    pub values: bool,
}

/// `teapot sessions show <name>`.
#[derive(Debug)]
pub struct SessionsShow;

impl Command for SessionsShow {
    type Args = SessionsShowArgs;
    type Output = SessionInfo;
    const SPEC: CommandSpec = CommandSpec::new("sessions.show", "Show one session", "session")
        .about(
            "Prints the session's state, origins, cookie names with domain and expiry, \
             header names, secret names, the login macro and the logged-out rule: no \
             values. --values adds the values (marked sensitive): they are credentials, \
             so keep the output out of reports. It is destructive level 2 (off a terminal \
             it needs --yes) so that it is a deliberate act, and it is recorded in the \
             audit log (command and session name, never a value); a plain show is not \
             recorded. Read-only otherwise, so a locked project can still be inspected; \
             works with no engine running.",
        )
        .destructive(Destructive::Confirm)
        .args(&[ArgHint::positional("name").value_name("NAME")])
        .examples(&[
            Example::new("One session", "teapot sessions show alice"),
            Example::new(
                "With the values (sensitive, audited)",
                "teapot sessions show alice --values --yes",
            ),
        ])
        .workflow(&[
            Example::new("See which sessions exist", "teapot sessions list"),
            Example::new("Look at one", "teapot sessions show alice --json"),
        ]);

    fn destructive(args: &SessionsShowArgs) -> Destructive {
        if args.values {
            Destructive::Confirm
        } else {
            Destructive::Reversible
        }
    }
}

// ---- set ------------------------------------------------------------------------

/// Arguments of `teapot sessions set`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct SessionsSetArgs {
    /// The session name.
    pub name: String,
    /// Replace the origins with these. Repeatable.
    #[serde(default)]
    pub origin: Vec<String>,
    /// Add an origin. Repeatable.
    #[serde(default)]
    pub add_origin: Vec<String>,
    /// Remove an origin. Repeatable.
    #[serde(default)]
    pub remove_origin: Vec<String>,
    /// The macro that logs the session in, or `none` to clear it.
    #[serde(default)]
    pub login: Option<String>,
    /// The logged-out rule, or `none` to clear it.
    #[serde(default)]
    pub logged_out: Option<String>,
    /// Who the session is, comma-separated: user names, e-mail addresses,
    /// ids (`none` clears it). `authz compare` takes only these as proof
    /// that a page is the session's own data (not the login macro's
    /// literals). Never printed back.
    #[serde(default)]
    pub identity: Option<String>,
    /// Check and show the change without storing it.
    #[serde(default)]
    pub dry_run: bool,
}

/// `teapot sessions set <name>`.
#[derive(Debug)]
pub struct SessionsSet;

impl Command for SessionsSet {
    type Args = SessionsSetArgs;
    type Output = SessionWritten;
    const SPEC: CommandSpec = CommandSpec::new(
        "sessions.set",
        "Change a session's origins, login, rule or declared identity",
        "session",
    )
    .about(
        "Changes where a session's headers and secrets may go (--origin replaces \
                 the list, --add-origin and --remove-origin edit it), the macro that logs \
                 it in (--login MACRO, or `--login none`) and its logged-out rule \
                 (--logged-out FILTER, or `none`) and who the session is (--identity \
                 NAME,EMAIL,ID, or `none`: the only values `authz compare` takes as proof \
                 that a page is the session's own data; never printed back). It never \
                 touches cookies, header values or secrets. Taking away every origin of a \
                 session that has a header or secret is refused, because those values \
                 could then never be sent.",
    )
    .mutating()
    .offline()
    .args(&[
        ArgHint::positional("name").value_name("NAME"),
        ArgHint::flag("origin")
            .redact(Redaction::Url)
            .value_name("ORIGIN"),
        ArgHint::flag("add_origin")
            .redact(Redaction::Url)
            .value_name("ORIGIN"),
        ArgHint::flag("remove_origin")
            .redact(Redaction::Url)
            .value_name("ORIGIN"),
        ArgHint::flag("login").value_name("MACRO|none"),
        ArgHint::flag("logged_out")
            .value_name("FILTER|none")
            .redact(Redaction::Filter),
        ArgHint::flag("identity")
            .redact(Redaction::Body)
            .value_name("VALUES|none"),
    ])
    .examples(&[
        Example::new(
            "Add an origin",
            "teapot sessions set alice --add-origin https://api.example.test",
        ),
        Example::new(
            "Stop using a login macro",
            "teapot sessions set alice --login none",
        ),
        Example::new(
            "Declare who the session is (for authz compare's own-data)",
            "teapot sessions set alice --identity alice,alice@example.test",
        ),
    ])
    .workflow(&[
        Example::new("See the origins now", "teapot sessions show alice --json"),
        Example::new(
            "Replace them",
            "teapot sessions set alice --origin https://app.example.test --dry-run",
        ),
    ]);
}

// ---- use ------------------------------------------------------------------------

/// Arguments of `teapot sessions use`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct SessionsUseArgs {
    /// The session to use by default, or `none` to clear the default.
    /// `anon` is refused: a default that strips credentials from every send
    /// is a trap; pass `--session anon` on the command.
    #[serde(default)]
    pub name: Option<String>,
    /// Clear the default: no session unless a command names one.
    #[serde(default)]
    pub none: bool,
    /// Show the change without writing `config.toml`.
    #[serde(default)]
    pub dry_run: bool,
}

/// `teapot sessions use <name>|--none`.
#[derive(Debug)]
pub struct SessionsUse;

impl Command for SessionsUse {
    type Args = SessionsUseArgs;
    type Output = DefaultChange;
    const SPEC: CommandSpec = CommandSpec::new(
        "sessions.use",
        "Set the project's default session",
        "default",
    )
    .about(
        "Writes `[sessions] default` in config.toml: the session that traffic teapot \
         originates is sent as when a command does not name one. It is declared state: \
         `config list` shows it, and every command that used it says so in its output. \
         `--session NAME` on a sending command overrides it, `--session none` sends \
         with no session, and `--session anon` sends with no credentials. Agents: pass \
         --session explicitly instead of relying on the default. `use none` and `--none` \
         clear the default; `use anon` is refused, because a default that strips \
         credentials from every send is a trap. The session must exist.",
    )
    .mutating()
    .offline()
    .args(&[ArgHint::positional("name").value_name("NAME|none")])
    .examples(&[
        Example::new(
            "Use alice for sends that name no session",
            "teapot sessions use alice",
        ),
        Example::new("Use no session by default", "teapot sessions use --none"),
    ])
    .workflow(&[
        Example::new("See which sessions exist", "teapot sessions list"),
        Example::new("Choose one", "teapot sessions use alice --json"),
        Example::new("Check the setting", "teapot config get sessions.default"),
    ]);
}

// ---- remove ---------------------------------------------------------------------

/// Arguments of `teapot sessions remove`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SessionsRemoveArgs {
    /// The session name.
    pub name: String,
    /// Show what would be removed without removing it.
    #[serde(default)]
    pub dry_run: bool,
}

/// `teapot sessions remove <name>`.
#[derive(Debug)]
pub struct SessionsRemove;

impl Command for SessionsRemove {
    type Args = SessionsRemoveArgs;
    type Output = SessionRemoved;
    const SPEC: CommandSpec = CommandSpec::new(
        "sessions.remove",
        "Remove a session and its secrets",
        "removed",
    )
    .about(
        "Deletes the session's row, with its cookies, header values and secrets, and its \
         `[sessions.<name>]` table in config.toml; when it is the default session there is \
         none afterwards. The values cannot be recovered. Destructive level 2: off a \
         terminal it needs --yes, and without it exits 1 and removes nothing. --dry-run \
         says what would go. Recorded in the audit log without any value.",
    )
    .mutating()
    .offline()
    .destructive(Destructive::Confirm)
    .args(&[ArgHint::positional("name").value_name("NAME")])
    .examples(&[
        Example::new(
            "See what would go",
            "teapot sessions remove alice --dry-run",
        ),
        Example::new("Remove it", "teapot sessions remove alice --yes"),
    ])
    .workflow(&[
        Example::new("See what exists", "teapot sessions list"),
        Example::new(
            "See what goes",
            "teapot sessions remove alice --dry-run --json",
        ),
        Example::new("Remove it", "teapot sessions remove alice --yes --json"),
    ]);

    fn destructive(args: &SessionsRemoveArgs) -> Destructive {
        if args.dry_run {
            Destructive::Reversible
        } else {
            Destructive::Confirm
        }
    }
}

// ---- resume (bn-k64x) -------------------------------------------------------------

/// Arguments of `teapot sessions resume`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SessionsResumeArgs {
    /// The session name.
    pub name: String,
    /// Say what would change without changing it.
    #[serde(default)]
    pub dry_run: bool,
}

/// What `sessions resume` did: names and flow IDs, never a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionResumed {
    /// The session name.
    pub name: String,
    /// True for a dry run: nothing was changed.
    pub dry_run: bool,
    /// The session was paused.
    pub was_paused: bool,
    /// It is active now because of this command (false for a dry run and
    /// for a session that was not paused).
    pub resumed: bool,
    /// Why it had been paused; null when it was not.
    pub reason: Option<String>,
    /// The flows that showed it (IDs only).
    pub evidence: Vec<u64>,
}

impl SessionResumed {
    /// The text for people.
    #[must_use]
    pub fn text(&self) -> String {
        if !self.was_paused {
            return format!("session {} is not paused; nothing changed", self.name);
        }
        let evidence = if self.evidence.is_empty() {
            String::new()
        } else {
            let ids: Vec<String> = self.evidence.iter().map(ToString::to_string).collect();
            format!(" (flows {})", ids.join(", "))
        };
        let reason = self.reason.as_deref().unwrap_or("no reason recorded");
        if self.resumed {
            format!(
                "session {} resumed; it was paused: {reason}{evidence}",
                self.name
            )
        } else {
            format!(
                "session {} would be resumed; it is paused: {reason}{evidence}",
                self.name
            )
        }
    }
}

/// `teapot sessions resume <name>`.
#[derive(Debug)]
pub struct SessionsResume;

impl Command for SessionsResume {
    type Args = SessionsResumeArgs;
    type Output = SessionResumed;
    const SPEC: CommandSpec = CommandSpec::new(
        "sessions.resume",
        "Make a paused session active again",
        "resumed",
    )
    .about(
        "Sets a paused session back to active, so sends as it are no longer refused \
         (session-paused), and the next logged-out answer is handled as a first one: one \
         login with its login macro and one retry of a GET or HEAD, then a pause again if \
         it is still logged out. Use it after dealing with why it was paused (the reason \
         and evidence flows are in the result and in `sessions show`). It does NOT log in \
         and does NOT test the session: `sessions capture` logs in again, `sessions check` \
         tests it. A session that is not paused is left as it is (exit 0). It sends \
         nothing. --dry-run says what would change. A running engine sees the change at \
         once. Recorded in the audit log without any value.",
    )
    .mutating()
    .offline()
    .args(&[ArgHint::positional("name").value_name("NAME")])
    .examples(&[
        Example::new(
            "See why it is paused and what would change",
            "teapot sessions resume alice --dry-run",
        ),
        Example::new("Make it active again", "teapot sessions resume alice"),
    ])
    .workflow(&[
        Example::new("See why it is paused", "teapot sessions show alice"),
        Example::new("Resume it", "teapot sessions resume alice --json"),
        Example::new("Test it", "teapot sessions check alice"),
    ]);
}

// ---- Reading values from files and standard input ----------------------------------

/// Each secret argument, the character between its name and value, and
/// what is written between them again after a value was read.
const VALUE_ARGS: [(&str, char, &str); 3] = [
    ("cookie", '=', "="),
    ("header", ':', ": "),
    ("secret", '=', "="),
];

/// Reads the values `create` names as `@FILE` or `-`, in the caller's
/// process: a running engine has neither the caller's files nor its
/// standard input. Called by the CLI before it sends the command.
///
/// Each entry of `cookie`, `header` and `secret` is `NAME<sep>VALUE`; a
/// VALUE of `-` becomes standard input (at most once per command) and a
/// VALUE that starts with `@` becomes the content of that file (relative to
/// `cwd`), each without one trailing newline. An entry with no separator is
/// left for the handler to refuse. Nothing here puts a value in an error.
///
/// # Errors
///
/// Exit 1 when a file or standard input is unreadable, not UTF-8 text or
/// longer than [`MAX_VALUE_BYTES`], or when `-` is used twice.
pub fn resolve_input(
    args: &mut Value,
    stdin: &mut dyn Read,
    cwd: &Path,
) -> Result<(), CommandError> {
    let Some(map) = args.as_object_mut() else {
        return Ok(());
    };
    let mut stdin_used = false;
    for (key, sep, joiner) in VALUE_ARGS {
        let Some(Value::Array(entries)) = map.get_mut(key) else {
            continue;
        };
        for entry in entries.iter_mut() {
            let Some(text) = entry.as_str() else {
                continue;
            };
            let Some((name, value)) = text.split_once(sep) else {
                continue;
            };
            let value = value.trim_start_matches(' ');
            let read = if value == "-" {
                if stdin_used {
                    return Err(CommandError::usage(
                        "stdin-used-twice",
                        "standard input can give one value; put the others in files (`@FILE`)",
                    ));
                }
                stdin_used = true;
                read_value(stdin, "standard input")?
            } else if let Some(path) = value.strip_prefix('@') {
                // The path is not quoted back: a value that starts with `@`
                // by chance would be the credential itself.
                let mut file = std::fs::File::open(cwd.join(path)).map_err(|e| {
                    CommandError::usage(
                        "value-file-unreadable",
                        format!("cannot open the file named in --{key} ({})", e.kind()),
                    )
                })?;
                read_value(&mut file, "the file")?
            } else {
                continue;
            };
            *entry = Value::String(format!("{name}{joiner}{read}"));
        }
    }
    Ok(())
}

fn read_value(input: &mut dyn Read, what: &str) -> Result<String, CommandError> {
    let mut bytes = Vec::new();
    input
        .take(MAX_VALUE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            CommandError::usage(
                "value-unreadable",
                format!("cannot read {what}: {}", e.kind()),
            )
        })?;
    if bytes.len() > MAX_VALUE_BYTES {
        return Err(CommandError::usage(
            "value-too-large",
            format!("{what} is longer than {MAX_VALUE_BYTES} bytes"),
        ));
    }
    let mut text = String::from_utf8(bytes)
        .map_err(|_| CommandError::usage("value-not-text", format!("{what} is not UTF-8 text")))?;
    if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn files_and_stdin_become_values_and_literals_stay() {
        let dir = tempfile::tempdir().expect("dir");
        std::fs::write(dir.path().join("sid.txt"), "abc123\n").expect("file");
        let mut args = json!({
            "name": "a",
            "cookie": ["sid=@sid.txt", "plain=lit"],
            "header": ["Authorization: -"],
            "secret": ["pw=@sid.txt"],
        });
        resolve_input(&mut args, &mut &b"Bearer t0k\r\n"[..], dir.path()).expect("resolve");
        assert_eq!(args["cookie"], json!(["sid=abc123", "plain=lit"]));
        assert_eq!(args["header"], json!(["Authorization: Bearer t0k"]));
        assert_eq!(args["secret"], json!(["pw=abc123"]));
    }

    #[test]
    fn stdin_twice_a_missing_file_and_a_big_value_are_refused_without_the_value() {
        let dir = tempfile::tempdir().expect("dir");
        let mut args = json!({"cookie": ["a=-", "b=-"]});
        let e = resolve_input(&mut args, &mut &b"v"[..], dir.path()).expect_err("twice");
        assert_eq!(e.reason(), "stdin-used-twice");
        let mut args = json!({"cookie": ["a=@nope.txt"]});
        let e = resolve_input(&mut args, &mut &b""[..], dir.path()).expect_err("missing");
        assert_eq!(e.reason(), "value-file-unreadable");
        let big = vec![b'x'; MAX_VALUE_BYTES + 1];
        let mut args = json!({"secret": ["a=-"]});
        let e = resolve_input(&mut args, &mut &big[..], dir.path()).expect_err("big");
        assert_eq!(e.reason(), "value-too-large");
        assert!(!e.message().contains("xxx"));
    }
}
