//! `sessions capture <name> [--from <flow>] [--wait --timeout]`: types (plan
//! 4, 9.3, 13).
//!
//! Creates the session from the next login seen on the main listener, or
//! from a given flow, with the resulting cookies or bearer token, and a
//! login macro whose credential fields are references
//! (`{{secret:<name>.password}}`). Handlers:
//! `teapot-engine::commands::sessions_capture`; the capture itself is
//! `teapot-engine::sessions::capture`.
//!
//! # What is stored where
//!
//! | What | Where |
//! |---|---|
//! | the password, and every other typed credential field of the login (its name looks like a credential's, or `--hide-field` names it) | `session_secrets` in `project.db`, under the field's name |
//! | cookies the login (and the steps before it) set | the session's jar, through the jar's own rules |
//! | a bearer token from the login's JSON response | an `Authorization: Bearer` session header; its value in `project.db`, its name in `config.toml` |
//! | the login macro (`login-<name>`) | `.teapot/macros/login-<name>.toml`: references, never values |
//! | the macro's name and the header names | `[sessions.<name>]` in `config.toml` |
//! | the proposed logged-out rule and probe page (bn-oy72), when the session has none | `[sessions.<name>]` in `config.toml` |
//!
//! The user name is not a secret unless its field name looks like a
//! credential's (`auth_user`) or `--hide-field` names it; then it is
//! stored and referred to the same way. No value is printed, in text or
//! JSON, in an error or in the audit log.
//!
//! # Steps before the login
//!
//! A login form usually needs a value from the page before it (the
//! testbed's single-use `csrf_token`). The capture reads the
//! [`MAX_EARLIER_FLOWS`] flows before the login on the main listener to the
//! same scheme, host and port, `GET` and `HEAD` only, and correlates them
//! with the login. Each earlier flow that explains a value of the login is
//! kept as a step, in order, marked `state_changing = false`, with the
//! extraction rule that reads the value. A value the login needs that
//! nothing explains, and that is not a credential the person typed, makes
//! the macro unlikely to replay: the result says so (`replays: unlikely`,
//! with the step and location, never the value).
//!
//! Owner: bn-17hn (M4, notes/m4-layout.md).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example};

/// The name of `sessions capture` in the registry.
pub const CAPTURE: &str = "sessions.capture";

/// How many flows before the login are read for the steps it needs.
pub const MAX_EARLIER_FLOWS: usize = 20;

/// `--timeout` when not given, in seconds.
pub const WAIT_DEFAULT_SECS: u64 = 120;

/// The longest `--timeout`, in seconds.
pub const WAIT_MAX_SECS: u64 = 3600;

/// The reason word when a `--wait` saw no login in time (exit 2).
pub const TIMED_OUT: &str = "capture-timed-out";

/// What `replays` says when every value the login needs is explained or a
/// typed credential.
pub const REPLAYS_LIKELY: &str = "likely";

/// What `replays` says when a value is left that nothing explains.
pub const REPLAYS_UNLIKELY: &str = "unlikely";

/// Arguments of `teapot sessions capture`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct SessionsCaptureArgs {
    /// The session name: letters, digits, `_` and `-`, at most 58 bytes
    /// (the login macro is `login-<name>`; `anon` and `default` are
    /// reserved).
    pub name: String,
    /// The login flow: an ID, `@last`, `@-N` or `@sel`. `@sel` needs an engine;
    /// the other selectors work with no engine. Steps before it are taken only
    /// from proxy flows on its listener, same destination, GET or HEAD, with a
    /// response; for other saved flows use `macros create --from`.
    #[serde(default)]
    pub from: Option<String>,
    /// Wait for the next login seen on the main listener (after this
    /// command started), and capture the first one. Needs a running engine.
    #[serde(default)]
    pub wait: bool,
    /// With `--wait`: give up after this many seconds (default 120, at most
    /// 3600); exit 2 with reason `capture-timed-out`.
    #[serde(default)]
    pub timeout: Option<u64>,
    /// Also keep this login field out of the macro: store its value with
    /// the session's secrets and refer to it (a name the built-in rules do
    /// not see as a credential, such as a user name). Repeatable.
    #[serde(default)]
    pub hide_field: Vec<String>,
    /// Update an existing session and replace its login macro. Without it,
    /// an existing session or macro of that name is refused (exit 1).
    #[serde(default)]
    pub replace: bool,
    /// Show what would be stored and store nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// One step of the login macro, without any value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CapturedStep {
    /// The step, from 1.
    pub step: u32,
    /// The flow it was made from.
    pub flow: u64,
    /// The method; `other` when it is not a standard method or overlaps a
    /// value the capture saw (bn-oy72).
    pub method: String,
    /// The path as an endpoint shape (`/app/login`, `/item/{id}`): no
    /// query, no values; a sentence saying it is not shown when it overlaps
    /// a value the capture saw (bn-oy72).
    pub path: String,
    /// True for the login itself.
    pub state_changing: bool,
    /// Extraction rules on its response.
    pub extracts: u32,
    /// Values put into its request.
    pub substitutes: u32,
}

/// A secret the capture stored, by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CapturedSecret {
    /// The secret's name (`{{secret:<session>.<name>}}`).
    pub name: String,
    /// The step it is sent in, from 1.
    pub step: u32,
    /// Where it is sent: `form`, `json`, `query`, `multipart` or `header`.
    pub location: String,
    /// The field or header name it is sent as; `a field` when the name
    /// overlaps a value the capture saw (bn-oy72).
    pub field: String,
    /// Why it is a secret: `password`, `credential`, `user`
    /// (`--hide-field`), `header` (a credential header) or `unexplained`
    /// (a credential-like value nothing explains).
    pub why: String,
}

/// A value the macro sends that nothing explains, by where it is. No value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReplayGap {
    /// The step, from 1.
    pub step: u32,
    /// Where: `form`, `json`, `query`, `multipart`, `cookie`, `header`,
    /// `path`.
    pub location: String,
    /// The parameter's name; `a field` when the name overlaps a value the
    /// capture saw (bn-oy72).
    pub name: String,
    /// Bytes in the value.
    pub size: u64,
    /// `not-found` (in no earlier response: made by script, or typed),
    /// `encoded` (only encoded in an earlier response: needs a compute
    /// step), `no-rule`, `no-substitution` or `limit`.
    pub why: String,
}

/// What `sessions capture` stored. Names and counts only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts of one result (saved, replaced, waited, origin_set), each a JSON field"
)]
pub struct SessionCaptured {
    /// The session name.
    pub name: String,
    /// False for a dry run.
    pub saved: bool,
    /// True when an existing session was updated (`--replace`).
    pub replaced: bool,
    /// The login flow.
    pub flow: u64,
    /// True when the flow was taken by `--wait`.
    pub waited: bool,
    /// Why the flow is a login: `password-field`, `user-and-password`,
    /// `session-cookie`, `bearer-token`.
    pub recognised: Vec<String>,
    /// What is worth knowing about it: `credential-in-url`,
    /// `duplicate-password`, `truncated`, `refused`, `no-response`.
    pub flags: Vec<String>,
    /// The login request's origin (`scheme://host[:port]`).
    pub origin: String,
    /// True when this capture made the login's origin the session's
    /// origin (the session had none).
    pub origin_set: bool,
    /// `cookies-only` (no origins) or `headers-to-origins`.
    pub sends: String,
    /// The origins its headers and secrets may go to.
    pub origins: Vec<String>,
    /// The names of the cookies in its jar.
    pub cookies: Vec<String>,
    /// The names of its extra headers (`Authorization` for a bearer token).
    pub headers: Vec<String>,
    /// The secrets stored, by name and where they are sent.
    pub secrets: Vec<CapturedSecret>,
    /// The login macro's name; empty for a header session (bn-oy72: the
    /// flow sends a bearer token and is no login, so there is no macro).
    pub login: String,
    /// The login macro's file; empty for a header session.
    pub file: String,
    /// `likely`, or `unlikely` when `gaps` is not empty; `no-login` for a
    /// header session.
    pub replays: String,
    /// Values the login needs that nothing explains (no values).
    pub gaps: Vec<ReplayGap>,
    /// The macro's steps, in order.
    pub steps: Vec<CapturedStep>,
    /// bn-y9m6: who the login logs in as: the first form or JSON field of
    /// the login request named `username`, `user`, `login` or `email`
    /// (ignoring case) and its value; null when there is none, or it is
    /// stored as a secret. No other field is shown.
    pub login_identity: Option<LoginIdentity>,
    /// bn-oy72: the session's logged-out rule after the capture (the one it
    /// had, or the one proposed); null when it has none.
    #[serde(default)]
    pub logged_out: Option<String>,
    /// Where `logged_out` came from when this capture set it:
    /// `anon-answer` (the probe page's answers with and without the
    /// session compared), `login-page` (a 401, or a redirect to the login
    /// page), `status-401`; null when the session kept its own rule or has
    /// none.
    #[serde(default)]
    pub logged_out_from: Option<String>,
    /// bn-oy72: the page `sessions check` asks when given no `--url` (the
    /// one the session had, or the one chosen); null when none was found.
    #[serde(default)]
    pub probe: Option<String>,
    /// Where `probe` came from when this capture set it: `login-redirect`
    /// (the login's redirect target) or `first-authenticated-get` (the
    /// first later GET that sent the session's cookie or token and was
    /// answered 2xx); null when the session kept its own or none was found.
    #[serde(default)]
    pub probe_from: Option<String>,
}

/// The user name a login sent (bn-y9m6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LoginIdentity {
    /// The field (`username`).
    pub field: String,
    /// Its value as sent (`alice`).
    pub value: String,
}

/// `teapot sessions capture <name>`.
#[derive(Debug)]
pub struct SessionsCapture;

impl Command for SessionsCapture {
    type Args = SessionsCaptureArgs;
    type Output = SessionCaptured;
    const SPEC: CommandSpec = CommandSpec::new(
        CAPTURE,
        "Capture a login as a session and its login macro",
        "capture",
    )
    .about(
        "Makes a session from a login: `--from FLOW` takes a stored flow (works with no \
         engine), `--wait` takes the first login seen on the main listener after the \
         command started (job, replay and teapot's own traffic are never taken; needs a \
         running engine; `--timeout` seconds, default 120, then exit 2 with reason \
         `capture-timed-out`). A login is a request with a password-like field, or a \
         credential field whose response sets a new session cookie or returns a bearer \
         token. The session gets the cookies the login set (its jar) and a bearer token as \
         an `Authorization` header; the password and other typed credential fields are \
         stored as session secrets in project.db, and the login macro \
         `.teapot/macros/login-<name>.toml` refers to them as \
         `{{secret:<name>.<field>}}`: no credential value is written to the macro, \
         config.toml, the output or the audit log. The flows before the login (up to 20) that \
         hand out a value it needs, such as a single-use CSRF token, become earlier steps \
         that read it; only flows captured through the proxy on the login's listener, to \
         the same scheme, host and port, with a completed response, by GET or HEAD, are \
         taken (a flow saved by `requests send` is not: name such flows yourself with \
         `macros create NAME --from ID,ID --session NAME`). A session with no origin gets the \
         login's origin, and the output says so; an existing session whose origins do not \
         cover the login is refused rather than widened. An existing session or macro is \
         refused unless --replace. When the login needs a value nothing explains, the \
         capture still succeeds and says the macro will probably not replay, with the step \
         and field. A flow that is no login but sends `Authorization: Bearer <token>` becomes \
         a header session: that header, no login macro. A session with no logged-out rule \
         gets one proposed, and one with no probe page gets the login's redirect target or \
         the first authenticated 2xx GET after it, so `sessions check NAME` works with no \
         --url; the output says which was chosen.",
    )
    .mutating()
    .offline()
    .rows_field("steps")
    .columns(&[
        "step",
        "flow",
        "method",
        "path",
        "state_changing",
        "extracts",
        "substitutes",
    ])
    .bool_words(&[("state_changing", "login", "-")])
    .args(&[
        ArgHint::positional("name").value_name("NAME"),
        ArgHint::flag("from").flow().value_name("FLOW"),
        ArgHint::flag("timeout").value_name("SECONDS"),
        ArgHint::flag("hide_field").value_name("FIELD"),
    ])
    .examples(&[
        Example::new(
            "See what a stored login flow would give, storing nothing",
            "teapot sessions capture alice --from @last --dry-run",
        ),
        Example::new(
            "Capture the next login made through the proxy (needs a running engine)",
            "teapot sessions capture alice --wait --timeout 300",
        ),
        Example::new(
            "Also keep the user name out of the macro",
            "teapot sessions capture alice --from @last --hide-field username --dry-run",
        ),
    ])
    .workflow(&[
        Example::new(
            "Find the login request (flows show says when a flow is one)",
            "teapot flows list 'method:post'",
        ),
        Example::new(
            "Capture it as a session",
            "teapot sessions capture alice --from @last --json",
        )
        .output(
            r#"{"capture":{"name":"alice","saved":true,"flow":2,"origin":"http://127.0.0.1:8080","origin_set":true,"secrets":[{"name":"password",...}],"login":"login-alice","replays":"likely","steps":[...]},"advice":[...]}"#,
        ),
        Example::new("Look at the session", "teapot sessions show alice"),
        Example::new("Read the login macro", "teapot macros show login-alice"),
    ]);
}
