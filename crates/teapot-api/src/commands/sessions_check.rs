//! `sessions check <name>`: types (plan 9.3).
//!
//! Sends the probe, one `GET` of the probe URL as the session and one as
//! `anon` (2 units, both admitted before either is written, so a refusal
//! spends none; `--dry-run` states them and sends nothing), and answers
//! `logged-in`, `logged-out` (with the rule that matched) or `unknown` (no
//! rule, a rule that cannot be used, the probe blocked by a challenge, or the
//! probe failed). With no rule, or with `--infer`, it diffs the two answers
//! and PROPOSES a rule (printed with why); `--save` writes the proposal to
//! `[sessions.<name>] logged-out`, nothing else does.
//!
//! The probe URL is `--url`, else the session's declared probe page
//! (`[sessions.<name>] probe`, which `sessions capture` proposes, bn-oy72),
//! else the last URL the session fetched with a `GET` that answered 2xx,
//! was not blocked and not logged-out, and had no query string (remembered
//! by a running engine, not stored); with none of them the command is
//! refused with the fix.
//!
//! Exit codes (a state report is exit 0 whatever the state; there is no
//! gate form: read `state`): 0 with a state; 1 for a bad name, an unknown
//! session, a bad URL or no probe URL; 4 when scope, the pass, the stop
//! path or a paused session refuses the probe (nothing spent). No output
//! carries a cookie or header value; a literal in a proposed rule is taken
//! from the target only when it is printable ASCII of a small set
//! (`teapot_core::session::logged_out`).
//!
//! Follows the sessions group conventions (`super::sessions` module doc):
//! the session is the first word after the verb, checked like `create`'s;
//! a not-yet-existing session is `no-such-session`.
//!
//! Handlers: `teapot-engine::commands::sessions_check`, which calls the one
//! engine function `teapot_engine::sessions::logged_out::check` (also what
//! `t.sessions.check` calls, bn-1vwh).
//!
//! Owner: bn-2pcb (M4, notes/m4-layout.md).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example, Redaction, ValueHint};

/// The name of `sessions check` in the registry.
pub const CHECK: &str = "sessions.check";

/// Units a check spends: one request as the session, one as `anon`.
pub const CHECK_UNITS: u64 = 2;

/// What `sessions check` found.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SessionCheck {
    /// The session name.
    pub name: String,
    /// True for `--dry-run`: nothing was sent.
    pub dry_run: bool,
    /// The probe URL.
    pub url: String,
    /// Where the probe URL came from: `url` (`--url`), `probe` (the
    /// session's declared probe page) or `last-used`.
    pub url_from: String,
    /// `logged-in`, `logged-out` or `unknown`; null for a dry run.
    pub state: Option<String>,
    /// Why the state is `unknown`: `no-rule`, `rule-invalid`, `blocked` or
    /// `probe-failed`; null otherwise.
    pub reason: Option<String>,
    /// The session's logged-out rule, if it has one.
    pub rule: Option<String>,
    /// The rule that matched the session's answer (`logged-out` only).
    pub matched: Option<String>,
    /// Units spent (a dry run: that a check would spend).
    pub units: u64,
    /// The flow of the request sent as the session.
    pub session_flow: Option<u64>,
    /// Its response status.
    pub session_status: Option<u16>,
    /// The flow of the request sent as `anon`.
    pub anon_flow: Option<u64>,
    /// Its response status.
    pub anon_status: Option<u16>,
    /// What blocked the probe (a challenge), if anything.
    pub blocked: Option<String>,
    /// Whether the rule matches the `anon` answer: false means the rule
    /// may never recognise a logged-out answer. Null without a usable rule
    /// or an `anon` answer.
    pub rule_matches_anon: Option<bool>,
    /// Similarity of the two answers' decoded bodies, 0 to 1 (core diff).
    pub body_similarity: Option<f64>,
    /// The proposed rule (with no rule, or `--infer`), never written unless
    /// `--save`.
    pub proposed: Option<String>,
    /// What the proposal is keyed on: `status`, `redirect` or `marker`.
    pub proposed_basis: Option<String>,
    /// Why that rule, or why none could be proposed.
    pub why: Option<String>,
    /// True when `--save` wrote the proposal to config.toml.
    pub saved: bool,
    /// Logged-out answers this engine has seen for the session since it
    /// started (the probe's included).
    pub logged_out_events: u64,
    /// When the last one was seen (RFC 3339, engine clock), or null.
    pub last_logged_out: Option<String>,
}

/// Arguments of `teapot sessions check`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct SessionsCheckArgs {
    /// The session name.
    pub name: String,
    /// The probe URL: a page only a logged-in session may see. Default: the
    /// last such page the session fetched while this engine runs.
    #[serde(default)]
    pub url: Option<String>,
    /// Propose a logged-out rule even when the session has one.
    #[serde(default)]
    pub infer: bool,
    /// Write the proposed rule to `[sessions.<name>] logged-out` (implies
    /// --infer). Without it nothing is written.
    #[serde(default)]
    pub save: bool,
    /// Show the probe and what it would spend; send nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// `teapot sessions check <name>`.
#[derive(Debug)]
pub struct SessionsCheck;

impl Command for SessionsCheck {
    type Args = SessionsCheckArgs;
    type Output = SessionCheck;
    const SPEC: CommandSpec = CommandSpec::new(
        CHECK,
        "Check whether a session is still logged in, and propose its logged-out rule",
        "check",
    )
    .needs_engine("sends its probes through a running engine")
    .about(
        "Sends one GET of the probe URL as the session and one as anon (2 units; both are \
         admitted before either is written, so a refusal spends nothing) and reports \
         `logged-in`, `logged-out` (with the rule that matched) or `unknown` (no rule, a \
         rule that cannot be used, a challenge blocked the probe, or the probe failed). \
         With no rule, or with --infer, the two answers are diffed and a rule is PROPOSED \
         (a 401, a redirect's location, or a sign-in phrase, never a value that looks \
         generated) with why; --save writes it to config.toml, nothing else does. The probe \
         URL is --url, else the session's probe page (`[sessions.<name>] probe`, which \
         `sessions capture` proposes), else the last page the session fetched with a 2xx GET \
         while this engine runs. A state report is exit 0 whatever the state: read `state`. Exit 1 \
         for an unknown session or no probe URL, exit 4 when scope, the pass or a stop \
         refuses the probe. No cookie or header value is printed. Needs a running engine; \
         recorded in the audit log.",
    )
    .mutating()
    // Not `.sends()`: the positional NAME is the session it probes as (and
    // anon beside it), so there is no `--session` to choose; the command is
    // in `session_flag`'s EXEMPT list with this reason.
    .args(&[
        ArgHint::positional("name").value_name("NAME"),
        ArgHint::flag("url")
                .redact(Redaction::Url).value_name("URL").hint(ValueHint::Url),
    ])
    .columns(&[
        "name",
        "url",
        "state",
        "reason",
        "matched",
        "rule",
        "proposed",
        "why",
        "units",
        "session_flow",
        "anon_flow",
        "saved",
    ])
    .examples(&[
        Example::new(
            "Is alice still logged in?",
            "teapot sessions check alice --url https://app.example.test/app/account",
        ),
        Example::new(
            "See what it would send and spend",
            "teapot sessions check alice --url https://app.example.test/app/account --dry-run",
        ),
        Example::new(
            "Propose a logged-out rule and write it",
            "teapot sessions check alice --url https://app.example.test/app/api/me --infer --save",
        ),
    ])
    .workflow(&[
        Example::new(
            "Check the probe first (2 units)",
            "teapot sessions check alice --url https://app.example.test/app/account --dry-run --json",
        ),
        Example::new(
            "Check, and read the proposed rule",
            "teapot sessions check alice --url https://app.example.test/app/account --json",
        )
        .output(
            r#"{"check":{"name":"alice","state":"unknown","reason":"no-rule","proposed":"status:3xx and res.header:location=\"/app/login\"","proposed_basis":"redirect","units":2,...}}"#,
        ),
        Example::new(
            "Keep it",
            "teapot sessions check alice --url https://app.example.test/app/account --save",
        ),
        Example::new("See the rule", "teapot sessions show alice --json"),
    ]);
}
