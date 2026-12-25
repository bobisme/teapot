//! `flows minimise <id>`: types (plan 9.7, 6.6, 7).
//!
//! The smallest request that still gets the same answer. A job of kind
//! [`JOB_KIND`] sends the flow's request again [`SAMPLES`] times first, so
//! what varies on its own is known (`teapot_core::baseline`), then removes
//! headers, cookies, query and form parameters and JSON members by delta
//! debugging (`teapot_core::minimise`: halves first, then single items),
//! each candidate judged "same" when its answer is the same as the
//! baseline's (status and every region outside what varies), or, with
//! `--keep FILTER`, when its answer matches the filter. The smallest "same"
//! request is stored as a flow (its id is [`FlowMinimised::minimised`]) and
//! the result names what was needed and what was not, by name, never by
//! value.
//!
//! # Units
//!
//! Every send counts: the samples and each candidate are one unit each,
//! admitted by the job like every job send (scope, the pass, the window, the
//! per-host limiter). `--max-requests N` (default
//! [`teapot_core::minimise::DEFAULT_MAX_REQUESTS`]) is the job's budget for
//! all of them, so the candidates are at most `N - samples`. `--dry-run`
//! prints that upper bound beside the units left under the pass ceiling and
//! sends nothing.
//!
//! # Refusals before anything is removed
//!
//! | Reason | When | Exit |
//! |---|---|---|
//! | `state-changing` | the method is not GET or HEAD and `--methods all` was not given | 1 |
//! | `body-incomplete` | the flow's request body was only partly captured (plan 6.6) or was lost, or the request had not ended | 4 |
//! | `budget-too-small` | `--max-requests` leaves no candidate after the samples | 1 |
//! | `original-blocked` | an answer to the original was a challenge | 3 |
//! | `original-unstable` | the original's answers did not agree (statuses, body kinds) | 3 |
//! | `keep-not-matched` | with `--keep`, the original's answer does not match it | 3 |
//!
//! # Exit codes
//!
//! | Exit | When |
//! |---|---|
//! | 0 | the run ended (1-minimal, the candidate ceiling, or the job's time budget), or `--dry-run` |
//! | 1 | usage: a bad flow or filter, `state-changing`, `--methods all` without `--yes` off a terminal |
//! | 2 | the job was stopped, or an answer did not come whole (`outcome-unknown`: never sent again) |
//! | 3 | the original cannot be judged (table above) |
//! | 4 | a send was refused (scope, the pass, the window, the ceiling), a challenge mid-run (`blocked`), or `body-incomplete` |
//!
//! Handlers: `teapot-engine::commands::flows_minimise`; the job is
//! `teapot-engine::minimise`.
//!
//! Owner: bn-ouj1 (M5, notes/m5-layout.md).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use teapot_core::baseline::Summary;
use teapot_core::minimise::{Item, ItemNote};

pub use super::authz_compare::Methods;
use super::sessions::SessionUsed;
use crate::registry::{ArgHint, Command, CommandSpec, Destructive, Example, Redaction};

/// The dotted name.
pub const NAME: &str = "flows.minimise";

/// The kind of the job (`jobs.kind`).
pub const JOB_KIND: &str = "minimise";

/// The tag on every flow the minimiser sends.
pub const TAG: &str = "minimise";

/// Answers to the original the baseline is built from:
/// [`teapot_core::baseline::RECOMMENDED_SAMPLES`]. With `--keep` one.
pub const SAMPLES: u64 = teapot_core::baseline::RECOMMENDED_SAMPLES as u64;

/// Reason words of this command (kebab-case, stable).
pub mod reasons {
    /// The method changes state and `--methods all` was not given.
    pub const STATE_CHANGING: &str = "state-changing";
    /// `--max-requests` leaves no candidate after the samples.
    pub const BUDGET_TOO_SMALL: &str = "budget-too-small";
    /// An answer to the original was a challenge: nothing can be judged.
    pub const ORIGINAL_BLOCKED: &str = "original-blocked";
    /// The original's answers did not agree beyond what the baseline masks.
    pub const ORIGINAL_UNSTABLE: &str = "original-unstable";
    /// With `--keep`: the original's answer does not match the filter.
    pub const KEEP_NOT_MATCHED: &str = "keep-not-matched";
    /// `--keep` is not a filter over the response.
    pub const BAD_KEEP: &str = "bad-keep";
    /// A candidate's answer was a challenge: the run stops, nothing more is
    /// concluded.
    pub const BLOCKED: &str = "blocked";
    /// An answer did not come whole; the request is never sent again.
    pub const OUTCOME_UNKNOWN: &str = "outcome-unknown";
    /// A stop ended the job.
    pub const JOB_STOPPED: &str = "job-stopped";
}

/// Arguments of `teapot flows minimise`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct FlowsMinimiseArgs {
    /// The flow whose request is minimised: an ID, `@last`, `@-n` or `@sel`.
    pub flow: String,
    /// A filter the answer must match instead of being the same as the
    /// original's: response terms only (`status:200 res.body:"role"`), as a
    /// session's logged-out rule. The original is sent once to check it
    /// matches.
    #[serde(default)]
    pub keep: Option<String>,
    /// `get` (default): only a GET or HEAD request is minimised. `all`: any
    /// method; every candidate repeats the action (level 2).
    #[serde(default)]
    pub methods: Methods,
    /// The job's request budget, samples included; default 64.
    #[serde(default)]
    pub max_requests: Option<u64>,
    /// `NAME`: send as that session (its credentials go with every
    /// candidate and are never removed). `anon`: with no credentials.
    /// `none`: the flow as recorded, its cookies and `Authorization`
    /// included as candidates. Default: the project default, else none.
    #[serde(default)]
    pub session: Option<String>,
    /// Print the items and the upper bound of requests beside the units
    /// left; send nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// A part of the request kept without being tried.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NotTried {
    /// The part.
    #[serde(flatten)]
    pub item: Item,
    /// Why: `kept` (the session's own credential), `cut` (past 256 items)
    /// or `long-name`.
    pub why: ItemNote,
}

/// What `flows minimise` did, or with `--dry-run` would do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FlowMinimised {
    /// The job; null with `--dry-run`.
    pub job: Option<u64>,
    /// `planned` (`--dry-run`), or the job's end state: `completed`,
    /// `budget`.
    pub state: String,
    /// Nothing was sent.
    pub dry_run: bool,
    /// The flow minimised.
    pub flow: u64,
    /// Its method.
    pub method: String,
    /// Its path and query, as captured (at most 200 characters).
    pub path: String,
    /// The session it was sent as and where that choice came from.
    pub session: SessionUsed,
    /// `baseline` (the same as the original's answers) or `keep` (matches
    /// `--keep`).
    pub judge: String,
    /// The `--keep` filter; null without one.
    pub keep: Option<String>,
    /// Items that can be removed.
    pub items: u64,
    /// Answers to the original sent first (3; 1 with `--keep`).
    pub samples: u64,
    /// The most candidates the job sends: `max_requests - samples`.
    pub candidate_ceiling: u64,
    /// Sends that count against a ceiling (each one unit): with `--dry-run`
    /// the upper bound, samples plus the candidate ceiling (0 candidates
    /// when there is no item); after a run, the sends made.
    pub units: u64,
    /// Units of the pass's `requests` ceiling left; null when the pass has
    /// no `requests` ceiling.
    pub units_left: Option<u64>,
    /// The job's request budget.
    pub max_requests: u64,
    /// Whether `units` fits the ceiling left; null when not metered.
    pub within_ceiling: Option<bool>,
    /// Requests written.
    pub sent: u64,
    /// Candidates judged.
    pub judgements: u64,
    /// How the search ended: `minimal` (removing any one more item was
    /// judged not the same), `candidate-ceiling`, or the job's budget reason
    /// (`budget-time`); null with `--dry-run`.
    pub end: Option<String>,
    /// True when the result is 1-minimal.
    pub minimal: bool,
    /// Items the smallest request keeps: each was needed (with `minimal`
    /// false, some may not have been tried alone).
    pub needed: Vec<Item>,
    /// Items it leaves out.
    pub not_needed: Vec<Item>,
    /// Parts kept without being tried, and why.
    pub not_tried: Vec<NotTried>,
    /// The flow of the smallest request (a flow the job sent: the last
    /// candidate judged the same, or the first sample when nothing could
    /// go); null with `--dry-run` or when capture is off.
    pub minimised: Option<u64>,
    /// What the baseline saw (region names, never values); null with
    /// `--keep` or `--dry-run`.
    pub baseline: Option<Summary>,
    /// One line: `needed: cookie sid, header x-tenant; not needed: 14 others`.
    pub summary: String,
}

/// `teapot flows minimise`.
#[derive(Debug)]
pub struct FlowsMinimise;

impl Command for FlowsMinimise {
    type Args = FlowsMinimiseArgs;
    type Output = FlowMinimised;
    const SPEC: CommandSpec = CommandSpec::new(
        NAME,
        "Find the smallest request that still gets the same answer",
        "minimised",
    )
    .needs_engine("runs as a job in a running engine, which sends the requests")
    .about(
        "Runs a job (`jobs list`; kind `minimise`) that sends the flow's request again 3 times, so what varies on its own \
         (a timestamp, a request id) is known, then removes headers, cookies, query and form parameters and JSON members \
         by delta debugging, halves first, then single items, in that order. A candidate is the same when its answer has \
         the original's status and no header or body region changed outside what varies (the baseline-aware comparison \
         of the scanner); with --keep FILTER, when its answer matches that filter of response terms instead (the original \
         is sent once to check it does). The smallest request judged the same is stored as a flow (`minimised`; \
         `teapot flows show` redacts it as any flow), and the result names what was needed and what was not, by name, \
         never by value: `needed: cookie sid, header x-tenant; not needed: 14 others`. Host and the framing headers are \
         never removed. With a session (--session NAME, or the project default) its cookies and headers go with every \
         candidate and are never removed; --session none minimises the flow as recorded, its own cookies and \
         Authorization included. Every send is one unit, admitted by the job like any job send (scope, the pass, the \
         window, the per-host rate); --max-requests N (default 64) is the job's budget, samples included, so at most \
         N - 3 candidates go; --dry-run prints that upper bound beside the units left and sends nothing. A refused send, \
         a challenge or an answer that did not come whole stops the run (exit 4 or 2) and is never taken as not the same. \
         A request that is not GET or HEAD is refused (state-changing) unless --methods all: every candidate repeats \
         the action, so that is level 2 (off a terminal it needs --yes). A flow whose request body was only partly \
         captured or was lost, or whose request had not ended, is refused (body-incomplete): wait until it has ended, or \
         send it with its whole body (teapot flows replay ID --body BODY) and minimise the new flow. Original answers that do not agree, or a challenge, stop it before \
         anything is removed (exit 3). Needs a running engine.",
    )
    .mutating()
    .sends()
    .destructive(Destructive::Confirm)
    .columns(&["job", "state", "minimised", "summary"])
    .ascii_text()
    .args(&[
        ArgHint::positional("flow").flow().value_name("FLOW"),
        ArgHint::flag("keep").value_name("FILTER").redact(Redaction::Filter),
        ArgHint::flag("max_requests").value_name("N"),
        ArgHint::flag("session").value_name("NAME|anon|none").words(&["anon", "none"]),
    ])
    .examples(&[
        Example::new(
            "What it would remove and the most it would send",
            "teapot flows minimise 412 --dry-run",
        ),
        Example::new(
            "Minimise as recorded, cookies included",
            "teapot flows minimise 412 --session none",
        ),
        Example::new(
            "Keep only what makes the answer say admin",
            "teapot flows minimise 412 --keep 'status:200 res.body:admin'",
        ),
    ])
    .workflow(&[
        Example::new("Count the requests", "teapot flows minimise 412 --dry-run --json"),
        Example::new("Run it", "teapot flows minimise 412 --session none --json").output(
            r#"{"minimised":{"job":9,"state":"completed","dry_run":false,"flow":412,"method":"GET","path":"/app/_tenant?page=2","session":{"name":null,"source":"flag"},"judge":"baseline","keep":null,"items":16,"samples":3,"candidate_ceiling":61,"units":27,"units_left":null,"max_requests":64,"within_ceiling":null,"sent":27,"judgements":24,"end":"minimal","minimal":true,"needed":[{"kind":"header","name":"x-tenant"},{"kind":"cookie","name":"sid"}],"not_needed":[{"kind":"header","name":"user-agent"}, ...],"not_tried":[],"minimised":436,"baseline":{...},"summary":"needed: header x-tenant, cookie sid; not needed: 14 others"},"advice":[...]}"#,
        ),
        Example::new("The smallest request", "teapot flows show 436"),
    ]);

    fn destructive(args: &FlowsMinimiseArgs) -> Destructive {
        if args.dry_run || args.methods == Methods::Get {
            Destructive::Reversible
        } else {
            Destructive::Confirm
        }
    }
}
