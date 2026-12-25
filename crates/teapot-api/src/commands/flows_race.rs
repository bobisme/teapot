//! `flows race <id>`: types (plan 9.9, 7.1, 9.5).
//!
//! `flows race <id> [--times N] [--with <id>...] [--macro NAME --step N]
//! [--once] [--success <filter>]` tests whether an application handles
//! concurrent identical requests safely (a coupon that may be used once, a
//! balance that may not go below zero). The requests are written up to
//! their last byte on N connections opened first, and the last bytes are
//! written together (HTTP/1 last-byte synchronisation). With `--http2`, or
//! by default for a recorded HTTP/2 flow, one fresh HTTP/2 connection holds
//! every stream's terminal frame and releases them in one write. A job of
//! kind [`JOB_KIND`] runs it. That is a plaintext transport-write boundary,
//! not a claim about syscall, TLS-record, TCP-segment or NIC packetization.
//! Upstream h2c is not supported: an HTTP/2 race against a cleartext `http`
//! destination is refused before any request is admitted, dialled or sent.
//!
//! # What is raced
//!
//! - `flows race 412 --times 20`: 20 copies of flow 412's request.
//! - `flows race 412 --times 1 --with 415`: different requests against each
//!   other (`--with` repeats). Without `--times` a race with `--with` sends
//!   one copy of each flow; without `--with` it sends [`DEFAULT_TIMES`]
//!   copies.
//! - `flows race --macro checkout --step 3 --session alice`: the steps
//!   before step 3 run once, fresh, in the job; `--times` copies of step 3
//!   are raced, built with the variables the earlier steps bound.
//!
//! A race holds one host: every request goes to the same scheme, host and
//! port (`race-mixed-hosts` otherwise). 2 to 100 requests.
//!
//! # Units
//!
//! The race's N requests and, with `--macro`, the earlier steps' units are
//! counted before any connection is opened ([`FlowRaced::units`]): with
//! fewer left under the pass ceiling the race is refused whole and sends
//! nothing, costs nothing and is never tried again. `--dry-run` prints the
//! count beside the units left. To keep that count exact, each earlier
//! macro step is one request only: it applies the chosen session and an
//! already-fresh CSRF value, but does not fetch a CSRF source, run a login
//! macro or retry. A session that is not ready makes the prep fail instead
//! of adding an unreserved request.
//!
//! # Results
//!
//! Responses are grouped by how the request ended, status and body length
//! ([`RaceGroup`]): "19 x 409, 1 x 200" is the safe answer, "20 x 200" on an
//! action that may happen once is a finding. The groups name the flows
//! behind them, never a body. `--once` states that the action should have
//! succeeded once: when more than one request is in the success class
//! (a 2xx answer, or an answer matching `--success FILTER`) a
//! [`CHECK_ID`] finding is recorded with the successful flows as its
//! evidence. Without `--once` the result is the table and advice naming
//! `--once`.
//!
//! # Refusals and exits
//!
//! | Exit | When |
//! |---|---|
//! | 0 | the race ran (whatever the answers), or `--dry-run` |
//! | 1 | usage: no such flow or macro step, a size outside 2 to 100, a bad filter, `--yes` missing off a terminal |
//! | 2 | the job was stopped, or the race was given up before the release (a connection refused or closed): no last byte was written, the server did nothing |
//! | 4 | a send was refused: scope, the pass, the window, the ceiling (`ceiling-reached`), the job's budget, a host stopped after challenges |
//!
//! A request written whole with no complete answer is reported as
//! `outcome-unknown` in the table (exit 0): the server may have acted and
//! the request is never sent again.
//!
//! Handlers: `teapot-engine::commands::flows_race`; the engine is
//! `teapot-engine::race`.
//!
//! Owner: bn-31fz (M5, notes/m5-layout.md).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::crawl::BackendRefused;
use super::sessions::SessionUsed;
use crate::registry::{ArgHint, Command, CommandSpec, Destructive, Example, Redaction};

/// The dotted name.
pub const NAME: &str = "flows.race";

/// The kind of the job (`jobs.kind`); `teapot_engine::race::JOB_KIND` is
/// the same word (a test holds them together).
pub const JOB_KIND: &str = "race";

/// Copies of the request sent when `--times` is not given and there is no
/// `--with`.
pub const DEFAULT_TIMES: u32 = 20;

/// The id of the finding `--once` records.
pub const CHECK_ID: &str = "race.condition";

/// The reproduction state of that finding: its reproduction is the race,
/// and the stored note's `command` is the `flows race` line that runs it
/// again.
pub const REPRO_STATE: &str = "race";

/// Reason words of this command (kebab-case, stable).
pub mod reasons {
    /// The race has fewer than 2 or more than 100 requests.
    pub const RACE_SIZE: &str = "race-size";
    /// `--success` is not a filter over the response.
    pub const BAD_SUCCESS: &str = "bad-success";
    /// The race was given up before the release: no last byte was written.
    pub const RACE_ABORTED: &str = "race-aborted";
    /// A stop ended the job before the release.
    pub const JOB_STOPPED: &str = "job-stopped";
    /// A step before the raced one failed: nothing was raced.
    pub const EARLIER_STEP_FAILED: &str = "earlier-step-failed";
}

/// Arguments of `teapot flows race`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct FlowsRaceArgs {
    /// A caller reference for this race job. Each race member and earlier
    /// macro step is its own Hallpass debit, verified with `jobs lookup`.
    #[serde(default, rename = "ref")]
    pub job_reference: Option<String>,
    /// Group this referenced job in the current `runs show` snapshot.
    /// Requires `--ref`.
    #[serde(default)]
    pub run: Option<String>,
    /// The flow whose request is raced: an ID, `@last`, `@-n` or `@sel`. Not with
    /// `--macro`.
    #[serde(default)]
    pub flow: Option<String>,
    /// Copies of the request, 1 to 100 (a race has 2 to 100 requests in
    /// all). Default 20; with `--with`, 1.
    #[serde(default)]
    pub times: Option<u32>,
    /// Another flow raced against it, once: an ID, `@last`, `@-n` or `@sel`.
    /// Repeatable. All requests must go
    /// to one host.
    #[serde(default)]
    pub with: Vec<String>,
    /// Race a step of this macro (its file name without `.toml`): the steps
    /// before `--step` run fresh in the same job, their variables go into
    /// the step. Needs `--step`.
    #[serde(default, rename = "macro")]
    pub macro_name: Option<String>,
    /// With `--macro`: the step to race, from 1.
    #[serde(default)]
    pub step: Option<u32>,
    /// Say the action should succeed once: more than one success is then a
    /// `race.condition` finding.
    #[serde(default)]
    pub once: bool,
    /// What counts as a success with `--once`: a filter of response terms
    /// (`status:200 res.body:"redeemed"`). Default: a 2xx answer.
    #[serde(default)]
    pub success: Option<String>,
    /// Use one HTTP/2 connection and release every stream's `END_STREAM` frame
    /// in one transport write. This is also the default for an HTTP/2 flow.
    /// Requires `https`; cleartext h2c is refused before the race starts.
    #[serde(default)]
    pub http2: bool,
    /// `NAME`: send as that session. `anon`: with no credentials. `none`:
    /// the request as recorded. Default: the project default, else none.
    #[serde(default)]
    pub session: Option<String>,
    /// Print the requests, the units and the earlier steps; send nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// Responses that ended alike.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RaceGroup {
    /// How the requests ended: `answered`, `outcome-unknown`, `withheld`,
    /// `stopped`, `refused` or `failed`.
    pub state: String,
    /// Their status; null when none came.
    pub status: Option<u16>,
    /// Their response body length in bytes; null when none came.
    pub length: Option<u64>,
    /// Whether they count as a success (see `--once`).
    pub success: bool,
    /// How many.
    pub count: u64,
    /// Their flows, in request order.
    pub flows: Vec<u64>,
}

/// The finding `--once` recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RaceFinding {
    /// The finding's id (`teapot findings show ID`).
    pub id: u64,
    /// False when the same finding existed already (this report merged).
    pub new: bool,
    /// The check that recorded it: always `race.condition`.
    pub check: String,
}

/// What `flows race` did, or with `--dry-run` would do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FlowRaced {
    /// The job; null with `--dry-run`.
    pub job: Option<u64>,
    /// `planned` (`--dry-run`), or how the race ended: `released`,
    /// `stopped` or `aborted`.
    pub state: String,
    /// Nothing was sent.
    pub dry_run: bool,
    /// `http1-last-byte` or `http2-single-packet`.
    pub protocol: String,
    /// The flow raced; null with `--macro`.
    pub flow: Option<u64>,
    /// The flows raced with it.
    pub with: Vec<u64>,
    /// The macro raced.
    #[serde(rename = "macro")]
    pub macro_name: Option<String>,
    /// The step raced, from 1.
    pub step: Option<u32>,
    /// The method of the (first) request raced.
    pub method: String,
    /// Its path and query as written (at most 200 characters).
    pub path: String,
    /// The host held (`scheme://host:port`); empty with `--macro --dry-run`.
    pub host: String,
    /// The session it was sent as and where that choice came from.
    pub session: SessionUsed,
    /// Requests in the race.
    pub requested: u64,
    /// Requests that change state (not GET or HEAD), counting the earlier
    /// steps of a macro that do.
    pub state_changing: u64,
    /// Steps of the macro that run before the raced one.
    pub earlier_steps: u64,
    /// Units the call needs: the race's requests and the earlier steps.
    pub units: u64,
    /// Units of the pass's `requests` ceiling left; null when not metered.
    pub units_left: Option<u64>,
    /// Whether `units` fits the ceiling; null when not metered.
    pub within_ceiling: Option<bool>,
    /// Last bytes written.
    pub released: u64,
    /// HTTP/2 `END_STREAM` frames definitely accepted in the one release
    /// write; zero for HTTP/1 and before a release.
    pub final_frames_in_one_write: u64,
    /// Requests whose terminal-frame acceptance is unknown after a write
    /// error. They are never retried or described as definitely withheld.
    pub release_ambiguous: u64,
    /// Bytes definitely accepted from the one HTTP/2 release write; null
    /// when the writer returned an ambiguous error or no write was attempted.
    pub release_bytes_written: Option<u64>,
    /// Bytes offered in the one HTTP/2 release write.
    pub release_bytes_attempted: u64,
    /// Engine nanoseconds between the first and the last last-byte write
    /// (0 when they were written in one step); null before a release.
    pub release_spread_ns: Option<u64>,
    /// Requests of a relayed client to the host that went through while it
    /// was held: nonzero means other traffic may have disturbed the race.
    pub relayed_during: u64,
    /// `--once` was given.
    pub once: bool,
    /// What counted as a success: `2xx` or the `--success` filter.
    pub success_class: String,
    /// Requests in the success class.
    pub successes: u64,
    /// The responses, grouped; the largest group last.
    pub groups: Vec<RaceGroup>,
    /// The finding `--once` recorded; null otherwise.
    pub finding: Option<RaceFinding>,
    /// The requests the selected upstream backend refused before sending, by
    /// host: which, why, and the command that returns the host to native.
    /// Nothing of them reached the target. Omitted when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backend_refused: Vec<BackendRefused>,
    /// One line: `20 requests, 20 x 200: 20 successes`.
    pub summary: String,
}

/// `teapot flows race`.
#[derive(Debug)]
pub struct FlowsRace;

impl Command for FlowsRace {
    type Args = FlowsRaceArgs;
    type Output = FlowRaced;
    const SPEC: CommandSpec = CommandSpec::new(
        NAME,
        "Send copies of a request at the same moment and group the answers",
        "raced",
    )
    .needs_engine("runs as a job in a running engine, which sends the requests")
    .omit_empty()
    .about(
        "Runs a job (`jobs list`; kind `race`) that tests whether the application handles concurrent identical requests safely. \
         For HTTP/1 it opens one connection for each request first, writes every request except its last byte, and only when all are staged \
         writes the last bytes together. --http2 instead uses one fresh HTTP/2 connection, stages every stream without END_STREAM, then \
         releases every terminal frame in one plaintext transport write (not a physical-packet guarantee); a recorded HTTP/2 flow selects this by default. It requires https; cleartext h2c is refused before the race starts. \
         --times N sends N copies of the flow's request (2 to 100 requests in all; default 20); --with FLOW adds another flow's request, \
         once, to race different requests against each other (repeatable); --macro NAME --step N races step N of a macro: the steps \
         before it run once, fresh, in the same job, and --times copies of step N are raced. A race holds one host, so every request \
         must go to the same scheme, host and port. \
         The race's requests and the earlier steps' units are counted before any connection is opened: with fewer left under the pass \
         ceiling the race is refused whole (ceiling-reached) and sends nothing and costs nothing. --dry-run prints the count beside the \
         units left and sends nothing. A raced request is never followed through a redirect and never sent again: one written whole with \
         no complete answer is outcome-unknown (the server may have acted). A stop, a refused or closed connection before the release \
         writes no last byte, so the server does nothing. \
         The answers are grouped by status and body length with the flows behind each group: `19 x 409, 1 x 200` is the safe answer; \
         `20 x 200` on an action that may happen once is a finding. --once states that the action should have succeeded once: when more \
         than one request is in the success class (a 2xx answer, or an answer matching --success FILTER of response terms) a race.condition \
         finding is recorded with the successful flows as evidence. Without --once the result names it. \
         Every race repeats the request at once, so it is level 2 (off a terminal it needs --yes), --dry-run level 1. Needs a running engine.",
    )
    .mutating()
    .sends()
    .destructive(Destructive::Confirm)
    .rows_field("groups")
    .columns(&["count", "status", "length", "state", "success", "flows"])
    .bool_words(&[("success", "success", "-")])
    .ascii_text()
    .args(&[
        ArgHint::flag("ref").value_name("REF"),
        ArgHint::flag("run").value_name("RUN"),
        ArgHint::positional("flow").flow().value_name("FLOW"),
        ArgHint::flag("times").value_name("N"),
        ArgHint::flag("with").flow()
                .redact(Redaction::Kept).value_name("FLOW"),
        ArgHint::flag("macro").value_name("NAME"),
        ArgHint::flag("step").value_name("N"),
        ArgHint::flag("success").value_name("FILTER").redact(Redaction::Filter),
        ArgHint::flag("http2"),
        ArgHint::flag("session").value_name("NAME|anon|none").words(&["anon", "none"]),
    ])
    .examples(&[
        Example::new(
            "What a race would send and cost",
            "teapot flows race 412 --times 20 --dry-run",
        ),
        Example::new(
            "Redeem a one-time coupon 20 times at once; more than one success is a finding",
            "teapot flows race 412 --times 20 --once --yes",
        ),
        Example::new(
            "Race two different requests against each other",
            "teapot flows race 412 --with 415 --yes",
        ),
        Example::new(
            "Race step 3 of a macro, the steps before it run first",
            "teapot flows race --macro checkout --step 3 --session alice --times 10 --once --yes",
        ),
        Example::new(
            "Say what a success is",
            "teapot flows race 412 --times 20 --once --success 'status:200 res.body:redeemed' --yes",
        ),
    ])
    .workflow(&[
        Example::new(
            "Count the requests",
            "teapot flows race 412 --times 20 --dry-run --json",
        ),
        Example::new("Race them", "teapot flows race 412 --times 20 --once --yes --json").output(
            r#"{"raced":{"job":9,"state":"released","dry_run":false,"protocol":"http1-last-byte","flow":412,"with":[],"macro":null,"step":null,"method":"POST","path":"/app/race/coupon/c1/redeem","host":"http://127.0.0.1:8080","session":{"name":null,"source":"flag"},"requested":20,"state_changing":20,"earlier_steps":0,"units":20,"units_left":980,"within_ceiling":true,"released":20,"final_frames_in_one_write":0,"release_ambiguous":0,"release_bytes_written":null,"release_bytes_attempted":0,"release_spread_ns":0,"relayed_during":0,"once":true,"success_class":"2xx","successes":20,"groups":[{"state":"answered","status":200,"length":31,"success":true,"count":20,"flows":[431,...]}],"finding":{"id":3,"new":true,"check":"race.condition"},"summary":"20 requests: 20 x 200; 20 successes"},"advice":[...]}"#,
        ),
        Example::new("Read the finding", "teapot findings show 3"),
    ]);

    fn destructive(args: &FlowsRaceArgs) -> Destructive {
        if args.dry_run {
            Destructive::Reversible
        } else {
            Destructive::Confirm
        }
    }
}
