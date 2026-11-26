//! `runs show RUN`: current accounting snapshots across referenced work.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::commands::requests::{LookupAccounting, LookupUnits};
use crate::registry::{ArgHint, Command, CommandSpec, Example, Redaction};

/// Arguments of `teapot runs show RUN`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RunsShowArgs {
    /// The caller grouping key given with `--run`.
    pub run: String,
}

/// One referenced operation in a run snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunMember {
    /// `send` or `job`.
    pub member: String,
    /// The caller's reference for this operation.
    #[serde(rename = "ref")]
    pub reference: String,
    /// The stored job id; null for a send.
    pub job: Option<u64>,
    /// The job kind; null for a send.
    pub kind: Option<String>,
    /// The send or job state at this snapshot.
    pub state: String,
    /// Whether this member is final and its individual accounting is
    /// established.
    pub established: bool,
    /// This member's full receipt-backed accounting.
    pub accounting: LookupAccounting,
}

/// Aggregate accounting over the current members of a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunAccounting {
    /// True only when every current member is individually established.
    pub established: bool,
    /// `member-unestablished` when any current member is not established.
    pub why: Option<String>,
    /// One sentence explaining the snapshot verdict.
    pub message: String,
    /// Number of current durable members.
    pub member_count: u64,
    /// Sums of member units. A field is null when any member's matching
    /// field is unknown; never infer a missing cost from pass totals.
    pub units: LookupUnits,
}

/// The current durable membership and accounting of a caller-named run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunShown {
    /// The caller's run name.
    pub run: String,
    /// Every durable member carrying this name at read time.
    pub members: Vec<RunMember>,
    /// The current aggregate verdict and unit sums.
    pub accounting: RunAccounting,
}

/// `teapot runs show RUN`.
#[derive(Debug)]
pub struct RunsShow;

impl Command for RunsShow {
    type Args = RunsShowArgs;
    type Output = RunShown;
    const SPEC: CommandSpec = CommandSpec::new(
        "runs.show",
        "Show a run's current members and verified accounting",
        "run",
    )
    .about(
        "Reads every referenced send and job recorded with `--run RUN` and returns one \
         current snapshot without sending anything. A run is a grouping key, not a mutable \
         object: there is no close operation, and adding another member later changes the next \
         snapshot. `accounting.established` is true only when every current member is final and \
         its own receipt-backed accounting is established. Aggregate charged, used and unused \
         units are sums only when every member has that value; otherwise the field is null. \
         Each member retains its complete individual accounting so agents can identify exactly \
         what is incomplete. An unknown name exits 1 with `unknown-run`. Works with the engine \
         stopped and never infers cost from pass totals.",
    )
    .args(&[ArgHint::positional("run")
        .redact(Redaction::Kept)
        .value_name("RUN")])
    .columns(&["member", "ref", "job", "kind", "state", "established"])
    .rows_field("members")
    .examples(&[Example::new(
        "Show the current run snapshot as JSON",
        "teapot runs show nightly-2026-11-25 --json",
    )])
    .workflow(&[
        Example::new(
            "Start a referenced job in a run",
            "teapot scan start --ref scan-1 --run nightly-2026-11-25",
        ),
        Example::new(
            "Add a referenced one-off send",
            "teapot requests send GET https://app.example.test/health --ref health-1 --run nightly-2026-11-25",
        ),
        Example::new(
            "Read the current receipt-backed aggregate",
            "teapot runs show nightly-2026-11-25 --json",
        ),
    ]);
}
