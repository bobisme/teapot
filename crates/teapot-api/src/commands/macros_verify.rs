//! `macros verify <name> [--session] [--dry-run] --yes`: types (plan 7, 9.8).
//!
//! Level 2: the macro runs **twice**, one run after the other, in one job
//! of kind [`JOB_KIND`] (`macro-verify`); the second run starts only when
//! the first completed. Then the two runs are compared, step by step, and
//! the result says what would break tomorrow:
//!
//! | Finding (`kind`) | What it means |
//! |---|---|
//! | `unexplained` | a request sends a value the file writes out literally and no response of the run held (the recorded token left in place: the server hands out a new one each run, so the replay goes stale). The same word `macros check` uses |
//! | `differs` | a value of a request differs between the two runs at the same step and location, and nothing in the file (a reference, a substitution, a `compute` step) produces it |
//! | `class-changed` | a step's response class changed between the runs (`2xx` then `4xx`, ...) |
//! | `redirect-changed` | a `3xx` answered a different place (the path of `Location`) in the second run |
//! | `incomplete` | a flow was not recorded or a body was cut at the read limit: the runs could not be compared, which is not a pass |
//!
//! A finding names the step, the location, the parameter's name and the size
//! of the value (`<24 bytes>`), never any byte of it. A run that stops
//! early (an extract rule that finds nothing, an unknown outcome, a
//! challenge, a refusal) fails the verification with the runner's own
//! reason and exit code (`macros run`'s table), and the second run never
//! starts after an unknown outcome in the first, so the server's action is
//! counted once. One exception: an `extract-missing` that the steps sent so
//! far explain (a literal the server did not issue, found by the
//! comparison above) is reported as those findings, exit 3, because they are
//! its cause; the failed step is in `run_failure`.
//!
//! # Marker and exit codes
//!
//! Only a verification with no finding and two complete runs writes the
//! `verified` marker (`[verified]` in the file: the digest of the macro and
//! the time, `macros list` reads it) and says so in `verified`. Any later
//! change to what the macro sends clears it.
//!
//! | Exit | When |
//! |---|---|
//! | 0 | verified; the marker is written |
//! | 1 | usage: no `--yes` off a terminal (the error names the state-changing steps and says the macro "will run 2 times"), a bad name or session, a macro that does not load |
//! | 3 | findings, or the runs could not be compared |
//! | the runner's | a run failed: 2 for `extract-missing` and `outcome-unknown`, 4 for `blocked`, `session-origin` and every refusal |
//!
//! Handlers: `teapot-engine::commands::macros_verify`; the comparison is
//! `teapot-engine::macros::verify`.
//!
//! Owner: bn-1ocx (M4, notes/m4-layout.md).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Destructive, Example};

/// The dotted name.
pub const NAME: &str = "macros.verify";

/// The kind of the job a verification is (`jobs.kind`).
pub const JOB_KIND: &str = "macro-verify";

/// How many times the macro runs.
pub const RUNS: u32 = 2;

/// The reason of the failed gate (exit 3).
pub const FINDINGS_REASON: &str = "macro-verify-findings";

/// Reason words of a finding's `kind` (kebab-case, stable).
pub mod kinds {
    /// A literal the file replays that no response of the run held (the
    /// word `macros check` uses).
    pub const UNEXPLAINED: &str = "unexplained";
    /// A request value that differs between the runs with nothing in the
    /// file that produces it.
    pub const DIFFERS: &str = "differs";
    /// A step's response class changed between the runs.
    pub const CLASS_CHANGED: &str = "class-changed";
    /// A redirect went to another path in the second run.
    pub const REDIRECT_CHANGED: &str = "redirect-changed";
    /// The runs could not be compared (a flow not recorded, a body cut).
    pub const INCOMPLETE: &str = "incomplete";
}

/// Arguments of `teapot macros verify`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct MacrosVerifyArgs {
    /// The macro: its file name without `.toml`.
    pub name: String,
    /// `NAME`: the session the steps are sent as. `anon`: no credentials.
    /// `none`: no session. Default: the project's default session
    /// (`sessions use`), else none.
    #[serde(default)]
    pub session: Option<String>,
    /// List the steps, those that change state and the requests the two
    /// runs need against the units left; send nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// How one step went in one run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunStep {
    /// How it ended: `complete`, `unknown`, `stopped`, `refused`, `failed`,
    /// `planned` or `not-run` (as in `macros run`).
    pub outcome: String,
    /// The response status; null without one.
    pub status: Option<u16>,
    /// The response class: `2xx`, `3xx`, `4xx`, `5xx`, `1xx`, `blocked`;
    /// null without a response.
    pub class: Option<String>,
    /// The flow recorded for it; null when nothing was sent or capture is
    /// off.
    pub flow: Option<u64>,
}

/// One step, in both runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VerifyStep {
    /// The step, from 1.
    pub step: u32,
    /// The method.
    pub method: String,
    /// The URL as written in the file, references by name. Text from a
    /// file: escaped before it reaches a terminal.
    pub url: String,
    /// The step changes state on the target.
    pub state_changing: bool,
    /// The first run; null with `--dry-run`.
    pub first: Option<RunStep>,
    /// The second run; null when it did not start or with `--dry-run`.
    pub second: Option<RunStep>,
    /// Both runs answered the same class (and the same redirect path);
    /// null when either has no answer.
    pub same_class: Option<bool>,
}

/// One thing the verification found wrong or could not check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VerifyFinding {
    /// The step, from 1; null for a finding about the whole macro.
    pub step: Option<u32>,
    /// `unexplained`, `differs`, `class-changed`, `redirect-changed` or
    /// `incomplete`.
    pub kind: String,
    /// Where: `form`, `query`, `json`, `header`, `path`, `cookie`, or
    /// `response` for a class. Null when there is none.
    pub location: Option<String>,
    /// The parameter's name. A name, never a value.
    pub name: Option<String>,
    /// The size of the value (`<16 bytes>`). Never a byte of it.
    pub size: Option<String>,
    /// What is wrong, in one line. Never a credential value.
    pub detail: String,
    /// What to do about it, when teapot knows.
    pub fix: Option<crate::registry::CommandLine>,
}

/// The marker a verification wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Marker {
    /// The digest the marker holds (`blake3:` and 64 hex digits): over the
    /// macro without `[verified]`.
    pub digest: String,
    /// When, as RFC 3339.
    pub at: String,
}

/// The step a run stopped at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunFailed {
    /// Which run: 1 or 2.
    pub run: u32,
    /// The step, from 1; null for a failure before the first step.
    pub step: Option<u32>,
    /// The runner's reason word (`extract-missing`, ...).
    pub reason: String,
    /// The runner's message.
    pub message: String,
}

/// What `macros verify` did, or with `--dry-run` would do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MacroVerified {
    /// The macro.
    pub name: String,
    /// The session the steps went as and where the choice came from, as
    /// every sending command reports it (`{"name": "alice", "source":
    /// "flag"}`; `name` is null with no session, `--session none` included).
    pub session: super::sessions::SessionUsed,
    /// The job; null with `--dry-run`.
    pub job: Option<u64>,
    /// True when nothing was sent.
    pub dry_run: bool,
    /// `verified`, `findings` (see `findings`), or `planned`
    /// (`--dry-run`).
    pub outcome: String,
    /// True when the macro was verified and the marker written.
    pub verified: bool,
    /// How many times the macro runs: 2.
    pub runs: u32,
    /// How many runs started.
    pub runs_started: u32,
    /// The steps marked state-changing (from 1): each is sent in every
    /// run.
    pub state_changing: Vec<u32>,
    /// Sends of state-changing steps the verification makes: runs times
    /// the steps above.
    pub state_changing_sends: u64,
    /// Requests the verification sent (with `--dry-run`: would send): one
    /// unit each, runs times the steps.
    pub units: u64,
    /// Units of the pass's `requests` ceiling left; null when requests are
    /// not metered.
    pub units_left: Option<u64>,
    /// The steps, in both runs.
    pub steps: Vec<VerifyStep>,
    /// Everything wrong or not compared, by step.
    pub findings: Vec<VerifyFinding>,
    /// The marker written; null when none was.
    pub marker: Option<Marker>,
    /// The run that stopped early, when its failure is reported with the
    /// findings that caused it; null otherwise.
    pub run_failure: Option<RunFailed>,
}

/// `teapot macros verify`.
#[derive(Debug)]
pub struct MacrosVerify;

impl Command for MacrosVerify {
    type Args = MacrosVerifyArgs;
    type Output = MacroVerified;
    const SPEC: CommandSpec = CommandSpec::new(
        NAME,
        "Run a macro twice and confirm it still works the second time",
        "verification",
    )
    .needs_engine("runs as a job in a running engine, which sends the steps")
    .about(
        "Runs the macro TWICE, one run after the other, in one job (`jobs list`; kind `macro-verify`), as the session, \
         through the same runner as `macros run`, and compares the runs step by step: \
         a value the file writes out literally that no response of the run held (a recorded token left in place: the server hands out \
         a new one each run, so the macro goes stale); a request value that differs between the runs with nothing in the file that \
         produces it; a step whose response class changed (2xx then 4xx) or whose redirect went elsewhere. \
         A finding names the step, the location, the name and the size of the value, never the value. \
         Without a finding, and with both runs complete, the macro gets its `verified` marker (the digest of what it sends and the time), \
         which `macros list` shows and any later change to the file clears. \
         Every state-changing step is sent twice (a checkout places two orders) and every step costs a unit in each run, \
         so the command is level 2: off a terminal it needs --yes, and its confirmation says how many state-changing steps there are and that the macro \"will run 2 times\". \
         --dry-run lists them and the units, and sends nothing. \
         A run that stops early (an extract rule that finds nothing, a challenge, a refusal) fails with the runner's reason and exit code; \
         an unknown outcome in the first run (the step was written or may have been emitted by an alternate transport and no complete answer came) stops everything and the second run never starts. \
         --session NAME runs as that session; `--session anon` sends with no credentials; `--session none` sends no session, \
         overriding the project default (`teapot sessions use`), which applies without the flag; a macro that names `{{secret:...}}` or \
         `{{session...}}` needs a real session (`macro-foreign-secret`, exit 4, for a secret; `macro-needs-session`, exit 1, for a session cookie or header). \
         The comparison holds at most 32 MiB of bodies in all (1 MiB each, both runs); once that is spent, later bodies count as cut and the result has an `incomplete` finding (exit 3) saying how many bytes were read and at which step the budget ended, and no marker is written. \
         On success the macro file is rewritten in canonical form (hand formatting and comments are not kept). \
         Exit 0 verified; exit 3 findings. Needs a running engine.",
    )
    .mutating()
    .sends()
    .destructive(Destructive::Confirm)
    .rows_field("steps")
    .columns(&["step", "method", "url", "state_changing", "first", "second", "same_class"])
    .ascii_text()
    .args(&[
        ArgHint::positional("name").value_name("NAME"),
        ArgHint::flag("session").value_name("NAME|anon|none").words(&["anon", "none"]),
    ])
    .examples(&[
        Example::new(
            "What the two runs would send and cost",
            "teapot macros verify checkout --session alice --dry-run",
        ),
        Example::new(
            "Verify it as alice",
            "teapot macros verify checkout --session alice --yes",
        ),
    ])
    .workflow(&[
        Example::new("Read the macro", "teapot macros show checkout"),
        Example::new(
            "See the steps, the state-changing ones and the units",
            "teapot macros verify checkout --session alice --dry-run --json",
        ),
        Example::new(
            "Run it twice and compare",
            "teapot macros verify checkout --session alice --yes --json",
        )
        .output(
            r#"{"verification":{"name":"checkout","session":{"name":"alice","source":"flag"},"job":12,"dry_run":false,"outcome":"findings","verified":false,"runs":2,"runs_started":2,"state_changing":[2,3],"state_changing_sends":4,"units":6,"units_left":94,"steps":[...],"findings":[{"step":3,"kind":"unexplained","location":"json","name":"$.checkout_token","size":"<8 bytes>","detail":"step 3 sends json `$.checkout_token` (<8 bytes>) as the file writes it, and no response of the run held it: ...","fix":"..."}],"marker":null,"run_failure":null},"advice":[...]}"#,
        ),
        Example::new("The marker shows in the list", "teapot macros list"),
    ]);

    fn destructive(args: &MacrosVerifyArgs) -> Destructive {
        if args.dry_run {
            Destructive::Reversible
        } else {
            Destructive::Confirm
        }
    }
}
