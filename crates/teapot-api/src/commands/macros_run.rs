//! `macros run <name> [--session NAME] [--until N] [--dry-run]`: types
//! (plan 9.3, 9.8).
//!
//! A job of kind [`JOB_KIND`] (`macro-run`) whose settings name the macro
//! (`{"macro": "<name>", ...}`): each step in order goes through the job's
//! admission and the session sender, then its extract rules set variables
//! for the later steps. The result lists each step's status, class and
//! flow, which variables it set (names and lengths) and which references it
//! used (names). No value is ever in the output, an error, the audit row or
//! the job's result. Handlers: `teapot-engine::commands::macros_run`; the
//! runner is `teapot-engine::macros::run`.
//!
//! # Exit codes
//!
//! A run that ends before its last step (or before `--until`) is an error:
//!
//! | Reason | Exit | When |
//! |---|---|---|
//! | `extract-missing` | 2 | an extract rule found nothing; names the step and the rule, never what the body held |
//! | `outcome-unknown` | 2 | the step was written or may have been emitted by an alternate transport and no complete answer came; never sent again |
//! | `blocked` | 4 | the step was answered with a challenge |
//! | `session-origin` | 4 | a `{{secret:...}}` or `{{session.header...}}` reference of a step whose URL is not one of the session's origins; nothing of that step was sent |
//! | the refusal's own (`out-of-scope`, `ceiling-reached`, ...) | 4 | scope, the pass, the window or the job's budget refused the step; it cost nothing |
//! | the command's own | its own | a `compute` command failed |
//! | `macro-needs-session`, `secret-missing` | 1 | found when the run is loaded, before anything is sent |
//! | `macro-foreign-secret` | 4 | the macro names another session's secrets (or any secret, as anon or none); found when the run is loaded, before anything is sent |
//! | `no-such-session` | 1 | `--session` (or the project default) names no session; the fix is `teapot sessions list` |
//!
//! # Confirmation
//!
//! Level 2 (`--yes` off a terminal), `--dry-run` level 1: a macro's steps are
//! real actions (a checkout places an order) and the registry decides the
//! level from the arguments, which cannot see the file's `state_changing`
//! marks. `flows replay` of a `POST` is level 1; a run sends a whole
//! sequence, so it is at least that and asks once for all of it (plan 13
//! puts `macros verify` of a state-changing step at level 2 for the same
//! reason).
//!
//! Owner: bn-3v8u (M4, notes/m4-layout.md).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Destructive, Example};

/// The dotted name.
pub const NAME: &str = "macros.run";

/// The kind of the job a run is (`jobs.kind`).
pub const JOB_KIND: &str = "macro-run";

/// The key of the job's settings that names the macro: `macros list` and
/// `macros show` find a macro's last run by it.
pub const MACRO_SETTING: &str = "macro";

/// Arguments of `teapot macros run`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct MacrosRunArgs {
    /// The macro: its file name without `.toml`.
    pub name: String,
    /// `NAME`: the session the steps are sent as. `anon`: no credentials.
    /// `none`: no session. Default: the project's default session
    /// (`sessions use`), else none.
    #[serde(default)]
    pub session: Option<String>,
    /// Stop after this step (from 1): the steps after it are not sent.
    #[serde(default)]
    pub until: Option<u32>,
    /// List the steps, which change state, and the units the run needs
    /// against the units left; send nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// A variable a step set: its name and the length of its value. Never the
/// value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VariableSet {
    /// The variable.
    pub name: String,
    /// Bytes in its value.
    pub len: u64,
    /// `extract` (an extract rule of this step) or `compute` (this step's
    /// compute command).
    pub by: String,
}

/// One step of a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StepRun {
    /// The step, from 1.
    pub step: u32,
    /// The method.
    pub method: String,
    /// The URL as written in the file, references by name. Text from a
    /// file: escaped before it reaches a terminal.
    pub url: String,
    /// The step changes state on the target.
    pub state_changing: bool,
    /// The compute command, or null.
    pub compute: Option<String>,
    /// `complete` (sent and answered), `unknown` (written, no complete
    /// answer), `stopped` (a stop cut it), `refused` (not sent: a refusal or
    /// a failure before sending), `failed` (sent, then its extraction or
    /// check failed), `planned` (`--dry-run`) or `not-run` (after the step
    /// that ended the run, or past `--until`).
    pub outcome: String,
    /// The response status; null without one.
    pub status: Option<u16>,
    /// The response class: `2xx`, `3xx`, `4xx`, `5xx`, `1xx`, or `blocked`
    /// (a challenge); null without a response.
    pub class: Option<String>,
    /// The flow recorded for it; null when nothing was sent or capture is
    /// off.
    pub flow: Option<u64>,
    /// The variables it set, in order.
    pub set: Vec<VariableSet>,
    /// The references it used, by name, each once (`{{csrf}}`,
    /// `{{secret:alice.password}}`).
    pub references: Vec<String>,
    /// Why it did not complete, as a reason word; null otherwise.
    pub reason: Option<String>,
    /// Header names the session's origin rule kept off this step's request
    /// (names only; empty when none).
    #[serde(default)]
    pub withheld: Vec<String>,
    /// Names of the CSRF tokens the session's tracking replaced in this
    /// step's request (names only; empty when none).
    #[serde(default)]
    pub csrf_refreshed: Vec<String>,
    /// What the session sender did about a logged-out answer to
    /// this step (a login, a retry of a `GET` or `HEAD` step, a pause);
    /// null when its answer was not logged-out.
    pub relogin: Option<super::sessions::ReloginUsed>,
}

/// What `macros run` did, or with `--dry-run` would do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MacroRun {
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
    /// `completed` (every step), `until` (stopped after `--until`) or
    /// `planned` (`--dry-run`).
    pub outcome: String,
    /// The steps marked state-changing that this run sends (from 1).
    pub state_changing: Vec<u32>,
    /// Units: the steps the run sent, each counting against a pass
    /// `requests` ceiling whether or not the pass has one (with
    /// `--dry-run`: the steps it would send).
    pub units: u64,
    /// Units of the pass's `requests` ceiling left; null when the pass has
    /// no `requests` ceiling (units are not metered).
    pub units_left: Option<u64>,
    /// The steps, in order.
    pub steps: Vec<StepRun>,
    /// Every variable bound at the end, names and lengths.
    pub variables: Vec<VariableSet>,
}

/// `teapot macros run`.
#[derive(Debug)]
pub struct MacrosRun;

impl Command for MacrosRun {
    type Args = MacrosRunArgs;
    type Output = MacroRun;
    const SPEC: CommandSpec = CommandSpec::new(
        NAME,
        "Run a macro's steps in order as a session",
        "run",
    )
    .needs_engine("runs as a job in a running engine, which sends the steps")
    .about(
        "Runs a macro as a job: each step in order goes through the session \
         sender (its cookies by cookie rules, its headers and secrets only to \
         its origins), the scope, the pass and one unit, then its extract \
         rules set variables for the later steps and its compute command (a \
         Lua command, `t.command`) sets values the rules cannot. References \
         are resolved when the step is sent: `{{secret:<session>.<name>}}` \
         and `{{session.header.<name>}}` only for a step whose URL is one of \
         the session's origins (else the run stops there, `session-origin`), \
         and a macro may name only the session it runs as. Redirects are not \
         followed: a 3xx is the step's answer. Each step's status, class \
         (2xx, 3xx, ..., blocked) and flow are printed, with the variables it \
         set (names and lengths, never values). The run stops at the first \
         step that fails: an extract rule that finds nothing \
         (`extract-missing`, naming the step and the rule), an unknown \
         outcome (exit 2, never sent again), a challenge (`blocked`), or a \
         refusal (exit 4, nothing spent). --until N stops after step N. \
         --dry-run lists the steps, which change state and the units needed \
         against the units left, and sends nothing. A run's steps are real \
         actions, so it is level 2: off a terminal it needs --yes. The run \
         is a job (`jobs list`); `macros list` shows its end as the macro's \
         last run. --session NAME runs as that session; `--session anon` sends \
         with no credentials (Cookie, Authorization and every session's extra \
         header names are removed); `--session none` sends no session, \
         overriding the project default; without it the project default \
         (`teapot sessions use`) applies. A macro that names `{{secret:...}}` or \
         `{{session...}}` needs a real session: anon and none refuse it \
         (`macro-foreign-secret`, exit 4, for a secret; `macro-needs-session`, exit 1, \
         for a session cookie or header). Pass --session explicitly. Needs a running engine.",
    )
    .mutating()
    .sends()
    .destructive(Destructive::Confirm)
    .rows_field("steps")
    .columns(&["step", "method", "url", "outcome", "status", "class", "flow", "set", "withheld", "csrf_refreshed"])
    .ascii_text()
    .args(&[
        ArgHint::positional("name").value_name("NAME"),
        ArgHint::flag("session").value_name("NAME|anon|none").words(&["anon", "none"]),
        ArgHint::flag("until").value_name("STEP"),
    ])
    .examples(&[
        Example::new(
            "What a run would send and cost",
            "teapot macros run checkout --session alice --dry-run",
        ),
        Example::new("Run it as alice", "teapot macros run checkout --session alice --yes"),
        Example::new(
            "Only the first two steps",
            "teapot macros run checkout --session alice --until 2 --yes",
        ),
    ])
    .workflow(&[
        Example::new("Read the macro", "teapot macros show checkout"),
        Example::new(
            "See the steps and the units",
            "teapot macros run checkout --session alice --dry-run --json",
        ),
        Example::new(
            "Run it",
            "teapot macros run checkout --session alice --yes --json",
        )
        .output(
            r#"{"run":{"name":"checkout","session":{"name":"alice","source":"flag"},"job":12,"dry_run":false,"outcome":"completed","state_changing":[2,3],"units":3,"units_left":97,"steps":[{"step":1,"method":"GET","url":"https://shop.test/checkout","outcome":"complete","status":200,"class":"2xx","flow":41,"set":[{"name":"csrf","len":9,"by":"extract"}],...}],...},"advice":[...]}"#,
        ),
        Example::new("When it last ran", "teapot macros list"),
    ]);

    fn destructive(args: &MacrosRunArgs) -> Destructive {
        if args.dry_run {
            Destructive::Reversible
        } else {
            Destructive::Confirm
        }
    }
}
