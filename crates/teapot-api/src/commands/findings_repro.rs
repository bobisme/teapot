//! `findings repro <id|fingerprint> [-o FILE] [--verify] [--session NAME]`:
//! types (plan 9.7, 13; notes/m5-plan-fixes.md question 1).
//!
//! # The reproduction
//!
//! A finding's reproduction is the minimised request `flows minimise` or the
//! scan's end-of-run minimisation stored (`findings show` names its flow);
//! with none, an evidence flow, whole (`source` `evidence`, and the
//! reproduction state says `not minimised`): the first, in evidence order,
//! whose recorded answer meets the finding's `detail.verify` (bn-2gvy: a
//! check may record probes that did not show the issue before the one that
//! did), or the first with no `detail.verify`. When none meets it, the lines
//! show the first evidence flow with a `condition-not-in-evidence` warning. The command
//! prints that request twice: as a `teapot requests send` line (with
//! `--session`: the finding's session by name, or `none`, so the project
//! default never changes whose request it is) and as a `curl` command, both
//! **complete**, credentials included, because their purpose is to be run
//! again. Redacted they would do nothing. The command says so on standard
//! error (the `not-redacted` advice) and `-o FILE` writes the file mode 0600
//! (`teapot_store::export::write_private_file`, as `flows export` does).
//! Without a running engine it reads the store, as `findings show` does.
//!
//! # `--verify`
//!
//! Sends the reproduction **once** through the session sender with the
//! finding's session (`--session` replaces it) and judges the answer:
//!
//! - `reproduces`: the finding is still there;
//! - `fixed`: the finding's recorded condition no longer holds (the retest
//!   after a fix);
//! - `changed`: no condition is recorded and the answer differs from the
//!   recorded one. One sample cannot tell a fix from a page that changes by
//!   itself, so this is inconclusive: the state is not changed;
//! - `blocked`: a challenge page (plan 9.4) or a logged-out session answered,
//!   so the answer says nothing about the finding;
//! - `condition-not-in-evidence`: the finding records a condition and no
//!   evidence flow's recorded answer meets it, so no request is known to
//!   show the finding. Nothing is sent and the state is not changed: a
//!   replay of a request that never showed the condition cannot say `fixed`.
//!
//! The judge is the finding's recorded condition when it has one
//! (`detail.verify`: a response rule in the language of `flows minimise
//! --keep`, for example `status:200 res.body:"<script>"`); else the answer is
//! compared with the reproduction's own recorded answer by the baseline
//! (status, headers and body, what varies on its own ignored): the same
//! answer reproduces, a different one is `changed`. The verdict is stored on the
//! finding (`verify_state`, `verified_at`); `fixed` marks an open finding
//! `fixed`, and `reproduces` opens a finding marked `fixed` again (a
//! dismissed finding stays dismissed). It is not a job: scope and pass decide
//! like any send, one unit of the requests ceiling is spent, a refused send
//! costs nothing, and an answer that does not come whole (outcome unknown) is
//! an error and is never sent again. A request that is not `GET` or `HEAD`
//! repeats its action on the target: it is level 2 and needs `--yes`
//! (`--verify` of a `GET` or `HEAD` asks for nothing). The exit is 0 for
//! every verdict.
//!
//! Owner: bn-29js (M5, notes/m5-layout.md). Handlers:
//! `teapot_engine::commands::findings_repro`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{
    ArgHint, Command, CommandSpec, Destructive, Example, PathForm, Redaction, ValueHint,
};

/// The verdicts of `--verify`.
pub mod verdicts {
    /// The finding is still there.
    pub const REPRODUCES: &str = "reproduces";
    /// The finding's recorded condition no longer holds.
    pub const FIXED: &str = "fixed";
    /// No condition is recorded and the answer differs from the recorded
    /// one: inconclusive, the finding's state is not changed.
    pub const CHANGED: &str = "changed";
    /// A challenge or a logged-out session answered: nothing is concluded.
    pub const BLOCKED: &str = "blocked";
    /// bn-2gvy: the finding records a condition and no evidence flow's
    /// recorded answer meets it: nothing is sent, nothing is concluded. Also
    /// the scan-end reproduction's reason and `findings repro`'s warning.
    pub const CONDITION_NOT_IN_EVIDENCE: &str = "condition-not-in-evidence";
}

/// Stable reasons of this command's errors.
pub mod reasons {
    /// The finding has no flow to reproduce from.
    pub const NO_REPRODUCTION: &str = "no-reproduction";
    /// The reproduction's flow cannot be sent whole.
    pub const NOT_SENDABLE: &str = "reproduction-not-sendable";
    /// The reproduction has no recorded answer to compare with and the
    /// finding records no condition.
    pub const NO_REFERENCE: &str = "no-reference";
    /// `--verify` needs a running engine.
    pub const NEEDS_ENGINE: &str = "engine-not-running";
    /// The finding's recorded condition does not parse.
    pub const BAD_CONDITION: &str = "bad-condition";
    /// The answer did not come whole: not sent again.
    pub const OUTCOME_UNKNOWN: &str = "outcome-unknown";
}

/// The label of the `--verify` send on the stop path (`teapot stop --json`).
pub const LABEL: &str = "findings repro --verify";

/// Arguments of `teapot findings repro`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct FindingsReproArgs {
    /// The finding's id (from `findings list`) or its fingerprint (`f1-`
    /// and 32 hex digits).
    pub target: String,
    /// Write the reproduction to this file, mode 0600, instead of printing
    /// it. A relative path is relative to where you run teapot.
    #[serde(default)]
    pub output: Option<String>,
    /// Send the request once and say whether the finding still reproduces
    /// (`reproduces`, `fixed`, `changed`, `blocked` or
    /// `condition-not-in-evidence`). Level 2 for a request that is not `GET`
    /// or `HEAD`.
    #[serde(default)]
    pub verify: bool,
    /// `NAME`: send as that session; `anon`: with no credentials; `none`:
    /// with no session. Default: the finding's own session, else `none` (the
    /// project default session is never used).
    #[serde(default)]
    pub session: Option<String>,
}

/// What `--verify` found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReproVerified {
    /// `reproduces`, `fixed`, `changed`, `blocked` or
    /// `condition-not-in-evidence` (nothing sent).
    pub verdict: String,
    /// How it was judged: `condition` (the finding's recorded condition) or
    /// `baseline` (compared with the reproduction's recorded answer).
    pub judged_by: String,
    /// Why, in words (never a value).
    pub summary: String,
    /// The flow of the verification request; null when nothing was stored.
    pub flow: Option<u64>,
    /// The answer's status; null when there was none.
    pub status: Option<u16>,
    /// The recorded answer's status the baseline used; null with a
    /// condition.
    pub reference_status: Option<u16>,
    /// The finding's state before.
    pub state_before: String,
    /// The finding's state after.
    pub state_after: String,
    /// Why it is `blocked`: `challenge`, `host-blocked` or `logged-out`.
    pub blocked_by: Option<String>,
}

/// What `findings repro` returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FindingReproduced {
    /// The finding.
    pub id: i64,
    /// Its fingerprint.
    pub fingerprint: String,
    /// The check's id.
    pub check: String,
    /// The finding's state.
    pub state: String,
    /// Where the request comes from: `reproduction` (the stored minimised
    /// request) or `evidence` (an evidence flow, not minimised: the first
    /// whose recorded answer meets `detail.verify`, or the first).
    pub source: String,
    /// The reproduction state as stored (`minimised`, `not-minimised`,
    /// `none`, ...).
    pub repro_state: String,
    /// The flow the request was read from.
    pub flow: u64,
    /// The method.
    pub method: String,
    /// The session the lines send as: a name, `anon` or `none`.
    pub session: String,
    /// Always true: credentials are included.
    pub complete: bool,
    /// The `teapot requests send` command line. Empty with `--output`: the
    /// credentials are in the file only.
    pub teapot: String,
    /// The `curl` command, with the comment lines `flows export --as curl`
    /// writes above it. Empty with `--output`.
    pub curl: String,
    /// For a race finding: the `teapot flows race` command that runs the
    /// race again (the same flow, count and session). `teapot` and `curl`
    /// then show one request of it. Empty with `--output`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub race: Option<String>,
    /// What the commands do not reproduce, one line each.
    pub notes: Vec<String>,
    /// The file written, with `--output`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The file's mode, with `--output`: always `0600`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// With `--verify`: what the one send found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify: Option<ReproVerified>,
    /// The text page: both lines (complete, so not for a ticket), then with
    /// `--verify` the verdict as a comment. With `--output` only a comment
    /// that names the file.
    pub text: String,
}

/// `teapot findings repro`.
#[derive(Debug)]
pub struct FindingsRepro;

impl Command for FindingsRepro {
    type Args = FindingsReproArgs;
    type Output = FindingReproduced;
    const SPEC: CommandSpec = CommandSpec::new(
        "findings.repro",
        "Print a finding's reproduction as teapot and curl commands; --verify resends it once",
        "repro",
    )
    .about(
        "Prints the finding's minimal request, the smallest one `flows minimise` (or the \
         scan's end-of-run minimisation) found, as a `teapot requests send` line and a `curl` \
         command, complete: cookies, tokens and every other credential the request carried \
         are in it, because the lines exist to be run again. It says so on standard error, \
         and `-o FILE` writes the file mode 0600 (a relative path is relative to where you run teapot). A finding that was not minimised reproduces from an evidence flow, \
         whole, and says `not minimised`: the first whose recorded answer meets the finding's \
         condition (`detail.verify`), or with no condition the first; when none meets it, it \
         shows the first with a `condition-not-in-evidence` warning. The teapot line names the finding's session \
         (`--session`), or `none`: the project default session is never used. `--verify` \
         sends the request ONCE through the finding's session (not a job: scope and pass \
         decide, one unit of the requests ceiling is spent, a refused send costs nothing, \
         nothing is retried) and answers `reproduces`, `fixed` (the retest after a fix), \
         `changed` or `blocked` (a challenge page or a logged-out session answered, so \
         nothing is concluded), or `condition-not-in-evidence` without sending (no evidence \
         flow's recorded answer meets the condition, so no request is known to show it). The answer is judged by the finding's recorded condition \
         (`detail.verify`, a response rule as `flows minimise --keep` reads) or, with none, \
         compared with the reproduction's own recorded answer by the baseline: the same \
         answer reproduces, a different one is `changed` (inconclusive: one sample cannot \
         tell a fix from a page that varies by itself; it names `flows diff` to look). The \
         verdict is stored on the finding; `fixed` (condition only) marks an open finding \
         fixed and `reproduces` opens a fixed one again; `changed`, `blocked` and \
         `condition-not-in-evidence` change no state. A request that is not `GET` or `HEAD` repeats its action on the \
         target: it is level 2 and needs `--yes` (off a terminal). The exit is 0 for every \
         verdict. Without `--verify` it reads the store and works with no engine; \
         `--verify` needs one.",
    )
    .mutating()
    .sends()
    .offline()
    .destructive(Destructive::Confirm)
    .document("text")
    .args(&[
        ArgHint::positional("target")
                .redact(Redaction::Kept).value_name("ID|FINGERPRINT"),
        ArgHint::flag("output")
            .short('o')
            .value_name("FILE")
            .hint(ValueHint::FilePath)
            .path(PathForm::File),
        ArgHint::flag("session").value_name("NAME|anon|none").words(&["anon", "none"]),
    ])
    .examples(&[
        Example::new("The reproduction of finding 4", "teapot findings repro 4"),
        Example::new(
            "Into a file, owner-only (complete: credentials included)",
            "teapot findings repro 4 -o /tmp/finding-4.sh",
        ),
        Example::new(
            "Retest after a fix: does it still reproduce?",
            "teapot findings repro 4 --verify",
        ),
        Example::new(
            "A request that changes state, confirmed",
            "teapot findings repro 4 --verify --yes",
        ),
        Example::new("As JSON for an agent", "teapot findings repro 4 --json"),
    ])
    .workflow(&[
        Example::new("Read the finding", "teapot findings show 4"),
        Example::new("Take the reproduction", "teapot findings repro 4 --json").output(
            r#"{"repro":{"id":4,"source":"reproduction","repro_state":"minimised","flow":220,"method":"GET","session":"none","complete":true,"teapot":"teapot requests send GET ... --session none","curl":"curl ...","notes":[]},"advice":[{"level":"warn","type":"not-redacted",...}]}"#,
        ),
        Example::new("After the fix, retest", "teapot findings repro 4 --verify --json").output(
            r#"{"repro":{"id":4,"verify":{"verdict":"fixed","judged_by":"condition","flow":231,"status":200,"state_before":"open","state_after":"fixed"},...},"advice":[...]}"#,
        ),
    ]);

    fn destructive(args: &FindingsReproArgs) -> Destructive {
        if args.verify {
            Destructive::Confirm
        } else {
            Destructive::Reversible
        }
    }
}
