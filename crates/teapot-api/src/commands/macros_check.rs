//! `macros check <name>`: types (plan 7, 9.8, 12).
//!
//! Re-runs correlation on the macro's steps and their recorded flows,
//! compares with the file's rules, lists every value no rule explains, every
//! rule that no longer reads anything from its recorded response, every
//! `{{secret:...}}` reference that cannot be satisfied (the session or the
//! secret is not in `project.db`, or the session does not send credentials
//! to the step's origin) and the steps that change state. Sends nothing: no
//! connection is made and no engine is needed. Exit 3 (a failed gate) when
//! anything is unexplained, broken or could not be checked. Handlers:
//! `teapot-engine::commands::macros_check`.
//!
//! The conventions are those of the group (`super::macros`): one positional
//! `name`; a missing or unreadable macro is a usage error; no output holds
//! a credential value, so a finding names the step, the location, the
//! name, the reason and the size of the value, never the value.
//!
//! # Where the recorded responses come from
//!
//! A macro file does not record which flows its steps were made from
//! (`teapot_core::macros` has no such field). `--flows` names them, in step
//! order, the same ids `macros create --from` takes. Without `--flows` no
//! response is looked at, which fails the gate (`incomplete`,
//! `responses-not-checked`); `--no-responses` asks for only what the file
//! shows (secrets, session origins, state-changing steps) and
//! `responses_checked` is false.
//!
//! Owner: bn-211n (M4, notes/m4-layout.md).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example};

/// The dotted name of `macros check`.
pub const NAME: &str = "macros.check";

/// Most flow ids `--flows` takes: a macro has at most 64 steps.
pub const MAX_FLOWS: usize = 64;

/// Most body bytes one `macros check` or `macros verify` call holds (32 MiB).
///
/// Request and response bodies together, after decoding. When it is spent, later bodies are read as cut and the result has an
/// `incomplete` finding (exit 3) saying how much was read and at which
/// step the budget ended. The help of both commands says "32 MiB".
pub const BODY_BUDGET: usize = 32 * 1024 * 1024;

/// Reason words of a finding's `kind` (kebab-case, stable).
pub mod kinds {
    /// A value of a recorded request that no earlier response explains.
    pub const UNEXPLAINED: &str = "unexplained";
    /// A value correlation explains from an earlier response that the file
    /// still writes literally, with no rule and no substitution (bn-36pg).
    pub const STALE_LITERAL: &str = "stale-literal";
    /// A rule of the file that reads nothing from its recorded response.
    pub const BROKEN_RULE: &str = "broken-rule";
    /// The recorded flow of a step is gone from the store (or unusable).
    pub const FLOW_GONE: &str = "flow-gone";
    /// A `{{secret:...}}` reference names a session that does not exist.
    pub const NO_SUCH_SESSION: &str = "no-such-session";
    /// A `{{secret:...}}` reference names a secret the session lacks.
    pub const NO_SUCH_SECRET: &str = "no-such-secret";
    /// A session secret or header would go to an origin the session does
    /// not send credentials to (reason word `session-origin`).
    pub const SESSION_ORIGIN: &str = "session-origin";
    /// A `{{session.header.<name>}}` reference names a header the session
    /// lacks.
    pub const NO_SUCH_HEADER: &str = "no-such-header";
    /// A bound cut the correlation or a body was cut: the check is
    /// incomplete.
    pub const INCOMPLETE: &str = "incomplete";
}

/// Reasons `macros check` fails with (kebab-case, stable).
pub mod reasons {
    /// The usage error: `--flows` does not match the macro's steps.
    pub const FLOWS_MISMATCH: &str = "flows-mismatch";
    /// The usage error: a flow id is not one.
    pub const BAD_FLOW_ID: &str = "bad-flow-id";
    /// The gate reason: something is unexplained, broken or unchecked.
    pub const FINDINGS: &str = "macro-findings";
}

/// Arguments of `teapot macros check`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct MacrosCheckArgs {
    /// The macro: its file name without `.toml`.
    pub name: String,
    /// The flows the macro's steps were recorded from, one per step in step
    /// order: IDs, `@last`, `@-n` or `@sel`, repeatable or separated by
    /// commas (the flows `macros create --from` takes). Without them the
    /// recorded responses are not checked.
    #[serde(default)]
    pub flows: Vec<String>,
    /// Alias for --flows, matching macros create --from.
    #[serde(default)]
    pub from: Vec<String>,
    /// The session the macro runs in: `{{session.header.<name>}}`
    /// references are checked against its headers and origins. A stored
    /// session's name (`anon` and `none` are not taken).
    #[serde(default)]
    pub session: Option<String>,
    /// Check only what the file alone can tell (sessions, secrets, origins,
    /// state-changing steps). Without this and without `--flows`, the check
    /// fails: it looked at no response.
    #[serde(default)]
    pub no_responses: bool,
    /// A second recording of the same steps, one flow per step in step
    /// order (needs `--flows`); accepts the same IDs and selectors. A value a response issued that the file
    /// writes literally is `stale-literal`; with a second recording, a value
    /// that is the same in both (a constant the server echoes) is not.
    #[serde(default)]
    pub again: Vec<String>,
}

/// One thing the check found wrong or could not check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CheckFinding {
    /// The step, from 1; null for a finding about the whole macro.
    pub step: Option<u32>,
    /// `unexplained`, `stale-literal`, `broken-rule`, `flow-gone`, `no-such-session`,
    /// `no-such-secret`, `session-origin`, `no-such-header` or
    /// `incomplete`.
    pub kind: String,
    /// Where: `form`, `query`, `json`, `cookie`, `header`, `path` for a
    /// value; the extract kind for a rule; the field for a reference. Null
    /// when there is none.
    pub location: Option<String>,
    /// The parameter, rule, secret or header name. A name, never a value.
    pub name: Option<String>,
    /// For `unexplained`: `not-found`, `encoded`, `no-rule`,
    /// `no-substitution` or `limit`. Null otherwise.
    pub why: Option<String>,
    /// For `unexplained` and `stale-literal`: the size of the value (`<16 bytes>`). Never a
    /// byte of it.
    pub size: Option<String>,
    /// For `stale-literal`: the kind of rule that would read the value
    /// (`json_pointer`, `header`, `css_selector`, ...). Null otherwise.
    pub rule_kind: Option<String>,
    /// For `stale-literal`: the step (from 1) whose response that rule would
    /// read. Null otherwise.
    pub rule_step: Option<u32>,
    /// What is wrong, in one line, and what to do about it when that is not
    /// a command. Never a credential value.
    pub detail: String,
    /// A command that runs as printed and fixes it, when there is one.
    pub fix: Option<crate::registry::CommandLine>,
}

/// A step that changes state on the target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StateChangingStep {
    /// The step, from 1.
    pub step: u32,
    /// Its method.
    pub method: String,
    /// Its URL, as the file has it (references unexpanded).
    pub url: String,
}

/// What `macros check` found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MacroChecked {
    /// The macro's name.
    pub name: String,
    /// Steps in the file.
    pub step_count: u32,
    /// True when recorded flows were given and read, so the responses were
    /// compared with the rules.
    pub responses_checked: bool,
    /// True when nothing cut the check short (a bound of correlation, a
    /// body cut at its read limit, a flow that is gone). False means the
    /// check is incomplete and fails.
    pub complete: bool,
    /// True when nothing is wrong: no findings, and complete.
    pub ok: bool,
    /// Everything wrong or unchecked, by step.
    pub findings: Vec<CheckFinding>,
    /// The steps that change state, from the file's `state_changing`.
    pub state_changing: Vec<StateChangingStep>,
}

const EXAMPLE_JSON: &str = r#"{"checked":{"name":"checkout","step_count":3,"responses_checked":true,"complete":true,"ok":false,"findings":[{"step":3,"kind":"unexplained","location":"form","name":"nonce","why":"not-found","size":"<16 bytes>","detail":"step 3 sends form `nonce` (<16 bytes>), which appeared in no earlier response: a value made by script","fix":"..."}],"state_changing":[{"step":3,"method":"POST","url":"https://shop.test/order"}]},"advice":[...]}"#;

/// `teapot macros check`.
#[derive(Debug)]
pub struct MacrosCheck;

impl Command for MacrosCheck {
    type Args = MacrosCheckArgs;
    type Output = MacroChecked;
    const SPEC: CommandSpec = CommandSpec::new(
        NAME,
        "Check a macro against its recorded responses, sending nothing",
        "checked",
    )
    .about(
        "Re-runs correlation on the macro's recorded requests and responses and reports, by step and location and never by value:\n\
         - each value a request sends that no earlier response explains (`not-found` is usually a value made by script in the browser; \
         `encoded` means a response holds it only encoded, so a `compute` step is needed; `no-rule`, `no-substitution`, `limit`);\n\
         - each value an earlier response issued that the file still writes literally, with no rule and no substitution (`stale-literal`: it replays the old value and fails; the finding names the step, location, name, size and the rule that would read it, and the fix prints the rules `macros create --dry-run` would write);\n\
         - each rule of the file that reads nothing from its recorded response any more;\n\
         - each `{{secret:<session>.<name>}}` whose session or secret is not in the project;\n\
         - each secret or `{{session.header.<name>}}` that would go to an origin its session does not send credentials to \
         (fix: `teapot sessions set <name> --add-origin <origin>`, or take the reference out);\n\
         - and the steps that change state.\n\n\
         --again takes a second recording of the same steps (one flow per step, with --flows): a value that is the same in both is a constant and is not reported. \
         A macro file does not record which flows it came from: name them with --flows, one per step in step order \
         (IDs, `@last`, `@-n` or `@sel`, as `macros create --from` takes). Without --flows the check looked at no response, so it fails (exit 3, `incomplete`, `responses-not-checked`). \
         --no-responses says you want only what the file alone can tell (sessions, secrets, origins, state-changing steps): exit 0 when those are clean, `responses_checked` false, and an advice says what was not checked. \
         A recorded flow that is gone from the store is reported for its step: the check cannot vouch for it. \
         The check holds at most 32 MiB of bodies in all (1 MiB each); once that is spent, later bodies count as cut and the result has an `incomplete` finding (exit 3) saying how many bytes were read and at which step the budget ended. \
         Nothing is sent: no connection is made, and it works with or without a running engine. \
         Exit 0 when nothing is wrong; exit 3 (a failed gate) when anything is unexplained, broken, unchecked or incomplete (a bound was reached), \
         with every finding still printed. A macro that cannot be read is exit 1.",
    )
    .rows_field("findings")
    .columns(&["step", "kind", "location", "name", "why", "size", "detail"])
    .ascii_text()
    .args(&[
        ArgHint::positional("name").value_name("NAME"),
        ArgHint::flag("flows").flow_list().value_name("ID|@-n|@sel,..."),
        ArgHint::flag("from").flow_list().value_name("ID|@-n|@sel,..."),
        ArgHint::flag("session").value_name("NAME"),
        ArgHint::flag("no_responses"),
        ArgHint::flag("again").flow_list().value_name("ID|@-n|@sel,..."),
    ])
    .examples(&[
        Example::new(
            "Check only what the file shows",
            "teapot macros check checkout --no-responses",
        ),
        Example::new(
            "Compare with the recorded flows",
            "teapot macros check checkout --flows 401,405,412",
        ),
        Example::new(
            "Tell a constant from a stale value with a second recording",
            "teapot macros check checkout --flows 401,405,412 --again 520,524,531",
        ),
        Example::new(
            "As JSON for an agent",
            "teapot macros check checkout --flows 401,405,412 --json",
        ),
    ])
    .workflow(&[
        Example::new("See the macro", "teapot macros show checkout"),
        Example::new(
            "Check it against its flows",
            "teapot macros check checkout --flows 401,405,412 --json",
        )
        .output(EXAMPLE_JSON),
        Example::new("Read the steps it names", "teapot macros show checkout"),
    ]);
}
