//! `scripts check [TARGET...]`: types (plan 8.3; bn-26nu).
//!
//! Offline and read-only: syntax and API errors per file (file, line, code,
//! message, a fix), and the warnings of the shared-state heuristic. It reads
//! the source and never runs it, so checking an untrusted project script has
//! no side effect. Exit 3 (a failed gate) when any finding is an error.
//! Handler: `teapot-engine::commands::scripts_check` over `teapot_lua::lint`.
//!
//! Owner: bn-26nu.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example, PathForm, Redaction};

/// The dotted name of `scripts check`.
pub const NAME: &str = "scripts.check";

/// Reasons `scripts check` fails with (kebab-case, stable).
pub mod reasons {
    /// A target names no script and no file.
    pub const NO_SUCH_SCRIPT: &str = "no-such-script";
    /// A relative path was given to an engine, which runs elsewhere.
    pub const ABSOLUTE_PATH_NEEDED: &str = "absolute-path-needed";
    /// The gate reason: at least one script has an error.
    pub const SCRIPT_ERRORS: &str = "script-errors";
}

/// Arguments of `teapot scripts check`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ScriptsCheckArgs {
    /// Scripts to check: a script's name (the file stem, as `scripts list`
    /// shows it) or the path of a `.lua` file. Without any, every script of
    /// the user and the project directories is checked.
    #[serde(default)]
    pub targets: Vec<String>,
}

/// One problem in one script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScriptFinding {
    /// The script's name.
    pub script: String,
    /// The file.
    pub file: String,
    /// The 1-based line, when there is one.
    pub line: Option<u32>,
    /// `error` (the script fails to load or fails there) or `warning`.
    pub severity: String,
    /// A stable code: `syntax-error`, `unknown-event`, `unknown-option`,
    /// `bad-filter`, `filter-on-lifecycle-hook`, `missing-handler`,
    /// `unknown-api`, `not-available`, `check-api-in-hook`, `waits-at-load`,
    /// `hook-api-in-command`, `registration-after-load`, `bad-level`,
    /// `body-read-in-headers-hook`, `intercept-in-headers-hook`,
    /// `stream-in-body-hook`, `cmd-refused`, `bad-command-name`, `shared-state`, `unreadable`.
    pub code: String,
    /// What is wrong, in one line. Text quoted from the script is escaped.
    pub message: String,
    /// More lines (a filter with a caret under the mistake), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// What to write instead, when teapot knows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

/// What `scripts check` found, with the counts an agent reaches for first
/// (bn-2kig): `errors` and `warnings` are the findings of each severity,
/// and `findings` is the list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScriptsChecked {
    /// Findings of severity `error`.
    pub errors: u64,
    /// Findings of severity `warning`.
    pub warnings: u64,
    /// Every finding, in script order.
    pub findings: Vec<ScriptFinding>,
}

const EXAMPLE_JSON: &str = r#"{"checked":{"errors":1,"warnings":0,"findings":[{"script":"orders","file":".teapot/scripts/orders.lua","line":4,"severity":"error","code":"unknown-event","message":"t.on: unknown event `reqeust`. Did you mean `request`? Valid events are: request_headers, request, ...","fix":"t.on(\"request\", ...)"}]},"advice":[...]}"#;

/// `teapot scripts check`.
#[derive(Debug)]
pub struct ScriptsCheck;

impl Command for ScriptsCheck {
    type Args = ScriptsCheckArgs;
    type Output = ScriptsChecked;
    const SPEC: CommandSpec = CommandSpec::new(
        NAME,
        "Find syntax and API mistakes in scripts without running them",
        "checked",
    )
    .about(
        "Reads each script and reports what is wrong without running a line of it, so it is safe on a script you have not trusted: \
         a syntax error (file, line, Lua's message); a hook event that does not exist (with the nearest one); an unknown option or a bad filter in `t.on` \
         (the filter language's own error, with the mistake marked); a `t.` name that does not exist (with the nearest name); \
         a waiting call (`t.http.send`, `t.flows.*`, `t.cmd`) inside a hook, which raises when the hook runs, or at a script's top level; \
         a hook-only method inside a `t.command` function; a body read or `flow:intercept()` inside a `request_headers` or `response_headers` hook, \
         `flow:stream()` inside a `request` or `response` hook, and `t.cmd` of a command a script may never call, which raise when they run; \
         an API of a later version; a command level that cannot be declared. \
         It also warns when a global or file-level variable is written by a hook and read by a command, or the other way round: hooks and commands run in two \
         separate Lua states that share no variables, so each sees its own copy; keep the value in `t.store`. \
         How far it sees: names written out in the source, found through the variable that holds `require(\"teapot\")` and through \
         single-assignment aliases of it and its tables (`local on = t.on`); a name bound twice stays unknown. \
         It cannot see names built at run time (`t[name]`), a filter or an event held in a variable, helper functions (it does not know which role calls them), \
         `require`d modules or `load`ed strings, so a clean result is not a proof. The shared-state warning is a heuristic. \
         Errors are a failed gate: exit 3, with every finding still printed; warnings alone exit 0. \
         The names it knows are the Lua API reference, `teapot guide lua-api`. \
         Read-only; works with no engine running.",
    )
    .args(&[ArgHint::positional("targets")
                .redact(Redaction::Kept)
                .value_name("NAME|FILE")
                .path(PathForm::NameOrFile)])
    .rows_field("findings")
    .columns(&["file", "line", "severity", "code", "message", "detail", "fix"])
    .ascii_text()
    .wide_as_blocks()
    .examples(&[
        Example::new("Check every script of the project and the user", "teapot scripts check"),
        Example::new("One script by name", "teapot scripts check orders"),
        Example::new("A file, as JSON for an agent", "teapot scripts check ./draft.lua --json"),
    ])
    .workflow(&[
        Example::new("Check what you wrote", "teapot scripts check orders --json")
            .output(EXAMPLE_JSON),
        Example::new("Fix the finding, check again", "teapot scripts check orders"),
    ]);
}
