//! `scripts list`, `scripts reload [name]`, `scripts run FILE [args]`: types
//! (plan 7.1, 8.3; bn-3j1u).
//!
//! `scripts list` works offline (files only: it finds the scripts and says
//! none is loaded); with an engine it shows what the engine loaded: state,
//! hooks and commands, and the error of a script that failed, with its file
//! and line. `reload` and `run` need an engine. Handlers:
//! `teapot-engine::commands::scripts`.
//!
//! Owner: bn-3j1u. `scripts check` is `scripts_check.rs` (bn-26nu),
//! `scripts new` is `scripts_new.rs` (bn-2wv9), `scripts trust|untrust` is
//! `scripts_trust.rs` (bn-1s43); the noun is the same (`scripts.*`).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::registry::{ArgHint, Command, CommandSpec, Example, PathForm, Redaction, ValueHint};

/// The states a script row can be in (`ScriptRow::state`).
pub mod state {
    /// Its current revision runs.
    pub const RUNNING: &str = "running";
    /// It failed to load; `previous_running` says whether an older revision
    /// goes on running.
    pub const ERROR: &str = "error";
    /// A project script whose digest is not approved: nothing of it runs.
    pub const UNTRUSTED: &str = "untrusted";
    /// A script of a later place has the same name and runs instead.
    pub const OVERRIDDEN: &str = "overridden";
    /// Its hooks failed too often in a row and the engine stopped calling
    /// them until `scripts reload` (bn-30oe); `error` says why.
    pub const DISABLED: &str = "disabled";
    /// Found in a file, not loaded: no engine runs (offline `scripts list`).
    pub const NOT_LOADED: &str = "not-loaded";
}

/// One hook a script registered with `t.on`, as `scripts list` shows it
/// (bn-2kig: structured, so an agent reads the event and the line without
/// parsing the display string).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HookRow {
    /// The event, such as `request` or `response`.
    pub event: String,
    /// The filter text, when the hook has one.
    pub filter: Option<String>,
    /// The line of the `t.on` call, when Lua gave one.
    pub line: Option<u32>,
    /// The display string the text table shows: the event, the filter, and
    /// `(line N)`.
    pub text: String,
}

/// One check a script registered with `t.check.passive` or
/// `t.check.active` (bn-2kig).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScriptCheckRow {
    /// `<family>.<name>`.
    pub id: String,
    /// `passive` or `active`.
    pub kind: String,
    /// `info`, `low`, `medium`, `high` or `critical`.
    pub severity: String,
    /// The line of the `t.check` call, when Lua gave one.
    pub line: Option<u32>,
    /// The check's state in the check registry (`checks list` says the
    /// same): `enabled`, `overridden`, `file-replaced`, `conflict`,
    /// `not-loaded` or `disabled`.
    pub state: String,
}

/// One lead rule a script registered with `t.lead` (bn-2kig).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScriptLeadRow {
    /// `<family>.<name>`.
    pub id: String,
    /// 1 to 10.
    pub weight: u8,
    /// The line of the `t.lead` call, when Lua gave one.
    pub line: Option<u32>,
    /// `enabled` while the script runs, `disabled` when its hooks are
    /// stopped, `not-loaded` when nothing of it runs.
    pub state: String,
}

/// One script, as `scripts list` and `scripts reload` show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScriptRow {
    /// The file stem; unique among the scripts that run.
    pub name: String,
    /// Where it was found: `bundled`, `user` (`~/.config/teapot/scripts/`)
    /// or `project` (`.teapot/scripts/`).
    pub source: String,
    /// `running`, `disabled`, `error`, `untrusted`, `overridden` or
    /// `not-loaded`.
    pub state: String,
    /// The file; null for a bundled script.
    pub file: Option<String>,
    /// The generation of the loaded set that this row comes from; null when
    /// nothing is loaded (offline).
    pub generation: Option<u64>,
    /// The hooks it registered, in call order. Empty when nothing of it runs.
    pub hooks: Vec<HookRow>,
    /// The checks it registered with `t.check` (bn-2kig), in call order.
    #[serde(default)]
    pub checks: Vec<ScriptCheckRow>,
    /// The lead rules it registered with `t.lead` (bn-2kig), in call order.
    #[serde(default)]
    pub leads: Vec<ScriptLeadRow>,
    /// The commands it registered (dotted names).
    pub commands: Vec<String>,
    /// The challenge signature ids it declared with `t.challenge.signature`
    /// (bn-1jao).
    #[serde(default)]
    pub signatures: Vec<String>,
    /// Why it is not running, or why its last load failed, as
    /// `file:line: message` (`name:line:` for a bundled script). It may
    /// quote data, so it is escaped like captured text.
    pub error: Option<String>,
    /// The line of the error in `error_file`, when Lua gave one.
    pub error_line: Option<u32>,
    /// The kind of the error (`syntax`, `runtime`, `load`, ...).
    pub error_kind: Option<String>,
    /// After a failed reload: the previous revision of the script goes on
    /// running (its hooks and commands are the ones listed).
    pub previous_running: bool,
    /// For `overridden`: the place of the script that runs instead.
    pub overridden_by: Option<String>,
    /// One line that explains the state when the state alone does not
    /// (`no engine is running`, `changed since trusted`, `would override
    /// user once trusted`).
    pub note: Option<String>,
    /// The command that makes it run, when one does: `teapot scripts trust
    /// <name>` for an `untrusted` project script (bn-2o5i), `teapot
    /// scripts reload` for a `disabled` one (bn-30oe).
    pub fix: Option<crate::registry::CommandLine>,
    /// Hook calls that included the script since the last load (0 offline).
    #[serde(default)]
    pub calls: u64,
    /// Hook calls that raised an error.
    #[serde(default)]
    pub errors: u64,
    /// Hook calls stopped by the instruction or memory limit.
    #[serde(default)]
    pub limit_hits: u64,
    /// Hook calls that ran past the deadline.
    #[serde(default)]
    pub timeouts: u64,
    /// Hook calls that found the hook queue full.
    #[serde(default)]
    pub busy: u64,
    /// Round trip p95 of the last answered hook calls, in microseconds;
    /// null before any.
    #[serde(default)]
    pub p95_us: Option<u64>,
    /// Hook calls that failed in a row now; the script is disabled when
    /// this reaches the limit (`[lua] disable-after-failures`, default 20).
    #[serde(default)]
    pub consecutive_failures: u64,
    /// The last failed hook call since the load, as `<hook> hook, line N:
    /// message` (escaped, bounded); null when none failed. For a `disabled`
    /// script it is the failure that disabled it.
    #[serde(default)]
    pub last_failure: Option<String>,
    /// Sends of the script (`t.http.send`, `send_all`) that the pass or the
    /// scope refused since the engine started (bn-17me). Each is in the
    /// audit log (`lua.http.send`, exit 4), repeats as counted rows; 0
    /// offline.
    #[serde(default)]
    pub refused_sends: u64,
    /// The last of them, as `<reason> to <scheme://host:port> at <time>`;
    /// null when none. The text table shows it in `note`.
    #[serde(default)]
    pub last_refused_send: Option<String>,
}

/// Arguments of `teapot scripts list`: none.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ScriptsListArgs {}

/// `teapot scripts list`.
#[derive(Debug)]
pub struct ScriptsList;

impl Command for ScriptsList {
    type Args = ScriptsListArgs;
    type Output = Vec<ScriptRow>;
    const SPEC: CommandSpec = CommandSpec::new(
        "scripts.list",
        "List the scripts, where they are from, and whether they run",
        "scripts",
    )
    .about(
        "Lists every script teapot finds: the bundled ones, the user's \
         (~/.config/teapot/scripts/) and the project's (.teapot/scripts/). \
         With an engine running, each row says what the engine did with it: \
         `running` with the hooks and commands it registered, `error` with \
         the message, file and line (after a failed reload the previous \
         revision goes on running, and the row says so), `untrusted` for a \
         project script whose digest is not approved (nothing of it runs), \
         or `overridden` when a script of a later place has the same name. \
         `calls`, `errors`, `limit_hits`, `timeouts`, `busy` and `p95_us` count the \
         script's hook calls since the last load. A script whose hook calls fail \
         20 times in a row (`[lua] disable-after-failures`) is `disabled`: its \
         hooks are no longer called, `error` and `last_failure` say what failed \
         (hook, line, message) and `note` says how to enable it (fix it, then \
         `scripts reload`, which also zeroes the counters). An error or an \
         instruction limit counts against the script that raised it; a timeout \
         or a full hook queue counts against the script the hook thread is \
         running at that moment (never its neighbours in the same call), and \
         when none is running it is counted under `health.scripts.unattributed` \
         of `proxy status` and charged to no script. \
         A project script that a person is having the engine follow \
         (`scripts trust --follow`) says `followed` in its `note`. \
         `refused_sends` counts the script's sends (`t.http.send`, `send_all`) \
         that the pass or the scope refused since the engine started, and \
         `last_refused_send` (in `note` in the text table) names the last: \
         each is in the audit log as `lua.http.send` with exit 4, the first \
         per reason and destination at once, repeats as one counted row. \
         With no engine, the files are listed from disk and each is \
         `not-loaded`: nothing was run, and the hooks and commands are not \
         known. Read-only; it is not audited.",
    )
    .offline()
    .columns(&["name", "source", "state", "hooks", "calls", "errors", "p95_us", "note"])
    .ascii_text()
    .examples(&[
        Example::new("What scripts are there", "teapot scripts list"),
        Example::new("As JSON for an agent", "teapot scripts list --json"),
    ])
    .workflow(&[
        Example::new("See what runs", "teapot scripts list --json").output(
            r#"{"scripts":[{"name":"add-debug-header","source":"user","state":"running","hooks":[{"event":"request","filter":null,"line":3,"text":"request (line 3)"}],"checks":[],"leads":[],"commands":[],"error":null,...}],"advice":[...]}"#,
        ),
        Example::new("Edit the script, then load it", "teapot scripts reload"),
        Example::new("Look again for an error", "teapot scripts list"),
    ]);
}

/// Arguments of `teapot scripts reload`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ScriptsReloadArgs {
    /// Show only this script in the result. The whole set is loaded either
    /// way: scripts load together, so that one flow never meets half of a
    /// reload.
    #[serde(default)]
    pub name: Option<String>,
}

/// What `scripts reload` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReloadResult {
    /// The generation of the set now running.
    pub generation: u64,
    /// Scripts that run.
    pub running: u64,
    /// Scripts that failed to load (an older revision may run on).
    pub failed: u64,
    /// Project scripts that do not run because their digest is not approved.
    pub untrusted: u64,
    /// The hooks registered by the scripts that run.
    pub hooks: u64,
    /// The rows: every script, or the one `name` asked for.
    pub scripts: Vec<ScriptRow>,
}

/// `teapot scripts reload`.
#[derive(Debug)]
pub struct ScriptsReload;

impl Command for ScriptsReload {
    type Args = ScriptsReloadArgs;
    type Output = ReloadResult;
    const SPEC: CommandSpec = CommandSpec::new(
        "scripts.reload",
        "Find the scripts again and load the new revisions",
        "reload",
    )
    .needs_engine("loads scripts into the Lua states of a running engine")
    .about(
        "Reads the script directories again and loads what changed into \
         both Lua states at once: a flow meets the old set or the new one, \
         never half of each. A script that fails to load keeps its previous \
         revision running (the result and `scripts list` show the error \
         with file and line); a new project script, or one whose file \
         changed, does not run until `scripts trust` approves its digest. \
         `name` limits the rows shown, not what is loaded. Needs a running \
         engine; an engine reads the scripts once at start-up, and when a \
         reload is already running this one is refused at once. A \
         `websocket_message` hook applies to open WebSockets too, from the \
         next message; one whose data teapot cannot read closes. The change \
         is recorded in the audit log.",
    )
    .columns(&["name", "source", "state", "hooks", "calls", "errors", "p95_us", "note"])
    .rows_field("scripts")
    .mutating()
    .args(&[ArgHint::positional("name").value_name("NAME")])
    .examples(&[
        Example::new("Load the scripts again", "teapot scripts reload"),
        Example::new("Reload and look at one script", "teapot scripts reload add-debug-header"),
    ])
    .workflow(&[
        Example::new("Reload after an edit", "teapot scripts reload --json").output(
            r#"{"reload":{"generation":3,"running":2,"failed":1,"untrusted":0,"hooks":4,"scripts":[...]},"advice":[...]}"#,
        ),
        Example::new("Read the error of the one that failed", "teapot scripts list --json"),
        Example::new("Fix the file, then reload again", "teapot scripts reload"),
    ]);
}

/// Arguments of `teapot scripts run`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ScriptsRunArgs {
    /// The Lua file. A file in `.teapot/scripts/` must have an approved
    /// digest; a file in `~/.config/teapot/scripts/` runs; a file anywhere
    /// else must be yours, and is refused while the policy is locked. An
    /// engine takes an absolute path (the CLI makes it absolute).
    pub file: String,
    /// Arguments for the file, which sees them as `...`. Put `--` before
    /// any that starts with a dash.
    #[serde(default)]
    pub args: Vec<String>,
}

/// What `scripts run` returned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunResult {
    /// The file that ran.
    pub file: String,
    /// What the file returned, as JSON (null for nothing).
    pub result: Value,
}

/// `teapot scripts run`.
#[derive(Debug)]
pub struct ScriptsRun;

impl Command for ScriptsRun {
    type Args = ScriptsRunArgs;
    type Output = RunResult;
    const SPEC: CommandSpec = CommandSpec::new(
        "scripts.run",
        "Run a Lua file once in the running engine and print what it returns",
        "run",
    )
    .needs_engine("runs the file in the Lua state of a running engine")
    .about(
        "Runs the file once, as a job in the engine's check state (the one \
         script commands and `lua eval` run in), with `t` available through \
         `require(\"teapot\")` and the arguments as `...`. The job may wait \
         on `t.http.send`, `t.flows` and the like; what it sends is \
         originated traffic and meets the scope, the pass and the ceiling \
         like any other, tagged `script:<name>`. The file's return value is \
         the result; an error in it is an error here with its file and \
         line, and exit 1. A file in the project's scripts directory must \
         be approved first (`scripts trust`); a file outside the script \
         directories must belong to you, and is refused while the policy is \
         locked (the file would run unreviewed). Ctrl-C, or a closed \
         connection, cancels the job. The run is recorded in the audit \
         log. Needs a running engine.",
    )
    .mutating()
    .args(&[
        ArgHint::positional("file")
            .value_name("FILE")
            .hint(ValueHint::FilePath)
            .path(PathForm::File),
        ArgHint::trailing("args")
            .redact(Redaction::Words)
            .value_name("ARGS"),
    ])
    .examples(&[
        Example::new("Run a file", "teapot scripts run ./probe.lua"),
        Example::new(
            "Give it arguments",
            "teapot scripts run ./probe.lua -- https://app.example.test/health",
        ),
        Example::new(
            "As JSON for an agent",
            "teapot scripts run ./probe.lua --json",
        ),
    ])
    .workflow(&[
        Example::new("See what is loaded", "teapot scripts list"),
        Example::new("Run it", "teapot scripts run ./probe.lua --json")
            .output(r#"{"run":{"file":"/work/probe.lua","result":{"status":200}},"advice":[...]}"#),
        Example::new("Look at what it sent", "teapot flows list --limit 20"),
    ]);
}
