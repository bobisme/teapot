//! `checks list|show`: types (plan 7.1, 8.2, 8.3).
//!
//! `checks list [--kind passive|active] [--profile quick|standard|thorough]`
//! and `checks show <id>`. Each row: id, kind, title, severity, confidence,
//! profile, source (`builtin`, `bundled`, `user`, `project`), state
//! (`enabled`, `overridden`, `file-replaced`, `conflict`, `not-loaded`, or
//! `disabled` with the reason from `Health::disabled`, bn-gmw9), the script,
//! file and line, and why the row is in that state; a check that replaced
//! another names it in `replaces`, the one replaced names the winner in
//! `replaced_by`. `show` adds description, remediation, methods, point
//! classes, `timing` and every other registration of the same id.
//!
//! Offline (no engine): built from the binary and the file names on disk
//! only. The built-in checks and the bundled scripts' checks are listed
//! (the bundled top levels, teapot's own code, run in a throwaway state);
//! a bundled file that a user or project file of the same name replaces is
//! marked `file-replaced`; untrusted project scripts are named. A user or
//! project script is never run by a read-only command, so its checks and
//! its overrides by id appear only with a running engine (the advice says
//! so). Every offline row is `not-loaded`.
//!
//! Read-only, never audited, and never a script's source: the text fields
//! are what the registration declared.
//!
//! Owner: bn-2324 (M5, notes/m5-layout.md); bn-gmw9 adds the health fields
//! after it (sequential edit). Handlers: `teapot-engine::commands::checks`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example};

/// The states a check row can be in (`CheckRow::state`).
pub mod state {
    /// It runs for its id.
    pub const ENABLED: &str = "enabled";
    /// A check of a later place with the same id runs instead
    /// (`replaced_by` names it).
    pub const OVERRIDDEN: &str = "overridden";
    /// A bundled check whose whole file a user or project file of the same
    /// name replaced, and that file does not register this id.
    pub const FILE_REPLACED: &str = "file-replaced";
    /// Another script of the same place holds the id and runs instead (a
    /// failed reload kept an older revision that registered it).
    pub const CONFLICT: &str = "conflict";
    /// No engine is running, so nothing is loaded (offline).
    pub const NOT_LOADED: &str = "not-loaded";
    /// Its runs failed too often in a row (bn-gmw9); `reason` says why, and
    /// `health` carries the counters. A quarantined check shows this state.
    pub const DISABLED: &str = "disabled";
}

/// The passive-call health of a running check or lead rule (bn-gmw9).
///
/// How its passive calls have gone and whether the quarantine has stopped
/// it. Present on a `checks list`/`checks show` row after a passive outcome
/// for this id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CheckHealthView {
    /// `running`, or `quarantined` (failed too often in a row; its row's
    /// `state` is then `disabled` and `reason` says why).
    pub state: String,
    /// Passive calls that ran for it.
    pub calls: u64,
    /// Calls that failed: a runtime error, a bad result, or a budget limit
    /// (an instruction or time limit), all counted the same.
    pub failures: u64,
    /// Calls skipped because the Lua check thread did not start them within
    /// five seconds. These leave the check's failure streak unchanged.
    #[serde(default)]
    pub queue_skips: u64,
    /// Failures in a row up to the last call.
    pub consecutive_failures: u64,
    /// Passive calls that could not fully judge their flow, by reason word
    /// (`read-cut`, `body-cut-by-engine`, `parser-list`, ...). Coverage, never
    /// findings: a bound reached is neither a clean pass nor a finding.
    #[serde(default)]
    pub coverage: std::collections::BTreeMap<String, u64>,
    /// Times it has been quarantined since the last `scripts reload`.
    pub quarantines: u64,
    /// The reason word of the last failure (`error`, `timeout`,
    /// `instruction-limit`, `not-in-passive`, `bad-result`, ...); never a
    /// message.
    pub last_failure: Option<String>,
}

/// Where a registration of a check is: place, script, file and line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CheckOrigin {
    /// `builtin`, `bundled`, `user` or `project`.
    pub source: String,
    /// The script's name; null for a built-in check.
    pub script: Option<String>,
    /// The script's file; null for a built-in or bundled check.
    pub file: Option<String>,
    /// The line of the `t.check` call.
    pub line: Option<u32>,
}

/// One registration of a check, as `checks list` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CheckRow {
    /// `<family>.<name>`.
    pub id: String,
    /// `passive` or `active`.
    pub kind: String,
    /// What a finding of it is called.
    pub title: String,
    /// `info`, `low`, `medium`, `high` or `critical`.
    pub severity: String,
    /// The default confidence: `tentative`, `firm` or `certain`.
    pub confidence: String,
    /// The lowest scan profile that runs it: `quick`, `standard` or
    /// `thorough`.
    pub profile: String,
    /// A second-order check (`stored = true`; bn-3bhm): it leaves data on
    /// the target, so only `scan start --stored` runs it. Absent when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stored: bool,
    /// A blind check (`oob = true`): it proves a flaw by a callback to the
    /// project's out-of-band server, so a scan runs it only when `[oob]`
    /// names one. Absent when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub oob: bool,
    /// `builtin`, `bundled`, `user` or `project`.
    pub source: String,
    /// `enabled`, `overridden`, `file-replaced`, `conflict`, `not-loaded`
    /// or `disabled`.
    pub state: String,
    /// Why it is in that state, when the state alone does not say it: which
    /// check it replaced, or which one replaced it.
    pub reason: Option<String>,
    /// The script that registered it; null for a built-in check.
    pub script: Option<String>,
    /// The script's file; null for a built-in or bundled check.
    pub file: Option<String>,
    /// The line of the `t.check` call.
    pub line: Option<u32>,
    /// For `overridden` and `file-replaced`: the registration that runs
    /// for this id instead (null when none does).
    pub replaced_by: Option<CheckOrigin>,
    /// For the row that runs: the registrations of earlier places it
    /// replaced (empty when none).
    #[serde(default)]
    pub replaces: Vec<CheckOrigin>,
    /// Its passive-call health (bn-gmw9).
    ///
    /// Present after a passive outcome for the check that runs this id. A
    /// quarantined check's `state` is `disabled` and `reason` says why.
    /// Absent before any passive outcome or with no engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<CheckHealthView>,
}

/// Arguments of `teapot checks list`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ChecksListArgs {
    /// Only `passive` or only `active` checks.
    #[serde(default)]
    pub kind: Option<String>,
    /// Only the checks a scan of this profile runs: `quick`, `standard`
    /// (quick and standard checks) or `thorough` (all).
    #[serde(default)]
    pub profile: Option<String>,
}

/// `teapot checks list`.
#[derive(Debug)]
pub struct ChecksList;

impl Command for ChecksList {
    type Args = ChecksListArgs;
    type Output = Vec<CheckRow>;
    const SPEC: CommandSpec = CommandSpec::new(
        "checks.list",
        "List the passive and active checks, where each comes from, and which one runs",
        "checks",
    )
    .about(
        "Lists every check registration: the built-in checks, the bundled \
         scripts' checks, and with a running engine the checks of the user's \
         (~/.config/teapot/scripts/) and the project's (.teapot/scripts/) \
         scripts. One row per registration, so when a user or project check \
         reuses a bundled check's id (it replaces that check alone), both \
         rows are listed: the one that runs is `enabled` and names what it \
         `replaces`, the other is `overridden` and names the winner in \
         `replaced_by`, and the advice warns. A user or project file with a \
         bundled script's name replaces that whole file: a bundled check it \
         does not register again is `file-replaced`. Ids are \
         <family>.<name> and unique across checks and lead rules. An \
         untrusted project script is not loaded, so none of its checks is \
         registered; the advice names it. With no engine the list comes \
         from the binary and the file names on disk: user and project \
         scripts are not run by a read-only command, so their checks are \
         not shown, and every row is `not-loaded`. `--kind` keeps passive \
         or active checks, `--profile` the checks a scan of that profile \
         runs. In JSON, `health.queue_skips` counts calls skipped after five \
         seconds waiting for the Lua thread. `health.failures` includes \
         execution timeouts. Read-only and unaudited.",
    )
    .columns(&[
        "id", "kind", "severity", "source", "state", "profile", "script", "reason",
    ])
    .ascii_text()
    .args(&[
        ArgHint::flag("kind").value_name("passive|active"),
        ArgHint::flag("profile").value_name("quick|standard|thorough")
            .words(&["quick", "standard", "thorough"]),
    ])
    .examples(&[
        Example::new("Every check and where it comes from", "teapot checks list"),
        Example::new("What a quick scan runs", "teapot checks list --profile quick"),
        Example::new(
            "Active checks as JSON for an agent",
            "teapot checks list --kind active --json",
        ),
    ])
    .workflow(&[
        Example::new("See what is loaded", "teapot scripts list"),
        Example::new("List the checks", "teapot checks list --json").output(
            r#"{"checks":[{"id":"headers.csp","kind":"passive","severity":"low","source":"project","state":"enabled","script":"my-headers","file":".../.teapot/scripts/my-headers.lua","line":3,"replaces":[{"source":"bundled","script":"passive-headers",...}],...}],"advice":[...]}"#,
        ),
        Example::new("Read one", "teapot checks show headers.csp"),
    ]);
}

/// Arguments of `teapot checks show`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ChecksShowArgs {
    /// The check id (`headers.csp`).
    pub id: String,
}

/// One check in full, as `checks show` shows it: the registration that
/// runs for the id (or, when none runs, the latest one).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CheckDetail {
    /// `<family>.<name>`.
    pub id: String,
    /// `passive` or `active`.
    pub kind: String,
    /// What a finding of it is called.
    pub title: String,
    /// `info`, `low`, `medium`, `high` or `critical`.
    pub severity: String,
    /// The default confidence.
    pub confidence: String,
    /// The lowest scan profile that runs it.
    pub profile: String,
    /// `builtin`, `bundled`, `user` or `project`.
    pub source: String,
    /// As in `checks list`.
    pub state: String,
    /// As in `checks list`.
    pub reason: Option<String>,
    /// The script that registered it; null for a built-in check.
    pub script: Option<String>,
    /// The script's file; null for a built-in or bundled check.
    pub file: Option<String>,
    /// The line of the `t.check` call.
    pub line: Option<u32>,
    /// What the issue is, as the check declares it.
    pub description: Option<String>,
    /// How to fix it, as the check declares it.
    pub remediation: Option<String>,
    /// The request methods it applies to; empty: every method.
    pub methods: Vec<String>,
    /// The point classes an active check tests; empty: every class.
    pub points: Vec<String>,
    /// An active check that uses `ctx:timing`.
    pub timing: bool,
    /// Its passive-call health (bn-gmw9).
    ///
    /// Present after a passive outcome for this check. A quarantined check's
    /// `state` is `disabled` and `reason` says why. Absent before any passive
    /// outcome or with no engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<CheckHealthView>,
    /// The other registrations of this id (replaced, or replacing it).
    pub others: Vec<CheckRow>,
}

/// `teapot checks show`.
#[derive(Debug)]
pub struct ChecksShow;

impl Command for ChecksShow {
    type Args = ChecksShowArgs;
    type Output = CheckDetail;
    const SPEC: CommandSpec = CommandSpec::new(
        "checks.show",
        "Show one check: what it reports, where it is registered, and what it replaced",
        "check",
    )
    .about(
        "Shows the check with this id: kind, title, severity, default \
         confidence, profile, the methods and point classes it applies to, \
         its description and remediation as declared, and where it is \
         registered (place, script, file and line). When another place \
         registers the same id, `others` lists those registrations and the \
         state and reason say which one runs. Never the script's source. An \
         unknown id is an error with the nearest id. With no engine, only \
         built-in and bundled checks are known (see `checks list`). \
         Read-only; it is not audited.",
    )
    .rows_field("others")
    .columns(&["id", "source", "state", "script", "reason"])
    .ascii_text()
    .args(&[ArgHint::positional("id").value_name("ID")])
    .examples(&[
        Example::new("Read a check", "teapot checks show headers.csp"),
        Example::new("As JSON for an agent", "teapot checks show headers.csp --json"),
    ])
    .workflow(&[
        Example::new("Find the id", "teapot checks list"),
        Example::new("Read it", "teapot checks show headers.csp --json").output(
            r#"{"check":{"id":"headers.csp","kind":"passive","state":"enabled","source":"project","file":".../.teapot/scripts/my-headers.lua","line":3,"others":[{"source":"bundled","state":"overridden",...}],...},"advice":[...]}"#,
        ),
    ]);
}
