//! `findings list`, `findings show <id|fingerprint>`, `findings dismiss <id>
//! --reason <text>`: types (plan 7.1, 9.2, 9.15; notes/m5-plan-fixes.md
//! question 9).
//!
//! # list
//!
//! Filters map one to one to the store's `FindingQuery`: `--severity`
//! (repeat), `--min-severity`, `--check` (repeat), `--state` (repeat; the
//! default is `open`, `all` lists every state), `--host`, `--job`,
//! `--group`. Duplicates across endpoints are grouped by the group key the
//! recorder wrote (check id and point name): one row per group, with how
//! many findings and endpoints it holds and the id of its first finding;
//! `--ungrouped` lists every finding. `-n/--limit` bounds the page, `--after`
//! continues it (the `next-page` advice and a `Next:` line carry the
//! cursor). The reply counts the matches by severity. `--fail-on <severity>`
//! exits 3 (reason `findings`) when an open finding of that severity or
//! worse matches.
//!
//! # show
//!
//! One finding by id or fingerprint: what, where (endpoint and point id and
//! name, never a point's value), how sure, state, how often seen and by
//! which jobs, its description and remediation, the reproduction state and
//! its evidence flows as ids with their roles. Text is a page of at most 80
//! columns (`text` in the result, printed alone, as `authz matrix` does);
//! JSON has every field.
//!
//! # Masking
//!
//! The store holds text the recorder redacted. Every free text and JSON
//! value of a finding (detail, evidence notes, reproduction note) is masked
//! again at print time with the export redaction rules, so a value that
//! reached the store some other way is still not printed. `show --values`
//! prints what the store holds, without that second mask; it is destructive
//! level 2 (off a terminal it needs `--yes`) and recorded in the audit log
//! without any value.
//!
//! # dismiss
//!
//! Level 1 (reversible); never asks. A dismissed fingerprint stays
//! dismissed when found again. Dismissing a dismissed finding changes
//! nothing and says so (`already dismissed`). With no engine it takes the
//! project lock as `flows tag` does; with one it writes through the
//! engine's store writer.
//!
//! Owner: bn-2abw (M5, notes/m5-layout.md). Handlers:
//! `teapot_engine::commands::findings`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Destructive, Example, Redaction};

/// Rows `findings list` returns when `--limit` is not given.
pub const DEFAULT_LIMIT: u32 = 50;

/// Most rows one `findings list` call returns.
pub const MAX_LIMIT: u32 = 1_000;

/// Longest `--reason`, in bytes.
pub const MAX_REASON: usize = 4 * 1024;

/// Most evidence flows `findings show` lists.
pub const MAX_EVIDENCE: usize = 256;

/// The text columns of `findings list`.
const LIST_COLUMNS: &[&str] = &["id", "severity", "state", "check", "path"];

const fn default_limit() -> u32 {
    DEFAULT_LIMIT
}

// ---- list ---------------------------------------------------------------------

/// Arguments of `teapot findings list`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FindingsListArgs {
    /// Only these severities (`info`, `low`, `medium`, `high`, `critical`);
    /// repeat the flag or separate with commas.
    #[serde(default)]
    pub severity: Vec<String>,
    /// Only this severity or worse.
    #[serde(default)]
    pub min_severity: Option<String>,
    /// Only these check ids (`xss.reflected`); repeat or separate with commas.
    #[serde(default)]
    pub check: Vec<String>,
    /// Only these states (`open`, `dismissed`, `fixed`, or `all`). Default:
    /// `open`.
    #[serde(default)]
    pub state: Vec<String>,
    /// Only this host (no case).
    #[serde(default)]
    pub host: Option<String>,
    /// Only findings this job found (from `jobs list`).
    #[serde(default)]
    pub job: Option<u64>,
    /// Only this group (a `group` value of a row).
    #[serde(default)]
    pub group: Option<String>,
    /// One row per finding, not per group.
    #[serde(default)]
    pub ungrouped: bool,
    /// Exit 3 (reason `findings`) when an open finding of this severity or
    /// worse matches the filters.
    #[serde(default)]
    pub fail_on: Option<String>,
    /// Most rows, 1 to 1000.
    #[serde(default = "default_limit")]
    pub limit: u32,
    /// Continue after this id: the `after` of the `next-page` advice of the
    /// call before (same filters).
    #[serde(default)]
    pub after: Option<u64>,
}

impl Default for FindingsListArgs {
    fn default() -> Self {
        Self {
            severity: Vec::new(),
            min_severity: None,
            check: Vec::new(),
            state: Vec::new(),
            host: None,
            job: None,
            group: None,
            ungrouped: false,
            fail_on: None,
            limit: DEFAULT_LIMIT,
            after: None,
        }
    }
}

/// How many findings match, by severity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SeverityCounts {
    /// Critical findings.
    pub critical: u64,
    /// High findings.
    pub high: u64,
    /// Medium findings.
    pub medium: u64,
    /// Low findings.
    pub low: u64,
    /// Informational findings.
    pub info: u64,
}

/// One row of `findings list`: a finding, or with grouping a group of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FindingListRow {
    /// The finding (a group: its first finding), for `findings show`.
    pub id: i64,
    /// The finding's fingerprint (a group: the first finding's).
    pub fingerprint: String,
    /// The check's id.
    pub check: String,
    /// `info`, `low`, `medium`, `high` or `critical` (a group: the worst).
    pub severity: String,
    /// `tentative`, `firm` or `certain`.
    pub confidence: String,
    /// `open`, `dismissed` or `fixed`.
    pub state: String,
    /// What the finding is called.
    pub title: String,
    /// The endpoint's host.
    pub host: String,
    /// The endpoint's method.
    pub method: String,
    /// The endpoint's path template.
    pub path: String,
    /// The point's name; null for the endpoint as a whole.
    pub point: Option<String>,
    /// How many times it was found (a group: the first finding's). The same
    /// flows checked again count once.
    pub seen: u64,
    /// The group key (check id and point name); null for none.
    pub group: Option<String>,
    /// Findings in this row: 1 when ungrouped.
    pub findings: u64,
    /// Distinct endpoints those findings are on.
    pub endpoints: u64,
    /// The ids of those findings, at most 20 (the first is `id`).
    pub ids: Vec<i64>,
    /// When it was last seen (RFC 3339).
    pub last_seen: String,
}

/// What `findings list` returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FindingsListed {
    /// Rows are groups.
    pub grouped: bool,
    /// Findings the filters match (every page).
    pub total: u64,
    /// Groups the filters match; null when ungrouped.
    pub groups: Option<u64>,
    /// The matches by severity.
    pub counts: SeverityCounts,
    /// Open findings at or above `--fail-on`; null without it.
    pub failing: Option<u64>,
    /// More rows follow: the `next-page` advice has the command.
    pub more: bool,
    /// Successful report-reading actions recorded in this project.
    #[serde(default)]
    pub activity: FindingsActivity,
    /// The page.
    pub rows: Vec<FindingListRow>,
}

/// Successful report-reading actions recorded without finding contents or
/// report bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FindingsActivity {
    /// A `findings show` call successfully read one finding.
    pub shown: bool,
    /// A `findings export` call successfully produced a report.
    pub exported: bool,
}

#[cfg(test)]
mod compatibility_tests {
    use super::{FindingsActivity, FindingsListed};
    use serde_json::json;

    #[test]
    fn old_findings_list_reply_defaults_missing_activity() {
        let old = json!({
            "grouped": true,
            "total": 0,
            "groups": 0,
            "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
            "failing": null,
            "more": false,
            "rows": []
        });
        let reply: FindingsListed =
            serde_json::from_value(old).expect("legacy findings.list reply");
        assert_eq!(reply.activity, FindingsActivity::default());
    }
}

/// `teapot findings list`.
#[derive(Debug)]
pub struct FindingsList;

impl Command for FindingsList {
    type Args = FindingsListArgs;
    type Output = FindingsListed;
    const SPEC: CommandSpec = CommandSpec::new(
        "findings.list",
        "List findings, duplicates grouped, with counts by severity",
        "findings",
    )
    .about(
        "Lists the findings of the project, by id. Findings of one check at the same \
         point on several endpoints are one group (the group key is the check id and the \
         point name): a grouped row names its first finding, how many findings and \
         endpoints it holds and their ids; `--ungrouped` lists every finding. Only open \
         findings are listed unless `--state` says otherwise (`dismissed`, `fixed`, \
         `all`). Filters: `--severity` (repeat), `--min-severity`, `--check` (repeat), \
         `--state` (repeat), `--host`, `--job`, `--group`. A value that is not one of the \
         allowed ones is refused with the allowed values. The reply counts the matching \
         findings by severity, whatever the page. `-n/--limit` bounds the page (default \
         50, at most 1000); `--after` continues it, and the `next-page` advice and a \
         `Next:` line carry the command. `--fail-on <severity>` exits 3 with reason \
         `findings` when an open finding of that severity or worse matches the filters, \
         and 0 otherwise: a gate for CI. Titles and names come from checks and targets \
         and are escaped in text. Read-only; works with or without a running engine.",
    )
    .args(&[
        ArgHint::flag("severity").value_name("SEVERITY"),
        ArgHint::flag("min_severity").value_name("SEVERITY"),
        ArgHint::flag("check").value_name("CHECK"),
        ArgHint::flag("state").value_name("open|dismissed|fixed|all"),
        ArgHint::flag("host").value_name("HOST"),
        ArgHint::flag("job").value_name("JOB"),
        ArgHint::flag("group").value_name("GROUP"),
        ArgHint::flag("fail_on").value_name("SEVERITY"),
        ArgHint::flag("limit").short('n'),
        ArgHint::flag("after").value_name("ID"),
    ])
    .rows_field("rows")
    .columns(LIST_COLUMNS)
    .ascii_text()
    .examples(&[
        Example::new("The open findings, grouped", "teapot findings list"),
        Example::new(
            "Medium and worse, one row per finding",
            "teapot findings list --min-severity medium --ungrouped",
        ),
        Example::new(
            "One check on one host",
            "teapot findings list --check xss.reflected --host app.example.test",
        ),
        Example::new("What was dismissed", "teapot findings list --state dismissed"),
        Example::new("Fail a CI run on a high", "teapot findings list --fail-on high"),
        Example::new("As JSON for an agent", "teapot findings list --json"),
    ])
    .workflow(&[
        Example::new("List the findings", "teapot findings list --json").output(
            r#"{"findings":{"grouped":true,"total":3,"counts":{"critical":0,"high":1,"medium":2,"low":0,"info":0},"rows":[{"id":4,"check":"xss.reflected","severity":"high","host":"app.example.test","path":"/search","point":"q","findings":2,"ids":[4,7],...}],"more":false},"advice":[{"level":"info","type":"next","message":"teapot findings show 4","command":"teapot findings show 4"}]}"#,
        ),
        Example::new("Read one", "teapot findings show 4"),
    ]);
}

// ---- show ---------------------------------------------------------------------

/// Arguments of `teapot findings show`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct FindingsShowArgs {
    /// The finding's id (from `findings list`) or its fingerprint
    /// (`f1-` and 32 hex digits).
    pub target: String,
    /// Print what the store holds without the print-time mask (level 2).
    #[serde(default)]
    pub values: bool,
}

/// The endpoint a finding is on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FindingEndpoint {
    /// `http` or `https`.
    pub scheme: String,
    /// The host.
    pub host: String,
    /// The port.
    pub port: u16,
    /// The method.
    pub method: String,
    /// The path template.
    pub path: String,
    /// The endpoint's shape key (`teapot flows list shape:<key>`).
    pub shape: String,
}

/// The insertion point of a finding: where, never the value there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FindingPoint {
    /// The point's stable id.
    pub id: String,
    /// The point's name (a parameter, a header, a JSON path).
    pub name: Option<String>,
    /// Where it is (`query`, `header`, ...).
    pub location: Option<String>,
    /// Its class.
    pub class: Option<String>,
}

/// One flow behind a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EvidenceFlow {
    /// The flow; null when it was not saved or was deleted.
    pub flow: Option<u64>,
    /// `evidence`, `baseline`, `control` or `reference`.
    pub role: String,
    /// The job that recorded it.
    pub job: Option<u64>,
    /// What the flow shows, as the recorder wrote it (masked).
    pub note: serde_json::Value,
    /// When it was recorded (RFC 3339).
    pub at: String,
    /// The flow was sent in raw payload mode (`fuzz start --raw-payloads`):
    /// its request may be deliberately ambiguous. Left out when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub raw_payload: bool,
}

/// The reproduction of a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FindingRepro {
    /// `none`, `minimised`, `not-minimised`, ... as stored.
    pub state: String,
    /// The reproduction flow; null when there is none.
    pub flow: Option<u64>,
    /// Why, as stored (masked).
    pub note: Option<serde_json::Value>,
    /// The verify state; null when never verified.
    pub verify: Option<String>,
    /// When it was verified (RFC 3339).
    pub verified_at: Option<String>,
}

/// Why a finding is doubtful. Doubt is information: the finding
/// keeps its state and severity, and still fails `--fail-on`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FindingDoubt {
    /// `control-late`: the blind check's path-fetch control label, sent
    /// with every payload where no application reads it, was called after
    /// the finding was decided, so the callback may have been a path's
    /// (a proxy, scanner or link unfurler) rather than the target's.
    /// `session-drift`: the identity probe read one principal right
    /// before a send that carried the label and another right after it.
    /// `identity-probe-failed`: a probe before or after such a send got no
    /// usable answer. `identity-unread`: a probe's answer did not hold the
    /// principal its rule reads.
    pub reason: String,
    /// When the control's interaction arrived (RFC 3339, the out-of-band
    /// server's clock), or when the identity probe the reason is about was
    /// answered (the engine's clock).
    pub at: String,
    /// The control's interaction (`teapot oob show ID`); absent for an
    /// identity doubt.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub interaction: String,
    /// The control label; absent for an identity doubt.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    /// The interaction's source address and port; absent for an identity
    /// doubt.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    /// Whether that source is verified (TCP); false for DNS over UDP,
    /// null when the server did not say or for an identity doubt.
    pub source_verified: Option<bool>,
    /// The identity probe, for its three reasons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<FindingDoubtIdentity>,
}

/// What the identity bracket of one send found, in a finding's doubt. It
/// names the probes by their flows, never a principal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FindingDoubtIdentity {
    /// The session the scan sent as.
    pub session: String,
    /// `before` or `after` the send: the probe that failed or read no
    /// name; absent for a drift.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe: Option<String>,
    /// What went wrong with that probe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    /// The send the bracket is about: the flow that carried the label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send: Option<u64>,
    /// The flow of the probe the reason is about (for a drift, the probe
    /// after the send).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<u64>,
}

/// One group of outcomes from a recorded race observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RaceEvidenceGroup {
    /// How the requests ended.
    pub state: String,
    /// Their HTTP status, when a response was recorded.
    pub status: Option<u16>,
    /// Their response body length in bytes, when known.
    pub length: Option<u64>,
    /// Whether this group counted toward the observation's successes.
    pub success: bool,
    /// The number of requests in the group.
    pub count: u64,
}

impl RaceEvidenceGroup {
    /// The group in words: `9 x answered, HTTP 200, 31 bytes, counted as
    /// success`. Findings and the Jobs view print it alike.
    #[must_use]
    pub fn text(&self) -> String {
        use std::fmt::Write as _;
        let mut outcome = format!("{} x {}", self.count, self.state);
        if let Some(status) = self.status {
            let _ = write!(outcome, ", HTTP {status}");
        }
        if let Some(length) = self.length {
            let _ = write!(outcome, ", {length} bytes");
        }
        if self.success {
            outcome.push_str(", counted as success");
        }
        outcome
    }
}

/// The release span in words, or `not recorded` when it was not measured.
#[must_use]
pub fn release_span_text(ns: Option<u64>) -> String {
    ns.map_or_else(|| "not recorded".to_owned(), |ns| format!("{ns} ns"))
}

/// The first observation's recorded evidence for a race finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RaceFindingEvidence {
    /// The original job, when the stored job result confirms the association.
    #[serde(default)]
    pub job: Option<u64>,
    /// How many requests the job recorded as released.
    pub released: u64,
    /// How many outcomes counted as successes.
    pub successes: u64,
    /// Time between the first and last recorded release, if measured.
    pub release_spread_ns: Option<u64>,
    /// Outcomes grouped by state, status, length, and success.
    pub groups: Vec<RaceEvidenceGroup>,
}

/// One finding, as `findings show` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FindingDetail {
    /// The id.
    pub id: i64,
    /// The fingerprint.
    pub fingerprint: String,
    /// The check's id.
    pub check: String,
    /// `info`, `low`, `medium`, `high` or `critical`.
    pub severity: String,
    /// `tentative`, `firm` or `certain`.
    pub confidence: String,
    /// `open`, `dismissed` or `fixed`.
    pub state: String,
    /// `passive`, `active`, `builtin` or `lead`.
    pub source: String,
    /// What it is called.
    pub title: String,
    /// What is wrong.
    pub description: String,
    /// How to fix it.
    pub remediation: String,
    /// The endpoint.
    pub endpoint: FindingEndpoint,
    /// The insertion point; null for the endpoint as a whole.
    pub point: Option<FindingPoint>,
    /// The group key.
    pub group: Option<String>,
    /// The session the finding was found as (its name).
    pub session: Option<String>,
    /// How many times it was found. The same flows checked again count once.
    pub seen: u64,
    /// When it was first found (RFC 3339).
    pub first_seen: String,
    /// When it was last found (RFC 3339).
    pub last_seen: String,
    /// The jobs that found it, lowest first.
    pub jobs: Vec<u64>,
    /// Why it was dismissed.
    pub dismissed_reason: Option<String>,
    /// When it was dismissed (RFC 3339).
    pub dismissed_at: Option<String>,
    /// A person's note.
    pub note: Option<String>,
    /// What the check recorded besides (masked).
    pub detail: serde_json::Value,
    /// Recorded race evidence, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub race_evidence: Option<RaceFindingEvidence>,
    /// The reproduction.
    pub reproduction: FindingRepro,
    /// Why the finding is doubtful; absent when it is not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doubt: Option<FindingDoubt>,
    /// The flows behind it.
    pub evidence: Vec<EvidenceFlow>,
    /// More evidence rows exist than were listed.
    pub evidence_more: bool,
    /// `--values` was given: nothing was masked at print time.
    pub values_shown: bool,
    /// The page text prints: printable ASCII, at most 80 columns.
    pub text: String,
}

/// `teapot findings show`.
#[derive(Debug)]
pub struct FindingsShow;

impl Command for FindingsShow {
    type Args = FindingsShowArgs;
    type Output = FindingDetail;
    const SPEC: CommandSpec = CommandSpec::new(
        "findings.show",
        "Show one finding: where, how sure, its evidence flows and what to do next",
        "finding",
    )
    .about(
        "Shows the finding with this id (or fingerprint): check, severity, confidence, \
         state, the endpoint, the insertion point (its id and name, never a value), how \
         many times it was seen and which jobs found it, the description and remediation \
         the check declared, the reproduction state, and the flows behind it with their \
         roles (`evidence`, `baseline`, `control`, `reference`) as ids: `teapot flows show \
         <id>` reads one. Race findings also show the first observation's recorded release timing \
         and grouped outcomes, with its job ID when the association is recorded. \
         Text is a page of at most 80 columns; --json has every field. \
         The store holds text the recorder redacted; free text and JSON of the finding \
         are masked again at print time. A successful read is recorded in the project's \
         audit log without finding contents, so the demo tour can observe the action. \
         `--values` prints the stored text without that \
         second mask: it is destructive level 2 (off a terminal it needs `--yes`) and \
         recorded in the audit log without any value. An unknown id is an error with \
         `teapot findings list` as the fix. The finding contents are read-only; works with \
         or without a running engine.",
    )
    .mutating()
    .offline()
    .document("text")
    .destructive(Destructive::Confirm)
    .args(&[ArgHint::positional("target")
                .redact(Redaction::Kept).value_name("ID|FINGERPRINT")])
    .examples(&[
        Example::new("Read a finding", "teapot findings show 4"),
        Example::new("As JSON for an agent", "teapot findings show 4 --json"),
        Example::new(
            "Without the print-time mask (level 2, audited)",
            "teapot findings show 4 --values --yes",
        ),
    ])
    .workflow(&[
        Example::new("Find the finding", "teapot findings list"),
        Example::new("Read it", "teapot findings show 4 --json").output(
            r#"{"finding":{"id":4,"check":"xss.reflected","severity":"high","state":"open","endpoint":{"host":"app.example.test","method":"GET","path":"/search",...},"point":{"id":"p1-...","name":"q"},"seen":2,"jobs":[3],"evidence":[{"flow":212,"role":"evidence","job":3,...},{"flow":209,"role":"baseline",...}],...},"advice":[{"level":"info","type":"next","message":"teapot flows show 212","command":"teapot flows show 212"}]}"#,
        ),
        Example::new("Look at the evidence flow", "teapot flows show 212"),
        Example::new("Dismiss it with a reason", "teapot findings dismiss 4 --reason \"test account\""),
    ]);

    fn destructive(args: &FindingsShowArgs) -> Destructive {
        if args.values {
            Destructive::Confirm
        } else {
            Destructive::Reversible
        }
    }
}

// ---- dismiss ------------------------------------------------------------------

/// Arguments of `teapot findings dismiss`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct FindingsDismissArgs {
    /// The finding's id or fingerprint.
    pub target: String,
    /// Why it is not a problem (at most 4 KiB).
    pub reason: String,
}

/// What `findings dismiss` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FindingDismissed {
    /// The finding.
    pub id: i64,
    /// Its fingerprint.
    pub fingerprint: String,
    /// The check's id.
    pub check: String,
    /// The state now: `dismissed`.
    pub state: String,
    /// The reason it is dismissed with: the one given, or, when it was
    /// dismissed before, the earlier one.
    pub reason: String,
    /// True when this call dismissed it; false for `already dismissed`.
    pub changed: bool,
    /// What happened, in words.
    pub result: String,
}

/// `teapot findings dismiss`.
#[derive(Debug)]
pub struct FindingsDismiss;

impl Command for FindingsDismiss {
    type Args = FindingsDismissArgs;
    type Output = FindingDismissed;
    const SPEC: CommandSpec = CommandSpec::new(
        "findings.dismiss",
        "Dismiss a finding with a reason; it stays dismissed when found again",
        "finding",
    )
    .about(
        "Marks the finding (id or fingerprint) dismissed with your reason. A dismissed \
         fingerprint that a later scan finds again stays dismissed (its seen count and \
         evidence still grow), so it does not come back into `findings list`; \
         `findings list --state dismissed` shows what was dismissed and why. It never \
         asks for a confirmation: it deletes nothing. Dismissing a dismissed finding \
         changes nothing and says `already dismissed`, with the reason it has. With no \
         engine running the command takes the project lock; with one it writes through \
         the engine's store writer, and the findings count in the header follows.",
    )
    .mutating()
    .offline()
    .args(&[
        ArgHint::positional("target")
                .redact(Redaction::Kept).value_name("ID|FINGERPRINT"),
        ArgHint::flag("reason").value_name("TEXT"),
    ])
    .examples(&[
        Example::new(
            "Dismiss a finding",
            "teapot findings dismiss 4 --reason \"test account, not a real user\"",
        ),
        Example::new(
            "As JSON for an agent",
            "teapot findings dismiss 4 --reason \"accepted risk\" --json",
        ),
    ])
    .workflow(&[
        Example::new("Read it first", "teapot findings show 4"),
        Example::new("Dismiss it", "teapot findings dismiss 4 --reason \"accepted risk\" --json")
            .output(
                r#"{"finding":{"id":4,"state":"dismissed","reason":"accepted risk","changed":true,"result":"dismissed",...},"advice":[...]}"#,
            ),
        Example::new("See what is left", "teapot findings list"),
    ]);
}

// ---- fix and reopen (bn-1nu2) -----------------------------------------------------

/// Longest `--reason` of `findings fix` and `findings reopen`, in bytes. Below
/// [`MAX_REASON`] so that the line kept in the finding's note (the reason and
/// its label) always fits the store's bound for a note.
pub const MAX_STATE_REASON: usize = 4_000;

/// Arguments of `teapot findings fix` and `teapot findings reopen`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct FindingsStateArgs {
    /// The finding's id or fingerprint.
    pub target: String,
    /// Why (at most 4000 bytes): what was fixed, or why it is open again.
    pub reason: String,
}

/// What `findings fix` or `findings reopen` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FindingStateChanged {
    /// The finding.
    pub id: i64,
    /// Its fingerprint.
    pub fingerprint: String,
    /// The check's id.
    pub check: String,
    /// The state before this call: `open`, `dismissed` or `fixed`.
    pub previous: String,
    /// The state now: `fixed` after `fix`, `open` after `reopen`.
    pub state: String,
    /// The reason kept: the one given when this call changed the finding;
    /// otherwise the one an earlier call kept, or null when none was.
    pub reason: Option<String>,
    /// True when this call changed the state; false for `already fixed`
    /// and `already open`.
    pub changed: bool,
    /// What happened, in words.
    pub result: String,
}

/// `teapot findings fix`.
#[derive(Debug)]
pub struct FindingsFix;

impl Command for FindingsFix {
    type Args = FindingsStateArgs;
    type Output = FindingStateChanged;
    const SPEC: CommandSpec = CommandSpec::new(
        "findings.fix",
        "Mark a finding fixed, with a reason: it was a problem and is not any more",
        "finding",
    )
    .about(
        "Marks the open finding (id or fingerprint) fixed, with your reason: you read the \
         change, or a retest (`findings repro --verify`) was not conclusive and you judge it \
         fixed. A fixed finding leaves the default `findings list` and shows under \
         `--state fixed`; the report keeps the difference between a finding that was \
         dismissed as no problem and one that was a problem and is fixed. The reason is kept \
         in the finding's note, which `findings show` prints, and in the audit log. Fixing a \
         fixed finding changes nothing and says `already fixed`. A dismissed finding is not \
         fixed by this command: open it again first with `findings reopen`. A scan that finds \
         a fixed finding again, on a flow it does not name yet, opens it again. It never asks for a confirmation and sends \
         nothing. With no engine running the command takes the project lock; with one it \
         writes through the engine's store writer, and the findings count in the header \
         follows.",
    )
    .mutating()
    .offline()
    .args(&[
        ArgHint::positional("target")
                .redact(Redaction::Kept).value_name("ID|FINGERPRINT"),
        ArgHint::flag("reason").value_name("TEXT"),
    ])
    .examples(&[
        Example::new(
            "Close a finding as fixed",
            "teapot findings fix 4 --reason \"escaped in release 1.8\"",
        ),
        Example::new(
            "As JSON for an agent",
            "teapot findings fix 4 --reason \"escaped in release 1.8\" --json",
        ),
    ])
    .workflow(&[
        Example::new("Retest it", "teapot findings repro 4 --verify"),
        Example::new("Close it as fixed", "teapot findings fix 4 --reason \"escaped in release 1.8\" --json")
            .output(
                r#"{"finding":{"id":4,"previous":"open","state":"fixed","reason":"escaped in release 1.8","changed":true,"result":"fixed",...},"advice":[...]}"#,
            ),
        Example::new("Read it", "teapot findings show 4"),
    ]);
}

/// `teapot findings reopen`.
#[derive(Debug)]
pub struct FindingsReopen;

impl Command for FindingsReopen {
    type Args = FindingsStateArgs;
    type Output = FindingStateChanged;
    const SPEC: CommandSpec = CommandSpec::new(
        "findings.reopen",
        "Open a fixed or dismissed finding again, with a reason",
        "finding",
    )
    .about(
        "Opens the fixed or dismissed finding (id or fingerprint) again, with your reason: a \
         retest closed it wrongly, the fix did not hold, or the dismissal was a mistake. A \
         dismissal belongs to the one finding (there is no wider scope for findings: `leads \
         dismiss` has scopes, findings do not), so this clears it and its reason; the earlier \
         reason stays in the finding's note. The reason is kept in the note, which `findings \
         show` prints, and in the audit log. Reopening an open finding changes nothing and \
         says `already open`. It never asks for a confirmation and sends nothing. With no \
         engine running the command takes the project lock; with one it writes through the \
         engine's store writer, and the findings count in the header follows.",
    )
    .mutating()
    .offline()
    .args(&[
        ArgHint::positional("target")
                .redact(Redaction::Kept).value_name("ID|FINGERPRINT"),
        ArgHint::flag("reason").value_name("TEXT"),
    ])
    .examples(&[
        Example::new(
            "Open a finding again",
            "teapot findings reopen 4 --reason \"the fix did not hold\"",
        ),
        Example::new(
            "As JSON for an agent",
            "teapot findings reopen 4 --reason \"the fix did not hold\" --json",
        ),
    ])
    .workflow(&[
        Example::new("See what was closed", "teapot findings list --state fixed"),
        Example::new("Open it again", "teapot findings reopen 4 --reason \"the fix did not hold\" --json")
            .output(
                r#"{"finding":{"id":4,"previous":"fixed","state":"open","reason":"the fix did not hold","changed":true,"result":"reopened",...},"advice":[...]}"#,
            ),
        Example::new("Retest it", "teapot findings repro 4 --verify"),
    ]);
}
