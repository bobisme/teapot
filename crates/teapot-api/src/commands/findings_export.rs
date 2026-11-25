//! `findings export`: types.
//!
//! `findings export --as json|sarif|markdown [<filter>] [-o <file>]
//! [--bodies] [--no-redact]` (plan 9.5, 13). The filter is the one of
//! `findings list`: `--severity`, `--min-severity`, `--check`, `--state`,
//! `--host`, `--job`, `--group`. Redacted by default
//! (`teapot_store::export::redact`); the approval header names the pass,
//! its owner, reference, window and digest, or says `unbound`, and the
//! `[report] operator`. `-o` writes the file mode 0600.
//!
//! Report contents are read-only. A successful export adds a project-local
//! audit row without report contents, so the demo tour can observe the action;
//! it works with no engine running.
//!
//! Owner: bn-2zjr (M5, notes/m5-layout.md). Handler:
//! `teapot_engine::commands::findings_export`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example, PathForm, ValueHint};

/// A format `findings export` writes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum FindingsExportFormat {
    /// The JSON document `teapot.findings-export`, version 1.
    #[default]
    Json,
    /// SARIF 2.1.0: one rule per check id, the fingerprint as
    /// `partialFingerprints`.
    Sarif,
    /// Markdown for people, grouped by severity.
    Markdown,
}

/// Arguments of `teapot findings export`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct FindingsExportArgs {
    /// `json` (default), `sarif` or `markdown`.
    #[serde(rename = "as", default)]
    pub format: FindingsExportFormat,
    /// Only these severities (`info`, `low`, `medium`, `high`, `critical`);
    /// repeat the flag or separate them by commas.
    #[serde(default)]
    pub severity: Vec<String>,
    /// Only this severity or worse.
    #[serde(default)]
    pub min_severity: Option<String>,
    /// Only findings of these check ids (`xss.reflected`); repeat the flag
    /// or separate them by commas.
    #[serde(default)]
    pub check: Vec<String>,
    /// Only these states (`open`, `dismissed`, `fixed`, or `all`); repeat the
    /// flag or separate them by commas. Default: `open`, as `findings list`.
    #[serde(default)]
    pub state: Vec<String>,
    /// Only findings on this host.
    #[serde(default)]
    pub host: Option<String>,
    /// Only findings this job found.
    #[serde(default)]
    pub job: Option<u64>,
    /// Only findings of this group.
    #[serde(default)]
    pub group: Option<String>,
    /// Write to this file (mode 0600, a regular file there is replaced)
    /// instead of standard output. A relative path is relative to where you
    /// run teapot (with an engine running, the CLI makes it absolute first).
    #[serde(default)]
    pub output: Option<String>,
    /// Embed the bodies of the evidence flows (redacted unless
    /// `--no-redact`, at most 64 KiB each). Without it only the size of a
    /// body is given.
    #[serde(default)]
    pub bodies: bool,
    /// Do not redact: the evidence flows keep cookies, tokens and other
    /// credentials as stored.
    #[serde(default)]
    pub no_redact: bool,
}

/// What `findings export` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FindingsExportResult {
    /// The format.
    pub format: String,
    /// The version of the document (JSON and SARIF properties, Markdown
    /// comment).
    pub version: u32,
    /// Findings the filter matched when the export began.
    pub matched: u64,
    /// Findings written.
    pub findings: u64,
    /// Evidence flows embedded.
    pub evidence_flows: u64,
    /// Evidence rows left out because a finding shows at most 16.
    pub evidence_omitted: u64,
    /// Whether the export is redacted.
    pub redacted: bool,
    /// Whether the evidence bodies are embedded.
    pub bodies: bool,
    /// The approval header: `unbound` (no pass attached) or the state of the
    /// pass, and its id.
    pub approval: String,
    /// Bytes written.
    pub bytes: u64,
    /// The file written, with `--output`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The file's mode, with `--output`: always `0600`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// The export, without `--output` (at most 4 MiB). Text output prints it
    /// alone, as the file would hold it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
}

/// `teapot findings export`.
#[derive(Debug)]
pub struct FindingsExport;

impl Command for FindingsExport {
    type Args = FindingsExportArgs;
    type Output = FindingsExportResult;
    const SPEC: CommandSpec = CommandSpec::new(
        "findings.export",
        "Export findings as JSON, SARIF or Markdown, with the approval header",
        "export",
    )
    .about(
        "Writes the findings the filter selects (the filter of `findings list`) for \
         other people: --as json (default, the document `teapot.findings-export` version \
         1), --as sarif (SARIF 2.1.0, one rule per check id, the fingerprint as \
         `partialFingerprints`) or --as markdown (grouped by severity). Every format \
         opens with the approval: the pass id, its owner, reference, window and digest, \
         or `unbound` when no pass is attached, and the operator from `[report] \
         operator` when it is set (never taken from the user name). Findings are in \
         finding-ID order; a Markdown report lists the worst severity first. Evidence \
         flows are embedded as request and response with headers, redacted as `flows \
         export --as har` is (cookies, authorization, configured sensitive fields and \
         URL parameters, secret formats): the default; --bodies adds the bodies (at \
         most 64 KiB each), --no-redact keeps every value as stored and says so on \
         standard error. A finding shows at most 16 evidence flows; the rest are \
         counted. The export is read a page at a time and written as it goes: with \
         --output the file is created mode 0600 (a regular file there is replaced, as \
         `flows export` does) and only appears when the export is whole; without it the \
         export is printed alone on standard output (escaped when that is a terminal), \
         at most 4 MiB. The report contents are read-only; a successful export is \
         recorded in the project's audit log without report contents. It works with no \
         engine running. A relative \
         --output is relative to where you run teapot, also when an engine writes it.",
    )
    .mutating()
    .offline()
    .args(&[
        ArgHint::flag("as").value_name("json|sarif|markdown"),
        ArgHint::flag("severity").value_name("SEVERITY"),
        ArgHint::flag("min_severity").value_name("SEVERITY"),
        ArgHint::flag("check").value_name("CHECK"),
        ArgHint::flag("state").value_name("open|dismissed|fixed|all"),
        ArgHint::flag("host").value_name("HOST"),
        ArgHint::flag("job").value_name("JOB"),
        ArgHint::flag("group").value_name("GROUP"),
        ArgHint::flag("output")
            .short('o')
            .value_name("FILE")
            .hint(ValueHint::FilePath)
            .path(PathForm::File),
    ])
    .document("content")
    .examples(&[
        Example::new("Every open finding as JSON", "teapot findings export"),
        Example::new(
            "High and critical findings as SARIF, for a code-scanning upload",
            "teapot findings export --as sarif --min-severity high --output findings.sarif",
        ),
        Example::new(
            "A Markdown report of the findings of one host, every state",
            "teapot findings export --as markdown --state all --host app.example.test -o report.md",
        ),
        Example::new(
            "The evidence bodies too, still redacted",
            "teapot findings export --bodies -o findings.json",
        ),
        Example::new(
            "Complete, credentials kept (do not share it)",
            "teapot findings export --no-redact -o complete.json",
        ),
    ])
    .workflow(&[
        Example::new("Export what a scan found", "teapot findings export --job 7 --as markdown --output report.md --json").output(
            r#"{"export":{"format":"markdown","version":1,"matched":3,"findings":3,"evidence_flows":5,"redacted":true,"bodies":false,"approval":"bound: engagement-42","bytes":4210,"path":"report.md","mode":"0600"},"advice":[...]}"#,
        ),
    ]);
}
