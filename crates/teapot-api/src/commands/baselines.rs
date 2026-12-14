//! `baselines save|list|show|export|import`: types (plan 9.15).
//!
//! A run baseline is one finished scan job saved under a name: how it
//! ended, its check set, scope and versions, the endpoints and insertion
//! points it evaluated and the findings it found, all by versioned
//! identities (`teapot_core::run_baseline`). It is not a `--run` grouping
//! (`runs show`, bn-u4h5): a grouping adds up what live rows spent; a
//! baseline is a copy that stays as it was saved, and travels as one
//! redacted file (`teapot-baseline` version 1).
//!
//! Owner: bn-i3c1 (M6.5, notes/m6-5-layout.md). Handlers:
//! `teapot-engine::commands::baselines`; tables: `teapot_store::run_baselines`.
//! bn-3rkk adds `baselines diff` in its own file; bn-3ba1 adds `scan start
//! --baseline NAME --fail-on new`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::registry::{ArgHint, Command, CommandSpec, Example, PathForm, Redaction, ValueHint};

/// Findings and endpoints `baselines show` lists at most.
pub const MAX_SHOWN: u64 = 1000;

/// One baseline, without its items.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BaselineSummary {
    /// Its name.
    pub name: String,
    /// `saved` (from a job of this project) or `imported` (from a file).
    pub origin: String,
    /// The scan job it was saved from, while that job exists; null for an
    /// imported baseline.
    pub job: Option<u64>,
    /// The job's end state: `completed`, `stopped`, `budget`, ...
    pub state: String,
    /// Why the job ended, when it did not complete.
    pub end_reason: Option<String>,
    /// The scan's verdict: its plan ran to its end.
    pub complete: bool,
    /// Why it is not complete; null when it is.
    pub incomplete: Option<String>,
    /// The scan profile.
    pub profile: String,
    /// Active checks in the check set.
    pub checks: u64,
    /// Endpoints evaluated.
    pub endpoints: u64,
    /// Insertion points evaluated.
    pub points: u64,
    /// (check, endpoint or point) pairs evaluated cleanly.
    pub evaluations: u64,
    /// Check runs that did not finish cleanly (an error, a stop, a refused
    /// request): never counted as evaluated.
    pub unfinished: u64,
    /// Findings.
    pub findings: u64,
    /// `sha256:` of the content: the same for the same scan of the same
    /// endpoints in any project.
    pub digest: String,
    /// The file format version.
    pub format_version: u32,
    /// The teapot that wrote it.
    pub teapot: String,
    /// When it was saved (RFC 3339).
    pub saved: String,
}

/// Arguments of `teapot baselines save`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct BaselinesSaveArgs {
    /// The baseline's name: 1 to 64 of A-Z a-z 0-9 . _ - (not starting with
    /// . or -).
    pub name: String,
    /// The finished scan job to save (`jobs list --kind scan`).
    pub job: u64,
    /// Replace the baseline of the same name.
    #[serde(default)]
    pub replace: bool,
    /// Save a scan that ended incomplete (stopped, over a budget, too many
    /// endpoints blocked). Its `complete` stays false in the baseline.
    #[serde(default)]
    pub allow_incomplete: bool,
}

/// What `baselines save` or `baselines import` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BaselineWritten {
    /// `saved` (a new name) or `replaced`.
    pub result: String,
    /// Values the export rules masked on the way in (titles, templates, the
    /// scope).
    pub masked: u64,
    /// The baseline.
    pub baseline: BaselineSummary,
}

/// `teapot baselines save`.
#[derive(Debug)]
pub struct BaselinesSave;

impl Command for BaselinesSave {
    type Args = BaselinesSaveArgs;
    type Output = BaselineWritten;
    const SPEC: CommandSpec = CommandSpec::new(
        "baselines.save",
        "Save a finished scan as a named baseline for CI",
        "baseline",
    )
    .about(
        "Saves one finished scan job (`--job`, named explicitly) as a run baseline: how \
         it ended (state, end reason, complete), what it was asked to do (profile, the \
         whole check set as its job recorded it, point classes, methods, session, scope; \
         a job of an older teapot recorded only the first 50 checks, and the baseline \
         marks its check set partial), the versions of its \
         identities, each endpoint and insertion point it evaluated with the checks run \
         there, and the findings it found by fingerprint. Only that job's rows are read: \
         another scan of the same endpoints adds nothing to it. A check run that errored, \
         was cut by a stop or had a request refused is kept as unfinished, never as \
         evaluated. Everything is read and written in one transaction, so the baseline \
         is one committed state of the project, and a failure leaves the baseline of that \
         name as it was. The export rules mask secrets in titles, templates and the \
         scope before anything is stored. A job that is still running is refused; one \
         that ended incomplete is refused unless --allow-incomplete. A name that exists \
         is refused unless --replace. A baseline is not a `--run` grouping: `runs show` \
         adds up what grouped work spent, a baseline is a saved copy of one scan. Sends \
         nothing. Works with no engine running.",
    )
    .mutating()
    .offline()
    .args(&[
        ArgHint::positional("name")
            .redact(Redaction::Kept)
            .value_name("NAME"),
        ArgHint::flag("job").value_name("JOB"),
    ])
    .examples(&[
        Example::new(
            "Save scan 7 as `main`",
            "teapot baselines save main --job 7",
        ),
        Example::new(
            "Save it again over the old one",
            "teapot baselines save main --job 9 --replace",
        ),
    ])
    .workflow(&[
        Example::new(
            "Scan and wait (the JSON names the job)",
            "teapot scan start --wait --yes --json",
        ),
        Example::new("Save it", "teapot baselines save main --job 7"),
        Example::new(
            "Write it to a file to commit",
            "teapot baselines export main --output baseline.json",
        ),
    ]);
}

/// Arguments of `teapot baselines list`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct BaselinesListArgs {}

/// The baselines of the project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BaselinesListed {
    /// By name.
    pub baselines: Vec<BaselineSummary>,
}

/// `teapot baselines list`.
#[derive(Debug)]
pub struct BaselinesList;

impl Command for BaselinesList {
    type Args = BaselinesListArgs;
    type Output = BaselinesListed;
    const SPEC: CommandSpec = CommandSpec::new(
        "baselines.list",
        "List the saved and imported baselines",
        "baseline",
    )
    .about(
        "Lists the project's run baselines by name: where each came from (a job, or a \
         file), how its scan ended, and what it holds. Read-only; works with no engine \
         running.",
    )
    .columns(&[
        "name",
        "origin",
        "job",
        "state",
        "complete",
        "endpoints",
        "points",
        "findings",
        "saved",
    ])
    .rows_field("baselines")
    .examples(&[Example::new("Every baseline", "teapot baselines list")])
    .workflow(&[
        Example::new("Every baseline, as JSON", "teapot baselines list --json"),
        Example::new("What one holds", "teapot baselines show main --json"),
    ]);
}

/// Arguments of `teapot baselines show`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct BaselinesShowArgs {
    /// The baseline's name.
    pub name: String,
}

/// One endpoint of a baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BaselineEndpoint {
    /// Its shape key.
    pub key: String,
    /// The method.
    pub method: String,
    /// `scheme://host:port`. Target text.
    pub origin: String,
    /// The path template (redacted). Target text.
    pub template: String,
    /// Insertion points evaluated.
    pub points: u64,
    /// Checks evaluated here and at its points.
    pub evaluations: u64,
    /// Check runs here and at its points that did not finish cleanly.
    pub unfinished: u64,
}

/// One finding of a baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BaselineFinding {
    /// Its versioned fingerprint.
    pub fingerprint: String,
    /// The check.
    pub check: String,
    /// The severity.
    pub severity: String,
    /// Its state when the baseline was saved.
    pub state: String,
    /// The endpoint's shape key.
    pub endpoint: String,
    /// The point's ID; null for the endpoint as a whole.
    pub point: Option<String>,
    /// One line (redacted). Target text.
    pub title: String,
}

/// One baseline with what it holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BaselineShown {
    /// The summary.
    pub baseline: BaselineSummary,
    /// The check set, by ID.
    pub checks: Vec<String>,
    /// `checks` may be only part of the check set: the scan's job recorded
    /// only the first 50 (an older teapot), or the file is older than the
    /// record. A diff compares no finding of it. Absent when the set is
    /// whole.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub checks_partial: bool,
    /// The scope the scan ran under.
    pub scope: Vec<String>,
    /// The session it sent as.
    pub session: Option<String>,
    /// The `--run` grouping key the job had (`runs show`), if any: a label of
    /// the source job, not this baseline.
    pub accounting_run: Option<String>,
    /// The endpoints, by shape key: the first 1000.
    pub endpoints: Vec<BaselineEndpoint>,
    /// The findings, by fingerprint: the first 1000.
    pub findings: Vec<BaselineFinding>,
    /// Endpoints and findings past the ones listed.
    pub omitted: u64,
}

/// `teapot baselines show`.
#[derive(Debug)]
pub struct BaselinesShow;

impl Command for BaselinesShow {
    type Args = BaselinesShowArgs;
    type Output = BaselineShown;
    const SPEC: CommandSpec = CommandSpec::new(
        "baselines.show",
        "Show what a baseline holds: its run, endpoints and findings",
        "baseline",
    )
    .about(
        "Shows one run baseline: how its scan ended, its check set and scope, the \
         endpoints it evaluated (with counts of points and checks) and the findings \
         it found, the first 1000 of each. `baselines export` writes the whole of \
         it. Read-only; works with no engine running.",
    )
    .args(&[ArgHint::positional("name")
        .redact(Redaction::Kept)
        .value_name("NAME")])
    .ascii_text()
    .omit_empty()
    .examples(&[Example::new(
        "What `main` holds",
        "teapot baselines show main",
    )])
    .workflow(&[
        Example::new("Find the name", "teapot baselines list --json"),
        Example::new("What it holds", "teapot baselines show main --json"),
    ]);
}

/// Arguments of `teapot baselines export`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct BaselinesExportArgs {
    /// The baseline's name.
    pub name: String,
    /// The file to write (mode 0600; a regular file there is replaced, and
    /// only when the new one is whole). A relative path is relative to
    /// where you run teapot.
    pub output: String,
}

/// What `baselines export` wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BaselineExported {
    /// The baseline's name.
    pub name: String,
    /// The file written.
    pub path: String,
    /// Its mode: always `0600`.
    pub mode: String,
    /// The file format.
    pub format: String,
    /// The file format version.
    pub version: u32,
    /// `sha256:` of the content.
    pub digest: String,
    /// Bytes written.
    pub bytes: u64,
}

/// `teapot baselines export`.
#[derive(Debug)]
pub struct BaselinesExport;

impl Command for BaselinesExport {
    type Args = BaselinesExportArgs;
    type Output = BaselineExported;
    const SPEC: CommandSpec = CommandSpec::new(
        "baselines.export",
        "Write a baseline to a portable, redacted file",
        "baseline",
    )
    .about(
        "Writes one run baseline as the file `teapot-baseline` version 1: JSON, keys in \
         a fixed order, every list sorted by its identity, so the same baseline is the \
         same bytes and a commit of it diffs cleanly. Endpoints are known by shape key, \
         points by point ID, findings by fingerprint and checks by ID, each versioned \
         and none a row ID of this project, so `baselines import` in another project \
         reads the same baseline. The content is redacted: secrets in titles, \
         templates and the scope were masked when it was saved or imported. The file \
         is written mode 0600 through a temporary file and a rename: an export that is \
         interrupted leaves the last whole file. Works with no engine running. The \
         project's audit log records the export.",
    )
    .mutating()
    .offline()
    .args(&[
        ArgHint::positional("name")
            .redact(Redaction::Kept)
            .value_name("NAME"),
        ArgHint::flag("output")
            .short('o')
            .value_name("FILE")
            .hint(ValueHint::FilePath)
            .path(PathForm::File),
    ])
    .examples(&[Example::new(
        "Write `main` to a file to commit",
        "teapot baselines export main --output baseline.json",
    )])
    .workflow(&[
        Example::new("Save a finished scan", "teapot baselines save main --job 7"),
        Example::new(
            "Write it to a file to commit",
            "teapot baselines export main --output baseline.json --json",
        ),
        Example::new(
            "Read it in another project",
            "teapot baselines import ./baseline.json",
        ),
    ]);
}

/// Arguments of `teapot baselines import`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct BaselinesImportArgs {
    /// The baseline file (`baselines export` writes it). A relative path is
    /// relative to where you run teapot.
    pub file: String,
    /// Store it under this name instead of the name in the file.
    #[serde(default)]
    pub name: Option<String>,
    /// Replace the baseline of the same name.
    #[serde(default)]
    pub replace: bool,
}

/// `teapot baselines import`.
#[derive(Debug)]
pub struct BaselinesImport;

impl Command for BaselinesImport {
    type Args = BaselinesImportArgs;
    type Output = BaselineWritten;
    const SPEC: CommandSpec = CommandSpec::new(
        "baselines.import",
        "Read a baseline file into the project",
        "baseline",
    )
    .about(
        "Reads a `teapot-baseline` file and stores it as a run baseline. The file is \
         untrusted input: it is read with limits (32 MiB, 50,000 endpoints, 500,000 \
         insertion points, 2,000,000 evaluations, 100,000 findings, 10,000 items in \
         another list, 4096 bytes for a string, 8,000,000 entries: strings, list \
         items and keys), each charged as the file is read, and its structure, \
         identities, order and digest are checked; a file over a limit, malformed, \
         changed after its export, or of another format version is refused whole and \
         writes nothing. A refusal names a reason and a place in the file, never the \
         file's text. Fixed fields (times, versions, states, check IDs, shape keys, \
         point IDs) must be in their canonical form; free text (names aside) goes \
         through the export rules again. A baseline is stored only when this teapot \
         reads its own file of it back. A name that exists is refused unless \
         --replace. Sends nothing. Works with no engine running.",
    )
    .mutating()
    .offline()
    .args(&[
        ArgHint::positional("file")
            .value_name("FILE")
            .hint(ValueHint::FilePath)
            .path(PathForm::File),
        ArgHint::flag("name")
            .redact(Redaction::Kept)
            .value_name("NAME"),
    ])
    .examples(&[
        Example::new(
            "Read the committed baseline",
            "teapot baselines import ./baseline.json",
        ),
        Example::new(
            "Read it again under another name",
            "teapot baselines import ./baseline.json --name main-old --replace",
        ),
    ])
    .workflow(&[
        Example::new(
            "Read the committed file",
            "teapot baselines import ./baseline.json --json",
        ),
        Example::new("What it holds", "teapot baselines show main --json"),
    ]);
}
