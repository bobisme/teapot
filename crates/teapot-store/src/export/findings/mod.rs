//! Findings export (plan 3.2, 9.5, 13).
//!
//! `findings export --as json|sarif|markdown [filter] [-o file] [--bodies]
//! [--no-redact]`. One document of one format over the findings a
//! [`Selection`] names, in the order the format fixes (by finding id; the
//! Markdown groups by severity first), after the approval header: the pass
//! (id, owner, reference, window, digest) or `unbound`, and the operator.
//!
//! | Module | What |
//! |---|---|
//! | `json.rs` | the JSON document, `teapot.findings-export` version 1 |
//! | `sarif.rs` | SARIF 2.1.0: one rule per check id, the fingerprint as `partialFingerprints` |
//! | `markdown.rs` | grouped by severity, with the approval header; every text escaped |
//!
//! # Bounded and streamed
//!
//! The store is read a page of [`PAGE`] findings at a time and each finding
//! is written before the next page is read, so a huge set never sits in
//! memory. To a file the bytes go to a temporary file beside the target,
//! which is renamed over it when the whole export is written
//! ([`export_to_file`]); without a file the export is held up to
//! [`MAX_REPLY_BYTES`] and refused beyond that ([`export_to_bytes`]). A
//! finding shows at most [`MAX_EVIDENCE_PER_FINDING`] evidence flows and a
//! body at most [`MAX_BODY_BYTES`] bytes; what is left out is counted.
//!
//! # Redaction (plan 13)
//!
//! The store holds text the recorder already redacted (notes/m5-layout.md,
//! rule 8). The export still runs every free text and JSON value of a finding
//! through the [`Redactor`] when one is given (the default), as a second
//! line, and every evidence flow it embeds through the same
//! [`Redactor::message`] `flows export` uses: request line and URL, header
//! values, and with `--bodies` the bodies. Without `--bodies` no body is
//! embedded, only its size. `--no-redact` is [`Options::redactor`] `None`:
//! the flows are embedded as stored.
//!
//! JSON and SARIF are written through `serde_json` (the structure is
//! written by [`JsonOut`], every key and value by the serializer). The
//! Markdown escapes everything that is not its own words
//! ([`markdown::text`], [`markdown::code`]).
//!
//! Owner: bn-2zjr (M5, notes/m5-layout.md).

pub mod json;
pub mod markdown;
pub mod sarif;

use std::io::{self, Write};
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Serialize;
use serde_json::{Value, json};
use teapot_core::findings::{FindingState, Severity};
use teapot_core::flow::Headers;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::Bodies;
use super::msg::{self, Line, Msg};
use super::redact::RedactMessage as _;
use super::redact::Redactor;
use super::url::{self, locate};
use crate::findings::{self, EvidenceRow, FindingQuery, FindingRow};
use crate::query::{FlowReader, QueryError};

/// The name of the JSON document and of the SARIF run's `properties.teapot`.
pub const SCHEMA_NAME: &str = "teapot.findings-export";

/// The version of the JSON document and of the properties teapot adds to the
/// SARIF and Markdown outputs. A change that breaks a reader raises it.
pub const EXPORT_VERSION: u32 = 1;

/// Findings read from the store at a time.
pub const PAGE: usize = 100;

/// Evidence rows one finding shows at most; the rest are counted.
pub const MAX_EVIDENCE_PER_FINDING: usize = 16;

/// The `incomplete` reason of a scan whose target stopped answering.
pub const UNREACHABLE_REASON: &str = "target-unreachable";

/// Scans an export lists as incomplete at most.
pub const INCOMPLETE_SCANS_LISTED: usize = 20;

/// A host as the scan stores it: lower case, an IPv6 address without
/// brackets.
fn canonical_host(host: &str) -> String {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
        .to_ascii_lowercase()
}

/// What a scan result says of its unreachable targets for `want` (a
/// canonical host, compared for equality; none: all): the listed rows that
/// match, how many matching targets the rows do not show, and whether the
/// scan is affected at all. The search covers every target the scan
/// recorded (`unreachable_targets`), not only the bounded rows; a scan that
/// lost track of targets (`unreachable_overflow`) is affected for every
/// host (fail closed).
struct Unreachable {
    rows: Vec<Value>,
    omitted: u64,
    overflow: bool,
}

impl Unreachable {
    const fn affected(&self) -> bool {
        self.overflow || self.omitted > 0 || !self.rows.is_empty()
    }
}

fn unreachable_for(result: &Value, want: Option<&str>) -> Unreachable {
    let matches = |h: &Value| {
        want.is_none_or(|want| {
            h.get("host")
                .and_then(Value::as_str)
                .is_some_and(|t| canonical_host(t) == want)
        })
    };
    let list = |key: &str| -> Vec<Value> {
        result
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|h| matches(h))
            .cloned()
            .collect()
    };
    let rows = list("unreachable");
    let targets = list("unreachable_targets").len();
    let overflow = result
        .get("unreachable_overflow")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Unreachable {
        omitted: targets.saturating_sub(rows.len()) as u64,
        rows,
        overflow,
    }
}

#[cfg(test)]
mod unreachable_tests {
    use super::*;

    #[test]
    fn an_ipv6_target_matches_its_host_filter_with_or_without_brackets() {
        let result = json!({"unreachable": [
            {"host": "::1", "port": 3000},
            {"host": "app.test", "port": 80},
        ]});
        for want in ["::1", "[::1]"] {
            let want = canonical_host(want);
            let got = unreachable_for(&result, Some(&want)).rows;
            assert_eq!(got.len(), 1, "{want}");
            assert_eq!(got[0]["port"], 3000);
        }
        assert_eq!(unreachable_for(&result, Some("app.test")).rows.len(), 1);
        assert!(!unreachable_for(&result, Some("::2")).affected());
        assert_eq!(unreachable_for(&result, None).rows.len(), 2);
    }

    #[test]
    fn a_target_beyond_the_listed_rows_and_an_overflow_still_affect_the_scan() {
        let result = json!({
            "unreachable": [{"host": "a.test", "port": 80}],
            "unreachable_omitted": 1,
            "unreachable_targets": [
                {"host": "a.test", "port": 80},
                {"host": "z.test", "port": 80},
            ],
        });
        let z = unreachable_for(&result, Some("z.test"));
        assert!(z.affected() && z.rows.is_empty() && z.omitted == 1);
        assert!(!unreachable_for(&result, Some("other.test")).affected());
        let lost = json!({"unreachable_overflow": true});
        assert!(unreachable_for(&lost, Some("any.test")).affected());
    }
}

/// The scans an export says did not test everything.
#[derive(Debug, Default)]
pub struct Incomplete {
    /// The first [`INCOMPLETE_SCANS_LISTED`], newest first.
    pub listed: Vec<Value>,
    /// Scans over the limit, counted only.
    pub omitted: u64,
}

impl Incomplete {
    /// True when any contributing scan ended incomplete.
    #[must_use]
    pub const fn any(&self) -> bool {
        !self.listed.is_empty() || self.omitted > 0
    }
}

fn jobs_error(error: crate::jobs::JobsError) -> ExportError {
    match error {
        crate::jobs::JobsError::Sql(e) => ExportError::Sql(e),
        crate::jobs::JobsError::Json(e) => ExportError::Json(e),
        crate::jobs::JobsError::Invalid(m) => ExportError::Io(io::Error::other(m)),
    }
}

/// Bytes of one body an export embeds at most (with `--bodies`).
pub const MAX_BODY_BYTES: usize = 64 * 1024;

/// Bytes an export held in memory (no output file) may be at most: it is
/// returned in a reply, JSON-escaped, and a reply frame is 16 MiB at most
/// (`teapot_api::socket::protocol::MAX_SERVER_FRAME`).
pub const MAX_REPLY_BYTES: u64 = 4 * 1024 * 1024;

/// A format `findings export` writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Format {
    /// The JSON document of [`json`].
    Json,
    /// SARIF 2.1.0 ([`sarif`]).
    Sarif,
    /// Markdown for people ([`markdown`]).
    Markdown,
}

impl Format {
    /// Every format.
    pub const ALL: [Self; 3] = [Self::Json, Self::Sarif, Self::Markdown];

    /// The name on the command line and in JSON.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Sarif => "sarif",
            Self::Markdown => "markdown",
        }
    }
}

impl std::fmt::Display for Format {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What `findings export` selects: the filter of `findings list`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Selection {
    /// Only these severities.
    pub severities: Vec<Severity>,
    /// Only this severity or worse.
    pub min_severity: Option<Severity>,
    /// Only these check ids.
    pub checks: Vec<String>,
    /// Only these states.
    pub states: Vec<FindingState>,
    /// Only this host (any case).
    pub host: Option<String>,
    /// Only findings this job found.
    pub job: Option<u64>,
    /// Only this group.
    pub group: Option<String>,
}

impl Selection {
    /// The store query for one page after `after`.
    #[must_use]
    pub fn query(&self, after: Option<i64>, limit: usize) -> FindingQuery<'_> {
        FindingQuery {
            severities: &self.severities,
            min_severity: self.min_severity,
            checks: &self.checks,
            states: &self.states,
            host: self.host.as_deref(),
            job: self.job,
            group: self.group.as_deref(),
            after,
            limit,
        }
    }

    /// The filter as the documents print it: only what is set.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut map = serde_json::Map::new();
        if !self.severities.is_empty() {
            map.insert("severity".into(), json!(self.severities));
        }
        if let Some(min) = self.min_severity {
            map.insert("min_severity".into(), json!(min));
        }
        if !self.checks.is_empty() {
            map.insert("check".into(), json!(self.checks));
        }
        if !self.states.is_empty() {
            map.insert("state".into(), json!(self.states));
        }
        if let Some(host) = &self.host {
            map.insert("host".into(), json!(host));
        }
        if let Some(job) = self.job {
            map.insert("job".into(), json!(job));
        }
        if let Some(group) = &self.group {
            map.insert("group".into(), json!(group));
        }
        Value::Object(map)
    }
}

/// The approval header: what approved the engagement this report is about.
///
/// Built by the command from the gate in force and `[report] operator`. The
/// text of the pass is escaped for display by the command already.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    /// `unbound` (no pass attached), `bound`, `stopped` or `invalid`.
    pub state: String,
    /// The pass.
    pub pass: Option<PassFacts>,
    /// `[report] operator`; `None` leaves it out.
    pub operator: Option<String>,
}

/// What the header says of the pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PassFacts {
    /// The pass `id`.
    pub id: String,
    /// The pass `name`.
    pub name: String,
    /// Who approved it.
    pub owner: String,
    /// The owner's reference.
    pub reference: String,
    /// Window start.
    pub valid_from: String,
    /// Window end.
    pub valid_until: String,
    /// `valid`, `not-yet-valid`, `expired` or `revoked`, when the export ran.
    pub window: String,
    /// The digest of the pass in force.
    pub digest: String,
}

impl Approval {
    /// No pass attached.
    #[must_use]
    pub fn unbound(operator: Option<String>) -> Self {
        Self {
            state: "unbound".to_owned(),
            pass: None,
            operator,
        }
    }

    /// The header as the JSON document and the SARIF run print it.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut map = serde_json::Map::new();
        map.insert("state".into(), json!(self.state));
        map.insert("pass".into(), json!(self.pass));
        if let Some(operator) = &self.operator {
            map.insert("operator".into(), json!(operator));
        }
        Value::Object(map)
    }
}

/// How an export treats what it reads.
#[derive(Debug, Clone)]
pub struct Options {
    /// The ordinary redaction to apply, or `None` for `--no-redact`.
    /// Clearance-bound evidence identity remains masked.
    pub redactor: Option<Redactor>,
    /// Embed the bodies of evidence flows (redacted when the export is).
    pub bodies: bool,
}

impl Options {
    /// The default: redacted, no bodies.
    #[must_use]
    pub fn standard() -> Self {
        Self {
            redactor: Some(Redactor::standard()),
            bodies: false,
        }
    }
}

/// What an export wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// The format.
    pub format: Format,
    /// Findings the selection matched when the export began.
    pub matched: u64,
    /// Findings written.
    pub exported: u64,
    /// Evidence flows embedded.
    pub evidence_flows: u64,
    /// Evidence rows left out over [`MAX_EVIDENCE_PER_FINDING`].
    pub evidence_omitted: u64,
    /// Bytes written.
    pub bytes: u64,
    /// What the person should know: what could not be shown.
    pub notes: Vec<String>,
}

/// Why an export could not be made.
#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    /// SQLite failed.
    #[error("project database: {0}")]
    Sql(#[from] rusqlite::Error),
    /// The flow store failed.
    #[error(transparent)]
    Query(#[from] QueryError),
    /// Writing failed.
    #[error("cannot write the export: {0}")]
    Io(#[from] io::Error),
    /// A value could not be written as JSON.
    #[error("cannot write the export as JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// The export is more than may be held in memory (no output file).
    #[error("the export is more than {limit} bytes, too much to return; write it to a file")]
    TooLarge {
        /// [`MAX_REPLY_BYTES`].
        limit: u64,
    },
}

// ---------------------------------------------------------------------------
// The structure writer.

/// A JSON writer for documents too big to build: it writes the brackets,
/// commas and line breaks, and every key and value through `serde_json`.
/// One array item or object member per line.
pub struct JsonOut<'a> {
    out: &'a mut dyn Write,
    /// One entry per open object or array: whether it is an array, and how
    /// many items or members it has.
    stack: Vec<(bool, u64)>,
    after_key: bool,
}

impl<'a> JsonOut<'a> {
    /// A writer onto `out`.
    pub fn new(out: &'a mut dyn Write) -> Self {
        Self {
            out,
            stack: Vec::new(),
            after_key: false,
        }
    }

    fn before_value(&mut self) -> io::Result<()> {
        if self.after_key {
            self.after_key = false;
            return Ok(());
        }
        if let Some((_, count)) = self.stack.last_mut() {
            if *count > 0 {
                self.out.write_all(b",")?;
            }
            *count += 1;
            self.out.write_all(b"\n")?;
        }
        Ok(())
    }

    /// Opens an object (as the document, an array item or a member's value).
    ///
    /// # Errors
    ///
    /// The write error.
    pub fn begin_object(&mut self) -> Result<(), ExportError> {
        self.before_value()?;
        self.out.write_all(b"{")?;
        self.stack.push((false, 0));
        Ok(())
    }

    /// Opens an array.
    ///
    /// # Errors
    ///
    /// The write error.
    pub fn begin_array(&mut self) -> Result<(), ExportError> {
        self.before_value()?;
        self.out.write_all(b"[")?;
        self.stack.push((true, 0));
        Ok(())
    }

    /// Writes a member's key; the next value or `begin_*` is its value.
    ///
    /// # Errors
    ///
    /// The write error.
    pub fn key(&mut self, key: &str) -> Result<(), ExportError> {
        if let Some((_, count)) = self.stack.last_mut() {
            if *count > 0 {
                self.out.write_all(b",")?;
            }
            *count += 1;
        }
        self.out.write_all(b"\n")?;
        serde_json::to_writer(&mut *self.out, key)?;
        self.out.write_all(b": ")?;
        self.after_key = true;
        Ok(())
    }

    /// Writes one value, on one line.
    ///
    /// # Errors
    ///
    /// The write or serialization error.
    pub fn value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), ExportError> {
        self.before_value()?;
        serde_json::to_writer(&mut *self.out, value)?;
        Ok(())
    }

    /// `key` and its `value`.
    ///
    /// # Errors
    ///
    /// The write or serialization error.
    pub fn member<T: Serialize + ?Sized>(
        &mut self,
        key: &str,
        value: &T,
    ) -> Result<(), ExportError> {
        self.key(key)?;
        self.value(value)
    }

    /// Closes the innermost object or array.
    ///
    /// # Errors
    ///
    /// The write error.
    pub fn end(&mut self) -> Result<(), ExportError> {
        if let Some((array, count)) = self.stack.pop() {
            if count > 0 {
                self.out.write_all(b"\n")?;
            }
            self.out.write_all(if array { b"]" } else { b"}" })?;
        }
        if self.stack.is_empty() {
            self.out.write_all(b"\n")?;
        }
        Ok(())
    }
}

/// A writer that counts what passes through it.
struct Counting<'a> {
    inner: &'a mut dyn Write,
    bytes: u64,
}

impl Write for Counting<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// An in-memory sink that refuses to grow past [`MAX_REPLY_BYTES`].
struct Capped {
    bytes: Vec<u8>,
    over: bool,
}

impl Write for Capped {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.bytes.len() as u64 + buf.len() as u64 > MAX_REPLY_BYTES {
            self.over = true;
            return Err(io::Error::other("the export is too large to hold"));
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Entry points.

/// Writes the export to `out`.
///
/// # Errors
///
/// [`ExportError`]: the store, the flows or `out` failed.
pub fn export(
    reader: &FlowReader,
    format: Format,
    selection: &Selection,
    approval: &Approval,
    options: &Options,
    out: &mut dyn Write,
) -> Result<Summary, ExportError> {
    let mut counting = Counting {
        inner: out,
        bytes: 0,
    };
    let source = Source::new(reader, selection, options)?;
    let mut tally = Tally::default();
    let matched = source.matched(None)?;
    match format {
        Format::Json => json::write(&source, approval, matched, &mut counting, &mut tally)?,
        Format::Sarif => sarif::write(&source, approval, matched, &mut counting, &mut tally)?,
        Format::Markdown => {
            markdown::write(&source, approval, matched, &mut counting, &mut tally)?;
        }
    }
    counting.flush()?;
    Ok(Summary {
        format,
        matched,
        exported: tally.exported,
        evidence_flows: tally.evidence_flows,
        evidence_omitted: tally.evidence_omitted,
        bytes: counting.bytes,
        notes: tally.notes,
    })
}

/// The export in memory, at most [`MAX_REPLY_BYTES`].
///
/// # Errors
///
/// [`ExportError::TooLarge`] past the bound; the others as [`export`].
pub fn export_to_bytes(
    reader: &FlowReader,
    format: Format,
    selection: &Selection,
    approval: &Approval,
    options: &Options,
) -> Result<(Summary, Vec<u8>), ExportError> {
    let mut sink = Capped {
        bytes: Vec::new(),
        over: false,
    };
    match export(reader, format, selection, approval, options, &mut sink) {
        Ok(summary) => Ok((summary, sink.bytes)),
        Err(_) if sink.over => Err(ExportError::TooLarge {
            limit: MAX_REPLY_BYTES,
        }),
        Err(e) => Err(e),
    }
}

/// Streams the export to `path`, mode 0600, whatever the umask, replacing a
/// regular file there the way `flows export` does (`super::write_private_file`).
///
/// All or nothing: the bytes go to a new temporary file beside `path`
/// (`.<name>.tmp-<32 hex>`, mode 0600), which is synced and renamed over
/// `path` once the whole export is written. A failure on the way (a full
/// disk, a store error) removes the temporary file and leaves `path` as it
/// was. A symlink, or anything but a regular file, at `path` is refused.
///
/// # Errors
///
/// [`ExportError`]; an `Io` error when the file cannot be made or written.
pub fn export_to_file(
    reader: &FlowReader,
    format: Format,
    selection: &Selection,
    approval: &Approval,
    options: &Options,
    path: &Path,
) -> Result<Summary, ExportError> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    use io::{Error, ErrorKind};

    match path.symlink_metadata() {
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!("{} exists and is not a regular file", path.display()),
            )
            .into());
        }
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let name = path
        .file_name()
        .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "the path names no file"))?;
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).map_err(|e| Error::other(e.to_string()))?;
    let mut temp_name = std::ffi::OsString::from(".");
    temp_name.push(name);
    temp_name.push(".tmp-");
    for b in random {
        temp_name.push(format!("{b:02x}"));
    }
    let temp = dir.join(temp_name);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(&temp)?;
    let result = (|| {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        let mut buffered = io::BufWriter::new(&file);
        let summary = export(reader, format, selection, approval, options, &mut buffered)?;
        buffered.flush()?;
        drop(buffered);
        file.sync_all()?;
        std::fs::rename(&temp, path)?;
        Ok(summary)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

// ---------------------------------------------------------------------------
// Reading findings.

/// What an export counted on the way.
#[derive(Debug, Default)]
pub struct Tally {
    exported: u64,
    evidence_flows: u64,
    evidence_omitted: u64,
    notes: Vec<String>,
}

/// One evidence row as the formats show it.
#[derive(Debug, Clone)]
pub struct EvidenceView {
    /// The JSON object (flow, role, job, at, note, request, response).
    pub json: Value,
    /// The flow.
    pub flow: Option<u64>,
    /// `evidence`, `baseline`, `control` or `reference`.
    pub role: &'static str,
    /// The request method, when the flow was embedded.
    pub method: Option<String>,
    /// The request URL (redacted), when the flow was embedded.
    pub url: Option<String>,
    /// The response status, when there was one.
    pub status: Option<u16>,
}

/// One finding with its evidence, redacted as the export is.
#[derive(Debug, Clone)]
pub struct Exported {
    /// The row, its free text redacted.
    pub row: FindingRow,
    /// At most [`MAX_EVIDENCE_PER_FINDING`] rows, oldest first.
    pub evidence: Vec<EvidenceView>,
    /// Evidence rows the finding has.
    pub evidence_total: u64,
}

/// The store read: pages of findings, redaction, evidence flows.
pub struct Source<'a> {
    reader: &'a FlowReader,
    selection: &'a Selection,
    options: &'a Options,
    /// The highest finding id when the export began: a finding recorded
    /// meanwhile is for the next export.
    upper: i64,
}

impl<'a> Source<'a> {
    fn new(
        reader: &'a FlowReader,
        selection: &'a Selection,
        options: &'a Options,
    ) -> Result<Self, ExportError> {
        let upper = reader.connection().query_row(
            "SELECT coalesce(max(id), 0) FROM findings",
            [],
            |r| r.get(0),
        )?;
        Ok(Self {
            reader,
            selection,
            options,
            upper,
        })
    }

    /// The selection.
    #[must_use]
    pub const fn selection(&self) -> &Selection {
        self.selection
    }

    /// The options.
    #[must_use]
    pub const fn options(&self) -> &Options {
        self.options
    }

    /// Findings the selection matches, only `severities` when given.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn matched(&self, severities: Option<&[Severity]>) -> Result<u64, ExportError> {
        let mut query = self.selection.query(None, 0);
        if let Some(severities) = severities {
            query.severities = severities;
            query.min_severity = None;
        }
        Ok(findings::count(self.reader.connection(), &query)?)
    }

    /// bn-3m6r: the scans that contributed the exported findings (a
    /// finding's first or last job) and ended incomplete because a target
    /// stopped answering connects; with `--job`, that job too. A report of
    /// findings from such a scan must say the scan did not test everything.
    /// At most [`INCOMPLETE_SCANS_LISTED`] are listed, newest first; the
    /// rest are counted in `omitted`, so the indicator never depends on how
    /// many scans there are.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn incomplete_scans(&self) -> Result<Incomplete, ExportError> {
        let conn = self.reader.connection();
        let mut jobs = std::collections::BTreeSet::new();
        jobs.extend(self.selection.job);
        self.rows(None, &mut |row| {
            jobs.extend(row.first_job);
            jobs.extend(row.last_job);
            Ok(())
        })?;
        let host = self.selection.host.as_deref().map(canonical_host);
        let mut out = Incomplete::default();
        for id in jobs.into_iter().rev() {
            let Some(row) = crate::jobs::get(conn, id).map_err(jobs_error)? else {
                continue;
            };
            let Some(result) = row.result.as_ref() else {
                continue;
            };
            if row.kind != "scan"
                || result.get("incomplete").and_then(Value::as_str) != Some(UNREACHABLE_REASON)
            {
                continue;
            }
            let hosts = unreachable_for(result, host.as_deref());
            if !hosts.affected() {
                continue;
            }
            if out.listed.len() < INCOMPLETE_SCANS_LISTED {
                out.listed.push(json!({
                    "job": row.id,
                    "incomplete": UNREACHABLE_REASON,
                    "unreachable": hosts.rows,
                    "unreachable_omitted": hosts.omitted,
                    "unreachable_overflow": hosts.overflow,
                }));
            } else {
                out.omitted += 1;
            }
        }
        Ok(out)
    }

    /// Calls `each` for every matching finding row, by id, page by page.
    /// `severities` narrows the selection to those severities when given.
    /// Rows carry the store's text, not yet redacted.
    ///
    /// # Errors
    ///
    /// SQLite errors, or `each`'s.
    pub fn rows(
        &self,
        severities: Option<&[Severity]>,
        each: &mut dyn FnMut(FindingRow) -> Result<(), ExportError>,
    ) -> Result<(), ExportError> {
        let mut after = None;
        loop {
            let mut query = self.selection.query(after, PAGE);
            if let Some(severities) = severities {
                query.severities = severities;
                query.min_severity = None;
            }
            let page = findings::list(self.reader.connection(), &query)?;
            let full = page.len() == PAGE;
            let Some(last) = page.last().map(|r| r.id) else {
                return Ok(());
            };
            for row in page {
                if row.id <= self.upper {
                    each(row)?;
                }
            }
            if !full || last >= self.upper {
                return Ok(());
            }
            after = Some(last);
        }
    }

    /// Calls `each` for every matching finding with its evidence.
    ///
    /// # Errors
    ///
    /// As [`Source::rows`].
    pub fn findings(
        &self,
        severities: Option<&[Severity]>,
        tally: &mut Tally,
        each: &mut dyn FnMut(Exported) -> Result<(), ExportError>,
    ) -> Result<(), ExportError> {
        self.rows(severities, &mut |row| {
            let exported = self.exported(row, tally)?;
            tally.exported += 1;
            each(exported)
        })
    }

    fn exported(&self, row: FindingRow, tally: &mut Tally) -> Result<Exported, ExportError> {
        let conn = self.reader.connection();
        let evidence_total: i64 = conn.query_row(
            "SELECT count(*) FROM finding_evidence WHERE finding = ?1",
            [row.id],
            |r| r.get(0),
        )?;
        let evidence_total = u64::try_from(evidence_total).unwrap_or(0);
        let rows = findings::evidence(conn, row.id, MAX_EVIDENCE_PER_FINDING)?;
        tally.evidence_omitted += evidence_total.saturating_sub(rows.len() as u64);
        let evidence = rows
            .iter()
            .map(|e| self.evidence_view(e, tally))
            .collect::<Vec<_>>();
        Ok(Exported {
            row: self.scrub_row(row),
            evidence,
            evidence_total,
        })
    }

    // ---- redaction of the finding's own text ---------------------------

    fn text(&self, text: &str) -> String {
        self.options
            .redactor
            .as_ref()
            .map_or_else(|| text.to_owned(), |r| r.text(text))
    }

    /// A JSON value through the redactor as a JSON body: sensitive keys at
    /// any depth, secret formats in any string.
    fn json(&self, value: Value) -> Value {
        let Some(redactor) = &self.options.redactor else {
            return value;
        };
        let Ok(bytes) = serde_json::to_vec(&value) else {
            return json!({ "redacted": "[REDACTED]" });
        };
        let mut headers = Headers::default();
        headers.push("content-type", "application/json");
        serde_json::from_slice(&redactor.body_bytes(&headers, &bytes))
            .unwrap_or_else(|_| json!({ "redacted": "[REDACTED]" }))
    }

    fn scrub_row(&self, mut row: FindingRow) -> FindingRow {
        row.title = self.text(&row.title);
        row.description = self.text(&row.description);
        row.remediation = self.text(&row.remediation);
        row.dismissed_reason = row.dismissed_reason.map(|t| self.text(&t));
        row.note = row.note.map(|t| self.text(&t));
        row.detail = self.json(row.detail);
        row.repro_note = row.repro_note.map(|n| self.json(n));
        row.group_key = row.group_key.map(|t| self.text(&t));
        row.session = row.session.map(|t| self.text(&t));
        row.endpoint.template = self.text(&row.endpoint.template);
        if let Some(point) = &mut row.point {
            point.point = self.json(std::mem::take(&mut point.point));
        }
        row
    }

    // ---- evidence flows ------------------------------------------------

    fn evidence_view(&self, row: &EvidenceRow, tally: &mut Tally) -> EvidenceView {
        let mut object = serde_json::Map::new();
        object.insert("flow".into(), json!(row.flow.map(|f| f.0)));
        object.insert("role".into(), json!(row.role));
        object.insert("job".into(), json!(row.job));
        object.insert("at".into(), json!(rfc3339(row.at)));
        object.insert("note".into(), self.json(row.note.clone()));
        let mut view = EvidenceView {
            json: Value::Null,
            flow: row.flow.map(|f| f.0),
            role: row.role.as_str(),
            method: None,
            url: None,
            status: None,
        };
        if let Some(id) = row.flow {
            match self.reader.get(id) {
                Ok(Some(flow)) => {
                    self.embed(&flow, &mut object, &mut view, tally);
                }
                Ok(None) => {
                    object.insert(
                        "unavailable".into(),
                        json!("the flow is not in the store (deleted since)"),
                    );
                }
                Err(_) => {
                    object.insert(
                        "unavailable".into(),
                        json!("the flow could not be read from the store"),
                    );
                    tally.notes.push(format!(
                        "flow {} could not be read from the store and is not embedded",
                        id.0
                    ));
                }
            }
        }
        view.json = Value::Object(object);
        view
    }

    fn embed(
        &self,
        flow: &teapot_core::flow::Flow,
        object: &mut serde_json::Map<String, Value>,
        view: &mut EvidenceView,
        tally: &mut Tally,
    ) {
        let bodies = if self.options.bodies {
            super::load_bodies(self.reader, flow).unwrap_or_else(|_| {
                tally.notes.push(format!(
                    "a body of flow {} could not be read from the store and is not embedded",
                    flow.id.0
                ));
                Bodies::default()
            })
        } else {
            Bodies::default()
        };
        let (mut request, mut response) = msg::exchange(flow, &bodies, msg::View::Upstream);
        let clearance = flow.provenance.clearance_on_sent();
        let redactor = self
            .options
            .redactor
            .clone()
            .or_else(|| clearance.then(Redactor::standard));
        if let Some(redactor) = &redactor {
            if clearance {
                redactor
                    .clone()
                    .with_clearance_identity()
                    .message(&mut request);
            } else {
                redactor.message(&mut request);
            }
            if let Some(response) = &mut response {
                redactor.message(response);
            }
        }
        if clearance && self.options.redactor.is_none() {
            tally.notes.push(format!(
                "flow {} keeps clearance-bound identity redacted even with ordinary redaction disabled",
                flow.id.0
            ));
        }
        let (method, address) = self.address(flow, &request);
        view.method.clone_from(&method);
        view.url.clone_from(&address);
        let mut req = serde_json::Map::new();
        req.insert("method".into(), json!(method));
        req.insert("url".into(), json!(address));
        self.message_json(&request, &mut req);
        object.insert("request".into(), Value::Object(req));
        if let Some(response) = &response {
            let mut res = serde_json::Map::new();
            if let Line::Response { status, reason, .. } = &response.line {
                view.status = Some(*status);
                res.insert("status".into(), json!(status));
                res.insert("reason".into(), json!(lossy(reason)));
            }
            self.message_json(response, &mut res);
            object.insert("response".into(), Value::Object(res));
        } else {
            object.insert("response".into(), Value::Null);
        }
        tally.evidence_flows += 1;
    }

    /// The method and the URL of the request, redacted as the request is.
    fn address(
        &self,
        flow: &teapot_core::flow::Flow,
        request: &Msg,
    ) -> (Option<String>, Option<String>) {
        let Line::Request { method, target, .. } = &request.line else {
            return (None, None);
        };
        let full = match locate(request, flow.destination.as_ref()) {
            Ok(w) => match w.request_target {
                None => w.url,
                Some(t) if url::is_absolute(&t) => t,
                Some(t) => [&w.url[..], &t[..]].concat(),
            },
            Err(_) => target.clone(),
        };
        let full = self
            .options
            .redactor
            .as_ref()
            .map_or_else(|| full.clone(), |r| r.url(&full));
        (Some(lossy(method)), Some(lossy(&full)))
    }

    fn message_json(&self, msg: &Msg, out: &mut serde_json::Map<String, Value>) {
        let headers: Vec<Value> = msg
            .headers
            .iter()
            .map(|h| json!({ "name": lossy(h.name()), "value": lossy(h.value()) }))
            .collect();
        out.insert("headers".into(), Value::Array(headers));
        let size = msg.body.as_ref().map(|b| b.captured_len);
        out.insert("body_bytes".into(), json!(size));
        if !self.options.bodies {
            return;
        }
        if let Some(body) = &msg.body {
            out.insert("body".into(), body_json(msg, body));
        }
        if !msg.notes.is_empty() {
            out.insert("notes".into(), json!(msg.notes));
        }
    }
}

fn body_json(msg: &Msg, body: &msg::BodyData) -> Value {
    let plain = body.plain(&msg.headers);
    let bytes: std::borrow::Cow<'_, [u8]> = match plain {
        Ok(Some(b)) => b,
        Ok(None) => {
            return json!({ "included": false, "reason": "the body was not loaded" });
        }
        Err(why) => {
            return json!({ "included": false, "reason": why });
        }
    };
    let truncated = bytes.len() > MAX_BODY_BYTES || body.cut;
    let kept = &bytes[..bytes.len().min(MAX_BODY_BYTES)];
    match std::str::from_utf8(kept) {
        Ok(text) => json!({
            "included": true, "encoding": "utf-8", "truncated": truncated,
            "bytes": kept.len(), "text": text,
        }),
        // A cut in the middle of a character is still text.
        Err(e) if truncated && e.error_len().is_none() => {
            let valid = &kept[..e.valid_up_to()];
            json!({
                "included": true, "encoding": "utf-8", "truncated": true,
                "bytes": valid.len(), "text": String::from_utf8_lossy(valid),
            })
        }
        Err(_) => json!({
            "included": true, "encoding": "base64", "truncated": truncated,
            "bytes": kept.len(), "data": STANDARD.encode(kept),
        }),
    }
}

/// Bytes as text, a byte that is not UTF-8 shown as U+FFFD.
fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// `at` as RFC 3339 text.
#[must_use]
pub fn rfc3339(at: OffsetDateTime) -> String {
    at.format(&Rfc3339).unwrap_or_default()
}

#[cfg(test)]
mod tests;
