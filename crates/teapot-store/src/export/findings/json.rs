//! Findings export as JSON: the document `teapot.findings-export`, version 1.
//!
//! ```text
//! {
//! "format": "teapot.findings-export",
//! "version": 1,
//! "approval": {"state": "unbound"|"bound"|..., "pass": null | {id, name, owner,
//!              reference, valid_from, valid_until, window, digest}, "operator"?: "..."},
//! "redacted": true, "bodies": false,
//! "filter": {severity?, min_severity?, check?, state?, host?, job?, group?},
//! "matched": 2,
//! "incomplete_scans": [ {job, incomplete: "target-unreachable", unreachable: [ {host, port, failures,
//!                        last_error, untested_endpoints, untested_checks} ]} ],   (only when any)
//! "findings": [ {finding}, ... ]      (by finding id, one per line)
//! }
//! ```
//!
//! A finding: `id`, `fingerprint`, `fingerprint_version`, `check`, `group`,
//! `severity`, `confidence`, `state`, `dismissed_reason`, `dismissed_at`,
//! `title`, `description`, `remediation`, `detail`, `source`, `endpoint`
//! (`shape_key`, `scheme`, `host`, `port`, `method`, `template`), `point`,
//! `session`, `first_job`, `last_job`, `first_seen_at`, `last_seen_at`,
//! `seen_count`, `repro` (`flow`, `state`, `note`), `verify` (`state`,
//! `at`), `note`, `evidence` and the counts `evidence_total` and
//! `evidence_omitted`. Times are RFC 3339. An evidence entry: `flow`, `role`,
//! `job`, `at`, `note`, and for an embedded flow `request` (`method`, `url`,
//! `headers`, `body_bytes`, and with `--bodies` `body`) and `response`
//! (`status`, `reason`, the same) or `unavailable` saying why not. A body
//! that is not in the store though there was one, or may be, has
//! `body_capture`: `partial` (the message had not ended), `interrupted` (the
//! flow broke off) or `missing` (the head announces it); a flow that had not
//! ended has its `state`.
//!
//! The version is raised by a change a reader of version 1 would trip on;
//! a member added to an object is not one.
//!
//! Owner: bn-2zjr (M5, notes/m5-layout.md).

use std::io::Write;

use serde_json::{Value, json};

use super::{
    Approval, EXPORT_VERSION, ExportError, Exported, JsonOut, SCHEMA_NAME, Source, Tally, rfc3339,
};

/// One finding as the document shows it.
#[must_use]
pub fn finding(f: &Exported) -> Value {
    let row = &f.row;
    json!({
        "id": row.id,
        "fingerprint": row.fingerprint,
        "fingerprint_version": row.fingerprint_version,
        "check": row.check_id,
        "group": row.group_key,
        "severity": row.severity,
        "confidence": row.confidence,
        "state": row.state,
        "dismissed_reason": row.dismissed_reason,
        "dismissed_at": row.dismissed_at.map(rfc3339),
        "title": row.title,
        "description": row.description,
        "remediation": row.remediation,
        "detail": row.detail,
        "source": row.source,
        "endpoint": row.endpoint,
        "point": row.point,
        "session": row.session,
        "first_job": row.first_job,
        "last_job": row.last_job,
        "first_seen_at": rfc3339(row.first_seen_at),
        "last_seen_at": rfc3339(row.last_seen_at),
        "seen_count": row.seen_count,
        "repro": {
            "flow": row.repro_flow.map(|f| f.0),
            "state": row.repro_state,
            "note": row.repro_note,
        },
        "verify": {
            "state": row.verify_state,
            "at": row.verified_at.map(rfc3339),
        },
        "note": row.note,
        "doubt": row.doubt,
        "evidence": f.evidence.iter().map(|e| &e.json).collect::<Vec<_>>(),
        "evidence_total": f.evidence_total,
        "evidence_omitted": f.evidence_total.saturating_sub(f.evidence.len() as u64),
    })
}

/// Writes the document.
///
/// # Errors
///
/// [`ExportError`].
pub fn write(
    source: &Source<'_>,
    approval: &Approval,
    matched: u64,
    out: &mut dyn Write,
    tally: &mut Tally,
) -> Result<(), ExportError> {
    let mut json = JsonOut::new(out);
    json.begin_object()?;
    json.member("format", SCHEMA_NAME)?;
    json.member("version", &EXPORT_VERSION)?;
    json.member("approval", &approval.to_json())?;
    json.member("redacted", &source.options().redactor.is_some())?;
    json.member("bodies", &source.options().bodies)?;
    json.member("filter", &source.selection().to_json())?;
    json.member("matched", &matched)?;
    // bn-3m6r: a scan that lost its target did not test everything.
    let incomplete = source.incomplete_scans()?;
    if incomplete.any() {
        json.member("incomplete_scans", &incomplete.listed)?;
        json.member("incomplete_scans_omitted", &incomplete.omitted)?;
    }
    json.key("findings")?;
    json.begin_array()?;
    source.findings(None, tally, &mut |f| json.value(&finding(&f)))?;
    json.end()?;
    json.end()
}
