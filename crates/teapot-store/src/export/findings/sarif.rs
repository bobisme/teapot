//! Findings export as SARIF 2.1.0.
//!
//! One run of the tool `teapot`:
//!
//! - `tool.driver.rules`: one rule per check id of the selected findings,
//!   by id. `id` and `name` are the check id; `shortDescription` is the
//!   title and `help` the remediation of the first finding (lowest id) of
//!   that check; `defaultConfiguration.level` follows that finding's
//!   severity.
//! - `results`: one per finding, by finding id. `ruleId` and `ruleIndex`
//!   name the rule; `level` is `error` for `critical` and `high`, `warning`
//!   for `medium`, `note` for `low` and `info`; `message.text` is the
//!   title, a blank line and the description; `locations` has the endpoint
//!   as `artifactLocation.uri` (the path template, its characters outside a
//!   URI percent-encoded) and as a logical location (`METHOD template`);
//!   `partialFingerprints` holds the finding's fingerprint as
//!   `teapot.fingerprint/v<version>` (`teapot_core::findings::fingerprint`);
//!   a dismissed finding carries a `suppressions` entry (`kind` `external`,
//!   `status` `accepted`, the reason as `justification`); `properties`
//!   carries the finding in the JSON document's terms (`id`, `check`,
//!   `severity`, `confidence`, `state`, `remediation`, `point`, the times,
//!   `evidence`).
//! - `invocations`: one, `executionSuccessful` true (false when a contributing scan lost its target).
//! - `properties.teapot` of the run: the document name and version of
//!   [`super::json`], the approval header, `redacted`, `bodies`, `filter`
//!   and `matched`.
//!
//! Written through `serde_json`; never string pasting. The test in
//! `crates/teapot/tests/cli/findings_export.rs` checks the output against
//! the 2.1.0 schema, vendored for the test only.
//!
//! Owner: bn-2zjr (M5, notes/m5-layout.md).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write;

use serde_json::{Value, json};
use teapot_core::findings::Severity;

use super::{
    Approval, EXPORT_VERSION, ExportError, Exported, JsonOut, SCHEMA_NAME, Source, Tally, rfc3339,
};

/// The schema the document claims.
pub const SCHEMA_URI: &str =
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";

/// The most distinct checks one export lists as rules.
pub const MAX_RULES: usize = 10_000;

/// The SARIF level of a severity.
#[must_use]
pub const fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

/// `text` as a URI reference: letters, digits and `-._~:/@!$&'()*+,;=` stay,
/// every other byte is `%XX`.
fn uri_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~:/@!$&'()*+,;=".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// [`uri_encode`] for the unit tests.
#[cfg(test)]
pub(crate) fn uri_encode_for_tests(text: &str) -> String {
    uri_encode(text)
}

/// The endpoint as a URI: origin and the path template.
fn endpoint_uri(e: &teapot_core::findings::Endpoint) -> String {
    let default = (e.scheme == "https" && e.port == 443) || (e.scheme == "http" && e.port == 80);
    // No stored byte reaches the URI raw: the host is encoded like the rest,
    // an IPv6 literal then put in brackets.
    let bare = e.host.trim_start_matches('[').trim_end_matches(']');
    let host = if bare.contains(':') {
        format!("[{}]", uri_encode(bare))
    } else {
        uri_encode(bare)
    };
    let authority = if default {
        host
    } else {
        format!("{host}:{}", e.port)
    };
    let origin = format!("{}://{authority}", uri_encode(&e.scheme));
    let template = if e.template.starts_with('/') {
        e.template.clone()
    } else {
        format!("/{}", e.template)
    };
    format!("{origin}{}", uri_encode(&template))
}

fn result(f: &Exported, rule_index: Option<usize>) -> Value {
    let row = &f.row;
    let mut message = row.title.clone();
    if !row.description.is_empty() {
        message.push_str("\n\n");
        message.push_str(&row.description);
    }
    let mut result = serde_json::Map::new();
    result.insert("ruleId".into(), json!(row.check_id));
    if let Some(index) = rule_index {
        result.insert("ruleIndex".into(), json!(index));
    }
    result.insert("level".into(), json!(level(row.severity)));
    result.insert("message".into(), json!({ "text": message }));
    result.insert(
        "locations".into(),
        json!([{
            "physicalLocation": {
                "artifactLocation": { "uri": endpoint_uri(&row.endpoint) },
            },
            "logicalLocations": [{
                "name": format!("{} {}", row.endpoint.method, row.endpoint.template),
                "kind": "endpoint",
            }],
        }]),
    );
    result.insert(
        "partialFingerprints".into(),
        json!({ format!("teapot.fingerprint/v{}", row.fingerprint_version): row.fingerprint }),
    );
    if row.state == teapot_core::findings::FindingState::Dismissed {
        let mut suppression = json!({ "kind": "external", "status": "accepted" });
        if let Some(reason) = &row.dismissed_reason {
            suppression["justification"] = json!(reason);
        }
        result.insert("suppressions".into(), json!([suppression]));
    }
    result.insert(
        "properties".into(),
        json!({
            "id": row.id,
            "check": row.check_id,
            "severity": row.severity,
            "confidence": row.confidence,
            "state": row.state,
            "title": row.title,
            "remediation": row.remediation,
            "endpoint": row.endpoint,
            "point": row.point,
            "first_seen_at": rfc3339(row.first_seen_at),
            "last_seen_at": rfc3339(row.last_seen_at),
            "seen_count": row.seen_count,
            "evidence": f.evidence.iter().map(|e| &e.json).collect::<Vec<_>>(),
            "evidence_total": f.evidence_total,
            "evidence_omitted": f.evidence_total.saturating_sub(f.evidence.len() as u64),
        }),
    );
    // bn-9ys7f: a doubtful finding says why, beside its other properties.
    if let (Some(doubt), Some(Value::Object(properties))) =
        (&row.doubt, result.get_mut("properties"))
    {
        properties.insert("doubt".into(), json!(doubt));
    }
    // bn-bpe4: a blind finding's callbacks: the count and the kept ones.
    if let (Some(callbacks), Some(Value::Object(properties))) = (
        super::Callbacks::of(&row.detail),
        result.get_mut("properties"),
    ) {
        properties.insert("callbacks".into(), json!(callbacks));
    }
    Value::Object(result)
}

/// The rules of the selected findings, by check id.
fn rules(source: &Source<'_>) -> Result<BTreeMap<String, Value>, ExportError> {
    let mut rules: BTreeMap<String, Value> = BTreeMap::new();
    source.rows(None, &mut |row| {
        if rules.len() >= MAX_RULES && !rules.contains_key(&row.check_id) {
            return Ok(());
        }
        // bn-13yf round 13: `rows` gives the row redacted as the export is;
        // a rule quotes its title and remediation.
        rules.entry(row.check_id.clone()).or_insert_with(|| {
            let mut rule = serde_json::Map::new();
            rule.insert("id".into(), json!(row.check_id));
            rule.insert("name".into(), json!(row.check_id));
            rule.insert("shortDescription".into(), json!({ "text": row.title }));
            if !row.remediation.is_empty() {
                rule.insert("help".into(), json!({ "text": row.remediation }));
            }
            rule.insert(
                "defaultConfiguration".into(),
                json!({ "level": level(row.severity) }),
            );
            Value::Object(rule)
        });
        Ok(())
    })?;
    Ok(rules)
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
    let rules = rules(source)?;
    let index: BTreeMap<&str, usize> = rules
        .keys()
        .enumerate()
        .map(|(i, k)| (k.as_str(), i))
        .collect();
    let mut json = JsonOut::new(out);
    json.begin_object()?;
    json.member("$schema", SCHEMA_URI)?;
    json.member("version", "2.1.0")?;
    json.key("runs")?;
    json.begin_array()?;
    json.begin_object()?;
    json.member(
        "tool",
        &json!({ "driver": { "name": "teapot", "rules": rules.values().collect::<Vec<_>>() } }),
    )?;
    // bn-3m6r: a scan that lost its target did not test everything: the
    // run says it did not run to its end.
    let incomplete = source.incomplete_scans()?;
    json.member(
        "invocations",
        &json!([{ "executionSuccessful": !incomplete.any() }]),
    )?;
    let mut teapot = json!({
            "format": SCHEMA_NAME,
            "version": EXPORT_VERSION,
            "approval": approval.to_json(),
            "redacted": source.options().redactor.is_some(),
            "bodies": source.options().bodies,
            "filter": source.selection().to_json(),
            "matched": matched,
    });
    if incomplete.any() {
        teapot["incomplete_scans"] = json!(incomplete.listed);
        teapot["incomplete_scans_omitted"] = json!(incomplete.omitted);
    }
    json.member("properties", &json!({ "teapot": teapot }))?;
    json.key("results")?;
    json.begin_array()?;
    source.findings(None, tally, &mut |f| {
        let at = index.get(f.row.check_id.as_str()).copied();
        json.value(&result(&f, at))
    })?;
    json.end()?;
    json.end()?;
    json.end()?;
    json.end()
}
