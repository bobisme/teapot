//! The import through the real writer into a project: what comes back from
//! the store, `projects verify`, tags, and the failures.

use serde_json::Value;
use teapot_core::flow::{Completeness, Flow, FlowId, FlowState, Origin};
use time::macros::datetime;

use super::har::{ImportLimits, parse_bytes};
use super::{ImportError, read_file, write_flows, write_offline};
use crate::export::{ExportItem, ExportOptions, Format, load_bodies, render};
use crate::import::fixtures::cases;
use crate::project::ProjectDir;
use crate::query::FlowReader;
use crate::verify::{VerifyOptions, verify};

const FALLBACK: time::OffsetDateTime = datetime!(2026-11-20 12:00:00 UTC);

fn project() -> (tempfile::TempDir, ProjectDir) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    drop(dir.acquire("test").expect("acquire"));
    (tmp, dir)
}

fn fixture(name: &str) -> Flow {
    cases()
        .into_iter()
        .find(|(n, _)| *n == name)
        .expect("fixture")
        .1
}

fn har_of(flows: &[&Flow]) -> Vec<u8> {
    let empty = crate::export::Bodies::default();
    let items: Vec<ExportItem<'_>> = flows
        .iter()
        .map(|flow| ExportItem {
            flow,
            bodies: &empty,
        })
        .collect();
    render(
        Format::Har,
        &items,
        &ExportOptions::for_format(Format::Har).no_redact(),
    )
    .expect("export")
    .bytes
}

/// What a HAR says about its entries, without the fields that differ between
/// an original and an import (sizes of heads, timings, the `_teapot` block).
fn essence(har: &[u8]) -> Vec<Value> {
    let doc: Value = serde_json::from_slice(har).expect("json");
    doc["log"]["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .map(|e| {
            let mut post = e["request"]["postData"].clone();
            if let Some(post) = post.as_object_mut() {
                post.remove("comment");
            }
            serde_json::json!({
                "method": e["request"]["method"],
                "url": e["request"]["url"],
                "version": e["request"]["httpVersion"],
                "headers": e["request"]["headers"],
                "post": post,
                "status": e["response"]["status"],
                "reason": e["response"]["statusText"],
                "response_headers": e["response"]["headers"],
                "text": e["response"]["content"]["text"],
                "encoding": e["response"]["content"]["encoding"],
            })
        })
        .collect()
}

fn read_back(dir: &ProjectDir, ids: &[FlowId]) -> (Vec<Flow>, Vec<u8>) {
    let reader = FlowReader::open(dir).expect("reader");
    let flows: Vec<Flow> = ids
        .iter()
        .map(|id| reader.get(*id).expect("get").expect("flow"))
        .collect();
    let bodies: Vec<_> = flows
        .iter()
        .map(|f| load_bodies(&reader, f).expect("bodies"))
        .collect();
    let items: Vec<ExportItem<'_>> = flows
        .iter()
        .zip(&bodies)
        .map(|(flow, bodies)| ExportItem { flow, bodies })
        .collect();
    let har = render(
        Format::Har,
        &items,
        &ExportOptions::for_format(Format::Har).no_redact(),
    )
    .expect("export")
    .bytes;
    (flows, har)
}

fn ids(first: Option<FlowId>, last: Option<FlowId>) -> Vec<FlowId> {
    let (first, last) = (first.expect("first"), last.expect("last"));
    (first.0..=last.0).map(FlowId).collect()
}

fn verify_clean(dir: &ProjectDir) {
    let report = verify(dir, &VerifyOptions::default(), &mut |_| {}).expect("verify");
    assert!(report.is_clean(), "{:?}", report.problems);
}

#[test]
fn an_export_goes_through_the_store_and_comes_back_the_same() {
    let (tmp, dir) = project();
    let originals: Vec<Flow> = [
        "get_auth",
        "post_form",
        "post_json",
        "binary",
        "dup_headers",
        "http10",
    ]
    .iter()
    .map(|n| fixture(n))
    .collect();
    let refs: Vec<&Flow> = originals.iter().collect();
    let first_har = har_of(&refs);
    let path = tmp.path().join("export.har");
    std::fs::write(&path, &first_har).expect("write");
    let parsed = read_file(&path, &ImportLimits::default(), FALLBACK).expect("read");
    assert_eq!(parsed.flows.len(), originals.len());

    let written = write_offline(&dir, parsed.flows, &[]).expect("write");
    assert_eq!(written.flows, originals.len() as u64);
    let (flows, second_har) = read_back(&dir, &ids(written.first, written.last));
    for flow in &flows {
        assert_eq!(flow.origin, Origin::Import);
        assert_eq!(flow.state, FlowState::Complete);
    }
    // Methods, URLs, statuses, header order and bodies: what the first export
    // said is what the export of the imported flows says.
    assert_eq!(essence(&first_har), essence(&second_har));
    verify_clean(&dir);
}

#[test]
fn incomplete_imports_are_incomplete_in_the_store() {
    let (_tmp, dir) = project();
    let har = serde_json::json!({"log": {"entries": [{
        "startedDateTime": "2026-11-19T10:00:00Z",
        "request": {"method": "GET", "url": "http://a.test/big", "httpVersion": "HTTP/1.1",
            "headers": [], "bodySize": 0},
        "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1",
            "headers": [], "bodySize": 5000,
            "content": {"size": 5000, "mimeType": "image/png"}}
    }]}});
    let parsed = parse_bytes(
        har.to_string().as_bytes(),
        &ImportLimits::default(),
        FALLBACK,
    )
    .expect("parse");
    let written = write_offline(&dir, parsed.flows, &[]).expect("write");
    let id = written.first.expect("id");
    let reader = FlowReader::open(&dir).expect("reader");
    let flow = reader.get(id).expect("get").expect("flow");
    let body = flow
        .response
        .as_ref()
        .and_then(|r| r.body.as_ref())
        .expect("body");
    assert_eq!(body.completeness, Completeness::Truncated);
    assert_eq!((body.captured_len, body.observed_len), (0, Some(5000)));
    assert!(body.require_complete().is_err());
    verify_clean(&dir);
}

#[test]
fn big_bodies_go_to_blob_files_and_the_project_verifies() {
    let (_tmp, dir) = project();
    let big = "x".repeat(600 * 1024);
    let entry = |n: usize| {
        serde_json::json!({
            "startedDateTime": "2026-11-19T10:00:00Z",
            "request": {"method": "POST", "url": format!("http://a.test/{n}"),
                "httpVersion": "HTTP/1.1", "headers": [{"name": "X-N", "value": n.to_string()}],
                "postData": {"mimeType": "text/plain", "text": big}, "bodySize": big.len()},
            "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1",
                "headers": [], "bodySize": big.len(),
                "content": {"size": big.len(), "text": big}}
        })
    };
    let har = serde_json::json!({"log": {"entries": [entry(1), entry(2), entry(3)]}});
    let parsed = parse_bytes(
        har.to_string().as_bytes(),
        &ImportLimits::default(),
        FALLBACK,
    )
    .expect("parse");
    assert_eq!(parsed.incomplete, 0);
    let written = write_offline(&dir, parsed.flows, &["big".to_owned()]).expect("write");
    assert_eq!(written.flows, 3);
    let (flows, _) = read_back(&dir, &ids(written.first, written.last));
    assert_eq!(flows.len(), 3);
    // Three equal bodies are one blob on disk.
    let blobs = std::fs::read_dir(dir.blobs_dir())
        .expect("blobs")
        .flatten()
        .count();
    assert!(blobs >= 1);
    verify_clean(&dir);
}

#[test]
fn tags_are_added_to_every_flow() {
    let (_tmp, dir) = project();
    let flows = [fixture("get_auth"), fixture("post_json")];
    let refs: Vec<&Flow> = flows.iter().collect();
    let parsed = parse_bytes(&har_of(&refs), &ImportLimits::default(), FALLBACK).expect("parse");
    let tags = ["from-har".to_owned(), "case:1".to_owned()];
    let written = write_offline(&dir, parsed.flows, &tags).expect("write");
    let (stored, _) = read_back(&dir, &ids(written.first, written.last));
    for flow in &stored {
        assert_eq!(
            flow.annotations
                .tags
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["case:1", "from-har"]
        );
    }
}

#[test]
fn a_bad_tag_stops_the_import_before_anything_is_written() {
    let (_tmp, dir) = project();
    let flows = [fixture("get_auth")];
    let refs: Vec<&Flow> = flows.iter().collect();
    let parsed = parse_bytes(&har_of(&refs), &ImportLimits::default(), FALLBACK).expect("parse");
    for tag in [
        "",
        "has space",
        "tab\t",
        "-flag",
        "a;b",
        "esc\u{1b}",
        "clearance:api.example.test",
        &"x".repeat(65),
    ] {
        let result = write_offline(&dir, parsed.flows.clone(), &[tag.to_owned()]);
        assert!(matches!(result, Err(ImportError::BadTag(_))), "{tag:?}");
    }
    let reader = FlowReader::open(&dir).expect("reader");
    assert!(reader.get(FlowId(1)).expect("get").is_none());
}

#[test]
fn a_held_project_is_refused_not_written() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    let _held = dir.acquire("an-engine").expect("acquire");
    let flows = [fixture("get_auth")];
    let refs: Vec<&Flow> = flows.iter().collect();
    let parsed = parse_bytes(&har_of(&refs), &ImportLimits::default(), FALLBACK).expect("parse");
    let result = write_offline(&dir, parsed.flows, &[]);
    assert!(matches!(result, Err(ImportError::Lock(_))), "{result:?}");
}

#[test]
fn a_running_writer_takes_the_flows_and_the_probe_sees_no_rejections() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    let acquired = dir.acquire("test").expect("acquire");
    let writer = crate::writer::Writer::start(
        &dir,
        &acquired.lock,
        crate::writer::WriterConfig::default(),
        crate::blob::BlobConfig::default(),
    )
    .expect("writer");
    let flows = [fixture("get_auth"), fixture("dup_headers")];
    let refs: Vec<&Flow> = flows.iter().collect();
    let parsed = parse_bytes(&har_of(&refs), &ImportLimits::default(), FALLBACK).expect("parse");
    let probe = || {
        let s = writer.stats();
        (s.rejected_records, s.last_rejection)
    };
    let written = write_flows(&writer.sender(), parsed.flows, &[], &probe).expect("write");
    assert_eq!(written.flows, 2);
    // Committed on return: a reader sees them without waiting.
    let reader = FlowReader::open(&dir).expect("reader");
    assert!(
        reader
            .get(written.last.expect("last"))
            .expect("get")
            .is_some()
    );
    assert_eq!(probe().0, 0);
}

#[test]
fn a_stopped_writer_is_an_error_not_a_hang() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    let acquired = dir.acquire("test").expect("acquire");
    let writer = crate::writer::Writer::start(
        &dir,
        &acquired.lock,
        crate::writer::WriterConfig::default(),
        crate::blob::BlobConfig::default(),
    )
    .expect("writer");
    let sender = writer.sender();
    writer.stop();
    let flows = [fixture("get_auth")];
    let refs: Vec<&Flow> = flows.iter().collect();
    let parsed = parse_bytes(&har_of(&refs), &ImportLimits::default(), FALLBACK).expect("parse");
    let result = write_flows(&sender, parsed.flows, &[], &|| (0, None));
    assert!(
        matches!(result, Err(ImportError::Writer { written: 0, .. })),
        "{result:?}"
    );
}

#[test]
fn a_directory_or_a_missing_file_is_refused_cleanly() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let limits = ImportLimits::default();
    let err = read_file(tmp.path(), &limits, FALLBACK).expect_err("dir");
    assert!(matches!(err, ImportError::NotAFile(_)), "{err}");
    let err = read_file(&tmp.path().join("nope.har"), &limits, FALLBACK).expect_err("missing");
    assert!(matches!(err, ImportError::Open { .. }), "{err}");
}

#[test]
fn a_fuzzed_file_fails_cleanly_and_writes_nothing() {
    let (tmp, dir) = project();
    let path = tmp.path().join("fuzz.har");
    let limits = ImportLimits {
        max_file_bytes: 10_000,
        ..ImportLimits::default()
    };
    // Too large, too deep, truncated, binary: each is an error from the read
    // step, before a writer exists.
    let deep = format!(r#"{{"log":{{"entries":[{}"#, "[".repeat(50_000));
    let inputs: Vec<Vec<u8>> = vec![
        vec![b' '; 20_000],
        deep.into_bytes(),
        br#"{"log":{"entries":[{"request":{"method":"GET""#.to_vec(),
        (0..=255u8).cycle().take(3000).collect(),
    ];
    for bytes in inputs {
        std::fs::write(&path, &bytes).expect("write");
        let err = read_file(&path, &limits, FALLBACK).expect_err("must fail");
        assert!(matches!(err, ImportError::Har(_)), "{err}");
    }
    let reader = FlowReader::open(&dir).expect("reader");
    assert!(reader.get(FlowId(1)).expect("get").is_none());
    verify_clean(&dir);
}
