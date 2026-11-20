//! The whole path: a flow goes through the writer into a project, comes back
//! through `FlowReader`, its bodies are loaded with `load_bodies`, and the
//! exports match the ones made from the in-memory flow.

use std::time::{Duration, Instant};

use teapot_core::flow::{Flow, FlowId, FlowState};

use super::super::{ExportItem, ExportOptions, Format, RawPart, load_bodies, render};
use super::fixtures::cases;
use crate::blob::BlobConfig;
use crate::project::ProjectDir;
use crate::query::FlowReader;
use crate::record::{BodyEnd, FlowEnd, FlowStart, MessageHead, MessageKind, Record};
use crate::writer::{Writer, WriterConfig};

fn store(writer: &Writer, flow: &Flow) -> FlowId {
    let tx = writer.sender();
    let id = tx
        .start_flow_blocking(FlowStart::from_flow(flow))
        .expect("start");
    let send = |r: Record| tx.send_blocking(r).expect("send");
    send(Record::Head(Box::new(MessageHead::from_request(
        id,
        MessageKind::Request,
        &flow.request,
    ))));
    if let Some(body) = &flow.request.body {
        let end = BodyEnd::from_body(
            id,
            MessageKind::Request,
            body,
            flow.request.timing.body_done,
            None,
        )
        .expect("body");
        send(Record::Body(Box::new(end)));
    }
    if let Some(res) = &flow.response {
        send(Record::Head(Box::new(MessageHead::from_response(
            id,
            MessageKind::Response,
            res,
        ))));
        if let Some(body) = &res.body {
            let end =
                BodyEnd::from_body(id, MessageKind::Response, body, res.timing.body_done, None)
                    .expect("body");
            send(Record::Body(Box::new(end)));
        }
    }
    send(Record::FlowEnd(FlowEnd {
        flow: id,
        state: FlowState::Complete,
        ended_at: flow.request.timing.start + time::Duration::seconds(1),
        error: None,
        tunnel: None,
    }));
    id
}

#[test]
#[expect(clippy::too_many_lines, reason = "one scenario, read top to bottom")]
fn flows_read_back_from_a_project_export_the_same_as_in_memory() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    let acquired = dir.acquire("test").expect("acquire");
    let config = WriterConfig {
        batch_window: Duration::from_millis(5),
        checkpoint_interval: Duration::from_millis(20),
        ..WriterConfig::default()
    };
    let writer =
        Writer::start(&dir, &acquired.lock, config, BlobConfig::default()).expect("writer");
    let all = cases();
    let ids: Vec<FlowId> = all
        .iter()
        .filter(|(n, _)| matches!(*n, "post_form" | "binary" | "post_json"))
        .map(|(_, f)| store(&writer, f))
        .collect();
    // A hang guard, not a performance bound.
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let s = writer.stats();
        if s.queued_records == 0 && s.oldest_uncommitted.is_none() {
            break;
        }
        assert!(Instant::now() < deadline, "writer did not commit");
        std::thread::sleep(Duration::from_millis(2));
    }
    let reader = FlowReader::open(&dir).expect("reader");
    for id in ids {
        let stored = reader.get(id).expect("get").expect("flow");
        let bodies = load_bodies(&reader, &stored).expect("bodies");
        // The same flow in memory: same exports, whichever way the bytes came.
        let (name, original) = all
            .iter()
            .find(|(_, f)| f.request.raw_head == stored.request.raw_head)
            .expect("original");
        for format in [Format::Har, Format::Curl, Format::Httpie, Format::Raw] {
            let mut options = ExportOptions::for_format(format);
            options.raw_part = RawPart::Request;
            let from_store = render(
                format,
                &[ExportItem {
                    flow: &stored,
                    bodies: &bodies,
                }],
                &options,
            )
            .expect("from store");
            let empty = super::super::Bodies::default();
            let in_memory = render(
                format,
                &[ExportItem {
                    flow: original,
                    bodies: &empty,
                }],
                &options,
            )
            .expect("in memory");
            // Ids, timestamps and connection facts differ; compare what a person runs.
            if format == Format::Har {
                let v: serde_json::Value = serde_json::from_slice(&from_store.bytes).expect("JSON");
                let w: serde_json::Value = serde_json::from_slice(&in_memory.bytes).expect("JSON");
                assert_eq!(
                    v["log"]["entries"][0]["request"]["postData"],
                    w["log"]["entries"][0]["request"]["postData"],
                    "{name}"
                );
                assert_eq!(
                    v["log"]["entries"][0]["response"]["content"],
                    w["log"]["entries"][0]["response"]["content"],
                    "{name}"
                );
            } else {
                let strip = |b: &[u8]| -> Vec<u8> {
                    String::from_utf8_lossy(b)
                        .lines()
                        .filter(|l| !l.starts_with("# teapot flow"))
                        .collect::<Vec<_>>()
                        .join("\n")
                        .into_bytes()
                };
                assert_eq!(
                    strip(&from_store.bytes),
                    strip(&in_memory.bytes),
                    "{name} {format}"
                );
            }
        }
    }
    // Raw without the bodies is refused, never a head with the body missing.
    let stored = reader.get(ids_first(&reader)).expect("get").expect("flow");
    let mut options = ExportOptions::for_format(Format::Raw);
    options.raw_part = RawPart::Request;
    let none = super::super::Bodies::default();
    assert!(
        render(
            Format::Raw,
            &[ExportItem {
                flow: &stored,
                bodies: &none
            }],
            &options
        )
        .is_err()
    );
    writer.shutdown().expect("shutdown");
}

fn ids_first(reader: &FlowReader) -> FlowId {
    // The first stored flow with a request body.
    (1..=3)
        .map(FlowId)
        .find(|id| {
            reader
                .get(*id)
                .ok()
                .flatten()
                .is_some_and(|f| f.request.body.is_some())
        })
        .expect("a flow with a body")
}
