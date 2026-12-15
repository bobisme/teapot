//! The writer masks the engine's literal secrets in every item it applies,
//! before anything of it is stored (`teapot_core::redact::literal`, bn-1wcr).
//!
//! Every text and byte field a record carries is masked in place, at the
//! same length: the request target and the whole raw head, header names and
//! values, trailers, whole bodies, WebSocket payloads, the
//! destination host, an end's error, annotations and audit rows. The
//! connection facts are masked as the JSON they are stored as
//! ([`super::apply`]). A body already in the store ([`BodyContent::Stored`])
//! was masked when it was written. Body chunks are masked where they are
//! applied, as one stream per body, so a value split across chunks is
//! masked too (`teapot_core::redact::literal::Stream`).

use teapot_core::flow::{Destination, Headers};
use teapot_core::redact::literal::{active, mask, mask_string};

use crate::queue::Item;
use crate::record::{AnnotationChange, BodyContent, Record, StartLine};

/// Masks `item` in place.
pub(super) fn item(item: &mut Item) {
    if !active() {
        return;
    }
    match item {
        Item::Start(_, start) => destination(start.destination.as_mut()),
        Item::Record(record) => self::record(record),
    }
}

fn record(record: &mut Record) {
    match record {
        Record::FlowUpdate(r) => destination(r.destination.as_mut()),
        Record::Head(r) => {
            match &mut r.line {
                StartLine::Request(line) => {
                    mask(&mut line.method.0);
                    mask(&mut line.target.0);
                }
                StartLine::Status(line) => {
                    mask(&mut line.reason.0);
                }
                StartLine::Unparsed => {}
            }
            headers(&mut r.headers);
            mask(&mut r.raw_head);
        }
        Record::Body(r) => {
            content(&mut r.content);
            if let Some(trailers) = &mut r.trailers {
                headers(trailers);
            }
        }
        Record::FlowEnd(r) => {
            if let Some(error) = &mut r.error {
                mask_string(error);
            }
        }
        Record::WebSocket(r) => {
            content(&mut r.payload);
            if let Some(received) = &mut r.received_payload {
                content(&mut received.content);
            }
        }
        Record::Annotate(r) => match &mut r.change {
            AnnotationChange::AddTag(text) | AnnotationChange::RemoveTag(text) => {
                mask_string(text);
            }
            AnnotationChange::Note(text) | AnnotationChange::Session(text) => {
                if let Some(text) = text {
                    mask_string(text);
                }
            }
            AnnotationChange::Job(_) => {}
        },
        // A chunk is masked as one stream with the body's other chunks,
        // where it is applied (`super::apply`, `literal::Stream`).
        Record::BodyChunk(_) | Record::MessageDone(_) => {}
        Record::Audit(r) => {
            for text in [
                &mut r.command,
                &mut r.client,
                &mut r.args,
                &mut r.confirmation,
            ] {
                mask_string(text);
            }
            for text in [&mut r.client_id, &mut r.reason].into_iter().flatten() {
                mask_string(text);
            }
            if let Some((id, digest)) = &mut r.pass {
                mask_string(id);
                mask_string(digest);
            }
        }
    }
}

fn destination(destination: Option<&mut Destination>) {
    if let Some(d) = destination {
        mask_string(&mut d.host);
    }
}

fn content(content: &mut BodyContent) {
    if let BodyContent::Bytes(bytes) = content {
        mask(bytes);
    }
}

/// Masks each header's name and value.
fn headers(headers: &mut Headers) {
    for i in 0..headers.len() {
        let Some(header) = headers.get_mut(i) else {
            continue;
        };
        let (mut name, mut value) = (header.name().to_vec(), header.value().to_vec());
        if mask(&mut name) | mask(&mut value) {
            *header = teapot_core::flow::Header::new(name, value);
        }
    }
}
