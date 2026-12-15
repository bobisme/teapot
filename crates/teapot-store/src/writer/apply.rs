//! Applying one record inside the writer's open transaction: the SQL for each
//! [`Record`] and the filter columns it keeps current on `flows`.

use std::borrow::Cow;

use rusqlite::OptionalExtension as _;

use teapot_core::flow::{
    BodyHash, Completeness, ConnectionFacts, Delivery, FlowHttpVersion, FlowId, FlowState, Headers,
    Provenance,
};
use teapot_core::noise::NoiseInput;
use time::OffsetDateTime;

use super::{BlobSink, BodyKey, Fault, Run, noise};
use crate::filter_sql::host_key;
use crate::queue::Item;
use crate::record::{
    Annotation, AnnotationChange, AuditEvent, BodyChunk, BodyContent, BodyEnd, FlowEnd, FlowStart,
    FlowUpdate, MessageDone, MessageHead, MessageKind, Record, StartLine, WsRecord, to_nanos,
};

/// The SQL condition "this flow has not ended" (bn-1y28), for the statements
/// that write a flow's status, sizes, time or state: they change no row when
/// the flow is final, and [`late_if_unchanged`] turns that into a refusal.
/// The names are [`FlowState::Live`] and [`FlowState::Intercepted`] (a test
/// pins them).
macro_rules! in_flight {
    () => {
        "state IN ('live', 'intercepted')"
    };
}

/// A statement guarded by `in_flight!` changed no row. The flow exists (a
/// record that names an unknown flow fails earlier, on a foreign key or on
/// the message row it updates), so it has ended.
const fn late_if_unchanged(changed: usize, flow: FlowId, kind: &'static str) -> Result<(), Fault> {
    if changed == 0 {
        Err(Fault::Late { kind, flow })
    } else {
        Ok(())
    }
}

/// Why one record was rejected.
#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    /// No such flow.
    #[error("flow {0} does not exist")]
    UnknownFlow(FlowId),
    /// A body for a message whose head was never written.
    #[error("flow {flow} has no {kind} head for this body")]
    NoHead { flow: FlowId, kind: MessageKind },
    /// A request line on a response kind or the reverse.
    #[error("a {0} head with the other kind of start line")]
    WrongLine(MessageKind),
    /// `FlowEnd` with a state that is not final, or `FlowUpdate` with one
    /// that is.
    #[error("state {0} is not allowed here")]
    BadState(FlowState),
    /// A stored body whose `blobs` row is missing or has another size.
    #[error("blob {0} is not in the store with that length")]
    MissingBlob(BodyHash),
    /// Whole bytes for a body that also had chunks, or chunks for a
    /// WebSocket payload.
    #[error("{0}")]
    BadContent(&'static str),
    /// A number too large for SQLite.
    #[error("a value is out of range")]
    OutOfRange,
    /// JSON encoding failed.
    #[error("cannot encode connection facts: {0}")]
    Json(String),
}

impl From<RecordError> for Fault {
    fn from(err: RecordError) -> Self {
        Self::Reject(err.to_string())
    }
}

pub(super) fn int(value: u64) -> Result<i64, Fault> {
    i64::try_from(value).map_err(|_| RecordError::OutOfRange.into())
}

fn opt_int(value: Option<u64>) -> Result<Option<i64>, Fault> {
    value.map(int).transpose()
}

fn lossy(bytes: &[u8]) -> Cow<'_, str> {
    String::from_utf8_lossy(bytes)
}

/// Path without the query, and the query, from a request target, the way
/// the filter language reads them (teapot-core `filter::eval`): origin form
/// `/a?b`, absolute form `http://h/a?b`, `*`. `None` for authority form.
fn path_and_query(target: &str) -> (Option<&str>, Option<&str>) {
    let rest = if let Some((scheme, rest)) = target.split_once("://")
        && !scheme.is_empty()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
    {
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        &rest[end..]
    } else if target.starts_with('/') {
        target
    } else if target == "*" {
        return (Some("*"), None);
    } else {
        return (None, None);
    };
    let rest = rest.split('#').next().unwrap_or("");
    match rest.split_once('?') {
        Some((path, query)) => (Some(path), Some(query)),
        None => (Some(rest), None),
    }
}

/// The media type of a `Content-Type`, lower-cased, without parameters.
fn media_type(headers: &Headers) -> Option<String> {
    let value = headers.get(b"content-type")?;
    let text = lossy(value);
    let media = text.split(';').next().unwrap_or("").trim();
    (!media.is_empty()).then(|| media.to_ascii_lowercase())
}

const fn delivery(d: Delivery) -> (&'static str, Option<u64>) {
    match d {
        Delivery::Buffered => ("buffered", None),
        Delivery::Streamed { from } => ("streamed", Some(from)),
    }
}

struct StoredWsPayload {
    hash: BodyHash,
    captured: i64,
    observed: i64,
    completeness: &'static str,
    delivery: &'static str,
    stream_from: Option<i64>,
}

impl<S: BlobSink> Run<S> {
    pub(super) fn apply(&mut self, mut item: Item) -> Result<(), Fault> {
        // The engine's literal secrets never reach storage (bn-1wcr).
        super::mask::item(&mut item);
        match item {
            Item::Start(id, start) => self.start(id, *start),
            Item::Record(record) => match record {
                Record::FlowUpdate(r) => self.update(*r),
                Record::Head(r) => self.head(&r),
                Record::MessageDone(r) => self.message_done(&r),
                Record::BodyChunk(r) => self.chunk(&r),
                Record::Body(r) => self.body(*r),
                Record::FlowEnd(r) => self.end(&r),
                Record::WebSocket(r) => self.websocket(*r),
                Record::Annotate(r) => self.annotate(&r),
                Record::Audit(r) => self.audit(&r),
            },
        }
    }

    /// Stores the connection facts: the chain as one blob (DER is
    /// self-delimiting), the rest as JSON with the chain left empty.
    fn connection(
        &mut self,
        mut facts: ConnectionFacts,
    ) -> Result<(String, Option<BodyHash>), Fault> {
        let chain = facts
            .server_tls
            .as_mut()
            .map_or_else(Vec::new, |tls| std::mem::take(&mut tls.chain));
        let hash = if chain.is_empty() {
            None
        } else {
            let bytes: Vec<u8> = chain.iter().flat_map(|c| c.0.iter().copied()).collect();
            Some(self.sink.put(&bytes)?.hash)
        };
        let mut json =
            serde_json::to_string(&facts).map_err(|e| RecordError::Json(e.to_string()))?;
        teapot_core::redact::literal::mask_string(&mut json);
        Ok((json, hash))
    }

    fn start(&mut self, id: FlowId, start: FlowStart) -> Result<(), Fault> {
        let at = to_nanos(start.started_at);
        let (connection, chain) = self.connection(*start.connection)?;
        let dest = start.destination.as_ref();
        self.conn
            .prepare_cached(
                "INSERT INTO flows (id, state, origin, provenance, parent, started_at, \
                 scheme, host, port, connection, server_chain_hash, host_rev, noise, \
                 http_version, h2_stream) \
                 VALUES (?1, 'live', ?2, ?3, (SELECT id FROM flows WHERE id = ?4), ?5, \
                 ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            )?
            .execute((
                int(id.0)?,
                start.origin.as_str(),
                start.provenance.as_str(),
                opt_int(start.parent.map(|p| p.0))?,
                at,
                dest.map(|d| d.scheme.as_str()),
                dest.map(|d| d.host.as_str()),
                dest.map(|d| d.port),
                connection,
                chain.as_ref().map(|h| &h.0[..]),
                dest.map(|d| host_key(&d.host)),
                // By host alone: the heads refine it (writer::noise).
                self.noise
                    .classify(&NoiseInput {
                        host: dest.map(|d| d.host.as_str()),
                        ..NoiseInput::default()
                    })
                    .as_str(),
                start.http_version.map(FlowHttpVersion::as_str),
                start.h2_stream,
            ))?;
        Ok(())
    }

    /// Refuses (`Fault::Late`) a record of `kind` that would change the
    /// status, sizes, time or state of `flow` when the flow has ended
    /// (bn-1y28; module docs, "Final flows"). An unknown flow passes: the
    /// record's own statement then rejects it.
    ///
    /// This is a read. The ordinary path never runs it: the statements that
    /// already write the flow's row carry `AND state IN ('live',
    /// 'intercepted')` (`in_flight!`), and only when one of them changes no
    /// row is this called, to tell an ended flow from an unknown one. Only a
    /// new streamed body reads first (once per body, not per chunk).
    fn refuse_if_final(&self, flow: FlowId, kind: &'static str) -> Result<(), Fault> {
        let state: Option<String> = self
            .conn
            .prepare_cached("SELECT state FROM flows WHERE id = ?1")?
            .query_row([int(flow.0)?], |r| r.get(0))
            .optional()?;
        match state {
            Some(state)
                if state != FlowState::Live.as_str()
                    && state != FlowState::Intercepted.as_str() =>
            {
                Err(Fault::Late { kind, flow })
            }
            _ => Ok(()),
        }
    }

    fn update(&mut self, update: FlowUpdate) -> Result<(), Fault> {
        if let Some(state) = update.state
            && state.is_final()
        {
            return Err(RecordError::BadState(state).into());
        }
        let (connection, chain) = match update.connection {
            Some(facts) => {
                let (json, hash) = self.connection(*facts)?;
                (Some(json), hash)
            }
            None => (None, None),
        };
        let dest = update.destination.as_ref();
        let changed = self
            .conn
            .prepare_cached(
                "UPDATE flows SET scheme = coalesce(?2, scheme), host = coalesce(?3, host), \
                 port = coalesce(?4, port), connection = coalesce(?5, connection), \
                 server_chain_hash = CASE WHEN ?5 IS NULL THEN server_chain_hash ELSE ?6 END, \
                 provenance = CASE WHEN provenance IN ('clearance', 'clearance-sent') THEN provenance \
                 ELSE coalesce(?7, provenance) END, state = coalesce(?8, state), \
                 host_rev = coalesce(?9, host_rev), websocket = websocket OR ?10, \
                 http_version = coalesce(?11, http_version), h2_stream = coalesce(?12, h2_stream) \
                 WHERE id = ?1 \
                 AND (?8 IS NULL OR state IN ('live', 'intercepted'))",
            )?
            .execute((
                int(update.flow.0)?,
                dest.map(|d| d.scheme.as_str()),
                dest.map(|d| d.host.as_str()),
                dest.map(|d| d.port),
                connection,
                chain.as_ref().map(|h| &h.0[..]),
                update.provenance.map(Provenance::as_str),
                update.state.map(FlowState::as_str),
                dest.map(|d| host_key(&d.host)),
                update.websocket,
                update.http_version.map(FlowHttpVersion::as_str),
                update.h2_stream,
            ))?;
        if changed == 0 {
            if update.state.is_some() {
                self.refuse_if_final(update.flow, "state_update")?;
            }
            return Err(RecordError::UnknownFlow(update.flow).into());
        }
        if dest.is_some() {
            noise::reclassify(&self.conn, &self.noise, int(update.flow.0)?)?;
        }
        Ok(())
    }

    fn head(&self, head: &MessageHead) -> Result<(), Fault> {
        let (method, target, version, status, reason) = match (&head.line, head.kind.is_request()) {
            (StartLine::Request(line), true) => (
                Some(line.method.as_bytes()),
                Some(line.target.as_bytes()),
                Some(line.version.as_bytes()),
                None,
                None,
            ),
            (StartLine::Status(line), false) => (
                None,
                None,
                Some(line.version.as_bytes()),
                Some(line.status),
                Some(line.reason.as_bytes()),
            ),
            (StartLine::Unparsed, _) => (None, None, None, None, None),
            _ => return Err(RecordError::WrongLine(head.kind).into()),
        };
        let anomalies =
            serde_json::to_string(&head.anomalies).map_err(|e| RecordError::Json(e.to_string()))?;
        let flow = int(head.flow.0)?;
        self.conn
            .prepare_cached(
                "INSERT INTO messages (flow_id, kind, method, target, version, status, reason, \
                 headers, raw_head, anomalies, started_at, headers_done_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
                 ON CONFLICT (flow_id, kind) DO UPDATE SET method = excluded.method, \
                 target = excluded.target, version = excluded.version, status = excluded.status, \
                 reason = excluded.reason, headers = excluded.headers, \
                 raw_head = excluded.raw_head, anomalies = excluded.anomalies, \
                 started_at = excluded.started_at, headers_done_at = excluded.headers_done_at",
            )?
            .execute((
                flow,
                head.kind.as_str(),
                method,
                target,
                version,
                status,
                reason,
                head.headers.to_blob(),
                &head.raw_head[..],
                anomalies,
                to_nanos(head.started_at),
                head.headers_done_at.map(to_nanos),
            ))?;
        match head.kind {
            MessageKind::Request => {
                let target = target.map(lossy);
                let (path, query) = target.as_deref().map_or((None, None), path_and_query);
                let changed = self
                    .conn
                    .prepare_cached(concat!(
                        "UPDATE flows SET method = ?2, path = ?3, query = ?4, \
                         req_content_type = ?5 WHERE id = ?1 AND ",
                        in_flight!()
                    ))?
                    .execute((
                        flow,
                        method.map(lossy),
                        path,
                        query,
                        media_type(&head.headers),
                    ))?;
                late_if_unchanged(changed, head.flow, "head")?;
                self.set_duration(flow)?;
                noise::reclassify(&self.conn, &self.noise, flow)?;
            }
            MessageKind::Response => {
                let changed = self
                    .conn
                    .prepare_cached(concat!(
                        "UPDATE flows SET status = ?2, res_content_type = ?3 WHERE id = ?1 AND ",
                        in_flight!()
                    ))?
                    .execute((flow, status, media_type(&head.headers)))?;
                late_if_unchanged(changed, head.flow, "head")?;
                noise::reclassify(&self.conn, &self.noise, flow)?;
            }
            MessageKind::RequestSent | MessageKind::ResponseSent => {}
        }
        Ok(())
    }

    /// The end of a message with no body section: sets `body_done_at` (and
    /// so `duration_ns` for a response) without creating a body.
    fn message_done(&self, done: &MessageDone) -> Result<(), Fault> {
        let flow = int(done.flow.0)?;
        let changed = self
            .conn
            .prepare_cached(
                "UPDATE messages SET body_done_at = ?3 WHERE flow_id = ?1 AND kind = ?2 \
                 AND body_hash IS NULL",
            )?
            .execute((flow, done.kind.as_str(), to_nanos(done.done_at)))?;
        if changed == 0 {
            // Either no such open message, or the message of an ended flow
            // (whose body is stored): the read says which.
            if done.kind == MessageKind::Response {
                self.refuse_if_final(done.flow, "message_done")?;
            }
            return Err(RecordError::NoHead {
                flow: done.flow,
                kind: done.kind,
            }
            .into());
        }
        if done.kind == MessageKind::Response {
            late_if_unchanged(self.set_duration(flow)?, done.flow, "message_done")?;
        }
        Ok(())
    }

    /// A piece of a streamed body. An empty one opens the body (bn-2xer:
    /// the engine sends one when a streamed body begins, so a body that gets
    /// no byte is still recorded as a body).
    fn chunk(&mut self, chunk: &BodyChunk) -> Result<(), Fault> {
        let key = (chunk.flow, chunk.kind);
        // A body already open belongs to a flow that has not ended: the end
        // closes every body of its flow.
        if chunk.kind.is_received() && !self.pending.contains_key(&key) {
            self.refuse_if_final(chunk.flow, "body_chunk")?;
        }
        let open = self
            .pending
            .entry(key)
            .or_insert_with(|| super::live::Streaming::new(std::time::Instant::now()));
        // Masked as one stream: the sink, and the live pieces read back from
        // it, get only bytes no split secret can still reach (bn-1wcr).
        let bytes = open.mask.push(&chunk.bytes);
        self.sink.append(key, &bytes)?;
        Ok(())
    }

    /// Hands the sink the tail a body's masker still holds, before the body
    /// is finished.
    fn flush_masked(
        &mut self,
        key: BodyKey,
        live: Option<&mut super::live::Streaming>,
    ) -> Result<(), Fault> {
        if let Some(open) = live {
            let tail = open.mask.finish();
            if !tail.is_empty() {
                self.sink.append(key, &tail)?;
            }
        }
        Ok(())
    }

    fn body(&mut self, end: BodyEnd) -> Result<(), Fault> {
        let key = (end.flow, end.kind);
        let interrupted = end.completeness == Completeness::Interrupted;
        let mut live = None;
        let stored = match end.content {
            BodyContent::Chunks => {
                live = self.pending.remove(&key);
                self.flush_masked(key, live.as_mut())?;
                self.sink.finish(key, interrupted)?
            }
            BodyContent::Bytes(bytes) => {
                if self.pending.remove(&key).is_some() {
                    self.sink.discard(key);
                    return Err(RecordError::BadContent(
                        "whole body bytes for a body that also had chunks",
                    )
                    .into());
                }
                self.sink.put(&bytes)?
            }
            BodyContent::Stored { hash, len } => self.check_stored(hash, len)?,
        };
        self.set_body(
            key,
            stored,
            end.observed_len,
            end.completeness,
            end.delivery,
            end.done_at.map(to_nanos),
            end.trailers.as_ref(),
        )?;
        self.drop_pieces(live.as_ref())
    }

    fn check_stored(&self, hash: BodyHash, len: u64) -> Result<super::StoredBlob, Fault> {
        let size: Option<i64> = self
            .conn
            .prepare_cached("SELECT size FROM blobs WHERE hash = ?1")?
            .query_row([&hash.0[..]], |r| r.get(0))
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                e => Err(e),
            })?;
        let size = size.or_else(|| {
            self.sink
                .staged_len(&hash)
                .and_then(|l| i64::try_from(l).ok())
        });
        if size != Some(int(len)?) {
            return Err(RecordError::MissingBlob(hash).into());
        }
        Ok(super::StoredBlob {
            hash,
            captured_len: len,
            observed_len: len,
            truncated: false,
        })
    }

    #[allow(clippy::too_many_arguments)] // reason: one column each; a struct would only rename them
    fn set_body(
        &self,
        (flow, kind): BodyKey,
        stored: super::StoredBlob,
        observed: Option<u64>,
        completeness: Completeness,
        how: Delivery,
        done_at: Option<i64>,
        trailers: Option<&Headers>,
    ) -> Result<(), Fault> {
        let (mode, from) = delivery(how);
        let flow_id = int(flow.0)?;
        // The sink may have kept less than it was given (its capture limit).
        let completeness = match completeness {
            Completeness::Complete if stored.truncated => Completeness::Truncated,
            other => other,
        };
        let observed = observed.map_or(stored.observed_len, |o| o.max(stored.observed_len));
        let changed = self
            .conn
            .prepare_cached(
                "UPDATE messages SET body_hash = ?3, body_captured = ?4, body_observed = ?5, \
                 body_completeness = ?6, body_delivery = ?7, body_stream_from = ?8, \
                 body_done_at = ?9, trailers = ?10 WHERE flow_id = ?1 AND kind = ?2",
            )?
            .execute((
                flow_id,
                kind.as_str(),
                &stored.hash.0[..],
                int(stored.captured_len)?,
                int(observed)?,
                completeness.as_str(),
                mode,
                opt_int(from)?,
                done_at,
                trailers.map(Headers::to_blob),
            ))?;
        if changed == 0 {
            // No such message: the read tells a body for an ended flow
            // (refused) from one for a message never begun (rejected).
            if kind.is_received() {
                self.refuse_if_final(flow, "body")?;
            }
            return Err(RecordError::NoHead { flow, kind }.into());
        }
        let size = int(observed)?;
        match kind {
            MessageKind::Request => {
                let changed = self
                    .conn
                    .prepare_cached(concat!(
                        "UPDATE flows SET req_size = ?2 WHERE id = ?1 AND ",
                        in_flight!()
                    ))?
                    .execute((flow_id, size))?;
                late_if_unchanged(changed, flow, "body")?;
            }
            MessageKind::Response => {
                let changed = self
                    .conn
                    .prepare_cached(concat!(
                        "UPDATE flows SET res_size = ?2 WHERE id = ?1 AND ",
                        in_flight!()
                    ))?
                    .execute((flow_id, size))?;
                late_if_unchanged(changed, flow, "body")?;
                self.set_duration(flow_id)?;
            }
            MessageKind::RequestSent | MessageKind::ResponseSent => {}
        }
        Ok(())
    }

    /// Closes a streamed body that got no end record (its flow ended, or the
    /// writer is shutting down) as `interrupted`, keeping what was captured.
    /// A body with no head to attach to is dropped and counted as rejected.
    pub(super) fn close_interrupted(
        &mut self,
        key: BodyKey,
        ended_at: Option<i64>,
    ) -> Result<(), Fault> {
        let mut live = self.pending.remove(&key);
        self.flush_masked(key, live.as_mut())?;
        let stored = self.sink.finish(key, true)?;
        match self
            .set_body(
                key,
                stored,
                None,
                Completeness::Interrupted,
                Delivery::Streamed { from: 0 },
                ended_at,
                None,
            )
            .and_then(|()| self.drop_pieces(live.as_ref()))
        {
            Err(Fault::Reject(reason)) => {
                self.reject(&reason);
                Ok(())
            }
            other => other,
        }
    }

    fn end(&mut self, end: &FlowEnd) -> Result<(), Fault> {
        if !end.state.is_final() {
            return Err(RecordError::BadState(end.state).into());
        }
        let ended = to_nanos(end.ended_at);
        let open: Vec<BodyKey> = self
            .pending
            .range((end.flow, MessageKind::Request)..=(end.flow, MessageKind::ResponseSent))
            .map(|(key, _)| *key)
            .collect();
        for key in open {
            self.close_interrupted(key, Some(ended))?;
        }
        let changed = self
            .conn
            .prepare_cached(concat!(
                "UPDATE flows SET state = ?2, ended_at = ?3, error = ?4, \
                 tunnel_up = ?5, tunnel_down = ?6 WHERE id = ?1 AND ",
                in_flight!()
            ))?
            .execute((
                int(end.flow.0)?,
                end.state.as_str(),
                ended,
                end.error.as_deref(),
                opt_int(end.tunnel.map(|t| t.client_to_server))?,
                opt_int(end.tunnel.map(|t| t.server_to_client))?,
            ))?;
        if changed == 0 {
            self.refuse_if_final(end.flow, "end")?;
            return Err(RecordError::UnknownFlow(end.flow).into());
        }
        Ok(())
    }

    /// Keeps `flows.duration_ns` equal to the filter language's `time:`
    /// (teapot-core `filter::eval`): the response's body end minus the
    /// request's start, both as received; NULL until the response body ended.
    /// A flow with no request head is timed from `flows.started_at`, as the
    /// query layer (bn-55p) reads it back.
    ///
    /// Returns the rows changed: 0 when the flow has ended (`in_flight!`).
    fn set_duration(&self, flow: i64) -> Result<usize, Fault> {
        Ok(self
            .conn
            .prepare_cached(concat!(
                "UPDATE flows SET duration_ns = (SELECT max(r.body_done_at - coalesce(\
                 (SELECT q.started_at FROM messages AS q WHERE q.flow_id = r.flow_id \
                 AND q.kind = 'request'), flows.started_at), 0) FROM messages AS r \
                 WHERE r.flow_id = flows.id AND r.kind = 'response' \
                 AND r.body_done_at IS NOT NULL) WHERE id = ?1 AND ",
                in_flight!()
            ))?
            .execute([flow])?)
    }

    fn ws_payload(
        &mut self,
        content: BodyContent,
        observed: Option<u64>,
        completeness: Completeness,
        mode: Delivery,
    ) -> Result<StoredWsPayload, Fault> {
        let stored = match content {
            BodyContent::Chunks => {
                return Err(RecordError::BadContent("a WebSocket payload sent as chunks").into());
            }
            BodyContent::Bytes(bytes) => self.sink.put(&bytes)?,
            BodyContent::Stored { hash, len } => self.check_stored(hash, len)?,
        };
        let (mode, from) = delivery(mode);
        Ok(StoredWsPayload {
            hash: stored.hash,
            captured: int(stored.captured_len)?,
            observed: int(observed.map_or(stored.observed_len, |o| o.max(stored.observed_len)))?,
            completeness: if completeness == Completeness::Complete && stored.truncated {
                Completeness::Truncated.as_str()
            } else {
                completeness.as_str()
            },
            delivery: mode,
            stream_from: opt_int(from)?,
        })
    }

    fn websocket(&mut self, ws: WsRecord) -> Result<(), Fault> {
        let at = to_nanos(ws.at);
        let stored = self.ws_payload(ws.payload, ws.observed_len, ws.completeness, ws.delivery)?;
        let received = ws
            .received_payload
            .map(|payload| {
                self.ws_payload(
                    payload.content,
                    payload.observed_len,
                    payload.completeness,
                    payload.delivery,
                )
            })
            .transpose()?;
        let received = received.as_ref();
        let flow = int(ws.flow.0)?;
        self.conn
            .prepare_cached(
                "INSERT INTO ws_messages (flow_id, seq, direction, opcode, at, payload_hash, \
                 payload_captured, payload_observed, payload_completeness, payload_delivery, \
                 payload_stream_from, provenance, received_hash, received_captured, \
                 received_observed, received_completeness, received_delivery, received_stream_from) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            )?
            .execute(rusqlite::params![
                flow,
                int(ws.seq)?,
                ws.direction.as_str(),
                ws.opcode.as_str(),
                at,
                &stored.hash.0[..],
                stored.captured,
                stored.observed,
                stored.completeness,
                stored.delivery,
                stored.stream_from,
                ws.provenance.as_str(),
                received.map(|p| &p.hash.0[..]),
                received.map(|p| p.captured),
                received.map(|p| p.observed),
                received.map(|p| p.completeness),
                received.map(|p| p.delivery),
                received.and_then(|p| p.stream_from),
            ])?;
        self.conn
            .prepare_cached("UPDATE flows SET websocket = 1 WHERE id = ?1 AND websocket = 0")?
            .execute([flow])?;
        Ok(())
    }

    fn annotate(&self, note: &Annotation) -> Result<(), Fault> {
        let flow = int(note.flow.0)?;
        if matches!(
            &note.change,
            AnnotationChange::AddTag(tag) | AnnotationChange::RemoveTag(tag)
                if tag.starts_with(teapot_core::session::CLEARANCE_TAG_PREFIX)
        ) {
            return Err(Fault::Reject(
                "clearance provenance is immutable and cannot be changed as a flow tag".to_owned(),
            ));
        }
        let changed = match &note.change {
            AnnotationChange::AddTag(tag) => self
                .conn
                .prepare_cached(
                    "INSERT INTO flow_tags (flow_id, tag) VALUES (?1, ?2) \
                     ON CONFLICT DO NOTHING",
                )?
                .execute((flow, tag))
                .map(|_| 1)?,
            AnnotationChange::RemoveTag(tag) => self
                .conn
                .prepare_cached("DELETE FROM flow_tags WHERE flow_id = ?1 AND tag = ?2")?
                .execute((flow, tag))
                .map(|_| 1)?,
            AnnotationChange::Note(text) => self
                .conn
                .prepare_cached("UPDATE flows SET note = ?2 WHERE id = ?1")?
                .execute((flow, text))?,
            AnnotationChange::Session(name) => self
                .conn
                .prepare_cached("UPDATE flows SET session = ?2 WHERE id = ?1")?
                .execute((flow, name))?,
            // bn-wef0: `flows.job` (CHECK job > 0): a zero id is not stored.
            AnnotationChange::Job(0) => 1,
            AnnotationChange::Job(job) => self
                .conn
                .prepare_cached("UPDATE flows SET job = ?2 WHERE id = ?1")?
                .execute((flow, int(*job)?))?,
        };
        if changed == 0 {
            return Err(RecordError::UnknownFlow(note.flow).into());
        }
        Ok(())
    }

    fn audit(&self, event: &AuditEvent) -> Result<(), Fault> {
        let (pass_id, pass_digest) = event
            .pass
            .as_ref()
            .map_or((None, None), |(id, digest)| (Some(id), Some(digest)));
        self.conn
            .prepare_cached(
                "INSERT INTO events (at, command, client, client_id, args, destructive, \
                 confirmation, pass_id, pass_digest, exit_code, reason) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            )?
            .execute((
                to_nanos(event.at),
                &event.command,
                &event.client,
                &event.client_id,
                &event.args,
                event.destructive,
                &event.confirmation,
                pass_id,
                pass_digest,
                event.exit_code,
                &event.reason,
            ))?;
        Ok(())
    }
}

/// `blobs.created_at` for a body with no end time in its record. The store is
/// not engine code (no lab clock reaches this thread), and this value is
/// informational.
pub(super) fn wall_now() -> i64 {
    to_nanos(OffsetDateTime::now_utc())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_in_flight_condition_names_the_states_that_are_not_final() {
        assert_eq!(
            in_flight!(),
            format!(
                "state IN ('{}', '{}')",
                FlowState::Live.as_str(),
                FlowState::Intercepted.as_str()
            )
        );
        for state in [FlowState::Live, FlowState::Intercepted] {
            assert!(!state.is_final());
        }
    }

    #[test]
    fn targets_split_like_the_filter_language() {
        assert_eq!(path_and_query("/a/b?x=1#f"), (Some("/a/b"), Some("x=1")));
        assert_eq!(path_and_query("/a"), (Some("/a"), None));
        assert_eq!(path_and_query("http://h:8080/p?q"), (Some("/p"), Some("q")));
        assert_eq!(path_and_query("http://h"), (Some(""), None));
        assert_eq!(path_and_query("*"), (Some("*"), None));
        assert_eq!(path_and_query("example.com:443"), (None, None));
    }

    #[test]
    fn media_type_is_lower_case_without_parameters() {
        let mut headers = Headers::default();
        headers.push("Content-Type", "Text/HTML; charset=utf-8");
        assert_eq!(media_type(&headers).as_deref(), Some("text/html"));
        assert_eq!(media_type(&Headers::default()), None);
    }
}
