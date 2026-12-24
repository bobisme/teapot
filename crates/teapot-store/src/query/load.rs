//! Reading a flow back from its rows into the teapot-core model.
//!
//! [`Depth::Filter`] reads what the evaluator looks at (the client-received
//! request and captured upstream response, destination, state, origin, error,
//! TLS facts, tags, session, the WebSocket flag) and nothing else; [`Depth::Full`] reads
//! everything, for `flows show` and export. Bodies stay references
//! ([`BodyRef::Hash`]); their bytes are read through the blob store on
//! request.

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension as _, Row};
use teapot_core::flow::{
    Annotations, Anomaly, Body, BodyHash, BodyRef, CertificateDer, Completeness, ConnectionFacts,
    Delivery, Destination, Flow, FlowHttpVersion, FlowId, FlowState, Headers, HttpVersion, Origin,
    Provenance, Request, RequestLine, Response, Scheme, StatusLine, Timing, TunnelSummary,
    WireBytes, WsCompression, WsDirection, WsMessage, WsOpcode, WsProvenance,
};
use time::OffsetDateTime;

use super::QueryError;
use crate::blob::{BlobStore, Verify};

/// How much of a flow to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Depth {
    /// What the filter evaluator reads.
    Filter,
    /// Everything.
    Full,
}

/// Largest certificate chain read back, in bytes. A chain is a few KiB; a
/// hostile row must not make a read allocate without a bound.
const MAX_CHAIN: u64 = 1024 * 1024;

pub(super) fn time_of(nanos: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(nanos))
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

fn unsigned(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

fn bad(id: FlowId, what: impl Into<String>) -> QueryError {
    QueryError::Unreadable {
        id,
        what: what.into(),
    }
}

fn hash_of(id: FlowId, bytes: &[u8]) -> Result<BodyHash, QueryError> {
    <[u8; 32]>::try_from(bytes)
        .map(BodyHash)
        .map_err(|_| bad(id, "a body hash is not 32 bytes"))
}

fn completeness(id: FlowId, text: &str) -> Result<Completeness, QueryError> {
    text.parse()
        .map_err(|_| bad(id, format!("unknown completeness {text:?}")))
}

fn delivery(id: FlowId, mode: &str, from: Option<i64>) -> Result<Delivery, QueryError> {
    match (mode, from) {
        ("buffered", _) => Ok(Delivery::Buffered),
        ("streamed", from) => Ok(Delivery::Streamed {
            from: unsigned(from.unwrap_or(0)),
        }),
        _ => Err(bad(id, format!("unknown delivery {mode:?}"))),
    }
}

/// The columns of `flows` that [`flow`] reads.
const FLOW_SQL: &str = "SELECT state, origin, provenance, parent, started_at, scheme, host, port, \
     tunnel_up, tunnel_down, websocket, error, note, session, noise, connection, server_chain_hash, \
     http_version, h2_stream \
     FROM flows WHERE id = ?1";

/// One message row.
struct MessageRow {
    kind: String,
    method: Option<Vec<u8>>,
    target: Option<Vec<u8>>,
    version: Option<Vec<u8>>,
    status: Option<i64>,
    reason: Option<Vec<u8>>,
    headers: Vec<u8>,
    trailers: Option<Vec<u8>>,
    raw_head: Option<Vec<u8>>,
    anomalies: Option<String>,
    started_at: i64,
    headers_done_at: Option<i64>,
    body_done_at: Option<i64>,
    body_hash: Option<Vec<u8>>,
    body_captured: Option<i64>,
    body_observed: Option<i64>,
    body_completeness: Option<String>,
    body_delivery: Option<String>,
    body_stream_from: Option<i64>,
    /// `messages.id`.
    id: i64,
    /// A body still arriving (bn-2xer): its committed pieces, read when
    /// there is no `body_hash`.
    live: Option<Vec<u8>>,
}

impl MessageRow {
    fn read(r: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            kind: r.get(0)?,
            method: r.get(1)?,
            target: r.get(2)?,
            version: r.get(3)?,
            status: r.get(4)?,
            reason: r.get(5)?,
            headers: r.get(6)?,
            trailers: r.get(7)?,
            raw_head: r.get(8)?,
            anomalies: r.get(9)?,
            started_at: r.get(10)?,
            headers_done_at: r.get(11)?,
            body_done_at: r.get(12)?,
            body_hash: r.get(13)?,
            body_captured: r.get(14)?,
            body_observed: r.get(15)?,
            body_completeness: r.get(16)?,
            body_delivery: r.get(17)?,
            body_stream_from: r.get(18)?,
            id: r.get(19)?,
            live: None,
        })
    }

    fn headers(&self, id: FlowId) -> Result<Headers, QueryError> {
        Headers::from_blob(&self.headers).map_err(|e| bad(id, format!("header blob: {e}")))
    }

    fn trailers(&self, id: FlowId) -> Result<Option<Headers>, QueryError> {
        self.trailers
            .as_deref()
            .map(Headers::from_blob)
            .transpose()
            .map_err(|e| bad(id, format!("trailer blob: {e}")))
    }

    fn anomalies(&self, id: FlowId) -> Result<Vec<Anomaly>, QueryError> {
        self.anomalies.as_deref().map_or_else(
            || Ok(Vec::new()),
            |json| serde_json::from_str(json).map_err(|e| bad(id, format!("anomalies: {e}"))),
        )
    }

    fn timing(&self) -> Timing {
        Timing {
            start: time_of(self.started_at),
            headers_done: self.headers_done_at.map(time_of),
            body_done: self.body_done_at.map(time_of),
        }
    }

    fn body(&self, id: FlowId) -> Result<Option<Body>, QueryError> {
        let Some(hash) = &self.body_hash else {
            // A body still arriving: what was committed of it, in memory.
            return Ok(self.live.as_ref().map(|bytes| {
                let captured = bytes.len() as u64;
                Body {
                    content: BodyRef::Bytes(WireBytes(bytes.clone())),
                    captured_len: captured,
                    observed_len: Some(
                        self.body_observed
                            .map_or(captured, |o| unsigned(o).max(captured)),
                    ),
                    completeness: Completeness::Partial,
                    delivery: Delivery::Streamed { from: 0 },
                }
            }));
        };
        let completeness = completeness(id, self.body_completeness.as_deref().unwrap_or(""))?;
        let delivery = delivery(
            id,
            self.body_delivery.as_deref().unwrap_or(""),
            self.body_stream_from,
        )?;
        Ok(Some(Body {
            content: BodyRef::Hash(hash_of(id, hash)?),
            captured_len: unsigned(self.body_captured.unwrap_or(0)),
            observed_len: self.body_observed.map(unsigned),
            completeness,
            delivery,
        }))
    }

    fn request(&self, id: FlowId) -> Result<Request, QueryError> {
        let line = match (&self.method, &self.target, &self.version) {
            (Some(method), Some(target), Some(version)) => Some(RequestLine {
                method: WireBytes(method.clone()),
                target: WireBytes(target.clone()),
                version: HttpVersion::from_bytes(version),
            }),
            _ => None,
        };
        Ok(Request {
            line,
            headers: self.headers(id)?,
            body: self.body(id)?,
            trailers: self.trailers(id)?,
            raw_head: WireBytes(self.raw_head.clone().unwrap_or_default()),
            anomalies: self.anomalies(id)?,
            timing: self.timing(),
        })
    }

    fn response(&self, id: FlowId) -> Result<Response, QueryError> {
        let line = match (&self.version, self.status, &self.reason) {
            (Some(version), Some(status), Some(reason)) => Some(StatusLine {
                version: HttpVersion::from_bytes(version),
                status: u16::try_from(status).map_err(|_| bad(id, "status out of range"))?,
                reason: WireBytes(reason.clone()),
            }),
            _ => None,
        };
        Ok(Response {
            line,
            headers: self.headers(id)?,
            body: self.body(id)?,
            trailers: self.trailers(id)?,
            raw_head: WireBytes(self.raw_head.clone().unwrap_or_default()),
            anomalies: self.anomalies(id)?,
            timing: self.timing(),
        })
    }
}

/// A request with nothing in it, for a flow whose request head was never
/// written: the evaluator then sees no line, no headers and no body.
fn empty_request(start: OffsetDateTime) -> Request {
    Request {
        line: None,
        headers: Headers::default(),
        body: None,
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: Vec::new(),
        timing: Timing::starting(start),
    }
}

/// Splits concatenated DER certificates. Anything that does not parse as a
/// sequence of DER values is kept whole as one entry, so no byte is lost.
fn split_der(bytes: &[u8]) -> Vec<CertificateDer> {
    let mut out = Vec::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        let Some(len) = der_len(rest) else {
            out.push(CertificateDer(rest.to_vec()));
            break;
        };
        let (one, tail) = rest.split_at(len);
        out.push(CertificateDer(one.to_vec()));
        rest = tail;
    }
    out
}

/// The total length of the DER value at the start of `bytes`.
fn der_len(bytes: &[u8]) -> Option<usize> {
    let first = *bytes.get(1)?;
    let (header, len) = if first < 0x80 {
        (2, usize::from(first))
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let digits = bytes.get(2..2 + n)?;
        let len = digits
            .iter()
            .fold(0usize, |acc, &d| (acc << 8) | usize::from(d));
        (2 + n, len)
    };
    let total = header.checked_add(len)?;
    (total <= bytes.len()).then_some(total)
}

/// A `flows` row as `FLOW_SQL` selects it.
type FlowRow = (
    String,
    String,
    String,
    Option<i64>,
    i64,
    Option<String>,
    Option<String>,
    Option<i64>,
    (Option<i64>, Option<i64>),
    i64,
    (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    ),
    String,
    Option<Vec<u8>>,
    Option<String>,
    Option<u32>,
);

/// Reads flow `id`. `None` when there is no such flow.
#[allow(clippy::too_many_lines)] // One row to one Flow, field by field; splitting it scatters the mapping.
pub(super) fn flow(
    conn: &Connection,
    blobs: &BlobStore,
    id: FlowId,
    depth: Depth,
) -> Result<Option<Flow>, QueryError> {
    let rowid = id.to_rowid().ok_or_else(|| bad(id, "id out of range"))?;
    let row: Option<FlowRow> = conn
        .prepare_cached(FLOW_SQL)?
        .query_row([rowid], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                (r.get(8)?, r.get(9)?),
                r.get(10)?,
                (r.get(11)?, r.get(12)?, r.get(13)?, r.get(14)?),
                r.get(15)?,
                r.get(16)?,
                r.get(17)?,
                r.get(18)?,
            ))
        })
        .optional()?;
    let Some((
        state,
        origin,
        provenance,
        parent,
        started_at,
        scheme,
        host,
        port,
        (tunnel_up, tunnel_down),
        websocket,
        (error, note, session, noise),
        connection,
        chain_hash,
        http_version,
        h2_stream,
    )) = row
    else {
        return Ok(None);
    };
    let state: FlowState = state
        .parse()
        .map_err(|_| bad(id, format!("unknown state {state:?}")))?;
    let origin: Origin = origin
        .parse()
        .map_err(|_| bad(id, format!("unknown origin {origin:?}")))?;
    let mut provenance: Provenance = provenance
        .parse()
        .map_err(|_| bad(id, format!("unknown provenance {provenance:?}")))?;
    let http_version = http_version
        .map(|version| {
            version
                .parse::<FlowHttpVersion>()
                .map_err(|_| bad(id, format!("unknown flow protocol {version:?}")))
        })
        .transpose()?;
    let destination = match (scheme, host, port) {
        (Some(scheme), Some(host), Some(port)) => Some(Destination {
            scheme: scheme
                .parse::<Scheme>()
                .map_err(|_| bad(id, format!("unknown scheme {scheme:?}")))?,
            host,
            port: u16::try_from(port).map_err(|_| bad(id, "port out of range"))?,
        }),
        _ => None,
    };
    let mut connection: ConnectionFacts = match serde_json::from_str(&connection) {
        Ok(facts) => facts,
        // The evaluator reads only the TLS facts; a damaged value is read as
        // none (the SQL side leaves such rows to the evaluator).
        Err(_) if depth == Depth::Filter => ConnectionFacts::default(),
        Err(e) => return Err(bad(id, format!("connection facts: {e}"))),
    };
    if depth == Depth::Full
        && let Some(hash) = chain_hash
        && let Some(tls) = connection.server_tls.as_mut()
    {
        let hash = hash_of(id, &hash)?;
        let mut bytes = Vec::new();
        let reader = blobs.open_blob(conn, &hash, Verify::Length)?;
        std::io::Read::read_to_end(&mut std::io::Read::take(reader, MAX_CHAIN), &mut bytes)
            .map_err(|e| bad(id, format!("certificate chain: {e}")))?;
        tls.chain = split_der(&bytes);
    }
    let messages_sql = match depth {
        Depth::Filter => {
            "SELECT kind, method, target, version, status, reason, headers, NULL, NULL, NULL, \
             started_at, headers_done_at, body_done_at, body_hash, body_captured, body_observed, \
             body_completeness, body_delivery, body_stream_from, id FROM messages \
             WHERE flow_id = ?1 AND kind IN ('request', 'response')"
        }
        Depth::Full => {
            "SELECT kind, method, target, version, status, reason, headers, trailers, raw_head, \
             anomalies, started_at, headers_done_at, body_done_at, body_hash, body_captured, \
             body_observed, body_completeness, body_delivery, body_stream_from, id FROM messages \
             WHERE flow_id = ?1"
        }
    };
    let mut request = None;
    let mut request_sent = None;
    let mut response = None;
    let mut response_sent = None;
    {
        let mut stmt = conn.prepare_cached(messages_sql)?;
        let mut rows = stmt.query([rowid])?;
        while let Some(r) = rows.next()? {
            let mut m = MessageRow::read(r)?;
            if m.body_hash.is_none() {
                m.live = live_pieces(conn, id, m.id, usize::MAX)?.map(|(bytes, _)| bytes);
            }
            match m.kind.as_str() {
                "request" => request = Some(m.request(id)?),
                "request_sent" => request_sent = Some(m.request(id)?),
                "response" => response = Some(m.response(id)?),
                "response_sent" => response_sent = Some(m.response(id)?),
                other => return Err(bad(id, format!("unknown message kind {other:?}"))),
            }
        }
    }
    let mut tags = BTreeSet::new();
    {
        let mut stmt = conn.prepare_cached("SELECT tag FROM flow_tags WHERE flow_id = ?1")?;
        let mut rows = stmt.query([rowid])?;
        while let Some(r) = rows.next()? {
            tags.insert(r.get::<_, String>(0)?);
        }
    }
    // Compatibility with pre-bn-1peh captures: a genuine old clearance send
    // was originated and carried an ordinary `clearance:<host>` tag. Upgrade
    // that fact in memory to immutable provenance and do not expose the
    // legacy marker as a mutable annotation. New annotation/import paths
    // reserve the prefix, so a current user tag can never create authority.
    if provenance == Provenance::Originated
        && tags
            .iter()
            .any(|tag| teapot_core::session::is_clearance_tag(tag))
    {
        provenance = Provenance::Clearance;
        tags.retain(|tag| !teapot_core::session::is_clearance_tag(tag));
    }
    let websocket = match (websocket != 0, depth) {
        (false, _) => None,
        // The evaluator asks only whether there is a message list.
        (true, Depth::Filter) => Some(Vec::new()),
        (true, Depth::Full) => Some(ws_messages(conn, id, rowid)?),
    };
    let tunnel = match (tunnel_up, tunnel_down) {
        (Some(up), Some(down)) => Some(TunnelSummary {
            client_to_server: unsigned(up),
            server_to_client: unsigned(down),
        }),
        _ => None,
    };
    Ok(Some(Flow {
        id,
        state,
        origin,
        parent: parent.and_then(FlowId::from_rowid),
        provenance,
        destination,
        connection,
        http_version,
        h2_stream,
        request: request.unwrap_or_else(|| empty_request(time_of(started_at))),
        request_sent,
        response,
        response_sent,
        tunnel,
        websocket,
        error,
        annotations: Annotations {
            tags,
            note,
            session,
            noise: noise
                .as_deref()
                .and_then(|name| name.parse().ok())
                .unwrap_or_default(),
        },
    }))
}

/// The columns [`lineage`] reads: the flow row's identity and destination,
/// and the request's line and headers. One row, no other table.
const LINEAGE_SQL: &str = "SELECT f.state, f.origin, f.provenance, f.parent, f.started_at, \
     f.scheme, f.host, f.port, f.connection, m.method, m.target, m.version, m.headers, m.started_at \
     FROM flows AS f LEFT JOIN messages AS m ON m.flow_id = f.id AND m.kind = 'request' \
     WHERE f.id = ?1 LIMIT 1";

/// Flow `id` with only what a parent-chain walk needs: state, origin,
/// provenance, parent, destination, connection facts (a damaged value reads
/// as none, as for [`Depth::Filter`]), and the request line and headers.
/// It reads one joined row and nothing else: no response, no sent copies,
/// no body (bytes or live pieces), no trailers, raw head or anomalies, no
/// tags, no certificate chain and no WebSocket message (`websocket` is
/// `None` even for a WebSocket flow), so its cost does not grow with what
/// the flow carries. `None` when there is no such flow.
pub(super) fn lineage(conn: &Connection, id: FlowId) -> Result<Option<Flow>, QueryError> {
    type LineageRow = (
        (String, String, String, Option<i64>, i64),
        (Option<String>, Option<String>, Option<i64>, String),
        (
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            Option<i64>,
        ),
    );
    let rowid = id.to_rowid().ok_or_else(|| bad(id, "id out of range"))?;
    let row: Option<LineageRow> = conn
        .prepare_cached(LINEAGE_SQL)?
        .query_row([rowid], |r| {
            Ok((
                (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?),
                (r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?),
                (r.get(9)?, r.get(10)?, r.get(11)?, r.get(12)?, r.get(13)?),
            ))
        })
        .optional()?;
    let Some((
        (state, origin, provenance, parent, started_at),
        (scheme, host, port, connection),
        (method, target, version, headers, request_started),
    )) = row
    else {
        return Ok(None);
    };
    let state: FlowState = state
        .parse()
        .map_err(|_| bad(id, format!("unknown state {state:?}")))?;
    let origin: Origin = origin
        .parse()
        .map_err(|_| bad(id, format!("unknown origin {origin:?}")))?;
    let provenance: Provenance = provenance
        .parse()
        .map_err(|_| bad(id, format!("unknown provenance {provenance:?}")))?;
    let destination = match (scheme, host, port) {
        (Some(scheme), Some(host), Some(port)) => Some(Destination {
            scheme: scheme
                .parse::<Scheme>()
                .map_err(|_| bad(id, format!("unknown scheme {scheme:?}")))?,
            host,
            port: u16::try_from(port).map_err(|_| bad(id, "port out of range"))?,
        }),
        _ => None,
    };
    let connection: ConnectionFacts = serde_json::from_str(&connection).unwrap_or_default();
    let request = match headers {
        None => empty_request(time_of(started_at)),
        Some(headers) => {
            let mut request = empty_request(time_of(request_started.unwrap_or(started_at)));
            request.headers =
                Headers::from_blob(&headers).map_err(|e| bad(id, format!("header blob: {e}")))?;
            if let (Some(method), Some(target), Some(version)) = (method, target, version) {
                request.line = Some(RequestLine {
                    method: WireBytes(method),
                    target: WireBytes(target),
                    version: HttpVersion::from_bytes(&version),
                });
            }
            request
        }
    };
    Ok(Some(Flow {
        id,
        state,
        origin,
        parent: parent.and_then(FlowId::from_rowid),
        provenance,
        destination,
        connection,
        http_version: None,
        h2_stream: None,
        request,
        request_sent: None,
        response: None,
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations::default(),
    }))
}

/// The largest live body read back whole ([`live_pieces`]): the default
/// capture limit, which bounds what the writer keeps of one body. A hostile
/// database must not make a read allocate without a bound.
pub(super) const LIVE_READ_MAX: u64 = crate::blob::DEFAULT_CAPTURE_LIMIT;

/// The committed pieces of message `message`'s body still arriving
/// (bn-2xer; `sql/v3_live_bodies.sql`), at most `max` bytes of them, and
/// their whole length. `None` when it has none.
///
/// # Errors
///
/// [`QueryError::Unreadable`] when the pieces add up to more than
/// [`LIVE_READ_MAX`]; SQLite errors.
pub(super) fn live_pieces(
    conn: &Connection,
    id: FlowId,
    message: i64,
    max: usize,
) -> Result<Option<(Vec<u8>, u64)>, QueryError> {
    let (pieces, total): (i64, i64) = conn
        .prepare_cached(
            "SELECT count(*), coalesce(sum(length(bytes)), 0) FROM body_pieces \
             WHERE message_id = ?1",
        )?
        .query_row([message], |r| Ok((r.get(0)?, r.get(1)?)))?;
    if pieces == 0 {
        return Ok(None);
    }
    let total = unsigned(total);
    if total > LIVE_READ_MAX {
        return Err(bad(
            id,
            format!("a live body of {total} bytes is larger than teapot keeps"),
        ));
    }
    let want = usize::try_from(total).unwrap_or(usize::MAX).min(max);
    let mut bytes = Vec::with_capacity(want);
    let mut stmt =
        conn.prepare_cached("SELECT bytes FROM body_pieces WHERE message_id = ?1 ORDER BY seq")?;
    let mut rows = stmt.query([message])?;
    while bytes.len() < want
        && let Some(row) = rows.next()?
    {
        let piece: Vec<u8> = row.get(0)?;
        let take = piece.len().min(want - bytes.len());
        bytes.extend_from_slice(&piece[..take]);
    }
    Ok(Some((bytes, total)))
}

pub(super) const WS_MESSAGE_COLUMNS: &str = "seq, direction, opcode, at, payload_hash, payload_captured, payload_observed, \
     payload_completeness, payload_delivery, payload_stream_from, provenance, \
     received_hash, received_captured, received_observed, received_completeness, \
     received_delivery, received_stream_from, compression, wire_len";

fn ws_messages(conn: &Connection, id: FlowId, rowid: i64) -> Result<Vec<WsMessage>, QueryError> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {WS_MESSAGE_COLUMNS} FROM ws_messages WHERE flow_id = ?1 ORDER BY seq"
    ))?;
    let mut rows = stmt.query([rowid])?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        out.push(ws_message(r, id)?);
    }
    Ok(out)
}

pub(super) fn ws_message(r: &Row<'_>, id: FlowId) -> Result<WsMessage, QueryError> {
    let direction: String = r.get(1)?;
    let opcode: String = r.get(2)?;
    let hash: Vec<u8> = r.get(4)?;
    let provenance: String = r.get(10)?;
    let received: Option<Vec<u8>> = r.get(11)?;
    let compression: Option<String> = r.get(17)?;
    Ok(WsMessage {
        compression: compression
            .map(|text| {
                text.parse::<WsCompression>()
                    .map_err(|_| bad(id, format!("unknown WebSocket compression {text:?}")))
            })
            .transpose()?,
        wire_len: r.get::<_, Option<i64>>(18)?.map(unsigned),
        seq: unsigned(r.get(0)?),
        direction: direction
            .parse::<WsDirection>()
            .map_err(|_| bad(id, format!("unknown direction {direction:?}")))?,
        opcode: opcode
            .parse::<WsOpcode>()
            .map_err(|_| bad(id, format!("unknown opcode {opcode:?}")))?,
        at: time_of(r.get(3)?),
        payload: ws_payload(r, id, 4, &hash)?,
        provenance: provenance
            .parse::<WsProvenance>()
            .map_err(|_| bad(id, format!("unknown WebSocket provenance {provenance:?}")))?,
        received_payload: received
            .as_deref()
            .map(|hash| ws_payload(r, id, 11, hash))
            .transpose()?,
    })
}

fn ws_payload(r: &Row<'_>, id: FlowId, start: usize, hash: &[u8]) -> Result<Body, QueryError> {
    let completeness_text: String = r.get(start + 3)?;
    let delivery_text: String = r.get(start + 4)?;
    Ok(Body {
        content: BodyRef::Hash(hash_of(id, hash)?),
        captured_len: unsigned(r.get(start + 1)?),
        observed_len: r.get::<_, Option<i64>>(start + 2)?.map(unsigned),
        completeness: completeness(id, &completeness_text)?,
        delivery: delivery(id, &delivery_text, r.get(start + 5)?)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_values_split_and_garbage_is_kept_whole() {
        let a = [0x30, 0x03, 1, 2, 3];
        let b = [0x30, 0x81, 0x02, 9, 9];
        let chain: Vec<u8> = a.iter().chain(&b).copied().collect();
        assert_eq!(
            split_der(&chain),
            vec![CertificateDer(a.to_vec()), CertificateDer(b.to_vec())]
        );
        assert_eq!(
            split_der(&[0x30, 0x09, 1]),
            vec![CertificateDer(vec![0x30, 0x09, 1])]
        );
        assert_eq!(split_der(&[]).len(), 0);
    }
}
