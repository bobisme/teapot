//! The out-of-band labels this project minted and what came of them.
//!
//! The labels and the interactions copied are `oob_labels` and
//! `oob_interactions` (schema version 15; notes/oob-layout.md section 5);
//! the blind checks' sends and verdicts are `oob_sends` and `oob_verdicts`
//! (schema version 16; bn-283t; the verdict words of version 17, bn-76hd).
//! Version 18 (bn-gg3q) keeps every field the server gives about an
//! interaction ([`InteractionRow`]) and every callback name of a label.
//!
//! The project binding: an interaction is written only under a label of
//! this project ([`insert_interaction`] refuses any other), so a project
//! reads only what its own labels caught, even when two projects share a
//! server or a client. Rows are written once: a second copy of the same id
//! changes nothing, and one whose bytes differ is refused
//! ([`OobStoreError::Changed`]).
//!
//! The functions take the connection that writes (the engine runs them on
//! the store writer's connection). Reads work on a read-only connection.
//!
//! Owner: bn-a4rr.

use rusqlite::{Connection, OptionalExtension as _, params};

/// Why a store call failed.
#[derive(Debug, thiserror::Error)]
pub enum OobStoreError {
    /// The label is not one of this project's.
    #[error("the label is not one this project minted")]
    UnknownLabel,
    /// An interaction with this id is stored with other bytes.
    #[error("interaction {0} is stored already with other bytes")]
    Changed(String),
    /// A label with this text is stored already.
    #[error("the label is stored already")]
    LabelExists,
    /// SQLite.
    #[error("oob store: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// A finding's doubt could not be written.
    #[error("a finding's doubt: {0}")]
    Doubt(#[from] crate::findings::FindingError),
    /// bn-bpe4: a finding's detail could not be written again.
    #[error("a finding's detail: {0}")]
    Detail(String),
}

type Result<T> = std::result::Result<T, OobStoreError>;

/// One label row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelRow {
    /// The label.
    pub label: String,
    /// The API origin it was minted on.
    pub server: String,
    /// The pin in force then.
    pub pin: String,
    /// What it is for.
    pub purpose: Option<String>,
    /// The job it is for.
    pub job: Option<u64>,
    /// The check it is for.
    pub check: Option<String>,
    /// The flow it is for.
    pub flow: Option<u64>,
    /// The insertion point it is for.
    pub point: Option<String>,
    /// The HTTP callback URL.
    pub callback_http: String,
    /// bn-gg3q: the callback names the mint answer gave besides it: the
    /// label host's URL, the HTTPS URL and the DNS name (`None` when the
    /// server gave none).
    pub callback_host: Option<String>,
    /// See [`LabelRow::callback_host`].
    pub callback_https: Option<String>,
    /// See [`LabelRow::callback_host`].
    pub callback_dns: Option<String>,
    /// When the server minted it (RFC 3339).
    pub minted_at: String,
    /// When this project recorded it (Unix nanos).
    pub created_at: i64,
    /// bn-283t: the address the server saw the mint request come from.
    pub egress: Option<String>,
    /// bn-283t: the engine's clock just before the mint request (Unix
    /// nanos).
    pub asked_ns: Option<i64>,
    /// bn-283t: the server's clock at the mint (Unix nanos).
    pub server_ns: Option<i64>,
    /// bn-9ys7f: the server's clock when the mint request arrived, its
    /// first byte (Unix nanos).
    pub arrived_ns: Option<i64>,
    /// bn-9ys7f: the server's clock when it made the mint's answer, after
    /// the label was stored (Unix nanos).
    pub replied_ns: Option<i64>,
    /// bn-76hd: the engine's clock just after the mint's answer was read
    /// (Unix nanos).
    pub answered_ns: Option<i64>,
    /// bn-283t: a check's label: the finding a match records (JSON).
    pub blind: Option<String>,
}

/// One interaction row. `raw` is empty when read without it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each flag is its own fact about the interaction, one column each"
)]
pub struct InteractionRow {
    /// The server's id.
    pub id: String,
    /// Its label.
    pub label: String,
    /// When its first byte arrived (RFC 3339, as the server wrote it).
    pub received_at: String,
    /// The same instant, Unix nanos.
    pub received_ns: i64,
    /// `http`, `https` or `dns`.
    pub protocol: String,
    /// The sender's address and port.
    pub source: String,
    /// The listener's address and port.
    pub local: String,
    /// For display.
    pub method: String,
    /// For display.
    pub target: String,
    /// For display.
    pub host: Option<String>,
    /// The head as received.
    pub head: Vec<u8>,
    /// The head was cut.
    pub head_truncated: bool,
    /// The body, chunk framing removed.
    pub body: Vec<u8>,
    /// The body was cut.
    pub body_truncated: bool,
    /// The exact bytes (empty when read without them).
    pub raw: Vec<u8>,
    /// Their length.
    pub raw_len: u64,
    /// Their SHA-256, lowercase hex.
    pub raw_sha256: String,
    /// When this project copied it (Unix nanos).
    pub polled_at: i64,
    /// bn-gg3q: for `https`, the TLS server name the client sent.
    pub sni: Option<String>,
    /// bn-gg3q: for `dns`, the question.
    pub dns: Option<DnsRow>,
    /// bn-gg3q: what the server noticed while matching.
    pub note: Option<String>,
    /// bn-gg3q: an `https` handshake whose SNI carried the label, with no
    /// request after it.
    pub no_request: bool,
    /// bn-gg3q: an `https` handshake whose SNI carried the label, followed
    /// by a request whose `Host` carried no label the server minted.
    pub request_unmatched: bool,
    /// bn-gg3q: the source came over TCP; false for DNS over UDP, whose
    /// source address is a claim; `None` when the server did not say (an
    /// older server): unknown.
    pub source_verified: Option<bool>,
    /// bn-gg3q: the text fields the server cut to their bound
    /// (`teapot_oob::wire::CUT_FIELDS`); empty when none was.
    pub cut: Vec<String>,
}

/// bn-gg3q: the question of a DNS interaction, as the server listed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRow {
    /// The query name in master-file form.
    pub name: String,
    /// The type, as a number.
    pub qtype: u16,
    /// Its mnemonic.
    pub type_name: String,
    /// The class, as a number.
    pub qclass: u16,
    /// `udp` or `tcp`.
    pub transport: String,
}

/// Which stored interactions to read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    /// Only those of labels minted on this server with this pin (API origin and pin, as
    /// [`labels_on`] takes them).
    pub on: Option<(String, String)>,
    /// Only this label's.
    pub label: Option<String>,
    /// Received at or after (Unix nanos).
    pub since_ns: Option<i64>,
    /// Received before (Unix nanos).
    pub until_ns: Option<i64>,
    /// Only these ids (none: all).
    pub ids: Option<Vec<String>>,
}

fn opt_u64(v: Option<i64>) -> Option<u64> {
    v.and_then(|n| u64::try_from(n).ok())
}

fn opt_i64(v: Option<u64>) -> Option<i64> {
    v.and_then(|n| i64::try_from(n).ok())
}

/// Records a label this project minted.
///
/// # Errors
///
/// [`OobStoreError::LabelExists`] for a label stored already, SQLite errors.
pub fn insert_label(conn: &Connection, row: &LabelRow) -> Result<()> {
    let written = conn.execute(
        "INSERT INTO oob_labels (label, server, pin, purpose, job, check_id, flow, point, \
         callback_http, minted_at, created_at, egress, asked_ns, server_ns, blind, \
         answered_ns, callback_host, callback_https, callback_dns, arrived_ns, replied_ns) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, \
         ?18, ?19, ?20, ?21) ON CONFLICT (label) DO NOTHING",
        params![
            row.label,
            row.server,
            row.pin,
            row.purpose,
            opt_i64(row.job),
            row.check,
            opt_i64(row.flow),
            row.point,
            row.callback_http,
            row.minted_at,
            row.created_at,
            row.egress,
            row.asked_ns,
            row.server_ns,
            row.blind,
            row.answered_ns,
            row.callback_host,
            row.callback_https,
            row.callback_dns,
            row.arrived_ns,
            row.replied_ns,
        ],
    )?;
    if written == 0 {
        return Err(OobStoreError::LabelExists);
    }
    Ok(())
}

const LABEL_COLUMNS: &str = "label, server, pin, purpose, job, check_id, flow, point, \
                             callback_http, minted_at, created_at, egress, asked_ns, server_ns, \
                             blind, answered_ns, callback_host, callback_https, callback_dns, \
                             arrived_ns, replied_ns";

fn label_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<LabelRow> {
    Ok(LabelRow {
        label: r.get(0)?,
        server: r.get(1)?,
        pin: r.get(2)?,
        purpose: r.get(3)?,
        job: opt_u64(r.get(4)?),
        check: r.get(5)?,
        flow: opt_u64(r.get(6)?),
        point: r.get(7)?,
        callback_http: r.get(8)?,
        minted_at: r.get(9)?,
        created_at: r.get(10)?,
        egress: r.get(11)?,
        asked_ns: r.get(12)?,
        server_ns: r.get(13)?,
        blind: r.get(14)?,
        answered_ns: r.get(15)?,
        callback_host: r.get(16)?,
        callback_https: r.get(17)?,
        callback_dns: r.get(18)?,
        arrived_ns: r.get(19)?,
        replied_ns: r.get(20)?,
    })
}

/// The label `label`, if this project minted it.
///
/// # Errors
///
/// SQLite errors.
pub fn label(conn: &Connection, label: &str) -> Result<Option<LabelRow>> {
    Ok(conn
        .prepare_cached(&format!(
            "SELECT {LABEL_COLUMNS} FROM oob_labels WHERE label = ?1"
        ))?
        .query_row([label], label_row)
        .optional()?)
}

/// This project's labels minted on `server` with `pin`, oldest first.
///
/// # Errors
///
/// SQLite errors.
pub fn labels_on(conn: &Connection, server: &str, pin: &str) -> Result<Vec<LabelRow>> {
    let rows = conn
        .prepare_cached(&format!(
            "SELECT {LABEL_COLUMNS} FROM oob_labels WHERE server = ?1 AND pin = ?2 \
             ORDER BY created_at, label"
        ))?
        .query_map([server, pin], label_row)?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// bn-76hd: the check labels (with a blind record) of job `job` minted on
/// `server` with `pin`, oldest first: what a scan's end decides.
///
/// # Errors
///
/// SQLite errors.
pub fn job_labels(conn: &Connection, server: &str, pin: &str, job: u64) -> Result<Vec<LabelRow>> {
    let job = opt_i64(Some(job));
    let rows = conn
        .prepare_cached(&format!(
            "SELECT {LABEL_COLUMNS} FROM oob_labels WHERE server = ?1 AND pin = ?2 \
             AND job = ?3 AND blind IS NOT NULL ORDER BY created_at, label"
        ))?
        .query_map(params![server, pin, job], label_row)?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// Writes one interaction under one of this project's labels, once.
/// `Ok(true)`: written now; `Ok(false)`: the same bytes were stored already.
///
/// # Errors
///
/// [`OobStoreError::UnknownLabel`] when its label is not this project's
/// (the project binding: nothing is written), [`OobStoreError::Changed`]
/// when the id is stored with another digest, SQLite errors.
pub fn insert_interaction(conn: &Connection, row: &InteractionRow) -> Result<bool> {
    let ours = conn
        .prepare_cached("SELECT 1 FROM oob_labels WHERE label = ?1")?
        .exists([&row.label])?;
    if !ours {
        return Err(OobStoreError::UnknownLabel);
    }
    // Checked again here, in the write: a poll's earlier look at the id
    // (`held_interaction`) may have raced another poll.
    if let Some(held) = held_interaction(conn, &row.id)? {
        if held.matches(&row.label, &row.raw_sha256, row.raw.len() as u64) {
            return Ok(false);
        }
        return Err(OobStoreError::Changed(row.id.clone()));
    }
    let dns = row.dns.as_ref();
    conn.execute(
        "INSERT INTO oob_interactions (id, label, received_at, received_ns, protocol, source, \
         local, method, target, host, head, head_truncated, body, body_truncated, raw, \
         raw_sha256, polled_at, sni, dns_name, dns_type, dns_type_name, dns_class, \
         dns_transport, note, no_request, request_unmatched, source_verified, cut) VALUES (?1, \
         ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, \
         ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28)",
        params![
            row.id,
            row.label,
            row.received_at,
            row.received_ns,
            row.protocol,
            row.source,
            row.local,
            row.method,
            row.target,
            row.host,
            row.head,
            row.head_truncated,
            row.body,
            row.body_truncated,
            row.raw,
            row.raw_sha256,
            row.polled_at,
            row.sni,
            dns.map(|d| d.name.as_str()),
            dns.map(|d| d.qtype),
            dns.map(|d| d.type_name.as_str()),
            dns.map(|d| d.qclass),
            dns.map(|d| d.transport.as_str()),
            row.note,
            row.no_request,
            row.request_unmatched,
            row.source_verified,
            (!row.cut.is_empty()).then(|| row.cut.join(",")),
        ],
    )?;
    Ok(true)
}

/// What identifies a stored interaction's evidence: its label, and the
/// SHA-256 and length of its raw bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// The label it came to.
    pub label: String,
    /// The SHA-256 of the raw bytes, lowercase hex.
    pub raw_sha256: String,
    /// The length of the raw bytes.
    pub raw_len: u64,
}

impl Held {
    /// Whether a listing of the same id still describes this row: the same
    /// label, digest and length. Anything else is a changed interaction,
    /// never one held already. The one comparison: a poll's look before
    /// it fetches and [`insert_interaction`]'s check in the write both use
    /// it.
    #[must_use]
    pub fn matches(&self, label: &str, raw_sha256: &str, raw_len: u64) -> bool {
        self.label == label && self.raw_sha256 == raw_sha256 && self.raw_len == raw_len
    }
}

/// The stored interaction `id`'s label, digest and length, when it is
/// stored.
///
/// # Errors
///
/// SQLite errors.
pub fn held_interaction(conn: &Connection, id: &str) -> Result<Option<Held>> {
    Ok(conn
        .prepare_cached(
            "SELECT label, raw_sha256, length(raw) FROM oob_interactions WHERE id = ?1",
        )?
        .query_row([id], |r| {
            Ok(Held {
                label: r.get(0)?,
                raw_sha256: r.get(1)?,
                raw_len: opt_u64(r.get(2)?).unwrap_or(0),
            })
        })
        .optional()?)
}

const INTERACTION_COLUMNS: &str = "id, label, received_at, received_ns, protocol, source, local, \
     method, target, host, head, head_truncated, body, body_truncated, length(raw), raw_sha256, \
     polled_at, sni, dns_name, dns_type, dns_type_name, dns_class, dns_transport, note, \
     no_request, request_unmatched, source_verified, cut";

/// How many columns [`INTERACTION_COLUMNS`] names.
const INTERACTION_WIDTH: usize = 28;

fn interaction_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<InteractionRow> {
    interaction_at(r, 0)
}

/// bn-gg3q: the one reader of [`INTERACTION_COLUMNS`], from column `at`
/// on (a join puts the label's columns first).
fn interaction_at(r: &rusqlite::Row<'_>, at: usize) -> rusqlite::Result<InteractionRow> {
    let i = |k: usize| at + k;
    let dns = match r.get::<_, Option<String>>(i(18))? {
        Some(name) => Some(DnsRow {
            name,
            qtype: r.get(i(19))?,
            type_name: r.get(i(20))?,
            qclass: r.get(i(21))?,
            transport: r.get(i(22))?,
        }),
        None => None,
    };
    Ok(InteractionRow {
        id: r.get(i(0))?,
        label: r.get(i(1))?,
        received_at: r.get(i(2))?,
        received_ns: r.get(i(3))?,
        protocol: r.get(i(4))?,
        source: r.get(i(5))?,
        local: r.get(i(6))?,
        method: r.get(i(7))?,
        target: r.get(i(8))?,
        host: r.get(i(9))?,
        head: r.get(i(10))?,
        head_truncated: r.get(i(11))?,
        body: r.get(i(12))?,
        body_truncated: r.get(i(13))?,
        raw: Vec::new(),
        raw_len: opt_u64(r.get(i(14))?).unwrap_or(0),
        raw_sha256: r.get(i(15))?,
        polled_at: r.get(i(16))?,
        sni: r.get(i(17))?,
        dns,
        note: r.get(i(23))?,
        no_request: r.get(i(24))?,
        request_unmatched: r.get(i(25))?,
        source_verified: r.get(i(26))?,
        cut: r
            .get::<_, Option<String>>(i(27))?
            .map_or_else(Vec::new, |c| c.split(',').map(str::to_owned).collect()),
    })
}

/// The interaction `id` with its raw bytes.
///
/// # Errors
///
/// SQLite errors.
pub fn interaction(conn: &Connection, id: &str) -> Result<Option<InteractionRow>> {
    let found = conn
        .prepare_cached(&format!(
            "SELECT {INTERACTION_COLUMNS}, raw FROM oob_interactions WHERE id = ?1"
        ))?
        .query_row([id], |r| {
            let mut row = interaction_row(r)?;
            row.raw = r.get(INTERACTION_WIDTH)?;
            Ok(row)
        })
        .optional()?;
    Ok(found)
}

/// Stored interactions matching `filter`, oldest first, at most `limit`
/// (without raw bytes), and how many matched in all.
///
/// # Errors
///
/// SQLite errors.
pub fn interactions(
    conn: &Connection,
    filter: &Filter,
    limit: usize,
) -> Result<(Vec<InteractionRow>, u64)> {
    let mut clauses = vec!["1 = 1".to_owned()];
    let mut values: Vec<rusqlite::types::Value> = Vec::new();
    if let Some((server, pin)) = &filter.on {
        values.push(server.clone().into());
        values.push(pin.clone().into());
        clauses.push(
            "label IN (SELECT label FROM oob_labels WHERE server = ?1 AND pin = ?2)".to_owned(),
        );
    }
    if let Some(label) = &filter.label {
        values.push(label.clone().into());
        clauses.push(format!("label = ?{}", values.len()));
    }
    if let Some(since) = filter.since_ns {
        values.push(since.into());
        clauses.push(format!("received_ns >= ?{}", values.len()));
    }
    if let Some(until) = filter.until_ns {
        values.push(until.into());
        clauses.push(format!("received_ns < ?{}", values.len()));
    }
    if let Some(ids) = &filter.ids {
        if ids.is_empty() {
            return Ok((Vec::new(), 0));
        }
        let mut marks = Vec::new();
        for id in ids {
            values.push(id.clone().into());
            marks.push(format!("?{}", values.len()));
        }
        clauses.push(format!("id IN ({})", marks.join(", ")));
    }
    let condition = clauses.join(" AND ");
    let total: i64 = conn.query_row(
        &format!("SELECT count(*) FROM oob_interactions WHERE {condition}"),
        rusqlite::params_from_iter(values.iter()),
        |r| r.get(0),
    )?;
    values.push(i64::try_from(limit).unwrap_or(i64::MAX).into());
    let rows = conn
        .prepare(&format!(
            "SELECT {INTERACTION_COLUMNS} FROM oob_interactions WHERE {condition} \
             ORDER BY received_ns, id LIMIT ?{}",
            values.len()
        ))?
        .query_map(rusqlite::params_from_iter(values.iter()), interaction_row)?
        .collect::<rusqlite::Result<_>>()?;
    Ok((rows, opt_u64(Some(total)).unwrap_or(0)))
}

// ---- The blind checks (bn-283t) ------------------------------------------------

/// One send that carried a check's label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendRow {
    /// Its flow.
    pub flow: u64,
    /// bn-2xo4j: when the sender began the write that sent its request
    /// whole, on the engine's clock (Unix nanos), read before its first
    /// byte: the lower bound a callback is `before-send` against. `None`
    /// exactly when `written_ns` is (store v23, a CHECK: both or neither);
    /// a send recorded before v23 takes its `written_ns`, the bound it was
    /// judged with then.
    pub began_ns: Option<i64>,
    /// bn-bpe4: when that write finished, on the engine's clock (Unix
    /// nanos), read after its last byte: where the callback window opens.
    /// `None` when that is not known (store v20; a send recorded before
    /// keeps its admission time).
    pub written_ns: Option<i64>,
}

/// Records that `flow` carried `label`, written from `send.began_ns` to
/// `send.written_ns`. A second record of the same flow changes nothing.
///
/// bn-bpe4: `sent_ns` (store v16), the admission time, is kept as the
/// write time when there is one and as the time of the record otherwise;
/// nothing reads it as a bound.
///
/// # Errors
///
/// [`OobStoreError::UnknownLabel`] when the label is not this project's,
/// SQLite errors.
pub fn insert_send(conn: &Connection, label: &str, send: SendRow, recorded_ns: i64) -> Result<()> {
    let ours = conn
        .prepare_cached("SELECT 1 FROM oob_labels WHERE label = ?1")?
        .exists([label])?;
    if !ours {
        return Err(OobStoreError::UnknownLabel);
    }
    conn.execute(
        "INSERT INTO oob_sends (label, flow, sent_ns, written_ns, began_ns) \
         VALUES (?1, ?2, coalesce(?3, ?4), ?3, ?5) ON CONFLICT (label, flow) DO NOTHING",
        params![
            label,
            opt_i64(Some(send.flow)),
            send.written_ns,
            recorded_ns,
            send.began_ns
        ],
    )?;
    Ok(())
}

/// The sends that carried `label`: those with a write time earliest
/// first, then those without, by flow.
///
/// # Errors
///
/// SQLite errors.
pub fn sends(conn: &Connection, label: &str) -> Result<Vec<SendRow>> {
    let rows = conn
        .prepare_cached(
            "SELECT flow, written_ns, began_ns FROM oob_sends WHERE label = ?1 \
             ORDER BY written_ns IS NULL, written_ns, flow",
        )?
        .query_map([label], |r| {
            Ok(SendRow {
                flow: opt_u64(r.get(0)?).unwrap_or(0),
                written_ns: r.get(1)?,
                began_ns: r.get(2)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// bn-76hd: whether the project holds any interaction of `label` (a
/// control label: something called it).
///
/// # Errors
///
/// SQLite errors.
pub fn called(conn: &Connection, label: &str) -> Result<bool> {
    Ok(conn
        .prepare_cached("SELECT 1 FROM oob_interactions WHERE label = ?1 LIMIT 1")?
        .exists([label])?)
}

/// bn-9ys7f: the findings recorded for the points whose control label is
/// `control`, oldest first: what a control called after them makes
/// doubtful. It reads the `oob_labels_control` index, so its work follows
/// the control's own points, not the project's history.
const CONTROLLED_FINDINGS: &str = "SELECT DISTINCT v.finding FROM oob_labels p JOIN oob_verdicts v ON v.label = p.label \
     WHERE json_extract(p.blind, '$.control') = ?1 AND v.finding IS NOT NULL \
     ORDER BY v.finding";

/// bn-25qzi (review th-2qfx3s): the point label's control, by its key.
const POINT_CONTROL: &str =
    "SELECT json_extract(blind, '$.control') FROM oob_labels WHERE label = ?1";

/// bn-25qzi: the control's doubt source, by its key.
const CONTROL_SOURCE: &str = "SELECT doubt_source FROM oob_labels WHERE label = ?1";

/// bn-25qzi: the doubt source's interaction, by its key.
const SOURCE_DOUBT: &str =
    "SELECT received_at, id, source, source_verified FROM oob_interactions WHERE id = ?1";

/// bn-25qzi: decides a control's doubt source, once: the interaction of
/// its first `control` verdict.
const DECIDE_SOURCE: &str =
    "UPDATE oob_labels SET doubt_source = ?2 WHERE label = ?1 AND doubt_source IS NULL";

/// bn-25qzi: claims a decided control for its search, once.
const CLAIM: &str = "UPDATE oob_labels SET late_checked_ns = ?2 \
     WHERE label = ?1 AND late_checked_ns IS NULL AND doubt_source IS NOT NULL";

/// The statements a verdict's doubt runs besides the one search per
/// control: each reads or writes one row by its key, so their work does
/// not grow with the control's callbacks (the cost test reads them).
#[cfg(test)]
const KEYED: [&str; 5] = [
    POINT_CONTROL,
    CONTROL_SOURCE,
    SOURCE_DOUBT,
    DECIDE_SOURCE,
    CLAIM,
];

/// bn-25qzi: the doubt `control` gives its points' findings: the one its
/// doubt source makes (`oob_labels.doubt_source`, set at the control's
/// first `control` verdict); `None` while it has none. Two reads by key,
/// however many callbacks the control had (review th-2qfx3s).
fn control_doubt(conn: &Connection, control: &str) -> Result<Option<crate::findings::Doubt>> {
    let source: Option<String> = conn
        .prepare_cached(CONTROL_SOURCE)?
        .query_row([control], |r| r.get(0))
        .optional()?
        .flatten();
    let Some(source) = source else {
        return Ok(None);
    };
    Ok(conn
        .prepare_cached(SOURCE_DOUBT)?
        .query_row([&source], |r| {
            Ok(crate::findings::Doubt {
                reason: crate::findings::DOUBT_CONTROL_LATE.to_owned(),
                at: r.get(0)?,
                interaction: r.get(1)?,
                label: control.to_owned(),
                source: r.get(2)?,
                source_verified: r.get(3)?,
                identity: None,
            })
        })
        .optional()?)
}

/// bn-9ys7f: marks every finding of the points `control` controls
/// doubtful, once per control, and returns the findings it marked.
///
/// bn-25qzi: only a control with a doubt source (it has a `control`
/// verdict) is searched, and the doubt is the source's. The first call
/// claims the control (`late_checked_ns` = `at_ns`) and searches; every
/// later call finds the claim and does one keyed write that changes
/// nothing. Once a control is called, a point it controls makes no new
/// finding in this process (its verdict is path-fetch), and one written by
/// another settle checks the control itself ([`judge`]), so one search
/// finds every finding there will be. A finding already doubtful keeps its
/// first doubt. Run it in one transaction, so the claim and the marks are
/// written together.
///
/// # Errors
///
/// SQLite errors, and a doubt that does not fit its column.
pub fn doubt_controlled(conn: &Connection, control: &str, at_ns: i64) -> Result<Vec<i64>> {
    let claimed = conn
        .prepare_cached(CLAIM)?
        .execute(params![control, at_ns])?;
    if claimed == 0 {
        return Ok(Vec::new());
    }
    let Some(doubt) = control_doubt(conn, control)? else {
        return Ok(Vec::new());
    };
    let found: Vec<i64> = conn
        .prepare_cached(CONTROLLED_FINDINGS)?
        .query_map([control], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut marked = Vec::new();
    for id in found {
        if crate::findings::mark_doubt(conn, id, &doubt)? {
            marked.push(id);
        }
    }
    Ok(marked)
}

/// bn-25qzi: marks finding `finding`, of the point label `point`, doubtful
/// when the point's control has a doubt source; whether it marked it. A
/// finding already doubtful keeps its first doubt. Reads by key only.
fn doubt_finding(conn: &Connection, finding: i64, point: &str) -> Result<bool> {
    let control: Option<String> = conn
        .prepare_cached(POINT_CONTROL)?
        .query_row([point], |r| r.get(0))
        .optional()?
        .flatten();
    let Some(control) = control else {
        return Ok(false);
    };
    let Some(doubt) = control_doubt(conn, &control)? else {
        return Ok(false);
    };
    Ok(crate::findings::mark_doubt(conn, finding, &doubt)?)
}

/// The query of [`unclaimed_controls`] for the labels `job_clause` keeps.
fn unclaimed_sql(job_clause: &str) -> String {
    format!(
        "SELECT l.label FROM oob_labels l \
         WHERE l.doubt_source IS NOT NULL AND l.late_checked_ns IS NULL \
         AND l.server = ?1 AND l.pin = ?2 AND {job_clause} ORDER BY l.label LIMIT ?4"
    )
}

/// bn-25qzi: at most `limit` called controls whose points' findings were
/// never searched.
///
/// They are the control labels of this project's check labels on
/// `server` with `pin` (of `jobs`) with a doubt source and no claim. Store
/// v21 gives a control its source from its earliest `control` verdict and
/// keeps its claim, so these are the controls an older build judged and
/// then stopped before it searched. Read through the partial index
/// `oob_labels_unpropagated`, which holds only them.
///
/// # Errors
///
/// SQLite errors.
pub fn unclaimed_controls(
    conn: &Connection,
    server: &str,
    pin: &str,
    jobs: Jobs,
    limit: usize,
) -> Result<Vec<String>> {
    let (job_clause, job) = jobs_clause(jobs);
    let rows = conn
        .prepare_cached(&unclaimed_sql(job_clause))?
        .query_map(
            params![server, pin, job, i64::try_from(limit).unwrap_or(i64::MAX)],
            |r| r.get(0),
        )?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// bn-25qzi (review th-1omtp1): searches at most `limit` unsearched
/// controls.
///
/// It runs [`doubt_controlled`] on the first `limit` of the
/// [`unclaimed_controls`] and returns the findings it marked. The rest stay
/// unclaimed in the store, so a later call goes on with them.
///
/// # Errors
///
/// SQLite errors, and a doubt that does not fit its column.
pub fn doubt_unclaimed(
    conn: &Connection,
    server: &str,
    pin: &str,
    jobs: Jobs,
    at_ns: i64,
    limit: usize,
) -> Result<Vec<i64>> {
    let mut marked = Vec::new();
    for control in unclaimed_controls(conn, server, pin, jobs, limit)? {
        marked.extend(doubt_controlled(conn, &control, at_ns)?);
    }
    Ok(marked)
}

// ---- bn-3gsw1: the identity brackets ---------------------------------------------

/// bn-3gsw1: a probe that read a principal.
pub const PROBE_READ: &str = "read";
/// bn-3gsw1: a probe that got no usable answer.
pub const PROBE_FAILED: &str = "failed";
/// bn-3gsw1: a probe whose answer did not hold the principal.
pub const PROBE_UNREAD: &str = "unread";

/// bn-3gsw1: what one identity probe read (a side of a [`Bracket`]).
///
/// `digest` is the full SHA-256 of the principal read, salted by the scan
/// job (`teapot_core::session::principal_digest`), never the name; it is
/// compared and never shown.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IdentityProbe {
    /// [`PROBE_READ`], [`PROBE_FAILED`] or [`PROBE_UNREAD`].
    pub outcome: String,
    /// The digest of the principal read (`read` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    /// What failed, in words (`failed` and `unread`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    /// The answer's status, when there was one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// The probe's flow, when one was written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<u64>,
    /// When it was answered or failed (RFC 3339, the engine's clock).
    pub at: String,
}

/// bn-3gsw1: the identity bracket of one send that carried a label
/// (`oob_sends.identity`, store v22): the probe right before the send and
/// the one right after it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Bracket {
    /// The session the scan sent as.
    pub session: String,
    /// Read right before the send (possibly the one after the send before,
    /// when nothing else of the job went between).
    pub before: IdentityProbe,
    /// Read right after it.
    pub after: IdentityProbe,
}

impl Bracket {
    /// The doubt this bracket gives a finding of send `send`'s label, if
    /// any: the probe before failed or read no name, then the probe after,
    /// then two digests that differ. `None` when both read one principal.
    #[must_use]
    pub fn doubt(&self, send: u64) -> Option<crate::findings::Doubt> {
        use crate::findings::{
            DOUBT_IDENTITY_UNREAD, DOUBT_PROBE_FAILED, DOUBT_SESSION_DRIFT, Doubt, IdentityDoubt,
        };
        let make = |reason: &str, probe: Option<&str>, about: &IdentityProbe| Doubt {
            reason: reason.to_owned(),
            at: about.at.clone(),
            interaction: String::new(),
            label: String::new(),
            source: String::new(),
            source_verified: None,
            identity: Some(IdentityDoubt {
                session: self.session.clone(),
                probe: probe.map(str::to_owned),
                why: probe.and_then(|_| about.why.clone()),
                send: Some(send),
                flow: about.flow,
            }),
        };
        let judged = |probe: &IdentityProbe, which: &str| match probe.outcome.as_str() {
            PROBE_READ if probe.digest.is_some() => None,
            PROBE_UNREAD => Some(make(DOUBT_IDENTITY_UNREAD, Some(which), probe)),
            _ => Some(make(DOUBT_PROBE_FAILED, Some(which), probe)),
        };
        judged(&self.before, "before")
            .or_else(|| judged(&self.after, "after"))
            .or_else(|| {
                (self.before.digest != self.after.digest)
                    .then(|| make(DOUBT_SESSION_DRIFT, None, &self.after))
            })
    }
}

/// bn-3gsw1: keeps `bracket` with the send of `flow` that carried `label`,
/// once: false when the send is not recorded or has its bracket already.
///
/// # Errors
///
/// SQLite errors, and a bracket that does not fit its column.
pub fn bracket_send(conn: &Connection, label: &str, flow: u64, bracket: &Bracket) -> Result<bool> {
    let text = serde_json::to_string(bracket).map_err(|e| OobStoreError::Detail(e.to_string()))?;
    let n = conn
        .prepare_cached(
            "UPDATE oob_sends SET identity = ?3 WHERE label = ?1 AND flow = ?2 AND identity IS NULL",
        )?
        .execute(params![label, opt_i64(Some(flow)), text])?;
    Ok(n > 0)
}

/// bn-3gsw1: the doubt the brackets of `label`'s sends give its finding:
/// the first that gives one, in the order of [`sends`]. `None` when none
/// does, and when no send of it has a bracket (its scan had no probe).
///
/// # Errors
///
/// SQLite errors, and a bracket that does not read.
pub fn label_doubt(conn: &Connection, label: &str) -> Result<Option<crate::findings::Doubt>> {
    let rows: Vec<(u64, String)> = conn
        .prepare_cached(
            "SELECT flow, identity FROM oob_sends WHERE label = ?1 AND identity IS NOT NULL \
             ORDER BY written_ns IS NULL, written_ns, flow",
        )?
        .query_map([label], |r| {
            Ok((opt_u64(r.get(0)?).unwrap_or(0), r.get(1)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    for (flow, text) in rows {
        let bracket: Bracket =
            serde_json::from_str(&text).map_err(|e| OobStoreError::Detail(e.to_string()))?;
        if let Some(doubt) = bracket.doubt(flow) {
            return Ok(Some(doubt));
        }
    }
    Ok(None)
}

/// bn-76hd: how many interactions of ended scans' check labels have no
/// verdict yet.
///
/// The labels are this project's on `server` with `pin`. They are pending
/// ones (their window and the server's storage delay have not passed) and
/// ones no poll has judged (`teapot oob status`).
///
/// # Errors
///
/// SQLite errors.
pub fn undecided(conn: &Connection, server: &str, pin: &str) -> Result<u64> {
    let n: i64 = conn
        .prepare_cached(
            "SELECT count(*) FROM oob_interactions i JOIN oob_labels l ON l.label = i.label \
             WHERE l.server = ?1 AND l.pin = ?2 AND l.blind IS NOT NULL AND l.job IS NOT NULL \
             AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.id = l.job AND j.state = 'running') \
             AND NOT EXISTS (SELECT 1 FROM oob_verdicts v WHERE v.interaction = i.id)",
        )?
        .query_row(params![server, pin], |r| r.get(0))?;
    Ok(u64::try_from(n).unwrap_or(0))
}

/// Which check labels' interactions to judge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Jobs {
    /// Only the labels of this job (a scan at its end).
    Only(u64),
    /// The labels of every job that is not running (a later poll): a running
    /// scan judges its own labels when it ends.
    Ended,
}

/// The SQL that keeps the labels `l` of `jobs`, and its parameter `?3`.
fn jobs_clause(jobs: Jobs) -> (&'static str, Option<i64>) {
    match jobs {
        Jobs::Only(job) => ("l.job = ?3", opt_i64(Some(job))),
        Jobs::Ended => (
            "l.job IS NOT NULL AND ?3 IS NULL AND NOT EXISTS \
             (SELECT 1 FROM jobs j WHERE j.id = l.job AND j.state = 'running')",
            None,
        ),
    }
}

/// The interactions of this project's check labels on `server` with `pin`
/// that have no verdict yet, oldest first, at most `limit`, each with its
/// label.
///
/// bn-76hd: with `after`, only those later in that order than the
/// interaction it names (`received_ns`, `id`): a settle that leaves an
/// interaction pending reads on past it.
///
/// # Errors
///
/// SQLite errors.
pub fn unjudged(
    conn: &Connection,
    server: &str,
    pin: &str,
    jobs: Jobs,
    after: Option<(i64, &str)>,
    limit: usize,
) -> Result<Vec<(LabelRow, InteractionRow)>> {
    let (job_clause, job) = jobs_clause(jobs);
    let label_columns: String = LABEL_COLUMNS
        .split(',')
        .map(|c| format!("l.{}", c.trim()))
        .collect::<Vec<_>>()
        .join(", ");
    let interaction_columns: String = INTERACTION_COLUMNS
        .split(", ")
        .map(|c| {
            if c.starts_with("length(") {
                "length(i.raw)".to_owned()
            } else {
                format!("i.{}", c.trim())
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "SELECT {label_columns}, {interaction_columns} FROM oob_interactions i \
         JOIN oob_labels l ON l.label = i.label \
         WHERE l.server = ?1 AND l.pin = ?2 AND l.blind IS NOT NULL AND {job_clause} \
         AND NOT EXISTS (SELECT 1 FROM oob_verdicts v WHERE v.interaction = i.id) \
         AND (?5 IS NULL OR (i.received_ns, i.id) > (?5, ?6)) \
         ORDER BY i.received_ns, i.id LIMIT ?4"
    );
    let (after_ns, after_id) = after.map_or((None, None), |(ns, id)| (Some(ns), Some(id)));
    let n = LABEL_COLUMNS.split(',').count();
    let rows = conn
        .prepare(&sql)?
        .query_map(
            params![
                server,
                pin,
                job,
                i64::try_from(limit).unwrap_or(i64::MAX),
                after_ns,
                after_id
            ],
            |r| {
                let label = label_row(r)?;
                let interaction = interaction_at(r, n)?;
                Ok((label, interaction))
            },
        )?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// The verdict on one interaction of a check's label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerdictRow {
    /// The interaction.
    pub interaction: String,
    /// Its label.
    pub label: String,
    /// `finding`, `source-excluded`, `before-send`, `after-window`,
    /// `no-send`, `unknown-source`, `path-fetch`, `control` or
    /// `no-control` (`teapot_engine::oob_blind::Verdict`).
    pub verdict: String,
    /// The finding it recorded.
    pub finding: Option<i64>,
    /// A poll after the scan's end matched it.
    pub late: bool,
    /// When (Unix nanos).
    pub at: i64,
}

/// What [`judge`] marked doubtful with a verdict it wrote.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Judged {
    /// Findings marked `control-late` (the control's doubt).
    pub doubted: Vec<i64>,
    /// bn-3gsw1: the verdict's finding, when the identity brackets of its
    /// label's sends marked it ([`label_doubt`]).
    pub identity: Option<i64>,
}

/// Writes a verdict once. `Ok(false)`: the interaction had one already
/// (another poll judged it first), and nothing changed.
///
/// [`judge`], without the findings it marked.
///
/// # Errors
///
/// As [`judge`].
pub fn insert_verdict(conn: &Connection, row: &VerdictRow) -> Result<bool> {
    Ok(judge(conn, row)?.is_some())
}

/// bn-25qzi: writes a verdict once, with the doubt it implies.
///
/// It returns the findings it marked doubtful; `None` when the interaction
/// had a verdict already (another settle judged it first) and nothing
/// changed.
///
/// The one place a late control's doubt is written (module docs of
/// `teapot_engine::oob_blind`, "Deciding"): a finding whose point's control
/// has an interaction judged `control` is doubtful, whichever was written
/// first and in whichever process. Both writes take this path, in the
/// caller's transaction, so the later of the two sees the earlier:
///
/// - a `control` verdict decides the control's doubt source when it has
///   none (`oob_labels.doubt_source`: this, the first, interaction) and
///   marks the findings of the control's points ([`doubt_controlled`],
///   once per control);
/// - a verdict that names a finding (`finding`) marks it when the point's
///   control has a doubt source.
///
/// bn-3gsw1: a verdict that names a finding first marks it with the doubt
/// the identity brackets of its label's sends give ([`label_doubt`]): that
/// doubt is fixed when the finding is decided (the sends are recorded), so
/// it is written with the finding, in the same transaction, by this one
/// path. A finding keeps its first doubt, so a late control's doubt does
/// not replace it, nor the other way round.
///
/// Review th-2qfx3s: besides the one search per control, every statement
/// reads or writes one row by its key, so a control called 100,000 times
/// costs each later verdict the same as the second.
///
/// # Errors
///
/// SQLite errors (an interaction or label the project does not hold is
/// refused by the foreign keys), and a doubt that does not fit its column.
pub fn judge(conn: &Connection, row: &VerdictRow) -> Result<Option<Judged>> {
    let written = conn
        .prepare_cached(
            "INSERT INTO oob_verdicts (interaction, label, verdict, finding, late, at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT (interaction) DO NOTHING",
        )?
        .execute(params![
            row.interaction,
            row.label,
            row.verdict,
            row.finding,
            row.late,
            row.at
        ])?;
    if written != 1 {
        return Ok(None);
    }
    let mut judged = Judged::default();
    if let Some(finding) = row.finding {
        if let Some(doubt) = label_doubt(conn, &row.label)?
            && crate::findings::mark_doubt(conn, finding, &doubt)?
        {
            judged.identity = Some(finding);
        }
        if doubt_finding(conn, finding, &row.label)? {
            judged.doubted.push(finding);
        }
    }
    if row.verdict == VERDICT_CONTROL {
        // The first `control` verdict decides the control's doubt; a later
        // one finds it decided and claimed: two keyed writes that change
        // nothing.
        conn.prepare_cached(DECIDE_SOURCE)?
            .execute(params![row.label, row.interaction])?;
        judged
            .doubted
            .extend(doubt_controlled(conn, &row.label, row.at)?);
    }
    Ok(Some(judged))
}

/// The verdict word of an interaction of a control label.
pub const VERDICT_CONTROL: &str = "control";

/// bn-bpe4: adds interaction `entry` (an object with its `id`) to the
/// detail of blind finding `finding`.
///
/// `interaction_count` grows by one and, while `interactions` holds fewer
/// than `keep`, `entry` is appended. Nothing changes when the list already holds an entry with its id (the
/// finding was made from it), when the finding is gone, or when its detail
/// has no list (the recorder cut it whole). A detail from before store v20
/// (one `interaction`) becomes a list of it, counted once. Returns whether
/// the detail changed.
///
/// Called once per interaction, in the write of its verdict, so an
/// interaction is counted once however many collections judged it.
///
/// # Errors
///
/// SQLite errors; a detail that is not JSON.
pub fn keep_interaction(
    conn: &Connection,
    finding: i64,
    entry: &serde_json::Value,
    keep: usize,
) -> Result<bool> {
    use serde_json::Value;
    let detail: Option<String> = conn
        .prepare_cached("SELECT detail FROM findings WHERE id = ?1")?
        .query_row([finding], |r| r.get(0))
        .optional()?;
    let Some(detail) = detail else {
        return Ok(false);
    };
    let Ok(Value::Object(mut detail)) = serde_json::from_str::<Value>(&detail) else {
        return Ok(false);
    };
    if !detail.contains_key("interactions") {
        let Some(old) = detail.remove("interaction") else {
            return Ok(false);
        };
        detail.insert("interactions".to_owned(), Value::Array(vec![old]));
        detail.insert("interaction_count".to_owned(), Value::from(1_u64));
    }
    let Some(Value::Array(list)) = detail.get("interactions") else {
        return Ok(false);
    };
    let id = entry.get("id");
    if id.is_some() && list.iter().any(|kept| kept.get("id") == id) {
        return Ok(false);
    }
    let held = list.len() as u64;
    let count = detail
        .get("interaction_count")
        .and_then(Value::as_u64)
        .unwrap_or(held)
        .saturating_add(1);
    if let Some(Value::Array(list)) = detail.get_mut("interactions")
        && list.len() < keep
    {
        list.push(entry.clone());
    }
    detail.insert("interaction_count".to_owned(), Value::from(count));
    let text = serde_json::to_string(&Value::Object(detail))
        .map_err(|e| OobStoreError::Detail(e.to_string()))?;
    conn.execute(
        "UPDATE findings SET detail = ?2 WHERE id = ?1",
        params![finding, text],
    )?;
    Ok(true)
}

/// The verdicts on `label`'s interactions, in the order they were written.
///
/// # Errors
///
/// SQLite errors.
pub fn verdicts(conn: &Connection, label: &str) -> Result<Vec<VerdictRow>> {
    let rows = conn
        .prepare_cached(
            "SELECT interaction, label, verdict, finding, late, at FROM oob_verdicts \
             WHERE label = ?1 ORDER BY at, interaction",
        )?
        .query_map([label], |r| {
            Ok(VerdictRow {
                interaction: r.get(0)?,
                label: r.get(1)?,
                verdict: r.get(2)?,
                finding: r.get(3)?,
                late: r.get(4)?,
                at: r.get(5)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Connection {
        let mut conn = Connection::open_in_memory().expect("open");
        conn.pragma_update(None, "foreign_keys", true).expect("fk");
        crate::schema::migrate(&mut conn).expect("migrate");
        conn
    }

    fn label_row(label: &str) -> LabelRow {
        LabelRow {
            label: label.to_owned(),
            server: "https://127.0.0.1:8443".to_owned(),
            pin: format!("sha256:{}", "a".repeat(64)),
            purpose: Some("ssrf".to_owned()),
            job: Some(3),
            check: Some("ssrf.blind".to_owned()),
            flow: None,
            point: Some("p1:query:url".to_owned()),
            callback_http: format!("http://127.0.0.1:80/{label}/"),
            minted_at: "2026-12-15T10:00:00.000001Z".to_owned(),
            created_at: 1,
            egress: None,
            asked_ns: None,
            server_ns: None,
            arrived_ns: None,
            replied_ns: None,
            answered_ns: None,
            blind: None,
            callback_host: None,
            callback_https: None,
            callback_dns: None,
        }
    }

    fn interaction_row(id: &str, label: &str, raw: &[u8], at: i64) -> InteractionRow {
        InteractionRow {
            id: id.to_owned(),
            label: label.to_owned(),
            received_at: "2026-12-15T10:00:01.000002Z".to_owned(),
            received_ns: at,
            protocol: "http".to_owned(),
            source: "127.0.0.2:5000".to_owned(),
            local: "127.0.0.1:80".to_owned(),
            method: "GET".to_owned(),
            target: format!("/{label}/"),
            host: None,
            head: raw.to_vec(),
            head_truncated: false,
            body: Vec::new(),
            body_truncated: false,
            raw: raw.to_vec(),
            raw_len: raw.len() as u64,
            // Stands in for the digest: the store compares, never computes.
            raw_sha256: format!("{:064x}", raw.len()),
            polled_at: 2,
            sni: None,
            dns: None,
            note: None,
            no_request: false,
            request_unmatched: false,
            source_verified: Some(true),
            cut: Vec::new(),
        }
    }

    const L1: &str = "abcdefghijklmnopqrstuvwxyz";
    const L2: &str = "zyxwvutsrqponmlkjihgfedcba";
    const ID1: &str = "01JFZ0000000000000000000A1";
    const ID2: &str = "01JFZ0000000000000000000A2";

    #[test]
    fn an_interaction_is_written_once_and_only_under_a_label_of_the_project() {
        let conn = db();
        insert_label(&conn, &label_row(L1)).expect("label");
        assert!(matches!(
            insert_label(&conn, &label_row(L1)),
            Err(OobStoreError::LabelExists)
        ));
        let raw = b"GET /x/ HTTP/1.1\r\n\r\n\xff\x00";
        assert!(insert_interaction(&conn, &interaction_row(ID1, L1, raw, 10)).expect("new"));
        assert!(!insert_interaction(&conn, &interaction_row(ID1, L1, raw, 10)).expect("again"));
        assert!(matches!(
            insert_interaction(&conn, &interaction_row(ID1, L1, b"other", 10)),
            Err(OobStoreError::Changed(_))
        ));
        assert!(matches!(
            insert_interaction(&conn, &interaction_row(ID2, L2, raw, 11)),
            Err(OobStoreError::UnknownLabel)
        ));
        let got = interaction(&conn, ID1).expect("read").expect("there");
        assert_eq!(got.raw, raw);
        assert_eq!(got.raw_len, raw.len() as u64);
        let (rows, total) = interactions(&conn, &Filter::default(), 10).expect("list");
        assert_eq!((rows.len(), total), (1, 1));
        assert_eq!(rows[0].raw.len(), 0);
        assert_eq!(
            labels_on(&conn, "https://127.0.0.1:8443", &label_row(L1).pin)
                .expect("on")
                .len(),
            1
        );
        assert_eq!(
            labels_on(&conn, "https://127.0.0.1:9", &label_row(L1).pin)
                .expect("on")
                .len(),
            0
        );
    }

    /// bn-2hja8: another server's rows neither count nor take a place in the limit.
    #[test]
    fn a_limit_counts_only_the_interactions_of_the_server_asked_for() {
        let conn = db();
        let mut other_server = label_row(L2);
        other_server.server = "https://127.0.0.1:9".to_owned();
        insert_label(&conn, &label_row(L1)).expect("label");
        insert_label(&conn, &other_server).expect("label");
        for n in 0..5_u8 {
            let id = format!("01JFZ0000000000000000000B{n}");
            let row = interaction_row(&id, L2, &[n], i64::from(n));
            insert_interaction(&conn, &row).expect("theirs");
        }
        insert_interaction(&conn, &interaction_row(ID1, L1, b"ours", 100)).expect("ours");

        let ids = |server: &str, pin: &str, label: Option<&str>| {
            let filter = Filter {
                on: Some((server.to_owned(), pin.to_owned())),
                label: label.map(str::to_owned),
                since_ns: Some(0),
                ..Filter::default()
            };
            let (rows, matched) = interactions(&conn, &filter, 2).expect("list");
            let ids: Vec<String> = rows.into_iter().map(|row| row.id).collect();
            (ids, matched)
        };
        let ours = label_row(L1);
        let one = (vec![ID1.to_owned()], 1);
        assert_eq!(ids(&ours.server, &ours.pin, None), one);
        assert_eq!(ids(&ours.server, &ours.pin, Some(L1)), one);
        assert_eq!(ids(&ours.server, &ours.pin, Some(L2)), (Vec::new(), 0));
        assert_eq!(ids(&ours.server, "sha256:other", None), (Vec::new(), 0));
        let (theirs, matched) = ids(&other_server.server, &other_server.pin, None);
        assert_eq!((theirs.len(), matched), (2, 5), "a limit still says so");
    }

    /// bn-a4rr review th-2btivc: a stored id is held only when its label,
    /// digest and length all still match; the write refuses the rest.
    #[test]
    fn a_stored_id_is_held_only_when_label_digest_and_length_match() {
        let conn = db();
        insert_label(&conn, &label_row(L1)).expect("label");
        insert_label(&conn, &label_row(L2)).expect("label");
        let raw = b"GET /x/ HTTP/1.1\r\n\r\n";
        let row = interaction_row(ID1, L1, raw, 10);
        assert!(insert_interaction(&conn, &row).expect("new"));
        let held = held_interaction(&conn, ID1).expect("read").expect("held");
        assert!(held.matches(L1, &row.raw_sha256, raw.len() as u64));
        assert!(
            !held.matches(L2, &row.raw_sha256, raw.len() as u64),
            "another label"
        );
        assert!(
            !held.matches(L1, &"0".repeat(64), raw.len() as u64),
            "another digest"
        );
        assert!(!held.matches(L1, &row.raw_sha256, 1), "another length");
        assert_eq!(held_interaction(&conn, ID2).expect("read"), None);
        // The write's own check: the same id under another owned label.
        assert!(matches!(
            insert_interaction(&conn, &interaction_row(ID1, L2, raw, 10)),
            Err(OobStoreError::Changed(_))
        ));
        let got = interaction(&conn, ID1).expect("read").expect("there");
        assert_eq!(got.label, L1, "nothing was overwritten");
    }

    #[test]
    fn windows_are_since_inclusive_and_until_exclusive() {
        let conn = db();
        insert_label(&conn, &label_row(L1)).expect("label");
        insert_interaction(&conn, &interaction_row(ID1, L1, b"a", 10)).expect("1");
        insert_interaction(&conn, &interaction_row(ID2, L1, b"b", 20)).expect("2");
        let ids = |f: Filter| {
            interactions(&conn, &f, 10)
                .expect("list")
                .0
                .into_iter()
                .map(|r| r.id)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            ids(Filter {
                since_ns: Some(10),
                until_ns: Some(20),
                ..Filter::default()
            }),
            [ID1]
        );
        assert_eq!(
            ids(Filter {
                since_ns: Some(11),
                ..Filter::default()
            }),
            [ID2]
        );
        assert_eq!(
            ids(Filter {
                label: Some(L2.into()),
                ..Filter::default()
            }),
            Vec::<String>::new()
        );
        assert_eq!(
            ids(Filter {
                ids: Some(vec![ID2.into()]),
                ..Filter::default()
            }),
            [ID2]
        );
        let (rows, total) = interactions(&conn, &Filter::default(), 1).expect("cut");
        assert_eq!((rows.len(), total), (1, 2));
    }

    /// bn-283t: a check label's interactions are judged once each; a poll
    /// judges only labels whose job is not running; sends are the label's
    /// own and earliest first.
    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one store followed through every stage of judging"
    )]
    fn check_labels_are_judged_once_and_only_after_their_job_ends() {
        let conn = db();
        conn.execute_batch(
            "INSERT INTO jobs (id, kind, state, instance, started_at) \
             VALUES (3, 'scan', 'running', 'e1', 1)",
        )
        .expect("job");
        let mut blind = label_row(L1);
        blind.blind = Some("{}".to_owned());
        blind.egress = Some("127.0.0.1".to_owned());
        insert_label(&conn, &blind).expect("blind label");
        // A label `oob mint` made is never judged.
        insert_label(&conn, &label_row(L2)).expect("plain label");
        insert_send(
            &conn,
            L1,
            SendRow {
                flow: 9,
                began_ns: Some(20),
                written_ns: Some(20),
            },
            0,
        )
        .expect("send");
        insert_send(
            &conn,
            L1,
            SendRow {
                flow: 8,
                began_ns: Some(10),
                written_ns: Some(10),
            },
            0,
        )
        .expect("send");
        insert_send(
            &conn,
            L1,
            SendRow {
                flow: 8,
                began_ns: Some(10),
                written_ns: Some(10),
            },
            0,
        )
        .expect("again");
        assert!(matches!(
            insert_send(
                &conn,
                "a".repeat(26).as_str(),
                SendRow {
                    flow: 1,
                    began_ns: Some(1),
                    written_ns: Some(1)
                },
                0
            ),
            Err(OobStoreError::UnknownLabel)
        ));
        assert_eq!(
            sends(&conn, L1).expect("sends"),
            [
                SendRow {
                    flow: 8,
                    began_ns: Some(10),
                    written_ns: Some(10)
                },
                SendRow {
                    flow: 9,
                    began_ns: Some(20),
                    written_ns: Some(20)
                }
            ]
        );
        insert_interaction(&conn, &interaction_row(ID1, L1, b"a", 30)).expect("1");
        insert_interaction(&conn, &interaction_row(ID2, L2, b"b", 30)).expect("2");
        let server = blind.server.clone();
        let pin = blind.pin;
        let ids = |jobs| {
            unjudged(&conn, &server, &pin, jobs, None, 10)
                .expect("unjudged")
                .into_iter()
                .map(|(l, i)| (l.label, i.id))
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(Jobs::Only(3)), [(L1.to_owned(), ID1.to_owned())]);
        assert_eq!(ids(Jobs::Ended), [], "job 3 is running");
        conn.execute_batch("UPDATE jobs SET state = 'completed' WHERE id = 3")
            .expect("ended");
        assert_eq!(ids(Jobs::Ended), [(L1.to_owned(), ID1.to_owned())]);
        // bn-76hd: a settle reads on past an interaction it left pending,
        // and the status counts what no settle has judged.
        let after = |at: (i64, &str)| {
            unjudged(&conn, &server, &pin, Jobs::Ended, Some(at), 10)
                .expect("unjudged")
                .len()
        };
        assert_eq!(after((30, ID1)), 0);
        assert_eq!(after((29, ID1)), 1);
        assert_eq!(after((30, "01JFZ0000000000000000000A0")), 1);
        assert_eq!(undecided(&conn, &server, &pin).expect("undecided"), 1);
        // bn-76hd: a label with an interaction was called; one without was not.
        assert!(called(&conn, L1).expect("called"));
        assert!(!called(&conn, &"z".repeat(26)).expect("called"));
        let verdict = VerdictRow {
            interaction: ID1.to_owned(),
            label: L1.to_owned(),
            verdict: "source-excluded".to_owned(),
            finding: None,
            late: true,
            at: 40,
        };
        assert!(insert_verdict(&conn, &verdict).expect("verdict"));
        let mut other = verdict.clone();
        other.verdict = "finding".to_owned();
        assert!(!insert_verdict(&conn, &other).expect("once"));
        assert_eq!(verdicts(&conn, L1).expect("read"), [verdict]);
        assert_eq!(ids(Jobs::Ended), [], "judged");
        assert_eq!(undecided(&conn, &server, &pin).expect("undecided"), 0);
    }

    /// A name of 26 characters from `alphabet` (32 of them) for `n`.
    fn name(n: u128, alphabet: &[u8; 32]) -> String {
        (0..26u32)
            .rev()
            .map(|k| char::from(alphabet[((n >> (5 * k)) & 31) as usize]))
            .collect()
    }

    fn label_name(n: u128) -> String {
        name(n, b"abcdefghijklmnopqrstuvwxyz234567")
    }

    fn interaction_id(n: u128) -> String {
        name(n, b"0123456789ABCDEFGHJKMNPQRSTVWXYZ")
    }

    /// A point label of `control` with one interaction judged a finding.
    fn judged_point(conn: &Connection, n: u128, control: &str, finding: i64) {
        let mut point = label_row(&label_name(n));
        point.blind = Some(serde_json::json!({ "control": control }).to_string());
        insert_label(conn, &point).expect("point");
        let id = interaction_id(n);
        insert_interaction(
            conn,
            &interaction_row(&id, &point.label, b"GET / HTTP/1.1", 10),
        )
        .expect("interaction");
        let verdict = VerdictRow {
            interaction: id,
            label: point.label,
            verdict: "finding".to_owned(),
            finding: Some(finding),
            late: false,
            at: 20,
        };
        assert!(insert_verdict(conn, &verdict).expect("verdict"));
    }

    fn plan(conn: &Connection, sql: &str, params: impl rusqlite::Params) -> Vec<String> {
        conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .expect("plan")
            .query_map(params, |r| r.get(3))
            .expect("plan rows")
            .collect::<rusqlite::Result<_>>()
            .expect("plan rows")
    }

    /// bn-25qzi: the settle's list of called controls never searched reads
    /// the partial index that holds only them (`oob_labels_unpropagated`),
    /// and every other statement of a verdict's doubt reads or writes one
    /// row by its key: no scan, no sort (review th-2qfx3s).
    #[test]
    fn the_doubts_statements_read_by_key_and_the_unsearched_by_their_index() {
        let conn = db();
        for jobs in [Jobs::Ended, Jobs::Only(3)] {
            let (clause, job) = jobs_clause(jobs);
            let plan = plan(&conn, &unclaimed_sql(clause), params!["s", "p", job, 10]);
            assert!(
                plan.iter().any(|d| d.contains("oob_labels_unpropagated")),
                "{jobs:?}: {plan:?}"
            );
            assert!(
                plan.iter()
                    .filter(|d| d.starts_with("SCAN"))
                    .all(|d| d.contains("oob_labels_unpropagated")),
                "{jobs:?}: {plan:?}"
            );
        }
        for sql in KEYED {
            let bound = if sql.contains("?2") { 2 } else { 1 };
            let plan = plan(
                &conn,
                sql,
                rusqlite::params_from_iter(["a", "b"].into_iter().take(bound)),
            );
            assert!(
                plan.iter().all(|d| d.starts_with("SEARCH")
                    && (d.contains("PRIMARY KEY") || d.contains("sqlite_autoindex"))),
                "{sql}: {plan:?}"
            );
        }
    }

    /// bn-25qzi (review th-2qfx3s): the VM steps of the keyed statements
    /// ([`KEYED`]) since the last call.
    fn keyed_steps(conn: &Connection) -> i32 {
        use rusqlite::StatementStatus;
        KEYED
            .iter()
            .map(|sql| {
                conn.prepare_cached(sql)
                    .expect("cached")
                    .reset_status(StatementStatus::VmStep)
            })
            .sum()
    }

    /// A finding row with fingerprint number `n`.
    fn a_finding(conn: &Connection, n: u32) -> i64 {
        conn.execute(
            "INSERT INTO findings (fingerprint, fingerprint_version, check_id, severity, \
             confidence, title, source, shape_key, scheme, host, port, method, template, \
             first_seen_at, last_seen_at) VALUES (?1, 1, 'ssrf.blind', 'high', 'firm', 't', \
             'active', 's', 'http', 'h', 80, 'GET', '/', 1, 1)",
            [format!("f1-{n:0>32x}")],
        )
        .expect("a finding");
        conn.last_insert_rowid()
    }

    /// The finding verdict of point label `n`'s callback (id `n`), with
    /// `control`: the findings it marked.
    fn finding_verdict(conn: &Connection, n: u128, control: &str, finding: i64) -> Vec<i64> {
        let mut point = label_row(&label_name(n));
        point.blind = Some(serde_json::json!({ "control": control }).to_string());
        insert_label(conn, &point).expect("point");
        let id = interaction_id(n);
        insert_interaction(conn, &interaction_row(&id, &point.label, b"GET", 10))
            .expect("interaction");
        let verdict = VerdictRow {
            interaction: id,
            label: point.label,
            verdict: "finding".to_owned(),
            finding: Some(finding),
            late: false,
            at: 20,
        };
        judge(conn, &verdict)
            .expect("verdict")
            .expect("written")
            .doubted
    }

    /// Review th-2qfx3s, the reviewer's case: one control called many
    /// times. A later control verdict and a finding verdict do the same
    /// work after 10,000 callbacks as after one: the doubt is decided at
    /// the first `control` verdict and read by key.
    #[test]
    fn a_controls_later_verdicts_cost_the_same_however_many_callbacks_came() {
        const CALLBACKS: u128 = 10_000;
        let conn = db();
        let control = label_name(1);
        insert_label(&conn, &label_row(&control)).expect("control");
        assert_eq!(called_control(&conn, &control, 1, 30), Vec::<i64>::new());
        keyed_steps(&conn);
        called_control(&conn, &control, 2, 31);
        let second = keyed_steps(&conn);
        let early = a_finding(&conn, 1);
        assert_eq!(finding_verdict(&conn, 50_000, &control, early), [early]);
        let finding_early = keyed_steps(&conn);
        conn.execute_batch("BEGIN").expect("begin");
        for n in 3..CALLBACKS {
            called_control(&conn, &control, n, 31 + i64::try_from(n).expect("small"));
        }
        conn.execute_batch("COMMIT").expect("commit");
        keyed_steps(&conn);
        called_control(&conn, &control, CALLBACKS, 1_000_000);
        assert_eq!(keyed_steps(&conn), second, "a later control verdict");
        let late = a_finding(&conn, 2);
        assert_eq!(finding_verdict(&conn, 200_000, &control, late), [late]);
        assert_eq!(keyed_steps(&conn), finding_early, "a finding verdict");
        // Both carry the first callback's doubt.
        let source: String = conn
            .query_row(
                "SELECT json_extract(doubt, '$.interaction') FROM findings WHERE id = ?1",
                [late],
                |r| r.get(0),
            )
            .expect("doubt");
        assert_eq!(source, interaction_id(1));
    }

    /// Review th-1omtp1: the search of controls never searched takes at most
    /// its cap per call; the rest stay in the store and a later call goes
    /// on with them.
    #[test]
    fn the_search_of_unsearched_controls_goes_on_past_its_cap() {
        const CONTROLS: u128 = 5;
        let conn = db();
        let label = label_row("x");
        let (server, pin) = (label.server, label.pin);
        let mut findings = Vec::new();
        for n in 0..CONTROLS {
            let control = label_name(10 + n);
            insert_label(&conn, &label_row(&control)).expect("control");
            let finding = a_finding(&conn, u32::try_from(n).expect("small"));
            finding_verdict(&conn, 100 + n, &control, finding);
            findings.push(finding);
            // A control an older build judged and then stopped before its
            // search: a source (store v21 gives it), no claim.
            let id = interaction_id(10 + n);
            insert_interaction(&conn, &interaction_row(&id, &control, b"GET", 30))
                .expect("control interaction");
            conn.execute(
                "INSERT INTO oob_verdicts (interaction, label, verdict, late, at) \
                 VALUES (?1, ?2, 'control', 1, 30)",
                params![id, control],
            )
            .expect("a v20 control verdict");
            conn.execute(
                "UPDATE oob_labels SET doubt_source = ?2 WHERE label = ?1",
                params![control, id],
            )
            .expect("its source");
        }
        let marked =
            |at| doubt_unclaimed(&conn, &server, &pin, Jobs::Only(3), at, 2).expect("doubt");
        let mut all = Vec::new();
        for (call, want) in [2, 2, 1, 0].into_iter().enumerate() {
            let got = marked(40 + i64::try_from(call).expect("small"));
            assert_eq!(got.len(), want, "call {call}: {got:?}");
            all.extend(got);
        }
        all.sort_unstable();
        assert_eq!(all, findings);
        assert_eq!(
            unclaimed_controls(&conn, &server, &pin, Jobs::Only(3), 10).expect("left"),
            Vec::<String>::new()
        );
    }

    /// bn-25qzi: an interaction of `control` (id `n`) judged `control` at
    /// `at`; the findings its verdict marked.
    fn called_control(conn: &Connection, control: &str, n: u128, at: i64) -> Vec<i64> {
        let id = interaction_id(n);
        insert_interaction(conn, &interaction_row(&id, control, b"GET / HTTP/1.1", at))
            .expect("control interaction");
        let verdict = VerdictRow {
            interaction: id,
            label: control.to_owned(),
            verdict: VERDICT_CONTROL.to_owned(),
            finding: None,
            late: true,
            at,
        };
        judge(conn, &verdict)
            .expect("verdict")
            .expect("written")
            .doubted
    }

    /// Review th-1u58og: a control's late check does work bounded by the
    /// control's own points, however much history the project holds and
    /// however many callbacks the control gets. The reviewer's case: 10,000
    /// earlier blind labels, then 1,000 calls for one control. The search
    /// runs once, reads the control index, and steps through no table.
    #[test]
    fn a_controls_late_check_searches_once_and_only_its_own_points() {
        use rusqlite::StatementStatus;
        use rusqlite::trace::{TraceEvent, TraceEventCodes};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        const HISTORY: u128 = 10_000;
        const CALLS: i64 = 1_000;
        let mut conn = db();
        let control = label_name(1);
        conn.execute_batch("BEGIN").expect("begin");
        insert_label(&conn, &label_row(&control)).expect("control");
        conn.execute_batch(
            "INSERT INTO findings (fingerprint, fingerprint_version, check_id, severity, \
             confidence, title, source, shape_key, scheme, host, port, method, template, \
             first_seen_at, last_seen_at) VALUES ('f1-0123456789abcdef0123456789abcdef', 1, \
             'ssrf.blind', 'high', 'firm', 't', 'active', 's', 'http', 'h', 80, 'GET', '/', 1, 1)",
        )
        .expect("a finding");
        let finding = conn.last_insert_rowid();
        judged_point(&conn, 2, &control, finding);
        // The history: other scans' points, each with its own control.
        for n in 0..HISTORY {
            judged_point(&conn, 100 + n, &label_name(1_000_000 + n), finding);
        }
        conn.execute_batch("COMMIT").expect("commit");

        // The search reads the control index and visits only its points.
        let plan: Vec<String> = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {CONTROLLED_FINDINGS}"))
            .expect("plan")
            .query_map([control.as_str()], |r| r.get(3))
            .expect("plan rows")
            .collect::<rusqlite::Result<_>>()
            .expect("plan rows");
        assert!(
            plan.iter()
                .any(|d| d.contains("USING INDEX oob_labels_control")),
            "{plan:?}"
        );
        assert!(!plan.iter().any(|d| d.starts_with("SCAN")), "{plan:?}");
        let mut search = conn.prepare(CONTROLLED_FINDINGS).expect("search");
        let found: Vec<i64> = search
            .query_map([control.as_str()], |r| r.get(0))
            .expect("found")
            .collect::<rusqlite::Result<_>>()
            .expect("found");
        assert_eq!(found, [finding]);
        assert_eq!(search.get_status(StatementStatus::FullscanStep), 0);
        let steps = search.get_status(StatementStatus::VmStep);
        assert!(
            steps < 200,
            "{steps} steps for one point in {HISTORY} labels"
        );
        drop(search);

        // However many calls, the control is searched once.
        let searches = Arc::new(AtomicUsize::new(0));
        let traced = Arc::clone(&searches);
        conn.trace_v2(
            TraceEventCodes::SQLITE_TRACE_STMT,
            Some(move |event: TraceEvent<'_>| {
                if let TraceEvent::Stmt(_, sql) = event
                    && sql.contains("json_extract(p.blind")
                {
                    traced.fetch_add(1, Ordering::Relaxed);
                }
            }),
        )
        .expect("trace");
        // The control's first call: its verdict claims the control and
        // searches, in the same write.
        let mut marked = called_control(&conn, &control, 1, 30);
        for call in 0..CALLS {
            marked.extend(doubt_controlled(&conn, &control, 31 + call).expect("doubt"));
        }
        assert_eq!(marked, [finding]);
        assert_eq!(searches.load(Ordering::Relaxed), 1, "searched once");
        let claimed: Option<i64> = conn
            .query_row(
                "SELECT late_checked_ns FROM oob_labels WHERE label = ?1",
                [control.as_str()],
                |r| r.get(0),
            )
            .expect("claim");
        assert_eq!(claimed, Some(30), "the first verdict claims the control");
    }
}
