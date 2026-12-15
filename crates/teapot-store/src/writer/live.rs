//! Keeping bodies that are still arriving in `body_pieces` at each commit
//! (bn-2xer; see "Live bodies" in the module docs of `crate::writer`).

use std::time::Instant;

use rusqlite::OptionalExtension as _;

use super::{BlobSink, BodyKey, Fault, LIVE_BYTES_PER_COMMIT, Run, WriteError};
use crate::record::MessageKind;

/// One open streamed body, as the writer tracks it.
#[derive(Debug, Clone)]
pub(super) struct Streaming {
    /// When its first chunk was applied (monotonic; see "Time" in the
    /// module docs).
    opened: Instant,
    /// Captured bytes already kept as pieces.
    kept: u64,
    /// Pieces written: the next piece's `seq`.
    pieces: i64,
    /// Observed length last written to `messages.body_observed`.
    observed: u64,
    /// `messages.id`, once looked up.
    message: Option<i64>,
    /// The body's literal-secret masker: a value split across chunks is
    /// masked before any of it reaches the sink (bn-1wcr).
    pub(super) mask: teapot_core::redact::literal::Stream,
}

/// What [`Streaming`] records of a body's pieces so far.
#[derive(Debug, Clone, Copy)]
struct Progress {
    kept: u64,
    pieces: i64,
    observed: u64,
    message: Option<i64>,
    /// Bytes the literal-secret masker holds back: received, not yet in
    /// the sink, so counted as observed.
    held: u64,
}

impl Streaming {
    const fn progress(&self) -> Progress {
        Progress {
            kept: self.kept,
            pieces: self.pieces,
            observed: self.observed,
            message: self.message,
            held: self.mask.held() as u64,
        }
    }

    pub(super) const fn new(opened: Instant) -> Self {
        Self {
            opened,
            kept: 0,
            pieces: 0,
            observed: 0,
            message: None,
            mask: teapot_core::redact::literal::Stream::new(),
        }
    }
}

impl<S: BlobSink> Run<S> {
    /// Ends a batch: appends a piece to every live body that has been open
    /// long enough and has news, within [`LIVE_BYTES_PER_COMMIT`]. A piece
    /// that does not fit (its message is gone) is rejected alone, like a
    /// record; a sink or database failure fails the batch.
    pub(super) fn keep_live_bodies(&mut self) -> Result<(), WriteError> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let now = Instant::now();
        let after = self.config.live_body_after;
        let due: Vec<BodyKey> = self
            .pending
            .iter()
            .filter(|(_, s)| now.saturating_duration_since(s.opened) >= after)
            .map(|(key, _)| *key)
            .collect();
        let mut budget = LIVE_BYTES_PER_COMMIT;
        for key in due {
            let mut changed = false;
            if self.savepoint(|run| {
                changed = run.keep_piece(key, &mut budget)?;
                Ok(())
            })? && changed
            {
                self.changed_flows.insert(key.0);
            }
        }
        Ok(())
    }

    /// One body's piece: the bytes captured since its last piece (the first
    /// piece even when empty), and the length seen so far.
    fn keep_piece(&mut self, key: BodyKey, budget: &mut usize) -> Result<bool, Fault> {
        let Some(state) = self.pending.get(&key).map(Streaming::progress) else {
            return Ok(false);
        };
        let Some(open) = self.sink.open_body(key, state.kept, *budget)? else {
            return Ok(false);
        };
        let first = state.pieces == 0;
        // What was received: the sink's bytes and the tail the masker holds.
        let seen = open.observed_len + state.held;
        if open.bytes.is_empty() && !first && seen == state.observed {
            return Ok(false);
        }
        let (flow, kind) = key;
        let flow_id = super::apply::int(flow.0)?;
        let message = if let Some(id) = state.message {
            id
        } else {
            let found: Option<i64> = self
                .conn
                .prepare_cached("SELECT id FROM messages WHERE flow_id = ?1 AND kind = ?2")?
                .query_row((flow_id, kind.as_str()), |r| r.get(0))
                .optional()?;
            // No head yet: nothing to attach to; the next commit tries again
            // (and the body's end is rejected if it never comes).
            let Some(id) = found else { return Ok(false) };
            id
        };
        let mut pieces = state.pieces;
        if first || !open.bytes.is_empty() {
            self.conn
                .prepare_cached(
                    "INSERT INTO body_pieces (message_id, seq, bytes) VALUES (?1, ?2, ?3)",
                )?
                .execute((message, pieces, &open.bytes[..]))?;
            pieces += 1;
        }
        let observed = seen.max(open.captured_len);
        let size = super::apply::int(observed)?;
        self.conn
            .prepare_cached(
                "UPDATE messages SET body_observed = ?2 WHERE id = ?1 AND body_hash IS NULL",
            )?
            .execute((message, size))?;
        let column = match kind {
            MessageKind::Request => Some("UPDATE flows SET req_size = ?2 WHERE id = ?1"),
            MessageKind::Response => Some("UPDATE flows SET res_size = ?2 WHERE id = ?1"),
            MessageKind::RequestSent | MessageKind::ResponseSent => None,
        };
        if let Some(sql) = column {
            self.conn.prepare_cached(sql)?.execute((flow_id, size))?;
        }
        let len = open.bytes.len();
        *budget = budget.saturating_sub(len);
        self.uncommitted_bytes = self.uncommitted_bytes.saturating_add(len as u64);
        if let Some(entry) = self.pending.get_mut(&key) {
            entry.kept += len as u64;
            entry.pieces = pieces;
            entry.observed = seen;
            entry.message = Some(message);
        }
        Ok(true)
    }

    /// Deletes the pieces of a body that has just been stored whole (same
    /// savepoint). Nothing to do for a body that never had one.
    pub(super) fn drop_pieces(&self, state: Option<&Streaming>) -> Result<(), Fault> {
        if let Some(Streaming {
            message: Some(message),
            pieces: 1..,
            ..
        }) = state
        {
            self.conn
                .prepare_cached("DELETE FROM body_pieces WHERE message_id = ?1")?
                .execute([*message])?;
        }
        Ok(())
    }
}
