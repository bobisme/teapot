//! Where the writer puts body bytes: the seam to the blob store (bn-2qj,
//! `crate::blob`).
//!
//! The shape follows the blob store's write order (plan 6.6): bytes are
//! staged while records are applied, and their `blobs` rows are inserted only
//! after the bytes are durable, just before the writer's `COMMIT`, in the same
//! transaction as the rows that refer to them:
//!
//! - [`BlobSink::append`] takes a streamed body's chunks in order and
//!   [`BlobSink::finish`] ends it; [`BlobSink::put`] takes a whole body. Both
//!   return the hash and lengths at once (the writer sets `messages.body_*`
//!   from them) and stage the bytes. No row yet: the hash columns are
//!   deferred foreign keys, checked at `COMMIT`.
//! - [`BlobSink::commit_rows`] runs before every `COMMIT`: it makes everything
//!   staged durable (temporary file synced, renamed, directory synced) and
//!   then inserts the `blobs` rows in the open transaction. Syncs are thereby
//!   batched with the commit. With `crate::blob`: `make_durable(staged)` then
//!   `DurableBatch::insert(conn, created_at)`.
//! - [`BlobSink::staged`] and [`BlobSink::unstage`] let the writer drop what a
//!   rejected record staged, so no orphan row is committed for it.
//! - An error is classified like an SQL error: an I/O error or a full disk
//!   fails the writer (capture stops), a constraint rejects the one record.
//!
//! The engine's sink is [`super::StoreBlobs`], over `crate::blob::BlobStore`.
//!
//! Owner: bn-2m6 (the trait).

use std::io;

use rusqlite::Connection;
use teapot_core::flow::{BodyHash, FlowId};

use crate::blob::BlobStore;
use crate::record::MessageKind;

/// An open streamed body: the flow and the message.
pub type BodyKey = (FlowId, MessageKind);

/// A body staged by a [`BlobSink`]: its key and lengths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredBlob {
    /// BLAKE3 hash of the captured bytes, the `blobs` key.
    pub hash: BodyHash,
    /// Bytes kept.
    pub captured_len: u64,
    /// Bytes given to the sink, kept or not.
    pub observed_len: u64,
    /// True when the sink's capture limit dropped bytes.
    pub truncated: bool,
}

/// What a sink holds of a body still arriving ([`BlobSink::open_body`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenBody {
    /// Captured bytes from the offset asked for.
    pub bytes: Vec<u8>,
    /// Bytes kept so far.
    pub captured_len: u64,
    /// Bytes given to the sink so far, kept or not.
    pub observed_len: u64,
}

/// A blob sink failed.
#[derive(Debug, thiserror::Error)]
pub enum SinkError {
    /// SQLite failed writing the `blobs` rows.
    #[error("blobs row: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// A file operation failed.
    #[error("blob file: {0}")]
    Io(#[from] io::Error),
}

/// Stores body bytes for the writer; see the module docs for the contract.
pub trait BlobSink: Send + 'static {
    /// Appends `bytes` to the open body `key`, opening it if new.
    ///
    /// # Errors
    ///
    /// [`SinkError`]; the writer classifies it.
    fn append(&mut self, key: BodyKey, bytes: &[u8]) -> Result<(), SinkError>;

    /// Ends the open body `key` (empty if nothing was appended) and stages it.
    /// `interrupted` when the body ended early.
    ///
    /// # Errors
    ///
    /// [`SinkError`].
    fn finish(&mut self, key: BodyKey, interrupted: bool) -> Result<StoredBlob, SinkError>;

    /// Stages a whole body.
    ///
    /// # Errors
    ///
    /// [`SinkError`].
    fn put(&mut self, bytes: &[u8]) -> Result<StoredBlob, SinkError>;

    /// Drops the open body `key`, if any.
    fn discard(&mut self, key: BodyKey);

    /// How many bodies are staged for the next commit.
    fn staged(&self) -> usize;

    /// Drops the bodies staged after the first `keep`.
    fn unstage(&mut self, keep: usize);

    /// The length of a body staged for the next commit with this hash, if
    /// any: a body that refers to it by hash in the same batch is valid,
    /// though its `blobs` row is not inserted yet.
    fn staged_len(&self, hash: &BodyHash) -> Option<u64>;

    /// Makes every staged body durable, then inserts its `blobs` row (unless
    /// the hash is there) through `conn`, inside the writer's open
    /// transaction. Called before each `COMMIT`; clears the staged list.
    ///
    /// # Errors
    ///
    /// [`SinkError`]; the batch is then not committed and the writer fails.
    fn commit_rows(&mut self, conn: &Connection, created_at: i64) -> Result<(), SinkError>;

    /// A copy of the open body `key`'s captured bytes from offset `from`, at
    /// most `max` of them, with its lengths so far; `None` when `key` is not
    /// open. The writer keeps a live body's bytes with it at each commit
    /// (bn-2xer; `crate::writer`, "Live bodies"). The default, for a sink
    /// that cannot read back, is `None`: its live bodies are then only
    /// stored when they end.
    ///
    /// # Errors
    ///
    /// [`SinkError`].
    fn open_body(
        &mut self,
        key: BodyKey,
        from: u64,
        max: usize,
    ) -> Result<Option<OpenBody>, SinkError> {
        let _ = (key, from, max);
        Ok(None)
    }

    /// The blob store under this sink, for garbage collection between
    /// batches (bn-ndu). `None` (the default) for a sink with no store:
    /// collection is then reported as unsupported.
    fn blob_store(&mut self) -> Option<&mut BlobStore> {
        None
    }
}
