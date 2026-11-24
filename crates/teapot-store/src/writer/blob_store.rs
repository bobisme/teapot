//! The writer's [`BlobSink`] over the real blob store (`crate::blob`, bn-2qj).
//!
//! One [`BlobStore`] on the writer thread; one [`BlobWriter`] per open body;
//! finished bodies are staged as [`PendingBlob`]s; before each `COMMIT`,
//! `make_durable(staged)` then `DurableBatch::insert` in the writer's open
//! transaction, beside the message rows that refer to them. The capture limit
//! is the blob store's ([`crate::blob::BlobConfig::capture_limit`]): bytes past
//! it are counted, and the body is recorded `truncated`.
//!
//! Owner: bn-2m6.

use std::collections::HashMap;
use std::io;

use rusqlite::Connection;
use teapot_core::flow::{BodyHash, Completeness};

use super::sink::{BlobSink, BodyKey, OpenBody, SinkError, StoredBlob};
use crate::blob::{BlobError, BlobStore, BlobWriter, BodyEnd, PendingBlob};

/// [`BlobSink`] backed by [`BlobStore`]. Use this in the engine.
#[derive(Debug)]
pub struct StoreBlobs {
    store: BlobStore,
    open: HashMap<BodyKey, BlobWriter>,
    staged: Vec<PendingBlob>,
}

impl StoreBlobs {
    /// Wraps the project's blob store (`BlobStore::open`).
    #[must_use]
    pub fn new(store: BlobStore) -> Self {
        Self {
            store,
            open: HashMap::new(),
            staged: Vec::new(),
        }
    }

    fn stage(&mut self, pending: PendingBlob) -> StoredBlob {
        let captured = *pending.captured();
        self.staged.push(pending);
        StoredBlob {
            hash: captured.hash,
            captured_len: captured.captured_len,
            observed_len: captured.observed_len,
            truncated: captured.completeness == Completeness::Truncated
                || captured.captured_len < captured.observed_len,
        }
    }
}

fn sink_error(err: BlobError) -> SinkError {
    match err {
        BlobError::Sqlite(err) => SinkError::Sqlite(err),
        BlobError::Io { source, .. } => SinkError::Io(source),
        other => SinkError::Io(io::Error::other(other.to_string())),
    }
}

impl BlobSink for StoreBlobs {
    fn append(&mut self, key: BodyKey, bytes: &[u8]) -> Result<(), SinkError> {
        let store = &self.store;
        self.open
            .entry(key)
            .or_insert_with(|| store.writer())
            .write(bytes)
            .map_err(sink_error)
    }

    fn finish(&mut self, key: BodyKey, interrupted: bool) -> Result<StoredBlob, SinkError> {
        let writer = self
            .open
            .remove(&key)
            .unwrap_or_else(|| self.store.writer());
        let end = if interrupted {
            BodyEnd::Interrupted
        } else {
            BodyEnd::Complete
        };
        let pending = writer.finish(end).map_err(sink_error)?;
        Ok(self.stage(pending))
    }

    fn put(&mut self, bytes: &[u8]) -> Result<StoredBlob, SinkError> {
        let mut writer = self.store.writer();
        writer.write(bytes).map_err(sink_error)?;
        let pending = writer.finish(BodyEnd::Complete).map_err(sink_error)?;
        Ok(self.stage(pending))
    }

    fn discard(&mut self, key: BodyKey) {
        self.open.remove(&key);
    }

    fn staged(&self) -> usize {
        self.staged.len()
    }

    fn unstage(&mut self, keep: usize) {
        self.staged.truncate(keep);
    }

    fn staged_len(&self, hash: &BodyHash) -> Option<u64> {
        self.staged
            .iter()
            .map(PendingBlob::captured)
            .find(|c| c.hash == *hash)
            .map(|c| c.captured_len)
    }

    fn commit_rows(&mut self, conn: &Connection, created_at: i64) -> Result<(), SinkError> {
        let staged = std::mem::take(&mut self.staged);
        let batch = self.store.make_durable(staged).map_err(sink_error)?;
        batch.insert(conn, created_at).map_err(sink_error)
    }

    fn open_body(
        &mut self,
        key: BodyKey,
        from: u64,
        max: usize,
    ) -> Result<Option<OpenBody>, SinkError> {
        let Some(writer) = self.open.get_mut(&key) else {
            return Ok(None);
        };
        Ok(Some(OpenBody {
            bytes: writer.read_captured(from, max).map_err(sink_error)?,
            captured_len: writer.captured_len(),
            observed_len: writer.observed_len(),
        }))
    }

    fn blob_store(&mut self) -> Option<&mut BlobStore> {
        Some(&mut self.store)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use teapot_core::flow::{Completeness, Delivery, FlowState, Origin, Provenance};
    use time::OffsetDateTime;

    use super::*;
    use crate::blob::BlobConfig;
    use crate::open::open_read;
    use crate::project::ProjectDir;
    use crate::record::{BodyChunk, BodyContent, FlowEnd, FlowStart, MessageKind, Record};
    use crate::writer::{Writer, WriterConfig};

    /// Through the real blob store: a large streamed body becomes a file, a
    /// body over the capture limit is recorded truncated, and every committed
    /// row has its bytes.
    #[test]
    fn large_and_truncated_bodies_through_the_blob_store() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("test").expect("acquire");
        let blobs = BlobStore::open(
            &dir,
            BlobConfig {
                inline_max: 1024,
                capture_limit: 64 * 1024,
            },
        )
        .expect("blobs");
        let config = WriterConfig {
            batch_window: Duration::from_millis(5),
            ..WriterConfig::default()
        };
        let writer = Writer::start_with(&dir, &acquired.lock, config, StoreBlobs::new(blobs))
            .expect("start");
        let tx = writer.sender();
        let id = tx
            .start_flow_blocking(FlowStart {
                http_version: None,
                h2_stream: None,
                origin: Origin::Proxy,
                provenance: Provenance::Relayed,
                parent: None,
                started_at: OffsetDateTime::UNIX_EPOCH,
                destination: None,
                connection: Box::default(),
            })
            .expect("start");
        tx.send_blocking(super::super::tests::request_head(id))
            .expect("head");
        for _ in 0..100 {
            tx.send_blocking(Record::BodyChunk(BodyChunk {
                flow: id,
                kind: MessageKind::Request,
                bytes: vec![7; 1024],
            }))
            .expect("chunk");
        }
        tx.send_blocking(Record::Body(Box::new(crate::record::BodyEnd {
            flow: id,
            kind: MessageKind::Request,
            content: BodyContent::Chunks,
            observed_len: None,
            completeness: Completeness::Complete,
            delivery: Delivery::Streamed { from: 0 },
            done_at: None,
            trailers: None,
        })))
        .expect("end");
        tx.send_blocking(Record::FlowEnd(FlowEnd {
            flow: id,
            state: FlowState::Complete,
            ended_at: OffsetDateTime::UNIX_EPOCH,
            error: None,
            tunnel: None,
        }))
        .expect("end");
        writer.shutdown().expect("shutdown");

        let reader = open_read(&dir).expect("reader");
        let (captured, observed, completeness, inline): (i64, i64, String, Option<Vec<u8>>) =
            reader
                .query_row(
                    "SELECT m.body_captured, m.body_observed, m.body_completeness, b.inline \
                     FROM messages m JOIN blobs b ON b.hash = m.body_hash",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .expect("row");
        assert_eq!((captured, observed), (64 * 1024, 100 * 1024));
        assert_eq!(completeness, "truncated");
        assert!(inline.is_none(), "stored as a file");
        let store = BlobStore::open(&dir, BlobConfig::default()).expect("blobs");
        let hash: Vec<u8> = reader
            .query_row("SELECT body_hash FROM messages", [], |r| r.get(0))
            .expect("hash");
        let hash = teapot_core::flow::BodyHash(hash.try_into().expect("32 bytes"));
        assert!(store.path_of(&hash).is_file());
    }
}
