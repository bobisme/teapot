//! Deleting flows: rows removed in one transaction, then blobs no row refers to
//! collected under the engine lock (plan 6.6).
//!
//! Owner: bn-pfv.
//!
//! # Order, and why
//!
//! 1. One `IMMEDIATE` transaction checks every flow and deletes the rows.
//!    A flow that does not exist, or that is held, stops the whole call before
//!    anything is deleted. Messages, WebSocket messages, tags, index rows and
//!    the full-text rows go with their flow (foreign keys and triggers in the
//!    schema); a flow derived from a deleted one keeps its row and loses its
//!    `parent`.
//! 2. After the commit, the blobs nothing refers to any more are collected
//!    through the same path as every other collection
//!    ([`GcGate::collect_garbage`], so it never runs while `projects backup`
//!    copies files), `gc_rows` rows at a time until a pass finds fewer. A blob
//!    another flow still uses stays, whoever shared it. A crash between the two
//!    steps leaves blobs with no flow, which the next collection or start-up
//!    recovery removes; a file is never removed while a row refers to it.
//!
//! When a backup holds the gate the rows are still deleted and the reply says
//! the collection was deferred; the engine's scheduler collects once the
//! backup ends (the caller asks for it with `CaptureSupervisor::note_deletions`).
//!
//! # What is held
//!
//! A flow that is `live` (the proxy is still capturing it) or `intercepted`
//! (the intercept queue holds it; bn-1he) is refused, whatever the filter.
//! A running replay job (bn-21q) marks the flow it sends `live` until it
//! finishes, so the same check covers it; if jobs keep flows in another way,
//! that bone adds its test here, at `HELD_STATES`.

use rusqlite::{Connection, TransactionBehavior};
use teapot_core::flow::FlowId;

use crate::backup::GcGate;
use crate::blob::{BlobError, BlobStore, GcReport};

/// States of a flow that something is still working on: refused by
/// [`delete_flows`]. // bn-1he: the intercept queue's flows are `intercepted`.
pub const HELD_STATES: &[&str] = &["live", "intercepted"];

/// Most flows one [`delete_flows`] call deletes.
pub const DELETE_MAX: usize = 100_000;

/// A flow [`delete_flows`] refuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// The flow.
    pub id: FlowId,
    /// Its state, as stored (`live`, `intercepted`).
    pub state: String,
}

/// Why nothing was deleted, or what failed.
#[derive(Debug, thiserror::Error)]
pub enum DeleteError {
    /// More flows than [`DELETE_MAX`].
    #[error("at most {DELETE_MAX} flows per call")]
    TooMany,
    /// A named flow does not exist.
    #[error("flow {0} does not exist")]
    NoSuchFlow(FlowId),
    /// Some flows are still being worked on; nothing was deleted.
    #[error("{} flow(s) are held by a running capture or the intercept queue", .0.len())]
    Held(Vec<Held>),
    /// SQLite failed; nothing was deleted.
    #[error("project database: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// How the collection after a delete went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Collection {
    /// Ran to the end; what it removed.
    Done(GcReport),
    /// A backup holds the gate: nothing was collected yet (`partial` holds
    /// what earlier passes removed).
    Deferred {
        /// Removed before the gate closed.
        partial: GcReport,
    },
    /// No blob store to collect from (a test writer).
    Unavailable,
    /// A pass failed; the rows were deleted. The next collection finishes it.
    Failed {
        /// Removed before the failure.
        partial: GcReport,
        /// What failed.
        error: String,
    },
}

/// What [`delete_flows`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteReport {
    /// Flow rows deleted.
    pub flows: u64,
    /// Surviving children whose parent was cleared, or `None` if the
    /// bounded change set would be too large and subscribers must reload.
    pub affected_children: Option<Vec<FlowId>>,
    /// The collection after.
    pub collection: Collection,
}

/// The state of each flow in `ids`, checked against what can be deleted.
/// Reads only; [`delete_flows`] runs the same check inside its transaction.
///
/// # Errors
///
/// [`DeleteError::NoSuchFlow`], [`DeleteError::Held`], SQLite errors.
pub fn check(conn: &Connection, ids: &[FlowId]) -> Result<(), DeleteError> {
    if ids.len() > DELETE_MAX {
        return Err(DeleteError::TooMany);
    }
    let mut stmt = conn.prepare_cached("SELECT state FROM flows WHERE id = ?1")?;
    let mut held = Vec::new();
    for id in ids {
        let rowid = i64::try_from(id.0).map_err(|_| DeleteError::NoSuchFlow(*id))?;
        let state: Option<String> = match stmt.query_row([rowid], |r| r.get(0)) {
            Ok(state) => Some(state),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(e) => return Err(e.into()),
        };
        match state {
            None => return Err(DeleteError::NoSuchFlow(*id)),
            Some(state) if HELD_STATES.contains(&state.as_str()) => {
                held.push(Held { id: *id, state });
            }
            Some(_) => {}
        }
    }
    if held.is_empty() {
        Ok(())
    } else {
        Err(DeleteError::Held(held))
    }
}

/// Deletes the flows `ids` and collects the blobs that leaves unreferenced.
/// Duplicate IDs are folded.
///
/// Call from the thread that owns `store` (the writer) or, with no engine,
/// from a process that holds the engine lock. `gc_rows` is the batch of one
/// collection pass (the budget's `gc-rows`).
///
/// # Errors
///
/// [`DeleteError`]; nothing is deleted when it is returned. A failure of the
/// collection is not an error: it is in [`DeleteReport::collection`].
pub fn delete_flows(
    conn: &mut Connection,
    store: Option<&mut BlobStore>,
    gate: &GcGate,
    ids: &[FlowId],
    gc_rows: u32,
) -> Result<DeleteReport, DeleteError> {
    let ids: Vec<FlowId> = ids
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let (flows, affected_children) = {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        check(&tx, &ids)?;
        let mut children = Some(Vec::new());
        {
            let mut query = tx.prepare_cached("SELECT id FROM flows WHERE parent = ?1")?;
            for id in &ids {
                let rowid = i64::try_from(id.0).map_err(|_| DeleteError::NoSuchFlow(*id))?;
                let rows = query.query_map([rowid], |row| row.get::<_, i64>(0))?;
                for row in rows {
                    if let Some(child) = FlowId::from_rowid(row?)
                        && ids.binary_search(&child).is_err()
                        && let Some(found) = &mut children
                    {
                        found.push(child);
                        if ids.len() + found.len() > DELETE_MAX {
                            children = None;
                        }
                    }
                }
                if children.is_none() {
                    break;
                }
            }
        }
        let mut deleted = 0u64;
        {
            let mut delete = tx.prepare_cached("DELETE FROM flows WHERE id = ?1")?;
            for id in &ids {
                let rowid = i64::try_from(id.0).map_err(|_| DeleteError::NoSuchFlow(*id))?;
                deleted += delete.execute([rowid])? as u64;
            }
        }
        tx.commit()?;
        (deleted, children)
    };
    let collection = store.map_or(Collection::Unavailable, |store| {
        collect(conn, store, gate, gc_rows.max(1))
    });
    Ok(DeleteReport {
        flows,
        affected_children,
        collection,
    })
}

/// Collection passes until one finds fewer rows than the batch.
fn collect(conn: &mut Connection, store: &mut BlobStore, gate: &GcGate, rows: u32) -> Collection {
    let mut total = GcReport::default();
    loop {
        match gate.collect_garbage(store, conn, rows) {
            Ok(Some(pass)) => {
                total.rows_deleted += pass.rows_deleted;
                total.files_removed += pass.files_removed;
                total.bytes_freed += pass.bytes_freed;
                if pass.rows_deleted < u64::from(rows) {
                    return Collection::Done(total);
                }
            }
            Ok(None) => return Collection::Deferred { partial: total },
            Err(e) => return failed(total, &e),
        }
    }
}

fn failed(partial: GcReport, error: &BlobError) -> Collection {
    Collection::Failed {
        partial,
        error: error.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use rusqlite::Connection;

    use super::*;
    use crate::blob::{BlobConfig, BodyEnd};
    use crate::project::ProjectDir;
    use crate::verify::{VerifyOptions, verify};

    /// A project with files for bodies longer than 8 bytes.
    struct Fixture {
        _tmp: tempfile::TempDir,
        dir: ProjectDir,
        conn: Connection,
        store: BlobStore,
        _lock: crate::lock::EngineLock,
    }

    impl Fixture {
        fn new() -> Self {
            let tmp = tempfile::tempdir().expect("tempdir");
            let dir = ProjectDir::new(tmp.path().join("p"));
            let acquired = dir.acquire("test").expect("acquire");
            let conn = crate::open::open_write(&dir, &acquired.lock).expect("open");
            let store = BlobStore::open(
                &dir,
                BlobConfig {
                    inline_max: 8,
                    ..BlobConfig::default()
                },
            )
            .expect("blob store");
            Self {
                _tmp: tmp,
                dir,
                conn,
                store,
                _lock: acquired.lock,
            }
        }

        /// A flow in `state` whose response has each of `bodies`.
        fn flow(&mut self, id: i64, state: &str, bodies: &[&[u8]]) {
            self.conn
                .execute(
                    "INSERT INTO flows (id, state, origin, provenance, started_at) \
                     VALUES (?1, ?2, 'proxy', 'captured', 1)",
                    (id, state),
                )
                .expect("flow");
            for (n, body) in bodies.iter().enumerate() {
                let mut w = self.store.writer();
                w.write(body).expect("write");
                let pending = w.finish(BodyEnd::Complete).expect("finish");
                let captured = self.store.store(&mut self.conn, pending, 1).expect("store");
                let kind = ["request", "request_sent", "response", "response_sent"][n];
                self.conn
                    .execute(
                        "INSERT INTO messages (flow_id, kind, headers, raw_head, started_at, \
                         body_hash, body_captured, body_observed, body_completeness, \
                         body_delivery) VALUES (?1, ?2, x'', x'', 1, ?3, ?4, ?4, 'complete', \
                         'buffered')",
                        (
                            id,
                            kind,
                            captured.hash.0.to_vec(),
                            i64::try_from(captured.captured_len).expect("len"),
                        ),
                    )
                    .expect("message");
            }
        }

        fn count(&self, table: &str) -> i64 {
            self.conn
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                .expect("count")
        }

        fn files(&self) -> usize {
            fn walk(dir: &std::path::Path) -> usize {
                std::fs::read_dir(dir).map_or(0, |entries| {
                    entries
                        .flatten()
                        .map(|e| {
                            let p = e.path();
                            if p.is_dir() { walk(&p) } else { 1 }
                        })
                        .sum()
                })
            }
            walk(self.store.dir())
        }

        fn delete(&mut self, ids: &[u64]) -> Result<DeleteReport, DeleteError> {
            let ids: Vec<FlowId> = ids.iter().map(|i| FlowId(*i)).collect();
            delete_flows(
                &mut self.conn,
                Some(&mut self.store),
                &GcGate::new(),
                &ids,
                2,
            )
        }
    }

    const SHARED: &[u8] = b"a body shared by two flows";
    const ONLY_A: &[u8] = b"a body only flow one has";
    const ONLY_B: &[u8] = b"a body only flow two has";

    #[test]
    fn a_shared_blob_stays_until_its_last_flow_goes() {
        let mut f = Fixture::new();
        f.flow(1, "complete", &[SHARED, ONLY_A]);
        f.flow(2, "complete", &[SHARED, ONLY_B, b"tiny"]);
        assert_eq!((f.count("blobs"), f.files()), (4, 3));

        let first = f.delete(&[1]).expect("delete 1");
        assert_eq!(first.flows, 1);
        let Collection::Done(gc) = first.collection else {
            panic!("collected: {:?}", first.collection);
        };
        assert_eq!(
            (gc.rows_deleted, gc.files_removed),
            (1, 1),
            "only ONLY_A goes"
        );
        assert_eq!((f.count("blobs"), f.files()), (3, 2));

        let second = f.delete(&[2]).expect("delete 2");
        let Collection::Done(gc) = second.collection else {
            panic!("collected: {:?}", second.collection);
        };
        assert_eq!((gc.rows_deleted, gc.files_removed), (3, 2));
        assert_eq!((f.count("flows"), f.count("messages")), (0, 0));
        assert_eq!((f.count("blobs"), f.files()), (0, 0), "no orphan remains");
        let report = verify(&f.dir, &VerifyOptions::default(), &mut |_| {}).expect("verify");
        assert!(report.is_clean(), "{report:?}");
    }

    #[test]
    fn a_held_or_missing_flow_stops_the_whole_call() {
        let mut f = Fixture::new();
        f.flow(1, "complete", &[ONLY_A]);
        f.flow(2, "live", &[]);
        f.flow(3, "intercepted", &[]);
        let Err(DeleteError::Held(held)) = f.delete(&[1, 2, 3]) else {
            panic!("expected Held");
        };
        let ids: Vec<u64> = held.iter().map(|h| h.id.0).collect();
        assert_eq!(ids, [2, 3]);
        assert!(matches!(
            f.delete(&[1, 9]),
            Err(DeleteError::NoSuchFlow(FlowId(9)))
        ));
        assert_eq!((f.count("flows"), f.files()), (3, 1), "nothing was deleted");
    }

    #[test]
    fn a_backup_defers_the_collection_but_not_the_rows() {
        let mut f = Fixture::new();
        f.flow(1, "complete", &[ONLY_A]);
        let gate = GcGate::new();
        let pause = gate.pause();
        let report =
            delete_flows(&mut f.conn, Some(&mut f.store), &gate, &[FlowId(1)], 10).expect("delete");
        assert_eq!(report.flows, 1);
        assert!(matches!(report.collection, Collection::Deferred { .. }));
        assert_eq!((f.count("flows"), f.count("blobs"), f.files()), (0, 1, 1));
        drop(pause);
        let again = delete_flows(&mut f.conn, Some(&mut f.store), &gate, &[], 10).expect("again");
        assert!(matches!(again.collection, Collection::Done(_)));
        assert_eq!((f.count("blobs"), f.files()), (0, 0));
    }

    #[test]
    fn a_derived_flow_keeps_its_row_and_loses_its_parent() {
        let mut f = Fixture::new();
        f.flow(1, "complete", &[]);
        f.flow(2, "complete", &[]);
        f.conn
            .execute("UPDATE flows SET parent = 1 WHERE id = 2", [])
            .expect("parent");
        let report = f.delete(&[1]).expect("delete");
        assert_eq!(report.affected_children, Some(vec![FlowId(2)]));
        let parent: Option<i64> = f
            .conn
            .query_row("SELECT parent FROM flows WHERE id = 2", [], |r| r.get(0))
            .expect("row");
        assert_eq!(parent, None);
    }
}
