//! How far the passive runner has come (`passive_state`, `passive_waiting`),
//! and the rows it reads (bn-hga0, bn-3k31k).
//!
//! Every flow at or below the watermark was judged, but for those in
//! `passive_waiting`: they had not ended when the runner passed them, and are
//! judged when they do. [`save`] writes both in one transaction, so a kill
//! leaves no flow behind the watermark that nothing says is waiting.
//!
//! [`save`] runs on the store writer's connection
//! (`CaptureHandle::run_on_writer`); the others only read.

use rusqlite::{Connection, OptionalExtension as _, Row};

/// What a flow's row says of how far it has come: enough to decide whether to
/// load it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct FlowRow {
    /// The flow's id.
    pub id: u64,
    /// Its state, as stored.
    pub state: String,
    /// Its origin, as stored.
    pub origin: String,
    /// Its response head is in.
    pub has_status: bool,
    /// Its request has a method, a target and a host.
    pub has_line: bool,
    /// The browser sent it for itself (`browser-own`).
    pub browser_own: bool,
    /// The answer is an error status (400 and up).
    pub error_status: bool,
}

/// What one pass of the runner reads, of one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// The stored watermark.
    pub watermark: u64,
    /// The newest flow id; 0 with no flow.
    pub newest: u64,
    /// The flows above the place asked for, in id order.
    pub rows: Vec<FlowRow>,
    /// The flows asked for by id; `None` for one that is gone.
    pub named: Vec<(u64, Option<FlowRow>)>,
}

/// The flows that came to wait and those that no longer do.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Changes {
    /// To add.
    pub add: Vec<u64>,
    /// To remove.
    pub remove: Vec<u64>,
}

impl Changes {
    /// True when there is nothing to write.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.add.is_empty() && self.remove.is_empty()
    }
}

const WATERMARK: &str = "SELECT watermark FROM passive_state WHERE singleton = 1";

/// The columns [`flow_row`] reads, of flow `f` and its request message `m`.
const COLUMNS: &str = "SELECT f.id, f.state, f.origin, f.status IS NOT NULL, \
     m.method IS NOT NULL AND m.target IS NOT NULL AND f.host IS NOT NULL, \
     EXISTS (SELECT 1 FROM flow_tags WHERE flow_id = f.id AND tag = 'browser-own'), \
     coalesce(f.status, 0) >= 400 \
     FROM flows AS f LEFT JOIN messages AS m ON m.flow_id = f.id AND m.kind = 'request'";

fn flow_row(r: &Row<'_>) -> rusqlite::Result<FlowRow> {
    Ok(FlowRow {
        id: word(r.get(0)?),
        state: r.get(1)?,
        origin: r.get(2)?,
        has_status: r.get(3)?,
        has_line: r.get(4)?,
        browser_own: r.get(5)?,
        error_status: r.get(6)?,
    })
}

fn word(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

/// The rowid of flow `id`; one no flow has when it does not fit.
fn rowid(id: u64) -> i64 {
    i64::try_from(id).unwrap_or(-1)
}

/// The watermark and the waiting flows, of one moment.
///
/// # Errors
///
/// SQLite errors.
pub fn place(conn: &Connection) -> rusqlite::Result<(u64, Vec<u64>)> {
    let tx = conn.unchecked_transaction()?;
    let watermark = tx.query_row(WATERMARK, [], |r| r.get(0)).map(word)?;
    let waiting = tx
        .prepare("SELECT flow_id FROM passive_waiting ORDER BY flow_id")?
        .query_map([], |r| r.get(0).map(word))?
        .collect::<Result<_, _>>()?;
    tx.commit()?;
    Ok((watermark, waiting))
}

/// How many flows wait.
///
/// # Errors
///
/// SQLite errors.
pub fn waiting(conn: &Connection) -> rusqlite::Result<u64> {
    conn.query_row("SELECT count(*) FROM passive_waiting", [], |r| r.get(0))
        .map(word)
}

/// The watermark, the newest flow, at most `limit` flows above `from`, and
/// the flows `named`, of one moment.
///
/// # Errors
///
/// SQLite errors.
pub fn page(conn: &Connection, from: u64, limit: usize, named: &[u64]) -> rusqlite::Result<Page> {
    let tx = conn.unchecked_transaction()?;
    let watermark = tx.query_row(WATERMARK, [], |r| r.get(0)).map(word)?;
    let newest = tx
        .query_row("SELECT coalesce(max(id), 0) FROM flows", [], |r| r.get(0))
        .map(word)?;
    let rows = tx
        .prepare_cached(&format!("{COLUMNS} WHERE f.id > ?1 ORDER BY f.id LIMIT ?2"))?
        .query_map(
            [
                i64::try_from(from).unwrap_or(i64::MAX),
                i64::try_from(limit).unwrap_or(i64::MAX),
            ],
            flow_row,
        )?
        .collect::<Result<_, _>>()?;
    let named = {
        let mut one = tx.prepare_cached(&format!("{COLUMNS} WHERE f.id = ?1"))?;
        named
            .iter()
            .map(|&id| Ok((id, one.query_row([rowid(id)], flow_row).optional()?)))
            .collect::<rusqlite::Result<_>>()?
    };
    tx.commit()?;
    Ok(Page {
        watermark,
        newest,
        rows,
        named,
    })
}

/// Moves the watermark up to `to` (never down) and writes `changes`, in one
/// transaction. A flow deleted meanwhile is not added.
///
/// # Errors
///
/// SQLite errors; nothing is written then.
pub fn save(conn: &mut Connection, to: u64, changes: &Changes) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    {
        let mut add = tx.prepare_cached(
            "INSERT OR IGNORE INTO passive_waiting (flow_id) SELECT id FROM flows WHERE id = ?1",
        )?;
        for &id in &changes.add {
            add.execute([rowid(id)])?;
        }
        let mut remove = tx.prepare_cached("DELETE FROM passive_waiting WHERE flow_id = ?1")?;
        for &id in &changes.remove {
            remove.execute([rowid(id)])?;
        }
    }
    tx.execute(
        "UPDATE passive_state SET watermark = ?1 WHERE singleton = 1 AND watermark < ?1",
        [rowid(to)],
    )?;
    tx.commit()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> Connection {
        let mut conn = Connection::open_in_memory().expect("open");
        conn.pragma_update(None, "foreign_keys", true).expect("fk");
        crate::schema::migrate(&mut conn).expect("schema");
        conn.execute_batch(
            "INSERT INTO flows (id, state, origin, provenance, started_at, status) VALUES \
             (1, 'complete', 'proxy', 'captured', 1, 200), (2, 'live', 'proxy', 'captured', 2, 500), \
             (3, 'live', 'scan', 'captured', 3, NULL);",
        )
        .expect("flows");
        conn
    }

    #[test]
    fn the_watermark_and_the_waiting_flows_move_together() {
        let mut conn = store();
        assert_eq!(place(&conn).expect("place"), (0, vec![]));
        let changes = Changes {
            add: vec![2, 3, 9],
            remove: vec![],
        };
        save(&mut conn, 3, &changes).expect("save");
        // Flow 9 was deleted before its row was written.
        assert_eq!(place(&conn).expect("place"), (3, vec![2, 3]));
        let changes = Changes {
            add: vec![],
            remove: vec![2, 9],
        };
        save(&mut conn, 1, &changes).expect("save");
        assert_eq!(place(&conn).expect("place"), (3, vec![3]), "never down");
        conn.execute("DELETE FROM flows WHERE id = 3", [])
            .expect("delete");
        assert_eq!(waiting(&conn).expect("count"), 0);
    }

    #[test]
    fn a_page_has_the_rows_above_a_place_and_the_ones_named() {
        let conn = store();
        let ids = |rows: &[FlowRow]| rows.iter().map(|r| r.id).collect::<Vec<_>>();
        let page = page(&conn, 1, 1, &[3, 7]).expect("page");
        assert_eq!((page.watermark, page.newest), (0, 3));
        assert_eq!(ids(&page.rows), [2]);
        assert!(page.rows[0].error_status && page.rows[0].has_status);
        assert_eq!(page.named.len(), 2);
        let (id, row) = &page.named[0];
        let row = row.as_ref().expect("flow 3");
        assert_eq!(
            (*id, row.origin.as_str(), row.has_status),
            (3, "scan", false)
        );
        assert_eq!(page.named[1], (7, None));
    }
}
