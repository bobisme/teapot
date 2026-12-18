//! The flows one job's listener recorded, for `browser visit` (bn-32o40).

use super::{FlowReader, QueryError};

impl FlowReader {
    /// The IDs of the flows of `job` (`flows.job`), oldest first, at most
    /// `limit`, and how many there are in all.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn flow_ids_of_job(&self, job: u64, limit: usize) -> Result<(Vec<u64>, u64), QueryError> {
        let job = i64::try_from(job).unwrap_or(i64::MAX);
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = self
            .conn
            .prepare_cached("SELECT id FROM flows WHERE job = ?1 ORDER BY id LIMIT ?2")?;
        let ids = stmt
            .query_map(rusqlite::params![job, limit], |r| r.get::<_, i64>(0))?
            .map(|id| id.map(|id| u64::try_from(id).unwrap_or(0)))
            .collect::<rusqlite::Result<Vec<u64>>>()?;
        let total: i64 = self.conn.query_row(
            "SELECT count(*) FROM flows WHERE job = ?1",
            rusqlite::params![job],
            |r| r.get(0),
        )?;
        Ok((ids, u64::try_from(total).unwrap_or(0)))
    }
}
