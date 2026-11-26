//! Current membership of caller-named runs (bn-u4h5).
//!
//! A run is deliberately only a grouping key on durable referenced-send and
//! referenced-job rows. There is no mutable run row and no close operation:
//! [`members`] is a snapshot of every row carrying the name at read time.

use rusqlite::Connection;

/// One durable member of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunMember {
    /// A `requests send --ref` row.
    Send {
        /// The caller's send reference.
        reference: String,
        /// Nanoseconds since the Unix epoch when it was recorded.
        at: i64,
    },
    /// A referenced job row.
    Job {
        /// The caller's job reference.
        reference: String,
        /// The stored job id.
        id: u64,
        /// Nanoseconds since the Unix epoch when it started.
        at: i64,
    },
}

/// Every member carrying `run`, in stable creation order.
///
/// # Errors
///
/// SQLite cannot read the rows.
pub fn members(conn: &Connection, run: &str) -> rusqlite::Result<Vec<RunMember>> {
    // One statement gives both tables the same SQLite read snapshot. Two
    // independent SELECTs could otherwise admit a member inserted between
    // them while omitting another insert from the same moment.
    let mut statement = conn.prepare_cached(
        "SELECT member, reference, id, at FROM (\
             SELECT 0 AS member, ref AS reference, NULL AS id, recorded_at AS at \
             FROM send_refs WHERE run = ?1 \
             UNION ALL \
             SELECT 1 AS member, reference, id, started_at AS at \
             FROM jobs WHERE run = ?1 AND reference IS NOT NULL\
         ) ORDER BY at, reference, member",
    )?;
    statement
        .query_map([run], |row| match row.get::<_, i64>(0)? {
            0 => Ok(RunMember::Send {
                reference: row.get(1)?,
                at: row.get(3)?,
            }),
            1 => {
                let id: i64 = row.get(2)?;
                Ok(RunMember::Job {
                    reference: row.get(1)?,
                    id: u64::try_from(id).map_err(|error| {
                        rusqlite::Error::FromSqlConversionFailure(
                            2,
                            rusqlite::types::Type::Integer,
                            Box::new(error),
                        )
                    })?,
                    at: row.get(3)?,
                })
            }
            _ => Err(rusqlite::Error::InvalidQuery),
        })?
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn members_are_one_snapshot_in_creation_order() {
        let mut conn = Connection::open_in_memory().expect("open");
        crate::schema::migrate(&mut conn).expect("migrate");
        conn.execute(
            "INSERT INTO send_refs (ref, state, engine, recorded_at, run) \
             VALUES ('send-b', 'recorded', 'e', 30, 'batch-7'), \
                    ('send-a', 'recorded', 'e', 10, 'batch-7')",
            [],
        )
        .expect("sends");
        conn.execute(
            "INSERT INTO jobs (id, kind, state, instance, started_at, scope, settings, reference, run) \
             VALUES (3, 'scan', 'running', 'e', 20, '[]', '{}', 'job-a', 'batch-7')",
            [],
        )
        .expect("job");

        assert_eq!(
            members(&conn, "batch-7").expect("members"),
            vec![
                RunMember::Send {
                    reference: "send-a".to_owned(),
                    at: 10,
                },
                RunMember::Job {
                    reference: "job-a".to_owned(),
                    id: 3,
                    at: 20,
                },
                RunMember::Send {
                    reference: "send-b".to_owned(),
                    at: 30,
                },
            ]
        );
        assert_eq!(
            members(&conn, "missing").expect("missing"),
            Vec::<RunMember>::new()
        );
    }
}
