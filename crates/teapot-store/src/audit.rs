//! Audit log: rows in the `events` table for commands that change state, with the
//! pass ID and digest in force; secret arguments as references.
//!
//! Owner: bn-3je (writes the sink for the registry's audit middleware; the table
//! is bn-2my's). Written by bn-lxs, because bn-3je closed with the sink open:
//! it needed this crate to know the table, and the first command that wanted an
//! audited offline mutation was bn-lxs.
//!
//! This module knows the table and nothing of `teapot-api`: `teapot-store`
//! does not depend on `teapot-api` (the engine, which depends on both, adapts
//! an [`Event`] to `teapot_api::registry::AuditSink`; see
//! `teapot_engine::commands::projects::ProjectAudit`). The caller passes the
//! arguments already redacted: this layer never sees a secret value.
//!
//! Times are nanoseconds since the Unix epoch, as everywhere in the schema.

use rusqlite::{Connection, params};

/// One audit row, as the table stores it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// When the request was accepted, nanoseconds since the Unix epoch.
    pub at_ns: i64,
    /// Dotted command name (`config.set`).
    pub command: String,
    /// The client kind (`cli`, `tui`, `lua`, `socket`, `engine`).
    pub client: String,
    /// The identifier the transport assigned, if any.
    pub client_id: Option<String>,
    /// The arguments as a JSON object, secrets already replaced by references.
    pub args: String,
    /// Destructive level, 1 to 3.
    pub destructive: u8,
    /// The confirmation given (`none`, `yes`, `typed`).
    pub confirmation: String,
    /// The pass in force: its id and digest, both or neither.
    pub pass: Option<(String, String)>,
    /// Exit code, 0 to 4.
    pub exit_code: u8,
    /// The stable reason of a failure, refusal or failed gate.
    pub reason: Option<String>,
}

/// A row could not be written or read.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    /// SQLite failed (including a CHECK on level or exit code).
    #[error("audit log: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// Appends `event` and returns its row id. `conn` must be a write connection
/// (`crate::open::open_write`).
///
/// # Errors
///
/// [`AuditError`] when SQLite refuses the row.
pub fn insert(conn: &Connection, event: &Event) -> Result<i64, AuditError> {
    // The engine's literal secrets never reach the table (bn-1wcr).
    let masked;
    let event = if teapot_core::redact::literal::active() {
        let mut e = event.clone();
        for text in [
            &mut e.command,
            &mut e.client,
            &mut e.args,
            &mut e.confirmation,
        ] {
            teapot_core::redact::literal::mask_string(text);
        }
        for text in [&mut e.client_id, &mut e.reason].into_iter().flatten() {
            teapot_core::redact::literal::mask_string(text);
        }
        if let Some((id, digest)) = &mut e.pass {
            teapot_core::redact::literal::mask_string(id);
            teapot_core::redact::literal::mask_string(digest);
        }
        masked = e;
        &masked
    } else {
        event
    };
    let (pass_id, pass_digest) = event
        .pass
        .as_ref()
        .map_or((None, None), |(id, digest)| (Some(id), Some(digest)));
    conn.execute(
        "INSERT INTO events (at, command, client, client_id, args, destructive, \
         confirmation, pass_id, pass_digest, exit_code, reason) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            event.at_ns,
            event.command,
            event.client,
            event.client_id,
            event.args,
            event.destructive,
            event.confirmation,
            pass_id,
            pass_digest,
            event.exit_code,
            event.reason,
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

/// The newest `limit` rows, oldest first. Works on a read-only connection.
///
/// # Errors
///
/// [`AuditError`] when the query fails.
pub fn recent(conn: &Connection, limit: u32) -> Result<Vec<Event>, AuditError> {
    let mut stmt = conn.prepare(
        "SELECT at, command, client, client_id, args, destructive, confirmation, \
         pass_id, pass_digest, exit_code, reason FROM \
         (SELECT * FROM events ORDER BY id DESC LIMIT ?1) ORDER BY id",
    )?;
    let rows = stmt.query_map([limit], |r| {
        let pass_id: Option<String> = r.get(7)?;
        let pass_digest: Option<String> = r.get(8)?;
        Ok(Event {
            at_ns: r.get(0)?,
            command: r.get(1)?,
            client: r.get(2)?,
            client_id: r.get(3)?,
            args: r.get(4)?,
            destructive: r.get(5)?,
            confirmation: r.get(6)?,
            pass: pass_id.zip(pass_digest),
            exit_code: r.get(9)?,
            reason: r.get(10)?,
        })
    })?;
    rows.collect::<Result<_, _>>().map_err(AuditError::from)
}

/// Whether `command` has completed successfully at least once.
///
/// This reads only command identity and outcome; arguments and any values a
/// command read or wrote are not exposed.
///
/// # Errors
///
/// [`AuditError`] when the query fails.
pub fn succeeded(conn: &Connection, command: &str) -> Result<bool, AuditError> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM events WHERE command = ?1 AND exit_code = 0)",
        [command],
        |row| row.get(0),
    )
    .map_err(AuditError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::open;
    use crate::project::ProjectDir;

    fn event(command: &str) -> Event {
        Event {
            at_ns: 1_700_000_000_000_000_000,
            command: command.to_owned(),
            client: "cli".to_owned(),
            client_id: None,
            args: r#"{"key":"a"}"#.to_owned(),
            destructive: 1,
            confirmation: "none".to_owned(),
            pass: None,
            exit_code: 0,
            reason: None,
        }
    }

    #[test]
    fn rows_round_trip_and_checks_hold() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("test").expect("acquire");
        let conn = open::open_write(&dir, &acquired.lock).expect("open");

        let mut with_pass = event("pass.attach");
        with_pass.pass = Some(("p1".to_owned(), "sha256:00".to_owned()));
        with_pass.exit_code = 4;
        with_pass.reason = Some("policy-locked".to_owned());
        insert(&conn, &event("config.set")).expect("insert");
        insert(&conn, &with_pass).expect("insert");
        assert!(succeeded(&conn, "config.set").expect("successful action"));
        assert!(!succeeded(&conn, "pass.attach").expect("failed action"));
        assert!(!succeeded(&conn, "findings.show").expect("missing action"));
        assert_eq!(
            recent(&conn, 10).expect("recent"),
            [event("config.set"), with_pass]
        );
        assert_eq!(recent(&conn, 1).expect("recent")[0].command, "pass.attach");

        let mut bad = event("x.y");
        bad.destructive = 9;
        assert!(insert(&conn, &bad).is_err(), "level is CHECKed");
        let mut bad = event("x.y");
        bad.exit_code = 7;
        assert!(insert(&conn, &bad).is_err(), "exit code is CHECKed");
    }
}
