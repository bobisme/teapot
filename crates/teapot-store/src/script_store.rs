//! The `script_store` table: `t.store` written through to the project, so
//! values survive `scripts reload` and an engine restart (plan 8; bn-1gbx).
//!
//! One row per (script, key), the value as JSON text; at most 1 MiB per
//! script, 64 KiB per value and 256 bytes per key (the engine enforces the
//! caps before it writes; the table's checks refuse a row that breaks the
//! value and key caps). Read once at engine start ([`load`]) into the
//! engine's in-memory map; changes are written by [`apply`] on the store
//! writer's own connection, off the hot path
//! (`teapot_engine::lua::access`). The table comes from
//! `sql/v5_script_store.sql`, never from run-time `CREATE`.
//!
//! Owner: bn-1gbx.

use rusqlite::{Connection, TransactionBehavior};

/// One stored value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// The script's name.
    pub script: String,
    /// The key.
    pub key: String,
    /// The value, as JSON text.
    pub value: String,
}

/// One change to write: a value set, or a key deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// The script's name.
    pub script: String,
    /// The key.
    pub key: String,
    /// The new value as JSON text; `None` deletes the key.
    pub value: Option<String>,
}

/// Every stored value, by script then key.
///
/// # Errors
///
/// SQLite errors.
pub fn load(conn: &Connection) -> rusqlite::Result<Vec<Row>> {
    let mut stmt =
        conn.prepare("SELECT script, key, value FROM script_store ORDER BY script, key")?;
    let rows = stmt.query_map([], |row| {
        Ok(Row {
            script: row.get(0)?,
            key: row.get(1)?,
            value: row.get(2)?,
        })
    })?;
    rows.collect()
}

/// Writes `changes` in order, in one transaction: all or none.
///
/// # Errors
///
/// SQLite errors, including a row the table's checks refuse; nothing is
/// written then.
pub fn apply(conn: &mut Connection, changes: &[Change]) -> rusqlite::Result<()> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    {
        let mut upsert = tx.prepare_cached(
            "INSERT INTO script_store (script, key, value) VALUES (?1, ?2, ?3) \
             ON CONFLICT (script, key) DO UPDATE SET value = excluded.value",
        )?;
        let mut delete =
            tx.prepare_cached("DELETE FROM script_store WHERE script = ?1 AND key = ?2")?;
        for change in changes {
            match &change.value {
                Some(value) => upsert.execute((&change.script, &change.key, value))?,
                None => delete.execute((&change.script, &change.key))?,
            };
        }
    }
    tx.commit()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn() -> Connection {
        let mut conn = Connection::open_in_memory().expect("open");
        crate::schema::migrate(&mut conn).expect("migrate");
        conn
    }

    fn set(script: &str, key: &str, value: &str) -> Change {
        Change {
            script: script.to_owned(),
            key: key.to_owned(),
            value: Some(value.to_owned()),
        }
    }

    #[test]
    fn changes_are_set_replaced_and_deleted() {
        let mut conn = conn();
        apply(
            &mut conn,
            &[
                set("b", "k", "1"),
                set("a", "k", r#"{"x":[1,2]}"#),
                set("a", "j", "\"text\""),
                set("b", "k", "2"),
            ],
        )
        .expect("apply");
        apply(
            &mut conn,
            &[Change {
                script: "a".to_owned(),
                key: "j".to_owned(),
                value: None,
            }],
        )
        .expect("delete");
        let rows = load(&conn).expect("load");
        let rows: Vec<(&str, &str, &str)> = rows
            .iter()
            .map(|r| (r.script.as_str(), r.key.as_str(), r.value.as_str()))
            .collect();
        assert_eq!(rows, [("a", "k", r#"{"x":[1,2]}"#), ("b", "k", "2")]);
    }

    #[test]
    fn a_row_the_checks_refuse_writes_nothing() {
        let mut conn = conn();
        let big = format!("\"{}\"", "x".repeat(65_535));
        let refused = apply(&mut conn, &[set("a", "ok", "1"), set("a", "big", &big)]);
        assert!(refused.is_err());
        assert!(apply(&mut conn, &[set("a", "bad", "not json")]).is_err());
        assert!(apply(&mut conn, &[set("a", &"k".repeat(257), "1")]).is_err());
        assert!(apply(&mut conn, &[set("a", "", "1")]).is_err());
        assert_eq!(load(&conn).expect("load"), []);
        // Exactly at the caps is fine.
        let at_cap = format!("\"{}\"", "x".repeat(65_534));
        apply(&mut conn, &[set("a", &"k".repeat(256), &at_cap)]).expect("at the caps");
    }
}
