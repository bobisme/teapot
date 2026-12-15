//! Schema v17 (bn-76hd, plan 9.12): the verdict words of the blind checks'
//! path-fetch control and window, and the mint's answer time. A populated
//! v16 project migrates, keeps its labels (`answered_ns` NULL) and its
//! verdicts (an `own-egress` one becomes `source-excluded`), a second
//! run changes nothing, the result is the exact schema of a fresh database,
//! and the table takes the new words and still refuses any other.

use rusqlite::Connection;
use teapot_store::schema::{self, LATEST, MIGRATIONS, Migrated};

const LABEL: &str = "bbcdefghijklmnopqrstuvwxyz";

#[test]
fn version_seventeen_is_the_control_verdicts() {
    const { assert!(LATEST >= 17) };
    assert_eq!(MIGRATIONS[16].version, 17);
    assert_eq!(
        MIGRATIONS[16].sql,
        &[include_str!("../sql/v17_oob_controls.sql")]
    );
}

fn interaction(conn: &Connection, id: &str) {
    let digest = "a".repeat(64);
    conn.execute_batch(&format!(
        "INSERT INTO oob_interactions (id, label, received_at, received_ns, protocol, source, \
         local, method, target, head, head_truncated, body, body_truncated, raw, raw_sha256, \
         polled_at) VALUES ('{id}', '{LABEL}', 't', 2, 'http', 's', 'l', 'GET', '/', x'00', 0, \
         x'', 0, x'00', '{digest}', 1)"
    ))
    .expect("an interaction");
}

fn verdict(id: &str, word: &str) -> String {
    format!(
        "INSERT INTO oob_verdicts (interaction, label, verdict, late, at) VALUES \
         ('{id}', '{LABEL}', '{word}', 0, 1)"
    )
}

#[test]
fn a_populated_v16_database_upgrades_once_and_renames_own_egress() {
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    schema::apply(&mut conn, &MIGRATIONS[..16]).expect("v16");
    let pin = format!("sha256:{}", "0".repeat(64));
    conn.execute_batch(&format!(
        "INSERT INTO oob_labels (label, server, pin, callback_http, minted_at, created_at, \
         egress, asked_ns, server_ns, blind) VALUES ('{LABEL}', 'https://h:1', '{pin}', \
         'http://h/y/', 't', 1, '127.0.0.1', 1, 2, '{{}}');"
    ))
    .expect("a check label");
    interaction(&conn, "01JFZ0000000000000000000A1");
    interaction(&conn, "01JFZ0000000000000000000A2");
    conn.execute_batch(&verdict("01JFZ0000000000000000000A1", "own-egress"))
        .expect("a v16 verdict");
    conn.execute_batch(&verdict("01JFZ0000000000000000000A2", "before-send"))
        .expect("a v16 verdict");
    assert_eq!(
        schema::migrate(&mut conn).expect("v17"),
        Migrated {
            from: 16,
            to: LATEST
        }
    );
    schema::check(&conn).expect("upgraded schema matches fresh latest");
    assert_eq!(
        schema::migrate(&mut conn).expect("again"),
        Migrated {
            from: LATEST,
            to: LATEST
        }
    );
    // The label keeps its row; its new answer time is not known.
    let answered: Option<i64> = conn
        .query_row("SELECT answered_ns FROM oob_labels", [], |r| r.get(0))
        .expect("answered_ns");
    assert_eq!(answered, None);
    let kept: Vec<(String, String)> = conn
        .prepare("SELECT interaction, verdict FROM oob_verdicts ORDER BY interaction")
        .expect("prepare")
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect();
    assert_eq!(
        kept,
        [
            (
                "01JFZ0000000000000000000A1".to_owned(),
                "source-excluded".to_owned()
            ),
            (
                "01JFZ0000000000000000000A2".to_owned(),
                "before-send".to_owned()
            ),
        ]
    );

    // Each new word is taken; an unknown one and the old one are not.
    let words = [
        "path-fetch",
        "control",
        "no-control",
        "after-window",
        "source-excluded",
    ];
    for (n, word) in words.iter().enumerate() {
        let id = format!("01JFZ0000000000000000000B{n}");
        interaction(&conn, &id);
        conn.execute_batch(&verdict(&id, word)).expect(word);
    }
    interaction(&conn, "01JFZ0000000000000000000C1");
    for bad in ["own-egress", "maybe"] {
        assert!(
            conn.execute_batch(&verdict("01JFZ0000000000000000000C1", bad))
                .is_err(),
            "{bad}"
        );
    }
    // The foreign keys still hold: a verdict of an interaction the project
    // does not hold.
    assert!(
        conn.execute_batch(&verdict("01JFZ0000000000000000000ZZ", "finding"))
            .is_err()
    );
}
