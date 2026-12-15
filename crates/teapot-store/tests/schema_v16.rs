//! Schema v16 (bn-283t, plan 9.12): the blind checks' label columns,
//! `oob_sends` and `oob_verdicts`. A populated v15 project migrates and
//! keeps its labels (the new columns NULL), a second run changes nothing,
//! the result is the exact schema of a fresh database, and the new tables
//! refuse rows of the wrong shape.

use rusqlite::Connection;
use teapot_store::schema::{self, LATEST, MIGRATIONS, Migrated};

#[test]
fn version_sixteen_is_the_blind_check_tables() {
    const { assert!(LATEST >= 16) };
    assert_eq!(MIGRATIONS[15].version, 16);
    assert_eq!(
        MIGRATIONS[15].sql,
        &[include_str!("../sql/v16_oob_blind.sql")]
    );
}

#[test]
fn a_populated_v15_database_upgrades_once_and_matches_a_fresh_one() {
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    schema::apply(&mut conn, &MIGRATIONS[..15]).expect("v15");
    let pin = format!("sha256:{}", "0".repeat(64));
    conn.execute_batch(&format!(
        "INSERT INTO oob_labels (label, server, pin, callback_http, minted_at, created_at) \
         VALUES ('abcdefghijklmnopqrstuvwxyz', 'https://h:1', '{pin}', 'http://h/x/', 't', 1);"
    ))
    .expect("populated v15");
    assert_eq!(
        schema::migrate(&mut conn).expect("v16"),
        Migrated {
            from: 15,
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
    let kept: (String, Option<String>, Option<String>) = conn
        .query_row("SELECT label, egress, blind FROM oob_labels", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .expect("kept");
    assert_eq!(kept, ("abcdefghijklmnopqrstuvwxyz".to_owned(), None, None));

    // A check label with its egress, clocks and report.
    conn.execute_batch(&format!(
        "INSERT INTO oob_labels (label, server, pin, callback_http, minted_at, created_at, \
         egress, asked_ns, server_ns, blind) VALUES ('bbcdefghijklmnopqrstuvwxyz', \
         'https://h:1', '{pin}', 'http://h/y/', 't', 1, '127.0.0.1', 1, 2, '{{}}');"
    ))
    .expect("a check label");
    for bad in [
        // Report not JSON; an empty egress.
        format!(
            "INSERT INTO oob_labels (label, server, pin, callback_http, minted_at, created_at, \
             blind) VALUES ('cbcdefghijklmnopqrstuvwxyz', 'https://h:1', '{pin}', 'u', 't', 1, \
             'not json')"
        ),
        format!(
            "INSERT INTO oob_labels (label, server, pin, callback_http, minted_at, created_at, \
             egress) VALUES ('dbcdefghijklmnopqrstuvwxyz', 'https://h:1', '{pin}', 'u', 't', 1, \
             '')"
        ),
        // A send of an unknown label; a flow id of 0.
        "INSERT INTO oob_sends (label, flow, sent_ns) VALUES ('zzzzzzzzzzzzzzzzzzzzzzzzzz', 1, 1)"
            .to_owned(),
        "INSERT INTO oob_sends (label, flow, sent_ns) VALUES ('bbcdefghijklmnopqrstuvwxyz', 0, 1)"
            .to_owned(),
        // A verdict of an interaction the project does not hold.
        "INSERT INTO oob_verdicts (interaction, label, verdict, late, at) VALUES \
         ('01JFZ0000000000000000000A1', 'bbcdefghijklmnopqrstuvwxyz', 'finding', 0, 1)"
            .to_owned(),
    ] {
        assert!(conn.execute_batch(&bad).is_err(), "{bad}");
    }
    conn.execute_batch(
        "INSERT INTO oob_sends (label, flow, sent_ns) VALUES ('bbcdefghijklmnopqrstuvwxyz', 7, 1)",
    )
    .expect("a send");
    let digest = "a".repeat(64);
    conn.execute_batch(&format!(
        "INSERT INTO oob_interactions (id, label, received_at, received_ns, protocol, source, \
         local, method, target, head, head_truncated, body, body_truncated, raw, raw_sha256, \
         polled_at) VALUES ('01JFZ0000000000000000000A1', 'bbcdefghijklmnopqrstuvwxyz', 't', 2, \
         'http', 's', 'l', 'GET', '/', x'00', 0, x'', 0, x'00', '{digest}', 1)"
    ))
    .expect("an interaction");
    let verdict = |word: &str| {
        format!(
            "INSERT INTO oob_verdicts (interaction, label, verdict, late, at) VALUES \
             ('01JFZ0000000000000000000A1', 'bbcdefghijklmnopqrstuvwxyz', '{word}', 0, 1)"
        )
    };
    assert!(conn.execute_batch(&verdict("maybe")).is_err(), "a word");
    conn.execute_batch(&verdict("before-send"))
        .expect("a verdict");
}
