//! Schema v23 (bn-2xo4j, plan 9.12): a blind send's write interval. A
//! populated v22 project migrates once: a send with its write end
//! (`written_ns`) takes it as its begin time too (review cr-2z6m5q
//! th-2armh4: the bound v22 judged before-send with, so a pending label is
//! judged as before the upgrade), and a send with none stays with neither.
//! Every row has both times or neither (the table's CHECK). A send
//! recorded after keeps both. A second run changes nothing and the result
//! is the exact schema of a fresh database. The verdict on an upgraded
//! pending label is `teapot_engine::oob_blind`'s
//! `a_v22_send_pending_at_the_upgrade_is_judged_as_before_it`.

use rusqlite::Connection;
use teapot_store::oob::{self, SendRow};
use teapot_store::schema::{self, LATEST, MIGRATIONS, Migrated};

const LABEL: &str = "bbcdefghijklmnopqrstuvwxyz";

#[test]
fn version_twenty_three_is_the_write_begin_time() {
    const { assert!(LATEST >= 23) };
    assert_eq!(MIGRATIONS[22].version, 23);
    assert_eq!(
        MIGRATIONS[22].sql,
        &[include_str!("../sql/v23_oob_write_began.sql")]
    );
}

fn label(conn: &Connection) {
    let pin = format!("sha256:{}", "0".repeat(64));
    conn.execute_batch(&format!(
        "INSERT INTO oob_labels (label, server, pin, callback_http, minted_at, created_at, \
         blind) VALUES ('{LABEL}', 'https://h:1', '{pin}', 'http://h/{LABEL}/', 't', 1, '{{}}');"
    ))
    .expect("a label");
}

#[test]
fn a_populated_v22_database_upgrades_once_and_its_sends_begin_at_their_finish() {
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    schema::apply(&mut conn, &MIGRATIONS[..22]).expect("v22");
    label(&conn);
    // As v22 wrote them: a pending send written at 200 s, one with no write
    // time, and one with an identity bracket.
    conn.execute_batch(&format!(
        "INSERT INTO oob_sends (label, flow, sent_ns, written_ns, identity) VALUES \
         ('{LABEL}', 3, 200000000000, 200000000000, NULL), \
         ('{LABEL}', 4, 99, NULL, NULL), \
         ('{LABEL}', 5, 300000000000, 300000000000, '{{\"session\":\"s\"}}');"
    ))
    .expect("v22 sends");
    assert_eq!(
        schema::migrate(&mut conn).expect("v23"),
        Migrated {
            from: 22,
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
    assert_eq!(
        oob::sends(&conn, LABEL).expect("sends"),
        [
            SendRow {
                flow: 3,
                began_ns: Some(200_000_000_000),
                written_ns: Some(200_000_000_000),
            },
            SendRow {
                flow: 5,
                began_ns: Some(300_000_000_000),
                written_ns: Some(300_000_000_000),
            },
            SendRow {
                flow: 4,
                began_ns: None,
                written_ns: None,
            },
        ]
    );
    // The rebuild kept every other column.
    let kept: (i64, Option<String>) = conn
        .query_row(
            "SELECT sent_ns, identity FROM oob_sends WHERE flow = 5",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("flow 5");
    assert_eq!(
        kept,
        (300_000_000_000, Some(r#"{"session":"s"}"#.to_owned()))
    );
}

#[test]
fn a_send_has_both_write_times_or_neither() {
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    schema::migrate(&mut conn).expect("latest");
    label(&conn);
    for (began, written) in [("1", "NULL"), ("NULL", "1")] {
        let refused = conn.execute_batch(&format!(
            "INSERT INTO oob_sends (label, flow, sent_ns, written_ns, began_ns) \
             VALUES ('{LABEL}', 9, 1, {written}, {began});"
        ));
        assert!(refused.is_err(), "began {began}, written {written}");
    }
    let half = SendRow {
        flow: 9,
        began_ns: Some(1),
        written_ns: None,
    };
    assert!(oob::insert_send(&conn, LABEL, half, 1).is_err());
    assert_eq!(oob::sends(&conn, LABEL).expect("sends"), []);
}

#[test]
fn a_send_keeps_when_its_write_began_and_when_it_finished() {
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    schema::migrate(&mut conn).expect("latest");
    label(&conn);
    let slow = SendRow {
        flow: 5,
        began_ns: Some(100),
        written_ns: Some(2_100),
    };
    let unknown = SendRow {
        flow: 6,
        began_ns: None,
        written_ns: None,
    };
    oob::insert_send(&conn, LABEL, slow, 2_200).expect("slow");
    oob::insert_send(&conn, LABEL, unknown, 2_300).expect("unknown");
    // Once: a second record of the same flow changes nothing.
    let again = SendRow {
        flow: 5,
        began_ns: Some(1),
        written_ns: Some(2),
    };
    oob::insert_send(&conn, LABEL, again, 9).expect("again");
    assert_eq!(oob::sends(&conn, LABEL).expect("sends"), [slow, unknown]);
}
