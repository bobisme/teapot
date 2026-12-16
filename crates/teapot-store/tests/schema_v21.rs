//! Schema v21 (bn-25qzi, plan 9.12): a control's doubt source and the
//! index of the called controls never searched. A populated v20 project
//! migrates: a control with `control` verdicts takes its earliest as its
//! source, and keeps its claim; one with no claim (a v20 process that
//! stopped between the verdict and its search) is listed through the new
//! index and its point's finding is marked once; a control never called
//! has no source. A second run changes nothing and the result is the exact
//! schema of a fresh database.

use rusqlite::Connection;
use teapot_store::oob::{self, Jobs};
use teapot_store::schema::{self, LATEST, MIGRATIONS, Migrated};

const SERVER: &str = "https://h:1";
const CONTROL: &str = "cccdefghijklmnopqrstuvwxyz";
const QUIET: &str = "qqqdefghijklmnopqrstuvwxyz";
const POINT: &str = "pppdefghijklmnopqrstuvwxyz";
const POINT_HIT: &str = "01JFZ0000000000000000000P1";
/// The control's earlier callback, judged second.
const CONTROL_HIT: &str = "01JFZ0000000000000000000C9";
/// The control's later callback, judged first.
const LATER_HIT: &str = "01JFZ0000000000000000000C1";

#[test]
fn version_twenty_one_is_the_doubt_source() {
    const { assert!(LATEST >= 21) };
    assert_eq!(MIGRATIONS[20].version, 21);
    assert_eq!(
        MIGRATIONS[20].sql,
        &[include_str!("../sql/v21_oob_doubt_source.sql")]
    );
}

fn pin() -> String {
    format!("sha256:{}", "0".repeat(64))
}

/// A v20 project of job 4 (ended): a point with a finding, its control,
/// called twice and judged `control` (later first), and a control never
/// called; `claimed` says whether the control's search ran.
fn v20_project(claimed: bool) -> (Connection, i64) {
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    schema::apply(&mut conn, &MIGRATIONS[..20]).expect("v20");
    let pin = pin();
    let sha = "0".repeat(64);
    let claim = if claimed { "77" } else { "NULL" };
    conn.execute_batch(&format!(
        "INSERT INTO jobs (id, kind, state, instance, started_at) \
         VALUES (4, 'scan', 'completed', 'i', 1);
         INSERT INTO oob_labels (label, server, pin, job, callback_http, minted_at, created_at, \
         blind, late_checked_ns) VALUES ('{CONTROL}', '{SERVER}', '{pin}', 4, 'http://h/c/', 't', \
         1, '{{\"is_control\":true}}', {claim}), \
         ('{QUIET}', '{SERVER}', '{pin}', 4, 'http://h/q/', 't', 1, '{{\"is_control\":true}}', \
         NULL), \
         ('{POINT}', '{SERVER}', '{pin}', 4, 'http://h/p/', 't', 1, \
         '{{\"control\":\"{CONTROL}\"}}', NULL);
         INSERT INTO oob_interactions (id, label, received_at, received_ns, protocol, source, \
         local, method, target, head, head_truncated, body, body_truncated, raw, raw_sha256, \
         polled_at, source_verified) VALUES \
         ('{POINT_HIT}', '{POINT}', 't1', 5, 'http', '10.0.0.7:1', '127.0.0.1:2', 'GET', '/', \
          x'', 0, x'', 0, x'', '{sha}', 1, 1), \
         ('{CONTROL_HIT}', '{CONTROL}', '2026-12-15T10:01:00Z', 9, 'http', '10.0.0.9:1', \
          '127.0.0.1:2', 'GET', '/', x'', 0, x'', 0, x'', '{sha}', 1, 1), \
         ('{LATER_HIT}', '{CONTROL}', '2026-12-15T10:02:00Z', 12, 'dns', '10.0.0.8:53', \
          '127.0.0.1:2', 'GET', '/', x'', 0, x'', 0, x'', '{sha}', 1, 0);
         INSERT INTO findings (fingerprint, fingerprint_version, check_id, severity, confidence, \
         title, source, shape_key, scheme, host, port, method, template, first_seen_at, \
         last_seen_at) VALUES ('f1-0123456789abcdef0123456789abcdef', 1, 'ssrf.oob', 'high', \
         'firm', 't', 'active', 's', 'http', 'h', 80, 'GET', '/', 1, 1);"
    ))
    .expect("a v20 point, controls and finding");
    let finding = conn.last_insert_rowid();
    conn.execute_batch(&format!(
        "INSERT INTO oob_verdicts (interaction, label, verdict, finding, late, at) VALUES \
         ('{POINT_HIT}', '{POINT}', 'finding', {finding}, 0, 6), \
         ('{LATER_HIT}', '{CONTROL}', 'control', NULL, 1, 13), \
         ('{CONTROL_HIT}', '{CONTROL}', 'control', NULL, 1, 14);"
    ))
    .expect("v20 verdicts, written as v20 wrote them: no doubt");
    (conn, finding)
}

fn upgrade(conn: &mut Connection) {
    assert_eq!(
        schema::migrate(conn).expect("v21"),
        Migrated {
            from: 20,
            to: LATEST
        }
    );
    schema::check(conn).expect("upgraded schema matches fresh latest");
    assert_eq!(
        schema::migrate(conn).expect("again"),
        Migrated {
            from: LATEST,
            to: LATEST
        }
    );
}

fn column(conn: &Connection, label: &str, name: &str) -> Option<String> {
    conn.query_row(
        &format!("SELECT CAST({name} AS TEXT) FROM oob_labels WHERE label = ?1"),
        [label],
        |r| r.get(0),
    )
    .expect("column")
}

fn doubt_of(conn: &Connection, id: i64) -> Option<String> {
    conn.query_row("SELECT doubt FROM findings WHERE id = ?1", [id], |r| {
        r.get(0)
    })
    .expect("doubt")
}

/// A claimed control keeps its claim and takes its earliest callback as
/// its source; it is not searched again.
#[test]
fn a_claimed_v20_control_keeps_its_claim_and_takes_its_earliest_callback() {
    let (mut conn, _) = v20_project(true);
    upgrade(&mut conn);
    assert_eq!(
        column(&conn, CONTROL, "doubt_source").as_deref(),
        Some(CONTROL_HIT)
    );
    assert_eq!(
        column(&conn, CONTROL, "late_checked_ns").as_deref(),
        Some("77")
    );
    assert_eq!(column(&conn, QUIET, "doubt_source"), None, "never called");
    assert_eq!(
        oob::unclaimed_controls(&conn, SERVER, &pin(), Jobs::Ended, 10).expect("unclaimed"),
        Vec::<String>::new()
    );
}

/// A control a v20 process judged and then stopped before its search is
/// listed, searched once with its earliest callback's doubt, and then
/// claimed.
#[test]
fn an_unsearched_v20_control_is_listed_and_its_finding_marked_once() {
    let (mut conn, finding) = v20_project(false);
    upgrade(&mut conn);
    assert_eq!(
        oob::unclaimed_controls(&conn, SERVER, &pin(), Jobs::Ended, 10).expect("unclaimed"),
        [CONTROL]
    );
    assert_eq!(
        oob::unclaimed_controls(&conn, SERVER, &pin(), Jobs::Only(5), 10).expect("other job"),
        Vec::<String>::new()
    );
    assert_eq!(
        oob::doubt_unclaimed(&conn, SERVER, &pin(), Jobs::Ended, 99, 10).expect("doubt"),
        [finding]
    );
    let doubt: serde_json::Value =
        serde_json::from_str(&doubt_of(&conn, finding).expect("doubtful")).expect("json");
    assert_eq!(doubt["interaction"], CONTROL_HIT, "{doubt:#}");
    assert_eq!(doubt["at"], "2026-12-15T10:01:00Z", "{doubt:#}");
    assert_eq!(doubt["source"], "10.0.0.9:1", "{doubt:#}");
    assert_eq!(doubt["source_verified"], true, "{doubt:#}");
    assert_eq!(
        oob::doubt_unclaimed(&conn, SERVER, &pin(), Jobs::Ended, 100, 10).expect("again"),
        Vec::<i64>::new(),
        "searched once"
    );
}
