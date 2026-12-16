//! Schema v18 (bn-gg3q, plan 9.12): every field the out-of-band server
//! gives about an interaction, and every callback name of a label. A
//! populated v17 project migrates: its HTTP and HTTPS rows read as verified
//! sources, its DNS rows as claims (their transport was not kept), an HTTPS
//! row with no method and no bytes as a handshake with no request, and its
//! labels with no other callback name. A second run changes nothing, the
//! result is the exact schema of a fresh database, and the new columns
//! refuse what the server never writes. A source the server did not report
//! on is kept as unknown (NULL), and the fields the server cut are kept.

use rusqlite::Connection;
use teapot_store::oob::{self, DnsRow, Filter, InteractionRow};
use teapot_store::schema::{self, LATEST, MIGRATIONS, Migrated};

const LABEL: &str = "bbcdefghijklmnopqrstuvwxyz";

#[test]
fn version_eighteen_is_the_oob_fields() {
    const { assert!(LATEST >= 18) };
    assert_eq!(MIGRATIONS[17].version, 18);
    assert_eq!(
        MIGRATIONS[17].sql,
        &[include_str!("../sql/v18_oob_fields.sql")]
    );
}

fn v17_interaction(conn: &Connection, id: &str, protocol: &str, method: &str, raw: &str) {
    let digest = "a".repeat(64);
    conn.execute_batch(&format!(
        "INSERT INTO oob_interactions (id, label, received_at, received_ns, protocol, source, \
         local, method, target, head, head_truncated, body, body_truncated, raw, raw_sha256, \
         polled_at) VALUES ('{id}', '{LABEL}', 't', 2, '{protocol}', 's', 'l', '{method}', '', \
         x'', 0, x'', 0, x'{raw}', '{digest}', 1)"
    ))
    .expect("a v17 interaction");
}

#[test]
fn a_populated_v17_database_upgrades_once() {
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    schema::apply(&mut conn, &MIGRATIONS[..17]).expect("v17");
    let pin = format!("sha256:{}", "0".repeat(64));
    conn.execute_batch(&format!(
        "INSERT INTO oob_labels (label, server, pin, callback_http, minted_at, created_at) \
         VALUES ('{LABEL}', 'https://h:1', '{pin}', 'http://h/{LABEL}/', 't', 1);"
    ))
    .expect("a label");
    v17_interaction(&conn, "01JFZ0000000000000000000A1", "http", "GET", "00");
    v17_interaction(&conn, "01JFZ0000000000000000000A2", "https", "GET", "00");
    v17_interaction(&conn, "01JFZ0000000000000000000A3", "https", "", "");
    v17_interaction(&conn, "01JFZ0000000000000000000A4", "dns", "", "00");
    assert_eq!(
        schema::migrate(&mut conn).expect("v18"),
        Migrated {
            from: 17,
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
    let label = oob::label(&conn, LABEL).expect("read").expect("label");
    assert_eq!(
        (
            label.callback_host,
            label.callback_https,
            label.callback_dns
        ),
        (None, None, None)
    );
    let (rows, _) = oob::interactions(&conn, &Filter::default(), 10).expect("rows");
    let got: Vec<_> = rows
        .iter()
        .map(|r| {
            (
                r.protocol.as_str(),
                r.source_verified,
                r.no_request,
                r.request_unmatched,
                r.sni.is_none() && r.dns.is_none() && r.note.is_none(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            ("http", Some(true), false, false, true),
            ("https", Some(true), false, false, true),
            ("https", Some(true), true, false, true),
            ("dns", Some(false), false, false, true),
        ]
    );
}

fn row(id: &str) -> InteractionRow {
    InteractionRow {
        id: id.to_owned(),
        label: LABEL.to_owned(),
        received_at: "2026-12-15T10:00:01.000002Z".to_owned(),
        received_ns: 5,
        protocol: "dns".to_owned(),
        source: "192.0.2.9:5353".to_owned(),
        local: "127.0.0.1:53".to_owned(),
        method: String::new(),
        target: String::new(),
        host: None,
        head: Vec::new(),
        head_truncated: false,
        body: Vec::new(),
        body_truncated: false,
        raw: vec![7; 12],
        raw_len: 12,
        raw_sha256: "b".repeat(64),
        polled_at: 6,
        sni: None,
        dns: Some(DnsRow {
            name: format!("{LABEL}.oob.test"),
            qtype: 28,
            type_name: "AAAA".to_owned(),
            qclass: 1,
            transport: "udp".to_owned(),
        }),
        note: Some("a note".to_owned()),
        no_request: false,
        request_unmatched: false,
        source_verified: Some(false),
        cut: Vec::new(),
    }
}

/// The new columns are written and read back whole, and refuse what the
/// server never writes.
#[test]
fn the_new_columns_round_trip_and_refuse_bad_values() {
    let mut conn = Connection::open_in_memory().expect("open");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    schema::migrate(&mut conn).expect("latest");
    let pin = format!("sha256:{}", "0".repeat(64));
    let label = oob::LabelRow {
        label: LABEL.to_owned(),
        server: "https://h:1".to_owned(),
        pin,
        purpose: None,
        job: None,
        check: None,
        flow: None,
        point: None,
        callback_http: format!("http://h/{LABEL}/"),
        minted_at: "t".to_owned(),
        created_at: 1,
        egress: None,
        asked_ns: None,
        server_ns: None,
        arrived_ns: None,
        replied_ns: None,
        answered_ns: None,
        blind: None,
        callback_host: Some(format!("http://{LABEL}.oob.test/")),
        callback_https: Some(format!("https://{LABEL}.oob.test/")),
        callback_dns: Some(format!("{LABEL}.oob.test")),
    };
    oob::insert_label(&conn, &label).expect("label");
    assert_eq!(oob::label(&conn, LABEL).expect("read"), Some(label));

    let dns = row("01JFZ0000000000000000000B1");
    assert!(oob::insert_interaction(&conn, &dns).expect("write"));
    let mut https = row("01JFZ0000000000000000000B2");
    https.protocol = "https".to_owned();
    https.dns = None;
    https.sni = Some(format!("{LABEL}.oob.test"));
    https.host = Some("elsewhere.test".to_owned());
    https.raw = Vec::new();
    https.raw_len = 0;
    https.request_unmatched = true;
    https.source_verified = Some(true);
    https.cut = vec!["host".to_owned(), "note".to_owned()];
    assert!(oob::insert_interaction(&conn, &https).expect("write"));
    // Review th-1nz0xr: a server that did not say is unknown, kept as NULL.
    let mut unknown = row("01JFZ0000000000000000000B5");
    unknown.protocol = "http".to_owned();
    unknown.dns = None;
    unknown.source_verified = None;
    assert!(oob::insert_interaction(&conn, &unknown).expect("write"));
    for want in [&dns, &https, &unknown] {
        let got = oob::interaction(&conn, &want.id)
            .expect("read")
            .expect("row");
        assert_eq!(&got, want);
    }

    let mut bad = row("01JFZ0000000000000000000B3");
    if let Some(d) = bad.dns.as_mut() {
        d.transport = "quic".to_owned();
    }
    assert!(oob::insert_interaction(&conn, &bad).is_err(), "transport");
    let mut bad = row("01JFZ0000000000000000000B4");
    bad.sni = Some("a".repeat(254));
    assert!(oob::insert_interaction(&conn, &bad).is_err(), "sni");
    let mut bad = row("01JFZ0000000000000000000B6");
    bad.cut = vec!["x".repeat(65)];
    assert!(oob::insert_interaction(&conn, &bad).is_err(), "cut");
}
