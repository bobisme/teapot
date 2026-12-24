//! Schema v9 (bn-24ce): a populated v8 project upgrades under the engine
//! lock, keeps its data, and passes the verifier used by `projects verify`.

use rusqlite::Connection;
use teapot_core::flow::{
    Body, BodyHash, BodyRef, ConnectionFacts, FlowHttpVersion, FlowId, Origin, Provenance,
    UpstreamBackend, WsDirection, WsMessage, WsOpcode, WsProvenance,
};
use teapot_store::blob::{BlobConfig, UNREFERENCED_SQL};
use teapot_store::lock::{EngineLock, LockError};
use teapot_store::open::{OpenError, open_read, open_write, side_files};
use teapot_store::project::{ProjectDir, ProjectError};
use teapot_store::query::FlowReader;
use teapot_store::record::{FlowStart, FlowUpdate, Record, WsRecord};
use teapot_store::schema::{self, LATEST, MIGRATIONS, Migrated, SchemaError};
use teapot_store::verify::{VerifyOptions, verify};
use teapot_store::writer::{Writer, WriterConfig};
use time::OffsetDateTime;

#[test]
fn version_nine_keeps_the_original_m6_migration() {
    assert_eq!(MIGRATIONS[8].version, 9);
    assert_eq!(MIGRATIONS[8].sql, &[include_str!("../sql/v9_m6.sql")]);
}

fn assert_migrated_job_defaults(conn: &Connection) {
    let row: (Option<String>, Option<String>, Option<String>, String, i64, Option<String>) = conn
        .query_row(
            "SELECT reference, accounting, pass_path, charges, charge_next, run FROM jobs WHERE id = 7",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .expect("v8 job");
    assert_eq!(row, (None, None, None, "[]".to_owned(), 0, None));
}

#[test]
#[allow(clippy::too_many_lines)] // One complete populated v8 migration and verification fixture.
fn a_populated_v8_project_migrates_under_the_engine_lock_and_verifies() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    drop(dir.acquire("layout").expect("make the project layout"));
    let db = dir.db_path();
    std::fs::remove_file(&db).expect("remove the latest database");
    for side in side_files(&db) {
        if side.exists() {
            std::fs::remove_file(side).expect("remove side file");
        }
    }

    let payload = b"original";
    let hash = blake3::hash(payload);
    let mut conn = Connection::open(&db).expect("create v8 database");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    assert_eq!(
        schema::apply(&mut conn, &MIGRATIONS[..8]).expect("migrate to v8"),
        Migrated { from: 0, to: 8 },
    );
    conn.execute_batch(
        "INSERT INTO project (singleton, id, created_at)
             VALUES (1, '0123456789abcdef0123456789abcdef', 0);
         INSERT INTO flows (id, state, origin, provenance, started_at, websocket)
             VALUES (1, 'complete', 'proxy', 'relayed', 10, 1);
         INSERT INTO send_refs (ref, state, engine, recorded_at)
             VALUES ('m5-record', 'recorded', 'i-1', 11);
         INSERT INTO jobs (id, kind, state, instance, started_at, scope, settings)
             VALUES (7, 'crawl', 'completed', 'i-1', 12, '[]', '{}');",
    )
    .expect("v8 rows");
    conn.execute(
        "INSERT INTO blobs (hash, size, inline, created_at)
             VALUES (?1, length(?2), ?2, 11)",
        rusqlite::params![hash.as_bytes(), payload],
    )
    .expect("legacy payload");
    conn.execute(
        "INSERT INTO ws_messages (flow_id, seq, direction, opcode, at, payload_hash,
                                 payload_captured, payload_observed,
                                 payload_completeness, payload_delivery)
             VALUES (1, 0, 'client_to_server', 'text', 11, ?1, 8, 8, 'complete', 'buffered')",
        [hash.as_bytes()],
    )
    .expect("legacy WebSocket row");
    drop(conn);

    let held = EngineLock::acquire(&dir.lock_path(), "held").expect("engine holds the project");
    assert!(matches!(
        dir.acquire("blocked"),
        Err(ProjectError::Lock(LockError::Held { .. }))
    ));
    assert!(matches!(
        open_read(&dir),
        Err(OpenError::Schema(SchemaError::NeedsMigration {
            found: 8,
            latest: LATEST
        }))
    ));
    drop(held);
    let acquired = dir.acquire("migration").expect("acquire migrates");
    assert_eq!(
        acquired.migrated,
        Migrated {
            from: 8,
            to: LATEST
        }
    );
    let conn = open_write(&dir, &acquired.lock).expect("write connection checks the schema");
    assert_eq!(schema::version(&conn).expect("version"), LATEST);
    let state: (String, Option<String>) = conn
        .query_row(
            "SELECT state, run FROM send_refs WHERE ref = 'm5-record'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("v8 send reference");
    assert_eq!(state, ("recorded".to_owned(), None));
    assert_migrated_job_defaults(&conn);
    assert!(
        conn.execute("UPDATE send_refs SET run = 'bad/run'", [])
            .is_err(),
        "run names use the public reference grammar"
    );
    conn.execute("UPDATE send_refs SET run = 'legacy-batch'", [])
        .expect("group legacy send");
    assert!(
        conn.execute("UPDATE jobs SET run = 'legacy-batch' WHERE id = 7", [])
            .is_err(),
        "a job run requires its durable caller reference"
    );
    conn.execute(
        "UPDATE jobs SET reference = 'legacy-job', run = 'legacy-batch' WHERE id = 7",
        [],
    )
    .expect("group referenced legacy job");
    let flow = FlowReader::open(&dir)
        .expect("reader")
        .get(FlowId(1))
        .expect("read flow")
        .expect("legacy flow survives");
    assert_eq!((flow.http_version, flow.h2_stream), (None, None));
    assert_eq!(flow.connection.upstream_backend, None);
    let messages = flow.websocket.expect("legacy WebSocket flow");
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].provenance, WsProvenance::Relayed);
    assert_eq!(messages[0].received_payload, None);
    assert!(matches!(
        messages[0].payload.content,
        BodyRef::Hash(stored) if stored.0 == *hash.as_bytes()
    ));
    let unreferenced = conn
        .prepare(UNREFERENCED_SQL)
        .expect("garbage query")
        .exists([1])
        .expect("garbage result");
    assert!(!unreferenced, "legacy payload remains referenced");
    drop(conn);
    drop(acquired);

    let report = verify(&dir, &VerifyOptions::default(), &mut |_| {}).expect("projects verify");
    assert!(report.is_clean(), "{report:?}");
}

#[test]
fn protocol_and_both_websocket_payloads_round_trip_through_the_store() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    let acquired = dir.acquire("round-trip").expect("lock");
    let writer = Writer::start(
        &dir,
        &acquired.lock,
        WriterConfig::default(),
        BlobConfig::default(),
    )
    .expect("writer");
    let sender = writer.sender();
    let at = OffsetDateTime::UNIX_EPOCH;
    let h2 = sender
        .start_flow_blocking(FlowStart {
            origin: Origin::Proxy,
            provenance: Provenance::Relayed,
            parent: None,
            started_at: at,
            destination: None,
            connection: Box::new(ConnectionFacts {
                upstream_backend: Some(UpstreamBackend::Native),
                ..ConnectionFacts::default()
            }),
            http_version: Some(FlowHttpVersion::Http2),
            h2_stream: Some(3),
        })
        .expect("HTTP/2 flow");
    let ws = sender
        .start_flow_blocking(FlowStart {
            origin: Origin::Proxy,
            provenance: Provenance::Relayed,
            parent: None,
            started_at: at,
            destination: None,
            connection: Box::default(),
            http_version: None,
            h2_stream: None,
        })
        .expect("WebSocket flow");
    let mut update = FlowUpdate::new(ws);
    update.http_version = Some(FlowHttpVersion::Http1_1);
    sender
        .send_blocking(Record::FlowUpdate(Box::new(update)))
        .expect("protocol update");
    let sent = b"after";
    let received = b"before";
    let message = WsMessage {
        compression: None,
        wire_len: None,
        seq: 0,
        direction: WsDirection::ClientToServer,
        opcode: WsOpcode::Text,
        payload: Body::complete_bytes(sent.to_vec()),
        provenance: WsProvenance::Edited,
        received_payload: Some(Body::complete_bytes(received.to_vec())),
        at,
    };
    let record = WsRecord::from_message(ws, &message).expect("message record");
    sender
        .send_blocking(Record::WebSocket(Box::new(record)))
        .expect("WebSocket row");
    writer.shutdown().expect("commit");

    let reader = FlowReader::open(&dir).expect("reader");
    let h2_flow = reader
        .get(h2)
        .expect("read HTTP/2 flow")
        .expect("HTTP/2 flow");
    assert_eq!(h2_flow.http_version, Some(FlowHttpVersion::Http2));
    assert_eq!(h2_flow.h2_stream, Some(3));
    assert_eq!(
        h2_flow.connection.upstream_backend,
        Some(UpstreamBackend::Native)
    );

    let ws_flow = reader
        .get(ws)
        .expect("read WebSocket flow")
        .expect("WebSocket flow");
    assert_eq!(ws_flow.http_version, Some(FlowHttpVersion::Http1_1));
    let messages = ws_flow.websocket.expect("WebSocket messages");
    assert_eq!(messages.len(), 1);
    let mut expected = message;
    expected.payload.content = BodyRef::Hash(BodyHash(*blake3::hash(sent).as_bytes()));
    expected
        .received_payload
        .as_mut()
        .expect("before body")
        .content = BodyRef::Hash(BodyHash(*blake3::hash(received).as_bytes()));
    assert_eq!(messages[0], expected);

    let conn = open_read(&dir).expect("read connection");
    assert!(
        !conn
            .prepare(UNREFERENCED_SQL)
            .expect("garbage query")
            .exists([1])
            .expect("garbage result"),
        "both payloads remain referenced",
    );
}
