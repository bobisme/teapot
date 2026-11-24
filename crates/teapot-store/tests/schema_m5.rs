//! Schema version 8, the M5 tables (bn-2qw2, `sql/v8_m5.sql`).
//!
//! Notes/m5-layout.md. A project at version 7 (the last of M4) with data
//! migrates under the engine lock, keeps its data, and passes the read-only
//! schema check and `projects verify`; the new tables' keys, checks and
//! references hold.

use std::path::Path;

use rusqlite::Connection;
use teapot_store::open::{open_read, open_write};
use teapot_store::project::ProjectDir;
use teapot_store::schema::{self, LATEST, MIGRATIONS, Migrated};
use teapot_store::verify::{VerifyOptions, verify};

/// Version 7 rows: two flows (one in a job), a job, a site-map node with a
/// parameter, and a session.
const V7_FIXTURE: &str = "
    INSERT INTO project (singleton, id, created_at)
        VALUES (1, '0123456789abcdef0123456789abcdef', 0);
    INSERT INTO jobs (id, kind, state, instance, started_at)
        VALUES (7, 'crawl', 'completed', 'i-1', 5);
    INSERT INTO flows (id, state, origin, provenance, started_at, scheme, host, host_rev, port,
                       method, path, status, session, noise, job)
        VALUES (1, 'complete', 'proxy', 'relayed', 10, 'https', 'in.example', 'elpmaxe.ni', 443,
                'GET', '/app/search?q=tea', 200, 'alice', 'none', NULL),
               (2, 'complete', 'crawl', 'originated', 20, 'https', 'in.example', 'elpmaxe.ni', 443,
                'GET', '/app/search?q=pot', 200, NULL, 'none', 7);
    INSERT INTO sessions (name, created_at, updated_at, jar, origins)
        VALUES ('alice', 1, 1, '[]', '[]');
    INSERT INTO sitemap_nodes (id, shape_key, scheme, host, port, method, template,
                               first_flow, last_flow, count, statuses)
        VALUES (1, 'k1', 'https', 'in.example', 443, 'GET', '/app/search', 1, 2, 2, '{\"200\": 2}');
    INSERT INTO params (node, location, name, count, samples, first_flow)
        VALUES (1, 'query', 'q', 2, '[\"tea\",\"pot\"]', 1);
    UPDATE sitemap_state SET watermark = 2;
";

/// Writes `.teapot/project.db` at version 7 with [`V7_FIXTURE`], in a
/// project whose layout `ProjectDir::acquire` made.
fn version_seven_project(root: &Path) -> ProjectDir {
    let dir = ProjectDir::new(root);
    drop(
        dir.acquire("layout")
            .expect("first acquire makes the layout"),
    );
    let db = dir.db_path();
    std::fs::remove_file(&db).expect("remove the latest database");
    for side in teapot_store::open::side_files(&db) {
        let _ = std::fs::remove_file(side);
    }
    let mut conn = Connection::open(&db).expect("create");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    let done = schema::apply(&mut conn, &MIGRATIONS[..7]).expect("versions 1 to 7");
    assert_eq!(done, Migrated { from: 0, to: 7 });
    conn.execute_batch(V7_FIXTURE).expect("fixture");
    drop(conn);
    dir
}

fn count(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0)).expect(sql)
}

#[test]
fn version_eight_is_the_one_m5_migration() {
    // bn-24ce moves the LATEST guard to schema_m6.rs, version_nine_is_the_one_m6_migration,
    // in the same change that adds migration 9.
    assert_eq!(LATEST, 8, "M5 has one migration (notes/m5-layout.md)");
    assert_eq!(MIGRATIONS[7].version, 8);
}

#[test]
fn a_version_seven_project_migrates_keeps_its_data_and_verifies_clean() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = version_seven_project(tmp.path());

    let acquired = dir.acquire("m5").expect("acquire migrates");
    assert_eq!(
        acquired.migrated,
        Migrated {
            from: 7,
            to: LATEST
        }
    );
    {
        let conn = open_write(&dir, &acquired.lock).expect("write open checks the schema");
        assert_eq!(count(&conn, "SELECT count(*) FROM flows"), 2);
        assert_eq!(count(&conn, "SELECT count(*) FROM jobs"), 1);
        assert_eq!(count(&conn, "SELECT count(*) FROM params"), 1);
        assert_eq!(count(&conn, "SELECT watermark FROM sitemap_state"), 2);
        // The new column is empty until bn-iq7y's backfill writes it.
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM flows WHERE shape_key IS NOT NULL"
            ),
            0
        );
        assert_eq!(count(&conn, "SELECT shape_backfill FROM sitemap_state"), 0);
        // The passive follower starts at flow 0: an old project's history is
        // checked once.
        assert_eq!(count(&conn, "SELECT watermark FROM passive_state"), 0);
        for table in [
            "findings",
            "finding_evidence",
            "leads",
            "lead_flows",
            "lead_dismissals",
            "endpoint_tests",
            "fuzz_results",
            "send_refs",
        ] {
            assert_eq!(
                count(&conn, &format!("SELECT count(*) FROM {table}")),
                0,
                "{table}"
            );
        }
        // bn-22fg's covering index exists.
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM sqlite_schema WHERE type = 'index' AND name = 'params_group'"
            ),
            1
        );
        // bn-2xvu: `has:finding` reads the evidence flows from the
        // `(flow, role)` index alone.
        assert_eq!(
            count(
                &conn,
                "SELECT group_concat(name, ',') = 'flow,role' FROM \
                 pragma_index_info('finding_evidence_flow')"
            ),
            1
        );
    }
    drop(acquired);

    // No engine: the read-only check and `projects verify` accept it.
    drop(open_read(&dir).expect("read-only open passes the schema check"));
    let report = verify(&dir, &VerifyOptions::default(), &mut |_| {}).expect("verify");
    assert!(report.is_clean(), "{report:?}");
}

/// One finding with evidence, a lead on a flow, a dismissal of each scope,
/// an endpoint test and a fuzz result.
const M5_ROWS: &str = "
    INSERT INTO jobs (id, kind, state, instance, started_at)
        VALUES (8, 'scan', 'completed', 'i-1', 30), (9, 'fuzz', 'completed', 'i-1', 40);
    INSERT INTO findings (id, fingerprint, fingerprint_version, check_id, severity, confidence,
                          title, source, shape_key, scheme, host, port, method, template,
                          point_id, point, first_job, last_job, first_seen_at, last_seen_at,
                          repro_flow)
        VALUES (1, 'fp1', 1, 'xss.reflected', 'high', 'firm', 'Reflected XSS in q', 'active',
                'k1', 'https', 'in.example', 443, 'GET', '/app/search',
                'query:q', '{\"class\": \"query\", \"name\": \"q\"}', 8, 8, 31, 31, 2);
    INSERT INTO finding_evidence (finding, flow, job, role, at)
        VALUES (1, 1, 8, 'evidence', 31), (1, 2, 8, 'baseline', 31);
    INSERT INTO leads (id, rule, merge_key, shape_key, host, port, method, template,
                       title, weight, source, first_at, last_at, promoted_finding)
        VALUES (1, 'lead.reflection', 'lead.reflection|k1|', 'k1', 'in.example', 443, 'GET',
                '/app/search', 'q is reflected', 7, 'lua', 12, 12, 1);
    INSERT INTO lead_flows (lead, flow) VALUES (1, 1);
    INSERT INTO lead_dismissals (scope, rule, lead_key, shape_key, at)
        VALUES ('lead', 'lead.reflection', 'lead.reflection|k1|', NULL, 50),
               ('endpoint', 'lead.reflection', NULL, 'k1', 50),
               ('rule', 'lead.error', NULL, NULL, 50);
    INSERT INTO endpoint_tests (shape_key, point_id, kind, job, flow, at)
        VALUES ('k1', 'query:q', 'scanned', 8, 1, 31);
    INSERT INTO fuzz_results (job, seq, flow, payloads, status, length, time_ns,
                              similarity, matched, outcome, at)
        VALUES (9, 0, 2, '[\"a\"]', 200, 12, 1000, 0.5, 1, 'sent', 41);
    INSERT INTO send_refs (ref, state, engine, recorded_at, dispatching_at, ended_at,
                           units_admitted, units_used, hops)
        VALUES ('scourge:run-1.step_2', 'completed', 'i-1', 60, 61, 62, 1, 1,
                '[{\"flow\":1,\"outcome\":\"complete\"}]');
    INSERT INTO send_refs (ref, state, engine, recorded_at, dispatching_at, ended_at,
                           units_admitted, units_used, reason, hops)
        VALUES ('scourge:run-1.step_3', 'failed', 'i-1', 63, 64, 65, 1, 1, 'outcome-unknown',
                '[{\"flow\":2,\"outcome\":\"unknown\"}]');
    INSERT INTO send_refs (ref, state, engine, recorded_at, dispatching_at, ended_at,
                           units_admitted, units_used, hops, accounting, pass_id, pass_path,
                           charges)
        VALUES ('scourge:run-1.step_4', 'completed', 'i-1', 66, 67, 68, 1, 1,
                '[{\"flow\":3,\"outcome\":\"complete\"}]', 'dedicated', 'p-1', '/p/pass.toml',
                '[{\"n\":0,\"ref\":\"teapot/x/scourge:run-1.step_4\",\"seq\":4,\"digest\":\"sha256:00\",\"amount\":1,\"target\":null}]');
";

/// Statements each M5 key or check refuses, run after [`M5_ROWS`].
const REFUSED: &[&str] = &[
    // One row per fingerprint.
    "INSERT INTO findings (fingerprint, fingerprint_version, check_id, severity, confidence,
                                   title, source, shape_key, scheme, host, port, method, template,
                                   first_seen_at, last_seen_at)
                 VALUES ('fp1', 1, 'c', 'low', 'firm', 't', 'active', 'k', 'https', 'h', 1,
                         'GET', '/', 1, 1)",
    // Severity and confidence are fixed sets.
    "INSERT INTO findings (fingerprint, fingerprint_version, check_id, severity, confidence,
                                   title, source, shape_key, scheme, host, port, method, template,
                                   first_seen_at, last_seen_at)
                 VALUES ('fp2', 1, 'c', 'severe', 'firm', 't', 'active', 'k', 'https', 'h', 1,
                         'GET', '/', 1, 1)",
    "INSERT INTO findings (fingerprint, fingerprint_version, check_id, severity, confidence,
                                   title, source, shape_key, scheme, host, port, method, template,
                                   first_seen_at, last_seen_at)
                 VALUES ('fp3', 1, 'c', 'low', 'sure', 't', 'active', 'k', 'https', 'h', 1,
                         'GET', '/', 1, 1)",
    // A point id comes with its point; a dismissal with its reason.
    "UPDATE findings SET point = NULL WHERE id = 1",
    "UPDATE findings SET dismissed_at = 5 WHERE id = 1",
    // A lead's weight is 1 to 10.
    "UPDATE leads SET weight = 11 WHERE id = 1",
    // Dismiss scopes name exactly their key.
    "INSERT INTO lead_dismissals (scope, rule, lead_key, shape_key, at)
                 VALUES ('endpoint', 'r', NULL, NULL, 1)",
    "INSERT INTO lead_dismissals (scope, rule, lead_key, shape_key, at)
                 VALUES ('rule', 'r', 'x', NULL, 1)",
    "INSERT INTO lead_dismissals (scope, rule, lead_key, shape_key, at)
                 VALUES ('everywhere', 'r', NULL, NULL, 1)",
    "INSERT INTO lead_dismissals (scope, rule, lead_key, shape_key, at)
                 VALUES ('rule', 'lead.error', NULL, NULL, 2)",
    // One fuzz row per job and sequence number; similarity is 0 to 1.
    "INSERT INTO fuzz_results (job, seq, payloads, outcome, at)
                 VALUES (9, 0, '[]', 'sent', 1)",
    "INSERT INTO fuzz_results (job, seq, payloads, similarity, outcome, at)
                 VALUES (9, 1, '[]', 1.5, 'sent', 1)",
    "INSERT INTO fuzz_results (job, seq, payloads, outcome, at)
                 VALUES (9, 2, 'not json', 'sent', 1)",
    // bn-1gah: one row per reference; a reference is 1 to 128 bytes of
    // [A-Za-z0-9._:-]; a refusal has its reason, a completed send its
    // dispatch time and units; states are a fixed set.
    "INSERT INTO send_refs (ref, state, engine, recorded_at)
                 VALUES ('scourge:run-1.step_2', 'recorded', 'i-2', 1)",
    "INSERT INTO send_refs (ref, state, engine, recorded_at) VALUES ('a b', 'recorded', 'i', 1)",
    "INSERT INTO send_refs (ref, state, engine, recorded_at) VALUES ('', 'recorded', 'i', 1)",
    "INSERT INTO send_refs (ref, state, engine, recorded_at) VALUES ('r', 'sent', 'i', 1)",
    "INSERT INTO send_refs (ref, state, engine, recorded_at, ended_at)
                 VALUES ('r', 'refused', 'i', 1, 2)",
    "INSERT INTO send_refs (ref, state, engine, recorded_at, ended_at, units_used)
                 VALUES ('r', 'completed', 'i', 1, 2, 1)",
    "INSERT INTO send_refs (ref, state, engine, recorded_at, hops)
                 VALUES ('r', 'recorded', 'i', 1, '{}')",
    // A failed send has its reason, its dispatch time and its units.
    "INSERT INTO send_refs (ref, state, engine, recorded_at, dispatching_at, ended_at, units_used)
                 VALUES ('r', 'failed', 'i', 1, 2, 3, 1)",
    "INSERT INTO send_refs (ref, state, engine, recorded_at, ended_at, units_used, reason)
                 VALUES ('r', 'failed', 'i', 1, 3, 1, 'outcome-unknown')",
    // bn-6e58: accounting is a fixed set; a dedicated row names its pass,
    // and only a dedicated row holds charges, a JSON array.
    "INSERT INTO send_refs (ref, state, engine, recorded_at, accounting)
                 VALUES ('r', 'recorded', 'i', 1, 'shared')",
    "INSERT INTO send_refs (ref, state, engine, recorded_at, accounting, pass_id)
                 VALUES ('r', 'recorded', 'i', 1, 'dedicated', 'p')",
    "INSERT INTO send_refs (ref, state, engine, recorded_at, accounting, pass_id, pass_path)
                 VALUES ('r', 'recorded', 'i', 1, 'no-pass', 'p', '/p')",
    "INSERT INTO send_refs (ref, state, engine, recorded_at, accounting, charges)
                 VALUES ('r', 'recorded', 'i', 1, 'no-pass', '[{}]')",
    "INSERT INTO send_refs (ref, state, engine, recorded_at, accounting, pass_id, pass_path, charges)
                 VALUES ('r', 'recorded', 'i', 1, 'dedicated', 'p', '/p', '{}')",
];

#[test]
fn the_m5_tables_hold_rows_checks_and_references() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = version_seven_project(tmp.path());
    let acquired = dir.acquire("m5").expect("acquire");
    {
        let conn = open_write(&dir, &acquired.lock).expect("open");
        conn.execute_batch(M5_ROWS)
            .expect("one row in each M5 table");
        for bad in REFUSED {
            assert!(conn.execute(bad, []).is_err(), "accepted: {bad}");
        }

        // `has:finding` reads the evidence table: flow 1 is evidence.
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM finding_evidence WHERE flow = 1 AND role = 'evidence'"
            ),
            1
        );

        // Deleting a flow clears references to it and drops its lead link;
        // the finding stays.
        conn.execute("DELETE FROM flows WHERE id = 1", [])
            .expect("delete flow");
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM finding_evidence WHERE flow IS NULL"
            ),
            1
        );
        assert_eq!(count(&conn, "SELECT count(*) FROM lead_flows"), 0);
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM endpoint_tests WHERE flow IS NULL"
            ),
            1
        );
        conn.execute("DELETE FROM flows WHERE id = 2", [])
            .expect("delete flow");
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM findings WHERE repro_flow IS NULL"
            ),
            1
        );
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM fuzz_results WHERE flow IS NULL"
            ),
            1
        );

        // Deleting a job drops its fuzz results and clears the finding's job.
        conn.execute("DELETE FROM jobs WHERE id = 9", [])
            .expect("delete fuzz job");
        assert_eq!(count(&conn, "SELECT count(*) FROM fuzz_results"), 0);
        conn.execute("DELETE FROM jobs WHERE id = 8", [])
            .expect("delete scan job");
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM findings WHERE first_job IS NULL"
            ),
            1
        );

        // Deleting a finding takes its evidence and clears the promotion.
        conn.execute("DELETE FROM findings WHERE id = 1", [])
            .expect("delete finding");
        assert_eq!(count(&conn, "SELECT count(*) FROM finding_evidence"), 0);
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM leads WHERE promoted_finding IS NULL"
            ),
            1
        );

        // The shape key column is writable.
        conn.execute(
            "INSERT INTO flows (id, state, origin, provenance, started_at, scheme, host, host_rev,
                                port, method, path, shape_key)
                 VALUES (3, 'complete', 'scan', 'originated', 60, 'https', 'in.example',
                         'elpmaxe.ni', 443, 'GET', '/', 'k1')",
            [],
        )
        .expect("shape_key");
    }
    drop(acquired);
    let report = verify(&dir, &VerifyOptions::default(), &mut |_| {}).expect("verify");
    assert!(report.is_clean(), "{report:?}");
}
