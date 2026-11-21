//! Schema version 6, the M4 tables (bn-1d7b, `sql/v6_m4.sql`): a project at
//! version 5 with data migrates under the engine lock, keeps its data, and
//! passes the read-only schema check and `projects verify` afterwards; the
//! new tables' keys and checks hold.

use std::path::Path;

use rusqlite::Connection;
use teapot_store::open::{open_read, open_write};
use teapot_store::project::ProjectDir;
use teapot_store::schema::{self, LATEST, MIGRATIONS, Migrated};
use teapot_store::verify::{VerifyOptions, verify};

/// Version 5 rows: two flows (one with a session and a tag), an audit row
/// and a `t.store` row.
const V5_FIXTURE: &str = "
    INSERT INTO project (singleton, id, created_at)
        VALUES (1, '0123456789abcdef0123456789abcdef', 0);
    INSERT INTO flows (id, state, origin, provenance, started_at, scheme, host, host_rev, port,
                       method, path, status, session, noise)
        VALUES (1, 'complete', 'proxy', 'relayed', 10, 'https', 'in.example', 'elpmaxe.ni', 443,
                'GET', '/app/api/orders/7', 200, 'alice', 'none'),
               (2, 'error', 'replay', 'originated', 20, 'http', 'out.example', 'elpmaxe.tuo', 80,
                'POST', '/x', NULL, NULL, NULL);
    INSERT INTO flow_tags (flow_id, tag) VALUES (1, 'todo');
    INSERT INTO events (at, command, client, destructive, confirmation, exit_code)
        VALUES (5, 'proxy.start', 'cli', 1, 'none', 0);
    INSERT INTO script_store (script, key, value) VALUES ('trial', 'seen', '1');
";

/// Writes `.teapot/project.db` at version 5 with [`V5_FIXTURE`], in a
/// project whose layout `ProjectDir::acquire` made.
fn version_five_project(root: &Path) -> ProjectDir {
    let dir = ProjectDir::new(root);
    drop(
        dir.acquire("layout")
            .expect("first acquire makes the layout"),
    );
    let db = dir.db_path();
    std::fs::remove_file(&db).expect("remove the version 6 database");
    for side in teapot_store::open::side_files(&db) {
        let _ = std::fs::remove_file(side);
    }
    let mut conn = Connection::open(&db).expect("create");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    let done = schema::apply(&mut conn, &MIGRATIONS[..5]).expect("versions 1 to 5");
    assert_eq!(done, Migrated { from: 0, to: 5 });
    conn.execute_batch(V5_FIXTURE).expect("fixture");
    drop(conn);
    dir
}

fn count(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0)).expect(sql)
}

#[test]
fn version_six_is_the_latest_and_adds_the_m4_tables() {
    // Version 7 (tests/schema_v7.rs, bn-39r3) follows it.
    const { assert!(LATEST >= 6) };
    assert_eq!(MIGRATIONS[5].version, 6);
}

#[test]
fn a_version_five_project_migrates_keeps_its_data_and_verifies_clean() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = version_five_project(tmp.path());

    let acquired = dir.acquire("m4").expect("acquire migrates");
    assert_eq!(
        acquired.migrated,
        Migrated {
            from: 5,
            to: LATEST
        }
    );
    {
        let conn = open_write(&dir, &acquired.lock).expect("write open checks the schema");
        // The old data is all there, and the new column is empty.
        assert_eq!(count(&conn, "SELECT count(*) FROM flows"), 2);
        assert_eq!(
            count(&conn, "SELECT count(*) FROM flows WHERE job IS NOT NULL"),
            0
        );
        assert_eq!(count(&conn, "SELECT count(*) FROM flow_tags"), 1);
        assert_eq!(count(&conn, "SELECT count(*) FROM events"), 1);
        assert_eq!(count(&conn, "SELECT count(*) FROM script_store"), 1);
        let session: String = conn
            .query_row("SELECT session FROM flows WHERE id = 1", [], |r| r.get(0))
            .expect("session");
        assert_eq!(session, "alice");
        // The new tables are empty; the site-map follower starts at flow 0,
        // so an old project is folded from its first flow.
        for table in [
            "jobs",
            "sessions",
            "session_secrets",
            "sitemap_nodes",
            "params",
            "authz_results",
        ] {
            assert_eq!(
                count(&conn, &format!("SELECT count(*) FROM {table}")),
                0,
                "{table}"
            );
        }
        assert_eq!(count(&conn, "SELECT watermark FROM sitemap_state"), 0);
    }
    drop(acquired);

    // No engine: the read-only check and `projects verify` accept it.
    drop(open_read(&dir).expect("read-only open passes the schema check"));
    let report = verify(&dir, &VerifyOptions::default(), &mut |_| {}).expect("verify");
    assert!(report.is_clean(), "{report:?}");
}

#[test]
fn the_m4_tables_hold_rows_and_their_references() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = version_five_project(tmp.path());
    let acquired = dir.acquire("m4").expect("acquire");
    {
        let conn = open_write(&dir, &acquired.lock).expect("open");
        conn.execute_batch(
            "INSERT INTO jobs (id, kind, state, instance, started_at, settings, pass_id, pass_digest)
                 VALUES (7, 'crawl', 'running', 'i-1', 30, '{\"depth\": 2}', 'p', 'sha256:00');
             UPDATE flows SET job = 7 WHERE id = 2;
             INSERT INTO sessions (name, created_at, updated_at, jar)
                 VALUES ('alice', 1, 1, '[{\"name\": \"sid\", \"value\": \"x\"}]');
             INSERT INTO session_secrets (session, name, value, created_at)
                 VALUES ('alice', 'password', x'00', 1);
             INSERT INTO sitemap_nodes (id, shape_key, scheme, host, port, method, template,
                                        first_flow, last_flow, count, statuses)
                 VALUES (1, 'k1', 'https', 'in.example', 443, 'GET', '/app/api/orders/{id}',
                         1, 1, 1, '{\"200\": 1}');
             INSERT INTO params (node, location, name, count, samples, first_flow)
                 VALUES (1, 'path', 'id', 1, '[\"7\"]', 1);
             INSERT INTO authz_results (job, shape_key, flow, session, class, status, length,
                                        similarity, candidate_flow, reference_flows, at)
                 VALUES (7, 'k1', 1, 'anon', 'denied', 401, 12, 0.1, 2, '[1]', 40);
             UPDATE sitemap_state SET watermark = 2;",
        )
        .expect("one row in each M4 table");

        // Checks: `anon` is not a stored session; five samples at most; a
        // pass ID needs its digest; JSON columns hold JSON.
        for bad in [
            "INSERT INTO sessions (name, created_at, updated_at) VALUES ('anon', 1, 1)",
            "INSERT INTO params (node, location, name, samples)
                 VALUES (1, 'query', 'q', '[\"1\",\"2\",\"3\",\"4\",\"5\",\"6\"]')",
            "INSERT INTO jobs (id, kind, state, instance, started_at, pass_id)
                 VALUES (8, 'crawl', 'running', 'i-1', 1, 'p')",
            "INSERT INTO jobs (id, kind, state, instance, started_at, settings)
                 VALUES (9, 'crawl', 'running', 'i-1', 1, 'not json')",
            "INSERT INTO jobs (id, kind, state, instance, started_at) VALUES (0, 'crawl', 'running', 'i-1', 1)",
        ] {
            assert!(conn.execute(bad, []).is_err(), "accepted: {bad}");
        }

        // Deleting a flow clears the references to it; deleting a session
        // takes its secrets with it.
        conn.execute("DELETE FROM flows WHERE id = 1", [])
            .expect("delete flow");
        let refs: (Option<i64>, Option<i64>, Option<i64>, Option<i64>) = conn
            .query_row(
                "SELECT (SELECT first_flow FROM sitemap_nodes), (SELECT last_flow FROM sitemap_nodes),
                        (SELECT first_flow FROM params), (SELECT flow FROM authz_results)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .expect("refs");
        assert_eq!(refs, (None, None, None, None));
        conn.execute("DELETE FROM sessions WHERE name = 'alice'", [])
            .expect("delete session");
        assert_eq!(count(&conn, "SELECT count(*) FROM session_secrets"), 0);
        // Deleting a job drops its results; `flows.job` is not a foreign key
        // (job rows are never deleted) and keeps the id.
        conn.execute("DELETE FROM jobs WHERE id = 7", [])
            .expect("delete job");
        assert_eq!(
            count(&conn, "SELECT count(*) FROM flows WHERE job IS NOT NULL"),
            1
        );
        assert_eq!(count(&conn, "SELECT count(*) FROM authz_results"), 0);
        assert!(
            conn.execute("UPDATE flows SET job = 0 WHERE id = 2", [])
                .is_err(),
            "job id 0 accepted"
        );
    }
    drop(acquired);
    let report = verify(&dir, &VerifyOptions::default(), &mut |_| {}).expect("verify");
    assert!(report.is_clean(), "{report:?}");
}
